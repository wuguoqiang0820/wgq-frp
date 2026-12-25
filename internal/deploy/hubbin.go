package deploy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"frpdeck/internal/embedded"
	"frpdeck/internal/store"
)

// resolveHubBinary locates (or downloads, if configured) the Linux frpdeck ELF
// binary for targetOS/targetArch so SSH deploy can install frpdeck-hub on the
// remote Linux server even when the local client runs on Windows or a different arch.
func resolveHubBinary(ctx context.Context, st *store.Store, targetOS, targetArch string, req ServerRequest, logf func(string, ...any)) ([]byte, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if targetOS != "linux" {
		return nil, fmt.Errorf("远程 Hub 仅支持部署到 Linux，检测到目标系统: %s", targetOS)
	}

	// 1. Explicit path from request.
	if p := strings.TrimSpace(req.HubBinPath); p != "" {
		b, err := readELF(p)
		if err != nil {
			return nil, fmt.Errorf("指定的 Hub 二进制无效 (%s): %w", p, err)
		}
		logf("      使用指定的 frpdeck Hub 二进制: %s (%d KB)", p, len(b)/1024)
		return b, nil
	}

	// 2. Environment variable override (specific arch first, then generic).
	for _, envName := range []string{
		"FRPDECK_HUB_BIN_" + strings.ToUpper(targetArch),
		"FRPDECK_HUB_BIN",
	} {
		if p := strings.TrimSpace(os.Getenv(envName)); p != "" {
			b, err := readELF(p)
			if err != nil {
				return nil, fmt.Errorf("环境变量 %s 指向的二进制无效 (%s): %w", envName, p, err)
			}
			logf("      使用 %s 指定的 frpdeck Hub 二进制: %s (%d KB)", envName, p, len(b)/1024)
			return b, nil
		}
	}

	// 3. Built-in embedded slim Linux Hub binary (fast SSH upload, works offline & cross-OS).
	if b, ok, err := embedded.Hub(targetOS, targetArch); err != nil {
		return nil, fmt.Errorf("解压内置 Hub 二进制失败: %w", err)
	} else if ok {
		logf("      使用程序内置的精简版 frpdeck Hub 二进制 (%s/%s, %d KB)，无需临时下载", targetOS, targetArch, len(b)/1024)
		return b, nil
	}

	// 4. Same OS + arch: push the currently running frpdeck binary directly!
	if runtime.GOOS == targetOS && runtime.GOARCH == targetArch {
		if exe, err := os.Executable(); err == nil {
			if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil {
				exe = realExe
			}
			if b, rerr := readELF(exe); rerr == nil {
				logf("      复用本机同架构 frpdeck 二进制 (%s/%s, %d KB)", targetOS, targetArch, len(b)/1024)
				return b, nil
			}
		}
	}

	// 4. Local sidecar / cache lookup (great for Windows clients bundled with Linux hub binaries).
	binName := fmt.Sprintf("frpdeck-%s-%s", targetOS, targetArch)
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, binName),
			filepath.Join(exeDir, "hub-bin", binName),
		)
	}
	if st != nil {
		candidates = append(candidates,
			filepath.Join(st.HubBinDir(), binName),
			filepath.Join(st.BinDir(), binName),
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, "dist", binName),
			filepath.Join(cwd, "bin", binName),
		)
	}
	for _, cand := range candidates {
		if b, err := readELF(cand); err == nil {
			logf("      使用本地缓存的 frpdeck Hub 二进制: %s (%d KB)", cand, len(b)/1024)
			return b, nil
		}
	}

	// 5. Optional download URL (req.HubBinaryURL or FRPDECK_HUB_URL) with {os}/{arch} placeholders.
	dlURL := strings.TrimSpace(req.HubBinaryURL)
	if dlURL == "" {
		dlURL = strings.TrimSpace(os.Getenv("FRPDECK_HUB_URL"))
	}
	if dlURL != "" {
		resolved := strings.NewReplacer("{os}", targetOS, "{arch}", targetArch, "{name}", binName).Replace(dlURL)
		if !strings.Contains(dlURL, "{") && !strings.HasSuffix(resolved, binName) {
			resolved = strings.TrimRight(resolved, "/") + "/" + binName
		}
		logf("      正在下载 frpdeck Hub 二进制 (%s/%s): %s", targetOS, targetArch, resolved)
		b, err := downloadELF(ctx, resolved)
		if err != nil {
			return nil, fmt.Errorf("下载 frpdeck Hub 二进制失败: %w", err)
		}
		if st != nil {
			_ = os.MkdirAll(st.HubBinDir(), 0o700)
			_ = os.WriteFile(filepath.Join(st.HubBinDir(), binName), b, 0o755)
		}
		return b, nil
	}

	hintDir := "~/.frpdeck/hub-bin"
	if st != nil {
		hintDir = st.HubBinDir()
	}
	return nil, fmt.Errorf(
		"当前客户端运行在 %s/%s，远程目标为 %s/%s，未找到对应架构的 Linux frpdeck Hub 二进制 (%s)。\n"+
			"请将 %s 放在客户端同目录或 %s 中（可通过 scripts/build-all.sh 打包），或通过 --hub-bin / FRPDECK_HUB_BIN 指定路径",
		runtime.GOOS, runtime.GOARCH, targetOS, targetArch, binName, binName, hintDir,
	)
}

var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

func readELF(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 64 || !bytes.HasPrefix(b, elfMagic) {
		return nil, fmt.Errorf("不是有效的 Linux ELF 可执行文件")
	}
	return b, nil
}

func downloadELF(ctx context.Context, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "frpdeck/1.0")
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128<<20))
	if err != nil {
		return nil, err
	}
	if len(b) < 64 || !bytes.HasPrefix(b, elfMagic) {
		return nil, fmt.Errorf("下载的文件不是有效的 Linux ELF 可执行文件")
	}
	return b, nil
}

// Package frp handles frp release downloads, config rendering, dashboard API
// access and local frpc process supervision.
package frp

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"frpdeck/internal/embedded"
	"frpdeck/internal/flock"
)

const DefaultVersion = "0.72.1"

const releaseBase = "https://github.com/fatedier/frp/releases/download"

func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	return v
}

func AssetName(version, goos, arch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("frp_%s_%s_%s.%s", NormalizeVersion(version), goos, arch, ext)
}

// ResolveVersion picks the requested version, or asks GitHub for the latest,
// falling back to DefaultVersion when offline.
func ResolveVersion(ctx context.Context, requested string) string {
	requested = NormalizeVersion(requested)
	if requested != "" && requested != "latest" {
		return requested
	}
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, "https://api.github.com/repos/fatedier/frp/releases/latest", nil)
	req.Header.Set("User-Agent", "frpdeck")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return DefaultVersion
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return DefaultVersion
	}
	var body struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.TagName == "" {
		return DefaultVersion
	}
	return NormalizeVersion(body.TagName)
}

// BuildURL applies an optional mirror to the official download URL.
// Supported mirror forms:
//   - "https://ghproxy.example/"          -> prefix
//   - "https://ghproxy.example/{url}"     -> full URL placeholder
//   - "https://mirror.example/frp"        -> treated as a prefix
func BuildURL(version, asset, mirror string) string {
	official := fmt.Sprintf("%s/v%s/%s", releaseBase, NormalizeVersion(version), asset)
	mirror = strings.TrimSpace(mirror)
	if mirror == "" {
		return official
	}
	if strings.Contains(mirror, "{url}") {
		return strings.ReplaceAll(mirror, "{url}", official)
	}
	return strings.TrimRight(mirror, "/") + "/" + official
}

// DetectRemotePlatform maps `uname -s` / `uname -m` output to frp asset names.
func DetectRemotePlatform(unameS, unameM string) (goos, arch string) {
	goos = strings.ToLower(strings.TrimSpace(unameS))
	switch goos {
	case "linux", "":
		goos = "linux"
	case "darwin":
		goos = "darwin"
	case "freebsd":
		goos = "freebsd"
	case "openbsd":
		goos = "openbsd"
	}
	m := strings.ToLower(strings.TrimSpace(unameM))
	switch {
	case m == "x86_64" || m == "amd64":
		arch = "amd64"
	case m == "aarch64" || m == "arm64":
		arch = "arm64"
	case strings.HasPrefix(m, "armv7") || m == "armv6l" || m == "arm":
		arch = "arm"
	case m == "armv6" || strings.Contains(m, "armv6"):
		arch = "arm"
	case m == "i386" || m == "i686" || m == "x86":
		arch = "386"
	case m == "loongarch64" || m == "loong64":
		arch = "loong64"
	case m == "riscv64":
		arch = "riscv64"
	case strings.HasPrefix(m, "mips64le"):
		arch = "mips64le"
	case strings.HasPrefix(m, "mips64"):
		arch = "mips64"
	case strings.HasPrefix(m, "mipsle"):
		arch = "mipsle"
	case strings.HasPrefix(m, "mips"):
		arch = "mips"
	default:
		arch = runtime.GOARCH
	}
	return goos, arch
}

func LocalPlatform() (string, string) { return runtime.GOOS, runtime.GOARCH }

type Archive struct {
	Version string
	OS      string
	Arch    string
	Path    string
}

// EnsureArchive downloads (or reuses) the frp release archive in cacheDir and
// verifies its SHA256 checksum. Concurrent downloads of the same archive are
// serialized via an advisory file lock and written to unique temp files.
func EnsureArchive(ctx context.Context, cacheDir, version, goos, arch, mirror string, logf func(string, ...any)) (*Archive, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	version = NormalizeVersion(version)
	if version == "" || version == "latest" {
		version = ResolveVersion(ctx, version)
	}
	asset := AssetName(version, goos, arch)
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, err
	}
	dest := filepath.Join(cacheDir, asset)

	unlock, err := lockFile(dest + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()

	if fi, err := os.Stat(dest); err == nil && fi.Size() > 0 {
		logf("使用缓存压缩包 %s", asset)
		return &Archive{Version: version, OS: goos, Arch: arch, Path: dest}, nil
	}

	url := BuildURL(version, asset, mirror)
	logf("下载 frp v%s (%s/%s): %s", version, goos, arch, url)
	tmpFile, err := os.CreateTemp(cacheDir, asset+".part-*")
	if err != nil {
		return nil, err
	}
	tmp := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmp)

	if err := downloadFile(ctx, url, tmp); err != nil {
		return nil, fmt.Errorf("下载 frp 失败: %w（可尝试配置镜像源）", err)
	}
	if err := verifyChecksum(ctx, tmp, asset, version, mirror, logf); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return nil, err
	}
	return &Archive{Version: version, OS: goos, Arch: arch, Path: dest}, nil
}

func lockFile(path string) (func(), error) {
	return flock.OpenAndLock(path, true)
}

func downloadFile(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "frpdeck/1.0")
	client := &http.Client{Timeout: 15 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return err
	}
	return f.Sync()
}

func verifyChecksum(ctx context.Context, archivePath, asset, version, mirror string, logf func(string, ...any)) error {
	if os.Getenv("FRPDECK_ALLOW_UNVERIFIED_FRP") == "1" {
		logf("警告: 已通过 FRPDECK_ALLOW_UNVERIFIED_FRP=1 跳过 SHA256 校验")
		return nil
	}
	urls := []string{BuildURL(version, "frp_sha256_checksums.txt", mirror)}
	if strings.TrimSpace(mirror) != "" {
		// Fall back to the official checksum file if the mirror doesn't serve it.
		urls = append(urls, BuildURL(version, "frp_sha256_checksums.txt", ""))
	}

	var data []byte
	var lastErr error
	for _, u := range urls {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		req, _ := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		req.Header.Set("User-Agent", "frpdeck/1.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			cancel()
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		data = body
		break
	}
	if len(data) == 0 {
		return fmt.Errorf("无法获取 frp_sha256_checksums.txt 校验文件 (%v)；拒绝使用未校验的二进制（若确认使用自建无校验镜像可设置 FRPDECK_ALLOW_UNVERIFIED_FRP=1）", lastErr)
	}
	want := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == asset {
			want = strings.ToLower(fields[0])
			break
		}
	}
	if want == "" {
		return fmt.Errorf("校验和文件中未找到 %s，拒绝安装", asset)
	}
	got, err := fileSHA256(archivePath)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("校验和不匹配: 期望 %s，实际 %s", want, got)
	}
	logf("SHA256 校验通过")
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ExtractBinary returns the requested binary ("frps"/"frpc") from an archive.
func ExtractBinary(archivePath, goos, name string) ([]byte, error) {
	if goos == "windows" {
		name += ".exe"
	}
	if strings.HasSuffix(archivePath, ".zip") {
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		for _, f := range zr.File {
			if filepath.Base(f.Name) == name {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(rc)
			}
		}
		return nil, fmt.Errorf("压缩包中未找到 %s", name)
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(hdr.Name) == name && hdr.Typeflag == tar.TypeReg {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("压缩包中未找到 %s", name)
}

// EnsureLocalBinary extracts (and caches) frps/frpc for the local platform.
func EnsureLocalBinary(ctx context.Context, binDir, version, name, mirror string, logf func(string, ...any)) (string, error) {
	goos, arch := LocalPlatform()
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", err
	}

	// Prefer built-in embedded binary when bundled and compatible with requested version.
	var embData []byte
	var embVer string
	var embOK bool
	var embErr error
	switch name {
	case "frps":
		embData, embVer, embOK, embErr = embedded.FRPS(goos, arch, version)
	case "frpc":
		embData, embVer, embOK, embErr = embedded.FRPC(goos, arch, version)
	}
	if embErr != nil {
		return "", embErr
	}
	if embOK {
		version = embVer
	} else {
		version = ResolveVersion(ctx, version)
	}

	dest := filepath.Join(binDir, fmt.Sprintf("%s_%s_%s_%s%s", name, version, goos, arch, ext))
	unlock, err := lockFile(dest + ".lock")
	if err != nil {
		return "", err
	}
	defer unlock()

	if fi, err := os.Stat(dest); err == nil && fi.Size() > 0 {
		return dest, nil
	}
	var data []byte
	if embOK {
		data = embData
		if logf != nil {
			logf("使用程序内置的 %s v%s (%s/%s)，无需临时下载", name, version, goos, arch)
		}
	} else {
		ar, err := EnsureArchive(ctx, filepath.Join(filepath.Dir(binDir), "cache"), version, goos, arch, mirror, logf)
		if err != nil {
			return "", err
		}
		data, err = ExtractBinary(ar.Path, goos, name)
		if err != nil {
			return "", err
		}
	}
	tmpFile, err := os.CreateTemp(binDir, name+".part-*")
	if err != nil {
		return "", err
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Chmod(0o755); err != nil {
		tmpFile.Close()
		os.Remove(tmp)
		return "", err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmp)
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dest, nil
}

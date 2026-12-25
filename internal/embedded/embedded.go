// Package embedded provides build-time bundled official frps and slim
// frpdeck-hub Linux binaries so SSH deploys work completely offline without
// downloading from GitHub at deploy time.
package embedded

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
)

const assetsDir = "assets"

var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

// BundleInfo summarizes which server binaries are compiled into this binary.
type BundleInfo struct {
	FrpVersion string   `json:"frpVersion,omitempty"`
	FRPS       []string `json:"frps,omitempty"`
	Hub        []string `json:"hub,omitempty"`
	FRPC       []string `json:"frpc,omitempty"`
}

// Version returns the embedded frp version (without leading "v"), or "" when
// no frp binaries are bundled in this build.
func Version() string {
	return versionFrom(assetsFS)
}

func versionFrom(fsys fs.FS) string {
	b, err := fs.ReadFile(fsys, path.Join(assetsDir, "frp-version.txt"))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	return strings.TrimPrefix(v, "v")
}

// FRPS returns the built-in frps binary for (goos, arch) if bundled and
// compatible with requestedVersion (empty, "latest", or exact version match).
func FRPS(goos, arch, requestedVersion string) ([]byte, string, bool, error) {
	return extractVersioned(assetsFS, "frps", goos, arch, requestedVersion)
}

// FRPC returns the built-in frpc binary for (goos, arch) if bundled and
// compatible with requestedVersion.
func FRPC(goos, arch, requestedVersion string) ([]byte, string, bool, error) {
	return extractVersioned(assetsFS, "frpc", goos, arch, requestedVersion)
}

// Hub returns the built-in slim frpdeck-hub Linux ELF binary for (goos, arch)
// if bundled.
func Hub(goos, arch string) ([]byte, bool, error) {
	return extractPlain(assetsFS, "hub", goos, arch)
}

// Info reports which binaries and architectures are embedded in this build.
func Info() BundleInfo {
	return infoFrom(assetsFS)
}

func infoFrom(fsys fs.FS) BundleInfo {
	info := BundleInfo{
		FrpVersion: versionFrom(fsys),
	}
	entries, err := fs.ReadDir(fsys, assetsDir)
	if err != nil {
		return info
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".gz") {
			continue
		}
		base := strings.TrimSuffix(e.Name(), ".gz")
		parts := strings.Split(base, "-")
		if len(parts) != 3 {
			continue
		}
		kind, goos, arch := parts[0], parts[1], parts[2]
		plat := goos + "/" + arch
		switch kind {
		case "frps":
			info.FRPS = append(info.FRPS, plat)
		case "hub":
			info.Hub = append(info.Hub, plat)
		case "frpc":
			info.FRPC = append(info.FRPC, plat)
		}
	}
	sort.Strings(info.FRPS)
	sort.Strings(info.Hub)
	sort.Strings(info.FRPC)
	return info
}

func extractVersioned(fsys fs.FS, kind, goos, arch, requestedVersion string) ([]byte, string, bool, error) {
	ver := versionFrom(fsys)
	if ver == "" {
		return nil, "", false, nil
	}
	req := strings.TrimPrefix(strings.TrimSpace(requestedVersion), "v")
	if req != "" && !strings.EqualFold(req, "latest") && req != ver {
		return nil, "", false, nil
	}
	bin, ok, err := extractPlain(fsys, kind, goos, arch)
	if err != nil || !ok {
		return nil, "", ok, err
	}
	return bin, ver, true, nil
}

func extractPlain(fsys fs.FS, kind, goos, arch string) ([]byte, bool, error) {
	name := path.Join(assetsDir, fmt.Sprintf("%s-%s-%s.gz", kind, goos, arch))
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, false, fmt.Errorf("打开内置 %s (%s/%s) 失败: %w", kind, goos, arch, err)
	}
	defer gr.Close()
	bin, err := io.ReadAll(io.LimitReader(gr, 128<<20))
	if err != nil {
		return nil, false, fmt.Errorf("解压内置 %s (%s/%s) 失败: %w", kind, goos, arch, err)
	}
	if goos == "linux" && (len(bin) < 64 || !bytes.HasPrefix(bin, elfMagic)) {
		return nil, false, fmt.Errorf("内置 %s (%s/%s) 不是有效的 Linux ELF 文件", kind, goos, arch)
	}
	return bin, true, nil
}

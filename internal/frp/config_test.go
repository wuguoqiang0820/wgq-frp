package frp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRenderServerTOML(t *testing.T) {
	out, err := RenderServerTOML(ServerRenderOpts{
		BindPort:      7000,
		Token:         "tok_abc",
		DashboardPort: 7500,
		DashboardUser: "admin",
		DashboardPass: "pwd123",
		VhostHTTPPort: 8080,
		SubdomainHost: "tun.example.com",
		AllowPorts:    "20000-20100,22222",
		TLSOnly:       true,
		LogPath:       "/opt/frpdeck-frps/frps.log",
	})
	if err != nil {
		t.Fatalf("RenderServerTOML: %v", err)
	}
	for _, want := range []string{
		`bindPort = 7000`,
		`token = "tok_abc"`,
		`port = 7500`,
		`vhostHTTPPort = 8080`,
		`subDomainHost = "tun.example.com"`,
		`force = true`,
		`start = 20000`,
		`end = 20100`,
		`single = 22222`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderClientTOML(t *testing.T) {
	out, err := RenderClientTOML(ClientRenderOpts{
		ServerAddr: "1.2.3.4",
		ServerPort: 7000,
		Token:      "tok_abc",
		TLSEnable:  true,
		AdminPort:  17400,
		AdminUser:  "frpdeck",
		AdminPass:  "secret",
		Proxies: []ProxyPlain{
			{Name: "ssh", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 22, RemotePort: 20022},
			{Name: "web", Type: "http", LocalPort: 3000, CustomDomains: []string{"app.example.com"}},
			{Name: "priv", Type: "stcp", LocalPort: 5432, SecretKey: "k123"},
		},
		Visitors: []VisitorPlain{
			{Name: "priv-v", Type: "stcp", ServerName: "priv", SecretKey: "k123", BindPort: 15432},
		},
	})
	if err != nil {
		t.Fatalf("RenderClientTOML: %v", err)
	}
	for _, want := range []string{
		`serverAddr = "1.2.3.4"`,
		`remotePort = 20022`,
		`customDomains = ["app.example.com"]`,
		`secretKey = "k123"`,
		`[[visitors]]`,
		`bindPort = 15432`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestDetectRemotePlatform(t *testing.T) {
	cases := [][4]string{
		{"Linux", "x86_64", "linux", "amd64"},
		{"Linux", "aarch64", "linux", "arm64"},
		{"Linux", "armv7l", "linux", "arm"},
		{"Linux", "riscv64", "linux", "riscv64"},
	}
	for _, c := range cases {
		osName, arch := DetectRemotePlatform(c[0], c[1])
		if osName != c[2] || arch != c[3] {
			t.Errorf("DetectRemotePlatform(%q,%q) = (%q,%q), want (%q,%q)", c[0], c[1], osName, arch, c[2], c[3])
		}
	}
}

func TestParseServerTOML(t *testing.T) {
	cfg := `
bindPort = 7001 # custom port
allowPorts = [{ single = 18080 }, { single = 18081 }, { start = 20000, end = 20100 }]
vhostHTTPPort = 8080
subDomainHost = "tun.example.com"

[auth]
method = "token"
token = "new-tok#123" # comment

[webServer]
port = 7501
user = "rootadmin"
password = 'p@ss#word'

[transport.tls]
force = true
`
	p := ParseServerTOML(cfg)
	if p.BindPort == nil || *p.BindPort != 7001 {
		t.Fatalf("BindPort = %v", p.BindPort)
	}
	if p.AllowPorts == nil || *p.AllowPorts != "18080,18081,20000-20100" {
		t.Fatalf("AllowPorts = %v", p.AllowPorts)
	}
	if p.DashboardPort == nil || *p.DashboardPort != 7501 {
		t.Fatalf("DashboardPort = %v", p.DashboardPort)
	}
	if p.DashboardUser == nil || *p.DashboardUser != "rootadmin" {
		t.Fatalf("DashboardUser = %v", p.DashboardUser)
	}
	if p.DashboardPass == nil || *p.DashboardPass != "p@ss#word" {
		t.Fatalf("DashboardPass = %v", p.DashboardPass)
	}
	if p.Token == nil || *p.Token != "new-tok#123" {
		t.Fatalf("Token = %v", p.Token)
	}
	if p.TLSOnly == nil || !*p.TLSOnly {
		t.Fatalf("TLSOnly = %v", p.TLSOnly)
	}
	if p.VhostHTTPPort == nil || *p.VhostHTTPPort != 8080 {
		t.Fatalf("VhostHTTPPort = %v", p.VhostHTTPPort)
	}
	if p.SubdomainHost == nil || *p.SubdomainHost != "tun.example.com" {
		t.Fatalf("SubdomainHost = %v", p.SubdomainHost)
	}
}

func makeFakeFrpTarGz(t *testing.T, ver, payload string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	name := fmt.Sprintf("frp_%s_linux_amd64/frpc", ver)
	data := []byte(payload)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEnsureArchiveConcurrentAndChecksum(t *testing.T) {
	const ver = "0.99.1"
	asset := AssetName(ver, "linux", "amd64")
	tarBytes := makeFakeFrpTarGz(t, ver, "fake-frpc-binary")
	sum := sha256.Sum256(tarBytes)
	checksumLine := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), asset)

	badChecksum := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, asset):
			_, _ = w.Write(tarBytes)
		case strings.HasSuffix(r.URL.Path, "frp_sha256_checksums.txt"):
			if badChecksum {
				_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  " + asset + "\n"))
				return
			}
			_, _ = w.Write([]byte(checksumLine))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Concurrent downloads into the same cacheDir must succeed cleanly without racing.
	cacheDir := t.TempDir()
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = EnsureArchive(context.Background(), cacheDir, ver, "linux", "amd64", srv.URL+"/", nil)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnsureArchive[%d] failed: %v", i, err)
		}
	}

	// Bad checksum must fail closed.
	badChecksum = true
	if _, err := EnsureArchive(context.Background(), t.TempDir(), ver, "linux", "amd64", srv.URL+"/", nil); err == nil {
		t.Fatalf("expected checksum mismatch error, got nil")
	}
}

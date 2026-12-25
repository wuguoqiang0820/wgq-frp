package embedded

import (
	"bytes"
	"compress/gzip"
	"testing"
	"testing/fstest"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fakeELF(tag string) []byte {
	b := make([]byte, 128)
	copy(b, []byte{0x7f, 'E', 'L', 'F'})
	copy(b[4:], tag)
	return b
}

func TestExtractVersionedAndHub(t *testing.T) {
	frpsELF := fakeELF("frps-amd64")
	hubELF := fakeELF("hub-amd64")
	fsys := fstest.MapFS{
		"assets/frp-version.txt":     {Data: []byte("v0.72.1\n")},
		"assets/frps-linux-amd64.gz": {Data: gzipBytes(t, frpsELF)},
		"assets/hub-linux-amd64.gz":  {Data: gzipBytes(t, hubELF)},
	}

	info := infoFrom(fsys)
	if info.FrpVersion != "0.72.1" || len(info.FRPS) != 1 || info.FRPS[0] != "linux/amd64" || len(info.Hub) != 1 || info.Hub[0] != "linux/amd64" {
		t.Fatalf("unexpected info: %+v", info)
	}

	// Empty, "latest", and matching version all hit the embedded binary.
	for _, req := range []string{"", "latest", "0.72.1", "v0.72.1"} {
		got, ver, ok, err := extractVersioned(fsys, "frps", "linux", "amd64", req)
		if err != nil || !ok || ver != "0.72.1" || !bytes.Equal(got, frpsELF) {
			t.Fatalf("req=%q: ok=%v ver=%q err=%v", req, ok, ver, err)
		}
	}

	// Explicitly requesting another version falls back cleanly (ok=false).
	if _, _, ok, err := extractVersioned(fsys, "frps", "linux", "amd64", "0.71.0"); err != nil || ok {
		t.Fatalf("expected fallback for 0.71.0, got ok=%v err=%v", ok, err)
	}

	// Unbundled arch falls back cleanly (ok=false).
	if _, _, ok, err := extractVersioned(fsys, "frps", "linux", "riscv64", ""); err != nil || ok {
		t.Fatalf("expected fallback for riscv64, got ok=%v err=%v", ok, err)
	}

	// Hub binary extracts cleanly.
	gotHub, ok, err := extractPlain(fsys, "hub", "linux", "amd64")
	if err != nil || !ok || !bytes.Equal(gotHub, hubELF) {
		t.Fatalf("hub extract failed: ok=%v err=%v", ok, err)
	}
}

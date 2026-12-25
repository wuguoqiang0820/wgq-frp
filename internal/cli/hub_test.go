package cli

import (
	"os"
	"path/filepath"
	"testing"

	"frpdeck/internal/hub"
)

func TestHubLocalRegisterAdminAndUserAndDeletesPasswordFile(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "hub")
	cfgPath := filepath.Join(dataDir, "hub.json")
	cfg := &hub.Config{
		ListenAddr:   "0.0.0.0:17500",
		DataDir:      dataDir,
		FrpsBindPort: 17000,
	}
	if err := hub.SaveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := hub.EnsureTLSCert(filepath.Join(dataDir, "tls.crt"), filepath.Join(dataDir, "tls.key"), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	pwFile1 := filepath.Join(dir, "pw1.txt")
	if err := os.WriteFile(pwFile1, []byte("adminpass123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Register admin account via --password-file (same command invoked over SSH).
	code, env := runJSON(t, "hub", "register", "--config", cfgPath, "--user", "alice", "--role", "admin", "--password-file", pwFile1)
	if code != ExitOK || env["ok"] != true {
		t.Fatalf("hub register admin failed: code=%d env=%+v", code, env)
	}
	if _, err := os.Stat(pwFile1); !os.IsNotExist(err) {
		t.Fatalf("password file must be deleted after reading, stat err=%v", err)
	}
	if got := field(t, env, "data", "user", "role"); got != "admin" {
		t.Fatalf("expected role=admin, got %v", got)
	}
	if got := field(t, env, "data", "hubPort"); got != float64(17500) {
		t.Fatalf("expected hubPort=17500, got %v", got)
	}
	if fp, _ := field(t, env, "data", "certFingerprint").(string); len(fp) < 10 {
		t.Fatalf("expected certFingerprint populated, got %q", fp)
	}

	// 2. Register standard user account.
	pwFile2 := filepath.Join(dir, "pw2.txt")
	_ = os.WriteFile(pwFile2, []byte("userpass123"), 0o600)
	code, env = runJSON(t, "hub", "register", "--config", cfgPath, "--user", "bob", "--role", "user", "--password-file", pwFile2)
	if code != ExitOK || env["ok"] != true {
		t.Fatalf("hub register user failed: code=%d env=%+v", code, env)
	}
	if got := field(t, env, "data", "user", "role"); got != "user" {
		t.Fatalf("expected role=user, got %v", got)
	}

	// 3. Duplicate username returns ExitConflict (6).
	code, env = runJSON(t, "hub", "register", "--config", cfgPath, "--user", "bob", "--password", "anotherpass")
	if code != ExitConflict || env["ok"] != false {
		t.Fatalf("expected ExitConflict (6) for duplicate user, got code=%d env=%+v", code, env)
	}
}

package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"frpdeck/internal/store"
)

const keyPass = "a-passphrase-for-tests"

// makeKey writes a throwaway private key where a command line can read it, in
// the format ssh-keygen writes: plain, or encrypted with passphrase where that
// is not empty. It returns the path and the public key line.
func makeKey(t *testing.T, dir, name, passphrase string) (path, pub string) {
	t.Helper()
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "cli-test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "cli-test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	return path, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func fingerprintOf(t *testing.T, pub string) string {
	t.Helper()
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(parsed)
}

// keyFiles is what the key tests read: a key that can be used as it is, one
// that is locked, and a file named like a key that is not one.
type keyFiles struct {
	plain, locked, notAKey string // paths
	plainPub, lockedPub    string // public key lines
}

func newKeyFiles(t *testing.T) keyFiles {
	t.Helper()
	dir := t.TempDir()
	var k keyFiles
	k.plain, k.plainPub = makeKey(t, dir, "id_plain", "")
	k.locked, k.lockedPub = makeKey(t, dir, "id_locked", keyPass)
	// A .pem someone hands over is sometimes the public key.
	k.notAKey = filepath.Join(dir, "server.pem")
	if err := os.WriteFile(k.notAKey, []byte(k.plainPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeyInfoSaysWhatAKeyIs(t *testing.T) {
	run := newCLI(t)
	t.Setenv(keyPassEnv, "")
	keys := newKeyFiles(t)

	// A key that can be used: what it is, and the line authorized_keys needs.
	code, out, errOut := run("server", "key-info", keys.plain)
	if code != ExitOK || errOut != "" ||
		!strings.Contains(out, "私钥可用") || !strings.Contains(out, "Ed25519") || !strings.Contains(out, "OpenSSH") ||
		!strings.Contains(out, "未加密") || !strings.Contains(out, "cli-test") || !strings.Contains(out, keys.plainPub) {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("the private key itself is in the output:\n%s", out)
	}
	code, env := run.json(t, "server", "key-info", keys.plain)
	if code != ExitOK || field(t, env, "data", "format") != "openssh" || field(t, env, "data", "label") != "Ed25519" ||
		field(t, env, "data", "formatLabel") != "OpenSSH" || field(t, env, "data", "encrypted") != false ||
		field(t, env, "data", "fingerprint") != fingerprintOf(t, keys.plainPub) || field(t, env, "data", "publicKey") != keys.plainPub {
		t.Errorf("exit %d: %v", code, env)
	}

	// A locked key is named as far as its file tells, and the passphrase is
	// asked for by the place it goes.
	code, out, errOut = run("server", "key-info", keys.locked)
	if code != ExitAuth || out != "" || !strings.Contains(errOut, "已加密") || !strings.Contains(errOut, keyPassEnv) ||
		!strings.Contains(errOut, "Ed25519") || !strings.Contains(errOut, fingerprintOf(t, keys.lockedPub)) {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	code, env = run.json(t, "server", "key-info", keys.locked)
	if code != ExitAuth || field(t, env, "code") != float64(ExitAuth) || field(t, env, "details", "info", "fingerprint") == "" {
		t.Errorf("exit %d: %v", code, env)
	}
	// With the passphrase, from the flag under either name.
	for _, flag := range []string{"--key-pass", "--ssh-key-pass"} {
		if code, out, errOut = run("server", "key-info", keys.locked, flag, keyPass); code != ExitOK ||
			!strings.Contains(out, "已加密") || !strings.Contains(out, keys.lockedPub) {
			t.Errorf("%s: exit %d\n%s%s", flag, code, out, errOut)
		}
	}
	// Or from the environment.
	t.Setenv(keyPassEnv, keyPass)
	if code, out, errOut = run("server", "key-info", keys.locked); code != ExitOK || !strings.Contains(out, "已加密") {
		t.Errorf("passphrase from %s: exit %d\n%s%s", keyPassEnv, code, out, errOut)
	}
	t.Setenv(keyPassEnv, "")
	if code, out, errOut = run("server", "key-info", keys.locked, "--key-pass", "not-it"); code != ExitAuth ||
		out != "" || !strings.Contains(errOut, "口令错误") {
		t.Errorf("wrong passphrase: exit %d\n%s%s", code, out, errOut)
	}

	// A file that is not a private key says what it is instead.
	for path, want := range map[string]string{keys.notAKey: "公钥", filepath.Join(t.TempDir(), "x.pem"): "不存在"} {
		if code, out, errOut = run("server", "key-info", path); code != ExitUsage || out != "" ||
			!strings.Contains(errOut, "私钥文件 "+path) || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d\n%s%s", path, code, out, errOut)
		}
	}

	// The path also comes as a flag, "~" is expanded, and "-" reads stdin.
	if code, _, _ = run("server", "key-info", "--key-file", keys.plain); code != ExitOK {
		t.Errorf("--key-file: exit %d", code)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(keys.plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "server.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut = run("server", "key-info", "~/.ssh/server.pem"); code != ExitOK || !strings.Contains(out, "私钥可用") {
		t.Errorf("~ path: exit %d\n%s%s", code, out, errOut)
	}

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = r
	_, _ = w.Write(data)
	_ = w.Close()
	code, out, errOut = run("server", "key-info", "-")
	os.Stdin = oldStdin
	_ = r.Close()
	if code != ExitOK || !strings.Contains(out, "私钥可用") {
		t.Errorf("stdin: exit %d\n%s%s", code, out, errOut)
	}

	// One path, not two and not none.
	for _, args := range [][]string{{}, {keys.plain, "--key-file", keys.plain}} {
		if code, _, errOut = run(append([]string{"server", "key-info"}, args...)...); code != ExitUsage || !strings.Contains(errOut, "用法") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
}

// The command is where a person and an agent look for it: in the help, and in
// the schema next to the flags of every command that logs in over SSH.
func TestKeyInfoIsListedAndEverySSHCommandListsTheKeyFlags(t *testing.T) {
	code, out, _ := runCLI(t, "help")
	if code != ExitOK || !strings.Contains(out, "server key-info") || !strings.Contains(out, keyPassEnv) || !strings.Contains(out, "--ssh-key-file") {
		t.Errorf("help: exit %d\n%s", code, out)
	}
	if code, _, errOut := runCLI(t, "server"); code != ExitUsage || !strings.Contains(errOut, "key-info") {
		t.Errorf("server usage: exit %d\n%s", code, errOut)
	}
	_, env := runJSON(t, "schema")
	data, _ := env["data"].(map[string]any)
	sshAuth, _ := data["sshAuth"].(string)
	if !strings.Contains(sshAuth, ".pem") || !strings.Contains(sshAuth, keyPassEnv) || !strings.Contains(sshAuth, "server key-info") {
		t.Errorf("the schema does not say how SSH login works: %q", sshAuth)
	}
	var keyInfo map[string]any
	seen := map[string]bool{}
	for _, c := range list(data["commands"]) {
		cmd, _ := c.(map[string]any)
		name, _ := cmd["command"].(string)
		if name == "server key-info <key-file>" {
			keyInfo = cmd
		}
		switch name {
		case "server deploy", "server scan", "server test-ssh", "server login", "server update <id-or-name>":
			flags := fmt.Sprint(cmd["flags"])
			for _, want := range []string{"--key-file", "--ssh-key-file", "--key-pass", "--ssh-key-pass", keyPassEnv, ".pem"} {
				if !strings.Contains(flags, want) {
					t.Errorf("%s does not list %s: %s", name, want, flags)
				}
			}
			seen[name] = true
		}
	}
	if len(seen) != 5 {
		t.Errorf("commands with the key flags in the schema: %v", seen)
	}
	if summary := fmt.Sprint(keyInfo["summary"]); keyInfo == nil || !strings.Contains(summary, "authorized_keys") || !strings.Contains(summary, "Exits 2") {
		t.Errorf("key-info entry: %v", keyInfo)
	}
}

// Every command that logs in over SSH takes the key file and its passphrase
// under either name, and reads the file before it does anything else.
func TestEverySSHCommandTakesAKeyFileUnderEitherName(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "not-there.pem")
	for _, args := range [][]string{
		{"server", "deploy", "--host", "127.0.0.1"},
		{"server", "scan", "--host", "127.0.0.1"},
		{"server", "test-ssh", "--host", "127.0.0.1"},
		{"server", "login", "--host", "127.0.0.1", "--user", "admin", "--password", "x"},
		{"server", "update", "no-such-node"},
		{"server", "key-info"},
	} {
		for _, flag := range []string{"--key-file", "--ssh-key-file"} {
			code, out, errOut := runCLI(t, append(args, flag, missing)...)
			if code != ExitUsage || out != "" || !strings.Contains(errOut, "私钥文件 "+missing+" 不存在") {
				t.Errorf("%s %s: exit %d\n%s%s", strings.Join(args, " "), flag, code, out, errOut)
			}
		}
		for _, flag := range []string{"--key-pass", "--ssh-key-pass"} {
			code, _, errOut := runCLI(t, append(args, flag, "x", "--key-file", missing)...)
			if code != ExitUsage || !strings.Contains(errOut, "私钥文件 "+missing+" 不存在") {
				t.Errorf("%s %s: exit %d, stderr %q: the flag is not known", strings.Join(args, " "), flag, code, errOut)
			}
		}
	}
}

// A private key that cannot be used fails the command where it is read, with
// the file and the reason: exit 2 for a file that is no private key, exit 3
// for a locked key without its passphrase or with a wrong one. Nothing is
// dialed, so a closed port is never what reports.
func TestAKeyThatCannotBeUsedFailsBeforeTheNetwork(t *testing.T) {
	run := newCLI(t)
	t.Setenv(keyPassEnv, "")
	keys := newKeyFiles(t)
	closed := freeTCPPort(t)
	target := []string{"--host", "127.0.0.1", "--ssh-port", closed}
	dash := []string{"--host", "127.0.0.1", "--dashboard-port", closed, "--user", "admin", "--password", "x"}

	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"test-ssh, a public key", join("server", "test-ssh", target, []string{"--key-file", keys.notAKey}), ExitUsage, "不是私钥"},
		{"scan, a public key", join("server", "scan", target, []string{"--key-file", keys.notAKey}), ExitUsage, "不是私钥"},
		{"deploy, a public key", join("server", "deploy", target, []string{"--key-file", keys.notAKey}), ExitUsage, "不是私钥"},
		{"login, a public key", join("server", "login", dash, []string{"--key-file", keys.notAKey}), ExitUsage, "不是私钥"},
		{"test-ssh, locked", join("server", "test-ssh", target, []string{"--key-file", keys.locked}), ExitAuth, keyPassEnv},
		{"scan, locked", join("server", "scan", target, []string{"--key-file", keys.locked}), ExitAuth, keyPassEnv},
		{"deploy, locked", join("server", "deploy", target, []string{"--key-file", keys.locked}), ExitAuth, keyPassEnv},
		{"login, locked", join("server", "login", dash, []string{"--key-file", keys.locked}), ExitAuth, keyPassEnv},
		{"test-ssh, wrong passphrase", join("server", "test-ssh", target, []string{"--key-file", keys.locked, "--key-pass", "no"}), ExitAuth, "口令错误"},
		{"deploy, wrong passphrase", join("server", "deploy", target, []string{"--key-file", keys.locked, "--ssh-key-pass", "no"}), ExitAuth, "口令错误"},
	} {
		code, out, errOut := run(tc.args...)
		if code != tc.code || !strings.Contains(errOut, "私钥文件 "+fileOf(tc.args)) || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d (want %d)\n%s%s", tc.name, code, tc.code, out, errOut)
		}
		for _, dialed := range []string{"连接被拒绝", "登录 frps 服务端失败"} {
			if strings.Contains(errOut, dialed) {
				t.Errorf("%s reached the network: %s", tc.name, errOut)
			}
		}
	}
	// For an agent: the reason in the envelope, and no probe result.
	code, env := run.json(t, "server", "test-ssh", "--host", "127.0.0.1", "--ssh-port", closed, "--key-file", keys.notAKey)
	if code != ExitUsage || env["code"] != float64(ExitUsage) || field(t, env, "details", "scan") != nil {
		t.Errorf("exit %d: %v", code, env)
	}
	// A key that can be used, with or without a passphrase it does not need,
	// gets as far as the network.
	for _, args := range [][]string{
		{"--key-file", keys.plain},
		{"--key-file", keys.plain, "--key-pass", "not-needed"},
		{"--key-file", keys.locked, "--key-pass", keyPass},
	} {
		code, _, errOut := run(join("server", "test-ssh", target, args)...)
		if code != ExitNetwork || !strings.Contains(errOut, "连接被拒绝") {
			t.Errorf("%s: exit %d\n%s", strings.Join(args, " "), code, errOut)
		}
	}
	t.Setenv(keyPassEnv, keyPass)
	code, _, errOut := run(join("server", "test-ssh", target, []string{"--key-file", keys.locked})...)
	if code != ExitNetwork || !strings.Contains(errOut, "连接被拒绝") {
		t.Errorf("passphrase from %s: exit %d\n%s", keyPassEnv, code, errOut)
	}
	// The deploys that could not use their key stored no node.
	if code, out, _ := run("server", "list"); code != ExitOK || !strings.Contains(out, "无纳管服务端节点") {
		t.Errorf("a failed deploy left a node behind:\n%s", out)
	}
}

// fileOf is the path after the key file flag of a command line.
func fileOf(args []string) string {
	for i, a := range args {
		if (a == "--key-file" || a == "--ssh-key-file") && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// join makes one argument list out of words and lists of words.
func join(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		}
	}
	return out
}

// A node records how it logs in over SSH and what its private key is, and
// never the key or the passphrase. A key is checked before it is stored, on
// login and on update.
func TestANodeRecordsItsKeyWithoutShowingIt(t *testing.T) {
	home := t.TempDir()
	run := func(args ...string) (code int, out, errOut string) {
		var o, e strings.Builder
		oldOut, oldErr := stdout, stderr
		stdout, stderr = &o, &e
		defer func() { stdout, stderr = oldOut, oldErr }()
		code = Run(append([]string{"--home", home}, args...))
		return code, o.String(), e.String()
	}
	jsonRun := func(args ...string) (int, map[string]any) {
		code, out, _ := run(append([]string{"--json"}, args...)...)
		var env map[string]any
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("exit %d: not a JSON envelope (%v)\n%s", code, err, out)
		}
		return code, env
	}
	// What the node k1 has stored as the passphrase of its key.
	storedPass := func() string {
		st, err := store.Open(home)
		if err != nil {
			t.Fatal(err)
		}
		var pass string
		err = st.Read(func(s *store.State) error {
			for _, n := range s.Nodes {
				if n.Name == "k1" {
					pass, _ = st.Decrypt(n.SSHKeyPass)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return pass
	}

	t.Setenv(keyPassEnv, "")
	keys := newKeyFiles(t)
	dir := t.TempDir()
	envLocked, _ := makeKey(t, dir, "id_env", "pass-from-the-environment")
	other, otherPub := makeKey(t, dir, "id_other", "another-passphrase")

	// An frps dashboard for the login to talk to; it counts that it was asked.
	var asked atomic.Int32
	dashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/serverinfo" {
			http.NotFound(w, r)
			return
		}
		asked.Add(1)
		_, _ = w.Write([]byte(`{"version":"0.0.1","bindPort":7000}`))
	}))
	defer dashSrv.Close()
	_, dashPort, _ := net.SplitHostPort(strings.TrimPrefix(dashSrv.URL, "http://"))
	login := func(extra ...string) []string {
		return join("server", "login", "--host", "127.0.0.1", "--name", "k1", "--user", "admin", "--password", "secret",
			"--ssh-user", "root", "--dashboard-port", dashPort, extra)
	}

	// Nothing is stored with a key that cannot be used, and the dashboard is
	// not even asked.
	code, _, errOut := run(login("--key-file", keys.notAKey)...)
	if code != ExitUsage || !strings.Contains(errOut, "不是私钥") || asked.Load() != 0 {
		t.Errorf("login with a public key: exit %d, dashboard asked %d times\n%s", code, asked.Load(), errOut)
	}
	if code, _, errOut = run(login("--key-file", keys.locked)...); code != ExitAuth || !strings.Contains(errOut, keyPassEnv) || asked.Load() != 0 {
		t.Errorf("login with a locked key: exit %d, dashboard asked %d times\n%s", code, asked.Load(), errOut)
	}
	if code, out, _ := run("server", "list"); code != ExitOK || !strings.Contains(out, "无纳管服务端节点") {
		t.Errorf("a node was stored with a key that cannot be used (exit %d):\n%s", code, out)
	}

	// With the key and its passphrase: the node says how it logs in and what
	// the key is.
	if code, _, errOut = run(login("--key-file", keys.locked, "--key-pass", keyPass)...); code != ExitOK || asked.Load() != 1 {
		t.Fatalf("login with the key: exit %d\n%s", code, errOut)
	}
	nodeEnv := func() map[string]any {
		code, env := jsonRun("server", "get", "k1")
		if code != ExitOK {
			t.Fatalf("get: exit %d %v", code, env)
		}
		return env
	}
	if env := nodeEnv(); !isSet(t, env, "data", "hasSsh") || field(t, env, "data", "sshAuth") != "key" ||
		field(t, env, "data", "sshKeyInfo", "label") != "Ed25519" || !isSet(t, env, "data", "sshKeyInfo", "encrypted") ||
		field(t, env, "data", "sshKeyInfo", "fingerprint") != fingerprintOf(t, keys.lockedPub) {
		t.Errorf("the node as stored: %v", env)
	}
	if _, out, _ := run("server", "get", "k1"); strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, keyPass) {
		t.Errorf("the key or the passphrase is in the node record:\n%s", out)
	}
	if code, out, _ := run("server", "list"); code != ExitOK || !strings.Contains(out, "\tssh(key)") {
		t.Errorf("list: exit %d\n%s", code, out)
	}

	// A passphrase alone has to open the stored key.
	if code, _, errOut = run("server", "update", "k1", "--ssh-key-pass", "not-it"); code != ExitAuth || !strings.Contains(errOut, "打不开") {
		t.Errorf("wrong passphrase: exit %d\n%s", code, errOut)
	}
	if code, _, errOut = run("server", "update", "k1", "--key-pass", keyPass); code != ExitOK {
		t.Errorf("the passphrase it already has: exit %d\n%s", code, errOut)
	}
	// A key alone is opened with the passphrase that stays stored, so another
	// locked key does not fit; with its own passphrase it does.
	if code, _, errOut = run("server", "update", "k1", "--key-file", other); code != ExitAuth || !strings.Contains(errOut, "口令错误") {
		t.Errorf("another locked key without its passphrase: exit %d\n%s", code, errOut)
	}
	if code, _, errOut = run("server", "update", "k1", "--key-file", other, "--key-pass", "another-passphrase"); code != ExitOK {
		t.Errorf("another locked key with its passphrase: exit %d\n%s", code, errOut)
	}
	if env := nodeEnv(); field(t, env, "data", "sshKeyInfo", "fingerprint") != fingerprintOf(t, otherPub) {
		t.Errorf("the new key is not the node's: %v", env)
	}
	// A key that is not locked does not mind the passphrase that stays.
	if code, _, errOut = run("server", "update", "k1", "--key-file", keys.plain); code != ExitOK {
		t.Errorf("a plain key: exit %d\n%s", code, errOut)
	}
	if env := nodeEnv(); field(t, env, "data", "sshKeyInfo", "fingerprint") != fingerprintOf(t, keys.plainPub) {
		t.Errorf("the plain key is not the node's: %v", env)
	}
	// A key that cannot be used is not stored.
	if code, _, errOut = run("server", "update", "k1", "--key-file", keys.notAKey); code != ExitUsage {
		t.Errorf("a public key on update: exit %d\n%s", code, errOut)
	}
	if env := nodeEnv(); field(t, env, "data", "sshKeyInfo", "fingerprint") != fingerprintOf(t, keys.plainPub) {
		t.Errorf("the key that cannot be used replaced the node's: %v", env)
	}

	// A passphrase from the environment goes with a key given on the same
	// line. Without one it would replace the stored passphrase with one that
	// may not fit, so the stored one stays.
	t.Setenv(keyPassEnv, "not-the-stored-one")
	if code, _, errOut = run("server", "update", "k1", "--name", "k1"); code != ExitOK || storedPass() != "another-passphrase" {
		t.Errorf("update with %s set: exit %d, stored passphrase %q\n%s", keyPassEnv, code, storedPass(), errOut)
	}
	t.Setenv(keyPassEnv, "pass-from-the-environment")
	if code, _, errOut = run("server", "update", "k1", "--key-file", envLocked); code != ExitOK || storedPass() != "pass-from-the-environment" {
		t.Errorf("a new locked key with %s: exit %d, stored passphrase %q\n%s", keyPassEnv, code, storedPass(), errOut)
	}
	// The flag, where it is given, is what counts.
	t.Setenv(keyPassEnv, "")
	if code, _, errOut = run("server", "update", "k1", "--key-file", envLocked, "--ssh-key-pass", "pass-from-the-environment"); code != ExitOK {
		t.Errorf("exit %d\n%s", code, errOut)
	}

	// A node without a key cannot be given a passphrase alone, and says so.
	if code, _, errOut = run("server", "login", "--host", "127.0.0.2", "--name", "k2", "--skip-verify", "--user", "admin", "--password", "x"); code != ExitOK {
		t.Fatalf("second node: exit %d\n%s", code, errOut)
	}
	if code, _, errOut = run("server", "update", "k2", "--key-pass", "x"); code != ExitUsage || !strings.Contains(errOut, "还没有保存私钥") {
		t.Errorf("passphrase without a key: exit %d\n%s", code, errOut)
	}
	if code, env := jsonRun("server", "update", "k2", "--ssh-password", "pw", "--ssh-user", "root"); code != ExitOK || field(t, env, "data", "sshAuth") != "password" {
		t.Errorf("password login: exit %d %v", code, env)
	}
	if code, env := jsonRun("server", "update", "k1", "--ssh-password", "pw"); code != ExitOK || field(t, env, "data", "sshAuth") != "key+password" {
		t.Errorf("key and password: exit %d %v", code, env)
	}
}

package web

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"

	"frpdeck/internal/app"
	"frpdeck/internal/store"
)

const keyPass = "a-passphrase-for-tests"

// makeKey makes a throwaway private key in the format ssh-keygen writes: plain,
// or locked with passphrase where that is not empty. It returns the key's text
// and its public key line.
func makeKey(t *testing.T, passphrase string) (key, pub string) {
	t.Helper()
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "web-test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "web-test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func fingerprintOf(t *testing.T, pub string) string {
	t.Helper()
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(parsed)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// answer is what an API call came back with.
type answer struct {
	Status  int
	Body    string
	OK      bool
	Code    string
	Error   string
	Data    map[string]any
	Details struct {
		Info map[string]any `json:"info"`
	} `json:"details"`
}

func (a answer) has(text string) bool { return strings.Contains(a.Body, text) }

// keyAPI is a frpdeck API called the way a form or an agent does, with the
// local token. It also returns the data directory, to look at what is on disk.
func keyAPI(t *testing.T) (call func(method, path, body string) answer, dir string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(app.New(st))
	call = func(method, path, body string) answer {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		srv.ServeHTTP(rec, req)
		var a answer
		a.Status, a.Body = rec.Code, rec.Body.String()
		_ = json.Unmarshal(rec.Body.Bytes(), &a)
		return a
	}
	return call, st.Dir()
}

// dashBoard is an frps dashboard for a login to talk to; it counts that it was asked.
type dashBoard struct {
	port string
	asks atomic.Int32
}

func newDashboard(t *testing.T) *dashBoard {
	t.Helper()
	d := &dashBoard{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/serverinfo" {
			http.NotFound(w, r)
			return
		}
		d.asks.Add(1)
		_, _ = w.Write([]byte(`{"version":"0.0.1","bindPort":7000}`))
	}))
	t.Cleanup(srv.Close)
	_, d.port, _ = net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	return d
}

// The forms that take a private key ask the API what the key is. A key that
// cannot be used as it was given is the request's own fault: 400, with the
// reason in a word and what is known about the key. The key itself is never in
// the answer.
func TestKeyInfoSaysWhatAKeyIsAndWhyOneCannotBeUsed(t *testing.T) {
	call, _ := keyAPI(t)
	key, pub := makeKey(t, "")
	locked, lockedPub := makeKey(t, keyPass)

	// Not without a login.
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	NewServer(app.New(st)).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/ssh/key-info",
		bytes.NewBufferString(`{"key":"-----BEGIN OPENSSH PRIVATE KEY-----"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without a login: %d %s", rec.Code, rec.Body.String())
	}

	a := call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":`+quote(key)+`}`)
	if a.Status != http.StatusOK || !a.OK || a.Data["label"] != "Ed25519" || a.Data["formatLabel"] != "OpenSSH" ||
		a.Data["publicKey"] != pub || a.Data["fingerprint"] != fingerprintOf(t, pub) || a.Data["encrypted"] != false {
		t.Errorf("a key that can be used: %d %s", a.Status, a.Body)
	}
	if a.has("PRIVATE KEY") {
		t.Errorf("the key is in the answer: %s", a.Body)
	}

	a = call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":`+quote(locked)+`}`)
	if a.Status != http.StatusBadRequest || a.OK || a.Code != "key_passphrase_required" || !strings.Contains(a.Error, "已加密") ||
		a.Details.Info["fingerprint"] != fingerprintOf(t, lockedPub) || a.Details.Info["label"] != "Ed25519" {
		t.Errorf("a locked key without its passphrase: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":`+quote(locked)+`,"passphrase":"not-it"}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_passphrase_wrong" || !strings.Contains(a.Error, "口令错误") {
		t.Errorf("a locked key with a wrong passphrase: %d %s", a.Status, a.Body)
	}
	if a.has(keyPass) || a.has("PRIVATE KEY") {
		t.Errorf("the passphrase or the key is in the answer: %s", a.Body)
	}
	a = call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":`+quote(locked)+`,"passphrase":`+quote(keyPass)+`}`)
	if a.Status != http.StatusOK || a.Data["encrypted"] != true || a.Data["publicKey"] != lockedPub {
		t.Errorf("a locked key with its passphrase: %d %s", a.Status, a.Body)
	}
	// A public key handed over as the .pem is the common mistake.
	a = call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":`+quote(pub)+`}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" || !strings.Contains(a.Error, "不是私钥") {
		t.Errorf("a public key: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPost, "/api/v1/ssh/key-info", `{"key":"just some notes"}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" || a.has("just some notes") {
		t.Errorf("no key at all: %d %s", a.Status, a.Body)
	}
}

// A connection test or a deploy with a private key that cannot be used answers
// 400 with the reason, before anything is dialed.
func TestAnUnusableKeyIsTheRequestsFaultNotTheTargets(t *testing.T) {
	call, _ := keyAPI(t)
	key, pub := makeKey(t, "")
	locked, _ := makeKey(t, keyPass)
	target := `"host":"127.0.0.1","sshPort":` + freePort()

	a := call(http.MethodPost, "/api/v1/deploy/test-ssh", `{`+target+`,"sshKey":`+quote(pub)+`}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" {
		t.Errorf("test-ssh with a public key: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPost, "/api/v1/deploy/test-ssh", `{`+target+`,"sshKey":`+quote(locked)+`}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_passphrase_required" {
		t.Errorf("test-ssh with a locked key: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPost, "/api/v1/deploy/server", `{`+target+`,"sshKey":`+quote(pub)+`,"async":false}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" || a.has("PRIVATE KEY") {
		t.Errorf("deploy with a public key: %d %s", a.Status, a.Body)
	}
	// A key that can be used gets as far as the target: the closed port is
	// what reports, as before.
	a = call(http.MethodPost, "/api/v1/deploy/test-ssh", `{`+target+`,"sshKey":`+quote(key)+`}`)
	if a.Status != http.StatusBadGateway || !strings.Contains(a.Error, "连接被拒绝") {
		t.Errorf("test-ssh with a key that can be used: %d %s", a.Status, a.Body)
	}
}

// A node keeps the private key it was given, encrypted, and says what it is:
// never the key, in any answer or in the file on disk. A key that cannot be
// used is not stored, on login or on update.
func TestANodeKeepsItsPrivateKeyWithoutShowingIt(t *testing.T) {
	call, dir := keyAPI(t)
	key, pub := makeKey(t, "")
	locked, lockedPub := makeKey(t, keyPass)
	other, otherPub := makeKey(t, "another-passphrase")
	dash := newDashboard(t)
	login := func(extra string) answer {
		return call(http.MethodPost, "/api/v1/nodes/login",
			`{"host":"127.0.0.1","name":"k1","dashboardUser":"admin","dashboardPassword":"x","sshUser":"root","dashboardPort":`+dash.port+extra+`}`)
	}

	// A key that cannot be used is not stored, and the dashboard is not asked.
	a := login(`,"sshKey":` + quote(pub))
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" || dash.asks.Load() != 0 {
		t.Errorf("login with a public key: %d %s (dashboard asked %d times)", a.Status, a.Body, dash.asks.Load())
	}
	a = login(`,"sshKey":` + quote(locked))
	if a.Status != http.StatusBadRequest || a.Code != "key_passphrase_required" || dash.asks.Load() != 0 {
		t.Errorf("login with a locked key: %d %s (dashboard asked %d times)", a.Status, a.Body, dash.asks.Load())
	}
	if a = call(http.MethodGet, "/api/v1/nodes", ""); strings.Contains(a.Body, `"id"`) {
		t.Errorf("a node was stored with a key that cannot be used: %s", a.Body)
	}

	a = login(`,"sshKey":` + quote(locked) + `,"sshKeyPass":` + quote(keyPass))
	if a.Status != http.StatusOK || dash.asks.Load() != 1 || a.has("PRIVATE KEY") || a.has(keyPass) {
		t.Fatalf("login with the key: %d %s", a.Status, a.Body)
	}
	node := a.Data["node"].(map[string]any)
	id, _ := node["id"].(string)
	ki, _ := node["sshKeyInfo"].(map[string]any)
	if id == "" || node["sshAuth"] != "key" || node["hasSsh"] != true || node["sshKey"] != nil ||
		ki["label"] != "Ed25519" || ki["encrypted"] != true || ki["fingerprint"] != fingerprintOf(t, lockedPub) {
		t.Errorf("the node as answered: %s", a.Body)
	}
	for _, path := range []string{"/api/v1/nodes", "/api/v1/nodes/" + id} {
		if a = call(http.MethodGet, path, ""); a.Status != http.StatusOK || a.has("PRIVATE KEY") || a.has(keyPass) || !a.has(`"sshAuth":"key"`) {
			t.Errorf("GET %s: %d %s", path, a.Status, a.Body)
		}
	}
	onDisk, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(onDisk, []byte("PRIVATE KEY")) || bytes.Contains(onDisk, []byte(keyPass)) {
		t.Errorf("the key or the passphrase is in the file on disk")
	}

	// The passphrase has to open the stored key, and a new key is checked
	// before it replaces the old one.
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshKeyPass":"not-it"}`)
	if a.Status != http.StatusBadRequest || !strings.Contains(a.Error, "打不开") {
		t.Errorf("a wrong passphrase: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshKey":`+quote(pub)+`}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_unusable" {
		t.Errorf("a public key on update: %d %s", a.Status, a.Body)
	}
	// Another locked key does not open with the passphrase that stays stored.
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshKey":`+quote(other)+`}`)
	if a.Status != http.StatusBadRequest || a.Code != "key_passphrase_wrong" {
		t.Errorf("another locked key without its passphrase: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshKey":`+quote(other)+`,"sshKeyPass":"another-passphrase"}`)
	if a.Status != http.StatusOK || a.Data["sshAuth"] != "key" || a.Data["sshKeyInfo"].(map[string]any)["fingerprint"] != fingerprintOf(t, otherPub) {
		t.Errorf("another locked key with its passphrase: %d %s", a.Status, a.Body)
	}
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshKey":`+quote(key)+`}`)
	if a.Status != http.StatusOK || a.Data["sshKeyInfo"].(map[string]any)["encrypted"] != false {
		t.Errorf("a key that is not locked: %d %s", a.Status, a.Body)
	}
	// With a password as well, the record says both are there.
	a = call(http.MethodPut, "/api/v1/nodes/"+id, `{"sshPassword":"pw"}`)
	if a.Status != http.StatusOK || a.Data["sshAuth"] != "key+password" {
		t.Errorf("key and password: %d %s", a.Status, a.Body)
	}
}

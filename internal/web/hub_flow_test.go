package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"frpdeck/internal/app"
	"frpdeck/internal/hub"
	"frpdeck/internal/store"
)

type stubHubOps struct {
	cfg     string
	logs    string
	actions []string
}

func (o *stubHubOps) ServiceAction(ctx context.Context, action string) (string, error) {
	o.actions = append(o.actions, action)
	return "active", nil
}
func (o *stubHubOps) ReadLogs(ctx context.Context, lines int) (string, error) { return o.logs, nil }
func (o *stubHubOps) ReadConfig(ctx context.Context) (string, error)          { return o.cfg, nil }
func (o *stubHubOps) WriteConfig(ctx context.Context, content string, restart bool) error {
	o.cfg = content
	return nil
}
func (o *stubHubOps) ProbePort(ctx context.Context, port int) (bool, error) { return true, nil }

func startTestRemoteHub(t *testing.T, registerKey string) (*httptest.Server, *stubHubOps) {
	t.Helper()
	dashMux := http.NewServeMux()
	dashMux.HandleFunc("/api/serverinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": "0.72.1", "bindPort": 7000, "clientCounts": 2, "curConns": 2,
		})
	})
	dashMux.HandleFunc("/api/clients", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"key": "alice.c1", "user": "alice", "online": true},
			{"key": "bob.c2", "user": "bob", "online": true},
		})
	})
	dashMux.HandleFunc("/api/proxy/tcp", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proxies": []map[string]any{
				{"name": "alice.ssh", "type": "tcp", "user": "alice", "status": "online", "conf": map[string]any{"remotePort": 20001}},
				{"name": "bob.web", "type": "tcp", "user": "bob", "status": "online", "conf": map[string]any{"remotePort": 20002}},
			},
		})
	})
	dashMux.HandleFunc("/api/proxy/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": []any{}})
	})
	dashSrv := httptest.NewServer(dashMux)
	t.Cleanup(dashSrv.Close)
	_, portStr, _ := net.SplitHostPort(dashSrv.Listener.Addr().String())
	dashPort, _ := strconv.Atoi(portStr)

	dir := t.TempDir()
	hs, err := hub.OpenStore(dir, registerKey)
	if err != nil {
		t.Fatal(err)
	}
	ops := &stubHubOps{cfg: "bindPort = 7000\n", logs: "frps started ok\n"}
	hSrv := hub.NewServer(hub.Config{
		DataDir:        dir,
		FrpsDashAddr:   "127.0.0.1",
		FrpsDashPort:   dashPort,
		FrpsBindPort:   7000,
		FrpsToken:      "shared-frps-token",
		FrpsConfigPath: filepath.Join(dir, "frps.toml"),
		FrpsVersion:    "0.72.1",
	}, filepath.Join(dir, "hub.json"), hs)
	hSrv.SetOps(ops)

	cert, _, err := hub.EnsureTLSCert(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(hSrv)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, ops
}

func newTestClientWeb(t *testing.T) (*Server, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(app.New(st)), tok
}

func callAuthedJSON(t *testing.T, srv *Server, tok, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, path, r)
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func TestMultiComputerHubRegisterLoginRBACAndFrpcConfig(t *testing.T) {
	const initKey = "fdk_e2e_reusable_key_999"
	hubTS, _ := startTestRemoteHub(t, initKey)

	// ---- Computer A: registers first account -> admin ----
	compA, tokA := newTestClientWeb(t)
	rec := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/hub/register", `{
		"hubUrl": "`+hubTS.URL+`",
		"name": "prod-vps",
		"registerKey": "`+initKey+`",
		"username": "alice",
		"password": "alice-password"
	}`)
	if rec.Code != 200 {
		t.Fatalf("Computer A register failed: %d %s", rec.Code, rec.Body.String())
	}
	var regA struct {
		OK   bool `json:"ok"`
		Data struct {
			Node app.NodeView   `json:"node"`
			User hub.PublicUser `json:"user"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &regA)
	if regA.Data.User.Role != "admin" || !regA.Data.Node.HubLoggedIn || regA.Data.Node.HubRole != "admin" {
		t.Fatalf("expected alice admin node, got %+v", regA.Data)
	}
	nodeA := regA.Data.Node.ID

	// Computer A admin sees all tunnels and can manage frps without SSH.
	ovRec := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/overview", "")
	if ovRec.Code != 200 || !strings.Contains(ovRec.Body.String(), "alice.ssh") || !strings.Contains(ovRec.Body.String(), "bob.web") {
		t.Fatalf("admin overview mismatch: %d %s", ovRec.Code, ovRec.Body.String())
	}
	if r := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/logs", ""); r.Code != 200 || !strings.Contains(r.Body.String(), "frps started ok") {
		t.Fatalf("admin logs failed: %d %s", r.Code, r.Body.String())
	}
	if r := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/nodes/"+nodeA+"/service/restart", ""); r.Code != 200 {
		t.Fatalf("admin restart failed: %d %s", r.Code, r.Body.String())
	}
	// Uninstall via non-SSH service action MUST be rejected!
	if r := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/nodes/"+nodeA+"/service/uninstall", ""); r.Code == 200 {
		t.Fatalf("Hub node uninstall without SSH must be rejected! got %s", r.Body.String())
	}
	// Computer A creates a local FRPC client -> frpc.toml automatically embeds user + metadatas.token!
	cliRecA := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/clients", `{
		"name": "pc-a",
		"nodeId": "`+nodeA+`",
		"proxies": [{"name": "ssh", "type": "tcp", "localPort": 22, "remotePort": 20022}]
	}`)
	if cliRecA.Code != 200 {
		t.Fatalf("create client A failed: %d %s", cliRecA.Code, cliRecA.Body.String())
	}
	var cliA struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(cliRecA.Body.Bytes(), &cliA)
	tomlRecA := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/clients/"+cliA.Data.ID+"/toml", "")
	var tomlEnv struct {
		Data struct {
			TOML string `json:"toml"`
		} `json:"data"`
	}
	_ = json.Unmarshal(tomlRecA.Body.Bytes(), &tomlEnv)
	if tomlRecA.Code != 200 || !strings.Contains(tomlEnv.Data.TOML, `user = "alice"`) || !strings.Contains(tomlEnv.Data.TOML, `metadatas.token = "`) {
		t.Fatalf("client A toml missing per-user Hub auth:\n%s", tomlEnv.Data.TOML)
	}

	// ---- Computer B (brand new machine): registers second account using SAME Key -> user ----
	compB, tokB := newTestClientWeb(t)
	recB := callAuthedJSON(t, compB, tokB, http.MethodPost, "/api/v1/hub/register", `{
		"hubUrl": "`+hubTS.URL+`",
		"registerKey": "`+initKey+`",
		"username": "bob",
		"password": "bob-password"
	}`)
	if recB.Code != 200 {
		t.Fatalf("Computer B register failed: %d %s", recB.Code, recB.Body.String())
	}
	var regB struct {
		Data struct {
			Node app.NodeView   `json:"node"`
			User hub.PublicUser `json:"user"`
		} `json:"data"`
	}
	_ = json.Unmarshal(recB.Body.Bytes(), &regB)
	if regB.Data.User.Role != "user" {
		t.Fatalf("expected bob role=user, got %q", regB.Data.User.Role)
	}
	nodeB := regB.Data.Node.ID

	// Computer B sees ONLY bob.web, NOT alice.ssh.
	ovRecB := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/overview", "")
	if ovRecB.Code != 200 || !strings.Contains(ovRecB.Body.String(), "bob.web") || strings.Contains(ovRecB.Body.String(), "alice.ssh") {
		t.Fatalf("user overview leaked or missing data: %d %s", ovRecB.Code, ovRecB.Body.String())
	}
	// Computer B is blocked from admin routes.
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/hub/register-key", ""); r.Code == 200 {
		t.Fatalf("standard user must not view register-key: %s", r.Body.String())
	}
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/hub/users", ""); r.Code == 200 {
		t.Fatalf("standard user must not list users: %s", r.Body.String())
	}
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/logs", ""); r.Code == 200 {
		t.Fatalf("standard user must not read frps logs: %s", r.Body.String())
	}

	// ---- Computer C (brand new machine): logs in as alice with username/password ONLY ----
	compC, tokC := newTestClientWeb(t)
	recC := callAuthedJSON(t, compC, tokC, http.MethodPost, "/api/v1/hub/login", `{
		"hubUrl": "`+hubTS.URL+`",
		"username": "alice",
		"password": "alice-password"
	}`)
	if recC.Code != 200 {
		t.Fatalf("Computer C login failed: %d %s", recC.Code, recC.Body.String())
	}
	var loginC struct {
		Data struct {
			Node app.NodeView `json:"node"`
		} `json:"data"`
	}
	_ = json.Unmarshal(recC.Body.Bytes(), &loginC)
	nodeC := loginC.Data.Node.ID

	// Computer C lists users and disables bob.
	usersRec := callAuthedJSON(t, compC, tokC, http.MethodGet, "/api/v1/nodes/"+nodeC+"/hub/users", "")
	if usersRec.Code != 200 || !strings.Contains(usersRec.Body.String(), `"bob"`) {
		t.Fatalf("list users failed: %d %s", usersRec.Code, usersRec.Body.String())
	}
	disRec := callAuthedJSON(t, compC, tokC, http.MethodPut, "/api/v1/nodes/"+nodeC+"/hub/users/"+regB.Data.User.ID, `{"disabled":true}`)
	if disRec.Code != 200 {
		t.Fatalf("disable bob failed: %d %s", disRec.Code, disRec.Body.String())
	}

	// Computer B's bob session is immediately rejected!
	syncB := callAuthedJSON(t, compB, tokB, http.MethodPost, "/api/v1/nodes/"+nodeB+"/hub/sync", "")
	if syncB.Code == 200 {
		t.Fatalf("disabled bob should not sync: %s", syncB.Body.String())
	}

	// Computer C attempts SSH uninstall without SSH credentials -> rejected!
	unRec := callAuthedJSON(t, compC, tokC, http.MethodPost, "/api/v1/deploy/uninstall", `{"host":"127.0.0.1","async":false}`)
	if unRec.Code == 200 {
		t.Fatalf("uninstall without SSH password/key must fail: %s", unRec.Body.String())
	}
}

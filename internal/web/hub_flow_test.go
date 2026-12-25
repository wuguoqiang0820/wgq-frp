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

func startTestRemoteHub(t *testing.T) (*httptest.Server, *hub.HubStore, *stubHubOps) {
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
	hs, err := hub.OpenStore(dir)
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
	return ts, hs, ops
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

func TestMultiComputerHubLoginRBACAndFrpcConfig(t *testing.T) {
	hubTS, hs, _ := startTestRemoteHub(t)

	// Accounts created via SSH (`frpdeck hub register`): admin alice + standard user bob.
	aliceU, _, err := hs.CreateUser("alice", "alice-password", hub.RoleAdmin)
	if err != nil || aliceU.Role != hub.RoleAdmin {
		t.Fatalf("create admin alice: %+v err=%v", aliceU, err)
	}
	bobU, _, err := hs.CreateUser("bob", "bob-password", hub.RoleUser)
	if err != nil || bobU.Role != hub.RoleUser {
		t.Fatalf("create user bob: %+v err=%v", bobU, err)
	}

	// ---- Computer A: logs in as admin alice (no SSH needed!) ----
	compA, tokA := newTestClientWeb(t)
	rec := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/hub/login", `{
		"hubUrl": "`+hubTS.URL+`",
		"name": "prod-vps",
		"username": "alice",
		"password": "alice-password"
	}`)
	if rec.Code != 200 {
		t.Fatalf("Computer A login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginA struct {
		OK   bool `json:"ok"`
		Data struct {
			Node app.NodeView   `json:"node"`
			User hub.PublicUser `json:"user"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginA)
	if loginA.Data.User.Role != "admin" || !loginA.Data.Node.HubLoggedIn || loginA.Data.Node.HubRole != "admin" {
		t.Fatalf("expected alice admin node, got %+v", loginA.Data)
	}
	nodeA := loginA.Data.Node.ID

	// Computer A admin sees all tunnels and can configure/operate frps without SSH.
	ovRec := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/overview", "")
	if ovRec.Code != 200 || !strings.Contains(ovRec.Body.String(), "alice.ssh") || !strings.Contains(ovRec.Body.String(), "bob.web") {
		t.Fatalf("admin overview mismatch: %d %s", ovRec.Code, ovRec.Body.String())
	}
	if r := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/logs", ""); r.Code != 200 || !strings.Contains(r.Body.String(), "frps started ok") {
		t.Fatalf("admin logs failed: %d %s", r.Code, r.Body.String())
	}
	if r := callAuthedJSON(t, compA, tokA, http.MethodPut, "/api/v1/nodes/"+nodeA+"/config", `{"content":"bindPort = 7000\n","restart":true}`); r.Code != 200 {
		t.Fatalf("admin config update failed: %d %s", r.Code, r.Body.String())
	}
	if r := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/nodes/"+nodeA+"/service/restart", ""); r.Code != 200 {
		t.Fatalf("admin restart failed: %d %s", r.Code, r.Body.String())
	}
	// Uninstall via non-SSH service action MUST be rejected!
	if r := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/nodes/"+nodeA+"/service/uninstall", ""); r.Code == 200 {
		t.Fatalf("Hub node uninstall without SSH must be rejected! got %s", r.Body.String())
	}
	// Register-key route must no longer exist.
	if r := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/hub/register-key", ""); r.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for removed register-key route, got %d", r.Code)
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

	// ---- Computer B (brand new machine): logs in as standard user bob ----
	compB, tokB := newTestClientWeb(t)
	recB := callAuthedJSON(t, compB, tokB, http.MethodPost, "/api/v1/hub/login", `{
		"hubUrl": "`+hubTS.URL+`",
		"username": "bob",
		"password": "bob-password"
	}`)
	if recB.Code != 200 {
		t.Fatalf("Computer B login failed: %d %s", recB.Code, recB.Body.String())
	}
	var loginB struct {
		Data struct {
			Node app.NodeView   `json:"node"`
			User hub.PublicUser `json:"user"`
		} `json:"data"`
	}
	_ = json.Unmarshal(recB.Body.Bytes(), &loginB)
	if loginB.Data.User.Role != "user" {
		t.Fatalf("expected bob role=user, got %q", loginB.Data.User.Role)
	}
	nodeB := loginB.Data.Node.ID

	// Computer B sees ONLY bob.web, NOT alice.ssh.
	ovRecB := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/overview", "")
	if ovRecB.Code != 200 || !strings.Contains(ovRecB.Body.String(), "bob.web") || strings.Contains(ovRecB.Body.String(), "alice.ssh") {
		t.Fatalf("user overview leaked or missing data: %d %s", ovRecB.Code, ovRecB.Body.String())
	}
	// Computer B (standard user) is blocked from configuring server or managing accounts.
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/config", ""); r.Code == 200 {
		t.Fatalf("standard user must not read server config: %s", r.Body.String())
	}
	if r := callAuthedJSON(t, compB, tokB, http.MethodPut, "/api/v1/nodes/"+nodeB+"/config", `{"content":"bindPort = 7000\n"}`); r.Code == 200 {
		t.Fatalf("standard user must not modify server config: %s", r.Body.String())
	}
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/hub/users", ""); r.Code == 200 {
		t.Fatalf("standard user must not list users: %s", r.Body.String())
	}
	if r := callAuthedJSON(t, compB, tokB, http.MethodGet, "/api/v1/nodes/"+nodeB+"/logs", ""); r.Code == 200 {
		t.Fatalf("standard user must not read frps logs: %s", r.Body.String())
	}

	// ---- Computer A (admin) lists users and disables bob -> Computer B immediately blocked ----
	usersRec := callAuthedJSON(t, compA, tokA, http.MethodGet, "/api/v1/nodes/"+nodeA+"/hub/users", "")
	if usersRec.Code != 200 || !strings.Contains(usersRec.Body.String(), `"bob"`) {
		t.Fatalf("list users failed: %d %s", usersRec.Code, usersRec.Body.String())
	}
	disRec := callAuthedJSON(t, compA, tokA, http.MethodPut, "/api/v1/nodes/"+nodeA+"/hub/users/"+bobU.ID, `{"disabled":true}`)
	if disRec.Code != 200 {
		t.Fatalf("disable bob failed: %d %s", disRec.Code, disRec.Body.String())
	}
	if syncB := callAuthedJSON(t, compB, tokB, http.MethodPost, "/api/v1/nodes/"+nodeB+"/hub/sync", ""); syncB.Code == 200 {
		t.Fatalf("disabled bob should not sync: %s", syncB.Body.String())
	}

	// Attempting SSH uninstall without SSH credentials -> rejected!
	if unRec := callAuthedJSON(t, compA, tokA, http.MethodPost, "/api/v1/deploy/uninstall", `{"host":"127.0.0.1","async":false}`); unRec.Code == 200 {
		t.Fatalf("uninstall without SSH password/key must fail: %s", unRec.Body.String())
	}
}

func TestBackupAPIsListDetailDelete(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	encToml, _ := st.Encrypt("bindPort = 17000\n# kept\n")
	encKey, _ := st.Encrypt("SUPER_SECRET_MASTER_KEY")
	encTLSKey, _ := st.Encrypt("SUPER_SECRET_TLS_KEY")
	encTLSCert, _ := st.Encrypt("CERT_PEM")
	encHubState, _ := st.Encrypt(`{"users":[{"username":"alice"}]}`)
	if err := st.Update(func(s *store.State) error {
		s.Backups = append(s.Backups, &store.ServerBackup{
			ID:           "bak_demo1",
			Name:         "prod-snap",
			SourceHost:   "10.0.0.9",
			ServiceName:  "frps",
			InstallDir:   "/opt/frpdeck-frps",
			BindPort:     17000,
			HubEnabled:   true,
			HubPort:      17500,
			UserCount:    1,
			FrpsTOML:     encToml,
			HubState:     encHubState,
			HubMasterKey: encKey,
			HubTLSCert:   encTLSCert,
			HubTLSKey:    encTLSKey,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(app.New(st))

	listRec := callAuthedJSON(t, srv, tok, http.MethodGet, "/api/v1/backups", "")
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), `"bak_demo1"`) || strings.Contains(listRec.Body.String(), "SUPER_SECRET") {
		t.Fatalf("unexpected backups list: %d %s", listRec.Code, listRec.Body.String())
	}

	detRec := callAuthedJSON(t, srv, tok, http.MethodGet, "/api/v1/backups/bak_demo1", "")
	if detRec.Code != 200 || !strings.Contains(detRec.Body.String(), "bindPort = 17000") || strings.Contains(detRec.Body.String(), "SUPER_SECRET") {
		t.Fatalf("unexpected backup detail: %d %s", detRec.Code, detRec.Body.String())
	}

	// Export portable JSON backup -> import on a brand-new client with a different master key!
	expRec := callAuthedJSON(t, srv, tok, http.MethodGet, "/api/v1/backups/bak_demo1/export", "")
	if expRec.Code != 200 || !strings.Contains(expRec.Body.String(), `"format": "frpdeck-server-backup"`) {
		t.Fatalf("export backup failed: %d %s", expRec.Code, expRec.Body.String())
	}

	srv2, tok2 := newTestClientWeb(t)
	impPayload, _ := json.Marshal(map[string]string{"content": expRec.Body.String(), "filename": "prod.json"})
	impRec := callAuthedJSON(t, srv2, tok2, http.MethodPost, "/api/v1/backups/import", string(impPayload))
	if impRec.Code != 200 || !strings.Contains(impRec.Body.String(), `"hasHubState":true`) || !strings.Contains(impRec.Body.String(), `"hasTlsCert":true`) {
		t.Fatalf("import exported backup failed: %d %s", impRec.Code, impRec.Body.String())
	}

	// Import a standalone frps.toml file (including inline allowPorts).
	tomlPayload, _ := json.Marshal(map[string]string{
		"filename": "frps.toml",
		"content":  "bindAddr = \"0.0.0.0\"\nbindPort = 7000\nallowPorts = [{ single = 18080 }, { single = 18081 }]\nauth.token = \"old-tok\"\n",
	})
	impTomlRec := callAuthedJSON(t, srv2, tok2, http.MethodPost, "/api/v1/backups/import", string(tomlPayload))
	if impTomlRec.Code != 200 || !strings.Contains(impTomlRec.Body.String(), `"allowPorts":"18080,18081"`) {
		t.Fatalf("import plain frps.toml failed: %d %s", impTomlRec.Code, impTomlRec.Body.String())
	}

	delRec := callAuthedJSON(t, srv, tok, http.MethodDelete, "/api/v1/backups/bak_demo1", "")
	if delRec.Code != 200 || !strings.Contains(delRec.Body.String(), `"deleted":true`) {
		t.Fatalf("delete backup failed: %d %s", delRec.Code, delRec.Body.String())
	}

	goneRec := callAuthedJSON(t, srv, tok, http.MethodGet, "/api/v1/backups/bak_demo1", "")
	if goneRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after deleting backup, got %d %s", goneRec.Code, goneRec.Body.String())
	}
}

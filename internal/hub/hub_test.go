package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeOps struct {
	mu      sync.Mutex
	logs    string
	cfg     string
	actions []string
}

func (f *fakeOps) ServiceAction(ctx context.Context, action string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if action != "status" && action != "start" && action != "stop" && action != "restart" {
		return "", ErrInvalidRequest
	}
	f.actions = append(f.actions, action)
	return "active:" + action, nil
}

func (f *fakeOps) ReadLogs(ctx context.Context, lines int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logs, nil
}

func (f *fakeOps) ReadConfig(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg, nil
}

func (f *fakeOps) WriteConfig(ctx context.Context, content string, restart bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg = content
	if restart {
		f.actions = append(f.actions, "restart")
	}
	return nil
}

func (f *fakeOps) ProbePort(ctx context.Context, port int) (bool, error) {
	return true, nil
}

func startFakeDashboard(t *testing.T) (*httptest.Server, int) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/serverinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":         "0.72.1",
			"bindPort":        7000,
			"totalTrafficIn":  300,
			"totalTrafficOut": 600,
			"curConns":        3,
			"clientCounts":    2,
			"proxyTypeCount":  map[string]int{"tcp": 2},
		})
	})
	mux.HandleFunc("/api/clients", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"key": "alice.c1", "user": "alice", "clientID": "c1", "online": true},
			{"key": "bob.c2", "user": "bob", "clientID": "c2", "online": true},
		})
	})
	mux.HandleFunc("/api/proxy/tcp", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proxies": []map[string]any{
				{
					"name":            "alice.ssh",
					"type":            "tcp",
					"user":            "alice",
					"status":          "online",
					"curConns":        1,
					"todayTrafficIn":  100,
					"todayTrafficOut": 200,
					"conf":            map[string]any{"remotePort": 20001},
				},
				{
					"name":            "bob.web",
					"type":            "tcp",
					"user":            "bob",
					"status":          "online",
					"curConns":        2,
					"todayTrafficIn":  200,
					"todayTrafficOut": 400,
					"conf":            map[string]any{"remotePort": 20002},
				},
			},
		})
	})
	mux.HandleFunc("/api/proxy/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": []any{}})
	})
	mux.HandleFunc("/api/proxies", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return srv, port
}

func setupTestHub(t *testing.T) (*Server, *HubStore, *httptest.Server, *fakeOps) {
	t.Helper()
	_, dashPort := startFakeDashboard(t)
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	cfg := Config{
		DataDir:        dir,
		FrpsDashAddr:   "127.0.0.1",
		FrpsDashPort:   dashPort,
		FrpsBindPort:   7000,
		FrpsToken:      "frps-shared-tok",
		FrpsConfigPath: filepath.Join(dir, "frps.toml"),
		FrpsVersion:    "0.72.1",
	}
	ops := &fakeOps{logs: "line1\nline2\n", cfg: "bindPort = 7000\n"}
	srv := NewServer(cfg, filepath.Join(dir, "hub.json"), st)
	srv.SetOps(ops)

	cert, _, err := EnsureTLSCert(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), "127.0.0.1")
	if err != nil {
		t.Fatalf("EnsureTLSCert: %v", err)
	}
	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return srv, st, ts, ops
}

func TestSSHCreatedUsersLoginRBACAndPlugin(t *testing.T) {
	srv, st, ts, ops := setupTestHub(t)
	ctx := context.Background()

	// 1. Uninitialized health check + TOFU fingerprint capture.
	pubClient := NewClient(ClientOptions{BaseURL: ts.URL})
	h, err := pubClient.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !h.OK || h.Initialized {
		t.Fatalf("unexpected health: %+v", h)
	}
	fp := pubClient.SeenFingerprint()
	if !strings.HasPrefix(fp, "sha256:") {
		t.Fatalf("expected sha256 fingerprint, got %q", fp)
	}

	// Wrong pinned fingerprint must be rejected (MITM guard).
	badPin := NewClient(ClientOptions{BaseURL: ts.URL, CertFingerprint: "sha256:" + strings.Repeat("0", 64)})
	if _, err := badPin.Health(ctx); err == nil {
		t.Fatal("expected CertMismatchError for wrong fingerprint")
	} else {
		var cm *CertMismatchError
		if !errors.As(err, &cm) {
			t.Fatalf("expected CertMismatchError, got %T: %v", err, err)
		}
	}

	// 2. Public HTTP registration endpoint must NOT exist (accounts are SSH-only).
	rawClient := ts.Client()
	resp, err := rawClient.Post(ts.URL+"/hub/api/v1/auth/register", "application/json", strings.NewReader(`{"username":"eve","password":"secret123"}`))
	if err != nil {
		t.Fatalf("POST /auth/register: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for removed public register endpoint, got %d", resp.StatusCode)
	}

	// 3. First account created locally (via SSH `frpdeck hub register`) becomes admin.
	aliceU, _, err := st.CreateUser("alice", "alicepass", "")
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	if aliceU.Role != RoleAdmin {
		t.Fatalf("first user must be admin, got %q", aliceU.Role)
	}

	pinned := NewClient(ClientOptions{BaseURL: ts.URL, CertFingerprint: fp})
	if h2, err := pinned.Health(ctx); err != nil || !h2.Initialized {
		t.Fatalf("expected initialized=true, got %+v, err=%v", h2, err)
	}

	aliceAuth, err := pinned.Login(ctx, "alice", "alicepass")
	if err != nil {
		t.Fatalf("Login alice: %v", err)
	}
	if aliceAuth.Connection.FrpcUser != "alice" || aliceAuth.Connection.FrpcToken == "" || aliceAuth.Connection.FrpsToken != "frps-shared-tok" {
		t.Fatalf("unexpected connection profile: %+v", aliceAuth.Connection)
	}

	// 4. Subsequent account created via SSH defaults to standard user.
	bobU, _, err := st.CreateUser("bob", "bobpass", "")
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	if bobU.Role != RoleUser {
		t.Fatalf("second user must be user, got %q", bobU.Role)
	}
	bobAuth, err := pinned.Login(ctx, "bob", "bobpass")
	if err != nil {
		t.Fatalf("Login bob: %v", err)
	}

	aliceClient := NewClient(ClientOptions{BaseURL: ts.URL, CertFingerprint: fp, Token: aliceAuth.Token})
	bobClient := NewClient(ClientOptions{BaseURL: ts.URL, CertFingerprint: fp, Token: bobAuth.Token})

	// 5. Overview: admin sees all; standard user sees only own tunnels & masked usedPorts.
	adminOv, err := aliceClient.Overview(ctx)
	if err != nil {
		t.Fatalf("admin Overview: %v", err)
	}
	if len(adminOv.Proxies) != 2 || len(adminOv.Clients) != 2 {
		t.Fatalf("admin should see all proxies/clients, got proxies=%d clients=%d", len(adminOv.Proxies), len(adminOv.Clients))
	}

	bobOv, err := bobClient.Overview(ctx)
	if err != nil {
		t.Fatalf("bob Overview: %v", err)
	}
	if len(bobOv.Proxies) != 1 || bobOv.Proxies[0].Name != "bob.web" {
		t.Fatalf("bob should only see bob.web, got %+v", bobOv.Proxies)
	}
	if len(bobOv.Clients) != 1 || bobOv.Clients[0].User != "bob" {
		t.Fatalf("bob should only see bob client, got %+v", bobOv.Clients)
	}
	if bobOv.UsedPorts[20001] == "alice.ssh" || bobOv.UsedPorts[20001] == "" {
		t.Fatalf("expected port 20001 to be masked for bob, got %q", bobOv.UsedPorts[20001])
	}
	if bobOv.UsedPorts[20002] != "bob.web" {
		t.Fatalf("expected bob's own port 20002 name, got %q", bobOv.UsedPorts[20002])
	}

	// 6. RBAC: bob gets 403 on all admin routes.
	if _, err := bobClient.FrpsLogs(ctx, 50); err == nil {
		t.Fatal("bob must not read frps logs")
	}
	if _, _, err := bobClient.FrpsGetConfig(ctx); err == nil {
		t.Fatal("bob must not read frps config")
	}
	if _, err := bobClient.FrpsService(ctx, "restart"); err == nil {
		t.Fatal("bob must not restart frps")
	}
	if _, err := bobClient.ListUsers(ctx); err == nil {
		t.Fatal("bob must not list users")
	}

	// 7. Admin ops work, AND uninstall is strictly forbidden on Hub API!
	if logs, err := aliceClient.FrpsLogs(ctx, 50); err != nil || !strings.Contains(logs, "line1") {
		t.Fatalf("admin logs failed: %q err=%v", logs, err)
	}
	if out, err := aliceClient.FrpsService(ctx, "restart"); err != nil || out != "active:restart" {
		t.Fatalf("admin restart failed: %q err=%v", out, err)
	}
	if _, err := aliceClient.FrpsService(ctx, "uninstall"); err == nil {
		t.Fatal("Hub API must NEVER allow uninstall!")
	}
	if err := aliceClient.FrpsPutConfig(ctx, "bindPort = 7001\n", true); err != nil {
		t.Fatalf("admin put config failed: %v", err)
	}
	if _, cfgText, err := aliceClient.FrpsGetConfig(ctx); err != nil || cfgText != "bindPort = 7001\n" {
		t.Fatalf("expected updated config, got %q err=%v", cfgText, err)
	}
	if len(ops.actions) < 2 {
		t.Fatalf("expected ops actions recorded, got %v", ops.actions)
	}

	// 8. frps HTTP Plugin authentication (Login + NewProxy).
	pluginSrv := httptest.NewServer(srv.PluginHandler())
	defer pluginSrv.Close()

	callPlugin := func(op string, content any) pluginResponse {
		b, _ := json.Marshal(map[string]any{"version": "0.1.0", "op": op, "content": content})
		resp, err := http.Post(pluginSrv.URL+"/plugin", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("plugin POST: %v", err)
		}
		defer resp.Body.Close()
		var out pluginResponse
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	if res := callPlugin("Login", map[string]any{"user": "bob", "metas": map[string]string{"token": bobAuth.Connection.FrpcToken}}); res.Reject {
		t.Fatalf("expected valid bob Login allowed, got %+v", res)
	}
	if res := callPlugin("NewProxy", map[string]any{
		"user":       map[string]any{"user": "bob", "metas": map[string]string{"token": bobAuth.Connection.FrpcToken}},
		"proxy_name": "bob.myssh",
	}); res.Reject {
		t.Fatalf("expected valid bob NewProxy allowed, got %+v", res)
	}
	if res := callPlugin("NewProxy", map[string]any{
		"user":       map[string]any{"user": "bob", "metas": map[string]string{"token": bobAuth.Connection.FrpcToken}},
		"proxy_name": "alice.myssh",
	}); !res.Reject {
		t.Fatal("spoofed proxy prefix must be rejected")
	}
	if res := callPlugin("Login", map[string]any{"user": "bob", "metas": map[string]string{"token": "wrong"}}); !res.Reject {
		t.Fatal("wrong frpc token must be rejected")
	}
	// Default strict mode rejects anonymous legacy token-only frpc clients.
	if res := callPlugin("Login", map[string]any{"user": "", "metas": map[string]string{}}); !res.Reject {
		t.Fatal("strict mode must reject anonymous legacy frpc client")
	}

	// Legacy compatibility mode allows anonymous token-only clients while still
	// strictly rejecting disabled or unauthenticated named Hub users.
	srv.cfg.AllowLegacyTokenClients = true
	if res := callPlugin("Login", map[string]any{"user": "", "metas": map[string]string{}}); res.Reject {
		t.Fatalf("legacy mode should allow anonymous token-only Login, got %+v", res)
	}
	if res := callPlugin("NewProxy", map[string]any{
		"user":       map[string]any{"user": "", "metas": map[string]string{}},
		"proxy_name": "legacy-ssh",
	}); res.Reject {
		t.Fatalf("legacy mode should allow anonymous token-only NewProxy, got %+v", res)
	}
	if res := callPlugin("Login", map[string]any{"user": "bob", "metas": map[string]string{"token": "wrong"}}); !res.Reject {
		t.Fatal("legacy mode must still reject wrong Hub user token")
	}
	srv.cfg.AllowLegacyTokenClients = false

	// 9. Admin disables bob -> bob's Hub session AND frps plugin auth immediately fail.
	dis := true
	if _, err := aliceClient.UpdateUser(ctx, bobU.ID, nil, &dis); err != nil {
		t.Fatalf("disable bob: %v", err)
	}
	if _, err := bobClient.Me(ctx); err == nil {
		t.Fatal("disabled bob session must be revoked")
	}
	if res := callPlugin("Login", map[string]any{"user": "bob", "metas": map[string]string{"token": bobAuth.Connection.FrpcToken}}); !res.Reject {
		t.Fatal("disabled bob frpc Login must be rejected")
	}

	// 10. Cannot disable/demote last active admin or delete self.
	if _, err := aliceClient.UpdateUser(ctx, aliceU.ID, nil, &dis); err == nil {
		t.Fatal("must not disable last active admin")
	}
	userRole := RoleUser
	if _, err := aliceClient.UpdateUser(ctx, aliceU.ID, &userRole, nil); err == nil {
		t.Fatal("must not demote last active admin")
	}
	if err := aliceClient.DeleteUser(ctx, aliceU.ID); err == nil {
		t.Fatal("must not delete self")
	}
}

func TestConcurrentFirstCreateUserOnlyOneAdmin(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	const n = 6
	roles := make([]string, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			u, _, err := st.CreateUser("user"+strconv.Itoa(idx), "pass1234", "")
			if err != nil {
				t.Errorf("create user%d: %v", idx, err)
				return
			}
			roles[idx] = u.Role
		}(i)
	}
	wg.Wait()

	admins := 0
	for _, r := range roles {
		if r == RoleAdmin {
			admins++
		}
	}
	if admins != 1 {
		t.Fatalf("expected exactly 1 admin under concurrent registration, got %d (%v)", admins, roles)
	}
}

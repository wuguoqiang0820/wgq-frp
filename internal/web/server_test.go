package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/frp"
	"frpdeck/internal/store"
)

func TestAuthAndClientCRUD(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	svc := app.New(st)
	srv := NewServer(svc)

	// 1. Auth status starts uninitialized
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil))
	if rec.Code != 200 {
		t.Fatalf("auth status code=%d", rec.Code)
	}

	// 2. Protected route rejected without auth
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 3. Setup admin password -> cookie works
	body := bytes.NewBufferString(`{"password":"strongpassword123"}`)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", body))
	if rec.Code != 200 {
		t.Fatalf("setup code=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}

	// 4. Create client using API token (Agent style)
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", bytes.NewBufferString(`{
		"name":"dev-cli","serverAddr":"127.0.0.1","serverPort":17000,"token":"abc","proxies":[
			{"name":"ssh","type":"tcp","localPort":22,"remotePort":20022}
		]
	}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("create client code=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.OK || env.Data.ID == "" {
		t.Fatalf("unexpected create response: %s", rec.Body.String())
	}

	// 5. Render TOML using session cookie
	req = httptest.NewRequest(http.MethodGet, "/api/v1/clients/"+env.Data.ID+"/toml", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte("remotePort = 20022")) {
		t.Fatalf("toml failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestCSRFProtectionAndSessionRevocation(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := app.New(st)
	srv := NewServer(svc)

	// Setup admin password (cookie 1)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17500/api/v1/auth/setup", bytes.NewBufferString(`{"password":"oldpassword123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:17500")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	cookie1 := rec.Result().Cookies()[0]
	if cookie1.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected SameSiteStrictMode, got %v", cookie1.SameSite)
	}

	// Second login (cookie 2)
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17500/api/v1/auth/login", bytes.NewBufferString(`{"password":"oldpassword123"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookie2 := rec.Result().Cookies()[0]

	// Cross-port Origin with cookie must be rejected (403)
	csrfReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:17500/api/v1/settings", bytes.NewBufferString(`{"mirror":"https://evil/"}`))
	csrfReq.AddCookie(cookie1)
	csrfReq.Header.Set("Origin", "http://127.0.0.1:3000")
	csrfReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, csrfReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-port Origin, got %d", rec.Code)
	}

	// Cross-port Sec-Fetch-Site: same-site must be rejected (403)
	sfsReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:17500/api/v1/settings", bytes.NewBufferString(`{}`))
	sfsReq.AddCookie(cookie1)
	sfsReq.Header.Set("Sec-Fetch-Site", "same-site")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, sfsReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site=same-site, got %d", rec.Code)
	}

	// Form-encoded simple POST with cookie must be rejected (403)
	formReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:17500/api/v1/settings", bytes.NewBufferString(`mirror=bad`))
	formReq.AddCookie(cookie1)
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, formReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for form-encoded CSRF, got %d", rec.Code)
	}

	// Password change with cookie1 revokes cookie2 and re-issues fresh cookie3
	pwReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17500/api/v1/auth/password",
		bytes.NewBufferString(`{"oldPassword":"oldpassword123","newPassword":"newpassword456"}`))
	pwReq.AddCookie(cookie1)
	pwReq.Header.Set("Origin", "http://127.0.0.1:17500")
	pwReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, pwReq)
	if rec.Code != 200 {
		t.Fatalf("change password failed: %d %s", rec.Code, rec.Body.String())
	}
	newCookies := rec.Result().Cookies()
	if len(newCookies) == 0 {
		t.Fatalf("expected fresh session cookie after password change")
	}
	cookie3 := newCookies[0]

	// Old cookie2 must now be 401
	check2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17500/api/v1/nodes", nil)
	check2.AddCookie(cookie2)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, check2)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session cookie2 to be revoked (401), got %d", rec.Code)
	}

	// Fresh cookie3 must work
	check3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17500/api/v1/nodes", nil)
	check3.AddCookie(cookie3)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, check3)
	if rec.Code != 200 {
		t.Fatalf("expected fresh cookie3 to work, got %d", rec.Code)
	}
}

func TestClientPartialUpdatePortConflictAndVisitors(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := app.New(st)
	srv := NewServer(svc)
	tok, _ := st.EnsureAPIToken()

	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Create client with tlsEnable=true & autoStart=true
	rec := do(http.MethodPost, "/api/v1/clients", `{
		"name":"alpha","serverAddr":"127.0.0.1","serverPort":7000,"token":"t","tlsEnable":true,"autoStart":true
	}`)
	if rec.Code != 200 {
		t.Fatalf("create alpha: %d %s", rec.Code, rec.Body.String())
	}

	// Duplicate client name -> 409 Conflict
	recDup := do(http.MethodPost, "/api/v1/clients", `{
		"name":"alpha","serverAddr":"127.0.0.1","serverPort":7000,"token":"t"
	}`)
	if recDup.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for duplicate client name, got %d %s", recDup.Code, recDup.Body.String())
	}

	// Partial update omitting tlsEnable/autoStart must preserve them!
	recUpd := do(http.MethodPut, "/api/v1/clients/alpha", `{"name":"alpha-renamed"}`)
	if recUpd.Code != 200 {
		t.Fatalf("update failed: %d %s", recUpd.Code, recUpd.Body.String())
	}
	var updEnv struct {
		Data app.ClientView `json:"data"`
	}
	_ = json.Unmarshal(recUpd.Body.Bytes(), &updEnv)
	if !updEnv.Data.TLSEnable || !updEnv.Data.AutoStart {
		t.Fatalf("partial update clobbered booleans: tls=%v autoStart=%v", updEnv.Data.TLSEnable, updEnv.Data.AutoStart)
	}

	// Add proxy on remotePort 25000, then try conflicting proxy on same remotePort -> 409
	if r := do(http.MethodPost, "/api/v1/clients/alpha-renamed/proxies", `{"name":"p1","type":"tcp","localPort":22,"remotePort":25000}`); r.Code != 200 {
		t.Fatalf("add p1: %d %s", r.Code, r.Body.String())
	}
	if r := do(http.MethodPost, "/api/v1/clients/alpha-renamed/proxies", `{"name":"p2","type":"tcp","localPort":80,"remotePort":25000}`); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 on remotePort conflict, got %d %s", r.Code, r.Body.String())
	}

	// Add and remove STCP visitor
	if r := do(http.MethodPost, "/api/v1/clients/alpha-renamed/visitors", `{"name":"v1","type":"stcp","serverName":"secret-ssh","secretKey":"sk1","bindPort":16022}`); r.Code != 200 {
		t.Fatalf("add visitor: %d %s", r.Code, r.Body.String())
	}
	if r := do(http.MethodGet, "/api/v1/clients/alpha-renamed/toml", ""); r.Code != 200 || !bytes.Contains(r.Body.Bytes(), []byte("[[visitors]]")) {
		t.Fatalf("toml missing visitor: %d %s", r.Code, r.Body.String())
	}
	if r := do(http.MethodDelete, "/api/v1/clients/alpha-renamed/visitors/v1", ""); r.Code != 200 {
		t.Fatalf("remove visitor: %d %s", r.Code, r.Body.String())
	}
}

func TestDeployJobSecretRedactionAndEviction(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	srv := NewServer(app.New(st))

	j1 := newDeployJob()
	j1.finish(&deploy.ServerResult{Token: "secret-tok", DashboardPass: "secret-pass"}, nil)
	j1.finishedAt = time.Now().Add(-3 * time.Minute) // past 2m redact TTL, within 15m retention

	j2 := newDeployJob()
	j2.finish(&deploy.ServerResult{Token: "old-tok"}, nil)
	j2.finishedAt = time.Now().Add(-20 * time.Minute) // past 15m retention

	srv.jobsMu.Lock()
	srv.jobs[j1.ID] = j1
	srv.jobs[j2.ID] = j2
	srv.pruneJobsLocked(time.Now())
	_, j1Exists := srv.jobs[j1.ID]
	_, j2Exists := srv.jobs[j2.ID]
	srv.jobsMu.Unlock()

	if !j1Exists || j2Exists {
		t.Fatalf("eviction wrong: j1Exists=%v j2Exists=%v", j1Exists, j2Exists)
	}
	_, _, rawRes, _, _ := j1.snapshot()
	res, ok := rawRes.(*deploy.ServerResult)
	if !ok || res == nil || res.Token != "" || res.DashboardPass != "" {
		t.Fatalf("expected secrets redacted, got %#v", rawRes)
	}
}

// A deploy that stops on an existing frps must answer 409 and carry the probe,
// both synchronously and on the job, so the UI can show what was found.
func TestDeployConflictCarriesScan(t *testing.T) {
	scan := &deploy.ServerScan{Host: "10.0.0.5", Existing: true,
		Conflicts: []deploy.ScanConflict{{Kind: "port", Message: "端口 7000 已被已有 frps 占用: frps (pid 42)"}}}
	conflict := &deploy.ServerExistsError{Scan: scan}

	rec := httptest.NewRecorder()
	writeDeployErr(rec, fmt.Errorf("wrapped: %w", conflict))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Error   string `json:"error"`
		Code    string `json:"code"`
		Details struct {
			Scan *deploy.ServerScan `json:"scan"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "server_exists" || body.Details.Scan == nil || len(body.Details.Scan.Conflicts) != 1 {
		t.Fatalf("details.scan not returned: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	writeDeployErr(rec, errors.New("ssh: handshake failed"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("plain failure status = %d, want 502", rec.Code)
	}

	job := newDeployJob()
	job.finish(nil, fmt.Errorf("wrapped: %w", conflict))
	if _, _, _, errStr, details := job.snapshot(); errStr == "" || details == nil {
		t.Fatalf("job dropped the failure details: err=%q details=%v", errStr, details)
	}
}

// The API offers this machine as a deploy target next to a remote host: the
// probe runs here, a deploy it stops answers 409 with the probe attached, and
// an frps adopted from this machine is stored as a node of this machine.
func TestThisMachineAsADeployTargetThroughTheAPI(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the local probe reads /proc")
	}
	st, _ := store.Open(t.TempDir())
	srv := NewServer(app.New(st))
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		srv.ServeHTTP(rec, req)
		return rec
	}
	// A program that is no frps, holding a loopback port and answering at once.
	stranger := httptest.NewServer(http.NotFoundHandler())
	defer stranger.Close()
	_, held, _ := net.SplitHostPort(strings.TrimPrefix(stranger.URL, "http://"))

	rec := call(http.MethodPost, "/api/v1/deploy/test-ssh", `{"local":true,"dashboardPort":`+held+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("probe: %d %s", rec.Code, rec.Body.String())
	}
	var probe struct {
		Data struct {
			Local      bool `json:"local"`
			Host       string
			HasSystemd bool `json:"hasSystemd"`
			Scan       *struct {
				Local     bool `json:"local"`
				Conflicts []struct{ Message string }
			} `json:"scan"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probe); err != nil {
		t.Fatal(err)
	}
	if !probe.Data.Local || probe.Data.Host != "127.0.0.1" {
		t.Errorf("probe: %+v", probe.Data)
	}
	if probe.Data.HasSystemd {
		if !probe.Data.Scan.Local || len(probe.Data.Scan.Conflicts) == 0 || !strings.Contains(probe.Data.Scan.Conflicts[0].Message, "端口 "+held+" 已被") {
			t.Errorf("the probe of this machine: %+v", probe.Data.Scan)
		}
	}

	rec = call(http.MethodPost, "/api/v1/deploy/server", `{"local":true,"bindPort":`+held+`,"dashboardPort":`+freePort()+`,"installDir":`+
		strconv.Quote(filepath.Join(t.TempDir(), "opt", "frpdeck-web-test"))+`}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body.String())
	}
	var stopped struct {
		Code    string `json:"code"`
		Error   string `json:"error"`
		Details struct {
			Scan *deploy.ServerScan `json:"scan"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stopped); err != nil {
		t.Fatal(err)
	}
	if stopped.Code != "server_exists" || stopped.Details.Scan == nil || !stopped.Details.Scan.Local ||
		!strings.Contains(stopped.Error, "未对本机做任何修改") {
		t.Errorf("the stopped deploy: code %q, %s", stopped.Code, rec.Body.String())
	}

	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/serverinfo" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"version":"0.0.1","bindPort":7000}`))
	}))
	defer dash.Close()
	_, dashPort, _ := net.SplitHostPort(strings.TrimPrefix(dash.URL, "http://"))

	rec = call(http.MethodPost, "/api/v1/nodes/login", `{"local":true,"dashboardPort":`+dashPort+`,"dashboardUser":"admin","dashboardPassword":"secret"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("adopt: %d %s", rec.Code, rec.Body.String())
	}
	var adopted struct {
		Data struct {
			Node struct {
				ID    string `json:"id"`
				Local bool   `json:"local"`
				Host  string `json:"host"`
			} `json:"node"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adopted); err != nil {
		t.Fatal(err)
	}
	if !adopted.Data.Node.Local || adopted.Data.Node.Host != "127.0.0.1" {
		t.Errorf("adopted: %s", rec.Body.String())
	}
	// The node lists as one of this machine, and can be switched to remote in its record.
	rec = call(http.MethodGet, "/api/v1/nodes", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"local":true`) {
		t.Errorf("nodes: %d %s", rec.Code, rec.Body.String())
	}
	rec = call(http.MethodPut, "/api/v1/nodes/"+adopted.Data.Node.ID, `{"local":false}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"local":true`) {
		t.Errorf("switch to remote: %d %s", rec.Code, rec.Body.String())
	}
}

// A node detail page reads proxies.length and clients.length. An frps with
// nothing registered must answer empty lists for both, never null: that is
// the state of every node right after its deploy.
func TestOverviewOfAFreshNodeListsNoProxiesAsEmpty(t *testing.T) {
	st, _ := store.Open(t.TempDir())
	srv := NewServer(app.New(st))
	tok, err := st.EnsureAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		srv.ServeHTTP(rec, req)
		return rec
	}
	// An frps nothing has registered with. /api/clients is answered with a
	// JSON null, the way a dashboard with no connection to show may put it.
	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/serverinfo":
			_, _ = w.Write([]byte(`{"version":"0.0.1","bindPort":7000}`))
		case strings.HasPrefix(r.URL.Path, "/api/proxy/"):
			_, _ = w.Write([]byte(`{"proxies":[]}`))
		case r.URL.Path == "/api/clients":
			_, _ = w.Write([]byte(`null`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer dash.Close()
	_, dashPort, _ := net.SplitHostPort(strings.TrimPrefix(dash.URL, "http://"))

	rec := call(http.MethodPost, "/api/v1/nodes/login", `{"local":true,"dashboardPort":`+dashPort+`,"dashboardUser":"admin","dashboardPassword":"secret"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("adopt: %d %s", rec.Code, rec.Body.String())
	}
	var adopted struct {
		Data struct {
			Node struct {
				ID string `json:"id"`
			} `json:"node"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &adopted); err != nil || adopted.Data.Node.ID == "" {
		t.Fatalf("adopted: %s", rec.Body.String())
	}

	rec = call(http.MethodGet, "/api/v1/nodes/"+adopted.Data.Node.ID+"/overview", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Data struct {
			Online  bool                `json:"online"`
			Proxies []frp.ProxyInfo     `json:"proxies"`
			Clients []frp.ClientSummary `json:"clients"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Data.Online || body.Data.Proxies == nil || body.Data.Clients == nil {
		t.Errorf("a page reading .length of these lists throws: online=%v proxies=%d clients=%d (nil slices)",
			body.Data.Online, len(body.Data.Proxies), len(body.Data.Clients))
	}
}

// freePort returns a loopback port nothing listens on.
func freePort() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "0"
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	return port
}

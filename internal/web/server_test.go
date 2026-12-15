package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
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
	_, _, res, _ := j1.snapshot()
	if res.Token != "" || res.DashboardPass != "" {
		t.Fatalf("expected secrets redacted, got token=%q pass=%q", res.Token, res.DashboardPass)
	}
}

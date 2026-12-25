// Package web serves the embedded Web UI and the authenticated JSON REST API.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/embedded"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

const (
	sessionCookieName  = "frpdeck_session"
	maxStoredJobs      = 50
	jobRetentionTTL    = 15 * time.Minute
	jobSecretRedactTTL = 2 * time.Minute
)

type Server struct {
	App *app.Service
	mux *http.ServeMux

	jobsMu sync.RWMutex
	jobs   map[string]*deployJob
}

type deployJob struct {
	ID     string   `json:"id"`
	Status string   `json:"status"` // running | success | failed
	Logs   []string `json:"logs"`
	Result any      `json:"result,omitempty"`
	Error  string   `json:"error,omitempty"`
	// Details carries the structured payload of a failure, e.g. the pre-deploy
	// probe behind a conflict, so the UI can show it without re-running anything.
	Details any `json:"details,omitempty"`

	createdAt  time.Time
	finishedAt time.Time
	mu         sync.Mutex
	subs       map[chan string]struct{}
	done       chan struct{}
}

func newDeployJob() *deployJob {
	return &deployJob{
		ID:        store.NewID("job"),
		Status:    "running",
		Logs:      []string{},
		createdAt: time.Now(),
		subs:      map[chan string]struct{}{},
		done:      make(chan struct{}),
	}
}

func (j *deployJob) appendLog(line string) {
	j.mu.Lock()
	j.Logs = append(j.Logs, line)
	for ch := range j.subs {
		select {
		case ch <- line:
		default:
		}
	}
	j.mu.Unlock()
}

func (j *deployJob) finish(res any, err error) {
	j.mu.Lock()
	if err != nil {
		j.Status = "failed"
		j.Error = err.Error()
	} else {
		j.Status = "success"
		j.Result = res
	}
	if err != nil {
		j.Details = errorDetails(err)
	}
	j.finishedAt = time.Now()
	close(j.done)
	j.mu.Unlock()
}

func (j *deployJob) snapshot() (status string, logs []string, res any, errStr string, details any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := make([]string, len(j.Logs))
	copy(cp, j.Logs)
	var resCopy any = j.Result
	if sr, ok := j.Result.(*deploy.ServerResult); ok && sr != nil {
		r := *sr
		if !j.finishedAt.IsZero() && time.Since(j.finishedAt) > jobSecretRedactTTL {
			r.Token = ""
			r.DashboardPass = ""
		}
		resCopy = &r
	}
	return j.Status, cp, resCopy, j.Error, j.Details
}

func (s *Server) pruneJobsLocked(now time.Time) {
	for id, j := range s.jobs {
		j.mu.Lock()
		fin := j.finishedAt
		if !fin.IsZero() && now.Sub(fin) > jobSecretRedactTTL {
			if sr, ok := j.Result.(*deploy.ServerResult); ok && sr != nil {
				sr.Token = ""
				sr.DashboardPass = ""
			}
		}
		expired := !fin.IsZero() && now.Sub(fin) > jobRetentionTTL
		j.mu.Unlock()
		if expired {
			delete(s.jobs, id)
		}
	}
	// Cap total finished jobs to maxStoredJobs by evicting oldest finished first.
	for len(s.jobs) > maxStoredJobs {
		var oldestID string
		var oldestTime time.Time
		for id, j := range s.jobs {
			j.mu.Lock()
			fin := j.finishedAt
			j.mu.Unlock()
			if fin.IsZero() {
				continue
			}
			if oldestID == "" || fin.Before(oldestTime) {
				oldestID = id
				oldestTime = fin
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.jobs, oldestID)
	}
}

func NewServer(svc *app.Service) *Server {
	s := &Server{
		App:  svc,
		mux:  http.NewServeMux(),
		jobs: map[string]*deployJob{},
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Public auth & health routes
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)

	// Authenticated API routes
	a := s.requireAuth
	s.mux.HandleFunc("POST /api/v1/auth/password", a(s.handleChangePassword))
	s.mux.HandleFunc("GET /api/v1/auth/token", a(s.handleGetToken))
	s.mux.HandleFunc("GET /api/v1/settings", a(s.handleGetSettings))
	s.mux.HandleFunc("PUT /api/v1/settings", a(s.handlePutSettings))

	// SSH deploy, uninstall, local backups & jobs
	s.mux.HandleFunc("POST /api/v1/deploy/test-ssh", a(s.handleTestSSH))
	s.mux.HandleFunc("POST /api/v1/ssh/key-info", a(s.handleKeyInfo))
	s.mux.HandleFunc("POST /api/v1/deploy/server", a(s.handleDeployServer))
	s.mux.HandleFunc("POST /api/v1/deploy/uninstall", a(s.handleUninstallServer))
	s.mux.HandleFunc("GET /api/v1/backups", a(s.handleListBackups))
	s.mux.HandleFunc("POST /api/v1/backups/import", a(s.handleImportBackup))
	s.mux.HandleFunc("GET /api/v1/backups/{id}", a(s.handleGetBackup))
	s.mux.HandleFunc("GET /api/v1/backups/{id}/export", a(s.handleExportBackup))
	s.mux.HandleFunc("DELETE /api/v1/backups/{id}", a(s.handleDeleteBackup))
	s.mux.HandleFunc("GET /api/v1/deploy/jobs/{id}", a(s.handleGetJob))
	s.mux.HandleFunc("GET /api/v1/deploy/jobs/{id}/stream", a(s.handleStreamJob))

	// Remote Hub account onboarding & login (multi-computer, no SSH required)
	s.mux.HandleFunc("POST /api/v1/hub/register", a(s.handleHubRegister))
	s.mux.HandleFunc("POST /api/v1/hub/login", a(s.handleHubLogin))

	// Nodes (frps servers)
	s.mux.HandleFunc("GET /api/v1/nodes", a(s.handleListNodes))
	s.mux.HandleFunc("POST /api/v1/nodes/login", a(s.handleLoginNode))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}", a(s.handleGetNode))
	s.mux.HandleFunc("PUT /api/v1/nodes/{id}", a(s.handleUpdateNode))
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}", a(s.handleDeleteNode))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/credentials", a(s.handleNodeCredentials))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/overview", a(s.handleNodeOverview))
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}/proxies/offline", a(s.handleClearOfflineProxies))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/service/{action}", a(s.handleNodeServiceAction))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/logs", a(s.handleNodeLogs))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/config", a(s.handleNodeGetConfig))
	s.mux.HandleFunc("PUT /api/v1/nodes/{id}/config", a(s.handleNodePutConfig))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/probe", a(s.handleNodeProbe))

	// Hub-specific node account & RBAC management
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/hub/logout", a(s.handleHubLogout))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/hub/sync", a(s.handleHubSync))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/hub/password", a(s.handleHubChangePassword))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/hub/frpc-token/rotate", a(s.handleHubRotateFrpcToken))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/hub/users", a(s.handleHubListUsers))
	s.mux.HandleFunc("PUT /api/v1/nodes/{id}/hub/users/{uid}", a(s.handleHubUpdateUser))
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}/hub/users/{uid}", a(s.handleHubDeleteUser))

	// Clients (built-in frpc + local systemd service)
	s.mux.HandleFunc("GET /api/v1/clients", a(s.handleListClients))
	s.mux.HandleFunc("POST /api/v1/clients", a(s.handleCreateClient))
	s.mux.HandleFunc("GET /api/v1/clients/{id}", a(s.handleGetClient))
	s.mux.HandleFunc("PUT /api/v1/clients/{id}", a(s.handleUpdateClient))
	s.mux.HandleFunc("DELETE /api/v1/clients/{id}", a(s.handleDeleteClient))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/proxies", a(s.handleAddProxy))
	s.mux.HandleFunc("DELETE /api/v1/clients/{id}/proxies/{name}", a(s.handleRemoveProxy))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/visitors", a(s.handleAddVisitor))
	s.mux.HandleFunc("DELETE /api/v1/clients/{id}/visitors/{name}", a(s.handleRemoveVisitor))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/start", a(s.handleStartClient))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/stop", a(s.handleStopClient))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/reload", a(s.handleReloadClient))
	s.mux.HandleFunc("GET /api/v1/clients/{id}/logs", a(s.handleClientLogs))
	s.mux.HandleFunc("GET /api/v1/clients/{id}/toml", a(s.handleClientTOML))
	s.mux.HandleFunc("GET /api/v1/clients/{id}/install.sh", a(s.handleClientInstallScript))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/deploy-local", a(s.handleDeployLocalClient))
	s.mux.HandleFunc("POST /api/v1/clients/{id}/local/{action}", a(s.handleLocalClientAction))

	// Embedded frontend
	sub, err := fs.Sub(StaticFS, "static")
	if err == nil {
		fileServer := http.FileServer(http.FS(sub))
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "api endpoint not found")
				return
			}
			// The page, script and style are embedded in the binary: after an
			// upgrade the browser asks for them again instead of keeping the
			// old ones it guessed it could cache.
			w.Header().Set("Cache-Control", "no-cache")
			fileServer.ServeHTTP(w, r)
		})
	}
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authMode := s.authMethod(r)
		if authMode == "" {
			writeError(w, http.StatusUnauthorized, "未登录或 Token 无效")
			return
		}
		if authMode == "cookie" && isMutatingMethod(r.Method) {
			if err := checkSameOriginCSRF(r); err != nil {
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) authMethod(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		if s.App.ValidateAPIToken(tok) || s.App.ValidateSession(tok) {
			return "bearer"
		}
	}
	if key := r.Header.Get("X-API-Key"); key != "" && s.App.ValidateAPIToken(key) {
		return "apikey"
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && s.App.ValidateSession(c.Value) {
		return "cookie"
	}
	return ""
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	return s.authMethod(r) != ""
}

func isMutatingMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch || m == http.MethodDelete
}

// checkSameOriginCSRF blocks cross-site and cross-port browser requests on
// cookie-authenticated mutating endpoints.
func checkSameOriginCSRF(r *http.Request) error {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return fmt.Errorf("拒绝跨源请求 (Sec-Fetch-Site=%s)", sfs)
		}
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("拒绝跨源请求 (Origin=%s)", origin)
		}
	} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("拒绝跨源请求 (Referer)")
		}
	}
	if ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))); ct != "" {
		// Reject HTML simple form content types to prevent form-based CSRF.
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") ||
			strings.HasPrefix(ct, "multipart/form-data") ||
			strings.HasPrefix(ct, "text/plain") {
			return fmt.Errorf("不支持的 Content-Type: %s", ct)
		}
	}
	return nil
}

// ---------- Auth & Settings ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeOK(w, map[string]any{
		"status":   "ok",
		"time":     time.Now().Format(time.RFC3339),
		"embedded": embedded.Info(),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	init, err := s.App.AuthInitialized()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]any{
		"initialized":   init,
		"authenticated": s.isAuthenticated(r),
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if err := checkSameOriginCSRF(r); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.App.SetupAdminPassword(body.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, err := s.App.LoginAdmin(body.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	setSessionCookie(w, tok)
	writeOK(w, map[string]any{"authenticated": true})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if err := checkSameOriginCSRF(r); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok, err := s.App.LoginAdmin(body.Password)
	if err != nil {
		code := http.StatusUnauthorized
		if !errors.Is(err, app.ErrAuth) {
			code = http.StatusBadRequest
		}
		writeError(w, code, err.Error())
		return
	}
	setSessionCookie(w, tok)
	writeOK(w, map[string]any{"authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if err := checkSameOriginCSRF(r); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.App.LogoutSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	writeOK(w, map[string]any{"authenticated": false})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	wasCookie := s.authMethod(r) == "cookie"
	var body struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.App.ChangeAdminPassword(body.OldPassword, body.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// All previous sessions were revoked; re-issue a fresh cookie for this caller if cookie-authenticated.
	if wasCookie {
		setSessionCookie(w, s.App.IssueSession())
	}
	writeOK(w, map[string]any{"updated": true})
}

func (s *Server) handleGetToken(w http.ResponseWriter, r *http.Request) {
	tok, err := s.App.Store.EnsureAPIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]any{"token": tok, "tokenPath": s.App.Store.TokenPath()})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	set, err := s.App.Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, set)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var body store.Settings
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	set, err := s.App.UpdateSettings(body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, set)
}

// ---------- Deploy ----------

func (s *Server) handleTestSSH(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		deploy.ServerRequest
		EnableHub *bool `json:"enableHub"`
	}
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.EnableHub != nil {
		payload.ServerRequest.EnableHub = *payload.EnableHub
	} else if !payload.ServerRequest.Local {
		payload.ServerRequest.EnableHub = true
		payload.ServerRequest.NoRedeploy = true
	}
	info, err := s.App.TestSSH(r.Context(), payload.ServerRequest)
	if err != nil {
		if sshx.IsKeyError(err) {
			writeKeyErr(w, err, sshx.KeyInfo{})
			return
		}
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeOK(w, info)
}

// handleKeyInfo says what a private key is, for a form that takes one: the
// type and fingerprint of a key that can be used, and what is wrong with any
// other. The key is only looked at; nothing is stored and nothing is dialed.
func (s *Server) handleKeyInfo(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key        string `json:"key"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := sshx.InspectKey(req.Key, req.Passphrase)
	if err != nil {
		writeKeyErr(w, err, info)
		return
	}
	writeOK(w, info)
}

func (s *Server) handleDeployServer(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		deploy.ServerRequest
		Async     bool  `json:"async"`
		SaveSSH   *bool `json:"saveSsh"`
		EnableHub *bool `json:"enableHub"`
	}
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if payload.EnableHub != nil {
		payload.ServerRequest.EnableHub = *payload.EnableHub
	} else if !payload.ServerRequest.Local {
		// Remote SSH deploys default to Hub mode with strict no-redeploy protection.
		payload.ServerRequest.EnableHub = true
		payload.ServerRequest.NoRedeploy = true
	}
	if payload.SaveSSH == nil {
		payload.ServerRequest.SaveSSH = !payload.ServerRequest.EnableHub
	} else {
		payload.ServerRequest.SaveSSH = *payload.SaveSSH
	}

	if !payload.Async {
		res, err := deploy.DeployServer(r.Context(), s.App.Store, payload.ServerRequest, nil)
		if err != nil {
			writeDeployErr(w, err)
			return
		}
		writeOK(w, res)
		return
	}

	job := newDeployJob()
	s.jobsMu.Lock()
	s.pruneJobsLocked(time.Now())
	s.jobs[job.ID] = job
	s.jobsMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		res, err := deploy.DeployServer(ctx, s.App.Store, payload.ServerRequest, job.appendLog)
		job.finish(res, err)
	}()

	writeOK(w, map[string]any{"jobId": job.ID, "status": "running"})
}

func (s *Server) handleUninstallServer(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		deploy.UninstallRequest
		Async bool `json:"async"`
	}
	if err := decodeJSON(r, &payload); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !payload.Async {
		res, err := s.App.UninstallRemoteServer(r.Context(), payload.UninstallRequest, nil)
		if err != nil {
			writeDeployErr(w, err)
			return
		}
		writeOK(w, res)
		return
	}

	job := newDeployJob()
	s.jobsMu.Lock()
	s.pruneJobsLocked(time.Now())
	s.jobs[job.ID] = job
	s.jobsMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res, err := s.App.UninstallRemoteServer(ctx, payload.UninstallRequest, job.appendLog)
		job.finish(res, err)
	}()

	writeOK(w, map[string]any{"jobId": job.ID, "status": "running"})
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	list, err := s.App.ListBackups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, list)
}

func (s *Server) handleGetBackup(w http.ResponseWriter, r *http.Request) {
	detail, err := s.App.GetBackupDetail(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, detail)
}

func (s *Server) handleExportBackup(w http.ResponseWriter, r *http.Request) {
	pb, err := s.App.ExportBackup(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	data, err := json.MarshalIndent(pb, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	safeHost := strings.NewReplacer(":", "-", "/", "-", "\\", "-", " ", "_").Replace(pb.SourceHost)
	if safeHost == "" {
		safeHost = "server"
	}
	fname := fmt.Sprintf("frpdeck-backup-%s-%s.json", safeHost, pb.CreatedAt.Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = w.Write(data)
}

func (s *Server) handleImportBackup(w http.ResponseWriter, r *http.Request) {
	var req app.ImportBackupRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.ImportBackup(req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.App.DeleteBackup(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"deleted": true, "backup": deleted})
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.jobsMu.Lock()
	s.pruneJobsLocked(time.Now())
	job, ok := s.jobs[id]
	s.jobsMu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "部署任务不存在或已过期")
		return
	}
	status, logs, res, errStr, details := job.snapshot()
	writeOK(w, map[string]any{
		"id":      job.ID,
		"status":  status,
		"logs":    logs,
		"result":  res,
		"error":   errStr,
		"details": details,
	})
}

func (s *Server) handleStreamJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.jobsMu.RLock()
	job, ok := s.jobs[id]
	s.jobsMu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "部署任务不存在")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan string, 64)
	job.mu.Lock()
	initial := append([]string(nil), job.Logs...)
	job.subs[ch] = struct{}{}
	job.mu.Unlock()
	defer func() {
		job.mu.Lock()
		delete(job.subs, ch)
		job.mu.Unlock()
	}()

	sendEvent := func(event string, data any) {
		b, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
		flusher.Flush()
	}

	for _, line := range initial {
		sendEvent("log", map[string]string{"line": line})
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case line := <-ch:
			sendEvent("log", map[string]string{"line": line})
		case <-job.done:
			// Drain any remaining buffered log lines.
			for {
				select {
				case line := <-ch:
					sendEvent("log", map[string]string{"line": line})
				default:
					status, _, res, errStr, details := job.snapshot()
					sendEvent("done", map[string]any{"status": status, "result": res, "error": errStr, "details": details})
					return
				}
			}
		}
	}
}

// ---------- Nodes ----------

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	list, err := s.App.ListNodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, list)
}

func (s *Server) handleLoginNode(w http.ResponseWriter, r *http.Request) {
	var req app.NodeLoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, info, err := s.App.LoginAndAddNode(r.Context(), req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"node": view, "serverInfo": info})
}

func (s *Server) handleGetNode(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.GetNodeView(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	var req app.NodeUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.UpdateNode(r.PathValue("id"), req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if err := s.App.DeleteNode(r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"deleted": true})
}

func (s *Server) handleNodeCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.App.GetNodeCredentials(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, creds)
}

func (s *Server) handleNodeOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.App.NodeOverview(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, ov)
}

func (s *Server) handleClearOfflineProxies(w http.ResponseWriter, r *http.Request) {
	if err := s.App.ClearOfflineProxies(r.Context(), r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"cleared": true})
}

func (s *Server) handleNodeServiceAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	out, err := s.App.NodeServiceAction(r.Context(), id, action)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	if action == "uninstall" && r.URL.Query().Get("removeRecord") == "true" {
		_ = s.App.DeleteNode(id)
	}
	writeOK(w, map[string]any{"action": action, "output": out})
}

func (s *Server) handleNodeLogs(w http.ResponseWriter, r *http.Request) {
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := s.App.NodeLogs(r.Context(), r.PathValue("id"), lines)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"logs": out})
}

func (s *Server) handleNodeGetConfig(w http.ResponseWriter, r *http.Request) {
	cfgPath, content, err := s.App.NodeReadConfig(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"configPath": cfgPath, "content": content})
}

func (s *Server) handleNodePutConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Content string `json:"content"`
		Restart bool   `json:"restart"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.App.NodeWriteConfig(r.Context(), r.PathValue("id"), body.Content, body.Restart); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"saved": true, "restarted": body.Restart})
}

func (s *Server) handleNodeProbe(w http.ResponseWriter, r *http.Request) {
	n, err := s.App.FindNode(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	bindOK, bindDur, bindMsg := deploy.ProbeTCP(n.Host, n.BindPort, 3*time.Second)
	mgmtPort := n.DashboardPort
	if n.HubEnabled && n.HubPort > 0 {
		mgmtPort = n.HubPort
	}
	dashOK, dashDur, dashMsg := deploy.ProbeTCP(n.Host, mgmtPort, 3*time.Second)
	writeOK(w, map[string]any{
		"host": n.Host,
		"bindPort": map[string]any{
			"port": n.BindPort, "reachable": bindOK, "latencyMs": bindDur.Milliseconds(), "message": bindMsg,
		},
		"dashboardPort": map[string]any{
			"port": mgmtPort, "reachable": dashOK, "latencyMs": dashDur.Milliseconds(), "message": dashMsg,
		},
	})
}

// ---------- Remote Hub Account & Admin Handlers ----------

func (s *Server) handleHubRegister(w http.ResponseWriter, r *http.Request) {
	var req deploy.SSHRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.App.HubSSHRegisterNode(r.Context(), req)
	if err != nil {
		if sshx.IsKeyError(err) {
			writeKeyErr(w, err, sshx.KeyInfo{})
			return
		}
		writeAppErr(w, err)
		return
	}
	writeOK(w, res)
}

func (s *Server) handleHubLogin(w http.ResponseWriter, r *http.Request) {
	var req app.HubLoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, authRes, err := s.App.HubLoginNode(r.Context(), req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"node": view, "user": authRes.User})
}

func (s *Server) handleHubLogout(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.HubLogoutNode(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleHubSync(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.HubSyncNode(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleHubChangePassword(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.App.HubChangePassword(r.Context(), r.PathValue("id"), body.OldPassword, body.NewPassword); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"updated": true})
}

func (s *Server) handleHubRotateFrpcToken(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.HubRotateFrpcToken(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleHubListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.App.HubListUsers(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, users)
}

func (s *Server) handleHubUpdateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role     *string `json:"role,omitempty"`
		Disabled *bool   `json:"disabled,omitempty"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.App.HubUpdateUser(r.Context(), r.PathValue("id"), r.PathValue("uid"), body.Role, body.Disabled)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, u)
}

func (s *Server) handleHubDeleteUser(w http.ResponseWriter, r *http.Request) {
	if err := s.App.HubDeleteUser(r.Context(), r.PathValue("id"), r.PathValue("uid")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"deleted": true})
}

// ---------- Clients ----------

func (s *Server) handleListClients(w http.ResponseWriter, r *http.Request) {
	list, err := s.App.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, list)
}

func (s *Server) handleCreateClient(w http.ResponseWriter, r *http.Request) {
	var req app.ClientUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.CreateClient(r.Context(), req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleGetClient(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.GetClientView(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleUpdateClient(w http.ResponseWriter, r *http.Request) {
	var req app.ClientUpsertRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.UpdateClient(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleDeleteClient(w http.ResponseWriter, r *http.Request) {
	if err := s.App.DeleteClient(r.Context(), r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"deleted": true})
}

func (s *Server) handleAddProxy(w http.ResponseWriter, r *http.Request) {
	var p app.ProxyInput
	if err := decodeJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.AddProxy(r.Context(), r.PathValue("id"), p)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleRemoveProxy(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.RemoveProxy(r.Context(), r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleAddVisitor(w http.ResponseWriter, r *http.Request) {
	var v app.VisitorInput
	if err := decodeJSON(r, &v); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	view, err := s.App.AddVisitor(r.Context(), r.PathValue("id"), v)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleRemoveVisitor(w http.ResponseWriter, r *http.Request) {
	view, err := s.App.RemoveVisitor(r.Context(), r.PathValue("id"), r.PathValue("name"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, view)
}

func (s *Server) handleStartClient(w http.ResponseWriter, r *http.Request) {
	st, err := s.App.StartBuiltinClient(r.Context(), r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, st)
}

func (s *Server) handleStopClient(w http.ResponseWriter, r *http.Request) {
	if err := s.App.StopBuiltinClient(r.Context(), r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"stopped": true})
}

func (s *Server) handleReloadClient(w http.ResponseWriter, r *http.Request) {
	if err := s.App.ReloadBuiltinClient(r.Context(), r.PathValue("id")); err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, map[string]any{"reloaded": true})
}

func (s *Server) handleClientLogs(w http.ResponseWriter, r *http.Request) {
	c, err := s.App.FindClient(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := s.App.Runner.Logs(c.ID, lines)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeOK(w, map[string]any{"logs": out})
}

func (s *Server) handleClientTOML(w http.ResponseWriter, r *http.Request) {
	content, err := s.App.RenderClientTOML(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	if r.URL.Query().Get("raw") == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="frpc.toml"`)
		_, _ = io.WriteString(w, content)
		return
	}
	writeOK(w, map[string]any{"toml": content})
}

func (s *Server) handleClientInstallScript(w http.ResponseWriter, r *http.Request) {
	script, err := s.App.RenderClientInstallScript(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="install-frpc.sh"`)
	_, _ = io.WriteString(w, script)
}

func (s *Server) handleDeployLocalClient(w http.ResponseWriter, r *http.Request) {
	var opts deploy.LocalDeployOpts
	if r.Body != nil {
		_ = decodeJSON(r, &opts)
	}
	res, err := s.App.DeployLocalClient(r.Context(), r.PathValue("id"), opts)
	if err != nil {
		writeAppErr(w, err)
		return
	}
	writeOK(w, res)
}

func (s *Server) handleLocalClientAction(w http.ResponseWriter, r *http.Request) {
	c, err := s.App.FindClient(r.PathValue("id"))
	if err != nil {
		writeAppErr(w, err)
		return
	}
	var body struct {
		SudoPassword string `json:"sudoPassword"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &body)
	}
	st, err := deploy.LocalClientAction(r.Context(), s.App.Store, c, r.PathValue("action"), body.SudoPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeOK(w, st)
}

// ---------- Helpers ----------

func setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   7 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("JSON 解析失败: %w", err)
	}
	return nil
}

func writeOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// errorDetails returns the structured payload of a deploy error, or nil.
func errorDetails(err error) any {
	var se *deploy.ServerExistsError
	if errors.As(err, &se) {
		return map[string]any{"scan": se.Scan}
	}
	return nil
}

// writeDeployErr answers a failed deploy: 409 with details.scan when the target
// already runs an frps (nothing was changed there), 502 otherwise.
func writeDeployErr(w http.ResponseWriter, err error) {
	if details := errorDetails(err); details != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error(), "code": "server_exists", "details": details})
		return
	}
	if sshx.IsKeyError(err) {
		writeKeyErr(w, err, sshx.KeyInfo{})
		return
	}
	writeError(w, http.StatusBadGateway, err.Error())
}

// writeKeyErr answers a private key that cannot be used as it was given: 400,
// because the request carries it, with a code for each reason (key_unusable,
// key_passphrase_required, key_passphrase_wrong) and what is known about the
// key in details.info. The key itself is never in the answer.
func writeKeyErr(w http.ResponseWriter, err error, info sshx.KeyInfo) {
	code := "key_unusable"
	switch {
	case errors.Is(err, sshx.ErrKeyPassphraseRequired):
		code = "key_passphrase_required"
	case errors.Is(err, sshx.ErrKeyPassphraseWrong):
		code = "key_passphrase_wrong"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error(), "code": code, "details": map[string]any{"info": info}})
}

func writeAppErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, app.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, app.ErrAuth):
		writeError(w, http.StatusUnauthorized, err.Error())
	case sshx.IsKeyError(err):
		writeKeyErr(w, err, sshx.KeyInfo{})
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

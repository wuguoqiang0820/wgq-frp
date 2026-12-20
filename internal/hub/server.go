package hub

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"frpdeck/internal/frp"
)

const HubVersion = "1.0.0"

// ConnectionProfile is returned to authenticated clients so they can configure
// and run local frpc tunnels automatically without copying raw tokens or SSH.
type ConnectionProfile struct {
	BindPort       int    `json:"bindPort"`
	FrpsToken      string `json:"frpsToken"`
	FrpcUser       string `json:"frpcUser"`
	FrpcToken      string `json:"frpcToken"`
	TLSOnly        bool   `json:"tlsOnly,omitempty"`
	VhostHTTPPort  int    `json:"vhostHttpPort,omitempty"`
	VhostHTTPSPort int    `json:"vhostHttpsPort,omitempty"`
	SubdomainHost  string `json:"subdomainHost,omitempty"`
	AllowPorts     string `json:"allowPorts,omitempty"`
	FrpsVersion    string `json:"frpsVersion,omitempty"`
}

// HealthInfo describes basic unauthenticated status of the hub.
type HealthInfo struct {
	OK           bool   `json:"ok"`
	Service      string `json:"service"`
	Version      string `json:"version"`
	Initialized  bool   `json:"initialized"`
	FrpsBindPort int    `json:"frpsBindPort"`
	FrpsVersion  string `json:"frpsVersion,omitempty"`
}

// AuthResult is returned by Register and Login.
type AuthResult struct {
	Token      string            `json:"token"`
	User       PublicUser        `json:"user"`
	Connection ConnectionProfile `json:"connection"`
}

// OverviewResponse is returned by GET /hub/api/v1/overview.
// Admin users receive full server visibility; standard users receive only
// their own clients/proxies while occupied remote ports remain visible (masked).
type OverviewResponse struct {
	Role        string              `json:"role"`
	Username    string              `json:"username"`
	ServerInfo  *frp.ServerInfo     `json:"serverInfo"`
	Clients     []frp.ClientSummary `json:"clients"`
	Proxies     []frp.ProxyInfo     `json:"proxies"`
	UsedPorts   map[int]string      `json:"usedPorts"`
	FrpsService string              `json:"frpsService,omitempty"`
	Error       string              `json:"error,omitempty"`
}

// Server serves the remote frpdeck-hub HTTPS API and local frps HTTP plugin.
type Server struct {
	cfgMu      sync.RWMutex
	cfg        Config
	configPath string

	store *HubStore
	ops   FrpsOps
	mux   *http.ServeMux

	limiter *rateLimiter
}

// NewServer creates a Hub Server from cfg and an opened HubStore.
func NewServer(cfg Config, configPath string, store *HubStore) *Server {
	cfg.ApplyDefaults()
	s := &Server{
		cfg:        cfg,
		configPath: configPath,
		store:      store,
		mux:        http.NewServeMux(),
		limiter:    newRateLimiter(20, time.Minute),
	}
	s.ops = &localFrpsOps{srv: s}
	s.routes()
	return s
}

// SetOps overrides local frps ops (used in tests).
func (s *Server) SetOps(ops FrpsOps) {
	s.ops = ops
}

func (s *Server) configSnapshot() Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *Server) syncConfigFromTOML(tomlContent string) {
	parsed := frp.ParseServerTOML(tomlContent)
	s.cfgMu.Lock()
	if parsed.BindPort != nil && *parsed.BindPort > 0 {
		s.cfg.FrpsBindPort = *parsed.BindPort
	}
	if parsed.DashboardPort != nil && *parsed.DashboardPort > 0 {
		s.cfg.FrpsDashPort = *parsed.DashboardPort
	}
	if parsed.DashboardUser != nil {
		s.cfg.FrpsDashUser = *parsed.DashboardUser
	}
	if parsed.DashboardPass != nil {
		s.cfg.FrpsDashPass = *parsed.DashboardPass
	}
	if parsed.Token != nil {
		s.cfg.FrpsToken = *parsed.Token
	}
	if parsed.TLSOnly != nil {
		s.cfg.FrpsTLSOnly = *parsed.TLSOnly
	}
	if parsed.VhostHTTPPort != nil {
		s.cfg.FrpsVhostHTTP = *parsed.VhostHTTPPort
	}
	if parsed.VhostHTTPSPort != nil {
		s.cfg.FrpsVhostHTTPS = *parsed.VhostHTTPSPort
	}
	if parsed.SubdomainHost != nil {
		s.cfg.FrpsSubdomainHost = *parsed.SubdomainHost
	}
	cfgCopy := s.cfg
	cfgPath := s.configPath
	s.cfgMu.Unlock()

	if cfgPath != "" {
		cfgCopy.InitRegisterKey = ""
		_ = SaveConfig(cfgPath, &cfgCopy)
	}
}

func (s *Server) dashboardClient() *frp.DashboardClient {
	cfg := s.configSnapshot()
	baseURL := "http://" + net.JoinHostPort(cfg.FrpsDashAddr, strconv.Itoa(cfg.FrpsDashPort))
	return frp.NewDashboardClient(baseURL, cfg.FrpsDashUser, cfg.FrpsDashPass, true)
}

func (s *Server) connectionProfile(u PublicUser, frpcTok string) ConnectionProfile {
	cfg := s.configSnapshot()
	return ConnectionProfile{
		BindPort:       cfg.FrpsBindPort,
		FrpsToken:      cfg.FrpsToken,
		FrpcUser:       u.Username,
		FrpcToken:      frpcTok,
		TLSOnly:        cfg.FrpsTLSOnly,
		VhostHTTPPort:  cfg.FrpsVhostHTTP,
		VhostHTTPSPort: cfg.FrpsVhostHTTPS,
		SubdomainHost:  cfg.FrpsSubdomainHost,
		AllowPorts:     cfg.FrpsAllowPorts,
		FrpsVersion:    cfg.FrpsVersion,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	// Public
	s.mux.HandleFunc("GET /hub/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("POST /hub/api/v1/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /hub/api/v1/auth/login", s.handleLogin)

	// Authenticated (user & admin)
	s.mux.HandleFunc("POST /hub/api/v1/auth/logout", s.withAuth(false, s.handleLogout))
	s.mux.HandleFunc("GET /hub/api/v1/me", s.withAuth(false, s.handleMe))
	s.mux.HandleFunc("POST /hub/api/v1/me/password", s.withAuth(false, s.handleChangePassword))
	s.mux.HandleFunc("POST /hub/api/v1/me/frpc-token/rotate", s.withAuth(false, s.handleRotateFrpcToken))
	s.mux.HandleFunc("GET /hub/api/v1/overview", s.withAuth(false, s.handleOverview))
	s.mux.HandleFunc("GET /hub/api/v1/probe", s.withAuth(false, s.handleProbe))

	// Admin only (NO uninstall route exists by design!)
	s.mux.HandleFunc("DELETE /hub/api/v1/admin/proxies/offline", s.withAuth(true, s.handleClearOffline))
	s.mux.HandleFunc("GET /hub/api/v1/admin/frps/logs", s.withAuth(true, s.handleFrpsLogs))
	s.mux.HandleFunc("GET /hub/api/v1/admin/frps/config", s.withAuth(true, s.handleFrpsGetConfig))
	s.mux.HandleFunc("PUT /hub/api/v1/admin/frps/config", s.withAuth(true, s.handleFrpsPutConfig))
	s.mux.HandleFunc("POST /hub/api/v1/admin/frps/service/{action}", s.withAuth(true, s.handleFrpsService))
	s.mux.HandleFunc("GET /hub/api/v1/admin/users", s.withAuth(true, s.handleListUsers))
	s.mux.HandleFunc("PUT /hub/api/v1/admin/users/{id}", s.withAuth(true, s.handleUpdateUser))
	s.mux.HandleFunc("DELETE /hub/api/v1/admin/users/{id}", s.withAuth(true, s.handleDeleteUser))
	s.mux.HandleFunc("GET /hub/api/v1/admin/register-key", s.withAuth(true, s.handleGetRegisterKey))
	s.mux.HandleFunc("POST /hub/api/v1/admin/register-key/rotate", s.withAuth(true, s.handleRotateRegisterKey))
}

type authCtx struct {
	user      PublicUser
	frpcToken string
	rawToken  string
}

func (s *Server) withAuth(adminOnly bool, next func(http.ResponseWriter, *http.Request, authCtx)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		u, frpcTok, err := s.store.Authenticate(raw)
		if err != nil {
			if errors.Is(err, ErrUserDisabled) {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": ErrUnauthorized.Error()})
			return
		}
		if adminOnly && u.Role != RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": ErrForbidden.Error()})
			return
		}
		next(w, r, authCtx{user: u, frpcToken: frpcTok, rawToken: raw})
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	init, _ := s.store.Initialized()
	cfg := s.configSnapshot()
	writeJSON(w, http.StatusOK, HealthInfo{
		OK:           true,
		Service:      "frpdeck-hub",
		Version:      HubVersion,
		Initialized:  init,
		FrpsBindPort: cfg.FrpsBindPort,
		FrpsVersion:  cfg.FrpsVersion,
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "请求过于频繁，请稍后再试"})
		return
	}
	var req struct {
		RegisterKey string `json:"registerKey"`
		Username    string `json:"username"`
		Password    string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	u, sessTok, frpcTok, err := s.store.Register(req.RegisterKey, req.Username, req.Password)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok": true,
		"data": AuthResult{
			Token:      sessTok,
			User:       u,
			Connection: s.connectionProfile(u, frpcTok),
		},
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(clientIP(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "登录尝试过于频繁，请稍后再试"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	u, sessTok, frpcTok, err := s.store.Login(req.Username, req.Password)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": AuthResult{
			Token:      sessTok,
			User:       u,
			Connection: s.connectionProfile(u, frpcTok),
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, ac authCtx) {
	_ = s.store.Logout(ac.rawToken)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, ac authCtx) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"user":       ac.user,
			"connection": s.connectionProfile(ac.user, ac.frpcToken),
		},
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, ac authCtx) {
	var req struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	newTok, err := s.store.ChangePassword(ac.user.ID, req.OldPassword, req.NewPassword)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": map[string]any{"token": newTok},
	})
}

func (s *Server) handleRotateFrpcToken(w http.ResponseWriter, r *http.Request, ac authCtx) {
	tok, err := s.store.RotateFrpcToken(ac.user.ID)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"frpcToken":  tok,
			"connection": s.connectionProfile(ac.user, tok),
		},
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, ac authCtx) {
	dc := s.dashboardClient()
	ov := OverviewResponse{
		Role:      ac.user.Role,
		Username:  ac.user.Username,
		Clients:   []frp.ClientSummary{},
		Proxies:   []frp.ProxyInfo{},
		UsedPorts: map[int]string{},
	}

	info, err := dc.ServerInfo(r.Context())
	if err != nil {
		ov.Error = err.Error()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ov})
		return
	}

	allProxies, err := dc.AllProxies(r.Context())
	if err != nil {
		ov.Error = err.Error()
	}
	allClients, _ := dc.Clients(r.Context())
	allUsed := frp.UsedRemotePorts(allProxies)

	if ac.user.Role == RoleAdmin {
		ov.ServerInfo = info
		ov.Clients = allClients
		ov.Proxies = allProxies
		ov.UsedPorts = allUsed
	} else {
		// Standard user: filter clients and proxies strictly to own username.
		prefix := ac.user.Username + "."
		var myProxies []frp.ProxyInfo
		var myClients []frp.ClientSummary
		var myIn, myOut, myConns int64
		myTypeCounts := map[string]int{}

		for _, p := range allProxies {
			if proxyBelongsToUser(p, ac.user.Username, prefix) {
				myProxies = append(myProxies, p)
				myIn += p.TodayTrafficIn
				myOut += p.TodayTrafficOut
				myConns += p.CurConns
				myTypeCounts[p.Type]++
			}
		}
		for _, c := range allClients {
			if c.User == ac.user.Username {
				myClients = append(myClients, c)
			}
		}
		if myProxies == nil {
			myProxies = []frp.ProxyInfo{}
		}
		if myClients == nil {
			myClients = []frp.ClientSummary{}
		}
		// Mask other users' tunnel names in usedPorts so port conflict checks work without leaking names.
		maskedUsed := make(map[int]string, len(allUsed))
		for port, name := range allUsed {
			if strings.HasPrefix(name, prefix) {
				maskedUsed[port] = name
			} else {
				maskedUsed[port] = "(已被其他账号占用)"
			}
		}
		safeInfo := *info
		safeInfo.TotalTrafficIn = myIn
		safeInfo.TotalTrafficOut = myOut
		safeInfo.CurConns = myConns
		safeInfo.ClientCounts = int64(len(myClients))
		safeInfo.ProxyTypeCount = myTypeCounts

		ov.ServerInfo = &safeInfo
		ov.Clients = myClients
		ov.Proxies = myProxies
		ov.UsedPorts = maskedUsed
	}

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ov})
}

func proxyBelongsToUser(p frp.ProxyInfo, username, prefix string) bool {
	if p.User != "" {
		return p.User == username
	}
	return strings.HasPrefix(p.Name, prefix)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request, ac authCtx) {
	port, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("port")))
	if port <= 0 {
		port = s.configSnapshot().FrpsBindPort
	}
	ok, err := s.ops.ProbePort(r.Context(), port)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"port": port, "reachable": ok}})
}

// ---------- Admin Handlers ----------

func (s *Server) handleClearOffline(w http.ResponseWriter, r *http.Request, ac authCtx) {
	if err := s.dashboardClient().ClearOfflineProxies(r.Context()); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFrpsLogs(w http.ResponseWriter, r *http.Request, ac authCtx) {
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 {
		lines = 200
	}
	out, err := s.ops.ReadLogs(r.Context(), lines)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"logs": out}})
}

func (s *Server) handleFrpsGetConfig(w http.ResponseWriter, r *http.Request, ac authCtx) {
	content, err := s.ops.ReadConfig(r.Context())
	if err != nil {
		writeHubError(w, err)
		return
	}
	cfg := s.configSnapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"data": map[string]any{
			"path":    cfg.FrpsConfigPath,
			"content": content,
		},
	})
}

func (s *Server) handleFrpsPutConfig(w http.ResponseWriter, r *http.Request, ac authCtx) {
	var req struct {
		Content string `json:"content"`
		Restart bool   `json:"restart"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if err := s.ops.WriteConfig(r.Context(), req.Content, req.Restart); err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleFrpsService(w http.ResponseWriter, r *http.Request, ac authCtx) {
	action := strings.TrimSpace(strings.ToLower(r.PathValue("action")))
	if action != "status" && action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("不支持的服务动作 %q（仅支持 status/start/stop/restart；卸载回收必须通过 SSH 执行）", action),
		})
		return
	}
	out, err := s.ops.ServiceAction(r.Context(), action)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"action": action, "output": out}})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, ac authCtx) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": users})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request, ac authCtx) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Role     *string `json:"role,omitempty"`
		Disabled *bool   `json:"disabled,omitempty"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	u, err := s.store.UpdateUser(targetID, req.Role, req.Disabled)
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": u})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, ac authCtx) {
	targetID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteUser(ac.user.ID, targetID); err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetRegisterKey(w http.ResponseWriter, r *http.Request, ac authCtx) {
	rk, err := s.store.GetRegisterKey()
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"registerKey": rk}})
}

func (s *Server) handleRotateRegisterKey(w http.ResponseWriter, r *http.Request, ac authCtx) {
	rk, err := s.store.RotateRegisterKey()
	if err != nil {
		writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"registerKey": rk}})
}

// Run starts both the localhost frps HTTP plugin listener and the public Hub
// API listener (HTTPS by default) until ctx is cancelled.
func (s *Server) Run(ctx context.Context, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	cfg := s.configSnapshot()

	// Start localhost-only frps plugin server.
	pluginSrv := &http.Server{
		Addr:              cfg.PluginListenAddr,
		Handler:           s.PluginHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	pluginLn, err := net.Listen("tcp", cfg.PluginListenAddr)
	if err != nil {
		return fmt.Errorf("监听本地 frps 插件端口失败 (%s): %w", cfg.PluginListenAddr, err)
	}
	defer pluginLn.Close()

	// Start public Hub server (HTTPS by default).
	hubSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	var hubLn net.Listener
	if cfg.DisableTLS {
		hubLn, err = net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("监听 Hub 端口失败 (%s): %w", cfg.ListenAddr, err)
		}
		logf("frpdeck-hub 已启动 (HTTP): %s (plugin=%s)", cfg.ListenAddr, cfg.PluginListenAddr)
	} else {
		cert, fp, err := EnsureTLSCert(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.HostHint)
		if err != nil {
			return fmt.Errorf("准备 Hub TLS 证书失败: %w", err)
		}
		tlsCfg := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		rawLn, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return fmt.Errorf("监听 Hub TLS 端口失败 (%s): %w", cfg.ListenAddr, err)
		}
		hubLn = tls.NewListener(rawLn, tlsCfg)
		logf("frpdeck-hub 已启动 (HTTPS): %s (fingerprint=%s, plugin=%s)", cfg.ListenAddr, fp, cfg.PluginListenAddr)
	}
	defer hubLn.Close()

	errCh := make(chan error, 2)
	go func() {
		if err := pluginSrv.Serve(pluginLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("plugin server: %w", err)
		}
	}()
	go func() {
		if err := hubSrv.Serve(hubLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("hub server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hubSrv.Shutdown(shCtx)
		_ = pluginSrv.Shutdown(shCtx)
		return nil
	case err := <-errCh:
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hubSrv.Shutdown(shCtx)
		_ = pluginSrv.Shutdown(shCtx)
		return err
	}
}

// ---------- Helpers ----------

func bearerToken(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func decodeJSONBody(r *http.Request, dst any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return errors.New("请求体不能为空")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("JSON 格式错误: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeHubError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrLastAdmin), errors.Is(err, ErrCannotDelSelf):
		code = http.StatusBadRequest
	case errors.Is(err, ErrInvalidKey), errors.Is(err, ErrInvalidCreds), errors.Is(err, ErrUnauthorized):
		code = http.StatusUnauthorized
	case errors.Is(err, ErrUserDisabled), errors.Is(err, ErrForbidden):
		code = http.StatusForbidden
	case errors.Is(err, ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, ErrUserExists):
		code = http.StatusConflict
	}
	writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

type rateLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{
		max:    max,
		window: window,
		hits:   map[string][]time.Time{},
	}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rl.window)
	prev := rl.hits[key]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.max {
		rl.hits[key] = kept
		return false
	}
	rl.hits[key] = append(kept, now)
	return true
}

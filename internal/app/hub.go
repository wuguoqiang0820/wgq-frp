package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/deploy"
	"frpdeck/internal/frp"
	"frpdeck/internal/hub"
	"frpdeck/internal/store"
)

type HubSSHRegisterResult struct {
	Node         *NodeView      `json:"node"`
	User         hub.PublicUser `json:"user"`
	LoggedIn     bool           `json:"loggedIn"`
	LoginWarning string         `json:"loginWarning,omitempty"`
}

type HubLoginRequest struct {
	NodeID          string `json:"nodeId,omitempty"`
	Name            string `json:"name,omitempty"`
	HubURL          string `json:"hubUrl,omitempty"`
	Host            string `json:"host,omitempty"`
	HubPort         int    `json:"hubPort,omitempty"`
	CertFingerprint string `json:"certFingerprint,omitempty"`
	Username        string `json:"username"`
	Password        string `json:"password"`
}

func (s *Service) resolveHubEndpoint(nodeID, rawURL, host string, port int, certFP string) (targetNode *store.Node, baseURL, resolvedHost string, resolvedPort int, fp string, err error) {
	if strings.TrimSpace(nodeID) != "" {
		n, ferr := s.FindNode(nodeID)
		if ferr != nil {
			return nil, "", "", 0, "", ferr
		}
		targetNode = n
		if rawURL == "" && n.HubURL != "" {
			rawURL = n.HubURL
		}
		if host == "" {
			host = n.Host
		}
		if port == 0 && n.HubPort > 0 {
			port = n.HubPort
		}
		if certFP == "" && n.HubCertFP != "" {
			certFP = n.HubCertFP
		}
	}

	rawURL = strings.TrimSpace(rawURL)
	host = strings.TrimSpace(host)
	if rawURL == "" {
		if host == "" {
			return nil, "", "", 0, "", errors.New("请提供远程 Hub 地址 (hubUrl 或 host)")
		}
		if port <= 0 {
			port = hub.DefaultHubPort
		}
		rawURL = "https://" + net.JoinHostPort(host, strconv.Itoa(port))
	} else {
		rawURL = hub.NormalizeBaseURL(rawURL)
	}

	u, perr := url.Parse(rawURL)
	if perr != nil || u.Host == "" {
		return nil, "", "", 0, "", fmt.Errorf("无效的 Hub 地址: %q", rawURL)
	}
	h := u.Hostname()
	p := port
	if ps := u.Port(); ps != "" {
		if n, convErr := strconv.Atoi(ps); convErr == nil && n > 0 {
			p = n
		}
	}
	if p <= 0 {
		if u.Scheme == "http" {
			p = 80
		} else {
			p = 443
		}
	}
	if host != "" {
		h = host
	}
	return targetNode, rawURL, h, p, hub.NormalizeFingerprint(certFP), nil
}

// HubSSHRegisterNode connects to a deployed remote Linux server over SSH to
// register a new Hub account ("admin" or "user"), then automatically logs in
// over HTTPS so the local client can immediately use FRPC and manage frps.
func (s *Service) HubSSHRegisterNode(ctx context.Context, req deploy.SSHRegisterRequest) (*HubSSHRegisterResult, error) {
	regRes, err := deploy.RegisterAccountViaSSH(ctx, s.Store, req)
	if err != nil {
		return nil, err
	}

	// Automatically log into the remote Hub over HTTPS with the newly created account.
	view, authRes, loginErr := s.HubLoginNode(ctx, HubLoginRequest{
		NodeID:          req.NodeID,
		Name:            req.Name,
		HubURL:          regRes.HubURL,
		Host:            regRes.Host,
		HubPort:         regRes.HubPort,
		CertFingerprint: regRes.HubCertFingerprint,
		Username:        regRes.User.Username,
		Password:        req.Password,
	})
	if loginErr == nil {
		return &HubSSHRegisterResult{
			Node:     view,
			User:     authRes.User,
			LoggedIn: true,
		}, nil
	}

	// Account was created via SSH, but HTTPS port may not be reachable yet (e.g. cloud SG closed).
	// Persist the discovered Hub node metadata anyway and inform the caller.
	nodeView, _ := s.upsertUnauthenticatedHubNode(req.NodeID, req.Name, regRes)
	return &HubSSHRegisterResult{
		Node:         nodeView,
		User:         regRes.User,
		LoggedIn:     false,
		LoginWarning: fmt.Sprintf("账号 %s (%s) 已通过 SSH 注册成功，但暂无法直连 %s 自动登录（%v）；放行安全组端口后可直接用账密登录", regRes.User.Username, regRes.User.Role, regRes.HubURL, loginErr),
	}, nil
}

func (s *Service) upsertUnauthenticatedHubNode(nodeID, name string, reg *deploy.SSHRegisterResult) (*NodeView, error) {
	now := time.Now()
	var saved *store.Node
	err := s.Store.Update(func(st *store.State) error {
		if nodeID != "" {
			for _, n := range st.Nodes {
				if n.ID == nodeID {
					saved = n
					break
				}
			}
		}
		if saved == nil {
			for _, n := range st.Nodes {
				if n.HubEnabled && strings.EqualFold(strings.TrimRight(n.HubURL, "/"), strings.TrimRight(reg.HubURL, "/")) {
					saved = n
					break
				}
			}
		}
		if saved == nil {
			nodeName := strings.TrimSpace(name)
			if nodeName == "" {
				nodeName = reg.Host
			}
			saved = &store.Node{
				ID:             store.NewID("node"),
				Name:           nodeName,
				Host:           reg.Host,
				BindPort:       defaultInt(reg.BindPort, 7000),
				ServiceName:    "frps",
				HubServiceName: hub.HubServiceName("frps"),
				InstallDir:     "/opt/frpdeck-frps",
				CreatedAt:      now,
			}
			st.Nodes = append(st.Nodes, saved)
		}
		saved.Host = reg.Host
		saved.HubEnabled = true
		saved.HubURL = reg.HubURL
		saved.HubPort = reg.HubPort
		if reg.HubCertFingerprint != "" {
			saved.HubCertFP = reg.HubCertFingerprint
		}
		if reg.BindPort > 0 {
			saved.BindPort = reg.BindPort
		}
		saved.UpdatedAt = now
		return nil
	})
	if err != nil {
		return nil, err
	}
	v := s.toNodeView(saved)
	return &v, nil
}

// HubLoginNode logs into a remote frpdeck-hub with username/password from any
// computer and stores the session + per-user FRPC connection profile locally.
func (s *Service) HubLoginNode(ctx context.Context, req HubLoginRequest) (*NodeView, *hub.AuthResult, error) {
	existing, baseURL, host, hubPort, fp, err := s.resolveHubEndpoint(req.NodeID, req.HubURL, req.Host, req.HubPort, req.CertFingerprint)
	if err != nil {
		return nil, nil, err
	}
	hc := hub.NewClient(hub.ClientOptions{
		BaseURL:         baseURL,
		CertFingerprint: fp,
	})
	authRes, err := hc.Login(ctx, req.Username, req.Password)
	if err != nil {
		return nil, nil, mapHubErr(err)
	}
	if fp == "" {
		fp = hc.SeenFingerprint()
	}
	view, err := s.saveHubAuthNode(ctx, existing, req.Name, baseURL, host, hubPort, fp, authRes)
	if err != nil {
		return nil, nil, err
	}
	return view, authRes, nil
}

func (s *Service) saveHubAuthNode(ctx context.Context, existing *store.Node, name, baseURL, host string, hubPort int, certFP string, auth *hub.AuthResult) (*NodeView, error) {
	encHubTok, err := s.Store.Encrypt(auth.Token)
	if err != nil {
		return nil, err
	}
	encFrpsTok, err := s.Store.Encrypt(auth.Connection.FrpsToken)
	if err != nil {
		return nil, err
	}
	encFrpcUserTok, err := s.Store.Encrypt(auth.Connection.FrpcToken)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	var saved *store.Node
	var affectedClients []*store.Client

	err = s.Store.Update(func(st *store.State) error {
		if existing != nil {
			for _, n := range st.Nodes {
				if n.ID == existing.ID {
					saved = n
					break
				}
			}
		}
		if saved == nil {
			for _, n := range st.Nodes {
				if n.HubEnabled && strings.EqualFold(strings.TrimRight(n.HubURL, "/"), strings.TrimRight(baseURL, "/")) {
					saved = n
					break
				}
			}
		}
		if saved == nil {
			nodeName := strings.TrimSpace(name)
			if nodeName == "" {
				nodeName = host
			}
			// Avoid name conflict by suffixing username if host name already taken.
			for _, ex := range st.Nodes {
				if ex.Name == nodeName {
					nodeName = fmt.Sprintf("%s-%s", nodeName, auth.User.Username)
					break
				}
			}
			saved = &store.Node{
				ID:             store.NewID("node"),
				Name:           nodeName,
				Host:           host,
				ServiceName:    "frps",
				HubServiceName: hub.HubServiceName("frps"),
				InstallDir:     "/opt/frpdeck-frps",
				CreatedAt:      now,
			}
			st.Nodes = append(st.Nodes, saved)
		} else if strings.TrimSpace(name) != "" {
			saved.Name = strings.TrimSpace(name)
		}

		saved.Host = host
		saved.HubEnabled = true
		saved.HubURL = baseURL
		saved.HubPort = hubPort
		if certFP != "" {
			saved.HubCertFP = certFP
		}
		saved.HubUsername = auth.User.Username
		saved.HubRole = auth.User.Role
		saved.HubToken = encHubTok
		saved.FrpcUser = auth.Connection.FrpcUser
		saved.FrpcUserToken = encFrpcUserTok

		if auth.Connection.BindPort > 0 {
			saved.BindPort = auth.Connection.BindPort
		} else if saved.BindPort == 0 {
			saved.BindPort = 7000
		}
		if encFrpsTok != "" {
			saved.Token = encFrpsTok
		}
		saved.TLSOnly = auth.Connection.TLSOnly
		saved.VhostHTTPPort = auth.Connection.VhostHTTPPort
		saved.VhostHTTPSPort = auth.Connection.VhostHTTPSPort
		saved.SubdomainHost = auth.Connection.SubdomainHost
		saved.AllowPorts = auth.Connection.AllowPorts
		if auth.Connection.FrpsVersion != "" {
			saved.FrpVersion = auth.Connection.FrpsVersion
		}
		saved.UpdatedAt = now

		// Keep any local frpc client profiles bound to this node in sync with the logged-in account.
		for _, c := range st.Clients {
			if c.NodeID != saved.ID {
				continue
			}
			c.ServerAddr = saved.Host
			c.ServerPort = saved.BindPort
			c.Token = saved.Token
			c.User = saved.FrpcUser
			c.UserToken = saved.FrpcUserToken
			if saved.TLSOnly {
				c.TLSEnable = true
			}
			c.UpdatedAt = now
			cp := *c
			affectedClients = append(affectedClients, &cp)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for _, c := range affectedClients {
		if s.Runner.Status(ctx, c).Running {
			_ = s.Runner.Reload(ctx, c)
		}
	}

	view := s.toNodeView(saved)
	return &view, nil
}

func (s *Service) HubClientForNode(n *store.Node) (*hub.Client, error) {
	if !n.HubEnabled || strings.TrimSpace(n.HubURL) == "" {
		return nil, errors.New("该节点未启用 Hub 模式")
	}
	tok, err := s.Store.Decrypt(n.HubToken)
	if err != nil {
		return nil, err
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: 请先使用账号密码登录该远程服务端", ErrAuth)
	}
	return hub.NewClient(hub.ClientOptions{
		BaseURL:         n.HubURL,
		Token:           tok,
		CertFingerprint: n.HubCertFP,
	}), nil
}

func (s *Service) HubLogoutNode(ctx context.Context, idOrName string) (*NodeView, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	if hc, err := s.HubClientForNode(n); err == nil {
		_ = hc.Logout(ctx)
	}
	var updated *store.Node
	err = s.Store.Update(func(st *store.State) error {
		for _, item := range st.Nodes {
			if item.ID == n.ID {
				item.HubToken = ""
				item.HubUsername = ""
				item.HubRole = ""
				item.FrpcUser = ""
				item.FrpcUserToken = ""
				item.UpdatedAt = time.Now()
				cp := *item
				updated = &cp
				return nil
			}
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	v := s.toNodeView(updated)
	return &v, nil
}

func (s *Service) HubSyncNode(ctx context.Context, idOrName string) (*NodeView, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return nil, err
	}
	me, err := hc.Me(ctx)
	if err != nil {
		return nil, mapHubErr(err)
	}
	tok, _ := s.Store.Decrypt(n.HubToken)
	return s.saveHubAuthNode(ctx, n, "", n.HubURL, n.Host, n.HubPort, n.HubCertFP, &hub.AuthResult{
		Token:      tok,
		User:       me.User,
		Connection: me.Connection,
	})
}

func (s *Service) HubChangePassword(ctx context.Context, idOrName, oldPass, newPass string) error {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return err
	}
	newTok, err := hc.ChangePassword(ctx, oldPass, newPass)
	if err != nil {
		return mapHubErr(err)
	}
	encTok, err := s.Store.Encrypt(newTok)
	if err != nil {
		return err
	}
	return s.Store.Update(func(st *store.State) error {
		for _, item := range st.Nodes {
			if item.ID == n.ID {
				item.HubToken = encTok
				item.UpdatedAt = time.Now()
				return nil
			}
		}
		return ErrNotFound
	})
}

func (s *Service) HubRotateFrpcToken(ctx context.Context, idOrName string) (*NodeView, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return nil, err
	}
	conn, err := hc.RotateFrpcToken(ctx)
	if err != nil {
		return nil, mapHubErr(err)
	}
	tok, _ := s.Store.Decrypt(n.HubToken)
	return s.saveHubAuthNode(ctx, n, "", n.HubURL, n.Host, n.HubPort, n.HubCertFP, &hub.AuthResult{
		Token:      tok,
		User:       hub.PublicUser{Username: n.HubUsername, Role: n.HubRole},
		Connection: *conn,
	})
}

func (s *Service) HubListUsers(ctx context.Context, idOrName string) ([]hub.PublicUser, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return nil, err
	}
	users, err := hc.ListUsers(ctx)
	if err != nil {
		return nil, mapHubErr(err)
	}
	return users, nil
}

func (s *Service) HubUpdateUser(ctx context.Context, idOrName, userID string, role *string, disabled *bool) (*hub.PublicUser, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return nil, err
	}
	u, err := hc.UpdateUser(ctx, userID, role, disabled)
	if err != nil {
		return nil, mapHubErr(err)
	}
	return u, nil
}

func (s *Service) HubDeleteUser(ctx context.Context, idOrName, userID string) error {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return err
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		return err
	}
	if err := hc.DeleteUser(ctx, userID); err != nil {
		return mapHubErr(err)
	}
	return nil
}

// ---------- Unified Node Ops (route Hub nodes over HTTPS, legacy over SSH/Dashboard) ----------

func (s *Service) ClearOfflineProxies(ctx context.Context, idOrName string) error {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return err
	}
	if n.HubEnabled {
		hc, err := s.HubClientForNode(n)
		if err != nil {
			return err
		}
		return mapHubErr(hc.ClearOfflineProxies(ctx))
	}
	dc, err := s.DashboardForNode(n)
	if err != nil {
		return err
	}
	return dc.ClearOfflineProxies(ctx)
}

func (s *Service) NodeServiceAction(ctx context.Context, idOrName, action string) (string, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return "", err
	}
	if n.HubEnabled {
		if strings.EqualFold(strings.TrimSpace(action), "uninstall") {
			return "", errors.New("卸载回收远程 frps 必须通过「SSH 卸载回收」并提供 SSH 信息执行")
		}
		hc, err := s.HubClientForNode(n)
		if err != nil {
			return "", err
		}
		out, err := hc.FrpsService(ctx, action)
		if err != nil {
			return "", mapHubErr(err)
		}
		return out, nil
	}
	return deploy.RemoteServiceAction(ctx, s.Store, n, action)
}

func (s *Service) NodeLogs(ctx context.Context, idOrName string, lines int) (string, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return "", err
	}
	if n.HubEnabled {
		hc, err := s.HubClientForNode(n)
		if err != nil {
			return "", err
		}
		out, err := hc.FrpsLogs(ctx, lines)
		if err != nil {
			return "", mapHubErr(err)
		}
		return out, nil
	}
	return deploy.RemoteLogs(ctx, s.Store, n, lines)
}

func (s *Service) NodeReadConfig(ctx context.Context, idOrName string) (string, string, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return "", "", err
	}
	if n.HubEnabled {
		hc, err := s.HubClientForNode(n)
		if err != nil {
			return "", "", err
		}
		path, content, err := hc.FrpsGetConfig(ctx)
		if err != nil {
			return "", "", mapHubErr(err)
		}
		return path, content, nil
	}
	content, err := deploy.RemoteReadConfig(ctx, s.Store, n)
	if err != nil {
		return "", "", err
	}
	return n.ConfigPath, content, nil
}

func (s *Service) NodeWriteConfig(ctx context.Context, idOrName, content string, restart bool) error {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return err
	}
	if n.HubEnabled {
		hc, err := s.HubClientForNode(n)
		if err != nil {
			return err
		}
		if err := hc.FrpsPutConfig(ctx, content, restart); err != nil {
			return mapHubErr(err)
		}
		_, _ = s.HubSyncNode(ctx, n.ID)
		return nil
	}
	return deploy.RemoteWriteConfig(ctx, s.Store, n, content, restart)
}

func (s *Service) hubNodeOverview(ctx context.Context, n *store.Node) (*NodeOverview, error) {
	ov := &NodeOverview{
		Node:      s.toNodeView(n),
		Proxies:   []frp.ProxyInfo{},
		Clients:   []frp.ClientSummary{},
		UsedPorts: map[int]string{},
	}
	hc, err := s.HubClientForNode(n)
	if err != nil {
		ov.Error = err.Error()
		return ov, nil
	}
	hov, err := hc.Overview(ctx)
	if err != nil {
		ov.Error = mapHubErr(err).Error()
		return ov, nil
	}
	if hov.Error != "" {
		ov.Error = hov.Error
	} else {
		ov.Online = true
	}
	ov.Info = hov.ServerInfo
	if hov.Proxies != nil {
		ov.Proxies = hov.Proxies
	}
	if hov.Clients != nil {
		ov.Clients = hov.Clients
	}
	if hov.UsedPorts != nil {
		ov.UsedPorts = hov.UsedPorts
	}
	return ov, nil
}

// UninstallRemoteServer stops, removes, and reclaims a remote frps + frpdeck-hub
// deployment strictly over SSH.
func (s *Service) UninstallRemoteServer(ctx context.Context, req deploy.UninstallRequest, emit func(line string)) (*deploy.UninstallResult, error) {
	return deploy.UninstallServer(ctx, s.Store, req, emit)
}

func mapHubErr(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *hub.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case 401:
			return fmt.Errorf("%w: %s", ErrAuth, apiErr.Message)
		case 403:
			return fmt.Errorf("%w: %s", ErrAuth, apiErr.Message)
		case 404:
			return fmt.Errorf("%w: %s", ErrNotFound, apiErr.Message)
		case 409:
			return fmt.Errorf("%w: %s", ErrConflict, apiErr.Message)
		default:
			return errors.New(apiErr.Message)
		}
	}
	return err
}

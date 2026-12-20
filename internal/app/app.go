// Package app provides high-level operations shared by the HTTP API, Web UI,
// and CLI/Agent commands.
package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"frpdeck/internal/deploy"
	"frpdeck/internal/frp"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	ErrAuth     = errors.New("authentication failed")
)

type Service struct {
	Store  *store.Store
	Runner *frp.Runner

	sessMu   sync.RWMutex
	sessions map[string]time.Time
}

func New(st *store.Store) *Service {
	return &Service{
		Store:    st,
		Runner:   frp.NewRunner(st),
		sessions: map[string]time.Time{},
	}
}

// ---------- Admin Auth ----------

func (s *Service) AuthInitialized() (bool, error) {
	var init bool
	err := s.Store.Read(func(st *store.State) error {
		init = st.AdminPasswordHash != ""
		return nil
	})
	return init, err
}

func (s *Service) SetupAdminPassword(password string) error {
	if len(password) < 6 {
		return errors.New("管理员密码长度至少 6 位")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.Store.Update(func(st *store.State) error {
		if st.AdminPasswordHash != "" {
			return errors.New("管理员密码已初始化")
		}
		st.AdminPasswordHash = string(hash)
		return nil
	})
}

func (s *Service) ChangeAdminPassword(oldPass, newPass string) error {
	if len(newPass) < 6 {
		return errors.New("新密码长度至少 6 位")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if err := s.Store.Update(func(st *store.State) error {
		if st.AdminPasswordHash != "" {
			if err := bcrypt.CompareHashAndPassword([]byte(st.AdminPasswordHash), []byte(oldPass)); err != nil {
				return ErrAuth
			}
		}
		st.AdminPasswordHash = string(hash)
		return nil
	}); err != nil {
		return err
	}
	// Revoke all existing sessions whenever the admin password changes.
	s.RevokeAllSessions()
	return nil
}

func (s *Service) RevokeAllSessions() {
	s.sessMu.Lock()
	s.sessions = map[string]time.Time{}
	s.sessMu.Unlock()
}

func (s *Service) IssueSession() string {
	tok := randToken(32)
	s.sessMu.Lock()
	s.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
	s.sessMu.Unlock()
	return tok
}

func (s *Service) LoginAdmin(password string) (string, error) {
	var hash string
	if err := s.Store.Read(func(st *store.State) error {
		hash = st.AdminPasswordHash
		return nil
	}); err != nil {
		return "", err
	}
	if hash == "" {
		return "", errors.New("管理员尚未初始化，请先设置密码")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return "", ErrAuth
	}
	tok := randToken(32)
	s.sessMu.Lock()
	s.sessions[tok] = time.Now().Add(7 * 24 * time.Hour)
	s.sessMu.Unlock()
	return tok, nil
}

func (s *Service) LogoutSession(tok string) {
	s.sessMu.Lock()
	delete(s.sessions, tok)
	s.sessMu.Unlock()
}

func (s *Service) ValidateSession(tok string) bool {
	if tok == "" {
		return false
	}
	s.sessMu.RLock()
	exp, ok := s.sessions[tok]
	s.sessMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		s.LogoutSession(tok)
		return false
	}
	return true
}

func (s *Service) ValidateAPIToken(tok string) bool {
	if tok == "" {
		return false
	}
	expected, err := s.Store.EnsureAPIToken()
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

// ---------- Nodes (frps servers) ----------

// NodeView is safe to return to the UI / CLI (no SSH secrets leaked by default).
type NodeView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Local   bool   `json:"local,omitempty"` // deployed on the machine frpdeck runs on: no SSH needed
	SSHPort int    `json:"sshPort"`
	SSHUser string `json:"sshUser"`
	HasSSH  bool   `json:"hasSsh"` // ops can be run: over SSH, or locally for a local node
	// SSHAuth is how a remote node is logged into over SSH: "key", "password"
	// or "key+password". SSHKeyInfo says what the stored private key is (type,
	// fingerprint), and none of the key itself. An encrypted key is named
	// without being unlocked, so a PEM or PKCS#8 one tells only its format.
	SSHAuth        string        `json:"sshAuth,omitempty"`
	SSHKeyInfo     *sshx.KeyInfo `json:"sshKeyInfo,omitempty"`
	BindPort       int           `json:"bindPort"`
	DashboardURL   string        `json:"dashboardUrl"`
	DashboardPort  int           `json:"dashboardPort"`
	DashboardUser  string        `json:"dashboardUser"`
	DashboardTLS   bool          `json:"dashboardTls,omitempty"`
	TLSOnly        bool          `json:"tlsOnly,omitempty"`
	VhostHTTPPort  int           `json:"vhostHttpPort,omitempty"`
	VhostHTTPSPort int           `json:"vhostHttpsPort,omitempty"`
	SubdomainHost  string        `json:"subdomainHost,omitempty"`
	AllowPorts     string        `json:"allowPorts,omitempty"`
	FrpVersion     string        `json:"frpVersion"`
	InstallDir     string    `json:"installDir"`
	ConfigPath     string    `json:"configPath"`
	ServiceName    string    `json:"serviceName"`
	HubEnabled     bool      `json:"hubEnabled,omitempty"`
	HubURL         string    `json:"hubUrl,omitempty"`
	HubPort        int       `json:"hubPort,omitempty"`
	HubServiceName string    `json:"hubServiceName,omitempty"`
	HubCertFP      string    `json:"hubCertFingerprint,omitempty"`
	HubUsername    string    `json:"hubUsername,omitempty"`
	HubRole        string    `json:"hubRole,omitempty"`
	HubLoggedIn    bool      `json:"hubLoggedIn,omitempty"`
	FrpcUser       string    `json:"frpcUser,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// NodeCredentials reveals decrypted connection credentials on explicit request.
type NodeCredentials struct {
	NodeID        string `json:"nodeId"`
	Host          string `json:"host"`
	BindPort      int    `json:"bindPort"`
	Token         string `json:"token"`
	DashboardURL  string `json:"dashboardUrl"`
	DashboardUser string `json:"dashboardUser"`
	DashboardPass string `json:"dashboardPassword"`
}

func (s *Service) toNodeView(n *store.Node) NodeView {
	v := NodeView{
		ID:             n.ID,
		Name:           n.Name,
		Host:           n.Host,
		Local:          n.Local,
		SSHPort:        n.SSHPort,
		SSHUser:        n.SSHUser,
		HasSSH:         n.Local || (n.SSHUser != "" && (n.SSHPassword != "" || n.SSHKey != "")),
		BindPort:       n.BindPort,
		DashboardURL:   n.DashboardURL(),
		DashboardPort:  n.DashboardPort,
		DashboardUser:  n.DashboardUser,
		DashboardTLS:   n.DashboardTLS,
		TLSOnly:        n.TLSOnly,
		VhostHTTPPort:  n.VhostHTTPPort,
		VhostHTTPSPort: n.VhostHTTPSPort,
		SubdomainHost:  n.SubdomainHost,
		AllowPorts:     n.AllowPorts,
		FrpVersion:     n.FrpVersion,
		InstallDir:     n.InstallDir,
		ConfigPath:     n.ConfigPath,
		ServiceName:    n.ServiceName,
		HubEnabled:     n.HubEnabled,
		HubURL:         n.HubURL,
		HubPort:        n.HubPort,
		HubServiceName: n.HubServiceName,
		HubCertFP:      n.HubCertFP,
		HubUsername:    n.HubUsername,
		HubRole:        n.HubRole,
		HubLoggedIn:    n.HubEnabled && n.HubToken != "",
		FrpcUser:       n.FrpcUser,
		CreatedAt:      n.CreatedAt,
		UpdatedAt:      n.UpdatedAt,
	}
	v.SSHAuth = sshAuthOf(n)
	if n.SSHKey != "" {
		if key, err := s.Store.Decrypt(n.SSHKey); err == nil {
			if info, err := sshx.InspectKey(key, ""); err == nil || sshx.IsKeyError(err) {
				v.SSHKeyInfo = &info
			}
		}
	}
	return v
}

// sshAuthOf says which stored credentials a remote node logs in with.
func sshAuthOf(n *store.Node) string {
	if n.Local {
		return ""
	}
	switch {
	case n.SSHKey != "" && n.SSHPassword != "":
		return "key+password"
	case n.SSHKey != "":
		return "key"
	case n.SSHPassword != "":
		return "password"
	}
	return ""
}

func (s *Service) ListNodes() ([]NodeView, error) {
	var out []NodeView
	err := s.Store.Read(func(st *store.State) error {
		out = make([]NodeView, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			out = append(out, s.toNodeView(n))
		}
		return nil
	})
	return out, err
}

func (s *Service) FindNode(idOrName string) (*store.Node, error) {
	var found *store.Node
	err := s.Store.Read(func(st *store.State) error {
		// 1. Exact ID match always wins.
		for _, n := range st.Nodes {
			if n.ID == idOrName {
				cp := *n
				found = &cp
				return nil
			}
		}
		// 2. Exact Name match.
		var byName []*store.Node
		for _, n := range st.Nodes {
			if n.Name == idOrName {
				byName = append(byName, n)
			}
		}
		if len(byName) == 1 {
			cp := *byName[0]
			found = &cp
			return nil
		}
		if len(byName) > 1 {
			return fmt.Errorf("%w: 存在多个名为 %q 的节点，请使用节点 ID", ErrConflict, idOrName)
		}
		// 3. Exact Host match if unambiguous.
		var byHost []*store.Node
		for _, n := range st.Nodes {
			if n.Host == idOrName {
				byHost = append(byHost, n)
			}
		}
		if len(byHost) == 1 {
			cp := *byHost[0]
			found = &cp
			return nil
		}
		if len(byHost) > 1 {
			return fmt.Errorf("%w: 存在多个主机地址为 %q 的节点，请使用节点 ID 或名称", ErrConflict, idOrName)
		}
		return ErrNotFound
	})
	return found, err
}

func (s *Service) GetNodeView(idOrName string) (*NodeView, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	v := s.toNodeView(n)
	return &v, nil
}

func (s *Service) GetNodeCredentials(idOrName string) (*NodeCredentials, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	tok, err := s.Store.Decrypt(n.Token)
	if err != nil {
		return nil, err
	}
	dpass, err := s.Store.Decrypt(n.DashboardPass)
	if err != nil {
		return nil, err
	}
	return &NodeCredentials{
		NodeID:        n.ID,
		Host:          n.Host,
		BindPort:      n.BindPort,
		Token:         tok,
		DashboardURL:  n.DashboardURL(),
		DashboardUser: n.DashboardUser,
		DashboardPass: dpass,
	}, nil
}

type NodeLoginRequest struct {
	Name          string `json:"name"`
	Host          string `json:"host"`
	BindPort      int    `json:"bindPort"`
	DashboardPort int    `json:"dashboardPort"`
	DashboardUser string `json:"dashboardUser"`
	DashboardPass string `json:"dashboardPassword"`
	DashboardTLS  bool   `json:"dashboardTls"`
	Token         string `json:"token"`
	TLSOnly       bool   `json:"tlsOnly"`
	// Local: the frps runs on this machine, so service and config operations are
	// done here rather than over SSH. Host then defaults to 127.0.0.1.
	Local        *bool  `json:"local,omitempty"`
	SudoPassword string `json:"sudoPassword,omitempty"`

	// Optional SSH credentials for remote config/service ops
	SSHPort     int    `json:"sshPort,omitempty"`
	SSHUser     string `json:"sshUser,omitempty"`
	SSHPassword string `json:"sshPassword,omitempty"`
	SSHKey      string `json:"sshKey,omitempty"`
	SSHKeyPass  string `json:"sshKeyPass,omitempty"`
	SSHInsecure bool   `json:"sshInsecure,omitempty"`
	InstallDir  string `json:"installDir,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	SkipVerify  bool   `json:"skipVerify,omitempty"`
}

// LoginAndAddNode authenticates against an existing frps Dashboard with its
// username/password, fetches its serverinfo, and saves it as a managed node.
func (s *Service) LoginAndAddNode(ctx context.Context, req NodeLoginRequest) (*NodeView, *frp.ServerInfo, error) {
	req.Host = strings.TrimSpace(req.Host)
	req.Name = strings.TrimSpace(req.Name)
	local := req.Local != nil && *req.Local
	if req.Host == "" {
		if !local {
			return nil, nil, errors.New("host 不能为空")
		}
		req.Host = deploy.LocalHost
	}
	if req.DashboardPort == 0 {
		req.DashboardPort = 7500
	}
	if req.Name == "" {
		req.Name = req.Host
		if local && req.Host == deploy.LocalHost {
			req.Name = "local"
		}
	}
	// A private key is checked before anything else is done: one that cannot be
	// read, or that is locked and came without its passphrase, is reported now
	// rather than by the first operation that needs it.
	if req.SSHKey != "" {
		if _, err := sshx.ParseKey(req.SSHKey, req.SSHKeyPass); err != nil {
			return nil, nil, err
		}
	}
	scheme := "http"
	if req.DashboardTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(req.Host, strconv.Itoa(req.DashboardPort)))

	var info *frp.ServerInfo
	if !req.SkipVerify {
		dc := frp.NewDashboardClient(baseURL, req.DashboardUser, req.DashboardPass, true)
		var err error
		info, err = dc.ServerInfo(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("登录 frps 服务端失败: %w", err)
		}
		if req.BindPort == 0 && info.BindPort > 0 {
			req.BindPort = info.BindPort
		}
	}
	if req.BindPort == 0 {
		req.BindPort = 7000
	}

	encPass, err := s.Store.Encrypt(req.DashboardPass)
	if err != nil {
		return nil, nil, err
	}
	encTok, err := s.Store.Encrypt(req.Token)
	if err != nil {
		return nil, nil, err
	}
	encSSHPass, err := s.Store.Encrypt(req.SSHPassword)
	if err != nil {
		return nil, nil, err
	}
	encSSHKey, err := s.Store.Encrypt(req.SSHKey)
	if err != nil {
		return nil, nil, err
	}
	encSSHKeyPass, err := s.Store.Encrypt(req.SSHKeyPass)
	if err != nil {
		return nil, nil, err
	}
	encSudo, err := s.Store.Encrypt(req.SudoPassword)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	node := &store.Node{
		ID:            store.NewID("node"),
		Name:          req.Name,
		Host:          req.Host,
		Local:         local,
		SSHPort:       defaultInt(req.SSHPort, 22),
		SSHUser:       req.SSHUser,
		SSHPassword:   encSSHPass,
		SSHKey:        encSSHKey,
		SSHKeyPass:    encSSHKeyPass,
		SudoPassword:  encSudo,
		SSHInsecure:   req.SSHInsecure,
		BindPort:      req.BindPort,
		DashboardPort: req.DashboardPort,
		DashboardUser: req.DashboardUser,
		DashboardPass: encPass,
		DashboardTLS:  req.DashboardTLS,
		Token:         encTok,
		TLSOnly:       req.TLSOnly,
		InstallDir:    defaultStr(req.InstallDir, "/opt/frpdeck-frps"),
		ServiceName:   defaultStr(req.ServiceName, "frps"),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if info != nil {
		node.FrpVersion = info.Version
		node.VhostHTTPPort = info.VhostHTTPPort
		node.VhostHTTPSPort = info.VhostHTTPSPort
		node.SubdomainHost = info.SubdomainHost
		node.AllowPorts = info.AllowPortsStr
		node.TLSOnly = info.TLSForce || node.TLSOnly
	}
	if err := s.Store.Update(func(st *store.State) error {
		for _, ex := range st.Nodes {
			if ex.Name == node.Name {
				return fmt.Errorf("%w: 节点名称 %q 已存在", ErrConflict, node.Name)
			}
		}
		st.Nodes = append(st.Nodes, node)
		return nil
	}); err != nil {
		return nil, nil, err
	}
	view := s.toNodeView(node)
	return &view, info, nil
}

type NodeUpdateRequest struct {
	Name          string `json:"name,omitempty"`
	Host          string `json:"host,omitempty"`
	BindPort      int    `json:"bindPort,omitempty"`
	DashboardPort int    `json:"dashboardPort,omitempty"`
	DashboardUser string `json:"dashboardUser,omitempty"`
	DashboardPass string `json:"dashboardPassword,omitempty"`
	DashboardTLS  *bool  `json:"dashboardTls,omitempty"`
	Token         string `json:"token,omitempty"`
	TLSOnly       *bool  `json:"tlsOnly,omitempty"`
	Local         *bool  `json:"local,omitempty"` // this machine (no SSH) or a remote host

	SSHPort      int    `json:"sshPort,omitempty"`
	SSHUser      string `json:"sshUser,omitempty"`
	SSHPassword  string `json:"sshPassword,omitempty"`
	SSHKey       string `json:"sshKey,omitempty"`
	SSHKeyPass   string `json:"sshKeyPass,omitempty"`
	SudoPassword string `json:"sudoPassword,omitempty"`
	SSHInsecure  *bool  `json:"sshInsecure,omitempty"`
	InstallDir   string `json:"installDir,omitempty"`
	ServiceName  string `json:"serviceName,omitempty"`
}

func (s *Service) UpdateNode(idOrName string, req NodeUpdateRequest) (*NodeView, error) {
	target, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	var updated *store.Node
	err = s.Store.Update(func(st *store.State) error {
		if req.Name != "" {
			for _, other := range st.Nodes {
				if other.ID != target.ID && other.Name == req.Name {
					return fmt.Errorf("%w: 节点名称 %q 已被占用", ErrConflict, req.Name)
				}
			}
		}
		for _, n := range st.Nodes {
			if n.ID != target.ID {
				continue
			}
			if req.Name != "" {
				n.Name = strings.TrimSpace(req.Name)
			}
			if req.Host != "" {
				n.Host = strings.TrimSpace(req.Host)
			}
			if req.BindPort > 0 {
				n.BindPort = req.BindPort
			}
			if req.DashboardPort > 0 {
				n.DashboardPort = req.DashboardPort
			}
			if req.DashboardUser != "" {
				n.DashboardUser = req.DashboardUser
			}
			if req.DashboardPass != "" {
				enc, err := s.Store.Encrypt(req.DashboardPass)
				if err != nil {
					return err
				}
				n.DashboardPass = enc
			}
			if req.DashboardTLS != nil {
				n.DashboardTLS = *req.DashboardTLS
			}
			if req.Token != "" {
				enc, err := s.Store.Encrypt(req.Token)
				if err != nil {
					return err
				}
				n.Token = enc
			}
			if req.TLSOnly != nil {
				n.TLSOnly = *req.TLSOnly
			}
			if req.Local != nil {
				n.Local = *req.Local
			}
			if req.SSHPort > 0 {
				n.SSHPort = req.SSHPort
			}
			if req.SSHUser != "" {
				n.SSHUser = req.SSHUser
			}
			if req.SSHPassword != "" {
				enc, err := s.Store.Encrypt(req.SSHPassword)
				if err != nil {
					return err
				}
				n.SSHPassword = enc
			}
			if err := keyChange(s.Store, n, req); err != nil {
				return err
			}
			if req.SSHKey != "" {
				enc, err := s.Store.Encrypt(req.SSHKey)
				if err != nil {
					return err
				}
				n.SSHKey = enc
			}
			if req.SSHKeyPass != "" {
				enc, err := s.Store.Encrypt(req.SSHKeyPass)
				if err != nil {
					return err
				}
				n.SSHKeyPass = enc
			}
			if req.SudoPassword != "" {
				enc, err := s.Store.Encrypt(req.SudoPassword)
				if err != nil {
					return err
				}
				n.SudoPassword = enc
			}
			if req.SSHInsecure != nil {
				n.SSHInsecure = *req.SSHInsecure
			}
			if req.InstallDir != "" {
				n.InstallDir = req.InstallDir
			}
			if req.ServiceName != "" {
				n.ServiceName = req.ServiceName
			}
			n.UpdatedAt = time.Now()
			cp := *n
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	v := s.toNodeView(updated)
	return &v, nil
}

// keyChange checks the private key and passphrase an update would store,
// against each other and against what stays as it is: a new key that comes
// without a passphrase is opened with the stored one, and a passphrase that
// comes without a key has to open the stored key. Nothing is changed until
// they fit.
func keyChange(st *store.Store, n *store.Node, req NodeUpdateRequest) error {
	if req.SSHKey != "" {
		pass := req.SSHKeyPass
		if pass == "" {
			var err error
			if pass, err = st.Decrypt(n.SSHKeyPass); err != nil {
				return err
			}
		}
		_, err := sshx.ParseKey(req.SSHKey, pass)
		return err
	}
	if req.SSHKeyPass != "" {
		if n.SSHKey == "" {
			return fmt.Errorf("%w：该节点还没有保存私钥，不能只设置私钥口令；请同时提供私钥", sshx.ErrKeyUnusable)
		}
		key, err := st.Decrypt(n.SSHKey)
		if err != nil {
			return err
		}
		if _, err := sshx.ParseKey(key, req.SSHKeyPass); err != nil {
			return fmt.Errorf("新的私钥口令打不开已保存的私钥：%w", err)
		}
	}
	return nil
}

func (s *Service) DeleteNode(idOrName string) error {
	target, err := s.FindNode(idOrName)
	if err != nil {
		return err
	}
	return s.Store.Update(func(st *store.State) error {
		for i, n := range st.Nodes {
			if n.ID == target.ID {
				st.Nodes = append(st.Nodes[:i], st.Nodes[i+1:]...)
				return nil
			}
		}
		return ErrNotFound
	})
}

func (s *Service) DashboardForNode(n *store.Node) (*frp.DashboardClient, error) {
	pass, err := s.Store.Decrypt(n.DashboardPass)
	if err != nil {
		return nil, err
	}
	return frp.NewDashboardClient(n.DashboardURL(), n.DashboardUser, pass, true), nil
}

type NodeOverview struct {
	Node      NodeView            `json:"node"`
	Online    bool                `json:"online"`
	Error     string              `json:"error,omitempty"`
	Info      *frp.ServerInfo     `json:"serverInfo,omitempty"`
	Proxies   []frp.ProxyInfo     `json:"proxies"`
	Clients   []frp.ClientSummary `json:"clients"`
	UsedPorts map[int]string      `json:"usedPorts"`
}

func (s *Service) NodeOverview(ctx context.Context, idOrName string) (*NodeOverview, error) {
	n, err := s.FindNode(idOrName)
	if err != nil {
		return nil, err
	}
	if n.HubEnabled {
		return s.hubNodeOverview(ctx, n)
	}
	dc, err := s.DashboardForNode(n)
	if err != nil {
		return nil, err
	}
	ov := &NodeOverview{
		Node:      s.toNodeView(n),
		Proxies:   []frp.ProxyInfo{},
		Clients:   []frp.ClientSummary{},
		UsedPorts: map[int]string{},
	}
	info, err := dc.ServerInfo(ctx)
	if err != nil {
		ov.Error = err.Error()
		return ov, nil
	}
	ov.Online = true
	ov.Info = info
	if proxies, err := dc.AllProxies(ctx); err == nil && proxies != nil {
		ov.Proxies = proxies
		ov.UsedPorts = frp.UsedRemotePorts(proxies)
	}
	if clients, err := dc.Clients(ctx); err == nil && clients != nil {
		ov.Clients = clients
	}
	return ov, nil
}

func (s *Service) TestSSH(ctx context.Context, req deploy.ServerRequest) (map[string]any, error) {
	if req.Local {
		return s.probeLocal(ctx, req)
	}
	sshc, err := sshx.Dial(ctx, sshx.Target{
		Host:           req.Host,
		Port:           defaultInt(req.SSHPort, 22),
		User:           defaultStr(req.SSHUser, "root"),
		Password:       req.SSHPassword,
		PrivateKey:     req.SSHKey,
		KeyPassphrase:  req.SSHKeyPass,
		Insecure:       req.SSHInsecure,
		KnownHostsPath: s.Store.KnownHostsPath(),
	})
	if err != nil {
		return nil, err
	}
	defer sshc.Close()

	res, err := sshc.Run(ctx, `printf '%s|%s|%s|%s' "$(uname -s)" "$(uname -m)" "$(whoami)" "$(command -v systemctl || true)"`)
	if err != nil {
		return nil, err
	}
	info := targetFacts(strings.Split(strings.TrimSpace(res.Stdout), "|"))
	info["host"] = req.Host
	// A connection test is where an operator finds out that the machine already
	// runs an frps, before a deploy does. The probe is read-only.
	if info["hasSystemd"] == true {
		req.SSHPort, req.SSHUser = defaultInt(req.SSHPort, 22), defaultStr(req.SSHUser, "root")
		if scan, err := deploy.ProbeServer(ctx, s.Store, sshc, req); err != nil {
			info["scanError"] = err.Error()
		} else {
			info["scan"] = scan
		}
	}
	return info, nil
}

// targetFacts turns "os|arch|user|path of systemctl" into what a connection test
// reports about the machine it reached.
func targetFacts(parts []string) map[string]any {
	info := map[string]any{"connected": true}
	if len(parts) < 4 {
		return info
	}
	goos, arch := frp.DetectRemotePlatform(parts[0], parts[1])
	info["os"] = goos
	info["arch"] = arch
	info["user"] = parts[2]
	info["hasSystemd"] = strings.TrimSpace(parts[3]) != ""
	return info
}

// probeLocal is the connection test for this machine: the same facts, then the
// same read-only probe an SSH connection test runs. No SSH is involved, and
// nothing is modified; the probe runs as root when frpdeck is root or has sudo.
func (s *Service) probeLocal(ctx context.Context, req deploy.ServerRequest) (map[string]any, error) {
	parts, err := deploy.LocalFacts(ctx)
	if err != nil {
		return nil, err
	}
	info := targetFacts(parts)
	info["local"] = true
	info["root"] = os.Geteuid() == 0
	// The address the service is reached under, as the caller gave it or the default.
	if req.Host == "" {
		req.Host = deploy.LocalHost
	}
	info["host"] = req.Host
	if info["hasSystemd"] == true {
		if scan, err := deploy.ProbeLocal(ctx, s.Store, req); err != nil {
			info["scanError"] = err.Error()
		} else {
			info["scan"] = scan
		}
	}
	return info, nil
}

// ---------- Clients (built-in frpc + local systemd service) ----------

type ClientView struct {
	ID           string                     `json:"id"`
	Name         string                     `json:"name"`
	NodeID       string                     `json:"nodeId,omitempty"`
	ServerAddr   string                     `json:"serverAddr"`
	ServerPort   int                        `json:"serverPort"`
	User         string                     `json:"user,omitempty"`
	TLSEnable    bool                       `json:"tlsEnable,omitempty"`
	AdminPort    int                        `json:"adminPort"`
	Proxies      []ProxyInput               `json:"proxies"`
	Visitors     []VisitorInput             `json:"visitors,omitempty"`
	FrpVersion   string                     `json:"frpVersion"`
	AutoStart    bool                       `json:"autoStart"`
	Builtin      *frp.RunnerStatus          `json:"builtin"`
	LocalService *deploy.LocalServiceStatus `json:"localService"`
	CreatedAt    time.Time                  `json:"createdAt"`
	UpdatedAt    time.Time                  `json:"updatedAt"`
}

type ProxyInput struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	LocalIP       string   `json:"localIp,omitempty"`
	LocalPort     int      `json:"localPort"`
	RemotePort    int      `json:"remotePort,omitempty"`
	CustomDomains []string `json:"customDomains,omitempty"`
	Subdomain     string   `json:"subdomain,omitempty"`
	SecretKey     string   `json:"secretKey,omitempty"`
	Group         string   `json:"group,omitempty"`
}

type VisitorInput struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	ServerName string `json:"serverName"`
	SecretKey  string `json:"secretKey,omitempty"`
	BindAddr   string `json:"bindAddr,omitempty"`
	BindPort   int    `json:"bindPort"`
}

type ClientUpsertRequest struct {
	Name       string         `json:"name"`
	NodeID     string         `json:"nodeId,omitempty"`
	ServerAddr string         `json:"serverAddr,omitempty"`
	ServerPort int            `json:"serverPort,omitempty"`
	Token      string         `json:"token,omitempty"`
	TLSEnable  *bool          `json:"tlsEnable,omitempty"`
	FrpVersion string         `json:"frpVersion,omitempty"`
	AutoStart  *bool          `json:"autoStart,omitempty"`
	Proxies    []ProxyInput   `json:"proxies"`
	Visitors   []VisitorInput `json:"visitors,omitempty"`
}

func (s *Service) FindClient(idOrName string) (*store.Client, error) {
	var found *store.Client
	err := s.Store.Read(func(st *store.State) error {
		for _, c := range st.Clients {
			if c.ID == idOrName {
				cp := *c
				found = &cp
				return nil
			}
		}
		var byName []*store.Client
		for _, c := range st.Clients {
			if c.Name == idOrName {
				byName = append(byName, c)
			}
		}
		if len(byName) == 1 {
			cp := *byName[0]
			found = &cp
			return nil
		}
		if len(byName) > 1 {
			return fmt.Errorf("%w: 存在多个名为 %q 的客户端，请使用客户端 ID", ErrConflict, idOrName)
		}
		return ErrNotFound
	})
	return found, err
}

func (s *Service) toClientView(ctx context.Context, c *store.Client) ClientView {
	proxies := make([]ProxyInput, 0, len(c.Proxies))
	for _, p := range c.Proxies {
		sk, _ := s.Store.Decrypt(p.SecretKey)
		proxies = append(proxies, ProxyInput{
			Name:          p.Name,
			Type:          p.Type,
			LocalIP:       p.LocalIP,
			LocalPort:     p.LocalPort,
			RemotePort:    p.RemotePort,
			CustomDomains: p.CustomDomains,
			Subdomain:     p.Subdomain,
			SecretKey:     sk,
			Group:         p.Group,
		})
	}
	visitors := make([]VisitorInput, 0, len(c.Visitors))
	for _, v := range c.Visitors {
		sk, _ := s.Store.Decrypt(v.SecretKey)
		visitors = append(visitors, VisitorInput{
			Name:       v.Name,
			Type:       v.Type,
			ServerName: v.ServerName,
			SecretKey:  sk,
			BindAddr:   v.BindAddr,
			BindPort:   v.BindPort,
		})
	}
	return ClientView{
		ID:           c.ID,
		Name:         c.Name,
		NodeID:       c.NodeID,
		ServerAddr:   c.ServerAddr,
		ServerPort:   c.ServerPort,
		User:         c.User,
		TLSEnable:    c.TLSEnable,
		AdminPort:    c.AdminPort,
		Proxies:      proxies,
		Visitors:     visitors,
		FrpVersion:   c.FrpVersion,
		AutoStart:    c.AutoStart,
		Builtin:      s.Runner.Status(ctx, c),
		LocalService: deploy.LocalClientStatus(ctx, c),
		CreatedAt:    c.CreatedAt,
		UpdatedAt:    c.UpdatedAt,
	}
}

func (s *Service) ListClients(ctx context.Context) ([]ClientView, error) {
	var raw []*store.Client
	if err := s.Store.Read(func(st *store.State) error {
		for _, c := range st.Clients {
			cp := *c
			raw = append(raw, &cp)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]ClientView, 0, len(raw))
	for _, c := range raw {
		out = append(out, s.toClientView(ctx, c))
	}
	return out, nil
}

func (s *Service) GetClientView(ctx context.Context, idOrName string) (*ClientView, error) {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return nil, err
	}
	v := s.toClientView(ctx, c)
	return &v, nil
}

func (s *Service) CreateClient(ctx context.Context, req ClientUpsertRequest) (*ClientView, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return nil, errors.New("客户端名称不能为空")
	}

	serverAddr := strings.TrimSpace(req.ServerAddr)
	serverPort := req.ServerPort
	token := req.Token
	frpcUser := ""
	frpcUserToken := ""
	tlsEnable := req.TLSEnable != nil && *req.TLSEnable
	autoStart := req.AutoStart != nil && *req.AutoStart
	frpVersion := req.FrpVersion

	if req.NodeID != "" {
		n, err := s.FindNode(req.NodeID)
		if err != nil {
			return nil, fmt.Errorf("关联的服务端节点不存在: %s", req.NodeID)
		}
		req.NodeID = n.ID
		if n.HubEnabled {
			if n.HubToken == "" || n.FrpcUser == "" || n.FrpcUserToken == "" {
				return nil, fmt.Errorf("%w: 请先用账号密码登录远程节点 %q，再创建穿透客户端", ErrAuth, n.Name)
			}
			frpcUser = n.FrpcUser
			frpcUserToken, _ = s.Store.Decrypt(n.FrpcUserToken)
		}
		if serverAddr == "" {
			serverAddr = n.Host
		}
		if serverPort == 0 {
			serverPort = n.BindPort
		}
		if token == "" {
			token, _ = s.Store.Decrypt(n.Token)
		}
		if req.TLSEnable == nil && n.TLSOnly {
			tlsEnable = true
		}
		if frpVersion == "" {
			frpVersion = n.FrpVersion
		}
	}
	if serverAddr == "" {
		return nil, errors.New("请指定 nodeId 或 serverAddr")
	}
	if serverPort == 0 {
		serverPort = 7000
	}

	proxies, err := s.encodeProxies(req.Proxies)
	if err != nil {
		return nil, err
	}
	visitors, err := s.encodeVisitors(req.Visitors)
	if err != nil {
		return nil, err
	}
	encTok, err := s.Store.Encrypt(token)
	if err != nil {
		return nil, err
	}
	encUserTok, err := s.Store.Encrypt(frpcUserToken)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	c := &store.Client{
		ID:         store.NewID("cli"),
		Name:       req.Name,
		NodeID:     req.NodeID,
		ServerAddr: serverAddr,
		ServerPort: serverPort,
		User:       frpcUser,
		UserToken:  encUserTok,
		Token:      encTok,
		TLSEnable:  tlsEnable,
		Proxies:    proxies,
		Visitors:   visitors,
		FrpVersion: frpVersion,
		AutoStart:  autoStart,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	// Validate generated TOML upfront.
	opts, err := frp.PlainClientOpts(s.Store, c, "")
	if err != nil {
		return nil, err
	}
	if _, err := frp.RenderClientTOML(opts); err != nil {
		return nil, err
	}

	if err := s.Store.Update(func(st *store.State) error {
		for _, ex := range st.Clients {
			if ex.Name == c.Name {
				return fmt.Errorf("%w: 客户端名称 %q 已存在", ErrConflict, c.Name)
			}
		}
		st.Clients = append(st.Clients, c)
		return nil
	}); err != nil {
		return nil, err
	}
	v := s.toClientView(ctx, c)
	return &v, nil
}

func (s *Service) UpdateClient(ctx context.Context, idOrName string, req ClientUpsertRequest) (*ClientView, error) {
	existing, err := s.FindClient(idOrName)
	if err != nil {
		return nil, err
	}
	var updated *store.Client
	err = s.Store.Update(func(st *store.State) error {
		if req.Name != "" {
			trimmed := strings.TrimSpace(req.Name)
			for _, other := range st.Clients {
				if other.ID != existing.ID && other.Name == trimmed {
					return fmt.Errorf("%w: 客户端名称 %q 已被占用", ErrConflict, trimmed)
				}
			}
		}
		for _, c := range st.Clients {
			if c.ID != existing.ID {
				continue
			}
			if req.Name != "" {
				c.Name = strings.TrimSpace(req.Name)
			}
			if req.NodeID != "" && req.NodeID != c.NodeID {
				for _, n := range st.Nodes {
					if n.ID == req.NodeID || n.Name == req.NodeID {
						if n.HubEnabled && (n.HubToken == "" || n.FrpcUser == "" || n.FrpcUserToken == "") {
							return fmt.Errorf("%w: 请先用账号密码登录远程节点 %q", ErrAuth, n.Name)
						}
						c.NodeID = n.ID
						if req.ServerAddr == "" {
							c.ServerAddr = n.Host
						}
						if req.ServerPort == 0 {
							c.ServerPort = n.BindPort
						}
						if req.Token == "" {
							c.Token = n.Token
						}
						if n.HubEnabled {
							c.User = n.FrpcUser
							c.UserToken = n.FrpcUserToken
						} else {
							c.User = ""
							c.UserToken = ""
						}
						break
					}
				}
			}
			if req.ServerAddr != "" {
				c.ServerAddr = strings.TrimSpace(req.ServerAddr)
			}
			if req.ServerPort > 0 {
				c.ServerPort = req.ServerPort
			}
			if req.Token != "" {
				enc, err := s.Store.Encrypt(req.Token)
				if err != nil {
					return err
				}
				c.Token = enc
			}
			if req.TLSEnable != nil {
				c.TLSEnable = *req.TLSEnable
			}
			if req.AutoStart != nil {
				c.AutoStart = *req.AutoStart
			}
			if req.FrpVersion != "" {
				c.FrpVersion = req.FrpVersion
			}
			if req.Proxies != nil {
				ps, err := s.encodeProxies(req.Proxies)
				if err != nil {
					return err
				}
				c.Proxies = ps
			}
			if req.Visitors != nil {
				vs, err := s.encodeVisitors(req.Visitors)
				if err != nil {
					return err
				}
				c.Visitors = vs
			}
			opts, err := frp.PlainClientOpts(s.Store, c, "")
			if err != nil {
				return err
			}
			if _, err := frp.RenderClientTOML(opts); err != nil {
				return err
			}
			c.UpdatedAt = time.Now()
			cp := *c
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	// If built-in runner is active, hot-reload it automatically.
	if s.Runner.Status(ctx, updated).Running {
		_ = s.Runner.Reload(ctx, updated)
	}
	v := s.toClientView(ctx, updated)
	return &v, nil
}

func (s *Service) AddProxy(ctx context.Context, clientIDOrName string, p ProxyInput) (*ClientView, error) {
	c, err := s.FindClient(clientIDOrName)
	if err != nil {
		return nil, err
	}
	if p.LocalIP == "" {
		p.LocalIP = "127.0.0.1"
	}
	if p.Type == "" {
		p.Type = "tcp"
	}

	// Precheck remote port conflicts on the target frps node (best effort over Hub or Dashboard API).
	if p.RemotePort > 0 && (p.Type == "tcp" || p.Type == "udp") && c.NodeID != "" {
		if n, err := s.FindNode(c.NodeID); err == nil {
			if n.HubEnabled {
				if hc, err := s.HubClientForNode(n); err == nil {
					qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
					hov, qerr := hc.Overview(qctx)
					cancel()
					if qerr == nil && hov != nil && hov.UsedPorts != nil {
						if holder, taken := hov.UsedPorts[p.RemotePort]; taken && holder != p.Name && holder != c.User+"."+p.Name {
							return nil, fmt.Errorf("%w: 远端 %s 端口 %d 已被在线隧道 %q 占用", ErrConflict, p.Type, p.RemotePort, holder)
						}
					}
				}
			} else if dc, err := s.DashboardForNode(n); err == nil {
				qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				proxies, qerr := dc.AllProxies(qctx)
				cancel()
				if qerr == nil {
					for _, rp := range proxies {
						if rp.Status != "online" || rp.Type != p.Type {
							continue
						}
						if rp.Name == p.Name {
							continue
						}
						if rp.Conf != nil {
							if v, ok := rp.Conf["remotePort"]; ok {
								if f, ok := v.(float64); ok && int(f) == p.RemotePort {
									return nil, fmt.Errorf("%w: 远端 %s 端口 %d 已被在线隧道 %q 占用", ErrConflict, p.Type, p.RemotePort, rp.Name)
								}
							}
						}
					}
				}
			}
		}
	}

	encSK, err := s.Store.Encrypt(p.SecretKey)
	if err != nil {
		return nil, err
	}
	newProxy := store.Proxy{
		Name:          p.Name,
		Type:          p.Type,
		LocalIP:       p.LocalIP,
		LocalPort:     p.LocalPort,
		RemotePort:    p.RemotePort,
		CustomDomains: p.CustomDomains,
		Subdomain:     p.Subdomain,
		SecretKey:     encSK,
		Group:         p.Group,
	}

	var updated *store.Client
	err = s.Store.Update(func(st *store.State) error {
		// Check local remotePort conflicts across clients targeting the same frps server.
		if newProxy.RemotePort > 0 && (newProxy.Type == "tcp" || newProxy.Type == "udp") {
			for _, other := range st.Clients {
				if other.ServerAddr != c.ServerAddr || other.ServerPort != c.ServerPort {
					continue
				}
				for _, ex := range other.Proxies {
					if other.ID == c.ID && ex.Name == newProxy.Name {
						continue
					}
					if ex.Type == newProxy.Type && ex.RemotePort == newProxy.RemotePort {
						return fmt.Errorf("%w: 远端 %s 端口 %d 已被本地客户端 %q 的隧道 %q 使用",
							ErrConflict, newProxy.Type, newProxy.RemotePort, other.Name, ex.Name)
					}
				}
			}
		}

		for _, item := range st.Clients {
			if item.ID != c.ID {
				continue
			}
			replaced := false
			for i, ex := range item.Proxies {
				if ex.Name == newProxy.Name {
					item.Proxies[i] = newProxy
					replaced = true
					break
				}
			}
			if !replaced {
				item.Proxies = append(item.Proxies, newProxy)
			}
			opts, err := frp.PlainClientOpts(s.Store, item, "")
			if err != nil {
				return err
			}
			if _, err := frp.RenderClientTOML(opts); err != nil {
				return err
			}
			item.UpdatedAt = time.Now()
			cp := *item
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	if s.Runner.Status(ctx, updated).Running {
		if err := s.Runner.Reload(ctx, updated); err != nil {
			return nil, fmt.Errorf("隧道已保存，但热重载运行中客户端失败: %w", err)
		}
	}
	v := s.toClientView(ctx, updated)
	return &v, nil
}

func (s *Service) RemoveProxy(ctx context.Context, clientIDOrName, proxyName string) (*ClientView, error) {
	c, err := s.FindClient(clientIDOrName)
	if err != nil {
		return nil, err
	}
	var updated *store.Client
	err = s.Store.Update(func(st *store.State) error {
		for _, item := range st.Clients {
			if item.ID != c.ID {
				continue
			}
			found := false
			for i, ex := range item.Proxies {
				if ex.Name == proxyName {
					item.Proxies = append(item.Proxies[:i], item.Proxies[i+1:]...)
					found = true
					break
				}
			}
			if !found {
				return ErrNotFound
			}
			item.UpdatedAt = time.Now()
			cp := *item
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	if s.Runner.Status(ctx, updated).Running {
		_ = s.Runner.Reload(ctx, updated)
	}
	v := s.toClientView(ctx, updated)
	return &v, nil
}

func (s *Service) AddVisitor(ctx context.Context, clientIDOrName string, v VisitorInput) (*ClientView, error) {
	c, err := s.FindClient(clientIDOrName)
	if err != nil {
		return nil, err
	}
	if v.Type == "" {
		v.Type = "stcp"
	}
	if v.BindAddr == "" {
		v.BindAddr = "127.0.0.1"
	}
	encSK, err := s.Store.Encrypt(v.SecretKey)
	if err != nil {
		return nil, err
	}
	newVis := store.Visitor{
		Name:       strings.TrimSpace(v.Name),
		Type:       v.Type,
		ServerName: strings.TrimSpace(v.ServerName),
		SecretKey:  encSK,
		BindAddr:   v.BindAddr,
		BindPort:   v.BindPort,
	}

	var updated *store.Client
	err = s.Store.Update(func(st *store.State) error {
		for _, item := range st.Clients {
			if item.ID != c.ID {
				continue
			}
			replaced := false
			for i, ex := range item.Visitors {
				if ex.Name == newVis.Name {
					item.Visitors[i] = newVis
					replaced = true
					break
				}
			}
			if !replaced {
				item.Visitors = append(item.Visitors, newVis)
			}
			opts, err := frp.PlainClientOpts(s.Store, item, "")
			if err != nil {
				return err
			}
			if _, err := frp.RenderClientTOML(opts); err != nil {
				return err
			}
			item.UpdatedAt = time.Now()
			cp := *item
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	if s.Runner.Status(ctx, updated).Running {
		if err := s.Runner.Reload(ctx, updated); err != nil {
			return nil, fmt.Errorf("访问器已保存，但热重载运行中客户端失败: %w", err)
		}
	}
	view := s.toClientView(ctx, updated)
	return &view, nil
}

func (s *Service) RemoveVisitor(ctx context.Context, clientIDOrName, visitorName string) (*ClientView, error) {
	c, err := s.FindClient(clientIDOrName)
	if err != nil {
		return nil, err
	}
	var updated *store.Client
	err = s.Store.Update(func(st *store.State) error {
		for _, item := range st.Clients {
			if item.ID != c.ID {
				continue
			}
			found := false
			for i, ex := range item.Visitors {
				if ex.Name == visitorName {
					item.Visitors = append(item.Visitors[:i], item.Visitors[i+1:]...)
					found = true
					break
				}
			}
			if !found {
				return ErrNotFound
			}
			item.UpdatedAt = time.Now()
			cp := *item
			updated = &cp
			return nil
		}
		return ErrNotFound
	})
	if err != nil {
		return nil, err
	}
	if s.Runner.Status(ctx, updated).Running {
		_ = s.Runner.Reload(ctx, updated)
	}
	view := s.toClientView(ctx, updated)
	return &view, nil
}

func (s *Service) DeleteClient(ctx context.Context, idOrName string) error {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return err
	}
	_ = s.Runner.Stop(ctx, c)
	if c.LocalService != nil && c.LocalService.Installed {
		if _, err := deploy.LocalClientAction(ctx, s.Store, c, "uninstall", ""); err != nil {
			return fmt.Errorf("卸载关联的本地 systemd 服务失败（请先执行卸载或提供 sudo 权限）: %w", err)
		}
	}
	if err := s.Store.Update(func(st *store.State) error {
		for i, item := range st.Clients {
			if item.ID == c.ID {
				st.Clients = append(st.Clients[:i], st.Clients[i+1:]...)
				return nil
			}
		}
		return ErrNotFound
	}); err != nil {
		return err
	}
	_ = os.RemoveAll(s.Store.ClientDir(c.ID))
	_ = os.Remove(filepath.Join(s.Store.LogDir(), "client-"+c.ID+".log"))
	return nil
}

func (s *Service) StartBuiltinClient(ctx context.Context, idOrName string) (*frp.RunnerStatus, error) {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return nil, err
	}
	if c.LocalService != nil && c.LocalService.Installed {
		if ls := deploy.LocalClientStatus(ctx, c); ls.Active {
			return nil, fmt.Errorf("%w: 客户端 %q 的本地 systemd 服务 (%s) 正在运行，请先停止本地服务再启动内置 frpc", ErrConflict, c.Name, ls.ServiceName)
		}
	}
	var mirror string
	_ = s.Store.Read(func(st *store.State) error {
		mirror = st.Settings.Mirror
		return nil
	})
	return s.Runner.Start(ctx, c, mirror, nil)
}

func (s *Service) DeployLocalClient(ctx context.Context, idOrName string, opts deploy.LocalDeployOpts) (*deploy.LocalDeployResult, error) {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return nil, err
	}
	stoppedBuiltin := false
	if s.Runner.Status(ctx, c).Running {
		_ = s.Runner.Stop(ctx, c)
		stoppedBuiltin = true
	}
	res, err := deploy.DeployLocalClient(ctx, s.Store, c, opts)
	if err != nil {
		return nil, err
	}
	if stoppedBuiltin {
		res.Note = "已自动停止同配置的内置 frpc；" + res.Note
	}
	return res, nil
}

// StartAutoStartClients launches built-in frpc processes for clients marked AutoStart.
func (s *Service) StartAutoStartClients(ctx context.Context, logf func(string, ...any)) {
	var ids []string
	_ = s.Store.Read(func(st *store.State) error {
		for _, c := range st.Clients {
			if c.AutoStart {
				ids = append(ids, c.ID)
			}
		}
		return nil
	})
	for _, id := range ids {
		if _, err := s.StartBuiltinClient(ctx, id); err != nil && logf != nil {
			logf("autoStart client %s skipped/failed: %v", id, err)
		}
	}
}

func (s *Service) StopBuiltinClient(ctx context.Context, idOrName string) error {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return err
	}
	return s.Runner.Stop(ctx, c)
}

func (s *Service) ReloadBuiltinClient(ctx context.Context, idOrName string) error {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return err
	}
	return s.Runner.Reload(ctx, c)
}

func (s *Service) RenderClientTOML(idOrName string) (string, error) {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return "", err
	}
	opts, err := frp.PlainClientOpts(s.Store, c, "")
	if err != nil {
		return "", err
	}
	return frp.RenderClientTOML(opts)
}

func (s *Service) RenderClientInstallScript(idOrName string) (string, error) {
	c, err := s.FindClient(idOrName)
	if err != nil {
		return "", err
	}
	var mirror string
	_ = s.Store.Read(func(st *store.State) error {
		mirror = st.Settings.Mirror
		return nil
	})
	return deploy.RenderInstallScript(s.Store, c, mirror)
}

func (s *Service) Settings() (store.Settings, error) {
	var set store.Settings
	err := s.Store.Read(func(st *store.State) error {
		set = st.Settings
		return nil
	})
	return set, err
}

func (s *Service) UpdateSettings(set store.Settings) (store.Settings, error) {
	err := s.Store.Update(func(st *store.State) error {
		st.Settings = set
		return nil
	})
	return set, err
}

func (s *Service) encodeProxies(in []ProxyInput) ([]store.Proxy, error) {
	out := make([]store.Proxy, 0, len(in))
	for _, p := range in {
		encSK, err := s.Store.Encrypt(p.SecretKey)
		if err != nil {
			return nil, err
		}
		if p.Type == "" {
			p.Type = "tcp"
		}
		if p.LocalIP == "" {
			p.LocalIP = "127.0.0.1"
		}
		out = append(out, store.Proxy{
			Name:          p.Name,
			Type:          p.Type,
			LocalIP:       p.LocalIP,
			LocalPort:     p.LocalPort,
			RemotePort:    p.RemotePort,
			CustomDomains: p.CustomDomains,
			Subdomain:     p.Subdomain,
			SecretKey:     encSK,
			Group:         p.Group,
		})
	}
	return out, nil
}

func (s *Service) encodeVisitors(in []VisitorInput) ([]store.Visitor, error) {
	out := make([]store.Visitor, 0, len(in))
	for _, v := range in {
		encSK, err := s.Store.Encrypt(v.SecretKey)
		if err != nil {
			return nil, err
		}
		if v.Type == "" {
			v.Type = "stcp"
		}
		if v.BindAddr == "" {
			v.BindAddr = "127.0.0.1"
		}
		out = append(out, store.Visitor{
			Name:       v.Name,
			Type:       v.Type,
			ServerName: v.ServerName,
			SecretKey:  encSK,
			BindAddr:   v.BindAddr,
			BindPort:   v.BindPort,
		})
	}
	return out, nil
}

func randToken(n int) string {
	buf := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func defaultInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

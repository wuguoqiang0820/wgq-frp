package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/hub"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// SSHRegisterRequest connects to a deployed Linux server over SSH and registers
// a new Hub account ("admin" or "user") locally in the remote Hub store.
type SSHRegisterRequest struct {
	NodeID       string `json:"nodeId,omitempty"`
	Name         string `json:"name,omitempty"`
	Host         string `json:"host"`
	SSHPort      int    `json:"sshPort"`
	SSHUser      string `json:"sshUser"`
	SSHPassword  string `json:"sshPassword,omitempty"`
	SSHKey       string `json:"sshKey,omitempty"`
	SSHKeyPass   string `json:"sshKeyPass,omitempty"`
	SudoPassword string `json:"sudoPassword,omitempty"`
	SSHInsecure  bool   `json:"sshInsecure,omitempty"`

	Username   string `json:"username"`
	Password   string `json:"password"`
	Role       string `json:"role,omitempty"` // "admin" | "user" | "" (default: first=admin, subsequent=user)
	InstallDir string `json:"installDir,omitempty"`
}

// SSHRegisterResult carries the newly created Hub user and the discovered Hub
// endpoint so the local client can immediately log in over HTTPS without SSH.
type SSHRegisterResult struct {
	Host               string         `json:"host"`
	HubURL             string         `json:"hubUrl"`
	HubPort            int            `json:"hubPort"`
	HubCertFingerprint string         `json:"hubCertFingerprint,omitempty"`
	BindPort           int            `json:"bindPort"`
	User               hub.PublicUser `json:"user"`
}

// RegisterAccountViaSSH connects over SSH to an already-deployed frpdeck-hub
// server and registers a new admin or standard user account.
func RegisterAccountViaSSH(ctx context.Context, st *store.Store, req SSHRegisterRequest) (*SSHRegisterResult, error) {
	req.Host = strings.TrimSpace(req.Host)
	req.Username = strings.TrimSpace(req.Username)
	req.Role = strings.TrimSpace(strings.ToLower(req.Role))
	if req.Host == "" {
		return nil, errors.New("通过 SSH 注册账号必须提供服务器地址 (host)")
	}
	if err := validateHost(req.Host); err != nil {
		return nil, err
	}
	if req.Username == "" {
		return nil, errors.New("用户名不能为空")
	}
	if len(req.Password) < 6 {
		return nil, errors.New("密码长度至少 6 位")
	}
	if req.Role != "" && req.Role != hub.RoleAdmin && req.Role != hub.RoleUser {
		return nil, errors.New("账号角色仅支持 admin（管理员）或 user（普通用户）")
	}
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if strings.TrimSpace(req.SSHUser) == "" {
		req.SSHUser = "root"
	}
	if req.SudoPassword == "" && req.SSHPassword != "" {
		req.SudoPassword = req.SSHPassword
	}

	var knownHosts string
	if st != nil {
		knownHosts = st.KnownHostsPath()
	}
	sshc, err := sshx.Dial(ctx, sshx.Target{
		Host:           req.Host,
		Port:           req.SSHPort,
		User:           req.SSHUser,
		Password:       req.SSHPassword,
		PrivateKey:     req.SSHKey,
		KeyPassphrase:  req.SSHKeyPass,
		Insecure:       req.SSHInsecure,
		KnownHostsPath: knownHosts,
	})
	if err != nil {
		return nil, err
	}
	defer sshc.Close()

	return registerAccountConnected(ctx, sshc, req)
}

func registerAccountConnected(ctx context.Context, sshc remoteExec, req SSHRegisterRequest) (*SSHRegisterResult, error) {
	hubBin, hubCfg, err := discoverRemoteHub(ctx, sshc, req.InstallDir, req.SudoPassword)
	if err != nil {
		return nil, err
	}
	return runRemoteHubRegister(ctx, sshc, req.Host, hubBin, hubCfg, req.Username, req.Password, req.Role, req.SudoPassword)
}

// discoverRemoteHub locates the installed frpdeck binary and hub.json on the
// remote Linux host.
func discoverRemoteHub(ctx context.Context, sshc remoteExec, installDir, sudoPass string) (hubBin, hubCfg string, err error) {
	dir := strings.TrimSpace(installDir)
	if dir == "" {
		dir = "/opt/frpdeck-frps"
	}
	script := fmt.Sprintf(`
if [ -x %s ] && [ -f %s ]; then
  printf 'FOUND|%%s|%%s\n' %s %s
  exit 0
fi
for uf in /etc/systemd/system/*-hub.service /etc/systemd/system/frpdeck-hub*.service; do
  [ -f "$uf" ] || continue
  line=$(grep -m1 '^ExecStart=' "$uf" 2>/dev/null | cut -d= -f2-)
  bin=$(printf '%%s' "$line" | awk '{print $1}')
  cfg=$(printf '%%s' "$line" | sed -n 's/.*--config[= ]\+\([^ ]*\).*/\1/p')
  if [ -n "$bin" ] && [ -n "$cfg" ] && [ -f "$cfg" ]; then
    printf 'FOUND|%%s|%%s\n' "$bin" "$cfg"
    exit 0
  fi
done
echo "NOT_FOUND"
`, sq(filepath.Join(dir, "frpdeck")), sq(filepath.Join(dir, "hub", "hub.json")),
		sq(filepath.Join(dir, "frpdeck")), sq(filepath.Join(dir, "hub", "hub.json")))

	res, err := sshc.RunSudo(ctx, script, sudoPass)
	if err != nil {
		return "", "", fmt.Errorf("探测远程 frpdeck-hub 失败: %w", err)
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "FOUND|") {
			parts := strings.SplitN(line, "|", 3)
			if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
				return parts[1], parts[2], nil
			}
		}
	}
	return "", "", errors.New("目标服务器尚未部署 frpdeck-hub，请先通过 SSH 部署远程服务端")
}

// runRemoteHubRegister writes the password to a 0600 temporary file (never on
// the command line or in ps), invokes `<hubBin> hub register` via sudo, and
// immediately removes the temporary file.
func runRemoteHubRegister(ctx context.Context, sshc remoteExec, host, hubBin, hubCfg, username, password, role, sudoPass string) (*SSHRegisterResult, error) {
	tmpPw := fmt.Sprintf("/tmp/frpdeck-reg-%d", time.Now().UnixNano())
	if err := sshc.Upload(ctx, bytes.NewReader([]byte(password)), tmpPw, 0o600); err != nil {
		return nil, fmt.Errorf("传递注册凭证失败: %w", err)
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = sshc.Run(rctx, "rm -f "+sq(tmpPw))
	}()

	var cmd strings.Builder
	fmt.Fprintf(&cmd, "%s hub register --config %s --user %s --password-file %s --json",
		sq(hubBin), sq(hubCfg), sq(username), sq(tmpPw))
	if role != "" {
		fmt.Fprintf(&cmd, " --role %s", sq(role))
	}

	res, err := sshc.RunSudo(ctx, cmd.String(), sudoPass)
	if err != nil {
		return nil, fmt.Errorf("远程注册账号失败: %w", err)
	}

	var env struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Data  struct {
			User            hub.PublicUser `json:"user"`
			HubPort         int            `json:"hubPort"`
			BindPort        int            `json:"bindPort"`
			DisableTLS      bool           `json:"disableTls"`
			CertFingerprint string         `json:"certFingerprint"`
		} `json:"data"`
	}
	rawJSON := extractJSONEnvelope(res.Stdout)
	if err := json.Unmarshal([]byte(rawJSON), &env); err != nil {
		if !res.OK() {
			return nil, fmt.Errorf("远程注册账号失败: %s", res.Output())
		}
		return nil, fmt.Errorf("解析远程注册结果失败: %w (%s)", err, strings.TrimSpace(res.Output()))
	}
	if !env.OK {
		msg := strings.TrimSpace(env.Error)
		if msg == "" {
			msg = res.Output()
		}
		return nil, errors.New(msg)
	}

	hubPort := env.Data.HubPort
	if hubPort <= 0 {
		hubPort = hub.DefaultHubPort
	}
	scheme := "https"
	if env.Data.DisableTLS {
		scheme = "http"
	}
	hubURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(hubPort)))
	return &SSHRegisterResult{
		Host:               host,
		HubURL:             hubURL,
		HubPort:            hubPort,
		HubCertFingerprint: hub.NormalizeFingerprint(env.Data.CertFingerprint),
		BindPort:           env.Data.BindPort,
		User:               env.Data.User,
	}, nil
}

// extractJSONEnvelope strips any shell login profile chatter before the JSON object.
func extractJSONEnvelope(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return strings.TrimSpace(s)
}

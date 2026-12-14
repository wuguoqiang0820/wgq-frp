// Package deploy automates installing, configuring, upgrading and removing frps
// on remote Linux servers over SSH, and installing/managing frpc locally as a
// Linux systemd service (user or system mode).
package deploy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

type ServerRequest struct {
	Name string `json:"name"`

	Host         string `json:"host"`
	SSHPort      int    `json:"sshPort"`
	SSHUser      string `json:"sshUser"`
	SSHPassword  string `json:"sshPassword,omitempty"`
	SSHKey       string `json:"sshKey,omitempty"`
	SSHKeyPass   string `json:"sshKeyPass,omitempty"`
	SudoPassword string `json:"sudoPassword,omitempty"`
	SSHInsecure  bool   `json:"sshInsecure,omitempty"`

	FrpVersion     string `json:"frpVersion,omitempty"`
	Mirror         string `json:"mirror,omitempty"`
	BindPort       int    `json:"bindPort,omitempty"`
	DashboardPort  int    `json:"dashboardPort,omitempty"`
	DashboardUser  string `json:"dashboardUser,omitempty"`
	DashboardPass  string `json:"dashboardPassword,omitempty"`
	Token          string `json:"token,omitempty"`
	TLSOnly        bool   `json:"tlsOnly,omitempty"`
	VhostHTTPPort  int    `json:"vhostHttpPort,omitempty"`
	VhostHTTPSPort int    `json:"vhostHttpsPort,omitempty"`
	SubdomainHost  string `json:"subdomainHost,omitempty"`
	AllowPorts     string `json:"allowPorts,omitempty"`

	InstallDir   string `json:"installDir,omitempty"`
	ServiceName  string `json:"serviceName,omitempty"`
	OpenFirewall bool   `json:"openFirewall,omitempty"`
	SaveSSH      bool   `json:"saveSsh,omitempty"` // default true via handler if unset
}

type ServerResult struct {
	NodeID        string   `json:"nodeId"`
	Name          string   `json:"name"`
	Host          string   `json:"host"`
	BindPort      int      `json:"bindPort"`
	Token         string   `json:"token"`
	DashboardURL  string   `json:"dashboardUrl"`
	DashboardPort int      `json:"dashboardPort"`
	DashboardUser string   `json:"dashboardUser"`
	DashboardPass string   `json:"dashboardPassword"`
	VhostHTTP     int      `json:"vhostHttpPort,omitempty"`
	VhostHTTPS    int      `json:"vhostHttpsPort,omitempty"`
	SubdomainHost string   `json:"subdomainHost,omitempty"`
	AllowPorts    string   `json:"allowPorts,omitempty"`
	FrpVersion    string   `json:"frpVersion"`
	ServiceName   string   `json:"serviceName"`
	ConfigPath    string   `json:"configPath"`
	PortsToOpen   []string `json:"portsToOpen"`
	HealthOK      bool     `json:"healthOk"`
	HealthNote    string   `json:"healthNote,omitempty"`
	Logs          []string `json:"logs"`
}

func (r *ServerRequest) applyDefaults(st *store.Store) {
	if r.SSHPort == 0 {
		r.SSHPort = 22
	}
	if r.SSHUser == "" {
		r.SSHUser = "root"
	}
	if r.Name == "" {
		r.Name = r.Host
	}
	if r.BindPort == 0 {
		r.BindPort = 7000
	}
	if r.DashboardPort == 0 {
		r.DashboardPort = 7500
	}
	if r.DashboardUser == "" {
		r.DashboardUser = "admin"
	}
	if r.DashboardPass == "" {
		r.DashboardPass = randomSecret(14)
	}
	if r.Token == "" {
		r.Token = randomSecret(24)
	}
	if r.InstallDir == "" {
		r.InstallDir = "/opt/frpdeck-frps"
	}
	if r.ServiceName == "" {
		r.ServiceName = "frps"
	}
	if r.SudoPassword == "" && r.SSHPassword != "" {
		r.SudoPassword = r.SSHPassword
	}
	if r.Mirror == "" || r.FrpVersion == "" {
		_ = st.Read(func(state *store.State) error {
			if r.Mirror == "" {
				r.Mirror = state.Settings.Mirror
			}
			if r.FrpVersion == "" {
				r.FrpVersion = state.Settings.FrpVersion
			}
			return nil
		})
	}
}

// DeployServer connects via SSH, installs frps + systemd unit, verifies it, and
// stores the managed node in the store.
func DeployServer(ctx context.Context, st *store.Store, req ServerRequest, emit func(line string)) (*ServerResult, error) {
	req.applyDefaults(st)
	var logs []string
	logf := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		logs = append(logs, msg)
		if emit != nil {
			emit(msg)
		}
	}

	req.Host = strings.TrimSpace(req.Host)
	req.InstallDir = strings.TrimSpace(req.InstallDir)
	req.ServiceName = strings.TrimSpace(req.ServiceName)
	if err := validateServiceName(req.ServiceName); err != nil {
		return nil, err
	}
	if err := validateHost(req.Host); err != nil {
		return nil, err
	}
	if err := validateInstallDir(req.InstallDir); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.AllowPorts) != "" {
		if err := frp.ValidateAllowPorts(req.AllowPorts); err != nil {
			return nil, err
		}
	}

	logf("[1/7] 连接 SSH %s@%s:%d ...", req.SSHUser, req.Host, req.SSHPort)
	sshc, err := sshx.Dial(ctx, sshx.Target{
		Host:           req.Host,
		Port:           req.SSHPort,
		User:           req.SSHUser,
		Password:       req.SSHPassword,
		PrivateKey:     req.SSHKey,
		KeyPassphrase:  req.SSHKeyPass,
		Insecure:       req.SSHInsecure,
		KnownHostsPath: st.KnownHostsPath(),
	})
	if err != nil {
		return nil, err
	}
	defer sshc.Close()

	logf("[2/7] 探测目标机器平台与 systemd 环境 ...")
	probeRes, err := sshc.Run(ctx, `printf '%s|%s|%s' "$(uname -s)" "$(uname -m)" "$(command -v systemctl || true)"`)
	if err != nil || !probeRes.OK() {
		return nil, fmt.Errorf("探测目标系统失败: %v %s", err, probeRes.Output())
	}
	parts := strings.Split(strings.TrimSpace(probeRes.Stdout), "|")
	if len(parts) < 3 {
		return nil, fmt.Errorf("无法解析目标平台信息: %q", probeRes.Stdout)
	}
	goos, arch := frp.DetectRemotePlatform(parts[0], parts[1])
	if goos != "linux" {
		return nil, fmt.Errorf("当前一键部署仅支持 Linux 目标机，检测到: %s", parts[0])
	}
	if strings.TrimSpace(parts[2]) == "" {
		return nil, errors.New("目标机器未安装 systemd，暂不支持自动注册服务")
	}
	logf("      平台: %s/%s (systemd 可用)", goos, arch)

	// Check port conflicts against non-frps processes.
	checkPorts := []int{req.BindPort, req.DashboardPort}
	if req.VhostHTTPPort > 0 {
		checkPorts = append(checkPorts, req.VhostHTTPPort)
	}
	if req.VhostHTTPSPort > 0 {
		checkPorts = append(checkPorts, req.VhostHTTPSPort)
	}
	if conflict, err := checkRemotePorts(ctx, sshc, checkPorts); err == nil && conflict != "" {
		logf("      注意: 检测到端口监听: %s", conflict)
	}

	logf("[3/7] 准备 frps 二进制 (版本=%s, %s/%s) ...", versionLabel(req.FrpVersion), goos, arch)
	ar, err := frp.EnsureArchive(ctx, st.CacheDir(), req.FrpVersion, goos, arch, req.Mirror, func(f string, a ...any) {
		logf("      "+f, a...)
	})
	if err != nil {
		return nil, err
	}
	frpsBin, err := frp.ExtractBinary(ar.Path, goos, "frps")
	if err != nil {
		return nil, fmt.Errorf("解包 frps 失败: %w", err)
	}
	req.FrpVersion = ar.Version

	logf("[4/7] 上传 frps (%d KB) 到 %s ...", len(frpsBin)/1024, req.InstallDir)
	binPath := filepath.Join(req.InstallDir, "frps")
	cfgPath := filepath.Join(req.InstallDir, "frps.toml")
	logPath := filepath.Join(req.InstallDir, "frps.log")

	// Stop existing service if updating in place so binary replacement succeeds cleanly.
	// If the update fails midway, restore the previous running state.
	prevActive := false
	if res, err := sshc.Run(ctx, "systemctl is-active "+req.ServiceName+" 2>/dev/null || true"); err == nil {
		prevActive = strings.TrimSpace(res.Stdout) == "active"
	}
	_, _ = sshc.RunSudo(ctx, fmt.Sprintf("systemctl stop %s 2>/dev/null || true", req.ServiceName), req.SudoPassword)
	deployedOK := false
	defer func() {
		if !deployedOK && prevActive {
			rctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, _ = sshc.RunSudo(rctx, fmt.Sprintf("systemctl start %s 2>/dev/null || true", req.ServiceName), req.SudoPassword)
		}
	}()

	tmpBin := fmt.Sprintf("/tmp/frps-%d", time.Now().UnixNano())
	if err := sshc.Upload(ctx, bytes.NewReader(frpsBin), tmpBin, 0o755); err != nil {
		return nil, fmt.Errorf("上传 frps 失败: %w", err)
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = sshc.Run(rctx, "rm -f "+sq(tmpBin))
	}()
	installCmd := fmt.Sprintf("mkdir -p %s && install -m 0755 %s %s && rm -f %s",
		sq(req.InstallDir), sq(tmpBin), sq(binPath), sq(tmpBin))
	if res, err := sshc.RunSudo(ctx, installCmd, req.SudoPassword); err != nil || !res.OK() {
		return nil, fmt.Errorf("安装 frps 二进制失败: %v %s", err, res.Output())
	}

	logf("[5/7] 写入配置 %s 并校验 ...", cfgPath)
	tomlContent, err := frp.RenderServerTOML(frp.ServerRenderOpts{
		BindAddr:       "0.0.0.0",
		BindPort:       req.BindPort,
		Token:          req.Token,
		DashboardAddr:  "0.0.0.0",
		DashboardPort:  req.DashboardPort,
		DashboardUser:  req.DashboardUser,
		DashboardPass:  req.DashboardPass,
		TLSOnly:        req.TLSOnly,
		VhostHTTPPort:  req.VhostHTTPPort,
		VhostHTTPSPort: req.VhostHTTPSPort,
		SubdomainHost:  req.SubdomainHost,
		AllowPorts:     req.AllowPorts,
		LogPath:        logPath,
	})
	if err != nil {
		return nil, err
	}
	if err := sshc.WriteFile(ctx, cfgPath, []byte(tomlContent), 0o600, true, req.SudoPassword); err != nil {
		return nil, fmt.Errorf("写入 frps.toml 失败: %w", err)
	}
	if res, err := sshc.RunSudo(ctx, fmt.Sprintf("%s verify -c %s", sq(binPath), sq(cfgPath)), req.SudoPassword); err != nil || !res.OK() {
		return nil, fmt.Errorf("远端 frps 配置校验失败: %v %s", err, res.Output())
	}

	logf("[6/7] 注册并启动 systemd 服务 %s.service ...", req.ServiceName)
	unit := renderServerUnit(req.ServiceName, binPath, cfgPath, req.InstallDir)
	unitPath := fmt.Sprintf("/etc/systemd/system/%s.service", req.ServiceName)
	if err := sshc.WriteFile(ctx, unitPath, []byte(unit), 0o644, true, req.SudoPassword); err != nil {
		return nil, fmt.Errorf("写入 systemd unit 失败: %w", err)
	}
	startCmd := fmt.Sprintf("systemctl daemon-reload && systemctl enable --now %s && systemctl is-active %s",
		req.ServiceName, req.ServiceName)
	if res, err := sshc.RunSudo(ctx, startCmd, req.SudoPassword); err != nil || !res.OK() {
		diag, _ := sshc.RunSudo(ctx, fmt.Sprintf("journalctl -u %s -n 25 --no-pager", req.ServiceName), req.SudoPassword)
		return nil, fmt.Errorf("启动 systemd 服务失败: %s\n%s", res.Output(), diag.Output())
	}
	deployedOK = true

	portsToOpen := buildPortsList(req)
	if req.OpenFirewall {
		logf("      正在尝试放行本机防火墙端口 (%s) ...", strings.Join(portsToOpen, ", "))
		fwMsg := openRemoteFirewall(ctx, sshc, req, req.SudoPassword)
		logf("      防火墙: %s", fwMsg)
	}

	logf("[7/7] 健康检查与自动纳管 ...")
	// Verify locally on the remote host first (works even if cloud security group is still closed).
	// Pass credentials via curl -K - on stdin so they never show up in `ps` / /proc/cmdline.
	curlCfg := fmt.Sprintf("user = %s\n", curlQuote(req.DashboardUser+":"+req.DashboardPass))
	localCheckCmd := fmt.Sprintf("curl -fsS -K - http://127.0.0.1:%d/api/serverinfo >/dev/null && echo OK || echo FAIL",
		req.DashboardPort)
	localCheck, _ := sshc.RunInput(ctx, localCheckCmd, curlCfg)

	// Then probe from this machine directly over the network.
	dashHostPort := net.JoinHostPort(req.Host, strconv.Itoa(req.DashboardPort))
	dashURL := "http://" + dashHostPort
	dc := frp.NewDashboardClient(dashURL, req.DashboardUser, req.DashboardPass, true)
	healthOK := false
	healthNote := ""
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := dc.ServerInfo(ctx); err == nil {
			healthOK = true
			break
		} else {
			healthNote = err.Error()
		}
		time.Sleep(500 * time.Millisecond)
	}
	if healthOK {
		healthNote = "公网 Dashboard API 连通正常"
		logf("      公网验收通过: %s", dashURL)
	} else if strings.TrimSpace(localCheck.Stdout) == "OK" {
		healthNote = fmt.Sprintf("frps 已在目标机正常运行，但本机无法直连 %s；请在云厂商安全组/防火墙放行端口: %s",
			dashHostPort, strings.Join(portsToOpen, ", "))
		logf("      警告: %s", healthNote)
	} else {
		logf("      警告: 健康检查未通过: %s", healthNote)
	}

	// Persist node in store (update existing node if host+bindPort match).
	node, err := upsertNodeFromDeploy(st, req, cfgPath)
	if err != nil {
		return nil, fmt.Errorf("部署成功但保存节点信息失败: %w", err)
	}
	logf("部署完成！节点已自动纳管 (id=%s)", node.ID)

	return &ServerResult{
		NodeID:        node.ID,
		Name:          node.Name,
		Host:          node.Host,
		BindPort:      node.BindPort,
		Token:         req.Token,
		DashboardURL:  node.DashboardURL(),
		DashboardPort: node.DashboardPort,
		DashboardUser: node.DashboardUser,
		DashboardPass: req.DashboardPass,
		VhostHTTP:     node.VhostHTTPPort,
		VhostHTTPS:    node.VhostHTTPSPort,
		SubdomainHost: node.SubdomainHost,
		AllowPorts:    node.AllowPorts,
		FrpVersion:    node.FrpVersion,
		ServiceName:   node.ServiceName,
		ConfigPath:    node.ConfigPath,
		PortsToOpen:   portsToOpen,
		HealthOK:      healthOK,
		HealthNote:    healthNote,
		Logs:          logs,
	}, nil
}

func upsertNodeFromDeploy(st *store.Store, req ServerRequest, cfgPath string) (*store.Node, error) {
	encTok, err := st.Encrypt(req.Token)
	if err != nil {
		return nil, err
	}
	encDashPass, err := st.Encrypt(req.DashboardPass)
	if err != nil {
		return nil, err
	}
	var encSSHPass, encSSHKey, encSSHKeyPass, encSudoPass store.Secret
	if req.SaveSSH {
		if encSSHPass, err = st.Encrypt(req.SSHPassword); err != nil {
			return nil, err
		}
		if encSSHKey, err = st.Encrypt(req.SSHKey); err != nil {
			return nil, err
		}
		if encSSHKeyPass, err = st.Encrypt(req.SSHKeyPass); err != nil {
			return nil, err
		}
		if encSudoPass, err = st.Encrypt(req.SudoPassword); err != nil {
			return nil, err
		}
	}

	now := time.Now()
	var saved *store.Node
	err = st.Update(func(state *store.State) error {
		for _, n := range state.Nodes {
			if n.Host == req.Host && n.BindPort == req.BindPort {
				saved = n
				break
			}
		}
		if saved == nil {
			saved = &store.Node{
				ID:        store.NewID("node"),
				CreatedAt: now,
			}
			state.Nodes = append(state.Nodes, saved)
		}
		saved.Name = req.Name
		saved.Host = req.Host
		saved.SSHPort = req.SSHPort
		saved.SSHUser = req.SSHUser
		saved.SSHInsecure = req.SSHInsecure
		if req.SaveSSH {
			saved.SSHPassword = encSSHPass
			saved.SSHKey = encSSHKey
			saved.SSHKeyPass = encSSHKeyPass
			saved.SudoPassword = encSudoPass
		}
		saved.BindPort = req.BindPort
		saved.DashboardPort = req.DashboardPort
		saved.DashboardUser = req.DashboardUser
		saved.DashboardPass = encDashPass
		saved.Token = encTok
		saved.TLSOnly = req.TLSOnly
		saved.VhostHTTPPort = req.VhostHTTPPort
		saved.VhostHTTPSPort = req.VhostHTTPSPort
		saved.SubdomainHost = req.SubdomainHost
		saved.AllowPorts = req.AllowPorts
		saved.FrpVersion = req.FrpVersion
		saved.InstallDir = req.InstallDir
		saved.ConfigPath = cfgPath
		saved.ServiceName = req.ServiceName
		saved.Firewall = req.OpenFirewall
		saved.UpdatedAt = now
		return nil
	})
	return saved, err
}

func renderServerUnit(serviceName, binPath, cfgPath, workDir string) string {
	return fmt.Sprintf(`[Unit]
Description=frp server (%s) managed by frpdeck
After=network-online.target syslog.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s -c %s
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, serviceName, workDir, binPath, cfgPath)
}

func buildPortsList(req ServerRequest) []string {
	ports := []string{
		fmt.Sprintf("%d/tcp (frps bind)", req.BindPort),
		fmt.Sprintf("%d/tcp (Dashboard)", req.DashboardPort),
	}
	if req.VhostHTTPPort > 0 {
		ports = append(ports, fmt.Sprintf("%d/tcp (HTTP vhost)", req.VhostHTTPPort))
	}
	if req.VhostHTTPSPort > 0 {
		ports = append(ports, fmt.Sprintf("%d/tcp (HTTPS vhost)", req.VhostHTTPSPort))
	}
	if req.AllowPorts != "" {
		ports = append(ports, fmt.Sprintf("%s (隧道端口段)", req.AllowPorts))
	}
	return ports
}

func openRemoteFirewall(ctx context.Context, sshc *sshx.Client, req ServerRequest, sudoPass string) string {
	ports := []int{req.BindPort, req.DashboardPort}
	if req.VhostHTTPPort > 0 {
		ports = append(ports, req.VhostHTTPPort)
	}
	if req.VhostHTTPSPort > 0 {
		ports = append(ports, req.VhostHTTPSPort)
	}
	var ufwCmds, fwdCmds []string
	for _, p := range ports {
		ufwCmds = append(ufwCmds, fmt.Sprintf("ufw allow %d/tcp", p))
		fwdCmds = append(fwdCmds, fmt.Sprintf("firewall-cmd --permanent --add-port=%d/tcp", p))
	}
	for _, part := range strings.Split(req.AllowPorts, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ufwSpec := strings.ReplaceAll(part, "-", ":")
		ufwCmds = append(ufwCmds, fmt.Sprintf("ufw allow %s/tcp", ufwSpec), fmt.Sprintf("ufw allow %s/udp", ufwSpec))
		fwdCmds = append(fwdCmds, fmt.Sprintf("firewall-cmd --permanent --add-port=%s/tcp", part), fmt.Sprintf("firewall-cmd --permanent --add-port=%s/udp", part))
	}
	script := fmt.Sprintf(`if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
  %s >/dev/null 2>&1 && echo "ufw 已放行"
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  %s >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 && echo "firewalld 已放行"
else
  echo "未检测到启用中的 ufw/firewalld（请确认云安全组已放行）"
fi`, strings.Join(ufwCmds, " && "), strings.Join(fwdCmds, " && "))
	res, err := sshc.RunSudo(ctx, script, sudoPass)
	if err != nil {
		return "放行失败: " + err.Error()
	}
	return strings.TrimSpace(res.Output())
}

func checkRemotePorts(ctx context.Context, sshc *sshx.Client, ports []int) (string, error) {
	var exprs []string
	for _, p := range ports {
		exprs = append(exprs, ":"+strconv.Itoa(p)+`\b`)
	}
	cmd := fmt.Sprintf(`ss -lnt 2>/dev/null | grep -E '(%s)' || true`, strings.Join(exprs, "|"))
	res, err := sshc.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(res.Stdout), nil
}

// DialNode opens an SSH session to a stored node.
func DialNode(ctx context.Context, st *store.Store, n *store.Node) (*sshx.Client, string, error) {
	pass, err := st.Decrypt(n.SSHPassword)
	if err != nil {
		return nil, "", err
	}
	key, err := st.Decrypt(n.SSHKey)
	if err != nil {
		return nil, "", err
	}
	keyPass, err := st.Decrypt(n.SSHKeyPass)
	if err != nil {
		return nil, "", err
	}
	sudoPass, err := st.Decrypt(n.SudoPassword)
	if err != nil {
		return nil, "", err
	}
	if sudoPass == "" {
		sudoPass = pass
	}
	c, err := sshx.Dial(ctx, sshx.Target{
		Host:           n.Host,
		Port:           n.SSHPort,
		User:           n.SSHUser,
		Password:       pass,
		PrivateKey:     key,
		KeyPassphrase:  keyPass,
		Insecure:       n.SSHInsecure,
		KnownHostsPath: st.KnownHostsPath(),
	})
	return c, sudoPass, err
}

// RemoteServiceAction runs start/stop/restart/status/uninstall on a node's frps service.
func RemoteServiceAction(ctx context.Context, st *store.Store, n *store.Node, action string) (string, error) {
	svc := n.ServiceName
	if svc == "" {
		svc = "frps"
	}
	if err := validateServiceName(svc); err != nil {
		return "", err
	}
	sshc, sudoPass, err := DialNode(ctx, st, n)
	if err != nil {
		return "", err
	}
	defer sshc.Close()

	var cmd string
	switch action {
	case "start", "stop", "restart":
		cmd = fmt.Sprintf("systemctl %s %s && systemctl is-active %s || true", action, svc, svc)
	case "status":
		cmd = fmt.Sprintf("systemctl status %s --no-pager -l || true", svc)
	case "uninstall":
		dir := n.InstallDir
		if dir == "" || dir == "/" || dir == "/opt" || dir == "/etc" {
			return "", fmt.Errorf("拒绝卸载不安全的安装目录: %q", dir)
		}
		cmd = fmt.Sprintf("systemctl disable --now %s 2>/dev/null || true; rm -f /etc/systemd/system/%s.service; systemctl daemon-reload; rm -rf %s; echo uninstalled",
			svc, svc, sq(dir))
	default:
		return "", fmt.Errorf("不支持的操作: %q", action)
	}
	res, err := sshc.RunSudo(ctx, cmd, sudoPass)
	if err != nil {
		return "", err
	}
	if !res.OK() && action != "status" {
		return res.Output(), fmt.Errorf("执行 %s 失败: %s", action, res.Output())
	}
	return res.Output(), nil
}

func RemoteLogs(ctx context.Context, st *store.Store, n *store.Node, lines int) (string, error) {
	if lines <= 0 {
		lines = 100
	}
	if lines > 2000 {
		lines = 2000
	}
	svc := n.ServiceName
	if svc == "" {
		svc = "frps"
	}
	if err := validateServiceName(svc); err != nil {
		return "", err
	}
	sshc, sudoPass, err := DialNode(ctx, st, n)
	if err != nil {
		return "", err
	}
	defer sshc.Close()

	logFile := filepath.Join(n.InstallDir, "frps.log")
	cmd := fmt.Sprintf("if [ -f %s ]; then tail -n %d %s; else journalctl -u %s -n %d --no-pager; fi",
		sq(logFile), lines, sq(logFile), svc, lines)
	res, err := sshc.RunSudo(ctx, cmd, sudoPass)
	if err != nil {
		return "", err
	}
	return res.Stdout, nil
}

func RemoteReadConfig(ctx context.Context, st *store.Store, n *store.Node) (string, error) {
	cfgPath := n.ConfigPath
	if cfgPath == "" {
		cfgPath = filepath.Join(n.InstallDir, "frps.toml")
	}
	sshc, sudoPass, err := DialNode(ctx, st, n)
	if err != nil {
		return "", err
	}
	defer sshc.Close()
	return sshc.ReadFile(ctx, cfgPath, true, sudoPass)
}

func RemoteWriteConfig(ctx context.Context, st *store.Store, n *store.Node, content string, restart bool) error {
	cfgPath := n.ConfigPath
	if cfgPath == "" {
		cfgPath = filepath.Join(n.InstallDir, "frps.toml")
	}
	binPath := filepath.Join(n.InstallDir, "frps")
	svc := n.ServiceName
	if svc == "" {
		svc = "frps"
	}
	if err := validateServiceName(svc); err != nil {
		return err
	}
	sshc, sudoPass, err := DialNode(ctx, st, n)
	if err != nil {
		return err
	}
	defer sshc.Close()

	// Write to temporary file and verify before replacing live config.
	tmpCfg := fmt.Sprintf("/tmp/frps-verify-%d.toml", time.Now().UnixNano())
	if err := sshc.WriteFile(ctx, tmpCfg, []byte(content), 0o600, false, ""); err != nil {
		return err
	}
	defer func() { _, _ = sshc.Run(context.Background(), "rm -f "+sq(tmpCfg)) }()

	if res, err := sshc.RunSudo(ctx, fmt.Sprintf("%s verify -c %s", sq(binPath), sq(tmpCfg)), sudoPass); err != nil || !res.OK() {
		return fmt.Errorf("frps 配置语法校验失败: %v %s", err, res.Output())
	}
	if err := sshc.WriteFile(ctx, cfgPath, []byte(content), 0o600, true, sudoPass); err != nil {
		return err
	}
	if restart {
		res, err := sshc.RunSudo(ctx, fmt.Sprintf("systemctl restart %s && systemctl is-active %s", svc, svc), sudoPass)
		if err != nil || !res.OK() {
			return fmt.Errorf("重启 frps 失败: %v %s", err, res.Output())
		}
	}

	// Sync key connection/dashboard fields parsed from the new frps.toml back into
	// the local store so subsequent Dashboard queries and new clients stay aligned.
	parsed := frp.ParseServerTOML(content)
	var encDashPass, encToken store.Secret
	if parsed.DashboardPass != nil {
		if encDashPass, err = st.Encrypt(*parsed.DashboardPass); err != nil {
			return err
		}
	}
	if parsed.Token != nil {
		if encToken, err = st.Encrypt(*parsed.Token); err != nil {
			return err
		}
	}
	_ = st.Update(func(state *store.State) error {
		for _, item := range state.Nodes {
			if item.ID != n.ID {
				continue
			}
			if parsed.BindPort != nil && *parsed.BindPort > 0 && *parsed.BindPort <= 65535 {
				item.BindPort = *parsed.BindPort
			}
			if parsed.DashboardPort != nil && *parsed.DashboardPort > 0 && *parsed.DashboardPort <= 65535 {
				item.DashboardPort = *parsed.DashboardPort
			}
			if parsed.DashboardUser != nil {
				item.DashboardUser = *parsed.DashboardUser
			}
			if parsed.DashboardPass != nil {
				item.DashboardPass = encDashPass
			}
			if parsed.Token != nil {
				item.Token = encToken
			}
			if parsed.TLSOnly != nil {
				item.TLSOnly = *parsed.TLSOnly
			}
			if parsed.VhostHTTPPort != nil {
				item.VhostHTTPPort = *parsed.VhostHTTPPort
			}
			if parsed.VhostHTTPSPort != nil {
				item.VhostHTTPSPort = *parsed.VhostHTTPSPort
			}
			if parsed.SubdomainHost != nil {
				item.SubdomainHost = *parsed.SubdomainHost
			}
			item.UpdatedAt = time.Now()
		}
		return nil
	})
	return nil
}

// ProbeTCP tests TCP reachability to host:port.
func ProbeTCP(host string, port int, timeout time.Duration) (bool, time.Duration, string) {
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	dur := time.Since(start)
	if err != nil {
		return false, dur, err.Error()
	}
	_ = conn.Close()
	return true, dur, "ok"
}

func validateServiceName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("无效的服务名称: %q", name)
	}
	for i, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok || (i == 0 && (r == '-' || r == '_')) {
			return fmt.Errorf("服务名只能包含字母、数字、-、_ 且以字母或数字开头: %q", name)
		}
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return errors.New("host 不能为空")
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("host 包含非法空白或控制字符: %q", host)
		}
	}
	return nil
}

func validateInstallDir(dir string) error {
	if dir == "" || !strings.HasPrefix(dir, "/") {
		return fmt.Errorf("安装目录必须是绝对路径: %q", dir)
	}
	for _, r := range dir {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("安装目录不能包含空白或换行字符: %q", dir)
		}
	}
	clean := filepath.Clean(dir)
	switch clean {
	case "/", "/opt", "/etc", "/usr", "/bin", "/sbin", "/var", "/home", "/root", "/tmp":
		return fmt.Errorf("安装目录必须为独立子目录，不能为系统顶层目录: %q", dir)
	}
	return nil
}

func curlQuote(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func sq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func randomSecret(n int) string {
	buf := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func versionLabel(v string) string {
	if strings.TrimSpace(v) == "" {
		return "latest"
	}
	return v
}

// copyFile copies cached binaries atomically using a unique temp file.
func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".part-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(mode); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

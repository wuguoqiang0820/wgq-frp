// Package deploy automates installing, configuring, upgrading and removing frps
// on remote Linux servers over SSH, and installing/managing frpc locally as a
// Linux systemd service (user or system mode).
package deploy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/embedded"
	"frpdeck/internal/frp"
	"frpdeck/internal/hub"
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

	// Force lets the deploy take over from an existing frps on the target (see step 3
	// of DeployServer). Without it an existing frps or a port collision aborts the deploy.
	Force bool `json:"force,omitempty"`

	// EnableHub deploys the companion frpdeck-hub control plane alongside frps so
	// accounts can be registered over SSH (admin or standard user) and any
	// computer can log in via username/password over HTTPS.
	EnableHub     bool   `json:"enableHub,omitempty"`
	HubPort       int    `json:"hubPort,omitempty"`       // public management port (default 7500)
	PluginPort    int    `json:"pluginPort,omitempty"`    // localhost-only frps plugin port (default hubPort+2)
	HubBinPath    string `json:"hubBinPath,omitempty"`    // optional explicit Linux frpdeck binary path
	HubBinaryURL  string `json:"hubBinaryUrl,omitempty"`  // optional Linux frpdeck download URL template
	DisableHubTLS           bool   `json:"disableHubTls,omitempty"` // default false (self-signed HTTPS on by default)
	AllowLegacyTokenClients bool   `json:"allowLegacyTokenClients,omitempty"`

	// Optional initial Hub account to register immediately over the same SSH
	// deployment session (InitRole defaults to "admin" when empty).
	InitUsername string `json:"initUsername,omitempty"`
	InitPassword string `json:"initPassword,omitempty"`
	InitRole     string `json:"initRole,omitempty"`

	// BackupID restores a previously saved encrypted local ServerBackup (original
	// frps.toml + Hub accounts/sessions/config, and TLS cert on same-host redeploy).
	BackupID string `json:"backupId,omitempty"`

	// NoRedeploy strictly forbids deploying onto a host that already has frps or
	// frpdeck-hub installed, regardless of Force. Automatically enforced when
	// EnableHub is true.
	NoRedeploy bool `json:"noRedeploy,omitempty"`

	// Local deploys on the machine frpdeck itself runs on, without SSH. The steps,
	// the probe and the conflicts are the same as for a remote host; root is needed,
	// directly or through SudoPassword. Host is then only the address the service is
	// reached under by clients and in the dashboard link (LocalHost when empty).
	Local bool `json:"local,omitempty"`

	// Set by applyDefaults: the request left these credentials to the deploy and
	// the store had none for the service, so they are new unless an update in
	// place takes them from the running configuration (carryOverCredentials).
	newToken, newDashPass bool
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
	Local         bool     `json:"local,omitempty"` // deployed on the machine frpdeck itself runs on
	// Hub control-plane outputs returned on first deployment.
	HubEnabled         bool            `json:"hubEnabled,omitempty"`
	HubURL             string          `json:"hubUrl,omitempty"`
	HubPort            int             `json:"hubPort,omitempty"`
	HubServiceName     string          `json:"hubServiceName,omitempty"`
	HubCertFingerprint string          `json:"hubCertFingerprint,omitempty"`
	RegisteredUser     *hub.PublicUser `json:"registeredUser,omitempty"`
	RestoredFromBackup string          `json:"restoredFromBackup,omitempty"`
	RestoredUserCount  int             `json:"restoredUserCount,omitempty"`
	// What the pre-deploy probe found on the target, and whether the deploy had to
	// take over from an existing frps (BackupDir then holds the replaced files).
	ScanSummary []string `json:"scanSummary,omitempty"`
	Forced      bool     `json:"forced,omitempty"`
	BackupDir   string   `json:"backupDir,omitempty"`
	InPlace     bool     `json:"inPlace,omitempty"`    // updated the service frpdeck deployed earlier
	Coexisting  bool     `json:"coexisting,omitempty"` // an frps was found and left running beside the new one
	Logs        []string `json:"logs"`
}

func (r *ServerRequest) applyDefaults(st *store.Store) {
	if r.SSHPort == 0 {
		r.SSHPort = 22
	}
	if r.SSHUser == "" {
		r.SSHUser = "root"
	}
	if r.Local && strings.TrimSpace(r.Host) == "" {
		r.Host = LocalHost
	}
	if r.Name == "" {
		r.Name = r.Host
		if r.Local && r.Host == LocalHost {
			r.Name = "local"
		}
	}
	if r.BindPort == 0 {
		r.BindPort = 7000
	}
	if r.EnableHub {
		r.NoRedeploy = true
		if r.HubPort == 0 {
			if r.DashboardPort > 0 {
				r.HubPort = r.DashboardPort
			} else {
				r.HubPort = hub.DefaultHubPort
			}
		}
		_, internalDash, pluginPort := resolveHubPorts(*r)
		if r.BackupID == "" || r.DashboardPort == 0 {
			r.DashboardPort = internalDash
		}
		if r.BackupID == "" || r.PluginPort == 0 {
			r.PluginPort = pluginPort
		}
	} else if r.DashboardPort == 0 {
		r.DashboardPort = 7500
	}
	// A deploy aimed at a node the store already knows keeps that node's
	// credentials unless the request brings its own: an update in place must not
	// lock out the clients and the dashboards that already use them. A service
	// updated in place that the store does not know gets them from its running
	// configuration instead (see carryOverCredentials).
	known := storedNodeFor(st, r)
	if r.DashboardUser == "" {
		r.DashboardUser = "admin"
		if known != nil && known.DashboardUser != "" {
			r.DashboardUser = known.DashboardUser
		}
	}
	r.newDashPass = r.DashboardPass == ""
	if r.newDashPass {
		r.DashboardPass = randomSecret(14)
		if known != nil {
			if pass, err := st.Decrypt(known.DashboardPass); err == nil && pass != "" {
				r.DashboardPass, r.newDashPass = pass, false
			}
		}
	}
	r.newToken = r.Token == ""
	if r.newToken {
		r.Token = randomSecret(24)
		if known != nil {
			if tok, err := st.Decrypt(known.Token); err == nil && tok != "" {
				r.Token, r.newToken = tok, false
			}
		}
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

// carryOverCredentials runs right before a service is updated in place.
// Credentials the request left open and the store has no answer for are taken
// from the running configuration, so the clients already connected stay
// connected. Whatever is still new is announced: it cuts off whoever uses the
// old value. It returns lines for the log; nothing is written here.
func carryOverCredentials(ctx context.Context, s remoteExec, req *ServerRequest, scan *ServerScan) []string {
	if !req.newToken && !req.newDashPass || scan == nil || !scan.InPlace {
		return nil
	}
	rd, ok := s.(interface {
		ReadFile(ctx context.Context, path string, sudo bool, sudoPass string) (string, error)
	})
	if !ok {
		return nil
	}
	cfg := ""
	for i := range scan.Units {
		if u := scan.Units[i]; u.Target && u.Config != "" && u.Config != "-" {
			cfg = u.Config
			break
		}
	}
	if cfg == "" {
		cfg = filepath.Join(req.InstallDir, "frps.toml")
	}
	content, err := rd.ReadFile(ctx, cfg, true, req.SudoPassword)
	if err != nil {
		return []string{fmt.Sprintf("注意: 读不到现有配置 %s，%s", cfg, freshCredentialsNote(req))}
	}
	parsed := frp.ParseServerTOML(content)
	var kept []string
	if req.newToken && parsed.Token != nil && *parsed.Token != "" {
		req.Token, req.newToken = *parsed.Token, false
		kept = append(kept, "Token")
	}
	// The dashboard login moves as a whole, for the account the request names or
	// the default one.
	if req.newDashPass && parsed.DashboardPass != nil && *parsed.DashboardPass != "" &&
		(req.DashboardUser == "admin" || (parsed.DashboardUser != nil && *parsed.DashboardUser == req.DashboardUser)) {
		req.DashboardPass, req.newDashPass = *parsed.DashboardPass, false
		if parsed.DashboardUser != nil && *parsed.DashboardUser != "" {
			req.DashboardUser = *parsed.DashboardUser
		}
		kept = append(kept, "Dashboard 账号密码")
	}
	var notes []string
	if len(kept) > 0 {
		notes = append(notes, "就地更新: 沿用现有配置里的 "+strings.Join(kept, " 与 ")+"，已连接的客户端不受影响")
	}
	if req.newToken || req.newDashPass {
		notes = append(notes, "注意: "+freshCredentialsNote(req))
	}
	return notes
}

func freshCredentialsNote(req *ServerRequest) string {
	var fresh []string
	if req.newToken {
		fresh = append(fresh, "Token")
	}
	if req.newDashPass {
		fresh = append(fresh, "Dashboard 密码")
	}
	return "本次会生成新的 " + strings.Join(fresh, " 和 ") + "，使用旧值的客户端需要更新配置"
}

// storedNodeFor returns the stored node a deploy of r would overwrite: the one
// on the same host, reached the same way, listening on the same bind port. It
// is nil for a deploy that creates a node.
func storedNodeFor(st *store.Store, r *ServerRequest) *store.Node {
	if st == nil || r.Host == "" {
		return nil
	}
	var found *store.Node
	_ = st.Read(func(state *store.State) error {
		for i := range state.Nodes {
			n := state.Nodes[i]
			if n.Host == r.Host && n.BindPort == r.BindPort && n.Local == r.Local {
				copied := *n // copy out: the state object is only valid inside Read
				found = &copied
				break
			}
		}
		return nil
	})
	return found
}

// remoteExec is the part of an SSH session a deploy needs. *sshx.Client
// satisfies it; tests drive the same deploy code against a local shell.
type remoteExec interface {
	remoteRunner
	Upload(ctx context.Context, r io.Reader, remotePath string, mode os.FileMode) error
	WriteFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error
	RunInput(ctx context.Context, cmd, stdin string) (sshx.Result, error)
}

type deployLogger struct {
	logs []string
	emit func(line string)
}

func (l *deployLogger) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	l.logs = append(l.logs, msg)
	if l.emit != nil {
		l.emit(msg)
	}
}

// DeployServer connects via SSH, makes sure nothing on the target is in the
// way, installs frps + systemd unit, verifies it, and stores the managed node
// in the store. With req.Local it does the same on this machine, without SSH.
func DeployServer(ctx context.Context, st *store.Store, req ServerRequest, emit func(line string)) (*ServerResult, error) {
	if strings.TrimSpace(req.BackupID) != "" {
		bak, err := LoadBackupForDeploy(st, req.BackupID)
		if err != nil {
			return nil, err
		}
		applyBackupToRequest(&req, bak)
	}
	req.applyDefaults(st)
	lg := &deployLogger{emit: emit}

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
	if strings.TrimSpace(req.InitUsername) != "" {
		if len(req.InitPassword) < 6 {
			return nil, errors.New("初始账号密码长度至少 6 位")
		}
		role := strings.TrimSpace(strings.ToLower(req.InitRole))
		if role != "" && role != hub.RoleAdmin && role != hub.RoleUser {
			return nil, errors.New("初始账号角色仅支持 admin 或 user")
		}
		req.InitRole = role
	}

	if req.Local {
		lg.logf("[1/8] 部署目标是本机（frpdeck 所在机器），不经过 SSH")
		return deployConnected(ctx, st, openLocal(req.SudoPassword), &req, lg)
	}

	logf := lg.logf
	logf("[1/8] 连接 SSH %s@%s:%d ...", req.SSHUser, req.Host, req.SSHPort)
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
	return deployConnected(ctx, st, sshc, &req, lg)
}

// deployConnected runs the deploy over an open session. The request must
// already be validated and defaulted.
func deployConnected(ctx context.Context, st *store.Store, sshc remoteExec, req *ServerRequest, lg *deployLogger) (res *ServerResult, err error) {
	logf := lg.logf
	forced, backupAt := false, ""
	var restoreBak *DecryptedBackup
	if strings.TrimSpace(req.BackupID) != "" {
		var berr error
		restoreBak, berr = LoadBackupForDeploy(st, req.BackupID)
		if berr != nil {
			return nil, berr
		}
		applyBackupToRequest(req, restoreBak)
		req.applyDefaults(st)
		logf("      已加载本地配置备份 %s (来源 %s, 含 %d 个 Hub 账号)", restoreBak.Meta.ID, restoreBak.Meta.SourceHost, restoreBak.Meta.UserCount)
	}
	// How the machine being deployed to is called in the log.
	where := "目标机"
	if req.Local {
		where = "本机"
	}

	// If a forced deploy fails after it took over, the operator must know that the
	// old frps is stopped and where its files are.
	takeoverNote := ""
	defer func() {
		if err != nil && takeoverNote != "" {
			err = fmt.Errorf("%w\n%s", err, takeoverNote)
		}
	}()

	logf("[2/8] 探测%s平台与 systemd 环境 ...", where)
	probeRes, err := sshc.Run(ctx, `printf '%s|%s|%s' "$(uname -s)" "$(uname -m)" "$(command -v systemctl || true)"`)
	if err != nil || !probeRes.OK() {
		return nil, fmt.Errorf("探测%s系统失败: %v %s", where, err, probeRes.Output())
	}
	parts := strings.Split(strings.TrimSpace(probeRes.Stdout), "|")
	if len(parts) < 3 {
		return nil, fmt.Errorf("无法解析%s平台信息: %q", where, probeRes.Stdout)
	}
	goos, arch := frp.DetectRemotePlatform(parts[0], parts[1])
	if goos != "linux" {
		return nil, fmt.Errorf("当前一键部署仅支持 Linux，%s检测到: %s", where, parts[0])
	}
	if strings.TrimSpace(parts[2]) == "" {
		return nil, fmt.Errorf("%s未安装 systemd，暂不支持自动注册服务", where)
	}
	logf("      平台: %s/%s (systemd 可用)", goos, arch)

	// Read-only probe of the target. Nothing below writes to it before this step
	// is happy; on a conflict the deploy stops with the target untouched.
	logf("[3/8] 探查%s是否已有 frps（只读探查，不修改任何内容）...", where)
	scan, scanErr := ScanExisting(ctx, sshc, *req, req.SudoPassword, ScanOptions{})
	if scanErr != nil {
		if req.EnableHub || req.NoRedeploy || !req.Force {
			if errors.Is(scanErr, sshx.ErrSudoDenied) {
				return nil, fmt.Errorf("部署前探查失败（未对%s做任何修改）: %w；请提供正确的 sudo 密码（--sudo-password）后重试", where, scanErr)
			}
			if req.EnableHub || req.NoRedeploy {
				return nil, fmt.Errorf("部署前探查失败，无法确认%s是否已部署，已中止部署（未对%s做任何修改）: %w", where, where, scanErr)
			}
			return nil, fmt.Errorf("部署前探查失败，为避免覆盖%s已有的 frps 已中止（确认%s没有 frps 可用 --force 跳过探查）: %w", where, where, scanErr)
		}
		logf("      警告: 探查失败，按 --force 继续部署: %v", scanErr)
	} else {
		scan.Assess(*req, KnownNodeForHost(st, req.Host, req.Local))
		logf("      %s", scan.Methods)
		for _, line := range scan.Summary {
			logf("      %s", line)
		}
		for _, w := range scan.Warnings {
			logf("      注意: %s", w)
		}
		if scan.InPlace && !scan.AlreadyDeployed {
			logf("      这是本工具部署的服务，将就地更新")
		}
		if len(scan.Conflicts) > 0 {
			logf("      发现 %d 项冲突:", len(scan.Conflicts))
			for _, c := range scan.Conflicts {
				logf("        - %s", c.Message)
			}
		}
		switch {
		case scan.AlreadyDeployed:
			return nil, &ServerExistsError{Scan: scan, Force: req.Force}

		case len(scan.Conflicts) == 0 && len(scan.StaleFiles) > 0:
			backupAt = fmt.Sprintf("%s/backup-%s", req.InstallDir, time.Now().Format("20060102-150405"))
			logf("      先把安装目录内的旧 frps 文件备份到 %s", backupAt)
			lines, err := backupRemote(ctx, sshc, backupAt, scan.StaleFiles, req.SudoPassword)
			for _, line := range lines {
				logf("        %s", line)
			}
			if err != nil {
				return nil, fmt.Errorf("备份安装目录内的旧文件失败: %w", err)
			}

		case len(scan.Conflicts) == 0:
			// nothing in the way

		case req.EnableHub || req.NoRedeploy || !req.Force || scan.HasHardConflicts():
			return nil, &ServerExistsError{Scan: scan, Force: req.Force}

		default:
			plan := scan.takeoverPlan(*req)
			backupAt = fmt.Sprintf("%s/backup-%s", req.InstallDir, time.Now().Format("20060102-150405"))
			logf("      --force: 备份并停用与之冲突的旧 frps（备份目录 %s）", backupAt)
			lines, err := runTakeoverScript(ctx, sshc, buildTakeoverScript(backupAt, plan, scan.Summary), req.SudoPassword)
			for _, line := range lines {
				logf("        %s", line)
			}
			for _, line := range plan.Retained {
				logf("        保留未动: %s", line)
			}
			if err != nil {
				return nil, fmt.Errorf("停用旧的 frps 失败: %w", err)
			}
			forced = true
			busy, err := busyRemotePorts(ctx, sshc, requestedPorts(*req))
			if err != nil {
				return nil, err
			}
			// The service being updated in place keeps running until its binary is replaced.
			busy = exceptInts(busy, scan.inPlacePorts(requestedPorts(*req)))
			if len(busy) > 0 {
				if takeoverStoppedSomething(lines) {
					// Part of what was in the way is down: the operator has to know.
					takeoverNote = fmt.Sprintf("注意: 与本次部署冲突的部分旧 frps 已被停用（被替换的文件备份在 %s）；新的 frps 未能部署成功，需要时请从备份目录取回原文件", backupAt)
					return nil, fmt.Errorf("已停用部分旧 frps，但端口 %s 仍被占用；请检查占用这些端口的进程后重试", joinInts(busy))
				}
				logf("      端口 %s 仍被占用，接管未成功", joinInts(busy))
				return nil, fmt.Errorf("端口 %s 仍被占用，未能停用占用它们的程序，本次部署未继续（相关文件已备份到 %s，原有程序未被修改）；请检查占用这些端口的进程后重试", joinInts(busy), backupAt)
			}
			logf("      接管完成，端口 %s 已释放", joinInts(requestedPorts(*req)))
			// From here on a failure leaves the target without the old frps: say so.
			takeoverNote = fmt.Sprintf("注意: 与本次部署冲突的旧 frps 已被停用（被替换的文件备份在 %s）；新的 frps 未能部署成功，需要时请从备份目录取回原文件", backupAt)
		}
		for _, line := range carryOverCredentials(ctx, sshc, req, scan) {
			logf("      %s", line)
		}
	}

	logf("[4/8] 准备 frps 二进制 (版本=%s, %s/%s) ...", versionLabel(req.FrpVersion), goos, arch)
	var frpsBin []byte
	if b, ver, ok, berr := embedded.FRPS(goos, arch, req.FrpVersion); berr != nil {
		return nil, fmt.Errorf("解压内置 frps 失败: %w", berr)
	} else if ok {
		frpsBin = b
		req.FrpVersion = ver
		logf("      使用程序内置的 frps v%s (%s/%s, %d KB)，无需临时下载", ver, goos, arch, len(frpsBin)/1024)
	} else {
		ar, err := frp.EnsureArchive(ctx, st.CacheDir(), req.FrpVersion, goos, arch, req.Mirror, func(f string, a ...any) {
			logf("      "+f, a...)
		})
		if err != nil {
			return nil, err
		}
		frpsBin, err = frp.ExtractBinary(ar.Path, goos, "frps")
		if err != nil {
			return nil, fmt.Errorf("解包 frps 失败: %w", err)
		}
		req.FrpVersion = ar.Version
	}

	if req.Local {
		logf("[5/8] 放置 frps (%d KB) 到 %s ...", len(frpsBin)/1024, req.InstallDir)
	} else {
		logf("[5/8] 上传 frps (%d KB) 到 %s ...", len(frpsBin)/1024, req.InstallDir)
	}
	binPath := filepath.Join(req.InstallDir, "frps")
	cfgPath := filepath.Join(req.InstallDir, "frps.toml")
	logPath := filepath.Join(req.InstallDir, "frps.log")

	// Stop the existing service if updating in place so binary replacement succeeds cleanly.
	// If the update fails midway, restore the previous running state.
	prevActive := false
	if res, err := sshc.Run(ctx, "systemctl is-active "+req.ServiceName+" 2>/dev/null || true"); err == nil {
		prevActive = strings.TrimSpace(res.Stdout) == "active"
	}
	if prevActive {
		logf("      停止正在运行的 %s.service，以便替换程序 ...", req.ServiceName)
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
		return nil, fmt.Errorf("%s frps 失败: %w", map[bool]string{true: "放置", false: "上传"}[req.Local], err)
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

	logf("[6/8] 写入配置 %s 并校验 ...", cfgPath)
	dashAddr := "0.0.0.0"
	pluginAddr := ""
	hubPort, internalDashPort, pluginPort := resolveHubPorts(*req)
	if req.EnableHub {
		dashAddr = "127.0.0.1"
		if restoreBak == nil || req.DashboardPort == 0 {
			req.DashboardPort = internalDashPort
		}
		if restoreBak == nil || req.PluginPort == 0 {
			req.PluginPort = pluginPort
		}
		pluginAddr = fmt.Sprintf("127.0.0.1:%d", req.PluginPort)
	}
	var tomlContent string
	useVerbatimToml := restoreBak != nil && strings.TrimSpace(restoreBak.FrpsTOML) != "" && (restoreBak.HubConfig != nil || !req.EnableHub)
	if useVerbatimToml {
		tomlContent = restoreBak.FrpsTOML
		if restoreBak.Meta.InstallDir != "" && restoreBak.Meta.InstallDir != req.InstallDir {
			tomlContent = strings.ReplaceAll(tomlContent, restoreBak.Meta.InstallDir, req.InstallDir)
		}
		logf("      使用本地备份 (%s) 中的原 frps.toml 配置", restoreBak.Meta.ID)
	} else {
		if restoreBak != nil {
			logf("      已从原 frps.toml 备份 (%s) 继承端口/Token/允许端口段等配置，并启用 frpdeck-hub 控制面", restoreBak.Meta.ID)
		}
		tomlContent, err = frp.RenderServerTOML(frp.ServerRenderOpts{
			BindAddr:       "0.0.0.0",
			BindPort:       req.BindPort,
			Token:          req.Token,
			DashboardAddr:  dashAddr,
			DashboardPort:  req.DashboardPort,
			DashboardUser:  req.DashboardUser,
			DashboardPass:  req.DashboardPass,
			TLSOnly:        req.TLSOnly,
			VhostHTTPPort:  req.VhostHTTPPort,
			VhostHTTPSPort: req.VhostHTTPSPort,
			SubdomainHost:  req.SubdomainHost,
			AllowPorts:     req.AllowPorts,
			LogPath:        logPath,
			HTTPPluginAddr: pluginAddr,
			HTTPPluginPath: "/plugin",
		})
		if err != nil {
			return nil, err
		}
	}
	if err := sshc.WriteFile(ctx, cfgPath, []byte(tomlContent), 0o600, true, req.SudoPassword); err != nil {
		return nil, fmt.Errorf("写入 frps.toml 失败: %w", err)
	}
	if res, err := sshc.RunSudo(ctx, fmt.Sprintf("%s verify -c %s", sq(binPath), sq(cfgPath)), req.SudoPassword); err != nil || !res.OK() {
		return nil, fmt.Errorf("远端 frps 配置校验失败: %v %s", err, res.Output())
	}

	var hubURL, hubCertFP, hubSvcName string
	var registeredUser *hub.PublicUser
	var hubBinPath, hubCfgPath string
	if req.EnableHub {
		hubSvcName = hub.HubServiceName(req.ServiceName)
		logf("      准备并部署伴生控制服务 %s (%s/%s, 端口 %d) ...", hubSvcName, goos, arch, hubPort)
		hubBin, err := resolveHubBinary(ctx, st, goos, arch, *req, logf)
		if err != nil {
			return nil, err
		}
		hubBinPath = filepath.Join(req.InstallDir, "frpdeck")
		tmpHubBin := fmt.Sprintf("/tmp/frpdeck-hub-%d", time.Now().UnixNano())
		if err := sshc.Upload(ctx, bytes.NewReader(hubBin), tmpHubBin, 0o755); err != nil {
			return nil, fmt.Errorf("上传 frpdeck Hub 二进制失败: %w", err)
		}
		defer func() {
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = sshc.Run(rctx, "rm -f "+sq(tmpHubBin))
		}()
		hubInstallCmd := fmt.Sprintf("mkdir -p %s/hub && install -m 0755 %s %s && rm -f %s",
			sq(req.InstallDir), sq(tmpHubBin), sq(hubBinPath), sq(tmpHubBin))
		if res, err := sshc.RunSudo(ctx, hubInstallCmd, req.SudoPassword); err != nil || !res.OK() {
			return nil, fmt.Errorf("安装 frpdeck Hub 二进制失败: %v %s", err, res.Output())
		}

		hubDataDir := filepath.Join(req.InstallDir, "hub")
		hubCfgPath = filepath.Join(hubDataDir, "hub.json")
		var hubCfg hub.Config
		if restoreBak != nil && restoreBak.HubConfig != nil {
			hubCfg = *restoreBak.HubConfig
			hubCfg.DataDir = hubDataDir
			hubCfg.TLSCertFile = filepath.Join(hubDataDir, "tls.crt")
			hubCfg.TLSKeyFile = filepath.Join(hubDataDir, "tls.key")
			hubCfg.HostHint = req.Host
			hubCfg.FrpsInstallDir = req.InstallDir
			hubCfg.FrpsBinPath = binPath
			hubCfg.FrpsConfigPath = cfgPath
			hubCfg.FrpsLogPath = logPath
			hubCfg.FrpsServiceName = req.ServiceName
			hubCfg.FrpsVersion = req.FrpVersion
			if req.AllowLegacyTokenClients {
				hubCfg.AllowLegacyTokenClients = true
			}
			if _, pStr, perr := net.SplitHostPort(hubCfg.ListenAddr); perr == nil {
				if p, cerr := strconv.Atoi(pStr); cerr == nil && p > 0 {
					hubPort = p
				}
			}
		} else {
			hubCfg = hub.Config{
				ListenAddr:        fmt.Sprintf("0.0.0.0:%d", hubPort),
				PluginListenAddr:  pluginAddr,
				DataDir:           hubDataDir,
				TLSCertFile:             filepath.Join(hubDataDir, "tls.crt"),
				TLSKeyFile:              filepath.Join(hubDataDir, "tls.key"),
				DisableTLS:              req.DisableHubTLS,
				AllowLegacyTokenClients: req.AllowLegacyTokenClients,
				HostHint:                req.Host,
				FrpsInstallDir:    req.InstallDir,
				FrpsBinPath:       binPath,
				FrpsConfigPath:    cfgPath,
				FrpsLogPath:       logPath,
				FrpsServiceName:   req.ServiceName,
				FrpsDashAddr:      "127.0.0.1",
				FrpsDashPort:      req.DashboardPort,
				FrpsDashUser:      req.DashboardUser,
				FrpsDashPass:      req.DashboardPass,
				FrpsBindPort:      req.BindPort,
				FrpsToken:         req.Token,
				FrpsTLSOnly:       req.TLSOnly,
				FrpsVhostHTTP:     req.VhostHTTPPort,
				FrpsVhostHTTPS:    req.VhostHTTPSPort,
				FrpsSubdomainHost: req.SubdomainHost,
				FrpsAllowPorts:    req.AllowPorts,
				FrpsVersion:       req.FrpVersion,
			}
		}
		hubCfgBytes, err := json.MarshalIndent(hubCfg, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := sshc.WriteFile(ctx, hubCfgPath, hubCfgBytes, 0o600, true, req.SudoPassword); err != nil {
			return nil, fmt.Errorf("写入 hub.json 失败: %w", err)
		}

		// Restore encrypted Hub accounts/sessions & master key from local backup.
		if restoreBak != nil {
			if restoreBak.HubMasterKey != "" {
				if err := sshc.WriteFile(ctx, filepath.Join(hubDataDir, "hub.key"), []byte(restoreBak.HubMasterKey), 0o600, true, req.SudoPassword); err != nil {
					return nil, fmt.Errorf("恢复 hub.key 失败: %w", err)
				}
			}
			if restoreBak.HubStateRaw != "" {
				if err := sshc.WriteFile(ctx, filepath.Join(hubDataDir, "hub-state.json"), []byte(restoreBak.HubStateRaw), 0o600, true, req.SudoPassword); err != nil {
					return nil, fmt.Errorf("恢复 hub-state.json 失败: %w", err)
				}
			}
			sameHost := strings.EqualFold(strings.TrimSpace(req.Host), strings.TrimSpace(restoreBak.Meta.SourceHost))
			if sameHost && restoreBak.HubTLSCert != "" && restoreBak.HubTLSKey != "" {
				if err := sshc.WriteFile(ctx, filepath.Join(hubDataDir, "tls.crt"), []byte(restoreBak.HubTLSCert), 0o644, true, req.SudoPassword); err != nil {
					return nil, fmt.Errorf("恢复 tls.crt 失败: %w", err)
				}
				if err := sshc.WriteFile(ctx, filepath.Join(hubDataDir, "tls.key"), []byte(restoreBak.HubTLSKey), 0o600, true, req.SudoPassword); err != nil {
					return nil, fmt.Errorf("恢复 tls.key 失败: %w", err)
				}
				logf("      同机恢复: 已原样还原 %d 个账号及原 TLS 证书指纹（其他电脑免重登自动恢复连接）", restoreBak.Meta.UserCount)
			} else if restoreBak.HubStateRaw != "" {
				logf("      跨机迁移恢复: 已原样还原 %d 个账号数据，将为新主机签发独立 TLS 证书", restoreBak.Meta.UserCount)
			}
		}

		hubUnit := renderHubUnit(hubSvcName, hubBinPath, hubCfgPath, req.InstallDir)
		hubUnitPath := fmt.Sprintf("/etc/systemd/system/%s.service", hubSvcName)
		if err := sshc.WriteFile(ctx, hubUnitPath, []byte(hubUnit), 0o644, true, req.SudoPassword); err != nil {
			return nil, fmt.Errorf("写入 Hub systemd unit 失败: %w", err)
		}
		startHubCmd := fmt.Sprintf("systemctl daemon-reload && systemctl enable --now %s && systemctl is-active %s",
			hubSvcName, hubSvcName)
		if res, err := sshc.RunSudo(ctx, startHubCmd, req.SudoPassword); err != nil || !res.OK() {
			diag, _ := sshc.RunSudo(ctx, fmt.Sprintf("journalctl -u %s -n 25 --no-pager", hubSvcName), req.SudoPassword)
			return nil, fmt.Errorf("启动 Hub systemd 服务失败: %s\n%s", res.Output(), diag.Output())
		}
		// Wait briefly for Hub to initialize TLS cert & write tls.fingerprint.
		if !req.DisableHubTLS {
			fpPath := filepath.Join(hubDataDir, "tls.fingerprint")
			fpDeadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(fpDeadline) {
				res, err := sshc.RunSudo(ctx, fmt.Sprintf("cat %s 2>/dev/null || true", sq(fpPath)), req.SudoPassword)
				if err == nil {
					if fp := hub.NormalizeFingerprint(res.Stdout); strings.HasPrefix(fp, "sha256:") {
						hubCertFP = fp
						break
					}
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
		scheme := "https"
		if req.DisableHubTLS {
			scheme = "http"
		}
		hubURL = fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(req.Host, strconv.Itoa(hubPort)))

		// If caller supplied an initial account during SSH deploy, register it immediately.
		if strings.TrimSpace(req.InitUsername) != "" {
			initRole := req.InitRole
			if initRole == "" {
				initRole = hub.RoleAdmin
			}
			logf("      正在通过 SSH 注册初始账号 %s (角色=%s) ...", req.InitUsername, initRole)
			regRes, regErr := runRemoteHubRegister(ctx, sshc, req.Host, hubBinPath, hubCfgPath,
				strings.TrimSpace(req.InitUsername), req.InitPassword, initRole, req.SudoPassword)
			if regErr != nil {
				return nil, fmt.Errorf("服务端已部署，但注册初始账号失败: %w", regErr)
			}
			u := regRes.User
			registeredUser = &u
			if hubCertFP == "" && regRes.HubCertFingerprint != "" {
				hubCertFP = regRes.HubCertFingerprint
			}
			logf("      初始账号注册成功: %s (%s)", u.Username, u.Role)
		}
	}

	logf("[7/8] 注册并启动 systemd 服务 %s.service ...", req.ServiceName)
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

	portsToOpen := buildPortsList(*req)
	if req.OpenFirewall {
		logf("      正在尝试放行本机防火墙端口 (%s) ...", strings.Join(portsToOpen, ", "))
		fwMsg := openRemoteFirewall(ctx, sshc, *req, req.SudoPassword)
		logf("      防火墙: %s", fwMsg)
	}

	logf("[8/8] 健康检查与自动纳管 ...")
	// Verify locally on the remote host first (works even if cloud security group is still closed).
	// Pass credentials via curl -K - on stdin so they never show up in `ps` / /proc/cmdline.
	curlCfg := fmt.Sprintf("user = %s\n", curlQuote(req.DashboardUser+":"+req.DashboardPass))
	localCheckCmd := fmt.Sprintf("curl -fsS -K - http://127.0.0.1:%d/api/serverinfo >/dev/null && echo OK || echo FAIL",
		req.DashboardPort)
	localCheck, _ := sshc.RunInput(ctx, localCheckCmd, curlCfg)

	// Then probe from this machine directly over the network.
	healthOK := false
	healthNote := ""
	if req.EnableHub {
		hubLocalScheme := "https"
		if req.DisableHubTLS {
			hubLocalScheme = "http"
		}
		hubLocalCheck, _ := sshc.Run(ctx, fmt.Sprintf("curl -skf %s://127.0.0.1:%d/hub/api/v1/health >/dev/null && echo OK || echo FAIL", hubLocalScheme, hubPort))
		hc := hub.NewClient(hub.ClientOptions{
			BaseURL:         hubURL,
			CertFingerprint: hubCertFP,
			Timeout:         4 * time.Second,
		})
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := hc.Health(ctx); err == nil {
				if hubCertFP == "" && hc.SeenFingerprint() != "" {
					hubCertFP = hc.SeenFingerprint()
				}
				healthOK = true
				break
			} else {
				healthNote = err.Error()
			}
			time.Sleep(500 * time.Millisecond)
		}
		var initAuth *hub.AuthResult
		if healthOK {
			if registeredUser != nil && req.InitPassword != "" {
				if authRes, loginErr := hc.Login(ctx, registeredUser.Username, req.InitPassword); loginErr == nil {
					initAuth = authRes
					healthNote = fmt.Sprintf("远程 Hub 与 frps 连通正常，已自动注册并登录账号 %s (%s)", registeredUser.Username, registeredUser.Role)
				} else {
					healthNote = fmt.Sprintf("远程 Hub 与 frps 连通正常，账号 %s 已注册，请使用账号密码登录", registeredUser.Username)
				}
			} else if restoreBak != nil {
				healthNote = fmt.Sprintf("远程 Hub 与 frps 已从备份 (%s) 原样恢复（含 %d 个账号），原有账号可直接登录使用", restoreBak.Meta.ID, restoreBak.Meta.UserCount)
			} else {
				healthNote = "远程 Hub 控制接口与 frps 连通正常，请通过 SSH 注册管理员或普通账号后登录使用"
			}
			logf("      验收通过: %s", hubURL)
		} else if strings.TrimSpace(hubLocalCheck.Stdout) == "OK" && strings.TrimSpace(localCheck.Stdout) == "OK" {
			healthNote = fmt.Sprintf("frps 与 frpdeck-hub 已在%s正常运行，但本机无法直连 %s；请在云厂商安全组/防火墙放行端口: %s",
				where, hubURL, strings.Join(portsToOpen, ", "))
			logf("      警告: %s", healthNote)
		} else {
			logf("      警告: 健康检查未通过: %s", healthNote)
		}
		if initAuth != nil {
			node, err := upsertNodeFromDeploy(st, *req, cfgPath, hubURL, hubPort, hubSvcName, hubCertFP, initAuth)
			if err != nil {
				return nil, fmt.Errorf("部署成功但保存节点信息失败: %w", err)
			}
			var restoredFromID string
			var restoredUsers int
			if restoreBak != nil {
				restoredFromID = restoreBak.Meta.ID
				restoredUsers = restoreBak.Meta.UserCount
			}
			logf("部署完成！已注册并自动登录账号 %s (%s) (nodeId=%s)", registeredUser.Username, registeredUser.Role, node.ID)
			return &ServerResult{
				NodeID:             node.ID,
				Name:               node.Name,
				Host:               node.Host,
				BindPort:           node.BindPort,
				Token:              req.Token,
				DashboardURL:       node.DashboardURL(),
				DashboardPort:      node.DashboardPort,
				DashboardUser:      node.DashboardUser,
				DashboardPass:      req.DashboardPass,
				VhostHTTP:          node.VhostHTTPPort,
				VhostHTTPS:         node.VhostHTTPSPort,
				SubdomainHost:      node.SubdomainHost,
				AllowPorts:         node.AllowPorts,
				FrpVersion:         node.FrpVersion,
				ServiceName:        node.ServiceName,
				ConfigPath:         node.ConfigPath,
				PortsToOpen:        portsToOpen,
				HealthOK:           healthOK,
				HealthNote:         healthNote,
				Local:              req.Local,
				HubEnabled:         true,
				HubURL:             hubURL,
				HubPort:            hubPort,
				HubServiceName:     hubSvcName,
				HubCertFingerprint: hubCertFP,
				RegisteredUser:     registeredUser,
				RestoredFromBackup: restoredFromID,
				RestoredUserCount:  restoredUsers,
				ScanSummary:        scanSummary(scan),
				Forced:             forced,
				BackupDir:          backupAt,
				InPlace:            scan != nil && scan.InPlace,
				Coexisting:         scan != nil && scan.Coexisting,
				Logs:               lg.logs,
			}, nil
		}
	} else {
		dashHostPort := net.JoinHostPort(req.Host, strconv.Itoa(req.DashboardPort))
		dashURL := "http://" + dashHostPort
		dc := frp.NewDashboardClient(dashURL, req.DashboardUser, req.DashboardPass, true)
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
			if req.Local {
				healthNote = "Dashboard API 连通正常"
			}
			logf("      验收通过: %s", dashURL)
		} else if strings.TrimSpace(localCheck.Stdout) == "OK" {
			healthNote = fmt.Sprintf("frps 已在%s正常运行，但本机无法直连 %s；请在云厂商安全组/防火墙放行端口: %s",
				where, dashHostPort, strings.Join(portsToOpen, ", "))
			if req.Local {
				// The service answers on loopback; the address given for it does not lead here.
				healthNote = fmt.Sprintf("frps 已在本机正常运行，但通过地址 %s 访问不到；请确认它是本机网卡上的地址，并放行防火墙/安全组端口: %s",
					dashHostPort, strings.Join(portsToOpen, ", "))
			}
			logf("      警告: %s", healthNote)
		} else {
			logf("      警告: 健康检查未通过: %s", healthNote)
		}
	}

	// Persist node in store (update existing node if host+bindPort match).
	node, err := upsertNodeFromDeploy(st, *req, cfgPath, hubURL, hubPort, hubSvcName, hubCertFP, nil)
	if err != nil {
		return nil, fmt.Errorf("部署成功但保存节点信息失败: %w", err)
	}
	if req.EnableHub {
		if registeredUser != nil {
			logf("部署完成！账号 %s (%s) 已注册，放行端口后即可用账密登录 (nodeId=%s)", registeredUser.Username, registeredUser.Role, node.ID)
		} else if restoreBak != nil {
			logf("部署完成！已从本地备份 %s 原样恢复配置与 %d 个账号，原有账号可直接用账密登录 (nodeId=%s)", restoreBak.Meta.ID, restoreBak.Meta.UserCount, node.ID)
		} else {
			logf("部署完成！可通过「SSH 注册账号」创建管理员或普通账号 (nodeId=%s)", node.ID)
		}
	} else {
		logf("部署完成！节点已自动纳管 (id=%s)", node.ID)
	}

	var restoredFromID string
	var restoredUsers int
	if restoreBak != nil {
		restoredFromID = restoreBak.Meta.ID
		restoredUsers = restoreBak.Meta.UserCount
	}

	return &ServerResult{
		NodeID:             node.ID,
		Name:               node.Name,
		Host:               node.Host,
		BindPort:           node.BindPort,
		Token:              req.Token,
		DashboardURL:       node.DashboardURL(),
		DashboardPort:      node.DashboardPort,
		DashboardUser:      node.DashboardUser,
		DashboardPass:      req.DashboardPass,
		VhostHTTP:          node.VhostHTTPPort,
		VhostHTTPS:         node.VhostHTTPSPort,
		SubdomainHost:      node.SubdomainHost,
		AllowPorts:         node.AllowPorts,
		FrpVersion:         node.FrpVersion,
		ServiceName:        node.ServiceName,
		ConfigPath:         node.ConfigPath,
		PortsToOpen:        portsToOpen,
		HealthOK:           healthOK,
		HealthNote:         healthNote,
		Local:              req.Local,
		HubEnabled:         req.EnableHub,
		HubURL:             hubURL,
		HubPort:            hubPort,
		HubServiceName:     hubSvcName,
		HubCertFingerprint: hubCertFP,
		RegisteredUser:     registeredUser,
		RestoredFromBackup: restoredFromID,
		RestoredUserCount:  restoredUsers,
		ScanSummary:        scanSummary(scan),
		Forced:             forced,
		BackupDir:          backupAt,
		InPlace:            scan != nil && scan.InPlace,
		Coexisting:         scan != nil && scan.Coexisting,
		Logs:               lg.logs,
	}, nil
}

// scanSummary returns the probe lines when the probe ran, nil otherwise.
func scanSummary(scan *ServerScan) []string {
	if scan == nil {
		return nil
	}
	return scan.Summary
}

func upsertNodeFromDeploy(st *store.Store, req ServerRequest, cfgPath, hubURL string, hubPort int, hubSvcName, hubCertFP string, initAuth *hub.AuthResult) (*store.Node, error) {
	encTok, err := st.Encrypt(req.Token)
	if err != nil {
		return nil, err
	}
	encDashPass, err := st.Encrypt(req.DashboardPass)
	if err != nil {
		return nil, err
	}
	var encHubTok, encFrpcUserTok store.Secret
	if initAuth != nil {
		if encHubTok, err = st.Encrypt(initAuth.Token); err != nil {
			return nil, err
		}
		if encFrpcUserTok, err = st.Encrypt(initAuth.Connection.FrpcToken); err != nil {
			return nil, err
		}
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
			if n.Host == req.Host && n.BindPort == req.BindPort && n.Local == req.Local {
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
		saved.Local = req.Local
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
		if req.EnableHub {
			saved.HubEnabled = true
			saved.HubURL = hubURL
			saved.HubPort = hubPort
			saved.HubServiceName = hubSvcName
			saved.HubCertFP = hubCertFP
			if initAuth != nil {
				saved.HubUsername = initAuth.User.Username
				saved.HubRole = initAuth.User.Role
				saved.HubToken = encHubTok
				saved.FrpcUser = initAuth.Connection.FrpcUser
				saved.FrpcUserToken = encFrpcUserTok
			}
		}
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

func renderHubUnit(serviceName, binPath, cfgPath, workDir string) string {
	return fmt.Sprintf(`[Unit]
Description=frpdeck hub control plane (%s) managed by frpdeck
After=network-online.target syslog.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s hub --config %s
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, serviceName, workDir, binPath, cfgPath)
}

// resolveHubPorts picks non-overlapping public HubPort, internal loopback
// frps DashboardPort, and internal loopback frps HTTP plugin port.
func resolveHubPorts(req ServerRequest) (hubPort, internalDashPort, pluginPort int) {
	hubPort = req.HubPort
	if hubPort <= 0 {
		if req.DashboardPort > 0 {
			hubPort = req.DashboardPort
		} else {
			hubPort = hub.DefaultHubPort
		}
	}
	taken := map[int]bool{
		hubPort:            true,
		req.BindPort:       true,
		req.VhostHTTPPort:  true,
		req.VhostHTTPSPort: true,
	}
	nextFree := func(start int) int {
		p := start
		if p <= 0 {
			p = hubPort + 1
		}
		for p <= 65535 {
			if !taken[p] {
				taken[p] = true
				return p
			}
			p++
		}
		return start
	}
	internalDashPort = nextFree(hubPort + 1)
	if req.PluginPort > 0 && !taken[req.PluginPort] {
		pluginPort = req.PluginPort
		taken[pluginPort] = true
	} else {
		pluginPort = nextFree(internalDashPort + 1)
	}
	return hubPort, internalDashPort, pluginPort
}

func buildPortsList(req ServerRequest) []string {
	mgmtPort := req.DashboardPort
	mgmtLabel := "Dashboard"
	if req.EnableHub {
		mgmtPort, _, _ = resolveHubPorts(req)
		mgmtLabel = "frpdeck-hub HTTPS"
	}
	ports := []string{
		fmt.Sprintf("%d/tcp (frps bind)", req.BindPort),
		fmt.Sprintf("%d/tcp (%s)", mgmtPort, mgmtLabel),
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

func openRemoteFirewall(ctx context.Context, sshc remoteRunner, req ServerRequest, sudoPass string) string {
	mgmtPort := req.DashboardPort
	if req.EnableHub {
		mgmtPort, _, _ = resolveHubPorts(req)
	}
	ports := []int{req.BindPort, mgmtPort}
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

// openLocal opens this machine for commands that need root. Tests replace it
// with one that answers sudo themselves, so no test depends on (or disturbs)
// the sudo setup of the machine running it.
var openLocal = func(sudoPass string) session { return NewLocalExec(sudoPass) }

// ProbeLocal is the read-only probe on this machine: what a `server scan --local`
// runs. It runs as root when frpdeck is root or has sudo, and with what the
// running user may see otherwise (reported by the scan).
func ProbeLocal(ctx context.Context, st *store.Store, req ServerRequest) (*ServerScan, error) {
	if strings.TrimSpace(req.Host) == "" {
		req.Host = LocalHost
	}
	req.Local = true
	return ProbeServer(ctx, st, openLocal(req.SudoPassword), req)
}

// session is an open command channel to the machine a deploy or a stored node
// lives on: an SSH connection (*sshx.Client), or this machine (*localExec).
type session interface {
	remoteExec
	ReadFile(ctx context.Context, path string, sudo bool, sudoPass string) (string, error)
	Close() error
}

// DialNode opens a session to a stored node: over SSH, or on this machine for a
// node that was deployed locally. It also returns the sudo password to use.
func DialNode(ctx context.Context, st *store.Store, n *store.Node) (session, string, error) {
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
	if n.Local {
		return openLocal(sudoPass), sudoPass, nil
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
		hubSvc := n.HubServiceName
		if hubSvc == "" {
			hubSvc = hub.HubServiceName(svc)
		}
		cmd = fmt.Sprintf("systemctl disable --now %s %s 2>/dev/null || true; rm -f /etc/systemd/system/%s.service /etc/systemd/system/%s.service; systemctl daemon-reload; rm -rf %s; echo uninstalled",
			svc, hubSvc, svc, hubSvc, sq(dir))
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
	out := res.Output()
	if action == "start" || action == "restart" {
		if closed := waitServiceListening(ctx, sshc, servicePorts(n.BindPort, n.DashboardPort)); len(closed) > 0 {
			if out != "" && !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			out += "注意: 服务已启动，但" + closedPortsNote(closed, serviceStateOf(ctx, sshc, svc)) + "\n"
		}
	}
	return out, nil
}

// serviceReadyTimeout is how long a start or a restart waits for frps to listen
// again before reporting the service up and its ports closed.
var serviceReadyTimeout = 10 * time.Second

// waitServiceListening waits until every one of ports has a TCP listener on
// the target, or serviceReadyTimeout passes. systemd calls a simple service
// active as soon as its process is forked; frps opens its ports a moment
// later, and whoever looks at the node right after a restart would find it
// offline. It returns the ports that are still not listening, and none where
// there was nothing to read.
func waitServiceListening(ctx context.Context, r remoteRunner, ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	deadline := time.Now().Add(serviceReadyTimeout)
	for {
		busy, err := busyRemotePorts(ctx, r, ports)
		if err != nil {
			return nil
		}
		closed := exceptInts(ports, busy)
		if len(closed) == 0 || !time.Now().Before(deadline) {
			return closed
		}
		select {
		case <-ctx.Done():
			return closed
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// closedPortsNote says why a service that was just started is not answering:
// either frps is up and a port stayed closed, or it has already quit. Both
// times the log is where the reason is.
func closedPortsNote(closed []int, state svcState) string {
	ports := fmt.Sprintf("端口 %s 在 %d 秒内没有监听", joinInts(closed), int(serviceReadyTimeout/time.Second))
	switch {
	case state.restarts > 0:
		return fmt.Sprintf("%s，frps 启动后退出，systemd 已自动重启 %d 次（当前状态 %s）；请查看 frps 日志",
			ports, state.restarts, state.word())
	case state.quit():
		return fmt.Sprintf("%s，服务当前状态为 %s（启动后已退出）；请查看 frps 日志", ports, state.word())
	}
	return ports + "；请确认配置里的端口，或查看 frps 日志"
}

// svcState is what systemd says of a service right after it was started.
type svcState struct {
	active   string // ActiveState: active, activating, failed, inactive...
	sub      string // SubState: running, auto-restart, dead...
	result   string // Result: success, exit-code, signal...
	restarts int    // NRestarts: automatic restarts so far
	known    bool   // systemd answered
}

// word names the state for an operator.
func (s svcState) word() string {
	if !s.known {
		return "未知"
	}
	if s.sub != "" && s.sub != s.active {
		return s.active + "(" + s.sub + ")"
	}
	return s.active
}

// quit reports whether the service has ended since it was started. One that
// keeps crashing is "active" for an instant between two restarts, so the
// restarts and the last result count as much as the state of the moment.
func (s svcState) quit() bool {
	return s.known && (s.restarts > 0 || (s.result != "" && s.result != "success") ||
		s.active == "failed" || s.active == "inactive")
}

// parseServiceState reads what `systemctl show -p ...` printed.
func parseServiceState(out string) svcState {
	var s svcState
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			s.active, s.known = v, true
		case "SubState":
			s.sub = v
		case "Result":
			s.result = v
		case "NRestarts":
			s.restarts = scanAtoi(v)
		}
	}
	return s
}

// serviceStateOf asks systemd what became of the service, and does not know
// where systemd has no answer.
func serviceStateOf(ctx context.Context, r remoteRunner, svc string) svcState {
	res, err := r.Run(ctx, "systemctl show "+sq(svc)+" -p ActiveState -p SubState -p Result -p NRestarts 2>/dev/null || true")
	if err != nil {
		return svcState{}
	}
	return parseServiceState(res.Output())
}

// servicePorts returns the ports a start waits for: the bind port and the
// dashboard port, those set among them.
func servicePorts(bind, dashboard int) []int {
	var ports []int
	for _, p := range []int{bind, dashboard} {
		if p > 0 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	return ports
}

// portOr takes the port the new config names, and falls back to the one on
// record only where the config says nothing about it. A config that names 0
// has turned that listener off, and nothing is waited for.
func portOr(named *int, recorded int) int {
	if named != nil {
		return *named
	}
	return recorded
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
	parsed := frp.ParseServerTOML(content)
	var closed []int // ports frps did not open again after the restart
	if restart {
		res, err := sshc.RunSudo(ctx, fmt.Sprintf("systemctl restart %s && systemctl is-active %s", svc, svc), sudoPass)
		if err != nil || !res.OK() {
			return fmt.Errorf("重启 frps 失败: %v %s", err, res.Output())
		}
		// The page that saved the config looks at the node as soon as this
		// returns. Wait for the ports the new config names before it does.
		closed = waitServiceListening(ctx, sshc, servicePorts(
			portOr(parsed.BindPort, n.BindPort), portOr(parsed.DashboardPort, n.DashboardPort)))
	}

	// Sync key connection/dashboard fields parsed from the new frps.toml back into
	// the local store so subsequent Dashboard queries and new clients stay aligned.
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
	if len(closed) > 0 {
		return fmt.Errorf("frps.toml 已保存并重启了 frps，但%s", closedPortsNote(closed, serviceStateOf(ctx, sshc, svc)))
	}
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

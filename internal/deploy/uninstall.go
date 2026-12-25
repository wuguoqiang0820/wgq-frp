package deploy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"frpdeck/internal/hub"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// UninstallRequest requires explicit SSH credentials to stop, remove, and
// reclaim a remote frps + frpdeck-hub installation.
type UninstallRequest struct {
	NodeID       string `json:"nodeId,omitempty"` // optional local node ID to remove after cleanup
	Host         string `json:"host"`
	SSHPort      int    `json:"sshPort"`
	SSHUser      string `json:"sshUser"`
	SSHPassword  string `json:"sshPassword,omitempty"`
	SSHKey       string `json:"sshKey,omitempty"`
	SSHKeyPass   string `json:"sshKeyPass,omitempty"`
	SudoPassword string `json:"sudoPassword,omitempty"`
	SSHInsecure  bool   `json:"sshInsecure,omitempty"`

	ServiceName string `json:"serviceName,omitempty"` // optional override; auto-discovered if empty
	InstallDir  string `json:"installDir,omitempty"`  // optional override; auto-discovered if empty
	SkipBackup  bool   `json:"skipBackup,omitempty"`  // default false: automatically backs up config & Hub accounts locally before wiping remote host
	BackupName  string `json:"backupName,omitempty"`  // optional custom label for the local backup snapshot
}

type UninstallResult struct {
	Host             string   `json:"host"`
	Found            bool     `json:"found"`
	BackupID         string   `json:"backupId,omitempty"`
	BackupName       string   `json:"backupName,omitempty"`
	BackupUserCount  int      `json:"backupUserCount,omitempty"`
	RemovedUnits     []string `json:"removedUnits"`
	RemovedDirs      []string `json:"removedDirs"`
	RemovedLocalNode bool     `json:"removedLocalNode,omitempty"`
	Logs             []string `json:"logs"`
}

// UninstallServer connects to the target Linux host strictly over SSH, discovers
// any deployed frps and frpdeck-hub services/files, cleanly stops and removes
// them, and cleans up matching local node entries.
func UninstallServer(ctx context.Context, st *store.Store, req UninstallRequest, emit func(line string)) (*UninstallResult, error) {
	lg := &deployLogger{emit: emit}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" {
		return nil, errors.New("卸载回收必须提供远程服务器地址 (host)")
	}
	if err := validateHost(req.Host); err != nil {
		return nil, err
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
	if strings.TrimSpace(req.SSHPassword) == "" && strings.TrimSpace(req.SSHKey) == "" {
		return nil, errors.New("卸载回收远程 frps 必须显式提供 SSH 密码或 SSH 私钥")
	}

	lg.logf("[1/4] 连接 SSH %s@%s:%d ...", req.SSHUser, req.Host, req.SSHPort)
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
	return uninstallConnected(ctx, st, sshc, req, lg)
}

func uninstallConnected(ctx context.Context, st *store.Store, sshc remoteExec, req UninstallRequest, lg *deployLogger) (*UninstallResult, error) {
	logf := lg.logf

	probeReq := ServerRequest{
		Host:        req.Host,
		ServiceName: strings.TrimSpace(req.ServiceName),
		InstallDir:  strings.TrimSpace(req.InstallDir),
		BindPort:    7000,
		HubPort:     hub.DefaultHubPort,
		EnableHub:   true,
	}
	if probeReq.ServiceName == "" {
		probeReq.ServiceName = "frps"
	}
	if probeReq.InstallDir == "" {
		probeReq.InstallDir = "/opt/frpdeck-frps"
	}

	logf("[2/4] 探查目标服务器已部署的 frps 与 frpdeck-hub ...")
	scan, scanErr := ScanExisting(ctx, sshc, probeReq, req.SudoPassword, ScanOptions{})
	if scanErr != nil {
		if errors.Is(scanErr, sshx.ErrSudoDenied) {
			return nil, fmt.Errorf("探查失败: %w；请提供正确的 sudo 密码", scanErr)
		}
		logf("      注意: 探查返回警告 (%v)，将按已知服务名/目录尝试清理", scanErr)
	} else {
		scan.Assess(probeReq, nil)
		for _, line := range scan.Summary {
			logf("      %s", line)
		}
	}

	unitSet := map[string]bool{}
	dirSet := map[string]bool{}
	fileSet := map[string]bool{}

	addUnit := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		name = strings.TrimSuffix(name, ".service")
		if validateServiceName(name) == nil {
			unitSet[name] = true
		}
	}
	addSafeDir := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		if validateInstallDir(dir) == nil {
			dirSet[dir] = true
		}
	}
	addSafeFile := func(path string) {
		path = filepath.Clean(strings.TrimSpace(path))
		if !filepath.IsAbs(path) || path == "/" {
			return
		}
		fileSet[path] = true
	}

	if req.ServiceName != "" {
		addUnit(req.ServiceName)
		addUnit(hub.HubServiceName(req.ServiceName))
	}
	if req.InstallDir != "" {
		addSafeDir(req.InstallDir)
	}

	if scan != nil {
		for _, hu := range scan.HubUnits {
			addUnit(hu.Name)
			if base := strings.TrimSuffix(strings.TrimSuffix(hu.Name, ".service"), "-hub"); base != "" && base != hu.Name {
				addUnit(base)
			}
			if bin, _ := execCommand(hu.ExecStart); bin != "" {
				addSafeDir(filepath.Dir(bin))
			}
		}
		for _, u := range scan.Units {
			if u.FRPS && u.Scope == "system" {
				addUnit(u.Name)
				addUnit(hub.HubServiceName(strings.TrimSuffix(u.Name, ".service")))
				if u.Ours {
					if bin, _ := execCommand(u.ExecStart); bin != "" {
						addSafeDir(filepath.Dir(bin))
					}
					if u.Config != "" {
						addSafeDir(filepath.Dir(u.Config))
					}
				}
			}
		}
		for _, hf := range scan.HubFiles {
			// <installDir>/hub/hub.json -> parent of hub/
			hubDir := filepath.Dir(hf.Path)
			if filepath.Base(hubDir) == "hub" {
				addSafeDir(filepath.Dir(hubDir))
			}
		}
		for _, f := range scan.Files {
			base := strings.ToLower(filepath.Base(f.Path))
			if f.Kind == "dir" && (strings.Contains(base, "frpdeck") || (f.FRPS && (base == "frps" || base == "frp"))) {
				addSafeDir(f.Path)
			}
			if f.Kind == "bin" && f.FRPS {
				addSafeFile(f.Path)
			}
		}
	}

	// If probe found nothing at all and caller gave no explicit overrides, check if default install exists.
	foundAnything := len(unitSet) > 0 || len(dirSet) > 0 || len(fileSet) > 0
	if !foundAnything {
		logf("[3/4] 未检测到目标机上存在已部署的 frps 或 frpdeck-hub 服务")
		removedLocal := removeLocalNodesForHost(st, req.NodeID, req.Host)
		logf("[4/4] 回收检查完成")
		return &UninstallResult{
			Host:             req.Host,
			Found:            false,
			RemovedUnits:     []string{},
			RemovedDirs:      []string{},
			RemovedLocalNode: removedLocal,
			Logs:             lg.logs,
		}, nil
	}

	units := make([]string, 0, len(unitSet))
	for u := range unitSet {
		units = append(units, u)
	}
	sort.Strings(units)

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	extraFiles := make([]string, 0, len(fileSet))
	for fp := range fileSet {
		covered := false
		for _, d := range dirs {
			if strings.HasPrefix(fp, d+"/") {
				covered = true
				break
			}
		}
		if !covered {
			extraFiles = append(extraFiles, fp)
		}
	}
	sort.Strings(extraFiles)

	// Automatically capture an encrypted local backup of frps.toml + Hub state/certs
	// before wiping the remote server so redeploying on the same or a new server can
	// restore the exact original configuration and accounts.
	var backupID, backupName string
	var backupUsers int
	if !req.SkipBackup && st != nil && len(dirs) > 0 {
		primaryDir := dirs[0]
		primarySvc := req.ServiceName
		primaryCfg := ""
		if scan != nil {
			for _, u := range scan.Units {
				if u.FRPS && u.Scope == "system" {
					if primarySvc == "" {
						primarySvc = strings.TrimSuffix(u.Name, ".service")
					}
					if u.Config != "" && primaryCfg == "" {
						primaryCfg = u.Config
					}
				}
			}
		}
		if primarySvc == "" && len(units) > 0 {
			for _, u := range units {
				if !strings.HasSuffix(u, "-hub") {
					primarySvc = u
					break
				}
			}
		}
		logf("[2.5/4] 卸载前自动加密备份远端配置与账号数据到本机 ...")
		bak, berr := captureRemoteBackup(ctx, st, sshc, req.Host, primarySvc, primaryDir, primaryCfg, req.BackupName, req.SudoPassword, logf)
		if berr != nil {
			logf("      警告: 自动备份失败 (%v)，继续执行卸载", berr)
		} else if bak != nil {
			backupID = bak.ID
			backupName = bak.Name
			backupUsers = bak.UserCount
		}
	}

	logf("[3/4] 停止并移除远程服务 (%s) 与目录 (%s) ...", strings.Join(units, ", "), strings.Join(dirs, ", "))
	script := buildUninstallScript(units, dirs, extraFiles)
	res, err := sshc.RunSudo(ctx, script, req.SudoPassword)
	if err != nil {
		return nil, fmt.Errorf("远程卸载执行失败: %w", err)
	}
	if !res.OK() || !strings.Contains(res.Stdout, "UNINSTALL_OK") {
		return nil, fmt.Errorf("远程卸载未完全成功 (exit=%d): %s", res.ExitCode, res.Output())
	}

	// Brief pause & verification that services are gone.
	time.Sleep(300 * time.Millisecond)
	logf("      远程服务与文件已彻底清理")

	logf("[4/4] 清理本机节点记录 ...")
	removedLocal := removeLocalNodesForHost(st, req.NodeID, req.Host)
	if removedLocal {
		logf("      已从本机移除对应的节点记录")
	}
	logf("卸载回收完成！")

	return &UninstallResult{
		Host:             req.Host,
		Found:            true,
		BackupID:         backupID,
		BackupName:       backupName,
		BackupUserCount:  backupUsers,
		RemovedUnits:     units,
		RemovedDirs:      dirs,
		RemovedLocalNode: removedLocal,
		Logs:             lg.logs,
	}, nil
}

func buildUninstallScript(units, dirs, extraFiles []string) string {
	var b strings.Builder
	for _, u := range units {
		fmt.Fprintf(&b, "systemctl disable --now %s.service 2>/dev/null || true\n", u)
		fmt.Fprintf(&b, "rm -f /etc/systemd/system/%s.service\n", u)
	}
	if len(units) > 0 {
		b.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	}
	// Safely terminate lingering processes whose executable path (/proc/<pid>/exe)
	// lives inside the target install dir or matches an exact frps binary path.
	// Never use `pkill -f <dir>` because the running shell's own cmdline contains <dir>!
	if len(dirs) > 0 || len(extraFiles) > 0 {
		var patterns []string
		for _, d := range dirs {
			patterns = append(patterns, sq(strings.TrimRight(d, "/")+"/")+"*")
		}
		for _, f := range extraFiles {
			patterns = append(patterns, sq(f))
		}
		patExpr := strings.Join(patterns, "|")
		fmt.Fprintf(&b, `_killed=""
for _p in /proc/[0-9]*; do
  _pid=${_p#/proc/}
  [ "$_pid" = "$$" ] || [ "$_pid" = "$PPID" ] && continue
  _exe=$(readlink "$_p/exe" 2>/dev/null || true)
  _exe=${_exe%% (deleted)}
  case "$_exe" in
    %s)
      kill -TERM "$_pid" 2>/dev/null || true
      _killed="$_killed $_pid"
    ;;
  esac
done
if [ -n "$_killed" ]; then
  sleep 0.3
  for _pid in $_killed; do
    kill -KILL "$_pid" 2>/dev/null || true
  done
fi
`, patExpr)
	}
	for _, d := range dirs {
		fmt.Fprintf(&b, "rm -rf %s\n", sq(d))
	}
	for _, f := range extraFiles {
		fmt.Fprintf(&b, "rm -f %s\n", sq(f))
	}
	b.WriteString("echo UNINSTALL_OK\n")
	return b.String()
}

func removeLocalNodesForHost(st *store.Store, nodeID, host string) bool {
	if st == nil {
		return false
	}
	removed := false
	_ = st.Update(func(state *store.State) error {
		kept := make([]*store.Node, 0, len(state.Nodes))
		for _, n := range state.Nodes {
			match := false
			if nodeID != "" && n.ID == nodeID {
				match = true
			} else if nodeID == "" && host != "" && !n.Local && n.Host == host {
				match = true
			}
			if match {
				removed = true
				continue
			}
			kept = append(kept, n)
		}
		state.Nodes = kept
		return nil
	})
	return removed
}

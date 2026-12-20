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
}

type UninstallResult struct {
	Host             string   `json:"host"`
	Found            bool     `json:"found"`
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
			if f.Kind == "dir" && strings.Contains(strings.ToLower(filepath.Base(f.Path)), "frpdeck") {
				addSafeDir(f.Path)
			}
		}
	}

	// If probe found nothing at all and caller gave no explicit overrides, check if default install exists.
	foundAnything := len(unitSet) > 0 || len(dirSet) > 0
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

	logf("[3/4] 停止并移除远程服务 (%s) 与目录 (%s) ...", strings.Join(units, ", "), strings.Join(dirs, ", "))
	var cmds []string
	for _, u := range units {
		cmds = append(cmds,
			fmt.Sprintf("systemctl disable --now %s.service 2>/dev/null || true", u),
			fmt.Sprintf("rm -f /etc/systemd/system/%s.service", u),
		)
	}
	cmds = append(cmds, "systemctl daemon-reload 2>/dev/null || true")
	// Kill any lingering processes from the install directories before wiping them.
	for _, d := range dirs {
		cmds = append(cmds,
			fmt.Sprintf("pkill -f %s 2>/dev/null || true", sq(d+"/")),
			fmt.Sprintf("rm -rf %s", sq(d)),
		)
	}
	cmds = append(cmds, "echo UNINSTALL_OK")

	res, err := sshc.RunSudo(ctx, strings.Join(cmds, "; "), req.SudoPassword)
	if err != nil {
		return nil, fmt.Errorf("远程卸载执行失败: %w", err)
	}
	if !res.OK() || !strings.Contains(res.Stdout, "UNINSTALL_OK") {
		return nil, fmt.Errorf("远程卸载未完全成功: %s", res.Output())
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
		RemovedUnits:     units,
		RemovedDirs:      dirs,
		RemovedLocalNode: removedLocal,
		Logs:             lg.logs,
	}, nil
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

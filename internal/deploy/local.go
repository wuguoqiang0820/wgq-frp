package deploy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/store"
)

type LocalDeployOpts struct {
	Mode        string `json:"mode"`        // "user" (default) | "system"
	ServiceName string `json:"serviceName"` // default "frpc-<slug>"
	InstallDir  string `json:"installDir"`
	Mirror      string `json:"mirror"`
	SudoPass    string `json:"sudoPassword,omitempty"`
}

type LocalDeployResult struct {
	Mode        string `json:"mode"`
	ServiceName string `json:"serviceName"`
	InstallDir  string `json:"installDir"`
	BinPath     string `json:"binPath"`
	ConfigPath  string `json:"configPath"`
	UnitPath    string `json:"unitPath"`
	Active      bool   `json:"active"`
	ActiveState string `json:"activeState"`
	Note        string `json:"note,omitempty"`
}

type LocalServiceStatus struct {
	Installed   bool   `json:"installed"`
	Mode        string `json:"mode,omitempty"`
	ServiceName string `json:"serviceName,omitempty"`
	Active      bool   `json:"active"`
	ActiveState string `json:"activeState,omitempty"`
	Enabled     string `json:"enabled,omitempty"`
	ConfigPath  string `json:"configPath,omitempty"`
	BinPath     string `json:"binPath,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

func defaultLocalServiceName(c *store.Client) string {
	var slug strings.Builder
	for _, r := range strings.ToLower(c.Name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			slug.WriteRune(r)
		} else if r == '-' || r == '_' || r == ' ' {
			slug.WriteByte('-')
		}
	}
	s := strings.Trim(slug.String(), "-")
	if s == "" {
		s = strings.ReplaceAll(c.ID, "_", "-")
	}
	if len(s) > 32 {
		s = s[:32]
	}
	return "frpc-" + s
}

// DeployLocalClient installs frpc + frpc.toml as a persistent Linux systemd
// service (user mode by default — no root required — or system mode).
func DeployLocalClient(ctx context.Context, st *store.Store, c *store.Client, opts LocalDeployOpts) (*LocalDeployResult, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("本机 systemd 常驻服务仅支持 Linux；Windows 请直接使用内置 frpc 托管运行")
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "user"
	}
	if mode != "user" && mode != "system" {
		return nil, fmt.Errorf("不支持的本地部署模式: %q (仅支持 user 或 system)", mode)
	}

	svcName := strings.TrimSpace(opts.ServiceName)
	if svcName == "" {
		if c.LocalService != nil && c.LocalService.ServiceName != "" {
			svcName = c.LocalService.ServiceName
		} else {
			svcName = defaultLocalServiceName(c)
		}
	}
	if err := validateServiceName(svcName); err != nil {
		return nil, err
	}

	mirror := opts.Mirror
	if mirror == "" {
		_ = st.Read(func(state *store.State) error {
			mirror = state.Settings.Mirror
			return nil
		})
	}

	binSrc, err := frp.EnsureLocalBinary(ctx, st.BinDir(), c.FrpVersion, "frpc", mirror, nil)
	if err != nil {
		return nil, err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	installDir := strings.TrimSpace(opts.InstallDir)
	var unitPath string
	if mode == "user" {
		if installDir == "" {
			installDir = filepath.Join(home, ".local", "share", "frpdeck", svcName)
		}
		unitPath = filepath.Join(home, ".config", "systemd", "user", svcName+".service")
	} else {
		if installDir == "" {
			installDir = filepath.Join("/opt/frpdeck-clients", svcName)
		}
		unitPath = filepath.Join("/etc/systemd/system", svcName+".service")
	}
	if err := validateInstallDir(installDir); err != nil {
		return nil, err
	}

	binPath := filepath.Join(installDir, "frpc")
	cfgPath := filepath.Join(installDir, "frpc.toml")
	logPath := filepath.Join(installDir, "frpc.log")

	renderOpts, err := frp.PlainClientOpts(st, c, logPath)
	if err != nil {
		return nil, err
	}
	// Do not bind the built-in runner's admin port in the systemd service so
	// switching between built-in and systemd modes never causes port collisions.
	renderOpts.AdminPort = 0
	renderOpts.AdminUser = ""
	renderOpts.AdminPass = ""
	tomlContent, err := frp.RenderClientTOML(renderOpts)
	if err != nil {
		return nil, err
	}

	// Verify config using the local frpc binary before touching systemd.
	tmpCfg, err := os.CreateTemp("", "frpc-verify-*.toml")
	if err != nil {
		return nil, err
	}
	tmpCfgName := tmpCfg.Name()
	defer os.Remove(tmpCfgName)
	if _, err := tmpCfg.WriteString(tomlContent); err != nil {
		tmpCfg.Close()
		return nil, err
	}
	tmpCfg.Close()
	if err := frp.VerifyConfig(ctx, binSrc, tmpCfgName); err != nil {
		return nil, fmt.Errorf("frpc 配置校验失败: %w", err)
	}

	unitContent := renderClientUnit(svcName, binPath, cfgPath, installDir, mode)

	if mode == "user" {
		if err := os.MkdirAll(installDir, 0o700); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
			return nil, err
		}
		// Stop existing service before replacing binary.
		_, _ = runSystemctl(ctx, "user", "", "stop", svcName+".service")
		if err := copyFile(binSrc, binPath, 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(cfgPath, []byte(tomlContent), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
			return nil, err
		}
		if out, err := runSystemctl(ctx, "user", "", "daemon-reload"); err != nil {
			return nil, fmt.Errorf("systemctl --user daemon-reload 失败: %v %s", err, out)
		}
		if out, err := runSystemctl(ctx, "user", "", "enable", "--now", svcName+".service"); err != nil {
			return nil, fmt.Errorf("启动用户级 systemd 服务失败: %v %s", err, out)
		}
	} else {
		script := fmt.Sprintf(`set -e
systemctl stop %s.service 2>/dev/null || true
mkdir -p %s
install -m 0755 %s %s
install -m 0600 %s %s
cat > %s <<'FRPDECK_UNIT'
%sFRPDECK_UNIT
chmod 0644 %s
systemctl daemon-reload
systemctl enable --now %s.service
`, svcName, sq(installDir), sq(binSrc), sq(binPath), sq(tmpCfgName), sq(cfgPath), sq(unitPath), unitContent, sq(unitPath), svcName)
		if out, err := runLocalSudo(ctx, script, opts.SudoPass); err != nil {
			return nil, fmt.Errorf("安装系统级 systemd 服务失败: %v %s", err, out)
		}
	}

	activeState, _ := runSystemctl(ctx, mode, opts.SudoPass, "is-active", svcName+".service")
	activeState = strings.TrimSpace(activeState)
	active := activeState == "active"

	ls := &store.LocalService{
		Installed:   true,
		Mode:        mode,
		ServiceName: svcName,
		InstallDir:  installDir,
		ConfigPath:  cfgPath,
		BinPath:     binPath,
		InstalledAt: time.Now(),
	}
	if err := st.Update(func(state *store.State) error {
		for _, item := range state.Clients {
			if item.ID == c.ID {
				item.LocalService = ls
				item.UpdatedAt = time.Now()
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	note := "已安装为 Linux systemd 服务并设置开机自启"
	if mode == "user" {
		note += "（提示：若希望退出登录会话后仍保持运行，可执行 loginctl enable-linger $USER）"
	}
	return &LocalDeployResult{
		Mode:        mode,
		ServiceName: svcName,
		InstallDir:  installDir,
		BinPath:     binPath,
		ConfigPath:  cfgPath,
		UnitPath:    unitPath,
		Active:      active,
		ActiveState: activeState,
		Note:        note,
	}, nil
}

func LocalClientStatus(ctx context.Context, c *store.Client) *LocalServiceStatus {
	if c.LocalService == nil || !c.LocalService.Installed {
		return &LocalServiceStatus{Installed: false}
	}
	ls := c.LocalService
	st := &LocalServiceStatus{
		Installed:   true,
		Mode:        ls.Mode,
		ServiceName: ls.ServiceName,
		ConfigPath:  ls.ConfigPath,
		BinPath:     ls.BinPath,
	}
	stateOut, _ := runSystemctl(ctx, ls.Mode, "", "is-active", ls.ServiceName+".service")
	st.ActiveState = strings.TrimSpace(stateOut)
	st.Active = st.ActiveState == "active"
	enOut, _ := runSystemctl(ctx, ls.Mode, "", "is-enabled", ls.ServiceName+".service")
	st.Enabled = strings.TrimSpace(enOut)
	detail, _ := runSystemctl(ctx, ls.Mode, "", "status", "--no-pager", "-n", "10", ls.ServiceName+".service")
	st.Detail = strings.TrimSpace(detail)
	return st
}

// LocalClientAction runs start / stop / restart / sync / uninstall against an
// installed local systemd frpc service.
func LocalClientAction(ctx context.Context, st *store.Store, c *store.Client, action, sudoPass string) (*LocalServiceStatus, error) {
	if c.LocalService == nil || !c.LocalService.Installed {
		return nil, errors.New("该客户端尚未部署为本地 systemd 服务")
	}
	ls := c.LocalService
	if err := validateServiceName(ls.ServiceName); err != nil {
		return nil, err
	}

	switch action {
	case "start", "stop", "restart":
		if out, err := runSystemctl(ctx, ls.Mode, sudoPass, action, ls.ServiceName+".service"); err != nil {
			return nil, fmt.Errorf("systemctl %s 失败: %v %s", action, err, out)
		}
		return LocalClientStatus(ctx, c), nil

	case "sync":
		logPath := filepath.Join(ls.InstallDir, "frpc.log")
		opts, err := frp.PlainClientOpts(st, c, logPath)
		if err != nil {
			return nil, err
		}
		opts.AdminPort = 0
		opts.AdminUser = ""
		opts.AdminPass = ""
		content, err := frp.RenderClientTOML(opts)
		if err != nil {
			return nil, err
		}
		if ls.Mode == "user" {
			if err := os.WriteFile(ls.ConfigPath, []byte(content), 0o600); err != nil {
				return nil, err
			}
		} else {
			tmp, err := os.CreateTemp("", "frpc-sync-*.toml")
			if err != nil {
				return nil, err
			}
			tmpName := tmp.Name()
			defer os.Remove(tmpName)
			_, _ = tmp.WriteString(content)
			tmp.Close()
			if out, err := runLocalSudo(ctx, fmt.Sprintf("install -m 0600 %s %s", sq(tmpName), sq(ls.ConfigPath)), sudoPass); err != nil {
				return nil, fmt.Errorf("同步配置失败: %v %s", err, out)
			}
		}
		if out, err := runSystemctl(ctx, ls.Mode, sudoPass, "restart", ls.ServiceName+".service"); err != nil {
			return nil, fmt.Errorf("重启本地服务失败: %v %s", err, out)
		}
		return LocalClientStatus(ctx, c), nil

	case "uninstall":
		if ls.Mode == "user" {
			_, _ = runSystemctl(ctx, "user", "", "disable", "--now", ls.ServiceName+".service")
			home, _ := os.UserHomeDir()
			_ = os.Remove(filepath.Join(home, ".config", "systemd", "user", ls.ServiceName+".service"))
			_, _ = runSystemctl(ctx, "user", "", "daemon-reload")
			if ls.InstallDir != "" && strings.Contains(ls.InstallDir, "frpdeck") {
				_ = os.RemoveAll(ls.InstallDir)
			} else if ls.InstallDir != "" {
				_ = os.Remove(filepath.Join(ls.InstallDir, "frpc"))
				_ = os.Remove(filepath.Join(ls.InstallDir, "frpc.toml"))
				_ = os.Remove(filepath.Join(ls.InstallDir, "frpc.log"))
			}
		} else {
			var cleanupCmd string
			if ls.InstallDir != "" && strings.Contains(ls.InstallDir, "frpdeck") {
				cleanupCmd = fmt.Sprintf("rm -rf %s", sq(ls.InstallDir))
			} else if ls.InstallDir != "" {
				cleanupCmd = fmt.Sprintf("rm -f %s %s %s",
					sq(filepath.Join(ls.InstallDir, "frpc")),
					sq(filepath.Join(ls.InstallDir, "frpc.toml")),
					sq(filepath.Join(ls.InstallDir, "frpc.log")))
			}
			script := fmt.Sprintf(`systemctl disable --now %s.service 2>/dev/null || true
rm -f /etc/systemd/system/%s.service
systemctl daemon-reload
%s`, ls.ServiceName, ls.ServiceName, cleanupCmd)
			if out, err := runLocalSudo(ctx, script, sudoPass); err != nil {
				return nil, fmt.Errorf("卸载系统级服务失败: %v %s", err, out)
			}
		}
		_ = st.Update(func(state *store.State) error {
			for _, item := range state.Clients {
				if item.ID == c.ID {
					item.LocalService = nil
					item.UpdatedAt = time.Now()
				}
			}
			return nil
		})
		return &LocalServiceStatus{Installed: false}, nil

	default:
		return nil, fmt.Errorf("不支持的操作: %q", action)
	}
}

// RenderInstallScript generates a self-contained bash installer script that
// installs frpc + frpc.toml + systemd service on any Linux host.
func RenderInstallScript(st *store.Store, c *store.Client, mirror string) (string, error) {
	svcName := defaultLocalServiceName(c)
	ver := c.FrpVersion
	if ver == "" {
		ver = frp.DefaultVersion
	}
	opts, err := frp.PlainClientOpts(st, c, fmt.Sprintf("/opt/%s/frpc.log", svcName))
	if err != nil {
		return "", err
	}
	opts.AdminPort = 0
	opts.AdminUser = ""
	opts.AdminPass = ""
	tomlContent, err := frp.RenderClientTOML(opts)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(tomlContent, "\n") {
		tomlContent += "\n"
	}
	safeCommentName := strings.NewReplacer("\r", " ", "\n", " ").Replace(c.Name)
	heredocMarker := "FRPDECK_TOML_EOF"
	for strings.Contains(tomlContent, heredocMarker) {
		heredocMarker += "_X"
	}
	mirrorPrefix := strings.TrimSpace(mirror)
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
# Standalone frpc installer generated by frpdeck for client: %s
FRP_VERSION=%q
SERVICE_NAME=%q
INSTALL_DIR="/opt/${SERVICE_NAME}"
MIRROR=%q

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) FRP_ARCH="amd64" ;;
  aarch64|arm64) FRP_ARCH="arm64" ;;
  armv7*|armv6*) FRP_ARCH="arm" ;;
  riscv64) FRP_ARCH="riscv64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

ASSET="frp_${FRP_VERSION}_linux_${FRP_ARCH}.tar.gz"
OFFICIAL_URL="https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/${ASSET}"
URL="$OFFICIAL_URL"
if [ -n "$MIRROR" ]; then
  if [[ "$MIRROR" == *"{url}"* ]]; then
    URL="${MIRROR//\{url\}/$OFFICIAL_URL}"
  else
    URL="${MIRROR%%/}/${OFFICIAL_URL}"
  fi
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT
echo "Downloading ${URL} ..."
curl -fSL "$URL" -o "${TMPDIR}/${ASSET}"
tar -xzf "${TMPDIR}/${ASSET}" -C "$TMPDIR"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

$SUDO systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
$SUDO mkdir -p "$INSTALL_DIR"
$SUDO install -m 0755 "${TMPDIR}/frp_${FRP_VERSION}_linux_${FRP_ARCH}/frpc" "${INSTALL_DIR}/frpc"

cat > "${TMPDIR}/frpc.toml" <<'%s'
%s%s
$SUDO install -m 0600 "${TMPDIR}/frpc.toml" "${INSTALL_DIR}/frpc.toml"
$SUDO "${INSTALL_DIR}/frpc" verify -c "${INSTALL_DIR}/frpc.toml"

cat > "${TMPDIR}/${SERVICE_NAME}.service" <<FRPDECK_UNIT
[Unit]
Description=frp client (${SERVICE_NAME})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/frpc -c ${INSTALL_DIR}/frpc.toml
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
FRPDECK_UNIT

$SUDO install -m 0644 "${TMPDIR}/${SERVICE_NAME}.service" "/etc/systemd/system/${SERVICE_NAME}.service"
$SUDO systemctl daemon-reload
$SUDO systemctl enable --now "${SERVICE_NAME}.service"
$SUDO systemctl status "${SERVICE_NAME}.service" --no-pager -n 10
`, safeCommentName, frp.NormalizeVersion(ver), svcName, mirrorPrefix, heredocMarker, tomlContent, heredocMarker), nil
}

func renderClientUnit(svcName, binPath, cfgPath, workDir, mode string) string {
	wantedBy := "default.target"
	if mode == "system" {
		wantedBy = "multi-user.target"
	}
	return fmt.Sprintf(`[Unit]
Description=frp client (%s) managed by frpdeck
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s -c %s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=%s
`, svcName, workDir, binPath, cfgPath, wantedBy)
}

func runSystemctl(ctx context.Context, mode, sudoPass string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if mode == "user" {
		full := append([]string{"--user"}, args...)
		cmd := exec.CommandContext(cctx, "systemctl", full...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// system mode: status / is-active / is-enabled don't need root
	if len(args) > 0 && (args[0] == "is-active" || args[0] == "is-enabled" || args[0] == "status") {
		cmd := exec.CommandContext(cctx, "systemctl", args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(cctx, "systemctl", args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = sq(a)
	}
	return runLocalSudo(cctx, "systemctl "+strings.Join(quoted, " "), sudoPass)
}

func runLocalSudo(ctx context.Context, script, sudoPass string) (string, error) {
	if os.Geteuid() == 0 {
		cmd := exec.CommandContext(ctx, "bash", "-lc", script)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// Try passwordless sudo first if no password was provided.
	if sudoPass == "" {
		cmd := exec.CommandContext(ctx, "sudo", "-n", "--", "bash", "-lc", script)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("需要 root 权限或 sudo 密码（或改用 --mode user 免 root 部署）: %s", strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	cmd := exec.CommandContext(ctx, "sudo", "-S", "-p", "", "--", "bash", "-lc", script)
	cmd.Stdin = strings.NewReader(sudoPass + "\n")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

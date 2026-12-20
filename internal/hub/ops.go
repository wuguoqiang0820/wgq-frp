package hub

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/frp"
)

// FrpsOps abstracts local frps lifecycle & file management on the remote server.
// Notice: Uninstall is intentionally absent from this interface. Reclaiming a
// remote frps server must always be performed over SSH.
type FrpsOps interface {
	ServiceAction(ctx context.Context, action string) (string, error)
	ReadLogs(ctx context.Context, lines int) (string, error)
	ReadConfig(ctx context.Context) (string, error)
	WriteConfig(ctx context.Context, content string, restart bool) error
	ProbePort(ctx context.Context, port int) (bool, error)
}

type localFrpsOps struct {
	srv *Server
}

func (o *localFrpsOps) ServiceAction(ctx context.Context, action string) (string, error) {
	action = strings.TrimSpace(strings.ToLower(action))
	cfg := o.srv.configSnapshot()
	svc := cfg.FrpsServiceName
	if svc == "" {
		svc = "frps"
	}

	var cmd *exec.Cmd
	switch action {
	case "status":
		cmd = exec.CommandContext(ctx, "systemctl", "status", svc, "--no-pager", "-l")
	case "start", "stop", "restart":
		cmd = exec.CommandContext(ctx, "systemctl", action, svc)
	default:
		// Uninstall is explicitly forbidden on Hub API.
		return "", fmt.Errorf("%w: 不支持的操作 %q（仅支持 status/start/stop/restart；卸载回收请通过 SSH 执行）", ErrInvalidRequest, action)
	}

	out, err := cmd.CombinedOutput()
	outStr := strings.TrimSpace(string(out))
	if action == "status" {
		// systemctl status exits non-zero when inactive; return status text cleanly.
		if outStr == "" && err != nil {
			return "", fmt.Errorf("查询 frps 状态失败: %w", err)
		}
		return outStr, nil
	}
	if err != nil {
		diag, _ := exec.CommandContext(ctx, "journalctl", "-u", svc, "-n", "25", "--no-pager").CombinedOutput()
		if len(diag) > 0 {
			return outStr, fmt.Errorf("systemctl %s %s 失败: %v\n%s", action, svc, err, strings.TrimSpace(string(diag)))
		}
		return outStr, fmt.Errorf("systemctl %s %s 失败: %v %s", action, svc, err, outStr)
	}

	if action == "start" || action == "restart" {
		if err := waitLocalPort(ctx, cfg.FrpsBindPort, 8*time.Second); err != nil {
			diag, _ := exec.CommandContext(ctx, "journalctl", "-u", svc, "-n", "25", "--no-pager").CombinedOutput()
			if len(diag) > 0 {
				return outStr, fmt.Errorf("frps %s 后端口 %d 未就绪: %v\n%s", action, cfg.FrpsBindPort, err, strings.TrimSpace(string(diag)))
			}
			return outStr, fmt.Errorf("frps %s 后端口 %d 未就绪: %w", action, cfg.FrpsBindPort, err)
		}
	}
	stateOut, _ := exec.CommandContext(ctx, "systemctl", "is-active", svc).CombinedOutput()
	if s := strings.TrimSpace(string(stateOut)); s != "" {
		return s, nil
	}
	return "ok", nil
}

func (o *localFrpsOps) ReadLogs(ctx context.Context, lines int) (string, error) {
	if lines <= 0 || lines > 2000 {
		lines = 200
	}
	cfg := o.srv.configSnapshot()
	if cfg.FrpsLogPath != "" {
		if text, err := frp.TailFile(cfg.FrpsLogPath, lines); err == nil && strings.TrimSpace(text) != "" {
			return text, nil
		}
	}
	svc := cfg.FrpsServiceName
	if svc == "" {
		svc = "frps"
	}
	out, err := exec.CommandContext(ctx, "journalctl", "-u", svc, "-n", strconv.Itoa(lines), "--no-pager").CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", fmt.Errorf("读取 frps 日志失败: %w", err)
	}
	return string(out), nil
}

func (o *localFrpsOps) ReadConfig(ctx context.Context) (string, error) {
	cfg := o.srv.configSnapshot()
	data, err := os.ReadFile(cfg.FrpsConfigPath)
	if err != nil {
		return "", fmt.Errorf("读取 frps 配置失败 (%s): %w", cfg.FrpsConfigPath, err)
	}
	return string(data), nil
}

func (o *localFrpsOps) WriteConfig(ctx context.Context, content string, restart bool) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("%w: 配置内容不能为空", ErrInvalidRequest)
	}
	cfg := o.srv.configSnapshot()
	dir := filepath.Dir(cfg.FrpsConfigPath)
	tmp, err := os.CreateTemp(dir, ".frps-verify-*.toml")
	if err != nil {
		return fmt.Errorf("创建临时校验文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Verify syntax using frps binary before touching the live config.
	if cfg.FrpsBinPath != "" {
		if _, err := os.Stat(cfg.FrpsBinPath); err == nil {
			vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, verr := exec.CommandContext(vctx, cfg.FrpsBinPath, "verify", "-c", tmpPath).CombinedOutput()
			if verr != nil {
				return fmt.Errorf("frps verify 校验失败: %s", strings.TrimSpace(string(out)))
			}
		}
	}

	if err := os.Rename(tmpPath, cfg.FrpsConfigPath); err != nil {
		return fmt.Errorf("写入 frps.toml 失败: %w", err)
	}
	o.srv.syncConfigFromTOML(content)

	if restart {
		if _, err := o.ServiceAction(ctx, "restart"); err != nil {
			return err
		}
	}
	return nil
}

func (o *localFrpsOps) ProbePort(ctx context.Context, port int) (bool, error) {
	if port <= 0 || port > 65535 {
		return false, fmt.Errorf("%w: 无效端口 %d", ErrInvalidRequest, port)
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false, nil
	}
	_ = conn.Close()
	return true, nil
}

func waitLocalPort(ctx context.Context, port int, timeout time.Duration) error {
	if port <= 0 {
		return nil
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("等待监听超时")
}

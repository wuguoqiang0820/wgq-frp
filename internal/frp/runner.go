package frp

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
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"frpdeck/internal/store"
)

type RunnerStatus struct {
	ClientID  string              `json:"clientId"`
	Running   bool                `json:"running"`
	PID       int                 `json:"pid,omitempty"`
	AdminPort int                 `json:"adminPort,omitempty"`
	LogPath   string              `json:"logPath"`
	Config    string              `json:"configPath"`
	Proxies   []ClientProxyStatus `json:"proxies,omitempty"`
	Error     string              `json:"error,omitempty"`
}

type ClientProxyStatus struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Err        string `json:"err"`
	LocalAddr  string `json:"local_addr"`
	Plugin     string `json:"plugin"`
	RemoteAddr string `json:"remote_addr"`
}

type Runner struct {
	Store *store.Store
}

func NewRunner(st *store.Store) *Runner {
	return &Runner{Store: st}
}

func (r *Runner) pidPath(id string) string {
	return filepath.Join(r.Store.RunDir(), id+".pid")
}

func (r *Runner) logPath(id string) string {
	return filepath.Join(r.Store.LogDir(), "client-"+id+".log")
}

func (r *Runner) configPath(id string) string {
	return filepath.Join(r.Store.ClientDir(id), "frpc.toml")
}

// Start launches the managed built-in frpc process for the given client profile.
// The process is detached (Setsid) and tracked via PID file so CLI commands and
// the web server share consistent process ownership.
func (r *Runner) Start(ctx context.Context, c *store.Client, mirror string, logf func(string, ...any)) (*RunnerStatus, error) {
	if err := r.Store.EnsureDirs(); err != nil {
		return nil, err
	}
	if st := r.Status(ctx, c); st.Running {
		return st, nil
	}

	needAdminUpdate := false
	if c.AdminPort == 0 || !isPortFree(c.AdminPort) {
		p, err := pickFreePort()
		if err != nil {
			return nil, err
		}
		c.AdminPort = p
		needAdminUpdate = true
	}
	if c.AdminUser == "" {
		c.AdminUser = "frpdeck"
		needAdminUpdate = true
	}
	if c.AdminPass == "" {
		pass := randomToken(16)
		enc, err := r.Store.Encrypt(pass)
		if err != nil {
			return nil, err
		}
		c.AdminPass = enc
		needAdminUpdate = true
	}
	if needAdminUpdate {
		_ = r.Store.Update(func(st *store.State) error {
			for _, item := range st.Clients {
				if item.ID == c.ID {
					item.AdminPort = c.AdminPort
					item.AdminUser = c.AdminUser
					item.AdminPass = c.AdminPass
				}
			}
			return nil
		})
	}

	bin, err := EnsureLocalBinary(ctx, r.Store.BinDir(), c.FrpVersion, "frpc", mirror, logf)
	if err != nil {
		return nil, err
	}
	cfgPath, err := r.WriteConfig(c)
	if err != nil {
		return nil, err
	}
	if err := VerifyConfig(ctx, bin, cfgPath); err != nil {
		return nil, fmt.Errorf("frpc 配置校验失败: %w", err)
	}

	logPath := r.logPath(c.ID)
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer lf.Close()

	cmd := exec.Command(bin, "-c", cfgPath)
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 frpc 失败: %w", err)
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	if err := os.WriteFile(r.pidPath(c.ID), []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		return nil, err
	}

	// Give frpc a moment to start or fail fast.
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			tail, _ := TailFile(logPath, 20)
			_ = os.Remove(r.pidPath(c.ID))
			return nil, fmt.Errorf("frpc 启动后立即退出:\n%s", tail)
		}
		if _, err := r.queryAdminStatus(ctx, c); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return r.Status(ctx, c), nil
}

func (r *Runner) WriteConfig(c *store.Client) (string, error) {
	dir := r.Store.ClientDir(c.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	opts, err := PlainClientOpts(r.Store, c, r.logPath(c.ID))
	if err != nil {
		return "", err
	}
	content, err := RenderClientTOML(opts)
	if err != nil {
		return "", err
	}
	cfgPath := r.configPath(c.ID)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		return "", err
	}
	return cfgPath, nil
}

func VerifyConfig(ctx context.Context, bin, cfgPath string) error {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "verify", "-c", cfgPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

// Reload updates frpc.toml on disk and asks the running frpc process to hot
// reload via its admin API.
func (r *Runner) Reload(ctx context.Context, c *store.Client) error {
	if _, err := r.WriteConfig(c); err != nil {
		return err
	}
	st := r.Status(ctx, c)
	if !st.Running {
		return nil
	}
	adminPass, _ := r.Store.Decrypt(c.AdminPass)
	if c.AdminPort <= 0 {
		return errors.New("未配置 frpc admin 端口，无法热重载")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/api/reload", c.AdminPort), nil)
	if err != nil {
		return err
	}
	if c.AdminUser != "" || adminPass != "" {
		req.SetBasicAuth(c.AdminUser, adminPass)
	}
	httpClient := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("热重载请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("frpc 热重载失败 (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (r *Runner) Stop(ctx context.Context, c *store.Client) error {
	pid, ok := r.readPID(c.ID)
	if !ok {
		return nil
	}
	if pidAlive(pid) {
		_ = syscall.Kill(pid, syscall.SIGTERM)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if !pidAlive(pid) {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if pidAlive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	_ = os.Remove(r.pidPath(c.ID))
	return nil
}

func (r *Runner) Status(ctx context.Context, c *store.Client) *RunnerStatus {
	st := &RunnerStatus{
		ClientID:  c.ID,
		AdminPort: c.AdminPort,
		LogPath:   r.logPath(c.ID),
		Config:    r.configPath(c.ID),
	}
	pid, ok := r.readPID(c.ID)
	if !ok || !pidAlive(pid) {
		if ok {
			_ = os.Remove(r.pidPath(c.ID))
		}
		return st
	}
	st.Running = true
	st.PID = pid
	proxies, err := r.queryAdminStatus(ctx, c)
	if err != nil {
		st.Error = err.Error()
	} else {
		st.Proxies = proxies
	}
	return st
}

func (r *Runner) Logs(id string, lines int) (string, error) {
	return TailFile(r.logPath(id), lines)
}

func (r *Runner) queryAdminStatus(ctx context.Context, c *store.Client) ([]ClientProxyStatus, error) {
	if c.AdminPort <= 0 {
		return nil, nil
	}
	adminPass, _ := r.Store.Decrypt(c.AdminPass)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/api/status", c.AdminPort), nil)
	if err != nil {
		return nil, err
	}
	if c.AdminUser != "" || adminPass != "" {
		req.SetBasicAuth(c.AdminUser, adminPass)
	}
	httpClient := &http.Client{Timeout: 2 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("admin HTTP %d", resp.StatusCode)
	}
	var byType map[string][]ClientProxyStatus
	if err := json.NewDecoder(resp.Body).Decode(&byType); err != nil {
		return nil, err
	}
	var out []ClientProxyStatus
	for _, list := range byType {
		out = append(out, list...)
	}
	return out, nil
}

func (r *Runner) readPID(id string) (int, bool) {
	data, err := os.ReadFile(r.pidPath(id))
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	return pid, true
}

func pidAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	// Verify on Linux that it's actually frpc (guards against PID reuse).
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err == nil && len(cmdline) > 0 {
		if !bytes.Contains(cmdline, []byte("frpc")) {
			return false
		}
	}
	return true
}

func TailFile(path string, lines int) (string, error) {
	if lines <= 0 {
		lines = 100
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) <= lines {
		return string(data), nil
	}
	return strings.Join(all[len(all)-lines:], "\n") + "\n", nil
}

func isPortFree(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func randomToken(n int) string {
	buf := make([]byte, n)
	_, _ = io.ReadFull(rand.Reader, buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

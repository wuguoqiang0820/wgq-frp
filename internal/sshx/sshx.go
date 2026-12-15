// Package sshx wraps SSH/SFTP for remote deployment and management.
package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Target struct {
	Host           string
	Port           int
	User           string
	Password       string
	PrivateKey     string
	KeyPassphrase  string
	Timeout        time.Duration
	Insecure       bool
	KnownHostsPath string
}

func (t Target) addr() string {
	port := t.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(t.Host, fmt.Sprint(port))
}

func (t Target) user() string {
	if t.User == "" {
		return "root"
	}
	return t.User
}

type Client struct {
	ssh        *ssh.Client
	sftp       *sftp.Client
	mu         sync.Mutex
	root       *bool
	sudoNoPass *bool
}

type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

func (r Result) Output() string {
	out := strings.TrimSpace(r.Stdout)
	errOut := strings.TrimSpace(r.Stderr)
	if out == "" {
		return errOut
	}
	if errOut == "" {
		return out
	}
	return out + "\n" + errOut
}

func (r Result) OK() bool { return r.ExitCode == 0 }

// Dial opens an SSH connection using password, explicit private key, or the
// local ssh-agent / default keys, in that order of preference.
func Dial(ctx context.Context, t Target) (*Client, error) {
	if t.Host == "" {
		return nil, errors.New("ssh: host is required")
	}
	if t.Timeout == 0 {
		t.Timeout = 15 * time.Second
	}

	auths, err := buildAuths(t)
	if err != nil {
		return nil, err
	}
	if len(auths) == 0 {
		return nil, errors.New("ssh: no authentication method available (provide a password, a private key, or start ssh-agent)")
	}

	cfg := &ssh.ClientConfig{
		User:            t.user(),
		Auth:            auths,
		HostKeyCallback: hostKeyCallback(t),
		Timeout:         t.Timeout,
	}
	cfg.Config = ssh.Config{
		KeyExchanges: nil,
	}

	type dialResult struct {
		c   *ssh.Client
		err error
	}
	ch := make(chan dialResult, 1)
	go func() {
		c, err := ssh.Dial("tcp", t.addr(), cfg)
		ch <- dialResult{c, err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			res := <-ch
			if res.c != nil {
				_ = res.c.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return nil, friendlyDialError(res.err, t)
		}
		return &Client{ssh: res.c}, nil
	}
}

func friendlyDialError(err error, t Target) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unable to authenticate"):
		return fmt.Errorf("SSH 认证失败 (%s@%s)：请检查用户名、密码或私钥是否正确，以及目标是否允许该登录方式", t.user(), t.addr())
	case strings.Contains(msg, "connection refused"):
		return fmt.Errorf("SSH 连接被拒绝 (%s)：端口未开放或 sshd 未运行", t.addr())
	case strings.Contains(msg, "i/o timeout"), strings.Contains(msg, "connection timed out"):
		return fmt.Errorf("SSH 连接超时 (%s)：请检查网络、防火墙或安全组是否放行该端口", t.addr())
	case strings.Contains(msg, "knownhosts: key mismatch"), strings.Contains(msg, "remote host identification has changed"):
		return fmt.Errorf("SSH 主机密钥发生变化 (%s)，可能存在中间人风险。确认无误后可删除 %s 中对应条目或使用 --insecure", t.addr(), t.KnownHostsPath)
	}
	return fmt.Errorf("SSH 连接失败 (%s): %w", t.addr(), err)
}

func buildAuths(t Target) ([]ssh.AuthMethod, error) {
	var auths []ssh.AuthMethod

	if t.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if t.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(t.PrivateKey), []byte(t.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(t.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}

	if t.Password != "" {
		auths = append(auths, ssh.Password(t.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = t.Password
			}
			return answers, nil
		}))
	}

	if t.PrivateKey == "" {
		// ssh-agent: collect signers eagerly and close the agent socket right
		// away so long-running frpdeck serve does not leak file descriptors.
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if conn, err := net.Dial("unix", sock); err == nil {
				signers, signErr := agent.NewClient(conn).Signers()
				_ = conn.Close()
				if signErr == nil && len(signers) > 0 {
					auths = append(auths, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
						return signers, nil
					}))
				}
			}
		}
		// default keys
		home, _ := os.UserHomeDir()
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			path := filepath.Join(home, ".ssh", name)
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			signer, err := ssh.ParsePrivateKey(data)
			if err != nil {
				continue
			}
			auths = append(auths, ssh.PublicKeys(signer))
		}
	}
	return auths, nil
}

func hostKeyCallback(t Target) ssh.HostKeyCallback {
	path := t.KnownHostsPath
	if t.Insecure {
		return ssh.InsecureIgnoreHostKey()
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if path == "" {
			return nil
		}
		verify := func() error {
			cb, err := knownhosts.New(path)
			if err != nil {
				var pathErr *os.PathError
				if errors.As(err, &pathErr) {
					return nil // missing/empty file: trust on first use
				}
				if strings.Contains(err.Error(), "no entries") {
					return nil
				}
				return err
			}
			err = cb(hostname, remote, key)
			if err == nil {
				return nil
			}
			var ke *knownhosts.KeyError
			if errors.As(err, &ke) && len(ke.Want) == 0 {
				return nil // unknown host: TOFU below
			}
			return err
		}
		if err := verify(); err != nil {
			return err
		}
		return appendKnownHost(path, hostname, key)
	}
}

func appendKnownHost(path, hostname string, key ssh.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)

	line := knownhosts.Line([]string{hostname}, key)
	existing, _ := os.ReadFile(path)
	for _, l := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(l) == line {
			return nil
		}
		// Same host already recorded with a different key: do not append;
		// verification above would have failed with a mismatch.
		if strings.HasPrefix(strings.TrimSpace(l), hostname+" ") {
			return nil
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line + "\n")
	return err
}

func (c *Client) Close() error {
	if c.sftp != nil {
		_ = c.sftp.Close()
	}
	if c.ssh != nil {
		return c.ssh.Close()
	}
	return nil
}

func (c *Client) Run(ctx context.Context, cmd string) (Result, error) {
	return c.RunInput(ctx, cmd, "")
}

func (c *Client) RunInput(ctx context.Context, cmd, stdin string) (Result, error) {
	session, err := c.ssh.NewSession()
	if err != nil {
		return Result{}, err
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	session.Stdin = strings.NewReader(stdin)

	done := make(chan error, 1)
	go func() { done <- session.Run(cmd) }()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return Result{}, ctx.Err()
	case err = <-done:
	}

	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err == nil {
		return res, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitStatus()
		return res, nil
	}
	return res, err
}

func (c *Client) IsRoot(ctx context.Context) (bool, error) {
	c.mu.Lock()
	if c.root != nil {
		v := *c.root
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	res, err := c.Run(ctx, "id -u")
	if err != nil {
		return false, err
	}
	isRoot := strings.TrimSpace(res.Stdout) == "0"
	c.mu.Lock()
	c.root = &isRoot
	c.mu.Unlock()
	return isRoot, nil
}

// RunSudo runs a command as root. It uses plain execution for root users,
// passwordless sudo when available, and `sudo -S` with the supplied password.
func (c *Client) RunSudo(ctx context.Context, cmd, password string) (Result, error) {
	isRoot, err := c.IsRoot(ctx)
	if err != nil {
		return Result{}, err
	}
	if isRoot {
		return c.Run(ctx, "bash -lc "+shellQuote(cmd))
	}

	c.mu.Lock()
	noPass := c.sudoNoPass
	c.mu.Unlock()
	if noPass == nil {
		res, err := c.Run(ctx, "sudo -n true")
		if err != nil {
			return Result{}, err
		}
		v := res.OK()
		c.mu.Lock()
		c.sudoNoPass = &v
		c.mu.Unlock()
		noPass = &v
	}

	if *noPass {
		res, err := c.Run(ctx, "sudo -n -- bash -lc "+shellQuote(cmd))
		if err != nil {
			return res, err
		}
		return res, nil
	}
	if password == "" {
		return Result{}, errors.New("目标机 sudo 需要密码：请提供 sudo 密码（SSH 用户不是 root 时）")
	}
	// Use -S to read the password from stdin, then the command body.
	res, err := c.RunInput(ctx, "sudo -S -p '' -- bash -lc "+shellQuote(cmd), password+"\n")
	if err != nil {
		return res, err
	}
	if !res.OK() && looksLikeSudoAuthError(res.Stderr) {
		return res, errors.New("sudo 密码错误或该用户无 sudo 权限")
	}
	return res, nil
}

func looksLikeSudoAuthError(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "incorrect password") ||
		strings.Contains(s, "sorry, try again") ||
		strings.Contains(s, "not in the sudoers") ||
		strings.Contains(s, "a password is required")
}

// WriteFile uploads content via SFTP, optionally installing it with sudo.
func (c *Client) WriteFile(ctx context.Context, remotePath string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error {
	if c.sftp == nil {
		sc, err := sftp.NewClient(c.ssh)
		if err != nil {
			return err
		}
		c.sftp = sc
	}
	if c.sftp != nil && !sudo {
		if err := c.sftp.MkdirAll(filepath.Dir(remotePath)); err != nil {
			// best effort; parent may already exist
		}
		f, err := c.sftp.OpenFile(remotePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
		if err != nil {
			return err
		}
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return err
		}
		if _, err := f.Write(content); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		return c.sftp.Chmod(remotePath, mode)
	}

	tmp := fmt.Sprintf("/tmp/frpdeck-%d-%s", time.Now().UnixNano(), filepath.Base(remotePath))
	f, err := c.sftp.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// The temp file lives only long enough to be installed with the target mode.
	defer func() {
		_, _ = c.Run(context.Background(), "rm -f "+shellQuote(tmp))
	}()
	cmd := fmt.Sprintf("mkdir -p %s && install -m %04o %s %s",
		shellQuote(filepath.Dir(remotePath)), mode.Perm(), shellQuote(tmp), shellQuote(remotePath))
	res, err := c.RunSudo(ctx, cmd, sudoPass)
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("install %s failed: %s", remotePath, res.Output())
	}
	return nil
}

// Upload streams an io.Reader to a remote temporary file.
func (c *Client) Upload(ctx context.Context, r io.Reader, remotePath string, mode os.FileMode) error {
	if c.sftp == nil {
		sc, err := sftp.NewClient(c.ssh)
		if err != nil {
			return err
		}
		c.sftp = sc
	}
	if err := c.sftp.MkdirAll(filepath.Dir(remotePath)); err != nil {
		// best effort
	}
	f, err := c.sftp.OpenFile(remotePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return c.sftp.Chmod(remotePath, mode)
}

func (c *Client) ReadFile(ctx context.Context, remotePath string, sudo bool, sudoPass string) (string, error) {
	if sudo {
		res, err := c.RunSudo(ctx, "cat "+shellQuote(remotePath), sudoPass)
		if err != nil {
			return "", err
		}
		if !res.OK() {
			return "", fmt.Errorf("%s", res.Output())
		}
		return res.Stdout, nil
	}
	if c.sftp == nil {
		sc, err := sftp.NewClient(c.ssh)
		if err != nil {
			return "", err
		}
		c.sftp = sc
	}
	f, err := c.sftp.Open(remotePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

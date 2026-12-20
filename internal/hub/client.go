package hub

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CertMismatchError is returned when a remote hub presents a TLS certificate
// whose SHA-256 fingerprint differs from the pinned TOFU fingerprint.
type CertMismatchError struct {
	Expected string
	Actual   string
}

func (e *CertMismatchError) Error() string {
	return fmt.Sprintf("远程 Hub TLS 证书指纹不匹配（可能发生重装或中间人攻击）：期望 %s，实际 %s", e.Expected, e.Actual)
}

// APIError represents an error returned by the remote Hub HTTP API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return e.Message
}

// Client talks to a remote frpdeck-hub over HTTPS (with TOFU cert pinning) or HTTP.
type Client struct {
	baseURL    string
	token      string
	pinnedFP   string
	httpClient *http.Client

	fpMu   sync.RWMutex
	seenFP string
}

type ClientOptions struct {
	BaseURL         string
	Token           string
	CertFingerprint string // pinned "sha256:..."; empty means TOFU (accept & record first seen)
	Timeout         time.Duration
}

// NormalizeBaseURL turns "1.2.3.4:7500" or "https://1.2.3.4:7500/" into a clean base URL.
func NormalizeBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

func NewClient(opts ClientOptions) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	c := &Client{
		baseURL:  NormalizeBaseURL(opts.BaseURL),
		token:    strings.TrimSpace(opts.Token),
		pinnedFP: NormalizeFingerprint(opts.CertFingerprint),
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Self-signed certs are verified explicitly via SHA-256 fingerprint pinning in VerifyConnection.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("远程 Hub 未提供 TLS 证书")
				}
				got := CertFingerprint(cs.PeerCertificates[0].Raw)
				c.fpMu.Lock()
				c.seenFP = got
				c.fpMu.Unlock()
				if c.pinnedFP != "" && got != c.pinnedFP {
					return &CertMismatchError{Expected: c.pinnedFP, Actual: got}
				}
				return nil
			},
		},
	}
	c.httpClient = &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	return c
}

// SeenFingerprint returns the SHA-256 fingerprint observed during the latest TLS handshake.
func (c *Client) SeenFingerprint() string {
	c.fpMu.RLock()
	defer c.fpMu.RUnlock()
	return c.seenFP
}

func (c *Client) SetToken(tok string) {
	c.token = strings.TrimSpace(tok)
}

func (c *Client) do(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		var mismatch *CertMismatchError
		if errors.As(err, &mismatch) {
			return mismatch
		}
		return fmt.Errorf("连接远程 Hub 失败 (%s): %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &errEnv)
		msg := strings.TrimSpace(errEnv.Error)
		if msg == "" {
			msg = fmt.Sprintf("Hub 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("解析 Hub 响应失败: %w", err)
		}
	}
	return nil
}

func (c *Client) Health(ctx context.Context) (*HealthInfo, error) {
	var h HealthInfo
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/health", nil, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (c *Client) Register(ctx context.Context, registerKey, username, password string) (*AuthResult, error) {
	var env struct {
		OK   bool       `json:"ok"`
		Data AuthResult `json:"data"`
	}
	err := c.do(ctx, http.MethodPost, "/hub/api/v1/auth/register", map[string]string{
		"registerKey": registerKey,
		"username":    username,
		"password":    password,
	}, &env)
	if err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) Login(ctx context.Context, username, password string) (*AuthResult, error) {
	var env struct {
		OK   bool       `json:"ok"`
		Data AuthResult `json:"data"`
	}
	err := c.do(ctx, http.MethodPost, "/hub/api/v1/auth/login", map[string]string{
		"username": username,
		"password": password,
	}, &env)
	if err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) Logout(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/hub/api/v1/auth/logout", nil, nil)
}

type MeResponse struct {
	User       PublicUser        `json:"user"`
	Connection ConnectionProfile `json:"connection"`
}

func (c *Client) Me(ctx context.Context) (*MeResponse, error) {
	var env struct {
		OK   bool       `json:"ok"`
		Data MeResponse `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/me", nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) ChangePassword(ctx context.Context, oldPassword, newPassword string) (string, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	err := c.do(ctx, http.MethodPost, "/hub/api/v1/me/password", map[string]string{
		"oldPassword": oldPassword,
		"newPassword": newPassword,
	}, &env)
	if err != nil {
		return "", err
	}
	return env.Data.Token, nil
}

func (c *Client) RotateFrpcToken(ctx context.Context) (*ConnectionProfile, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			FrpcToken  string            `json:"frpcToken"`
			Connection ConnectionProfile `json:"connection"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodPost, "/hub/api/v1/me/frpc-token/rotate", nil, &env); err != nil {
		return nil, err
	}
	return &env.Data.Connection, nil
}

func (c *Client) Overview(ctx context.Context) (*OverviewResponse, error) {
	var env struct {
		OK   bool             `json:"ok"`
		Data OverviewResponse `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/overview", nil, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) ClearOfflineProxies(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/hub/api/v1/admin/proxies/offline", nil, nil)
}

func (c *Client) FrpsLogs(ctx context.Context, lines int) (string, error) {
	if lines <= 0 {
		lines = 200
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Logs string `json:"logs"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/admin/frps/logs?lines="+strconv.Itoa(lines), nil, &env); err != nil {
		return "", err
	}
	return env.Data.Logs, nil
}

func (c *Client) FrpsGetConfig(ctx context.Context) (string, string, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/admin/frps/config", nil, &env); err != nil {
		return "", "", err
	}
	return env.Data.Path, env.Data.Content, nil
}

func (c *Client) FrpsPutConfig(ctx context.Context, content string, restart bool) error {
	return c.do(ctx, http.MethodPut, "/hub/api/v1/admin/frps/config", map[string]any{
		"content": content,
		"restart": restart,
	}, nil)
}

func (c *Client) FrpsService(ctx context.Context, action string) (string, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Output string `json:"output"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodPost, "/hub/api/v1/admin/frps/service/"+url.PathEscape(action), nil, &env); err != nil {
		return "", err
	}
	return env.Data.Output, nil
}

func (c *Client) ListUsers(ctx context.Context) ([]PublicUser, error) {
	var env struct {
		OK   bool         `json:"ok"`
		Data []PublicUser `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/admin/users", nil, &env); err != nil {
		return nil, err
	}
	if env.Data == nil {
		return []PublicUser{}, nil
	}
	return env.Data, nil
}

func (c *Client) UpdateUser(ctx context.Context, id string, role *string, disabled *bool) (*PublicUser, error) {
	var env struct {
		OK   bool       `json:"ok"`
		Data PublicUser `json:"data"`
	}
	body := map[string]any{}
	if role != nil {
		body["role"] = *role
	}
	if disabled != nil {
		body["disabled"] = *disabled
	}
	if err := c.do(ctx, http.MethodPut, "/hub/api/v1/admin/users/"+url.PathEscape(id), body, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func (c *Client) DeleteUser(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/hub/api/v1/admin/users/"+url.PathEscape(id), nil, nil)
}

func (c *Client) GetRegisterKey(ctx context.Context) (string, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			RegisterKey string `json:"registerKey"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/hub/api/v1/admin/register-key", nil, &env); err != nil {
		return "", err
	}
	return env.Data.RegisterKey, nil
}

func (c *Client) RotateRegisterKey(ctx context.Context) (string, error) {
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			RegisterKey string `json:"registerKey"`
		} `json:"data"`
	}
	if err := c.do(ctx, http.MethodPost, "/hub/api/v1/admin/register-key/rotate", nil, &env); err != nil {
		return "", err
	}
	return env.Data.RegisterKey, nil
}

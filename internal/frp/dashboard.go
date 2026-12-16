package frp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type DashboardClient struct {
	BaseURL string
	User    string
	Pass    string
	HTTP    *http.Client
}

func NewDashboardClient(baseURL, user, pass string, insecureTLS bool) *DashboardClient {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: insecureTLS},
	}
	return &DashboardClient{
		BaseURL: strings.TrimRight(baseURL, "/"),
		User:    user,
		Pass:    pass,
		HTTP: &http.Client{
			Timeout:   8 * time.Second,
			Transport: tr,
		},
	}
}

type ServerInfo struct {
	Version               string         `json:"version"`
	BindPort              int            `json:"bindPort"`
	VhostHTTPPort         int            `json:"vhostHTTPPort"`
	VhostHTTPSPort        int            `json:"vhostHTTPSPort"`
	TCPMuxHTTPConnectPort int            `json:"tcpmuxHTTPConnectPort"`
	KCPBindPort           int            `json:"kcpBindPort"`
	QUICBindPort          int            `json:"quicBindPort"`
	SubdomainHost         string         `json:"subdomainHost"`
	MaxPoolCount          int64          `json:"maxPoolCount"`
	MaxPortsPerClient     int64          `json:"maxPortsPerClient"`
	HeartbeatTimeout      int64          `json:"heartbeatTimeout"`
	AllowPortsStr         string         `json:"allowPortsStr"`
	TLSForce              bool           `json:"tlsForce"`
	TotalTrafficIn        int64          `json:"totalTrafficIn"`
	TotalTrafficOut       int64          `json:"totalTrafficOut"`
	CurConns              int64          `json:"curConns"`
	ClientCounts          int64          `json:"clientCounts"`
	ProxyTypeCount        map[string]int `json:"proxyTypeCount"`
}

type ProxyInfo struct {
	Name            string         `json:"name"`
	Type            string         `json:"type"`
	User            string         `json:"user,omitempty"`
	ClientID        string         `json:"clientID,omitempty"`
	Status          string         `json:"status"`
	CurConns        int64          `json:"curConns"`
	TodayTrafficIn  int64          `json:"todayTrafficIn"`
	TodayTrafficOut int64          `json:"todayTrafficOut"`
	LastStartTime   string         `json:"lastStartTime"`
	LastCloseTime   string         `json:"lastCloseTime"`
	Conf            map[string]any `json:"conf,omitempty"`
}

type ClientSummary struct {
	Key              string `json:"key"`
	User             string `json:"user"`
	ClientID         string `json:"clientID"`
	RunID            string `json:"runID"`
	Version          string `json:"version"`
	Hostname         string `json:"hostname"`
	ClientIP         string `json:"clientIP"`
	FirstConnectedAt int64  `json:"firstConnectedAt"`
	LastConnectedAt  int64  `json:"lastConnectedAt"`
	Online           bool   `json:"online"`
}

type ProxyTraffic struct {
	Name       string  `json:"name"`
	TrafficIn  []int64 `json:"trafficIn"`
	TrafficOut []int64 `json:"trafficOut"`
}

func (d *DashboardClient) doJSON(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, d.BaseURL+path, nil)
	if err != nil {
		return err
	}
	if d.User != "" || d.Pass != "" {
		req.SetBasicAuth(d.User, d.Pass)
	}
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("访问 frps Dashboard 失败 (%s): %w", d.BaseURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("Dashboard 账号或密码错误 (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Dashboard 返回异常 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("解析 Dashboard 响应失败: %w", err)
		}
	}
	return nil
}

func (d *DashboardClient) ServerInfo(ctx context.Context) (*ServerInfo, error) {
	var info ServerInfo
	if err := d.doJSON(ctx, http.MethodGet, "/api/serverinfo", &info); err != nil {
		return nil, err
	}
	return &info, nil
}

var AllProxyTypes = []string{"tcp", "udp", "http", "https", "stcp", "xtcp", "sudp", "tcpmux"}

func (d *DashboardClient) ProxiesByType(ctx context.Context, typ string) ([]ProxyInfo, error) {
	var resp struct {
		Proxies []ProxyInfo `json:"proxies"`
	}
	if err := d.doJSON(ctx, http.MethodGet, "/api/proxy/"+url.PathEscape(typ), &resp); err != nil {
		return nil, err
	}
	for i := range resp.Proxies {
		if resp.Proxies[i].Type == "" {
			resp.Proxies[i].Type = typ
		}
	}
	return resp.Proxies, nil
}

// AllProxies answers a list, never nil: an frps nothing is registered with has
// no proxies, and a nil slice would go out over the API as a JSON null.
func (d *DashboardClient) AllProxies(ctx context.Context) ([]ProxyInfo, error) {
	all := []ProxyInfo{}
	for _, typ := range AllProxyTypes {
		list, err := d.ProxiesByType(ctx, typ)
		if err != nil {
			// Earlier frp versions might not expose every type; return error only
			// if the primary tcp call fails.
			if typ == "tcp" {
				return nil, err
			}
			continue
		}
		all = append(all, list...)
	}
	return all, nil
}

func (d *DashboardClient) Clients(ctx context.Context) ([]ClientSummary, error) {
	list := []ClientSummary{}
	if err := d.doJSON(ctx, http.MethodGet, "/api/clients", &list); err != nil {
		return nil, err
	}
	// A dashboard with no client to show may answer null, which unmarshals
	// into a nil slice however the variable was set up.
	if list == nil {
		list = []ClientSummary{}
	}
	return list, nil
}

func (d *DashboardClient) ProxyTraffic(ctx context.Context, name string) (*ProxyTraffic, error) {
	var t ProxyTraffic
	if err := d.doJSON(ctx, http.MethodGet, "/api/traffic/"+url.PathEscape(name), &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *DashboardClient) ClearOfflineProxies(ctx context.Context) error {
	return d.doJSON(ctx, http.MethodDelete, "/api/proxies?status=offline", nil)
}

// UsedRemotePorts extracts remotePort numbers occupied by currently registered
// proxies on the server, helping clients avoid port conflicts.
func UsedRemotePorts(proxies []ProxyInfo) map[int]string {
	used := map[int]string{}
	for _, p := range proxies {
		if p.Conf == nil {
			continue
		}
		if rp, ok := p.Conf["remotePort"]; ok {
			switch v := rp.(type) {
			case float64:
				if int(v) > 0 {
					used[int(v)] = p.Name
				}
			case int:
				if v > 0 {
					used[v] = p.Name
				}
			}
		}
	}
	return used
}

// Package hub implements the remote frpdeck-hub control plane daemon that runs
// alongside frps on deployed Linux servers. It provides reusable registration
// key onboarding (first user = admin, subsequent users = standard user),
// username/password login, per-user frps HTTP plugin authentication, RBAC
// management of frps, and a TOFU TLS client for frpdeck desktop/web clients.
//
// By design, frpdeck-hub NEVER exposes an uninstall endpoint: reclaiming or
// removing a deployed remote server always requires SSH authentication.
package hub

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultHubPort      = 7500
	DefaultDashPort     = 7501
	DefaultPluginPort   = 7502
	DefaultServiceSuffx = "-hub"
)

// Config defines the runtime configuration of a remote frpdeck-hub instance.
type Config struct {
	ListenAddr       string `json:"listenAddr"`       // e.g. "0.0.0.0:7500"
	PluginListenAddr string `json:"pluginListenAddr"` // e.g. "127.0.0.1:7502"
	DataDir          string `json:"dataDir"`          // e.g. "/opt/frpdeck-frps/hub"
	TLSCertFile      string `json:"tlsCertFile"`
	TLSKeyFile       string `json:"tlsKeyFile"`
	DisableTLS       bool   `json:"disableTls,omitempty"`
	HostHint         string `json:"hostHint,omitempty"`

	// Linked local frps installation managed by this hub.
	FrpsInstallDir    string `json:"frpsInstallDir"`
	FrpsBinPath       string `json:"frpsBinPath"`
	FrpsConfigPath    string `json:"frpsConfigPath"`
	FrpsLogPath       string `json:"frpsLogPath"`
	FrpsServiceName   string `json:"frpsServiceName"`
	FrpsDashAddr      string `json:"frpsDashAddr"`
	FrpsDashPort      int    `json:"frpsDashPort"`
	FrpsDashUser      string `json:"frpsDashUser"`
	FrpsDashPass      string `json:"frpsDashPass"`
	FrpsBindPort      int    `json:"frpsBindPort"`
	FrpsToken         string `json:"frpsToken"`
	FrpsTLSOnly       bool   `json:"frpsTlsOnly,omitempty"`
	FrpsVhostHTTP     int    `json:"frpsVhostHttpPort,omitempty"`
	FrpsVhostHTTPS    int    `json:"frpsVhostHttpsPort,omitempty"`
	FrpsSubdomainHost string `json:"frpsSubdomainHost,omitempty"`
	FrpsAllowPorts    string `json:"frpsAllowPorts,omitempty"`
	FrpsVersion       string `json:"frpsVersion,omitempty"`

	// InitRegisterKey seeds the initial registration key on first startup only.
	InitRegisterKey string `json:"initRegisterKey,omitempty"`
}

func (c *Config) ApplyDefaults() {
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = fmt.Sprintf("0.0.0.0:%d", DefaultHubPort)
	}
	if strings.TrimSpace(c.PluginListenAddr) == "" {
		c.PluginListenAddr = fmt.Sprintf("127.0.0.1:%d", DefaultPluginPort)
	}
	if strings.TrimSpace(c.FrpsInstallDir) == "" {
		c.FrpsInstallDir = "/opt/frpdeck-frps"
	}
	if strings.TrimSpace(c.DataDir) == "" {
		c.DataDir = filepath.Join(c.FrpsInstallDir, "hub")
	}
	if strings.TrimSpace(c.TLSCertFile) == "" {
		c.TLSCertFile = filepath.Join(c.DataDir, "tls.crt")
	}
	if strings.TrimSpace(c.TLSKeyFile) == "" {
		c.TLSKeyFile = filepath.Join(c.DataDir, "tls.key")
	}
	if strings.TrimSpace(c.FrpsBinPath) == "" {
		c.FrpsBinPath = filepath.Join(c.FrpsInstallDir, "frps")
	}
	if strings.TrimSpace(c.FrpsConfigPath) == "" {
		c.FrpsConfigPath = filepath.Join(c.FrpsInstallDir, "frps.toml")
	}
	if strings.TrimSpace(c.FrpsLogPath) == "" {
		c.FrpsLogPath = filepath.Join(c.FrpsInstallDir, "frps.log")
	}
	if strings.TrimSpace(c.FrpsServiceName) == "" {
		c.FrpsServiceName = "frps"
	}
	if strings.TrimSpace(c.FrpsDashAddr) == "" {
		c.FrpsDashAddr = "127.0.0.1"
	}
	if c.FrpsDashPort == 0 {
		c.FrpsDashPort = DefaultDashPort
	}
	if c.FrpsBindPort == 0 {
		c.FrpsBindPort = 7000
	}
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取 hub 配置失败 (%s): %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析 hub 配置失败 (%s): %w", path, err)
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

func SaveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hub-cfg-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func HubServiceName(frpsServiceName string) string {
	frpsServiceName = strings.TrimSpace(frpsServiceName)
	if frpsServiceName == "" {
		frpsServiceName = "frps"
	}
	return frpsServiceName + DefaultServiceSuffx
}

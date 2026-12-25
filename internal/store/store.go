// Package store persists frpdeck state (nodes, client profiles, secrets).
//
// Secrets are encrypted at rest with AES-256-GCM using a per-installation
// master key (0600). Writes are atomic and cross-process safe via flock so
// the CLI, agents and the web daemon can operate concurrently.
package store

import (
	"crypto/aes"
	"crypto/cipher"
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
	"sync"
	"time"

	"frpdeck/internal/flock"
)

const (
	StateVersion = 1
	secretPrefix = "enc:v1:"
)

// Secret is a string that is encrypted at rest. Use Store.Encrypt/Decrypt.
type Secret string

type Node struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	Host         string `json:"host"`
	Local        bool   `json:"local,omitempty"` // frps deployed on the machine frpdeck runs on: no SSH, ops run locally
	SSHPort      int    `json:"sshPort"`
	SSHUser      string `json:"sshUser"`
	SSHPassword  Secret `json:"sshPassword,omitempty"`
	SSHKey       Secret `json:"sshKey,omitempty"`
	SSHKeyPass   Secret `json:"sshKeyPass,omitempty"`
	SudoPassword Secret `json:"sudoPassword,omitempty"`
	SSHInsecure  bool   `json:"sshInsecure,omitempty"`

	BindPort       int    `json:"bindPort"`
	DashboardPort  int    `json:"dashboardPort"`
	DashboardUser  string `json:"dashboardUser"`
	DashboardPass  Secret `json:"dashboardPassword"`
	DashboardTLS   bool   `json:"dashboardTls,omitempty"`
	Token          Secret `json:"token"`
	TLSOnly        bool   `json:"tlsOnly,omitempty"`
	VhostHTTPPort  int    `json:"vhostHttpPort,omitempty"`
	VhostHTTPSPort int    `json:"vhostHttpsPort,omitempty"`
	SubdomainHost  string `json:"subdomainHost,omitempty"`
	AllowPorts     string `json:"allowPorts,omitempty"`

	FrpVersion  string `json:"frpVersion"`
	InstallDir  string `json:"installDir"`
	ConfigPath  string `json:"configPath"`
	ServiceName string `json:"serviceName"`
	Firewall    bool   `json:"firewallOpened,omitempty"`

	// Hub control-plane fields (set when deployed with frpdeck-hub or logged in via Hub account).
	HubEnabled     bool   `json:"hubEnabled,omitempty"`
	HubURL         string `json:"hubUrl,omitempty"`
	HubPort        int    `json:"hubPort,omitempty"`
	HubServiceName string `json:"hubServiceName,omitempty"`
	HubCertFP      string `json:"hubCertFingerprint,omitempty"`
	HubUsername    string `json:"hubUsername,omitempty"`
	HubRole        string `json:"hubRole,omitempty"` // "admin" | "user" | ""
	HubToken       Secret `json:"hubToken,omitempty"`
	FrpcUser       string `json:"frpcUser,omitempty"`
	FrpcUserToken  Secret `json:"frpcUserToken,omitempty"`

	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (n *Node) DashboardURL() string {
	scheme := "http"
	if n.DashboardTLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(n.Host, strconv.Itoa(n.DashboardPort)))
}

type Proxy struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	LocalIP       string   `json:"localIp,omitempty"`
	LocalPort     int      `json:"localPort"`
	RemotePort    int      `json:"remotePort,omitempty"`
	CustomDomains []string `json:"customDomains,omitempty"`
	Subdomain     string   `json:"subdomain,omitempty"`
	SecretKey     Secret   `json:"secretKey,omitempty"`
	ServerName    string   `json:"serverName,omitempty"`
	Plugin        string   `json:"plugin,omitempty"`
	Group         string   `json:"group,omitempty"`
}

type Visitor struct {
	Name       string `json:"name"`
	Type       string `json:"type"` // stcp | xtcp | sudp
	ServerName string `json:"serverName"`
	SecretKey  Secret `json:"secretKey,omitempty"`
	BindAddr   string `json:"bindAddr,omitempty"`
	BindPort   int    `json:"bindPort"`
}

type LocalService struct {
	Installed   bool      `json:"installed"`
	Mode        string    `json:"mode"` // system | user
	ServiceName string    `json:"serviceName"`
	InstallDir  string    `json:"installDir"`
	ConfigPath  string    `json:"configPath"`
	BinPath     string    `json:"binPath"`
	InstalledAt time.Time `json:"installedAt"`
}

type Client struct {
	ID   string `json:"id"`
	Name string `json:"name"`

	NodeID     string `json:"nodeId,omitempty"`
	ServerAddr string `json:"serverAddr"`
	ServerPort int    `json:"serverPort"`
	User       string `json:"user,omitempty"`
	UserToken  Secret `json:"userToken,omitempty"`
	Token      Secret `json:"token"`
	TLSEnable  bool   `json:"tlsEnable,omitempty"`

	AdminPort int    `json:"adminPort"`
	AdminUser string `json:"adminUser"`
	AdminPass Secret `json:"adminPassword,omitempty"`

	Proxies  []Proxy   `json:"proxies"`
	Visitors []Visitor `json:"visitors,omitempty"`

	FrpVersion   string        `json:"frpVersion"`
	AutoStart    bool          `json:"autoStart"`
	LocalService *LocalService `json:"localService,omitempty"`

	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Settings struct {
	FrpVersion string `json:"frpVersion"`
	Mirror     string `json:"mirror"`
}

// ServerBackup holds an encrypted local snapshot of a remote frps + frpdeck-hub
// deployment captured automatically prior to SSH uninstall. It allows cleanly
// wiping the remote server while restoring the exact config and accounts later
// on the same server or a brand-new server.
type ServerBackup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	SourceHost  string    `json:"sourceHost"`
	ServiceName string    `json:"serviceName"`
	InstallDir  string    `json:"installDir"`
	FrpVersion  string    `json:"frpVersion,omitempty"`
	BindPort    int       `json:"bindPort"`
	HubEnabled  bool      `json:"hubEnabled"`
	HubPort     int       `json:"hubPort,omitempty"`
	DashPort    int       `json:"dashboardPort,omitempty"`
	PluginPort  int       `json:"pluginPort,omitempty"`
	AllowPorts  string    `json:"allowPorts,omitempty"`
	UserCount   int       `json:"userCount,omitempty"`
	HubCertFP   string    `json:"hubCertFingerprint,omitempty"`

	// Encrypted snapshot payloads (AES-256-GCM via Store.Encrypt).
	FrpsTOML     Secret `json:"frpsToml"`
	HubConfig    Secret `json:"hubConfig,omitempty"`
	HubState     Secret `json:"hubState,omitempty"`
	HubMasterKey Secret `json:"hubMasterKey,omitempty"`
	HubTLSCert   Secret `json:"hubTlsCert,omitempty"`
	HubTLSKey    Secret `json:"hubTlsKey,omitempty"`

	CreatedAt time.Time `json:"createdAt"`
}

type State struct {
	Version           int             `json:"version"`
	Nodes             []*Node         `json:"nodes"`
	Clients           []*Client       `json:"clients"`
	Backups           []*ServerBackup `json:"backups,omitempty"`
	AdminPasswordHash string          `json:"adminPasswordHash,omitempty"`
	Settings          Settings        `json:"settings"`
}

type Store struct {
	dir    string
	key    []byte
	lockMu sync.Mutex
}

func DefaultDir() string {
	if d := os.Getenv("FRPDECK_HOME"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".frpdeck"
	}
	return filepath.Join(home, ".frpdeck")
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	// Protect initial master.key creation across concurrent processes.
	unlock, err := flock.OpenAndLock(filepath.Join(dir, "state.lock"), true)
	if err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(filepath.Join(dir, "master.key"))
	unlock()
	if err != nil {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	s.key = key
	if _, err := os.Stat(filepath.Join(dir, "state.json")); errors.Is(err, os.ErrNotExist) {
		if err := s.Update(func(st *State) error { return nil }); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) BinDir() string    { return filepath.Join(s.dir, "bin") }
func (s *Store) HubBinDir() string { return filepath.Join(s.dir, "hub-bin") }
func (s *Store) RunDir() string    { return filepath.Join(s.dir, "run") }
func (s *Store) LogDir() string   { return filepath.Join(s.dir, "logs") }
func (s *Store) CacheDir() string { return filepath.Join(s.dir, "cache") }
func (s *Store) ClientDir(id string) string {
	return filepath.Join(s.dir, "clients", id)
}
func (s *Store) KnownHostsPath() string { return filepath.Join(s.dir, "known_hosts") }
func (s *Store) TokenPath() string      { return filepath.Join(s.dir, "api.token") }

func (s *Store) EnsureDirs() error {
	for _, d := range []string{s.BinDir(), s.HubBinDir(), s.RunDir(), s.LogDir(), s.CacheDir(), filepath.Join(s.dir, "clients")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// Read loads state from disk under a shared lock.
func (s *Store) Read(fn func(*State) error) error {
	return s.withLock(false, func(st *State) error { return fn(st) })
}

// Update performs read-modify-write under an exclusive lock.
func (s *Store) Update(fn func(*State) error) error {
	return s.withLock(true, func(st *State) error {
		if err := fn(st); err != nil {
			return err
		}
		return s.save(st)
	})
}

func (s *Store) withLock(exclusive bool, fn func(*State) error) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	unlock, err := flock.OpenAndLock(filepath.Join(s.dir, "state.lock"), exclusive)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := s.load()
	if err != nil {
		return err
	}
	return fn(st)
}

func (s *Store) load() (*State, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return &State{Version: StateVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	if len(data) > 0 {
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, fmt.Errorf("parse state.json: %w", err)
		}
	}
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Nodes == nil {
		st.Nodes = []*Node{}
	}
	if st.Clients == nil {
		st.Clients = []*Client{}
	}
	if st.Backups == nil {
		st.Backups = []*ServerBackup{}
	}
	return &st, nil
}

func (s *Store) save(st *State) error {
	st.Version = StateVersion
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".state-*.json")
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
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(s.dir, "state.json"))
}

// Encrypt seals a plaintext secret. Empty plaintext stays empty.
func (s *Store) Encrypt(plain string) (Secret, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return Secret(secretPrefix + base64.StdEncoding.EncodeToString(sealed)), nil
}

// Decrypt opens a secret. Plain values and empty values pass through so
// older/hand-edited state files remain readable.
func (s *Store) Decrypt(sec Secret) (string, error) {
	v := string(sec)
	if v == "" {
		return "", nil
	}
	if !strings.HasPrefix(v, secretPrefix) {
		return v, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, secretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("secret too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

func loadOrCreateKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) == 32 {
			return data, nil
		}
		if b, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data))); decErr == nil && len(b) == 32 {
			return b, nil
		}
		return nil, fmt.Errorf("master key %s is malformed", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// EnsureAPIToken returns the local API token, creating it if needed.
func (s *Store) EnsureAPIToken() (string, error) {
	path := s.TokenPath()
	data, err := os.ReadFile(path)
	if err == nil {
		tok := strings.TrimSpace(string(data))
		if len(tok) >= 32 {
			return tok, nil
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

func NewID(prefix string) string {
	buf := make([]byte, 6)
	_, _ = io.ReadFull(rand.Reader, buf)
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(buf)
}

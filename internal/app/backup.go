package app

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/hub"
	"frpdeck/internal/store"
)

const BackupBundleFormat = "frpdeck-server-backup"

// BackupView is a safe metadata projection of an encrypted local server backup.
type BackupView struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	SourceHost         string    `json:"sourceHost"`
	ServiceName        string    `json:"serviceName"`
	InstallDir         string    `json:"installDir"`
	FrpVersion         string    `json:"frpVersion,omitempty"`
	BindPort           int       `json:"bindPort"`
	HubEnabled         bool      `json:"hubEnabled"`
	HubPort            int       `json:"hubPort,omitempty"`
	AllowPorts         string    `json:"allowPorts,omitempty"`
	UserCount          int       `json:"userCount"`
	HubCertFingerprint string    `json:"hubCertFingerprint,omitempty"`
	HasFrpsToml        bool      `json:"hasFrpsToml"`
	HasHubState        bool      `json:"hasHubState"`
	HasTLSCert         bool      `json:"hasTlsCert"`
	CreatedAt          time.Time `json:"createdAt"`
}

// BackupDetail includes the decrypted frps.toml preview while keeping Hub
// master keys, TLS private keys, and account hashes encrypted at rest.
type BackupDetail struct {
	BackupView
	FrpsTOML string `json:"frpsToml,omitempty"`
}

// PortableBackup is the exportable/importable JSON file format so a user can
// move a server backup across computers or archive it before deploying to a
// new server.
type PortableBackup struct {
	Format             string    `json:"format"`
	Version            int       `json:"version"`
	Name               string    `json:"name"`
	SourceHost         string    `json:"sourceHost,omitempty"`
	ServiceName        string    `json:"serviceName,omitempty"`
	InstallDir         string    `json:"installDir,omitempty"`
	FrpVersion         string    `json:"frpVersion,omitempty"`
	BindPort           int       `json:"bindPort,omitempty"`
	HubEnabled         bool      `json:"hubEnabled,omitempty"`
	HubPort            int       `json:"hubPort,omitempty"`
	DashPort           int       `json:"dashPort,omitempty"`
	PluginPort         int       `json:"pluginPort,omitempty"`
	AllowPorts         string    `json:"allowPorts,omitempty"`
	UserCount          int       `json:"userCount,omitempty"`
	HubCertFingerprint string    `json:"hubCertFingerprint,omitempty"`
	CreatedAt          time.Time `json:"createdAt"`
	ExportedAt         time.Time `json:"exportedAt"`

	FrpsTOML     string `json:"frpsToml,omitempty"`
	HubConfig    string `json:"hubConfig,omitempty"`
	HubState     string `json:"hubState,omitempty"`
	HubMasterKey string `json:"hubMasterKey,omitempty"`
	HubTLSCert   string `json:"hubTlsCert,omitempty"`
	HubTLSKey    string `json:"hubTlsKey,omitempty"`
}

type ImportBackupRequest struct {
	Name       string `json:"name,omitempty"`
	Filename   string `json:"filename,omitempty"`
	SourceHost string `json:"sourceHost,omitempty"`
	Content    string `json:"content"`
}

func toBackupView(b *store.ServerBackup) BackupView {
	return BackupView{
		ID:                 b.ID,
		Name:               b.Name,
		SourceHost:         b.SourceHost,
		ServiceName:        b.ServiceName,
		InstallDir:         b.InstallDir,
		FrpVersion:         b.FrpVersion,
		BindPort:           b.BindPort,
		HubEnabled:         b.HubEnabled,
		HubPort:            b.HubPort,
		AllowPorts:         b.AllowPorts,
		UserCount:          b.UserCount,
		HubCertFingerprint: b.HubCertFP,
		HasFrpsToml:        b.FrpsTOML != "",
		HasHubState:        b.HubState != "",
		HasTLSCert:         b.HubTLSCert != "" && b.HubTLSKey != "",
		CreatedAt:          b.CreatedAt,
	}
}

func (s *Service) ListBackups() ([]BackupView, error) {
	out := []BackupView{}
	err := s.Store.Read(func(st *store.State) error {
		out = make([]BackupView, 0, len(st.Backups))
		for _, b := range st.Backups {
			out = append(out, toBackupView(b))
		}
		return nil
	})
	return out, err
}

func (s *Service) findBackupRaw(idOrName string) (*store.ServerBackup, error) {
	idOrName = strings.TrimSpace(idOrName)
	var raw *store.ServerBackup
	err := s.Store.Read(func(st *store.State) error {
		for _, b := range st.Backups {
			if b.ID == idOrName || b.Name == idOrName {
				cp := *b
				raw = &cp
				return nil
			}
		}
		return fmt.Errorf("%w: 本地备份 %q 不存在", ErrNotFound, idOrName)
	})
	return raw, err
}

func (s *Service) GetBackupDetail(idOrName string) (*BackupDetail, error) {
	raw, err := s.findBackupRaw(idOrName)
	if err != nil {
		return nil, err
	}
	tomlStr, err := s.Store.Decrypt(raw.FrpsTOML)
	if err != nil {
		return nil, fmt.Errorf("解密备份配置失败: %w", err)
	}
	return &BackupDetail{
		BackupView: toBackupView(raw),
		FrpsTOML:   tomlStr,
	}, nil
}

// ExportBackup decrypts a stored backup into a portable JSON structure suitable
// for saving to disk or importing on another computer.
func (s *Service) ExportBackup(idOrName string) (*PortableBackup, error) {
	raw, err := s.findBackupRaw(idOrName)
	if err != nil {
		return nil, err
	}
	frpsToml, err := s.Store.Decrypt(raw.FrpsTOML)
	if err != nil {
		return nil, fmt.Errorf("解密 frps.toml 失败: %w", err)
	}
	hubCfg, err := s.Store.Decrypt(raw.HubConfig)
	if err != nil {
		return nil, fmt.Errorf("解密 hub.json 失败: %w", err)
	}
	hubState, err := s.Store.Decrypt(raw.HubState)
	if err != nil {
		return nil, fmt.Errorf("解密 hub-state.json 失败: %w", err)
	}
	hubKey, err := s.Store.Decrypt(raw.HubMasterKey)
	if err != nil {
		return nil, fmt.Errorf("解密 hub.key 失败: %w", err)
	}
	tlsCert, err := s.Store.Decrypt(raw.HubTLSCert)
	if err != nil {
		return nil, fmt.Errorf("解密 tls.crt 失败: %w", err)
	}
	tlsKey, err := s.Store.Decrypt(raw.HubTLSKey)
	if err != nil {
		return nil, fmt.Errorf("解密 tls.key 失败: %w", err)
	}
	return &PortableBackup{
		Format:             BackupBundleFormat,
		Version:            1,
		Name:               raw.Name,
		SourceHost:         raw.SourceHost,
		ServiceName:        raw.ServiceName,
		InstallDir:         raw.InstallDir,
		FrpVersion:         raw.FrpVersion,
		BindPort:           raw.BindPort,
		HubEnabled:         raw.HubEnabled,
		HubPort:            raw.HubPort,
		DashPort:           raw.DashPort,
		PluginPort:         raw.PluginPort,
		AllowPorts:         raw.AllowPorts,
		UserCount:          raw.UserCount,
		HubCertFingerprint: raw.HubCertFP,
		CreatedAt:          raw.CreatedAt,
		ExportedAt:         time.Now(),
		FrpsTOML:           frpsToml,
		HubConfig:          hubCfg,
		HubState:           hubState,
		HubMasterKey:       hubKey,
		HubTLSCert:         tlsCert,
		HubTLSKey:          tlsKey,
	}, nil
}

// ImportBackup imports either an exported frpdeck portable backup (.json) or a
// standalone frps.toml configuration file into this client's encrypted store so
// it can be selected and restored onto the same or a new server.
func (s *Service) ImportBackup(req ImportBackupRequest) (*BackupView, error) {
	content := strings.TrimSpace(req.Content)
	if content == "" {
		return nil, errors.New("备份文件内容不能为空")
	}

	now := time.Now()
	var pb PortableBackup

	if strings.HasPrefix(content, "{") {
		if err := json.Unmarshal([]byte(content), &pb); err != nil {
			return nil, fmt.Errorf("解析备份 JSON 文件失败: %w", err)
		}
		if pb.Format != "" && pb.Format != BackupBundleFormat {
			return nil, fmt.Errorf("不支持的备份文件格式: %q", pb.Format)
		}
		if strings.TrimSpace(pb.FrpsTOML) == "" && strings.TrimSpace(pb.HubConfig) == "" {
			return nil, errors.New("备份 JSON 中缺少 frpsToml 或 hubConfig 内容")
		}
	} else {
		// Treat as a standalone frps.toml configuration file.
		parsed := frp.ParseServerTOML(content)
		if parsed.BindPort == nil && parsed.DashboardPort == nil && parsed.Token == nil &&
			parsed.AllowPorts == nil && parsed.VhostHTTPPort == nil && parsed.VhostHTTPSPort == nil &&
			parsed.SubdomainHost == nil && !strings.Contains(content, "bindAddr") && !strings.Contains(content, "webServer") {
			return nil, errors.New("无法识别的文件内容：请选择 frpdeck 导出的 .json 备份文件或有效的 frps.toml 配置文件")
		}
		pb = PortableBackup{
			Format:      BackupBundleFormat,
			Version:     1,
			SourceHost:  strings.TrimSpace(req.SourceHost),
			ServiceName: "frps",
			InstallDir:  "/opt/frpdeck-frps",
			CreatedAt:   now,
			FrpsTOML:    req.Content,
		}
	}

	// Derive / reconcile metadata from payloads.
	if strings.TrimSpace(pb.FrpsTOML) != "" {
		parsed := frp.ParseServerTOML(pb.FrpsTOML)
		if pb.BindPort == 0 && parsed.BindPort != nil {
			pb.BindPort = *parsed.BindPort
		}
		if pb.DashPort == 0 && parsed.DashboardPort != nil {
			pb.DashPort = *parsed.DashboardPort
		}
		if pb.AllowPorts == "" && parsed.AllowPorts != nil {
			pb.AllowPorts = *parsed.AllowPorts
		}
	}
	if strings.TrimSpace(pb.HubConfig) != "" {
		pb.HubEnabled = true
		var hc hub.Config
		if json.Unmarshal([]byte(pb.HubConfig), &hc) == nil {
			hc.ApplyDefaults()
			if pb.BindPort == 0 && hc.FrpsBindPort > 0 {
				pb.BindPort = hc.FrpsBindPort
			}
			if pb.DashPort == 0 && hc.FrpsDashPort > 0 {
				pb.DashPort = hc.FrpsDashPort
			}
			if pb.HubPort == 0 {
				if _, pStr, err := net.SplitHostPort(hc.ListenAddr); err == nil {
					pb.HubPort, _ = strconv.Atoi(pStr)
				}
			}
			if pb.PluginPort == 0 {
				if _, pStr, err := net.SplitHostPort(hc.PluginListenAddr); err == nil {
					pb.PluginPort, _ = strconv.Atoi(pStr)
				}
			}
			if pb.AllowPorts == "" && hc.FrpsAllowPorts != "" {
				pb.AllowPorts = hc.FrpsAllowPorts
			}
			if pb.FrpVersion == "" && hc.FrpsVersion != "" {
				pb.FrpVersion = hc.FrpsVersion
			}
			if pb.SourceHost == "" && hc.HostHint != "" {
				pb.SourceHost = hc.HostHint
			}
			if pb.ServiceName == "" && hc.FrpsServiceName != "" {
				pb.ServiceName = hc.FrpsServiceName
			}
			if pb.InstallDir == "" && hc.FrpsInstallDir != "" {
				pb.InstallDir = hc.FrpsInstallDir
			}
		}
	}
	if strings.TrimSpace(pb.HubState) != "" {
		var stMeta struct {
			Users []json.RawMessage `json:"users"`
		}
		if json.Unmarshal([]byte(pb.HubState), &stMeta) == nil {
			pb.UserCount = len(stMeta.Users)
		}
	}
	if pb.HubCertFingerprint == "" && strings.TrimSpace(pb.HubTLSCert) != "" {
		if blk, _ := pem.Decode([]byte(pb.HubTLSCert)); blk != nil {
			pb.HubCertFingerprint = hub.CertFingerprint(blk.Bytes)
		}
	}

	if req.Name != "" {
		pb.Name = strings.TrimSpace(req.Name)
	}
	if pb.Name == "" {
		if fn := strings.TrimSpace(req.Filename); fn != "" {
			pb.Name = fn
		} else if pb.SourceHost != "" {
			pb.Name = fmt.Sprintf("导入-%s (%s)", pb.SourceHost, now.Format("2006-01-02 15:04"))
		} else {
			pb.Name = fmt.Sprintf("导入备份 (%s)", now.Format("2006-01-02 15:04"))
		}
	}
	if pb.SourceHost == "" {
		pb.SourceHost = strings.TrimSpace(req.SourceHost)
	}
	if pb.ServiceName == "" {
		pb.ServiceName = "frps"
	}
	if pb.InstallDir == "" {
		pb.InstallDir = "/opt/frpdeck-frps"
	}
	if pb.BindPort == 0 {
		pb.BindPort = 7000
	}
	if pb.HubEnabled && pb.HubPort == 0 {
		pb.HubPort = hub.DefaultHubPort
	}
	if pb.CreatedAt.IsZero() {
		pb.CreatedAt = now
	}

	encToml, err := s.Store.Encrypt(pb.FrpsTOML)
	if err != nil {
		return nil, err
	}
	encHubCfg, err := s.Store.Encrypt(pb.HubConfig)
	if err != nil {
		return nil, err
	}
	encHubState, err := s.Store.Encrypt(pb.HubState)
	if err != nil {
		return nil, err
	}
	encHubKey, err := s.Store.Encrypt(pb.HubMasterKey)
	if err != nil {
		return nil, err
	}
	encTLSCert, err := s.Store.Encrypt(pb.HubTLSCert)
	if err != nil {
		return nil, err
	}
	encTLSKey, err := s.Store.Encrypt(pb.HubTLSKey)
	if err != nil {
		return nil, err
	}

	bak := &store.ServerBackup{
		ID:           store.NewID("bak"),
		Name:         pb.Name,
		SourceHost:   pb.SourceHost,
		ServiceName:  pb.ServiceName,
		InstallDir:   pb.InstallDir,
		FrpVersion:   pb.FrpVersion,
		BindPort:     pb.BindPort,
		HubEnabled:   pb.HubEnabled,
		HubPort:      pb.HubPort,
		DashPort:     pb.DashPort,
		PluginPort:   pb.PluginPort,
		AllowPorts:   pb.AllowPorts,
		UserCount:    pb.UserCount,
		HubCertFP:    pb.HubCertFingerprint,
		FrpsTOML:     encToml,
		HubConfig:    encHubCfg,
		HubState:     encHubState,
		HubMasterKey: encHubKey,
		HubTLSCert:   encTLSCert,
		HubTLSKey:    encTLSKey,
		CreatedAt:    pb.CreatedAt,
	}
	if err := s.Store.Update(func(st *store.State) error {
		st.Backups = append([]*store.ServerBackup{bak}, st.Backups...)
		return nil
	}); err != nil {
		return nil, err
	}
	v := toBackupView(bak)
	return &v, nil
}

func (s *Service) DeleteBackup(idOrName string) (*BackupView, error) {
	idOrName = strings.TrimSpace(idOrName)
	var deleted *BackupView
	err := s.Store.Update(func(st *store.State) error {
		kept := make([]*store.ServerBackup, 0, len(st.Backups))
		for _, b := range st.Backups {
			if deleted == nil && (b.ID == idOrName || b.Name == idOrName) {
				v := toBackupView(b)
				deleted = &v
				continue
			}
			kept = append(kept, b)
		}
		if deleted == nil {
			return fmt.Errorf("%w: 本地备份 %q 不存在", ErrNotFound, idOrName)
		}
		st.Backups = kept
		return nil
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/hub"
	"frpdeck/internal/store"
)

// DecryptedBackup holds the decrypted payloads of a store.ServerBackup for
// restoring during SSH deploy onto the same or a new server.
type DecryptedBackup struct {
	Meta         store.ServerBackup
	FrpsTOML     string
	HubConfigRaw string
	HubConfig    *hub.Config
	HubStateRaw  string
	HubMasterKey string
	HubTLSCert   string
	HubTLSKey    string
}

func readRemoteFileB64(ctx context.Context, sshc remoteExec, remotePath, sudoPass string) ([]byte, bool, error) {
	if strings.TrimSpace(remotePath) == "" {
		return nil, false, nil
	}
	cmd := fmt.Sprintf("if [ -f %s ]; then printf 'B64:'; base64 %s | tr -d '\\n\\r '; printf '\\n'; else echo 'MISSING'; fi",
		sq(remotePath), sq(remotePath))
	res, err := sshc.RunSudo(ctx, cmd, sudoPass)
	if err != nil {
		return nil, false, err
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "MISSING" {
			return nil, false, nil
		}
		if strings.HasPrefix(line, "B64:") {
			raw, decErr := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "B64:"))
			if decErr != nil {
				return nil, false, fmt.Errorf("解码远端文件 %s 失败: %w", remotePath, decErr)
			}
			return raw, true, nil
		}
	}
	return nil, false, nil
}

// captureRemoteBackup pulls frps.toml and frpdeck-hub state/config/certs from
// the remote host over SSH and stores them encrypted in the local store.
func captureRemoteBackup(ctx context.Context, st *store.Store, sshc remoteExec, host, serviceName, installDir, frpsCfgPath, backupName, sudoPass string, logf func(string, ...any)) (*store.ServerBackup, error) {
	if st == nil || installDir == "" {
		return nil, nil
	}
	if frpsCfgPath == "" {
		frpsCfgPath = filepath.Join(installDir, "frps.toml")
	}
	hubDir := filepath.Join(installDir, "hub")

	frpsTOML, hasToml, err := readRemoteFileB64(ctx, sshc, frpsCfgPath, sudoPass)
	if err != nil {
		return nil, fmt.Errorf("备份读取 %s 失败: %w", frpsCfgPath, err)
	}
	hubCfgBytes, hasHubCfg, err := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "hub.json"), sudoPass)
	if err != nil {
		return nil, fmt.Errorf("备份读取 hub.json 失败: %w", err)
	}
	if !hasToml && !hasHubCfg {
		return nil, nil
	}

	hubStateBytes, _, _ := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "hub-state.json"), sudoPass)
	hubKeyBytes, _, _ := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "hub.key"), sudoPass)
	tlsCertBytes, _, _ := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "tls.crt"), sudoPass)
	tlsKeyBytes, _, _ := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "tls.key"), sudoPass)
	tlsFPBytes, _, _ := readRemoteFileB64(ctx, sshc, filepath.Join(hubDir, "tls.fingerprint"), sudoPass)

	// Extract human-friendly metadata for listing & pre-deploy port checking.
	now := time.Now()
	if strings.TrimSpace(backupName) == "" {
		backupName = fmt.Sprintf("%s (%s)", host, now.Format("2006-01-02 15:04"))
	}
	svc := strings.TrimSpace(serviceName)
	if svc == "" {
		svc = "frps"
	}

	var bindPort, hubPort, dashPort, pluginPort, userCount int
	var allowPorts, frpVer, certFP string
	hubEnabled := hasHubCfg

	if hasToml {
		parsed := frp.ParseServerTOML(string(frpsTOML))
		if parsed.BindPort != nil {
			bindPort = *parsed.BindPort
		}
		if parsed.DashboardPort != nil {
			dashPort = *parsed.DashboardPort
		}
		if parsed.AllowPorts != nil && *parsed.AllowPorts != "" {
			allowPorts = *parsed.AllowPorts
		}
	}

	if hasHubCfg {
		var hcfg hub.Config
		if json.Unmarshal(hubCfgBytes, &hcfg) == nil {
			hcfg.ApplyDefaults()
			if hcfg.FrpsBindPort > 0 {
				bindPort = hcfg.FrpsBindPort
			}
			if hcfg.FrpsDashPort > 0 {
				dashPort = hcfg.FrpsDashPort
			}
			if _, pStr, perr := net.SplitHostPort(hcfg.ListenAddr); perr == nil {
				hubPort, _ = strconv.Atoi(pStr)
			}
			if _, pStr, perr := net.SplitHostPort(hcfg.PluginListenAddr); perr == nil {
				pluginPort, _ = strconv.Atoi(pStr)
			}
			if hcfg.FrpsAllowPorts != "" {
				allowPorts = hcfg.FrpsAllowPorts
			}
			if hcfg.FrpsVersion != "" {
				frpVer = hcfg.FrpsVersion
			}
			if hcfg.FrpsServiceName != "" {
				svc = hcfg.FrpsServiceName
			}
		}
	}

	if len(hubStateBytes) > 0 {
		var stMeta struct {
			Users []json.RawMessage `json:"users"`
		}
		if json.Unmarshal(hubStateBytes, &stMeta) == nil {
			userCount = len(stMeta.Users)
		}
	}

	if len(tlsFPBytes) > 0 {
		certFP = hub.NormalizeFingerprint(string(tlsFPBytes))
	} else if len(tlsCertBytes) > 0 {
		if blk, _ := pem.Decode(tlsCertBytes); blk != nil {
			certFP = hub.CertFingerprint(blk.Bytes)
		}
	}

	if bindPort == 0 {
		bindPort = 7000
	}
	if hubEnabled && hubPort == 0 {
		hubPort = hub.DefaultHubPort
	}

	encToml, err := st.Encrypt(string(frpsTOML))
	if err != nil {
		return nil, err
	}
	encHubCfg, err := st.Encrypt(string(hubCfgBytes))
	if err != nil {
		return nil, err
	}
	encHubState, err := st.Encrypt(string(hubStateBytes))
	if err != nil {
		return nil, err
	}
	encHubKey, err := st.Encrypt(string(hubKeyBytes))
	if err != nil {
		return nil, err
	}
	encTLSCert, err := st.Encrypt(string(tlsCertBytes))
	if err != nil {
		return nil, err
	}
	encTLSKey, err := st.Encrypt(string(tlsKeyBytes))
	if err != nil {
		return nil, err
	}

	bak := &store.ServerBackup{
		ID:           store.NewID("bak"),
		Name:         backupName,
		SourceHost:   host,
		ServiceName:  svc,
		InstallDir:   installDir,
		FrpVersion:   frpVer,
		BindPort:     bindPort,
		HubEnabled:   hubEnabled,
		HubPort:      hubPort,
		DashPort:     dashPort,
		PluginPort:   pluginPort,
		AllowPorts:   allowPorts,
		UserCount:    userCount,
		HubCertFP:    certFP,
		FrpsTOML:     encToml,
		HubConfig:    encHubCfg,
		HubState:     encHubState,
		HubMasterKey: encHubKey,
		HubTLSCert:   encTLSCert,
		HubTLSKey:    encTLSKey,
		CreatedAt:    now,
	}

	if err := st.Update(func(state *store.State) error {
		// Prepend newest backup first.
		state.Backups = append([]*store.ServerBackup{bak}, state.Backups...)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("保存本地备份失败: %w", err)
	}

	if logf != nil {
		if hubEnabled {
			logf("      已加密备份原 frps.toml 与 Hub 数据（含 %d 个账号、TLS 证书）到本机 (backupId=%s)", userCount, bak.ID)
		} else {
			logf("      已加密备份原 frps.toml 到本机 (backupId=%s)", bak.ID)
		}
	}
	return bak, nil
}

// LoadBackupForDeploy loads and decrypts a stored ServerBackup by ID or Name.
func LoadBackupForDeploy(st *store.Store, idOrName string) (*DecryptedBackup, error) {
	if st == nil {
		return nil, errors.New("本地存储未初始化，无法加载备份")
	}
	idOrName = strings.TrimSpace(idOrName)
	var raw *store.ServerBackup
	if err := st.Read(func(state *store.State) error {
		for _, b := range state.Backups {
			if b.ID == idOrName || b.Name == idOrName {
				cp := *b
				raw = &cp
				return nil
			}
		}
		return fmt.Errorf("未找到指定的本地备份: %q", idOrName)
	}); err != nil {
		return nil, err
	}

	frpsToml, err := st.Decrypt(raw.FrpsTOML)
	if err != nil {
		return nil, fmt.Errorf("解密备份 frps.toml 失败: %w", err)
	}
	hubCfgRaw, err := st.Decrypt(raw.HubConfig)
	if err != nil {
		return nil, fmt.Errorf("解密备份 hub.json 失败: %w", err)
	}
	hubStateRaw, err := st.Decrypt(raw.HubState)
	if err != nil {
		return nil, fmt.Errorf("解密备份 hub-state.json 失败: %w", err)
	}
	hubKey, err := st.Decrypt(raw.HubMasterKey)
	if err != nil {
		return nil, fmt.Errorf("解密备份 hub.key 失败: %w", err)
	}
	tlsCert, err := st.Decrypt(raw.HubTLSCert)
	if err != nil {
		return nil, fmt.Errorf("解密备份 tls.crt 失败: %w", err)
	}
	tlsKey, err := st.Decrypt(raw.HubTLSKey)
	if err != nil {
		return nil, fmt.Errorf("解密备份 tls.key 失败: %w", err)
	}

	var parsedHub *hub.Config
	if strings.TrimSpace(hubCfgRaw) != "" {
		var hc hub.Config
		if err := json.Unmarshal([]byte(hubCfgRaw), &hc); err != nil {
			return nil, fmt.Errorf("解析备份 hub.json 失败: %w", err)
		}
		hc.ApplyDefaults()
		parsedHub = &hc
	}

	return &DecryptedBackup{
		Meta:         *raw,
		FrpsTOML:     frpsToml,
		HubConfigRaw: hubCfgRaw,
		HubConfig:    parsedHub,
		HubStateRaw:  hubStateRaw,
		HubMasterKey: hubKey,
		HubTLSCert:   tlsCert,
		HubTLSKey:    tlsKey,
	}, nil
}

// applyBackupToRequest hydrates a ServerRequest from a local backup so the
// pre-deploy probe, firewall rules, and stored node match the restored config.
func applyBackupToRequest(req *ServerRequest, bak *DecryptedBackup) {
	if bak == nil {
		return
	}
	if strings.TrimSpace(req.InstallDir) == "" && bak.Meta.InstallDir != "" {
		req.InstallDir = bak.Meta.InstallDir
	}
	if strings.TrimSpace(req.ServiceName) == "" && bak.Meta.ServiceName != "" {
		req.ServiceName = bak.Meta.ServiceName
	}
	if strings.TrimSpace(req.FrpVersion) == "" && bak.Meta.FrpVersion != "" {
		req.FrpVersion = bak.Meta.FrpVersion
	}

	parsed := frp.ParseServerTOML(bak.FrpsTOML)
	if parsed.BindPort != nil && *parsed.BindPort > 0 {
		req.BindPort = *parsed.BindPort
	} else if bak.Meta.BindPort > 0 {
		req.BindPort = bak.Meta.BindPort
	}
	if parsed.DashboardPort != nil && *parsed.DashboardPort > 0 {
		req.DashboardPort = *parsed.DashboardPort
	}
	if parsed.DashboardUser != nil && *parsed.DashboardUser != "" {
		req.DashboardUser = *parsed.DashboardUser
	}
	if parsed.DashboardPass != nil && *parsed.DashboardPass != "" {
		req.DashboardPass = *parsed.DashboardPass
	}
	if parsed.Token != nil && *parsed.Token != "" {
		req.Token = *parsed.Token
	}
	if parsed.TLSOnly != nil {
		req.TLSOnly = *parsed.TLSOnly
	}
	if parsed.VhostHTTPPort != nil {
		req.VhostHTTPPort = *parsed.VhostHTTPPort
	}
	if parsed.VhostHTTPSPort != nil {
		req.VhostHTTPSPort = *parsed.VhostHTTPSPort
	}
	if parsed.SubdomainHost != nil {
		req.SubdomainHost = *parsed.SubdomainHost
	}
	if parsed.AllowPorts != nil && *parsed.AllowPorts != "" {
		req.AllowPorts = *parsed.AllowPorts
	} else if bak.Meta.AllowPorts != "" {
		req.AllowPorts = bak.Meta.AllowPorts
	}

	if bak.Meta.HubEnabled || bak.HubConfig != nil {
		req.EnableHub = true
		req.NoRedeploy = true
		if bak.Meta.HubPort > 0 {
			req.HubPort = bak.Meta.HubPort
		}
		if bak.Meta.PluginPort > 0 {
			req.PluginPort = bak.Meta.PluginPort
		}
		if bak.HubConfig != nil {
			req.DisableHubTLS = bak.HubConfig.DisableTLS
			if bak.HubConfig.FrpsAllowPorts != "" {
				req.AllowPorts = bak.HubConfig.FrpsAllowPorts
			}
			if bak.HubConfig.FrpsBindPort > 0 && req.BindPort == 0 {
				req.BindPort = bak.HubConfig.FrpsBindPort
			}
			if bak.HubConfig.FrpsDashPort > 0 {
				req.DashboardPort = bak.HubConfig.FrpsDashPort
			}
			if bak.HubConfig.FrpsDashUser != "" && req.DashboardUser == "" {
				req.DashboardUser = bak.HubConfig.FrpsDashUser
			}
			if bak.HubConfig.FrpsDashPass != "" && req.DashboardPass == "" {
				req.DashboardPass = bak.HubConfig.FrpsDashPass
			}
			if bak.HubConfig.FrpsToken != "" && req.Token == "" {
				req.Token = bak.HubConfig.FrpsToken
			}
		}
	} else {
		// Plain frps.toml backup (without Hub data). If deploying in Hub mode
		// (default for remote SSH), preserve all frps settings and let Hub take
		// the public management port while internal frps Dashboard picks a free
		// loopback port (avoiding port collision with HubPort). Also enable
		// legacy token-only frpc compatibility so existing frpc clients keep
		// connecting immediately without editing their configs.
		req.NoRedeploy = true
		if req.EnableHub {
			req.AllowLegacyTokenClients = true
			if req.HubPort == 0 {
				if req.DashboardPort > 0 {
					req.HubPort = req.DashboardPort
				} else {
					req.HubPort = hub.DefaultHubPort
				}
			}
			req.DashboardPort = 0
			req.PluginPort = 0
		}
	}
}

package deploy

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"frpdeck/internal/embedded"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

func makeFakeELF(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "frpdeck-linux-amd64")
	buf := make([]byte, 128)
	copy(buf, []byte{0x7f, 'E', 'L', 'F'})
	if err := os.WriteFile(p, buf, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func hubAlreadyDeployedScan() string {
	return strings.Join([]string{
		rec("BEGIN", "frps-scan", "1"),
		rec("meta", "user", "root", "uid", "0"),
		rec("check", "systemd", "ok"),
		rec("unit", "system", "frps.service", "loaded", "active", "enabled",
			"/etc/systemd/system/frps.service", "/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml",
			"frp server (frps) managed by frpdeck", "-", "/opt/frpdeck-frps/frps.toml|bindPort=7000", "101"),
		rec("hubunit", "frps-hub.service", "active", "/etc/systemd/system/frps-hub.service",
			"/opt/frpdeck-frps/frpdeck hub --config /opt/frpdeck-frps/hub/hub.json",
			"frpdeck hub control plane (frps-hub) managed by frpdeck"),
		rec("hubfile", "/opt/frpdeck-frps/hub/hub.json", "0.0.0.0:7500"),
		"END",
	}, "\n") + "\n"
}

func existingForeignFrpsOnOtherPortScan() string {
	return strings.Join([]string{
		rec("BEGIN", "frps-scan", "1"),
		rec("meta", "user", "root", "uid", "0"),
		rec("check", "systemd", "ok"),
		rec("unit", "system", "custom-frps.service", "loaded", "active", "enabled",
			"/etc/systemd/system/custom-frps.service", "/usr/local/bin/frps -c /etc/custom-frps.toml",
			"custom frp server", "-", "/etc/custom-frps.toml|bindPort=9000", "222"),
		rec("proc", "222", "root", "0", "/usr/local/bin/frps", "/usr/local/bin/frps -c /etc/custom-frps.toml",
			"frps", "", "system:custom-frps.service", "name"),
		"END",
	}, "\n") + "\n"
}

type hubFakeRemote struct {
	fakeRemote
	writtenContent map[string]string
	remoteFiles    map[string][]byte
	runCmds        []string
	fpValue        string
	scanErr        error
}

func (f *hubFakeRemote) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	f.runCmds = append(f.runCmds, cmd)
	if strings.Contains(cmd, "frps-scan") && f.scanErr != nil {
		return sshx.Result{}, f.scanErr
	}
	return f.fakeRemote.Run(ctx, cmd)
}

func (f *hubFakeRemote) RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error) {
	f.runCmds = append(f.runCmds, cmd)
	if strings.Contains(cmd, "frps-scan") && f.scanErr != nil {
		return sshx.Result{}, f.scanErr
	}
	if strings.Contains(cmd, "tls.fingerprint") && f.fpValue != "" {
		return sshx.Result{Stdout: f.fpValue + "\n"}, nil
	}
	if strings.Contains(cmd, "FOUND|") {
		return sshx.Result{Stdout: "FOUND|/opt/frpdeck-frps/frpdeck|/opt/frpdeck-frps/hub/hub.json\n"}, nil
	}
	if strings.Contains(cmd, "hub register") {
		role := "admin"
		if strings.Contains(cmd, "--role 'user'") {
			role = "user"
		}
		user := "alice"
		if strings.Contains(cmd, "--user 'bob'") {
			user = "bob"
		}
		return sshx.Result{Stdout: `{"ok":true,"data":{"user":{"id":"usr_1","username":"` + user + `","role":"` + role + `"},"hubPort":17500,"bindPort":17000,"disableTls":false,"certFingerprint":"` + f.fpValue + `"}}` + "\n"}, nil
	}
	if strings.Contains(cmd, "B64:") {
		for p, content := range f.remoteFiles {
			if strings.Contains(cmd, sq(p)) {
				return sshx.Result{Stdout: "B64:" + base64.StdEncoding.EncodeToString(content) + "\n"}, nil
			}
		}
		return sshx.Result{Stdout: "MISSING\n"}, nil
	}
	if strings.Contains(cmd, "UNINSTALL_OK") {
		return sshx.Result{Stdout: "UNINSTALL_OK\n"}, nil
	}
	return f.fakeRemote.RunSudo(ctx, cmd, password)
}

func (f *hubFakeRemote) WriteFile(ctx context.Context, path string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error {
	if f.writtenContent == nil {
		f.writtenContent = map[string]string{}
	}
	f.writtenContent[path] = string(content)
	return f.fakeRemote.WriteFile(ctx, path, content, mode, sudo, sudoPass)
}

func TestHubDeployCleanServerAndInitAccountOverSSH(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedRelease(t, st)
	elfPath := makeFakeELF(t)

	fr := &hubFakeRemote{
		fakeRemote: fakeRemote{
			scanOut: rec("BEGIN", "frps-scan", "1") + "\n" + rec("meta", "user", "root", "uid", "0") + "\n" + rec("check", "systemd", "ok") + "\nEND\n",
		},
		fpValue: "sha256:" + strings.Repeat("a", 64),
	}
	req := ServerRequest{
		Name:         "vps-1",
		Host:         "127.0.0.1",
		BindPort:     17000,
		HubPort:      17500,
		FrpVersion:   "0.0.1",
		InstallDir:   "/opt/frpdeck-frps",
		ServiceName:  "frps",
		EnableHub:    true,
		HubBinPath:   elfPath,
		InitUsername: "alice",
		InitPassword: "alice-password",
		InitRole:     "admin",
	}
	req.applyDefaults(st)

	lg := &deployLogger{}
	res, err := deployConnected(context.Background(), st, fr, &req, lg)
	if err != nil {
		t.Fatalf("deployConnected Hub failed: %v\n%s", err, strings.Join(lg.logs, "\n"))
	}
	if !res.HubEnabled {
		t.Fatal("expected HubEnabled=true")
	}
	if res.RegisteredUser == nil || res.RegisteredUser.Username != "alice" || res.RegisteredUser.Role != "admin" {
		t.Fatalf("expected initial admin user registered, got %+v", res.RegisteredUser)
	}
	if res.HubPort != 17500 || res.HubURL != "https://127.0.0.1:17500" {
		t.Fatalf("unexpected hubUrl/port: %q / %d", res.HubURL, res.HubPort)
	}
	if res.HubCertFingerprint != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("unexpected fingerprint: %q", res.HubCertFingerprint)
	}

	// Verify frps.toml binds dashboard on 127.0.0.1 and configures [[httpPlugins]].
	frpsToml := fr.writtenContent["/opt/frpdeck-frps/frps.toml"]
	for _, want := range []string{
		`addr = "127.0.0.1"`,
		`port = 17501`,
		`[[httpPlugins]]`,
		`addr = "127.0.0.1:17502"`,
		`ops = ["Login", "NewProxy"]`,
	} {
		if !strings.Contains(frpsToml, want) {
			t.Errorf("frps.toml missing %q:\n%s", want, frpsToml)
		}
	}

	// Verify hub.json has NO registerKey and frps-hub.service was written.
	hubJSON := fr.writtenContent["/opt/frpdeck-frps/hub/hub.json"]
	if strings.Contains(hubJSON, "registerKey") || !strings.Contains(hubJSON, `"0.0.0.0:17500"`) {
		t.Errorf("unexpected hub.json:\n%s", hubJSON)
	}
	hubUnit := fr.writtenContent["/etc/systemd/system/frps-hub.service"]
	if !strings.Contains(hubUnit, "frpdeck hub --config /opt/frpdeck-frps/hub/hub.json") {
		t.Errorf("unexpected hub unit:\n%s", hubUnit)
	}

	// Verify standalone SSH registration supports registering both admin and user roles.
	regUserRes, err := registerAccountConnected(context.Background(), fr, SSHRegisterRequest{
		Host:     "127.0.0.1",
		Username: "bob",
		Password: "bob-password",
		Role:     "user",
	})
	if err != nil {
		t.Fatalf("registerAccountConnected user failed: %v", err)
	}
	if regUserRes.User.Username != "bob" || regUserRes.User.Role != "user" || regUserRes.HubPort != 17500 {
		t.Fatalf("unexpected SSH register result: %+v", regUserRes)
	}

	// Verify stored node records Hub fields.
	n := KnownNodeForHost(st, "127.0.0.1", false)
	if n == nil || !n.HubEnabled || n.HubURL != "https://127.0.0.1:17500" || n.HubCertFP == "" {
		t.Fatalf("stored node missing Hub fields: %+v", n)
	}
}

func TestHubDeployStrictlyBlocksDuplicateDeploymentEvenWithForce(t *testing.T) {
	cases := []struct {
		name    string
		scanOut string
		scanErr error
	}{
		{name: "existing frpdeck hub + frps", scanOut: hubAlreadyDeployedScan()},
		{name: "existing foreign frps on different port", scanOut: existingForeignFrpsOnOtherPortScan()},
		{name: "probe error cannot be skipped with force", scanErr: errors.New("probe failed")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			seedRelease(t, st)
			fr := &hubFakeRemote{
				fakeRemote: fakeRemote{scanOut: tc.scanOut},
				scanErr:    tc.scanErr,
			}
			req := ServerRequest{
				Name:        "vps-dup",
				Host:        "10.0.0.9",
				BindPort:    7000,
				HubPort:     7500,
				FrpVersion:  "0.0.1",
				InstallDir:  "/opt/frpdeck-frps",
				ServiceName: "frps",
				EnableHub:   true,
				Force:       true, // MUST NOT bypass duplicate deploy check!
				HubBinPath:  makeFakeELF(t),
			}
			req.applyDefaults(st)

			lg := &deployLogger{}
			res, err := deployConnected(context.Background(), st, fr, &req, lg)
			if err == nil || res != nil {
				t.Fatalf("expected deploy to be refused, got res=%+v err=%v", res, err)
			}
			if tc.scanErr == nil {
				var se *ServerExistsError
				if !errors.As(err, &se) || !se.Scan.AlreadyDeployed {
					t.Fatalf("expected ServerExistsError with AlreadyDeployed=true, got %T: %v", err, err)
				}
				if !strings.Contains(err.Error(), "不可重复部署") {
					t.Errorf("error message should explain no-redeploy rule:\n%s", err.Error())
				}
			}
			if len(fr.uploads) != 0 || len(fr.writes) != 0 {
				t.Fatalf("target server was modified despite duplicate block! uploads=%v writes=%v", fr.uploads, fr.writes)
			}
		})
	}
}

func TestUninstallServerRequiresSSHAndCleansHubAndFrps(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Must reject uninstall without SSH credentials.
	if _, err := UninstallServer(context.Background(), st, UninstallRequest{
		Host: "10.0.0.9",
	}, nil); err == nil {
		t.Fatal("expected error when SSH password/key missing")
	}

	// Seed a local node for host 10.0.0.9 so we verify local node cleanup too.
	_ = st.Update(func(s *store.State) error {
		s.Nodes = append(s.Nodes, &store.Node{
			ID:             "node_test1",
			Name:           "vps",
			Host:           "10.0.0.9",
			HubEnabled:     true,
			HubServiceName: "frps-hub",
			ServiceName:    "frps",
			InstallDir:     "/opt/frpdeck-frps",
		})
		return nil
	})

	fr := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: hubAlreadyDeployedScan()},
	}
	lg := &deployLogger{}
	res, err := uninstallConnected(context.Background(), st, fr, UninstallRequest{
		NodeID: "node_test1",
		Host:   "10.0.0.9",
	}, lg)
	if err != nil {
		t.Fatalf("uninstallConnected failed: %v\n%s", err, strings.Join(lg.logs, "\n"))
	}
	if !res.Found || !res.RemovedLocalNode {
		t.Fatalf("expected Found=true and RemovedLocalNode=true, got %+v", res)
	}
	allCmds := strings.Join(fr.runCmds, "\n")
	for _, want := range []string{
		"systemctl disable --now frps.service",
		"systemctl disable --now frps-hub.service",
		"rm -f /etc/systemd/system/frps.service",
		"rm -f /etc/systemd/system/frps-hub.service",
		"rm -rf '/opt/frpdeck-frps'",
	} {
		if !strings.Contains(allCmds, want) {
			t.Errorf("uninstall commands missing %q:\n%s", want, allCmds)
		}
	}
	if KnownNodeForHost(st, "10.0.0.9", false) != nil {
		t.Fatal("expected local node to be removed after uninstall")
	}
}

func TestUninstallAutoBackupAndRestoreSameAndNewHost(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedRelease(t, st)
	elfPath := makeFakeELF(t)

	origToml := strings.Join([]string{
		`bindAddr = "0.0.0.0"`,
		`bindPort = 17000`,
		`auth.method = "token"`,
		`auth.token = "orig-secret-token"`,
		`webServer.addr = "127.0.0.1"`,
		`webServer.port = 17501`,
		`webServer.user = "admin"`,
		`webServer.password = "orig-dash-pass"`,
		`# custom comment preserved verbatim`,
		`[[httpPlugins]]`,
		`name = "frpdeck-hub-auth"`,
		`addr = "127.0.0.1:17502"`,
		`path = "/plugin"`,
		`ops = ["Login", "NewProxy"]`,
		``,
	}, "\n")
	origHubJSON := `{
  "listenAddr": "0.0.0.0:17500",
  "pluginListenAddr": "127.0.0.1:17502",
  "dataDir": "/opt/frpdeck-frps/hub",
  "tlsCertFile": "/opt/frpdeck-frps/hub/tls.crt",
  "tlsKeyFile": "/opt/frpdeck-frps/hub/tls.key",
  "hostHint": "10.0.0.9",
  "frpsInstallDir": "/opt/frpdeck-frps",
  "frpsBinPath": "/opt/frpdeck-frps/frps",
  "frpsConfigPath": "/opt/frpdeck-frps/frps.toml",
  "frpsLogPath": "/opt/frpdeck-frps/frps.log",
  "frpsServiceName": "frps",
  "frpsDashAddr": "127.0.0.1",
  "frpsDashPort": 17501,
  "frpsDashUser": "admin",
  "frpsDashPass": "orig-dash-pass",
  "frpsBindPort": 17000,
  "frpsToken": "orig-secret-token",
  "frpsAllowPorts": "20000-20100",
  "frpsVersion": "0.0.1"
}`
	origHubState := `{"version":1,"users":[{"id":"u1","username":"alice","role":"admin"},{"id":"u2","username":"bob","role":"user"}]}`
	origHubKey := "base64-master-key-bytes"
	origCert := "-----BEGIN CERTIFICATE-----\nFAKECERT\n-----END CERTIFICATE-----\n"
	origKey := "-----BEGIN EC PRIVATE KEY-----\nFAKEKEY\n-----END EC PRIVATE KEY-----\n"
	origFP := "sha256:" + strings.Repeat("b", 64)

	// 1) Uninstall on 10.0.0.9 with default auto-backup enabled.
	unFake := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: hubAlreadyDeployedScan()},
		remoteFiles: map[string][]byte{
			"/opt/frpdeck-frps/frps.toml":             []byte(origToml),
			"/opt/frpdeck-frps/hub/hub.json":          []byte(origHubJSON),
			"/opt/frpdeck-frps/hub/hub-state.json":    []byte(origHubState),
			"/opt/frpdeck-frps/hub/hub.key":           []byte(origHubKey),
			"/opt/frpdeck-frps/hub/tls.crt":           []byte(origCert),
			"/opt/frpdeck-frps/hub/tls.key":           []byte(origKey),
			"/opt/frpdeck-frps/hub/tls.fingerprint":   []byte(origFP + "\n"),
		},
	}
	unRes, err := uninstallConnected(context.Background(), st, unFake, UninstallRequest{
		Host:       "10.0.0.9",
		BackupName: "prod-before-reinstall",
	}, &deployLogger{})
	if err != nil {
		t.Fatalf("uninstallConnected with backup failed: %v", err)
	}
	if unRes.BackupID == "" || unRes.BackupName != "prod-before-reinstall" || unRes.BackupUserCount != 2 {
		t.Fatalf("unexpected backup metadata on uninstall result: %+v", unRes)
	}

	// Verify SkipBackup: true skips creating a second backup.
	unSkipRes, err := uninstallConnected(context.Background(), st, unFake, UninstallRequest{
		Host:       "10.0.0.9",
		SkipBackup: true,
	}, &deployLogger{})
	if err != nil {
		t.Fatalf("uninstallConnected skip backup failed: %v", err)
	}
	if unSkipRes.BackupID != "" {
		t.Fatalf("expected no backup when SkipBackup=true, got %q", unSkipRes.BackupID)
	}

	cleanScan := rec("BEGIN", "frps-scan", "1") + "\n" + rec("meta", "user", "root", "uid", "0") + "\n" + rec("check", "systemd", "ok") + "\nEND\n"

	// 2) Same-host restore on 10.0.0.9 -> restores frps.toml verbatim, hub-state, hub.key AND tls.crt/tls.key!
	sameFake := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: cleanScan},
		fpValue:    origFP,
	}
	sameReq := ServerRequest{
		Host:       "10.0.0.9",
		EnableHub:  true,
		NoRedeploy: true,
		BackupID:   unRes.BackupID,
		HubBinPath: elfPath,
	}
	sameRes, err := deployConnected(context.Background(), st, sameFake, &sameReq, &deployLogger{})
	if err != nil {
		t.Fatalf("same-host restore deploy failed: %v", err)
	}
	if sameRes.RestoredFromBackup != unRes.BackupID || sameRes.RestoredUserCount != 2 {
		t.Fatalf("expected RestoredFromBackup=%q users=2, got %+v", unRes.BackupID, sameRes)
	}
	if sameRes.BindPort != 17000 || sameRes.HubPort != 17500 {
		t.Fatalf("expected restored ports 17000/17500, got %d/%d", sameRes.BindPort, sameRes.HubPort)
	}
	if sameFake.writtenContent["/opt/frpdeck-frps/frps.toml"] != origToml {
		t.Errorf("frps.toml was not restored verbatim:\n%s", sameFake.writtenContent["/opt/frpdeck-frps/frps.toml"])
	}
	if sameFake.writtenContent["/opt/frpdeck-frps/hub/hub-state.json"] != origHubState {
		t.Errorf("hub-state.json not restored")
	}
	if sameFake.writtenContent["/opt/frpdeck-frps/hub/hub.key"] != origHubKey {
		t.Errorf("hub.key not restored")
	}
	if sameFake.writtenContent["/opt/frpdeck-frps/hub/tls.crt"] != origCert || sameFake.writtenContent["/opt/frpdeck-frps/hub/tls.key"] != origKey {
		t.Errorf("expected same-host restore to preserve original TLS cert & key")
	}

	// 3) Cross-host migration to 20.0.0.8 -> restores frps.toml, hub.json (with new HostHint),
	// hub-state.json, hub.key, and skips old TLS cert/key so new host generates its own SAN cert.
	newFake := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: cleanScan},
		fpValue:    "sha256:" + strings.Repeat("c", 64),
	}
	newReq := ServerRequest{
		Host:       "20.0.0.8",
		EnableHub:  true,
		NoRedeploy: true,
		BackupID:   unRes.BackupID,
		HubBinPath: elfPath,
	}
	newRes, err := deployConnected(context.Background(), st, newFake, &newReq, &deployLogger{})
	if err != nil {
		t.Fatalf("cross-host restore deploy failed: %v", err)
	}
	if newRes.RestoredFromBackup != unRes.BackupID || newRes.Host != "20.0.0.8" {
		t.Fatalf("unexpected cross-host restore result: %+v", newRes)
	}
	if newFake.writtenContent["/opt/frpdeck-frps/frps.toml"] != origToml {
		t.Errorf("cross-host frps.toml mismatch")
	}
	if !strings.Contains(newFake.writtenContent["/opt/frpdeck-frps/hub/hub.json"], `"hostHint": "20.0.0.8"`) {
		t.Errorf("cross-host hub.json should update hostHint to 20.0.0.8:\n%s", newFake.writtenContent["/opt/frpdeck-frps/hub/hub.json"])
	}
	if newFake.writtenContent["/opt/frpdeck-frps/hub/hub-state.json"] != origHubState {
		t.Errorf("cross-host hub-state.json not restored")
	}
	if _, hasOldCert := newFake.writtenContent["/opt/frpdeck-frps/hub/tls.crt"]; hasOldCert {
		t.Errorf("cross-host migration must NOT reuse old host TLS certificate")
	}
}

func TestHubDeployUsesEmbeddedServerWithoutDownload(t *testing.T) {
	info := embedded.Info()
	if info.FrpVersion == "" || len(info.FRPS) == 0 || len(info.Hub) == 0 {
		t.Skip("embedded server assets not bundled in this build")
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Note: deliberately do NOT call seedRelease and do NOT set HubBinPath!
	cleanScan := rec("BEGIN", "frps-scan", "1") + "\n" + rec("meta", "user", "root", "uid", "0") + "\n" + rec("check", "systemd", "ok") + "\nEND\n"
	fr := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: cleanScan},
		fpValue:    "sha256:" + strings.Repeat("d", 64),
	}
	req := ServerRequest{
		Name:       "offline-vps",
		Host:       "10.0.0.12",
		BindPort:   7000,
		HubPort:    7500,
		EnableHub:  true,
		NoRedeploy: true,
	}
	req.applyDefaults(st)

	lg := &deployLogger{}
	res, err := deployConnected(context.Background(), st, fr, &req, lg)
	if err != nil {
		t.Fatalf("offline embedded deploy failed: %v\n%s", err, strings.Join(lg.logs, "\n"))
	}
	if res.FrpVersion != info.FrpVersion {
		t.Fatalf("expected embedded version %q, got %q", info.FrpVersion, res.FrpVersion)
	}
	joined := strings.Join(lg.logs, "\n")
	if !strings.Contains(joined, "使用程序内置的 frps") || !strings.Contains(joined, "使用程序内置的精简版 frpdeck Hub") {
		t.Fatalf("expected logs to show built-in frps and Hub used without download:\n%s", joined)
	}
}

func TestRestorePlainFrpsTomlBackupOntoNewServerWithHub(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedRelease(t, st)
	elfPath := makeFakeELF(t)

	legacyToml := strings.Join([]string{
		`bindAddr = "0.0.0.0"`,
		`bindPort = 7000`,
		`allowPorts = [{ single = 18080 }, { single = 18081 }]`,
		`webServer.addr = "127.0.0.1"`,
		`webServer.port = 7500`,
		`webServer.user = "admin"`,
		`webServer.password = "legacy-dash-pass"`,
		`auth.method = "token"`,
		`auth.token = "legacy-secret-token"`,
	}, "\n")
	encToml, _ := st.Encrypt(legacyToml)
	_ = st.Update(func(s *store.State) error {
		s.Backups = append(s.Backups, &store.ServerBackup{
			ID:          "bak_legacy1",
			Name:        "frps.toml",
			ServiceName: "frps",
			InstallDir:  "/opt/frpdeck-frps",
			FrpVersion:  "0.0.1",
			BindPort:    7000,
			AllowPorts:  "18080,18081",
			FrpsTOML:    encToml,
		})
		return nil
	})

	cleanScan := rec("BEGIN", "frps-scan", "1") + "\n" + rec("meta", "user", "root", "uid", "0") + "\n" + rec("check", "systemd", "ok") + "\nEND\n"
	fr := &hubFakeRemote{
		fakeRemote: fakeRemote{scanOut: cleanScan},
		fpValue:    "sha256:" + strings.Repeat("e", 64),
	}
	req := ServerRequest{
		Host:         "20.0.0.99",
		EnableHub:    true,
		NoRedeploy:   true,
		BackupID:     "bak_legacy1",
		HubBinPath:   elfPath,
		InitUsername: "alice",
		InitPassword: "alice-password",
		InitRole:     "admin",
	}
	res, err := deployConnected(context.Background(), st, fr, &req, &deployLogger{})
	if err != nil {
		t.Fatalf("restore legacy frps.toml onto new server failed: %v", err)
	}
	if !res.HubEnabled || res.BindPort != 7000 || res.HubPort != 7500 || res.Token != "legacy-secret-token" || res.AllowPorts != "18080,18081" {
		t.Fatalf("unexpected restored result: %+v", res)
	}
	writtenToml := fr.writtenContent["/opt/frpdeck-frps/frps.toml"]
	for _, want := range []string{
		`bindPort = 7000`,
		`token = "legacy-secret-token"`,
		`single = 18080`,
		`single = 18081`,
		`port = 7501`,
		`[[httpPlugins]]`,
		`addr = "127.0.0.1:7502"`,
	} {
		if !strings.Contains(writtenToml, want) {
			t.Errorf("restored frps.toml missing %q:\n%s", want, writtenToml)
		}
	}
	if !strings.Contains(fr.writtenContent["/opt/frpdeck-frps/hub/hub.json"], `"allowLegacyTokenClients": true`) {
		t.Errorf("restored hub.json should enable allowLegacyTokenClients for legacy frps.toml:\n%s", fr.writtenContent["/opt/frpdeck-frps/hub/hub.json"])
	}
}

func TestBuildUninstallScriptRunsCleanlyWithoutSelfKill(t *testing.T) {
	needsLocalShell(t)
	tmpDir := filepath.Join(t.TempDir(), "opt-frpdeck-frps")
	if err := os.MkdirAll(filepath.Join(tmpDir, "hub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "frps.toml"), []byte("bindPort = 7000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extraBin := filepath.Join(t.TempDir(), "frps-standalone")
	if err := os.WriteFile(extraBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	script := buildUninstallScript(nil, []string{tmpDir}, []string{extraBin})
	if strings.Contains(script, "pkill -f") {
		t.Fatalf("uninstall script must never use pkill -f:\n%s", script)
	}
	lx := NewLocalExec("")
	res, err := lx.Run(context.Background(), script)
	if err != nil || !res.OK() || !strings.Contains(res.Stdout, "UNINSTALL_OK") {
		t.Fatalf("uninstall script failed: err=%v exit=%d out=%q", err, res.ExitCode, res.Output())
	}
	if _, err := os.Stat(tmpDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be deleted, stat err=%v", tmpDir, err)
	}
	if _, err := os.Stat(extraBin); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be deleted, stat err=%v", extraBin, err)
	}
}

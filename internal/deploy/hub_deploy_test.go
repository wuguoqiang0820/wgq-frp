package deploy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestHubDeployCleanServerReturnsRegisterKeyAndConfiguresPlugin(t *testing.T) {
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
		Name:        "vps-1",
		Host:        "127.0.0.1",
		BindPort:    17000,
		HubPort:     17500,
		FrpVersion:  "0.0.1",
		InstallDir:  "/opt/frpdeck-frps",
		ServiceName: "frps",
		EnableHub:   true,
		HubBinPath:  elfPath,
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
	if !strings.HasPrefix(res.RegisterKey, "fdk_") {
		t.Fatalf("expected RegisterKey starting with fdk_, got %q", res.RegisterKey)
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

	// Verify hub.json and frps-hub.service were written.
	hubJSON := fr.writtenContent["/opt/frpdeck-frps/hub/hub.json"]
	if !strings.Contains(hubJSON, res.RegisterKey) || !strings.Contains(hubJSON, `"0.0.0.0:17500"`) {
		t.Errorf("hub.json missing registerKey or listenAddr:\n%s", hubJSON)
	}
	hubUnit := fr.writtenContent["/etc/systemd/system/frps-hub.service"]
	if !strings.Contains(hubUnit, "frpdeck hub --config /opt/frpdeck-frps/hub/hub.json") {
		t.Errorf("unexpected hub unit:\n%s", hubUnit)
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

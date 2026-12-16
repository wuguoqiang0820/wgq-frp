package deploy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"frpdeck/internal/store"
)

// us is the field separator of the probe's record stream.
const us = "\x1f"

const oursDesc = "frp server (frps) managed by frpdeck"

// rec builds one record as scan.sh emits it.
func rec(fields ...string) string { return strings.Join(fields, us) }

// ---- the probe script ----

func TestScanScriptIsSound(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if out, err := exec.Command(bash, "-n", "-c", scanScript).CombinedOutput(); err != nil {
		t.Fatalf("scan.sh does not parse: %v\n%s", err, out)
	}

	script := buildScanScript([]int{7000, 7500}, 7500, `/opt/x"y$z`, `frp"s`, ScanOptions{ExtraUnitDirs: []string{"/a b"}})
	for _, ph := range []string{"__PORTS__", "__DASH__", "__INSTALL__", "__UNIT__", "__UNIT_EXTRA__", "__FIND_TIMEOUT__"} {
		if strings.Contains(script, ph) {
			t.Errorf("placeholder %s left in the rendered script", ph)
		}
	}
	for _, want := range []string{`REQ="7000 7500"`, `DASH=7500`, `INSTALL="/opt/x\"y\$z"`, `UNIT="frp\"s"`, `UNIT_EXTRA=("/a b")`, "FIND_TIMEOUT=6"} {
		if !strings.Contains(script, want) {
			t.Errorf("rendered script lacks %s", want)
		}
	}
	skipped := buildScanScript(nil, 0, "/opt/frpdeck-frps", "frps", ScanOptions{FindTimeout: -time.Second})
	for _, want := range []string{`REQ=""`, "FIND_TIMEOUT=0"} {
		if !strings.Contains(skipped, want) {
			t.Errorf("script with the filesystem passes skipped lacks %s", want)
		}
	}

	// The probe greps binaries for the frps build signature, so nothing of frpdeck may
	// carry it in one piece: it would report itself as an frps.
	for name, text := range map[string]string{"scan.sh": scanScript, "rendered script": script} {
		if strings.Contains(text, frpsSig) {
			t.Errorf("%s contains the frps signature in one piece", name)
		}
	}
	if !strings.Contains(scanScript, `SIG='cmd/frp''s/'`) {
		t.Errorf("scan.sh no longer assembles the signature at run time")
	}
	if exe, err := os.ReadFile("/proc/self/exe"); err == nil && bytes.Contains(exe, []byte(frpsSig)) {
		t.Errorf("this executable carries the frps signature: the probe would match frpdeck itself")
	}
}

// ---- parsing the record stream ----

func TestParseScanOutput(t *testing.T) {
	noise := "Last login: Mon Dec 15 09:00:00 2026 from 10.0.0.9\n[profile] alias ls='ls --color'\n"
	exec := "{ path=/usr/local/bin/frps ; argv[]=/usr/local/bin/frps -c /etc/frps.toml ; ignore_errors=no ; start_time=[n/a] ; }"
	in := noise +
		"BEGIN" + us + "frps-scan" + us + "1\n" +
		rec("meta", "user", "root", "uid", "0") + "\n" +
		rec("check", "ss", "ok") + "\n" +
		rec("check", "docker", "skip", "not installed") + "\n" +
		rec("check", "find", "partial", "incomplete: 6s budget or unreadable paths") + "\n" +
		// A unit first seen in its file alone and then with its runtime state is one unit.
		rec("unit", "system", "frps.service", "-", "-", "unknown", "/etc/systemd/system/frps.service", "ExecStart=/usr/local/bin/frps -c /etc/frps.toml", "FRP server", "-", "/etc/frps.toml|bindPort=7000,") + "\n" +
		rec("unit", "system", "frps.service", "loaded", "active", "enabled", "/etc/systemd/system/frps.service", exec, "FRP server", "-", "/etc/frps.toml|bindPort=7000,", "123") + "\n" +
		rec("proc", "123", "root", "0", "/usr/local/bin/frps", "frps -c /etc/frps.toml", "frps", "docker:0123456789abcdef0123", "system:frps.service", "name") + "\n" +
		rec("listen", "7000", "123", "frps", "0.0.0.0:7000") + "\n" +
		rec("listen", "7000", "123", "frps", "0.0.0.0:7000") + "\n" + // the same socket twice
		rec("container", "docker", "0123456789abcdef0123", "/frps", "snowdreamtech/frps", "running", "always", `{"7000/tcp":[{"HostIp":"0.0.0.0","HostPort":"7000"}]}`, "frps -c /etc/frps.toml") + "\n" +
		rec("package", "dpkg", "frps", "0.61.1-1") + "\n" +
		rec("dir", "/opt/frp") + "\n" +
		rec("file", "bin", "/usr/local/bin/frps", "frps", "22020096 1797000000", "", "-", "0.61.1") + "\n" +
		rec("file", "config", "/etc/frps.toml", "", "340 1797000000", "bindPort=7000,dashboard_port=7500,", "-", "") + "\n" +
		rec("file", "bin", "/usr/local/bin/frps", "frps", "22020096 1797000000", "", "-", "0.61.1") + "\n" + // the same path twice
		rec("boot", "sysv", "/etc/init.d/frps", "executable", "DAEMON=/usr/local/bin/frps") + "\n" +
		rec("namesake", "system", "docker.service", "loaded", "active", "enabled", "/usr/lib/systemd/system/docker.service", exec, "Docker Application") + "\n" +
		rec("http", "local", "7500", "401", `Basic realm="Restricted"`, "") + "\n" +
		"truncated\n" +
		"END\nlogout\n"

	sc, err := parseScanOutput(in)
	if err != nil {
		t.Fatal(err)
	}
	if sc.User != "root" {
		t.Errorf("user = %q, want root", sc.User)
	}
	if len(sc.Checks) != 3 || sc.Checks[0].Name != "ss" || sc.Checks[0].Status != "ok" || sc.Checks[2].Detail == "" {
		t.Errorf("checks = %+v", sc.Checks)
	}
	if len(sc.Units) != 1 {
		t.Fatalf("units = %+v, want the one unit", sc.Units)
	}
	u := sc.Units[0]
	if u.Load != "loaded" || u.Active != "active" || u.ExecStart != exec || u.Config != "/etc/frps.toml" || len(u.CfgPorts) != 1 || u.CfgPorts[0] != 7000 || u.MainPID != 123 {
		t.Errorf("unit = %+v", u)
	}
	if len(sc.Processes) != 1 {
		t.Fatalf("processes = %+v", sc.Processes)
	}
	p := sc.Processes[0]
	if p.PID != 123 || p.Verified != "frps" || p.Container != "docker:0123456789abcdef0123" || p.UnitScope != "system" || p.Unit != "frps.service" || p.Via != "name" {
		t.Errorf("process = %+v", p)
	}
	if len(sc.Ports) != 1 || sc.Ports[0].Port != 7000 || sc.Ports[0].PID != 123 || sc.Ports[0].Process != "frps" {
		t.Errorf("ports = %+v, want one listener", sc.Ports)
	}
	if len(sc.Containers) != 1 || sc.Containers[0].Ports["7000/tcp"][0].HostPort != "7000" || sc.Containers[0].Restart != "always" {
		t.Errorf("containers = %+v", sc.Containers)
	}
	if len(sc.Packages) != 1 || sc.Packages[0].Manager != "dpkg" || sc.Packages[0].Version != "0.61.1-1" {
		t.Errorf("packages = %+v", sc.Packages)
	}
	// Files are de-duplicated and sorted by path.
	wantPaths := []string{"/etc/frps.toml", "/opt/frp", "/usr/local/bin/frps"}
	if len(sc.Files) != len(wantPaths) {
		t.Fatalf("files = %+v, want %v", sc.Files, wantPaths)
	}
	for i, want := range wantPaths {
		if sc.Files[i].Path != want {
			t.Errorf("files[%d] = %s, want %s", i, sc.Files[i].Path, want)
		}
	}
	if f := sc.Files[0]; f.Kind != "config" || f.Size != 340 || len(f.Ports) != 2 || f.Ports[1] != 7500 || strings.Join(f.Cfg, ";") != "bindPort=7000;dashboard_port=7500" {
		t.Errorf("config file = %+v", f)
	}
	if f := sc.Files[2]; f.Kind != "bin" || f.Verified != "frps" || f.Version != "0.61.1" {
		t.Errorf("binary file = %+v", f)
	}
	if len(sc.Boot) != 1 || sc.Boot[0].Kind != "sysv" || sc.Boot[0].Target != "/etc/init.d/frps" {
		t.Errorf("boot entries = %+v", sc.Boot)
	}
	if sc.Namesake == nil || sc.Namesake.Name != "docker.service" || sc.Namesake.Desc != "Docker Application" {
		t.Errorf("namesake = %+v", sc.Namesake)
	}
	if len(sc.Dashboards) != 1 || !sc.Dashboards[0].IsFRPS() {
		t.Errorf("dashboards = %+v, want an frps dashboard fingerprint", sc.Dashboards)
	}
	if !(ScanDashboard{Code: 200, Body: `{"total_proxies":1,"version":"0.61.1"}`}).IsFRPS() ||
		(ScanDashboard{Code: 200, Body: `{"total_proxies":1}`}).IsFRPS() ||
		(ScanDashboard{Code: 401, Auth: `Basic realm="nginx"`}).IsFRPS() {
		t.Errorf("dashboard fingerprint is off")
	}

	for name, bad := range map[string]string{
		"no end marker":   "BEGIN" + us + "frps-scan" + us + "1\n" + rec("meta", "user", "root", "uid", "0") + "\n",
		"no begin marker": rec("meta", "user", "root", "uid", "0") + "\nEND\n",
		"only noise":      noise,
	} {
		if _, err := parseScanOutput(bad); err == nil {
			t.Errorf("%s: an incomplete stream parsed as a result", name)
		}
	}
}

// ---- assessment ----

func testDeployReq() ServerRequest {
	return ServerRequest{Name: "test", Host: "10.0.0.5", BindPort: 7000, DashboardPort: 7500, InstallDir: "/opt/frpdeck-frps", ServiceName: "frps"}
}

// sysUnit is a loaded system unit; whether it is active is up to the caller.
func sysUnit(name, desc, exec string) ScanUnit {
	return ScanUnit{Scope: "system", Name: name, Desc: desc, ExecStart: exec, Load: "loaded", Active: "inactive", FileState: "disabled", Fragment: "/etc/systemd/system/" + name}
}

// serverProc is a running frps recognised by its binary content, optionally under a system unit.
func serverProc(pid int, exe, unit string) ScanProcess {
	p := ScanProcess{PID: pid, User: "root", Exe: exe, Verified: "frps"}
	if unit != "" {
		p.UnitScope, p.Unit = "system", unit
	}
	return p
}

func listen(port, pid int, name string) ScanPort {
	return ScanPort{Port: port, PID: pid, Process: name}
}

type wantConflict struct {
	kind string
	hard bool
	has  string
}

func checkConflicts(t *testing.T, got []ScanConflict, want []wantConflict) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d conflicts, want %d: %+v", len(got), len(want), got)
	}
	for _, w := range want {
		found := false
		for _, c := range got {
			found = found || (c.Kind == w.kind && c.Hard == w.hard && strings.Contains(c.Message, w.has))
		}
		if !found {
			t.Errorf("no conflict of kind %s (hard=%v) mentioning %q in %+v", w.kind, w.hard, w.has, got)
		}
	}
}

func TestAssess(t *testing.T) {
	cases := []struct {
		name          string
		scan          func() *ServerScan
		req           func(*ServerRequest)
		known         *store.Node
		unprivileged  bool
		conflicts     []wantConflict
		inPlace       bool
		stale         []string
		summary       []string // lines must mention each of these
		absentSummary []string // lines must mention none of these
		check         func(*testing.T, *ServerScan)
	}{
		{
			name:          "nothing on the target",
			scan:          func() *ServerScan { return &ServerScan{} },
			summary:       []string{"未发现已有的 frps 服务端", "7000=空闲", "7500=空闲"},
			absentSummary: []string{"运行进程", "systemd 服务", "文件: "},
			check: func(t *testing.T, sc *ServerScan) {
				if sc.Existing || sc.InPlace {
					t.Errorf("an empty target reports existing=%v inPlace=%v", sc.Existing, sc.InPlace)
				}
			},
		},
		{
			name: "the service frpdeck deployed earlier is updated in place",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:     []ScanUnit{{Scope: "system", Name: "frps.service", Desc: oursDesc, Load: "loaded", Active: "active", FileState: "enabled", ExecStart: "/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml"}},
					Processes: []ScanProcess{serverProc(424, "/opt/frpdeck-frps/frps", "frps.service")},
					Ports:     []ScanPort{listen(7000, 424, "frps"), listen(7500, 424, "frps")},
					Files:     []ScanFile{{Kind: "bin", Path: "/opt/frpdeck-frps/frps", Verified: "frps"}, {Kind: "config", Path: "/opt/frpdeck-frps/frps.toml"}},
				}
			},
			inPlace: true,
			summary: []string{"本工具部署，将就地更新", "7000=frps (pid 424)"},
			check: func(t *testing.T, sc *ServerScan) {
				if !sc.Units[0].Ours || !sc.Units[0].Target || !sc.Processes[0].Target || len(sc.StaleFiles) != 0 {
					t.Errorf("in-place flags: unit %+v process %+v stale %v", sc.Units[0], sc.Processes[0], sc.StaleFiles)
				}
			},
		},
		{
			name: "frpdeck's installation under another service name",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:     []ScanUnit{{Scope: "system", Name: "frps.service", Desc: oursDesc, Load: "loaded", Active: "active", FileState: "enabled", ExecStart: "/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml"}},
					Processes: []ScanProcess{serverProc(424, "/opt/frpdeck-frps/frps", "frps.service")},
					Ports:     []ScanPort{listen(7000, 424, "frps")},
				}
			},
			req: func(r *ServerRequest) { r.ServiceName = "frps2" },
			// The old installation holds the port, and its process runs from the install dir.
			conflicts: []wantConflict{
				{kind: "port", has: "端口 7000 已被已有 frps 占用: frps (pid 424)"},
				{kind: "unit", has: "systemd 服务 frps.service 正占用本次部署的端口"},
				{kind: "process", has: "有 frps 进程正从安装目录 /opt/frpdeck-frps 运行: pid 424"},
			},
		},
		{
			name: "a foreign frps service of the same name, stopped",
			scan: func() *ServerScan {
				return &ServerScan{
					Units: []ScanUnit{{Scope: "system", Name: "frps.service", Desc: "FRP Server", Load: "loaded", Active: "inactive", FileState: "disabled", ExecStart: "/usr/local/bin/frps -c /etc/frps.toml"}},
					Files: []ScanFile{{Kind: "bin", Path: "/usr/local/bin/frps", Verified: "frps"}},
				}
			},
			conflicts: []wantConflict{{kind: "unit", has: "同名服务 frps.service 已存在且并非本工具部署，继续会覆盖它（/usr/local/bin/frps -c /etc/frps.toml）"}},
			summary:   []string{"systemd 服务: frps.service /usr/local/bin/frps -c /etc/frps.toml  [非本工具部署 · 已停止]"},
		},
		{
			name: "another frpdeck installation of the same name in another directory",
			scan: func() *ServerScan {
				return &ServerScan{Units: []ScanUnit{sysUnit("frps.service", oursDesc, "/opt/other/frps -c /opt/other/frps.toml")}}
			},
			conflicts: []wantConflict{{kind: "unit", has: "服务名 frps.service 已被本工具部署的另一套 frps 使用（/opt/other/frps -c /opt/other/frps.toml），继续会把它改为指向 /opt/frpdeck-frps"}},
		},
		{
			name: "a requested port is taken by another program",
			scan: func() *ServerScan {
				return &ServerScan{Ports: []ScanPort{listen(7000, 99, "java")}}
			},
			conflicts: []wantConflict{{kind: "port", hard: true, has: "端口 7000 已被其他程序占用: java (pid 99)"}},
			summary:   []string{"7000=java (pid 99)", "7500=空闲"},
		},
		{
			name: "a program called frps whose binary is not frps holds the port",
			scan: func() *ServerScan {
				return &ServerScan{
					Processes: []ScanProcess{{PID: 99, Exe: "/usr/local/bin/frps", Verified: "no"}},
					Ports:     []ScanPort{listen(7000, 99, "frps")},
				}
			},
			conflicts:     []wantConflict{{kind: "port", hard: true, has: "端口 7000 已被其他程序占用: frps (pid 99)"}},
			absentSummary: []string{"运行进程: "},
		},
		{
			name: "frps started outside systemd holds a requested port",
			scan: func() *ServerScan {
				return &ServerScan{
					Processes: []ScanProcess{serverProc(314, "/usr/local/bin/frps", "")},
					Ports:     []ScanPort{listen(7000, 314, "frps")},
				}
			},
			conflicts: []wantConflict{{kind: "port", has: "端口 7000 已被已有 frps 占用: frps (pid 314)"}},
			check: func(t *testing.T, sc *ServerScan) {
				if p := sc.takeoverPlan(testDeployReq()); len(p.PIDs) != 1 || p.PIDs[0] != 314 {
					t.Errorf("takeover plan processes = %v, want [314]", p.PIDs)
				}
			},
		},
		{
			name: "frps is running from the install dir, started by hand",
			scan: func() *ServerScan {
				return &ServerScan{Processes: []ScanProcess{serverProc(314, "/opt/frpdeck-frps/frps", "")}}
			},
			conflicts: []wantConflict{{kind: "process", has: "有 frps 进程正从安装目录 /opt/frpdeck-frps 运行: pid 314"}},
		},
		{
			name: "a requested port is in use but its owner is not visible",
			scan: func() *ServerScan {
				return &ServerScan{Ports: []ScanPort{listen(7500, 0, "")}}
			},
			conflicts: []wantConflict{{kind: "port", hard: true, has: "端口 7500 已被占用，但无法识别所属进程"}},
		},
		{
			name: "unprivileged probe: an unseen owner may be an frps",
			scan: func() *ServerScan {
				return &ServerScan{Ports: []ScanPort{listen(7500, 0, "")}}
			},
			unprivileged: true,
			conflicts:    []wantConflict{{kind: "port", has: "端口 7500 已被占用，但非 root 探查看不到是谁在用"}},
		},
		{
			name: "a container publishes a requested port",
			scan: func() *ServerScan {
				return &ServerScan{
					Containers: []ScanContainer{{Runtime: "docker", ID: "0123456789abcdef0123", Name: "frps", Image: "snowdreamtech/frps", State: "running", Restart: "always",
						Ports: map[string][]ScanPortMap{"7000/tcp": {{HostIP: "0.0.0.0", HostPort: "7000"}}}}},
					Ports: []ScanPort{listen(7000, 777, "docker-proxy")}, // the forwarder, not the server itself
				}
			},
			conflicts: []wantConflict{{kind: "port", has: "端口 7000 已被已有 frps 占用: docker 容器 frps 的端口映射"}},
			summary:   []string{"容器: docker frps (镜像 snowdreamtech/frps, 运行中)  [端口 7000→7000/tcp · restart=always]"},
		},
		{
			name: "a container publishes a requested port with no forwarder listening",
			scan: func() *ServerScan {
				return &ServerScan{
					Containers: []ScanContainer{{Runtime: "podman", ID: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", Name: "frps", Image: "snowdreamtech/frps", State: "running", Restart: "always",
						Ports: map[string][]ScanPortMap{"7000/tcp": {{HostPort: "7000"}}}}},
				}
			},
			conflicts: []wantConflict{{kind: "port", has: "端口 7000 已被已有 frps 占用: podman 容器 frps 的端口映射"}},
			summary:   []string{"7000=映射给了 podman 容器 frps"},
		},
		{
			name: "a stopped frps container that will not restart is not in the way",
			scan: func() *ServerScan {
				return &ServerScan{
					Containers: []ScanContainer{{Runtime: "docker", ID: "0123456789abcdef0123", Name: "frps", Image: "snowdreamtech/frps", State: "exited", Restart: "no",
						Ports: map[string][]ScanPortMap{"7000/tcp": {{HostPort: "7000"}}}}},
				}
			},
			check: func(t *testing.T, sc *ServerScan) {
				if !sc.Existing || len(sc.Conflicts) != 0 {
					t.Errorf("stopped container: existing=%v conflicts=%+v", sc.Existing, sc.Conflicts)
				}
			},
		},
		{
			name: "frps in a container whose image and name say nothing about frp",
			scan: func() *ServerScan {
				return &ServerScan{
					Containers: []ScanContainer{{Runtime: "docker", ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Name: "tunnel", Image: "registry.local/tunnel:1", State: "running", Restart: "unless-stopped"}},
					Processes:  []ScanProcess{{PID: 424, Exe: "/proc/424/root/usr/local/bin/tunnel-srv", Verified: "frps", Container: "docker:0123456789ab"}},
					Ports:      []ScanPort{listen(7000, 424, "tunnel-srv")},
				}
			},
			conflicts: []wantConflict{{kind: "port", has: "端口 7000 已被已有 frps 占用: frps (pid 424)"}},
			summary:   []string{"运行进程: frps pid 424", "容器 tunnel", "容器: docker tunnel (镜像 registry.local/tunnel:1, 运行中)"},
			check: func(t *testing.T, sc *ServerScan) {
				c := sc.Containers[0]
				if !c.FRPS || c.Ambiguous {
					t.Errorf("the container running frps was not recognised: %+v", c)
				}
				p := sc.takeoverPlan(testDeployReq())
				if len(p.Contain) != 1 || p.Contain[0][0] != "docker" || len(p.PIDs) != 0 {
					t.Errorf("takeover plan: containers %v processes %v, want the container and no pid", p.Contain, p.PIDs)
				}
			},
		},
		{
			name: "init scripts and cron entries that start frps",
			scan: func() *ServerScan {
				return &ServerScan{Boot: []ScanBoot{
					{Kind: "sysv", Target: "/etc/init.d/frps", State: "executable", Detail: "DAEMON=/usr/local/bin/frps"},
					{Kind: "cron", Target: "/etc/rc.local", State: "", Detail: "/usr/local/bin/frps -c /etc/frps.toml &"},
					{Kind: "openrc", Target: "frps", State: "default"},
					{Kind: "runit", Target: "/etc/service/frps"},
					{Kind: "supervisor", Target: "frps RUNNING pid 100, uptime 0:10"},
					{Kind: "supervisor-conf", Target: "/etc/supervisor/conf.d/frps.conf", Detail: "command=/usr/local/bin/frps"},
					{Kind: "sysv", Target: "/etc/init.d/ssh", State: "executable"}, // unrelated
				}}
			},
			conflicts: []wantConflict{
				{kind: "boot", has: "已有会启动 frps 的 SysV init 脚本: /etc/init.d/frps"},
				{kind: "boot", has: "已有会启动 frps 的 crontab / rc.local 项: /etc/rc.local"},
				{kind: "boot", has: "已有会启动 frps 的 OpenRC 服务: frps"},
				{kind: "boot", has: "已有会启动 frps 的 runit 服务: /etc/service/frps"},
				{kind: "boot", has: "已有会启动 frps 的 supervisord 托管项: frps RUNNING"},
				{kind: "boot", has: "已有会启动 frps 的 supervisord 托管项: /etc/supervisor/conf.d/frps.conf"},
			},
		},
		{
			name: "an frps that runs beside the new service is left alone",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:     []ScanUnit{{Scope: "system", Name: "frps2.service", Desc: "FRP Server 2", Load: "loaded", Active: "active", FileState: "enabled", ExecStart: "/opt/frp2/frps -c /opt/frp2/frps.toml", Config: "/opt/frp2/frps.toml", CfgPorts: []int{8000}}},
					Processes: []ScanProcess{serverProc(555, "/opt/frp2/frps", "frps2.service")},
					Ports:     []ScanPort{listen(8000, 555, "frps")},
					Files:     []ScanFile{{Kind: "bin", Path: "/opt/frp2/frps", Verified: "frps"}, {Kind: "dir", Path: "/opt/frp2"}},
				}
			},
			summary: []string{"systemd 服务: frps2.service /opt/frp2/frps -c /opt/frp2/frps.toml  [非本工具部署 · 运行中 · 开机自启]", "以上 frps2.service 与本次部署的服务名、端口、安装目录均不冲突，将保留不动"},
			check: func(t *testing.T, sc *ServerScan) {
				if !sc.Existing || sc.InPlace {
					t.Errorf("coexisting frps: existing=%v inPlace=%v", sc.Existing, sc.InPlace)
				}
				if p := sc.takeoverPlan(testDeployReq()); len(p.Stop)+len(p.Replace)+len(p.PIDs) != 0 || len(p.Retained) != 1 || !strings.Contains(p.Retained[0], "frps2.service") {
					t.Errorf("takeover plan touches the coexisting frps: %+v", p)
				}
			},
		},
		{
			name: "an frp client is no server",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:      []ScanUnit{{Scope: "system", Name: "frpc.service", Desc: "frp Client (frpc)", Load: "loaded", Active: "active", FileState: "enabled", ExecStart: "/usr/local/bin/frpc -c /etc/frpc/frpc.toml"}},
					Files:      []ScanFile{{Kind: "unitfile", Path: "/etc/systemd/system/frpc.service"}},
					Packages:   []ScanPackage{{Manager: "deb", Name: "frpc"}},
					Dashboards: []ScanDashboard{{Port: 7400, Code: 401, Auth: `Basic realm="Restricted"`}},
				}
			},
			summary: []string{"未发现已有的 frps 服务端", "已有 frps 面板"},
		},
		{
			name: "old frps files in the install dir are backed up, not a conflict",
			scan: func() *ServerScan {
				return &ServerScan{Files: []ScanFile{
					{Kind: "bin", Path: "/opt/frpdeck-frps/frps", Verified: "frps"},
					{Kind: "config", Path: "/opt/frpdeck-frps/frps.toml", Ports: []int{7000}},
					{Kind: "bin", Path: "/opt/frpdeck-frps/backup-20240101-000000/frps", Verified: "frps"},
					{Kind: "bin", Path: "/opt/frpdeck-frps/other", Verified: "no"},
					{Kind: "bin", Path: "/usr/local/bin/frps", Verified: "frps"},
				}}
			},
			stale:         []string{"/opt/frpdeck-frps/frps", "/opt/frpdeck-frps/frps.toml"},
			summary:       []string{"安装目录内已有 2 个旧的 frps 文件，部署前会先备份"},
			absentSummary: []string{"backup-20240101"},
		},
		{
			name: "an frps dashboard answers on the requested dashboard port with no listener seen",
			scan: func() *ServerScan {
				return &ServerScan{Dashboards: []ScanDashboard{{Port: 7500, Code: 401, Auth: `Basic realm="Restricted"`}}}
			},
			conflicts: []wantConflict{{kind: "dashboard", has: "目标机 7500 端口上已有 frps Dashboard 在响应，但未发现对应的监听进程"}},
			summary:   []string{"HTTP 指纹: 目标机 127.0.0.1:7500 → 已有 frps 面板"},
		},
		{
			name: "the dashboard is already reported through its listener",
			scan: func() *ServerScan {
				return &ServerScan{
					Dashboards: []ScanDashboard{{Port: 7500, Code: 200, Body: `{"total_proxies":0,"version":"0.61.1"}`}},
					Ports:      []ScanPort{listen(7500, 0, "")},
				}
			},
			unprivileged: true,
			conflicts:    []wantConflict{{kind: "port", has: "端口 7500 已被占用，但非 root 探查看不到是谁在用"}},
			summary:      []string{"已有 frps 面板（未设置密码！）"},
		},
		{
			name: "another program's HTTP response is no frps dashboard",
			scan: func() *ServerScan {
				return &ServerScan{Dashboards: []ScanDashboard{{Port: 7500, Code: 200, Body: `{"total_proxies":0}`}, {Port: 7500, Code: 302}}}
			},
		},
		{
			name: "the service name belongs to a program unrelated to frp",
			scan: func() *ServerScan {
				return &ServerScan{Namesake: &ScanUnit{Scope: "system", Name: "docker.service", Load: "loaded", Active: "active", FileState: "enabled", Desc: "Docker Application Container Engine", ExecStart: "/usr/bin/dockerd -H fd://"}}
			},
			req:       func(r *ServerRequest) { r.ServiceName = "docker" },
			conflicts: []wantConflict{{kind: "unit", has: "服务名 docker.service 已被占用: Docker Application Container Engine（不是 frps 服务端），继续部署会替换它"}},
			summary:   []string{"同名服务: systemd docker.service Docker Application Container Engine  [不是 frps 服务端 · 运行中]"},
		},
		{
			name: "a namesake without a description is named by its command",
			scan: func() *ServerScan {
				return &ServerScan{Namesake: &ScanUnit{Scope: "system", Name: "frps.service", Load: "loaded", ExecStart: "/usr/bin/tunnel -c /etc/tunnel.toml"}}
			},
			conflicts: []wantConflict{{kind: "unit", has: "服务名 frps.service 已被占用: /usr/bin/tunnel -c /etc/tunnel.toml（不是 frps 服务端）"}},
		},
		{
			name: "a namesake that is an frps server is reported as that, once",
			scan: func() *ServerScan {
				return &ServerScan{
					Namesake: &ScanUnit{Scope: "system", Name: "frps.service", Load: "not-found"},
					Units:    []ScanUnit{{Scope: "system", Name: "frps.service", Load: "not-found", Fragment: "/etc/systemd/system/frps.service", ExecStart: "ExecStart=/usr/local/bin/frps -c /etc/frps.toml"}},
				}
			},
			conflicts:     []wantConflict{{kind: "unit", has: "同名服务 frps.service 已存在且并非本工具部署，继续会覆盖它（/usr/local/bin/frps -c /etc/frps.toml）"}},
			absentSummary: []string{"不是 frps 服务端"},
		},
		{
			name: "a namesake of another name does not matter",
			scan: func() *ServerScan {
				return &ServerScan{Namesake: &ScanUnit{Scope: "system", Name: "docker.service", Desc: "Docker"}}
			},
			req: func(r *ServerRequest) { r.ServiceName = "frps2" },
			check: func(t *testing.T, sc *ServerScan) {
				if sc.Existing || len(sc.Conflicts) != 0 {
					t.Errorf("namesake of another name: existing=%v conflicts=%+v", sc.Existing, sc.Conflicts)
				}
			},
		},
		{
			name: "a service of another name runs frps on a requested port",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:     []ScanUnit{sysUnit("frps-old.service", "FRP Server (old)", "/opt/old/frps -c /opt/old/frps.toml")},
					Processes: []ScanProcess{serverProc(91, "/opt/old/frps", "frps-old.service")},
					Ports:     []ScanPort{listen(7000, 91, "frps")},
				}
			},
			conflicts: []wantConflict{
				{kind: "port", has: "端口 7000 已被已有 frps 占用: frps (pid 91)"},
				{kind: "unit", has: "systemd 服务 frps-old.service 正占用本次部署的端口（/opt/old/frps -c /opt/old/frps.toml）"},
			},
		},
		{
			name: "a stopped service of another name is configured for a requested port",
			scan: func() *ServerScan {
				return &ServerScan{Units: []ScanUnit{{Scope: "system", Name: "frps-old.service", Desc: "FRP Server (old)", Load: "loaded", ExecStart: "/opt/old/frps -c /opt/old/frps.toml", Config: "/opt/old/frps.toml", CfgPorts: []int{7500}}}}
			},
			conflicts: []wantConflict{{kind: "unit", has: "systemd 服务 frps-old.service 的配置使用了本次部署的端口"}},
		},
		{
			name: "a service keeps its frps inside the install dir",
			scan: func() *ServerScan {
				return &ServerScan{Units: []ScanUnit{sysUnit("tunnel.service", "My tunnel", "/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml")}}
			},
			conflicts: []wantConflict{{kind: "unit", has: "systemd 服务 tunnel.service 的程序或配置位于安装目录 /opt/frpdeck-frps 内，继续会覆盖它"}},
		},
		{
			name: "a service named after frp whose process is something else",
			scan: func() *ServerScan {
				return &ServerScan{
					Units:     []ScanUnit{sysUnit("frp-tunnel.service", "My tunnel", "/opt/tunnel/tunneld -c /etc/tunnel.toml")},
					Processes: []ScanProcess{{PID: 91, Exe: "/opt/tunnel/tunneld", Verified: "no", UnitScope: "system", Unit: "frp-tunnel.service"}},
				}
			},
			check: func(t *testing.T, sc *ServerScan) {
				if sc.Existing || len(sc.Conflicts) != 0 {
					t.Errorf("an frp-named service that is no server: existing=%v conflicts=%+v", sc.Existing, sc.Conflicts)
				}
			},
		},
		{
			name: "a service named after frp with nothing visible is reported as a suspected server",
			scan: func() *ServerScan {
				return &ServerScan{Units: []ScanUnit{sysUnit("frp-tunnel.service", "My tunnel", "/opt/tunnel/tunneld -c /etc/tunnel.toml")}}
			},
			summary: []string{"systemd 服务: frp-tunnel.service", "名称含 frp，未发现服务端特征"},
		},
		{
			name: "the host is already a node of this manager",
			scan: func() *ServerScan {
				return &ServerScan{Files: []ScanFile{{Kind: "bin", Path: "/usr/local/bin/frps", Verified: "frps"}}}
			},
			known:   &store.Node{Name: "prod", Host: "10.0.0.5", ServiceName: "frps"},
			summary: []string{"管理器中已有目标机的节点: prod（服务 frps）"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := testDeployReq()
			if tc.req != nil {
				tc.req(&req)
			}
			sc := tc.scan()
			if !tc.unprivileged {
				sc.Privileged = true
			}
			sc.Assess(req, tc.known)
			if len(tc.conflicts) == 0 && len(sc.Conflicts) != 0 {
				t.Fatalf("unexpected conflicts: %+v", sc.Conflicts)
			}
			checkConflicts(t, sc.Conflicts, tc.conflicts)
			if sc.InPlace != tc.inPlace {
				t.Errorf("inPlace = %v, want %v", sc.InPlace, tc.inPlace)
			}
			if strings.Join(sc.StaleFiles, ",") != strings.Join(tc.stale, ",") {
				t.Errorf("stale files = %v, want %v", sc.StaleFiles, tc.stale)
			}
			text := strings.Join(sc.Summary, "\n")
			for _, s := range tc.summary {
				if !strings.Contains(text, s) {
					t.Errorf("summary lacks %q:\n%s", s, text)
				}
			}
			for _, s := range tc.absentSummary {
				if strings.Contains(text, s) {
					t.Errorf("summary should not mention %q:\n%s", s, text)
				}
			}
			if tc.check != nil {
				tc.check(t, sc)
			}
			// The scan travels to the UI as JSON under these names.
			b, err := json.Marshal(sc)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{`"conflicts":`, `"summary":`, `"existing":`, `"inPlace":`, `"processes":`, `"units":`} {
				if !strings.Contains(string(b), key) {
					t.Errorf("scan JSON lacks %s", key)
				}
			}
		})
	}
}

func TestServerExistsErrorMessages(t *testing.T) {
	soft := &ServerScan{Conflicts: []ScanConflict{
		{Kind: "port", Hard: true, Message: "端口 7000 已被其他程序占用: java (pid 99)"},
		{Kind: "unit", Message: "同名服务 frps.service 已存在且并非本工具部署，继续会覆盖它"},
	}}
	err := error(&ServerExistsError{Scan: soft})
	if !errors.Is(err, ErrServerExists) {
		t.Errorf("ServerExistsError does not wrap ErrServerExists")
	}
	for _, want := range []string{"未对目标机做任何修改", "java (pid 99)", "不能用 --force 覆盖", "server login", "加 --force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%s", want, err)
		}
	}
	// A request that already asked for a takeover is not told to ask again.
	forced := &ServerExistsError{Scan: soft, Force: true}
	if strings.Contains(forced.Error(), "加 --force") {
		t.Errorf("a forced deploy is told to add --force:\n%s", forced)
	}
	onlyHard := &ServerExistsError{Scan: &ServerScan{Conflicts: soft.Conflicts[:1]}}
	if strings.Contains(onlyHard.Error(), "加 --force") {
		t.Errorf("--force is suggested for a conflict it cannot resolve:\n%s", onlyHard)
	}
}

// ---- reading systemd ExecStart values ----

func TestExecCommand(t *testing.T) {
	cases := []struct {
		in   string
		bin  string
		args []string
		cfg  string
	}{
		{in: "{ path=/usr/local/bin/frps ; argv[]=/usr/local/bin/frps -c /etc/frps/frps.toml ; ignore_errors=no ; }", bin: "/usr/local/bin/frps", args: []string{"-c", "/etc/frps/frps.toml"}, cfg: "/etc/frps/frps.toml"},
		{in: "ExecStart=/usr/bin/frps verify -c /x/frps.toml", bin: "/usr/bin/frps", args: []string{"verify", "-c", "/x/frps.toml"}, cfg: "/x/frps.toml"},
		{in: "ExecStart=-@/usr/local/bin/frps --config /etc/frps.ini", bin: "/usr/local/bin/frps", args: []string{"--config", "/etc/frps.ini"}, cfg: "/etc/frps.ini"},
		// Wrappers come off: what matters is the program the unit really starts.
		{in: `ExecStart=/bin/sh -c "exec /opt/frp/frps --config=/opt/frp/conf.ini"`, bin: "/opt/frp/frps", args: []string{"--config=/opt/frp/conf.ini"}, cfg: "/opt/frp/conf.ini"},
		{in: "ExecStart=/bin/sh -lc '/usr/bin/sudo -u frp env FRP_HOME=/opt/frp /opt/frp/frps -c /opt/frp/frps.toml'", bin: "/opt/frp/frps", args: []string{"-c", "/opt/frp/frps.toml"}, cfg: "/opt/frp/frps.toml"},
		{in: "{ path=/usr/bin/sudo ; argv[]=/usr/bin/sudo -u frp /usr/local/bin/frps -c /etc/frps.toml ; }", bin: "/usr/local/bin/frps", args: []string{"-c", "/etc/frps.toml"}, cfg: "/etc/frps.toml"},
		{in: "ExecStart=/usr/bin/env -i LANG=C /usr/local/bin/frps --config=/etc/frps.ini", bin: "/usr/local/bin/frps", args: []string{"--config=/etc/frps.ini"}, cfg: "/etc/frps.ini"},
		{in: "ExecStart=exec /usr/local/bin/frps -c /etc/frps.ini", bin: "/usr/local/bin/frps", args: []string{"-c", "/etc/frps.ini"}, cfg: "/etc/frps.ini"},
		{in: "ExecStart=/bin/sh -c '/opt/tunnel/watchdog frps'", bin: "/opt/tunnel/watchdog", args: []string{"frps"}},
		{in: `ExecStart=/opt/tunnel/frps-watchdog`, bin: "/opt/tunnel/frps-watchdog"},
		{in: "{ path=/usr/bin/frps ; argv[]= ; }", bin: "/usr/bin/frps"},
		{in: "  ", bin: ""},
	}
	for _, c := range cases {
		bin, args := execCommand(c.in)
		if bin != c.bin || strings.Join(args, " ") != strings.Join(c.args, " ") || configArg(args) != c.cfg {
			t.Errorf("execCommand(%q) = %q %v config %q, want %q %v config %q", c.in, bin, args, configArg(args), c.bin, c.args, c.cfg)
		}
	}
	for _, s := range []string{"frps", "frps.service"} {
		if !sameUnit(s, "frps.service") {
			t.Errorf("%s is not the same unit as frps.service", s)
		}
	}
	// Another suffix, another case or a client is another unit.
	for _, s := range []string{"frps.socket", "frp.service", "FRPS.service", "frpc.service"} {
		if sameUnit(s, "frps.service") {
			t.Errorf("%s is not the same unit as frps.service", s)
		}
	}
}

// ---- forced takeover ----

// crowdedScan is a target with an frps behind every corner: the name being reused, an
// older service on a requested port, a user unit, a hand-started process, containers,
// a cron entry, an unrelated service whose name the deploy might take, and one frps
// that runs beside the new service.
func crowdedScan() *ServerScan {
	unit := func(name, desc, exec, cfg string) ScanUnit {
		u := sysUnit(name, desc, exec)
		u.Config = cfg
		return u
	}
	return &ServerScan{
		Privileged: true,
		Units: []ScanUnit{
			unit("frps.service", "FRP Server", "/usr/local/bin/frps -c /etc/frps.toml", "/etc/frps.toml"),
			unit("frps-old.service", "FRP Server (old)", "/opt/old/frps -c /opt/old/frps.toml", "/opt/old/frps.toml"),
			unit("frps2.service", "FRP Server 2", "/opt/frp2/frps -c /opt/frp2/frps.toml", "/opt/frp2/frps.toml"),
			{Scope: "user", Name: "frps.service", Owner: "alice", Desc: "FRP Server", Load: "loaded", Active: "active", ExecStart: "/home/alice/bin/frps", Fragment: "/home/alice/.config/systemd/user/frps.service"},
		},
		Processes: []ScanProcess{
			{PID: 11, Exe: "/opt/old/frps", Verified: "frps", UnitScope: "system", Unit: "frps-old.service"},
			{PID: 12, Exe: "/home/alice/bin/frps", Verified: "frps", UnitScope: "user", Unit: "frps.service"},
			{PID: 13, Exe: "/usr/local/bin/frps", Verified: "frps"},
			{PID: 14, Exe: "/usr/local/bin/frps", Verified: "frps"},
			{PID: 15, Exe: "/opt/frp2/frps", Verified: "frps", UnitScope: "system", Unit: "frps2.service"},
			{PID: 16, Exe: "/proc/16/root/frps", Verified: "frps", Container: "docker:0123456789abcdef0123"},
			{PID: 17, Exe: "/proc/17/root/frps", Verified: "frps", Container: "podman:abcdef0123456789abcd"},
		},
		Ports: []ScanPort{listen(7000, 11, "frps"), listen(7000, 12, "frps"), listen(7500, 13, "frps"), listen(7500, 17, "frps"), listen(8000, 15, "frps")},
		Containers: []ScanContainer{
			{Runtime: "docker", ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Name: "frps", Image: "snowdreamtech/frps", State: "running", Restart: "always",
				Ports: map[string][]ScanPortMap{"7500/tcp": {{HostPort: "7500"}}}},
			{Runtime: "docker", ID: "fedcba9876543210fedcba98", Name: "web", Image: "nginx", State: "running", Restart: "always"},
		},
		Boot: []ScanBoot{
			{Kind: "cron", Target: "/etc/rc.local", Detail: "/usr/local/bin/frps &"},
			{Kind: "rc", Target: "/etc/rc2.d/S80frps; rm -rf /", Enabled: true}, // no path: must never reach the target
		},
		Files:    []ScanFile{{Kind: "bin", Path: "/opt/frpdeck-frps/frps", Verified: "frps"}},
		Namesake: &ScanUnit{Scope: "system", Name: "docker.service", Desc: "Docker", Fragment: "/usr/lib/systemd/system/docker.service"},
	}
}

func hasString(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// logHas reports whether one of the deploy log lines contains part.
func logHas(lines []string, part string) bool {
	for _, l := range lines {
		if strings.Contains(l, part) {
			return true
		}
	}
	return false
}

func hasInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func TestTakeoverPlan(t *testing.T) {
	req := testDeployReq()
	sc := crowdedScan()
	sc.Assess(req, nil)
	if len(sc.Conflicts) == 0 || sc.HasHardConflicts() {
		t.Fatalf("the crowded target should have soft conflicts only: %+v", sc.Conflicts)
	}
	plan := sc.takeoverPlan(req)

	if len(plan.Stop) != 1 || plan.Stop[0] != "frps-old.service" {
		t.Errorf("units to stop = %v, want [frps-old.service]", plan.Stop)
	}
	if len(plan.Replace) != 1 || plan.Replace[0] != "frps.service" {
		t.Errorf("units whose name is reused = %v, want [frps.service]", plan.Replace)
	}
	if len(plan.UserUnits) != 1 || plan.UserUnits[0].Owner != "alice" {
		t.Errorf("user units = %+v, want alice's frps.service", plan.UserUnits)
	}
	wantContain := [][2]string{
		{"docker", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}, // publishes the dashboard port
		{"podman", "abcdef0123456789abcd"},                                             // known from a process cgroup only
	}
	if len(plan.Contain) != len(wantContain) {
		t.Fatalf("containers = %v, want %v", plan.Contain, wantContain)
	}
	for _, w := range wantContain {
		found := false
		for _, c := range plan.Contain {
			found = found || c == w
		}
		if !found {
			t.Errorf("container %v not in the plan %v", w, plan.Contain)
		}
	}
	// 11 goes with its unit and 16 with its container; 15 coexists and 14 is on other
	// ports. What is signalled by pid: the user unit's process and the hand-started frps
	// on the dashboard port.
	if len(plan.PIDs) != 2 || !hasInt(plan.PIDs, 12) || !hasInt(plan.PIDs, 13) {
		t.Errorf("processes = %v, want [12 13]", plan.PIDs)
	}
	if len(plan.Boot) != 2 || plan.Boot[0].Target != "/etc/rc.local" {
		t.Errorf("boot entries = %+v", plan.Boot)
	}
	for _, f := range []string{
		"/etc/systemd/system/frps.service", "/etc/frps.toml", // the unit whose name is reused
		"/etc/systemd/system/frps-old.service", "/opt/old/frps.toml",
		"/home/alice/.config/systemd/user/frps.service",
		"/etc/rc.local",
		"/opt/frpdeck-frps/frps", "/opt/frpdeck-frps/frps.toml", // the install dir, and the old binary in it
	} {
		if !hasString(plan.Backup, f) {
			t.Errorf("%s is not backed up: %v", f, plan.Backup)
		}
	}
	for _, f := range plan.Backup {
		if !safeRemotePath(f) {
			t.Errorf("backup path %q cannot go into a remote script", f)
		}
	}
	if hasString(plan.Backup, "/etc/frp2/frps.toml") {
		t.Errorf("the coexisting frps is backed up as if it were replaced")
	}
	if len(plan.Retained) != 1 || !strings.Contains(plan.Retained[0], "frps2.service") {
		t.Errorf("retained = %v, want frps2.service", plan.Retained)
	}

	// A service name taken by an unrelated program is replaced by the new unit too.
	other := req
	other.ServiceName = "docker"
	if plan = sc.takeoverPlan(other); !hasString(plan.Replace, "docker.service") || !hasString(plan.Backup, "/usr/lib/systemd/system/docker.service") {
		t.Errorf("namesake not in the plan: replace %v backup %v", plan.Replace, plan.Backup)
	}
}

// The probe script reads a process's container and systemd unit from its cgroup.
// The container the whole system runs in (a system container, a pod) is that
// system itself: what runs there is a local process under a local unit.
func TestScanScriptReadsProcessCgroups(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	head, _, ok := strings.Cut(scanScript, "check_pid() {")
	if !ok {
		t.Fatal("check_pid() not found in the probe script")
	}
	id := "15295b190293a234f23b484ccd3d5d173331ff8f6c323bda5dfe9d8047fbc4be"
	refs := func(self, proc string) (ctr, unit string) {
		t.Helper()
		script := head + "\nSELF_CTR=$(ctr_of \"$1\")\nprintf 'REFS%s\\n' \"$(proc_refs \"$2\")\"\n"
		out, err := exec.Command(bash, "-c", script, "_", self, proc).Output()
		if err != nil {
			t.Fatalf("script helpers failed: %v", err)
		}
		for _, l := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(l, "REFS"); ok {
				ctr, unit, _ = strings.Cut(v, us)
				return ctr, unit
			}
		}
		t.Fatalf("no REFS line in %q", out)
		return "", ""
	}
	scope := "0::/system.slice/docker-" + id + ".scope"
	for _, c := range []struct {
		name, self, proc, ctr, unit string
	}{
		{"plain host service", "0::/init.scope", "0::/system.slice/frps.service", "", "system:frps.service"},
		{"user unit", "0::/init.scope", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/frps.service", "", "user:frps.service"},
		{"container on this host", "0::/init.scope", scope, "docker:" + id, ""},
		{"system container, service of its own systemd", scope + "/init.scope", scope + "/system.slice/legacy-relay.service", "", "system:legacy-relay.service"},
		{"system container, bare process", scope + "/init.scope", scope, "", ""},
		{
			// cgroup v1: one line per hierarchy, joined with spaces by the script
			"system container, cgroup v1",
			"12:pids:/docker/" + id + " 11:memory:/docker/" + id,
			"12:pids:/docker/" + id + "/system.slice/relay.service 11:memory:/docker/" + id + "/system.slice/relay.service",
			"", "system:relay.service",
		},
		{"session of a login, no unit", "0::/init.scope", "0::/user.slice/user-1000.slice/session-3.scope", "", ""},
	} {
		ctr, unit := refs(c.self, c.proc)
		if ctr != c.ctr || unit != c.unit {
			t.Errorf("%s: container %q unit %q, want %q %q", c.name, ctr, unit, c.ctr, c.unit)
		}
	}
}

// A hand-installed frps whose names say nothing of frp: binary, config and service
// were all renamed. Only the process cgroup ties the service to the server, so the
// unit record carries the unit's main pid: that is what tells the service running
// frps from a unit that merely hosts it (cron, a login) and must not be stopped.
func TestUnitTiedToFrpsOnlyByItsProcess(t *testing.T) {
	req := testDeployReq()
	relayOut := cannedScan(
		rec("proc", "9220", "root", "0", "/opt/legacy-relay/relay", "/opt/legacy-relay/relay -c /opt/legacy-relay/relay.toml", "frps", "", "system:legacy-relay.service", "content"),
		rec("listen", "7000", "9220", "relay", "*:7000"),
		rec("listen", "7500", "9220", "relay", "*:7500"),
		rec("unit", "system", "legacy-relay.service", "loaded", "active", "enabled", "/etc/systemd/system/legacy-relay.service",
			"/opt/legacy-relay/relay -c /opt/legacy-relay/relay.toml", "Legacy relay service", "-", "/opt/legacy-relay/relay.toml|bindPort=7000,webServer.port=7500,", "9220"),
	)
	sc, err := parseScanOutput(relayOut)
	if err != nil {
		t.Fatal(err)
	}
	sc.Privileged = true
	sc.Assess(req, nil)
	if len(sc.Units) != 1 || !sc.Units[0].FRPS || sc.Units[0].Ambiguous || !sc.Units[0].Live || !sc.Units[0].AutoStart || sc.Units[0].MainPID != 9220 {
		t.Fatalf("unit = %+v, want the renamed service recognised as a running frps unit", sc.Units)
	}
	checkConflicts(t, sc.Conflicts, []wantConflict{
		{"port", false, "端口 7000 已被已有 frps 占用: frps (pid 9220)"},
		{"port", false, "端口 7500 已被已有 frps 占用: frps (pid 9220)"},
		{"unit", false, "systemd 服务 legacy-relay.service 正占用本次部署的端口（/opt/legacy-relay/relay"},
	})
	for _, want := range []string{
		"systemd 服务: legacy-relay.service /opt/legacy-relay/relay -c /opt/legacy-relay/relay.toml",
		"非本工具部署 · 运行中 · 开机自启",
	} {
		if !logHas(sc.Summary, want) {
			t.Errorf("summary lacks %q: %q", want, sc.Summary)
		}
	}
	plan := sc.takeoverPlan(req)
	if len(plan.PIDs) != 0 || len(plan.Stop) != 1 || plan.Stop[0] != "legacy-relay.service" {
		t.Errorf("plan: stop %v pids %v, want the service stopped as a unit", plan.Stop, plan.PIDs)
	}
	for _, f := range []string{"/etc/systemd/system/legacy-relay.service", "/opt/legacy-relay/relay.toml"} {
		if !hasString(plan.Backup, f) {
			t.Errorf("%s is not backed up: %v", f, plan.Backup)
		}
	}

	// An frps started under a unit of its own is disabled with that unit.
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: relayOut, tkOut: "TK 已备份: /etc/systemd/system/legacy-relay.service\nTK 已停止服务: legacy-relay.service\nTK 已取消开机自启: legacy-relay.service\n"}
	dreq := e2eRequest(st, dashPort)
	dreq.Force = true
	lg := &deployLogger{}
	res, err := deployConnected(context.Background(), st, fr, dreq, lg)
	if err != nil || res == nil || !res.Forced {
		t.Fatalf("forced takeover of the renamed service: res=%+v err=%v", res, err)
	}
	for _, want := range []string{"已停止服务: legacy-relay.service", "接管完成，端口"} {
		if !logHas(lg.logs, want) {
			t.Errorf("log lacks %q: %q", want, lg.logs)
		}
	}

	// The same frps started by cron: cron's unit is not a server unit and stays.
	sc, err = parseScanOutput(cannedScan(
		rec("proc", "77", "root", "0", "/opt/legacy-relay/relay", "/opt/legacy-relay/relay -c /opt/legacy-relay/relay.toml", "frps", "", "system:cron.service", "port:7000"),
		rec("listen", "7000", "77", "relay", "*:7000"),
		rec("unit", "system", "cron.service", "loaded", "active", "enabled", "/lib/systemd/system/cron.service", "/usr/sbin/cron -f", "Regular background program processing daemon", "-", "", "300"),
	))
	if err != nil {
		t.Fatal(err)
	}
	sc.Privileged = true
	sc.Assess(req, nil)
	if len(sc.Units) != 1 || sc.Units[0].FRPS {
		t.Errorf("cron.service taken for an frps unit: %+v", sc.Units)
	}
	plan = sc.takeoverPlan(req)
	if len(plan.Stop) != 0 || hasString(plan.Backup, "/lib/systemd/system/cron.service") || !slices.Equal(plan.PIDs, []int{77}) {
		t.Errorf("plan for an frps under cron: stop %v pids %v backup %v", plan.Stop, plan.PIDs, plan.Backup)
	}

	// A user unit of another name, owned by the user who runs the frps.
	sc, err = parseScanOutput(cannedScan(
		rec("proc", "88", "alice", "1000", "/home/alice/bin/relay", "/home/alice/bin/relay -c /home/alice/relay.toml", "frps", "", "user:relay.service", "port:7000"),
		rec("listen", "7000", "88", "relay", "*:7000"),
		rec("unit", "user", "relay.service", "loaded", "active", "enabled", "/home/alice/.config/systemd/user/relay.service", "/home/alice/bin/relay -c /home/alice/relay.toml", "relay", "alice", "/home/alice/relay.toml|bindPort=7000,", "88"),
	))
	if err != nil {
		t.Fatal(err)
	}
	sc.Privileged = true
	sc.Assess(req, nil)
	if len(sc.Units) != 1 || !sc.Units[0].FRPS || sc.Units[0].Owner != "alice" {
		t.Fatalf("user unit = %+v", sc.Units)
	}
	checkConflicts(t, sc.Conflicts, []wantConflict{
		{"port", false, "端口 7000 已被已有 frps 占用: frps (pid 88)"},
		{"unit", false, "systemd 用户级(alice) 服务 relay.service 正占用本次部署的端口"},
	})
	if want := "systemd 服务: 用户级(alice) relay.service /home/alice/bin/relay -c /home/alice/relay.toml"; !logHas(sc.Summary, want) {
		t.Errorf("summary lacks %q: %q", want, sc.Summary)
	}
	plan = sc.takeoverPlan(req)
	if len(plan.UserUnits) != 1 || plan.UserUnits[0].Owner != "alice" || plan.UserUnits[0].Name != "relay.service" || len(plan.Stop) != 0 {
		t.Errorf("plan: user units %+v stop %v", plan.UserUnits, plan.Stop)
	}

	// systemd has no answer for the unit (no main pid) and nothing else says frp: not a server unit.
	sc, err = parseScanOutput(cannedScan(
		rec("proc", "99", "root", "0", "/opt/legacy-relay/relay", "/opt/legacy-relay/relay -c /opt/legacy-relay/relay.toml", "frps", "", "system:relay.service", "port:7000"),
		rec("listen", "7000", "99", "relay", "*:7000"),
		rec("unit", "system", "relay.service", "", "", "", "", "", "", "-", "", "0"),
	))
	if err != nil {
		t.Fatal(err)
	}
	sc.Privileged = true
	sc.Assess(req, nil)
	if len(sc.Units) != 1 || sc.Units[0].FRPS {
		t.Errorf("a unit systemd says nothing about was taken for a server unit: %+v", sc.Units)
	}
	if plan = sc.takeoverPlan(req); !slices.Equal(plan.PIDs, []int{99}) || len(plan.Stop) != 0 {
		t.Errorf("plan: stop %v pids %v, want only the process signalled", plan.Stop, plan.PIDs)
	}
}

func TestTakeoverScriptIsSound(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	req := testDeployReq()
	sc := crowdedScan()
	sc.Assess(req, nil)
	plan := sc.takeoverPlan(req)
	plan.Boot = append(plan.Boot,
		ScanBoot{Kind: "sysv", Target: "/etc/init.d/frp-server", State: "executable", Detail: "DAEMON=/opt/frp/frps"},
		ScanBoot{Kind: "openrc", Target: "frps", State: "default"},
		ScanBoot{Kind: "runit", Target: "/etc/service/frps"},
		ScanBoot{Kind: "supervisor", Target: "frps RUNNING pid 100"},
		ScanBoot{Kind: "supervisor-conf", Target: "/etc/supervisor/conf.d/frps.conf", Detail: "command=/usr/local/bin/frps"},
		ScanBoot{Kind: "cron", Target: "/etc/crontab", Detail: "@reboot root /usr/local/bin/frps"},
	)
	script := buildTakeoverScript("/opt/frpdeck-frps/backup-20261215-101010", plan, []string{"systemd 服务: frps.service", `ports | and "quotes"`})
	if out, err := exec.Command(bash, "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("takeover script does not parse: %v\n%s", err, out)
	}
	// Everything that is replaced is copied away before anything is stopped.
	backup, stop := strings.Index(script, "cp -a"), strings.Index(script, `systemctl stop "$u"`)
	if backup < 0 || stop < 0 || backup > stop || !strings.HasSuffix(script, "exit 0\n") {
		t.Errorf("the script does not back up first and stop after:\n%s", script)
	}
	for _, want := range []string{
		`BK='/opt/frpdeck-frps/backup-20261215-101010'`,
		`for f in '/etc/systemd/system/frps.service' '/etc/frps.toml'`,               // the unit whose name is reused
		`'/etc/rc.local' '/opt/frpdeck-frps/frps' '/opt/frpdeck-frps/frps.toml'; do`, // cron file and the install dir
		`printf '%s\n' 'systemd 服务: frps.service' 'ports | and "quotes"' > "$BK/scan.txt"`,
		`for u in 'frps-old.service' 'frps.service'; do`,
		`systemctl stop "$u"`,
		`for u in 'frps-old.service'; do systemctl disable "$u"`, // disabled, but the reused name only stopped
		`for spec in 'docker:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' 'podman:abcdef0123456789abcd'; do`,
		`"$rt" stop -t 10 "$id"`, `update --restart=no "$id"`,
		`for spec in 'alice|frps.service'; do`,
		`systemctl --user disable --now "$u"`,
		`PIDS="12 13"`,
		`isfrps "$pid" && kill "$pid"`, `kill -9 "$pid"`,
		`for l in '/etc/service/frps'; do rm -f "$l"`, // runit: the link into the runlevel
		`rc-update del "$svc" "$lvl"`,
		`supervisorctl stop "$n"`,
		`for f in '/etc/init.d/frp-server' '/etc/supervisor/conf.d/frps.conf'; do mv "$f" "$f.frpdeck-disabled"`,
		`for f in '/etc/rc.local' '/etc/crontab'; do sed -i`,
		`say() { printf 'TK %s\n' "$1"; }`, // every line the target prints for frpdeck is marked
	} {
		if !strings.Contains(script, want) {
			t.Errorf("takeover script lacks %s:\n%s", want, script)
		}
	}
	for _, bad := range []string{"rm -rf", "/etc/rc2.d", "/opt/frp2/", "frps2.service"} {
		if strings.Contains(script, bad) {
			t.Errorf("takeover script contains %q: it touches what does not conflict\n%s", bad, script)
		}
	}
}

func TestUnderDir(t *testing.T) {
	if underDir("/opt/frpdeck-frps2/x", "/opt/frpdeck-frps") || !underDir("/opt/frpdeck-frps", "/opt/frpdeck-frps/") || !underDir("/opt/frpdeck-frps//frps", "/opt/frpdeck-frps") || underDir("", "/x") || underDir("/x", "") {
		t.Errorf("directory comparison is off")
	}
}

func TestPlainRemotePath(t *testing.T) {
	for _, ok := range []string{"/etc/rc2.d/S80frps", "/etc/cron.d/frps-server", "/var/lib/frpdeck/backup-1/etc/systemd/system/frps.service"} {
		if !plainRemotePath(ok) {
			t.Errorf("%q is a plain path", ok)
		}
	}
	// A path read from the target that carries shell syntax is never removed, renamed or edited.
	for _, bad := range []string{"/etc/rc2.d/S80frps; rm -rf /", "/etc/rc2.d/$(id)", "/etc/rc2.d/a|b", "etc/relative", "/x\ny", "/a'b", "/a`b`", "/a\\b"} {
		if plainRemotePath(bad) {
			t.Errorf("%q passed as a plain path", bad)
		}
	}
}

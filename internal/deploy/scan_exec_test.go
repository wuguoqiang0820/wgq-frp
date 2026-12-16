package deploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"frpdeck/internal/frp"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// ---- helpers that run things for real ----

// startFakeFrps runs a process whose executable carries the frps build signature: a
// copy of sleep, padded past the probe's size filter, with the signature appended.
// It stands in for a renamed frps started from an odd directory. The copy keeps
// the name "sleep": on some systems the coreutils tools are one multicall binary
// that picks what to do from argv[0], and exits under any other name.
func startFakeFrps(t *testing.T) int {
	t.Helper()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	src, err := os.ReadFile(sleep)
	if err != nil || !bytes.HasPrefix(src, []byte("\x7fELF")) {
		t.Skip("sleep is not an ELF binary here")
	}
	img := append(append([]byte{}, src...), frpsSig...)
	img = append(img, make([]byte, 3<<20)...)
	dir := filepath.Join(t.TempDir(), "odd-place")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "sleep")
	if err := os.WriteFile(exe, img, 0o755); err != nil {
		t.Fatal(err)
	}
	return startProcess(t, exe)
}

// startProcess runs exe until the test ends and returns its pid.
func startProcess(t *testing.T, exe string) int {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	cmd := exec.Command(exe, "600")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot run %s: %v", exe, err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// processAlive reports whether pid still runs. A process the test never waits for
// stays a zombie after it dies, and a zombie answers a signal probe.
func processAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	if err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	return err != nil || !regexp.MustCompile(`(?m)^State:\s+Z`).Match(st)
}

// freePort reserves a loopback port for the test; without hold it is released at
// once, so nothing listens on it.
func freePort(t *testing.T, hold bool) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if hold {
		t.Cleanup(func() { l.Close() })
	} else {
		l.Close()
	}
	return port
}

func tkLines(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if text, ok := strings.CutPrefix(strings.TrimSuffix(l, "\r"), "TK "); ok {
			lines = append(lines, text)
		}
	}
	return lines
}

// ---- the takeover script, executed ----

func TestTakeoverScriptStopsOnlyFrps(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	frps := startFakeFrps(t)
	sleep, _ := exec.LookPath("sleep")
	bystander := startProcess(t, sleep)
	dir := t.TempDir()
	oldCfg := filepath.Join(dir, "opt", "old-frps", "frps.toml")
	if err := os.MkdirAll(filepath.Dir(oldCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldCfg, []byte("bindPort = 7000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan := &takeoverPlan{
		PIDs:   []int{frps, bystander, 5000000}, // an frps, a program that is not one, a pid that cannot exist
		Backup: []string{oldCfg, filepath.Join(dir, "gone")},
	}
	script := buildTakeoverScript(filepath.Join(dir, "backup"), plan, []string{"运行进程: frps pid 5", "systemd 服务: old"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bash, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("takeover script: %v\n%s", err, out)
	}
	text := strings.Join(tkLines(string(out)), "\n")
	for _, want := range []string{
		"已备份: " + oldCfg,
		"已结束进程: pid " + strconv.Itoa(frps),
		"跳过 pid " + strconv.Itoa(bystander) + ": 已退出或无法确认是 frps",
		"跳过 pid 5000000: 已退出或无法确认是 frps",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("takeover did not report %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"gone", "强制结束"} {
		if strings.Contains(text, bad) {
			t.Errorf("takeover reported %q:\n%s", bad, out)
		}
	}
	// The backup keeps absolute paths, and the probe's findings travel with it.
	if b, err := os.ReadFile(filepath.Join(dir, "backup", oldCfg)); err != nil || string(b) != "bindPort = 7000\n" {
		t.Errorf("backup of the old config = %q, %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "backup", "scan.txt")); err != nil || string(b) != "运行进程: frps pid 5\nsystemd 服务: old\n" {
		t.Errorf("scan.txt in the backup = %q, %v", b, err)
	}
	if processAlive(frps) {
		t.Errorf("the frps is still running")
	}
	if !processAlive(bystander) {
		t.Errorf("a program that is no frps was ended")
	}
}

// backupRemote only copies: a file of the plan that exists is copied, one that does
// not is skipped, nothing else is touched.
func TestBackupRemote(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a local bash")
	}
	dir := t.TempDir()
	keep := filepath.Join(dir, "opt", "x", "frps.toml")
	os.MkdirAll(filepath.Dir(keep), 0o755)
	os.WriteFile(keep, []byte("bindPort = 7000\n"), 0o644)
	backup := filepath.Join(dir, "backup-1")
	lines, err := backupRemote(context.Background(), &localRunner{}, backup, []string{keep, filepath.Join(dir, "missing")}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 1 || lines[0] != "已备份: "+keep {
		t.Errorf("backup lines = %v", lines)
	}
	if b, err := os.ReadFile(filepath.Join(backup, keep)); err != nil || string(b) != "bindPort = 7000\n" {
		t.Errorf("backup = %q, %v", b, err)
	}
}

// ---- against the local machine ----

// localRunner runs scripts in a local login shell, standing in for an SSH session.
type localRunner struct{ stderr string }

func (l *localRunner) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	c := exec.CommandContext(ctx, "bash", "-lc", cmd)
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	l.stderr = errOut.String()
	res := sshx.Result{Stdout: out.String(), Stderr: l.stderr}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

func (l *localRunner) RunSudo(ctx context.Context, cmd, _ string) (sshx.Result, error) {
	return l.Run(ctx, cmd)
}

// scriptErrors are the shell's complaints about a broken script. A login profile may
// print anything else to stderr.
var scriptErrors = regexp.MustCompile(`(?i)syntax error|bad substitution|错误的替换|语法错误|unterminated|unexpected end of file|unbound variable`)

func TestBusyRemotePorts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc/net/tcp")
	}
	local := &localRunner{}
	if busy, err := busyRemotePorts(context.Background(), local, nil); err != nil || len(busy) != 0 {
		t.Fatalf("no ports asked: %v %v", busy, err)
	}
	used, free := freePort(t, true), freePort(t, false)
	busy, err := busyRemotePorts(context.Background(), local, []int{used, free})
	if err != nil {
		t.Fatalf("%v\n%s", err, local.stderr)
	}
	if len(busy) != 1 || busy[0] != used {
		t.Errorf("busy ports = %v, want [%d]", busy, used)
	}
}

// stderrRecorder keeps what the scripts of a probe printed to stderr, however
// they were run.
type stderrRecorder struct {
	remoteRunner
	stderr string
}

func (r *stderrRecorder) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	res, err := r.remoteRunner.Run(ctx, cmd)
	r.stderr += res.Stderr
	return res, err
}

func (r *stderrRecorder) RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error) {
	res, err := r.remoteRunner.RunSudo(ctx, cmd, password)
	r.stderr += res.Stderr
	return res, err
}

// TestProbeRunsLocally runs the real probe script on this machine. What it must find
// is planted first: a unit file systemd has not been told about, an old config in the
// install dir, and a renamed frps binary running from an odd directory. It runs the
// way a remote probe does, with root, and the way a local one does through the
// local executor of a deploy, as a user without any sudo.
func TestProbeRunsLocally(t *testing.T) {
	needsLocalShell(t)
	for name, tc := range map[string]struct {
		open       func() remoteRunner
		privileged bool
	}{
		"with root":         {open: func() remoteRunner { return &localRunner{} }, privileged: true},
		"as the local user": {open: func() remoteRunner { return noRootHere() }, privileged: false},
	} {
		t.Run(name, func(t *testing.T) { checkProbeFindsPlanted(t, tc.open(), tc.privileged) })
	}
}

func checkProbeFindsPlanted(t *testing.T, runner remoteRunner, privileged bool) {
	t.Helper()
	dir := t.TempDir()
	units := filepath.Join(dir, "units")
	if err := os.MkdirAll(units, 0o755); err != nil {
		t.Fatal(err)
	}
	unitFile := "[Unit]\nDescription=FRP Server (test)\n\n[Service]\nExecStart=/opt/frpdeck-test/frps -c /opt/frpdeck-test/frps.toml\n"
	if err := os.WriteFile(filepath.Join(units, "frpdeck-test-frps.service"), []byte(unitFile), 0o644); err != nil {
		t.Fatal(err)
	}
	install := filepath.Join(dir, "opt", "frpdeck-test")
	if err := os.MkdirAll(install, 0o755); err != nil {
		t.Fatal(err)
	}
	oldCfg := filepath.Join(install, "frps.toml")
	if err := os.WriteFile(oldCfg, []byte("bindPort = 7300\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := startFakeFrps(t)

	local := &stderrRecorder{remoteRunner: runner}
	req := ServerRequest{Local: true, Host: "127.0.0.1", BindPort: 17981, DashboardPort: 17982, InstallDir: install, ServiceName: "frpdeck-test-deploy"}
	sc, err := ScanExisting(context.Background(), local, req, "", ScanOptions{FindTimeout: 3 * time.Second, ExtraUnitDirs: []string{units}})
	if err != nil {
		t.Fatalf("probe: %v\nstderr:\n%s", err, local.stderr)
	}
	if scriptErrors.MatchString(local.stderr) {
		t.Errorf("the probe script misbehaved:\n%s", local.stderr)
	}
	if sc.Privileged != privileged || sc.Host != "127.0.0.1" || !sc.Local || !strings.Contains(sc.Methods, "进程") {
		t.Errorf("scan: privileged=%v host=%q local=%v methods=%q", sc.Privileged, sc.Host, sc.Local, sc.Methods)
	}
	if warned := strings.Join(sc.Warnings, "\n"); privileged == strings.Contains(warned, "非 root 探查") {
		t.Errorf("the warnings do not match the privilege the probe had: %v", sc.Warnings)
	}

	found := false
	for _, p := range sc.Processes {
		found = found || (p.PID == fake && p.Verified == "frps" && p.Via == "content")
	}
	if !found {
		t.Errorf("the renamed running frps was not recognised: %+v", sc.Processes)
	}
	sc.Assess(req, nil)
	if strings.Join(sc.StaleFiles, ",") != oldCfg {
		t.Errorf("stale files = %v, want the old config %s", sc.StaleFiles, oldCfg)
	}
	unitSeen := false
	for _, u := range sc.Units {
		if u.Name == "frpdeck-test-frps.service" {
			unitSeen = true
			// Read from its file, since systemd was not told about it: the path is whole.
			if !u.FRPS || !strings.HasPrefix(u.ExecStart, "ExecStart=/opt/frpdeck-test/frps -c /opt/frpdeck-test/frps.toml") || u.Desc != "FRP Server (test)" {
				t.Errorf("unit read from its file = %+v", u)
			}
		}
	}
	if !unitSeen && checkRan(sc, "systemd") {
		t.Errorf("the unit file in the extra unit dir was not seen; units = %+v", sc.Units)
	}
	// The probe only reads: the install dir still holds nothing but the old config.
	if entries, err := os.ReadDir(install); err != nil || len(entries) != 1 || entries[0].Name() != "frps.toml" {
		t.Errorf("the probe left something behind in the install dir: %v %v", entries, err)
	}
	t.Logf("methods: %s\n%s", sc.Methods, strings.Join(sc.Summary, "\n"))
}

func checkRan(sc *ServerScan, name string) bool {
	for _, c := range sc.Checks {
		if c.Name == name && c.Status == "ok" {
			return true
		}
	}
	return false
}

// ---- a target made of canned answers ----

// fakeRemote answers the commands of a deploy without any machine behind them.
type fakeRemote struct {
	scanOut  string            // what the probe script reports
	scanRes  *sshx.Result      // makes the probe script exit with this status
	sudoErr  error             // sudo is unavailable for the probe script
	tkOut    string            // what a backup or takeover script reports
	busyOut  string            // ports still listening after a takeover
	failOn   string            // a command containing this fails
	cmds     []string          // every command, in order
	uploads  []string          // uploaded paths
	writes   []string          // written paths
	scripts  []string          // the backup and takeover scripts that ran
	contents map[string]string // what WriteFile wrote, by path
}

func (f *fakeRemote) run(ctx context.Context, cmd string) (sshx.Result, error) {
	f.cmds = append(f.cmds, cmd)
	switch {
	case f.failOn != "" && strings.Contains(cmd, f.failOn):
		return sshx.Result{}, errors.New("refused: " + f.failOn)
	case strings.Contains(cmd, "uname -s"):
		return sshx.Result{Stdout: "Linux|x86_64|/usr/bin/systemctl"}, nil
	case strings.Contains(cmd, "frps-scan"):
		if f.scanRes != nil {
			return *f.scanRes, nil
		}
		return sshx.Result{Stdout: f.scanOut}, nil
	case strings.Contains(cmd, "printf 'TK %s"):
		f.scripts = append(f.scripts, cmd)
		return sshx.Result{Stdout: f.tkOut}, nil
	case strings.Contains(cmd, "NOPROC"):
		return sshx.Result{Stdout: f.busyOut}, nil
	case strings.Contains(cmd, "curl"):
		return sshx.Result{Stdout: "OK\n"}, nil
	case strings.Contains(cmd, "enable --now"):
		return sshx.Result{Stdout: "active\n"}, nil
	case strings.Contains(cmd, "is-active"):
		return sshx.Result{Stdout: "inactive\n"}, nil
	}
	return sshx.Result{}, nil
}

func (f *fakeRemote) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	return f.run(ctx, cmd)
}

func (f *fakeRemote) RunInput(ctx context.Context, cmd, _ string) (sshx.Result, error) {
	return f.run(ctx, cmd)
}

func (f *fakeRemote) RunSudo(ctx context.Context, cmd, _ string) (sshx.Result, error) {
	if f.sudoErr != nil && strings.Contains(cmd, "frps-scan") {
		return sshx.Result{}, f.sudoErr
	}
	return f.run(ctx, cmd)
}

func (f *fakeRemote) Upload(ctx context.Context, r io.Reader, remotePath string, mode os.FileMode) error {
	n, _ := io.ReadAll(r)
	f.uploads = append(f.uploads, fmt.Sprintf("%s (%d bytes, mode %o)", remotePath, len(n), mode))
	return nil
}

func (f *fakeRemote) WriteFile(ctx context.Context, p string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error {
	f.writes = append(f.writes, p)
	if f.contents == nil {
		f.contents = map[string]string{}
	}
	f.contents[p] = string(content)
	return nil
}

// cannedScan is a probe output as scan.sh would emit it for the given records.
func cannedScan(lines ...string) string {
	out := "BEGIN" + us + "frps-scan" + us + "1\n" +
		rec("meta", "user", "root", "uid", "0") + "\n" +
		rec("check", "systemd", "ok") + "\n"
	for _, l := range lines {
		out += l + "\n"
	}
	return out + "END\n"
}

// foreignFrpsScan: an frps service that frpdeck did not deploy, running on the default ports.
func foreignFrpsScan(extra ...string) string {
	return cannedScan(append([]string{
		rec("unit", "system", "frps.service", "loaded", "active", "enabled", "/etc/systemd/system/frps.service", "/usr/local/bin/frps -c /etc/frps.toml", "FRP Server", "-", "/etc/frps.toml|bindPort=7000,"),
		rec("proc", "424", "root", "0", "/usr/local/bin/frps", "frps -c /etc/frps.toml", "frps", "", "system:frps.service", "name"),
		rec("listen", "7000", "424", "frps", "0.0.0.0:7000"),
		rec("file", "bin", "/usr/local/bin/frps", "frps", "22020096 1797000000", "", "-", "0.61.1"),
	}, extra...)...)
}

// ourFrpsScan: the service frpdeck deployed earlier, running from the install dir.
func ourFrpsScan() string {
	return cannedScan(
		rec("unit", "system", "frps.service", "loaded", "active", "enabled", "/etc/systemd/system/frps.service",
			"{ path=/opt/frpdeck-frps/frps ; argv[]=/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml ; ignore_errors=no ; }", oursDesc, "-", "/opt/frpdeck-frps/frps.toml|bindPort=7000,"),
		rec("proc", "424", "root", "0", "/opt/frpdeck-frps/frps", "/opt/frpdeck-frps/frps -c /opt/frpdeck-frps/frps.toml", "frps", "", "system:frps.service", "name"),
		rec("listen", "7000", "424", "frps", "0.0.0.0:7000"),
	)
}

// oldFilesScan: nothing runs, but an earlier frps left its binary and config in the install dir.
func oldFilesScan() string {
	return cannedScan(
		rec("file", "bin", "/opt/frpdeck-frps/frps", "frps", "22020096 1797000000", "", "-", "0.61.1"),
		rec("file", "config", "/opt/frpdeck-frps/frps.toml", "", "340 1797000000", "bindPort=7000,", "-", ""),
	)
}

func TestScanExistingPrivilegeLadder(t *testing.T) {
	req := testDeployReq()

	// No sudo without a password: the probe still runs, with what the SSH user may see.
	fr := &fakeRemote{scanOut: foreignFrpsScan(), sudoErr: sshx.ErrSudoPasswordRequired}
	sc, err := ScanExisting(context.Background(), fr, req, "", ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Privileged || len(sc.Warnings) == 0 || !strings.Contains(sc.Warnings[0], "非 root 探查") || !strings.Contains(sc.Methods, "非 root 权限") {
		t.Errorf("unprivileged probe = privileged %v warnings %v methods %q", sc.Privileged, sc.Warnings, sc.Methods)
	}
	plain := false
	for _, c := range fr.cmds {
		plain = plain || (strings.HasPrefix(c, "bash -lc ") && strings.Contains(c, "frps-scan"))
	}
	if !plain {
		t.Errorf("the probe did not fall back to a plain run: %d commands", len(fr.cmds))
	}

	// A rejected sudo password says nothing about the target: that is an error, not "empty".
	fr = &fakeRemote{scanOut: foreignFrpsScan(), sudoErr: sshx.ErrSudoDenied}
	if _, err := ScanExisting(context.Background(), fr, req, "", ScanOptions{}); !errors.Is(err, sshx.ErrSudoDenied) {
		t.Errorf("sudo denied = %v", err)
	}

	// A probe script that crashes, or a session cut short, is never "nothing found".
	for name, bad := range map[string]*fakeRemote{
		"crashed": {scanRes: &sshx.Result{ExitCode: 127, Stderr: "line 9: xx: command not found"}},
		"cut":     {scanOut: "BEGIN" + us + "frps-scan" + us + "1\n"},
		"silent":  {},
	} {
		if _, err := ScanExisting(context.Background(), bad, req, "", ScanOptions{}); err == nil {
			t.Errorf("%s probe parsed as a result", name)
		}
	}

	// A method that could not run completely is a warning, not a silent blind spot.
	fr = &fakeRemote{scanOut: cannedScan(
		rec("check", "find", "partial", "incomplete: 6s budget or unreadable paths"),
		rec("check", "docker", "fail", "permission denied"),
		rec("check", "podman", "skip", "not installed"),
	)}
	sc, err = ScanExisting(context.Background(), fr, req, "", ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(sc.Warnings, "\n")
	if !strings.Contains(joined, "文件遍历 探查不完整") || !strings.Contains(joined, "docker 探查失败: permission denied") {
		t.Errorf("warnings = %v", sc.Warnings)
	}
	for _, want := range []string{"systemd", "目标机未安装: podman", "以 root 权限"} {
		if !strings.Contains(sc.Methods, want) {
			t.Errorf("methods %q lack %q", sc.Methods, want)
		}
	}
}

func TestProbeServerFillsDeployDefaults(t *testing.T) {
	fr := &fakeRemote{scanOut: foreignFrpsScan()}
	sc, err := ProbeServer(context.Background(), nil, fr, ServerRequest{Host: "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	script := fr.cmds[len(fr.cmds)-1]
	for _, want := range []string{`UNIT="frps"`, `INSTALL="/opt/frpdeck-frps"`, `REQ="7000 7500"`, `DASH=7500`} {
		if !strings.Contains(script, want) {
			t.Errorf("the connection test probes without the deploy defaults: lacks %s", want)
		}
	}
	if sc.Host != "10.0.0.5" || len(sc.Conflicts) == 0 || sc.Summary == nil || sc.Methods == "" {
		t.Errorf("probe = host %q conflicts %+v summary %v", sc.Host, sc.Conflicts, sc.Summary)
	}
}

// ---- the deploy, against the fake target ----

// newDeployTarget prepares a store with a cached frp release (so nothing is
// downloaded) and a dashboard that answers the health check as a new frps would.
func newDeployTarget(t *testing.T) (*store.Store, int) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedRelease(t, st)
	return st, fakeDashboard(t)
}

// fakeDashboard answers the health check the way a new frps would, and returns
// the port it listens on.
func fakeDashboard(t *testing.T) int {
	t.Helper()
	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/serverinfo" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"version":"0.0.1","bindPort":7000}`)
	}))
	t.Cleanup(dash.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(dash.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	dashPort, _ := strconv.Atoi(port)
	return dashPort
}

// seedRelease puts a frp release in the store's cache, so nothing is downloaded.
func seedRelease(t *testing.T, st *store.Store) {
	t.Helper()
	cache := st.CacheDir()
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(cache, frp.AssetName("0.0.1", "linux", "amd64")))
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	bin := []byte("#!/bin/sh\nexit 0\n")
	_ = tw.WriteHeader(&tar.Header{Name: "frp_0.0.1_linux_amd64/frps", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(bin)
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
}

func e2eRequest(st *store.Store, dashPort int) *ServerRequest {
	req := &ServerRequest{Name: "e2e", Host: "127.0.0.1", BindPort: 7000, DashboardPort: dashPort, FrpVersion: "0.0.1",
		InstallDir: "/opt/frpdeck-frps", ServiceName: "frps", SaveSSH: true}
	req.applyDefaults(st)
	return req
}

func TestDeployStopsOnExistingFrps(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: foreignFrpsScan()}
	lg := &deployLogger{}
	_, err := deployConnected(context.Background(), st, fr, e2eRequest(st, dashPort), lg)
	var se *ServerExistsError
	if !errors.As(err, &se) || se.Force || !errors.Is(err, ErrServerExists) {
		t.Fatalf("want an unforced ServerExistsError, got %v", err)
	}
	// Nothing was written, uploaded or stopped: only the two read-only steps ran.
	if len(fr.uploads) != 0 || len(fr.writes) != 0 || len(fr.scripts) != 0 {
		t.Errorf("the target was modified: uploads %v writes %v scripts %v", fr.uploads, fr.writes, fr.scripts)
	}
	if len(fr.cmds) != 2 || !strings.Contains(fr.cmds[0], "uname -s") || !strings.Contains(fr.cmds[1], "frps-scan") {
		t.Errorf("commands run = %d, want the platform probe and the scan", len(fr.cmds))
	}
	for _, want := range []string{"未对目标机做任何修改", "同名服务 frps.service 已存在", "端口 7000 已被已有 frps 占用: frps (pid 424)", "server login", "--force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%s", want, err)
		}
	}
	// What was found is in the log too.
	logs := strings.Join(lg.logs, "\n")
	for _, want := range []string{"[3/8]", "探查方式", "运行进程: frps pid 424", "发现 2 项冲突"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	if n := KnownNodeForHost(st, "127.0.0.1", false); n != nil {
		t.Errorf("an aborted deploy was saved as node %s", n.ID)
	}
}

func TestDeployForcedTakesOver(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: foreignFrpsScan(), tkOut: "profile noise\nTK 已备份: /etc/systemd/system/frps.service\nTK 已停止服务: frps.service\n"}
	req := e2eRequest(st, dashPort)
	req.Force = true
	lg := &deployLogger{}
	res, err := deployConnected(context.Background(), st, fr, req, lg)
	if err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(lg.logs, "\n"))
	}

	// The takeover backs up what it replaces and stops the colliding frps, nothing else.
	if len(fr.scripts) != 1 {
		t.Fatalf("takeover scripts run = %d", len(fr.scripts))
	}
	script := fr.scripts[0]
	for _, want := range []string{`BK='/opt/frpdeck-frps/backup-`, `'/etc/systemd/system/frps.service' '/etc/frps.toml'`, `for u in 'frps.service'; do`, `systemctl stop "$u"`, `scan.txt`} {
		if !strings.Contains(script, want) {
			t.Errorf("takeover script lacks %s:\n%s", want, script)
		}
	}
	if strings.Contains(script, "systemctl disable") {
		t.Errorf("a unit whose name is reused is disabled, so the new unit could not be enabled:\n%s", script)
	}
	// The ports are re-checked after the takeover and before anything is installed.
	at := func(marker string) int {
		for i, c := range fr.cmds {
			if strings.Contains(c, marker) {
				return i
			}
		}
		return -1
	}
	scan, takeover, check := at("frps-scan"), at("printf 'TK %s"), at("NOPROC")
	if scan < 0 || takeover < scan || check < takeover || len(fr.uploads) != 1 {
		t.Errorf("order: scan %d, takeover %d, port check %d, uploads %v", scan, takeover, check, fr.uploads)
	}

	if !res.Forced || !backupDirRe.MatchString(res.BackupDir) {
		t.Errorf("result: forced=%v backup dir %q", res.Forced, res.BackupDir)
	}
	if res.InPlace || res.Coexisting || !res.HealthOK || res.NodeID == "" || res.FrpVersion != "0.0.1" || len(res.ScanSummary) == 0 {
		t.Errorf("result = %+v", *res)
	}
	if len(fr.writes) != 2 || fr.writes[0] != "/opt/frpdeck-frps/frps.toml" || fr.writes[1] != "/etc/systemd/system/frps.service" || !uploadPathRe.MatchString(fr.uploads[0]) {
		t.Errorf("writes %v uploads %v", fr.writes, fr.uploads)
	}
	logs := strings.Join(lg.logs, "\n")
	for _, want := range []string{"已停止服务: frps.service", "接管完成", "部署完成"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	if n := KnownNodeForHost(st, "127.0.0.1", false); n == nil || n.ServiceName != "frps" {
		t.Errorf("the deployed node was not saved: %+v", n)
	}
}

var (
	backupDirRe  = regexp.MustCompile(`^/opt/frpdeck-frps/backup-[0-9]{8}-[0-9]{6}$`)
	uploadPathRe = regexp.MustCompile(`^/tmp/frps-[0-9]+ \([0-9]+ bytes, mode 755\)$`)
)

func TestDeployCannotForceAStrangersPort(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	// The dashboard port is held by a program that is no frps: a takeover cannot free it.
	fr := &fakeRemote{scanOut: foreignFrpsScan(rec("listen", strconv.Itoa(dashPort), "99", "java", "0.0.0.0:"+strconv.Itoa(dashPort))), tkOut: "TK 已停止服务: frps.service\n"}
	req := e2eRequest(st, dashPort)
	req.Force = true
	_, err := deployConnected(context.Background(), st, fr, req, &deployLogger{})
	var se *ServerExistsError
	if !errors.As(err, &se) || !se.Force || !se.Scan.HasHardConflicts() {
		t.Fatalf("want a forced ServerExistsError on a hard conflict, got %v", err)
	}
	if len(fr.scripts) != 0 || len(fr.uploads) != 0 || len(fr.writes) != 0 {
		t.Errorf("a deploy that cannot be forced touched the target: scripts %v uploads %v writes %v", fr.scripts, fr.uploads, fr.writes)
	}
	if strings.Contains(err.Error(), "加 --force") {
		t.Errorf("a forced deploy is told to force:\n%s", err)
	}
}

func TestDeployStopsWhenAPortStaysBusyAfterTheTakeover(t *testing.T) {
	cases := []struct {
		name, reported, wantErr, wantNote string
	}{
		{
			name:     "something was stopped",
			reported: "TK 已备份: /etc/systemd/system/frps.service\nTK 已停止服务: frps.service\n",
			wantErr:  "已停用部分旧 frps，但端口 7000 仍被占用",
			wantNote: "注意: 与本次部署冲突的部分旧 frps 已被停用",
		},
		{
			// Nothing the script tried succeeded (a service that is not frps's own, a
			// container this machine cannot stop): the old frps is still up and untouched.
			name:     "nothing could be stopped",
			reported: "TK 已备份: /etc/systemd/system/frps.service\nTK 未能停止容器: docker abc123 (no access)\n",
			wantErr:  "端口 7000 仍被占用，未能停用占用它们的程序，本次部署未继续",
			wantNote: "",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, dashPort := newDeployTarget(t)
			fr := &fakeRemote{scanOut: foreignFrpsScan(), tkOut: c.reported, busyOut: "7000\n"}
			req := e2eRequest(st, dashPort)
			req.Force = true
			lg := &deployLogger{}
			_, err := deployConnected(context.Background(), st, fr, req, lg)
			if err == nil {
				t.Fatal("deploy went on with the port still taken")
			}
			var se *ServerExistsError
			if errors.As(err, &se) {
				t.Errorf("the takeover ran, so this is no longer a plain conflict: %v", err)
			}
			wants := []string{c.wantErr, "/opt/frpdeck-frps/backup-"}
			if c.wantNote != "" {
				wants = append(wants, c.wantNote)
			}
			for _, want := range wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q:\n%s", want, err)
				}
			}
			if c.wantNote == "" && strings.Contains(err.Error(), "已被停用") {
				t.Errorf("claims the old frps was disabled although nothing was stopped:\n%s", err)
			}
			// The ports are confirmed free before the takeover is called complete.
			for _, line := range lg.logs {
				if strings.Contains(line, "接管完成") {
					t.Errorf("reported a completed takeover while a port is still taken: %s", line)
				}
			}
			if len(fr.uploads) != 0 || len(fr.writes) != 0 || len(fr.scripts) != 1 {
				t.Errorf("uploads %v writes %v scripts %v", fr.uploads, fr.writes, fr.scripts)
			}
		})
	}
}

func TestDeployUpdatesItsOwnServiceInPlace(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: ourFrpsScan()}
	res, err := deployConnected(context.Background(), st, fr, e2eRequest(st, dashPort), &deployLogger{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.InPlace || res.Forced || res.Coexisting || res.BackupDir != "" || len(fr.scripts) != 0 || len(fr.uploads) != 1 {
		t.Errorf("in-place update: inPlace=%v forced=%v backup=%q scripts=%d uploads=%v", res.InPlace, res.Forced, res.BackupDir, len(fr.scripts), fr.uploads)
	}
}

func TestDeployBacksUpOldFilesInTheInstallDir(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: oldFilesScan(), tkOut: "TK 已备份: /opt/frpdeck-frps/frps\n"}
	res, err := deployConnected(context.Background(), st, fr, e2eRequest(st, dashPort), &deployLogger{})
	if err != nil {
		t.Fatal(err)
	}
	if len(fr.scripts) != 1 || !strings.Contains(fr.scripts[0], `'/opt/frpdeck-frps/frps' '/opt/frpdeck-frps/frps.toml'`) || strings.Contains(fr.scripts[0], "systemctl") {
		t.Errorf("the old files were not simply backed up:\n%s", strings.Join(fr.scripts, "\n"))
	}
	if res.Forced || res.Coexisting || res.InPlace || !backupDirRe.MatchString(res.BackupDir) {
		t.Errorf("result: forced=%v coexisting=%v inPlace=%v backup=%q", res.Forced, res.Coexisting, res.InPlace, res.BackupDir)
	}
	// The backup runs before the binary is uploaded.
	sawBackup := false
	for _, c := range fr.cmds {
		if strings.Contains(c, "printf 'TK %s") {
			sawBackup = true
		}
		if sawBackup && strings.Contains(c, "uname -s") {
			t.Errorf("the platform probe ran after the backup")
		}
	}
}

func TestDeployWhenTheProbeFails(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	crashed := &sshx.Result{ExitCode: 127, Stderr: "line 9: xx: command not found"}

	// Without --force an unknown target is not deployed to.
	fr := &fakeRemote{scanRes: crashed}
	_, err := deployConnected(context.Background(), st, fr, e2eRequest(st, dashPort), &deployLogger{})
	if err == nil || !strings.Contains(err.Error(), "探查失败") || !strings.Contains(err.Error(), "exit 127") {
		t.Errorf("a failed probe is not reported: %v", err)
	}
	if len(fr.uploads) != 0 || len(fr.writes) != 0 {
		t.Errorf("deploy went on after a failed probe: uploads %v writes %v", fr.uploads, fr.writes)
	}

	// With --force the deploy goes on, and the operator is told about the skipped probe.
	fr = &fakeRemote{scanRes: crashed, failOn: "verify"}
	lg := &deployLogger{}
	forced := e2eRequest(st, dashPort)
	forced.Force = true
	_, err = deployConnected(context.Background(), st, fr, forced, lg)
	if err == nil || !strings.Contains(err.Error(), "refused: verify") || strings.Contains(err.Error(), "探查失败") {
		t.Errorf("forced deploy after a failed probe = %v", err)
	}
	if len(fr.uploads) != 1 || !strings.Contains(strings.Join(lg.logs, "\n"), "按 --force 继续部署") {
		t.Errorf("uploads %v logs:\n%s", fr.uploads, strings.Join(lg.logs, "\n"))
	}
}

func TestDeployProbesUnprivilegedWhenSudoNeedsAPassword(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: foreignFrpsScan(), sudoErr: sshx.ErrSudoPasswordRequired}
	_, err := deployConnected(context.Background(), st, fr, e2eRequest(st, dashPort), &deployLogger{})
	var se *ServerExistsError
	if !errors.As(err, &se) || se.Scan.Privileged || len(fr.scripts) != 0 {
		t.Fatalf("want an unprivileged ServerExistsError, got %v", err)
	}
	plain := false
	for _, c := range fr.cmds {
		plain = plain || (strings.HasPrefix(c, "bash -lc ") && strings.Contains(c, "frps-scan"))
	}
	if !plain {
		t.Errorf("the deploy did not probe without sudo: %d commands", len(fr.cmds))
	}
}

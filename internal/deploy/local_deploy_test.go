package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// A deploy to this machine runs the same steps as one over SSH, beginning with
// the probe. These tests run the real probe script on the machine the tests run
// on, and answer everything that would write either with the real local
// executor stopped short of writing, or with a canned target.

// TestLocalDeployStopsBeforeTouchingThisMachine deploys, for real, to this
// machine on a port that is taken. The probe finds the conflict and the deploy
// stops: no directory is created, no service is registered, no node is saved.
func TestLocalDeployStopsBeforeTouchingThisMachine(t *testing.T) {
	needsLocalShell(t)
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("the deploy needs systemd on this machine")
	}
	useLocalOpener(t, func(string) session { return noRootHere() })
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	held, spare := freePort(t, true), freePort(t, false)
	install := filepath.Join(t.TempDir(), "opt", "frpdeck-test-abort")
	var logs []string
	res, err := DeployServer(context.Background(), st, ServerRequest{
		Local: true, BindPort: held, DashboardPort: spare,
		InstallDir: install, ServiceName: fmt.Sprintf("frpdeck-test-%d", os.Getpid()),
	}, func(line string) { logs = append(logs, line) })

	var se *ServerExistsError
	if !errors.As(err, &se) || se.Scan == nil {
		t.Fatalf("want the probe's conflict to stop the deploy, got %v\n%s", err, strings.Join(logs, "\n"))
	}
	if res != nil || se.Force || se.Scan.Host != LocalHost || !se.Scan.Local {
		t.Errorf("result %v, scan host %q local %v", res, se.Scan.Host, se.Scan.Local)
	}
	for _, want := range []string{
		"本机已有 frps 或端口冲突（未对本机做任何修改）",
		fmt.Sprintf("端口 %d 已被", held),
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q:\n%s", want, err)
		}
	}
	if strings.Contains(err.Error(), "目标机") {
		t.Errorf("a deploy to this machine talks about a remote one:\n%s", err)
	}
	joined := strings.Join(logs, "\n")
	for _, want := range []string{"[1/8] 部署目标是本机", "[2/8] 探测本机平台", "[3/8] 探查本机是否已有 frps"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the log lacks %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "[4/8]") {
		t.Errorf("the deploy went on after the conflict:\n%s", joined)
	}
	if _, err := os.Stat(install); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the install dir was created: %v", err)
	}
	if n := KnownNodeForHost(st, LocalHost, true); n != nil {
		t.Errorf("an aborted deploy was saved as node %+v", n)
	}
}

// hybridLocal is a target made of two machines: the probe runs for real on this
// one, and everything that writes is answered as by a canned target. The real
// scan script thus sits inside a complete deploy, and nothing is installed.
type hybridLocal struct {
	real  *localExec
	fake  *fakeRemote
	scans int
}

func (h *hybridLocal) Run(ctx context.Context, cmd string) (sshx.Result, error) {
	return h.RunInput(ctx, cmd, "")
}

func (h *hybridLocal) RunInput(ctx context.Context, cmd, stdin string) (sshx.Result, error) {
	if strings.Contains(cmd, "frps-scan") {
		h.scans++
		return h.real.RunInput(ctx, cmd, stdin)
	}
	return h.fake.RunInput(ctx, cmd, stdin)
}

// RunSudo needs no password on the hybrid, so the probe always takes Run's way
// in; what the real executor would answer for sudo is not what is under test.
func (h *hybridLocal) RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error) {
	if strings.Contains(cmd, "frps-scan") {
		return sshx.Result{}, localSudoError{sshx.ErrSudoPasswordRequired} // the probe falls back to Run
	}
	return h.fake.RunSudo(ctx, cmd, password)
}

func (h *hybridLocal) Upload(ctx context.Context, r io.Reader, path string, mode os.FileMode) error {
	return h.fake.Upload(ctx, r, path, mode)
}

func (h *hybridLocal) WriteFile(ctx context.Context, path string, content []byte, mode os.FileMode, sudo bool, sudoPass string) error {
	return h.fake.WriteFile(ctx, path, content, mode, sudo, sudoPass)
}

func (h *hybridLocal) ReadFile(ctx context.Context, path string, sudo bool, sudoPass string) (string, error) {
	return h.real.ReadFile(ctx, path, sudo, sudoPass)
}

func (h *hybridLocal) Close() error { return nil }

// TestLocalDeployThroughTheRealProbe goes through the whole deploy with the
// real probe on this machine in the loop, and then opens the node it saved:
// a local node is operated on this machine, never over SSH.
func TestLocalDeployThroughTheRealProbe(t *testing.T) {
	needsLocalShell(t)
	if _, err := exec.LookPath("systemctl"); err != nil {
		t.Skip("the deploy needs systemd on this machine")
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seedRelease(t, st)
	h := &hybridLocal{real: noRootHere(), fake: &fakeRemote{}}
	useLocalOpener(t, func(string) session { return h })
	svc := fmt.Sprintf("frpdeck-test-local-%d", os.Getpid())
	var logs []string
	res, err := DeployServer(context.Background(), st, ServerRequest{
		Local: true, BindPort: freePort(t, false), DashboardPort: freePort(t, false),
		FrpVersion: "0.0.1", InstallDir: "/opt/frpdeck-frps", ServiceName: svc,
	}, func(line string) { logs = append(logs, line) })
	if err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(logs, "\n"))
	}
	joined := strings.Join(logs, "\n")
	if h.scans != 1 {
		t.Errorf("the probe ran %d times on this machine", h.scans)
	}
	for _, want := range []string{"[1/8] 部署目标是本机", "[3/8] 探查本机是否已有 frps", "非 root 探查", "[5/8] 放置 frps", "部署完成"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the log lacks %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "目标机") || strings.Contains(res.HealthNote, "目标机") {
		t.Errorf("a deploy to this machine talks about a remote one:\n%s\n%s", joined, res.HealthNote)
	}
	// Nothing reached this machine's disk: the install steps went to the canned target.
	if len(h.fake.uploads) != 1 || len(h.fake.writes) != 2 {
		t.Errorf("uploads %v writes %v", h.fake.uploads, h.fake.writes)
	}
	// No dashboard was given for the health check, so it reports what it saw: the
	// service answers on loopback, the address does not lead to one.
	if res.HealthOK || !strings.Contains(res.HealthNote, "本机") {
		t.Errorf("health note = %q", res.HealthNote)
	}
	if !res.Local || res.Host != LocalHost || res.NodeID == "" {
		t.Errorf("result: local %v host %q node %q", res.Local, res.Host, res.NodeID)
	}

	n := KnownNodeForHost(st, LocalHost, true)
	if n == nil || !n.Local || n.Name != "local" || n.ServiceName != svc {
		t.Fatalf("the local node was not saved: %+v", n)
	}
	// The node carries no SSH credentials at all, and needs none.
	useLocalOpener(t, func(string) session { return noRootHere() })
	sess, sudoPass, err := DialNode(context.Background(), st, n)
	if _, isLocal := sess.(*localExec); err != nil || !isLocal || sudoPass != "" {
		t.Fatalf("a local node was opened as %T (%v), sudo password %q", sess, err, sudoPass)
	}
	sess.Close()

	// Operations on it are commands on this machine, through the same sudo ladder.
	ss := &scriptedSudo{passwordless: true}
	useLocalOpener(t, func(string) session { return &localExec{run: ss.run} })
	ctx := context.Background()
	if _, err := RemoteServiceAction(ctx, st, n, "status"); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoteReadConfig(ctx, st, n); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoteLogs(ctx, st, n, 10); err != nil {
		t.Fatal(err)
	}
	ran := strings.Join(ss.calls, "\n")
	for _, want := range []string{"systemctl status " + svc, "cat '/opt/frpdeck-frps/frps.toml'", "journalctl -u " + svc} {
		if !strings.Contains(ran, want) {
			t.Errorf("the node's operations lack %q:\n%s", want, ran)
		}
	}
	for _, not := range []string{"ssh ", n.Host + ":"} {
		if strings.Contains(ran, not) {
			t.Errorf("a local node was reached over SSH:\n%s", ran)
		}
	}

	// Without any way to become root, the operations say so instead of failing obscurely.
	useLocalOpener(t, func(string) session { return noRootHere() })
	if _, err := RemoteServiceAction(ctx, st, n, "restart"); !errors.Is(err, sshx.ErrSudoPasswordRequired) || !strings.Contains(err.Error(), "本机") {
		t.Errorf("restart without root = %v", err)
	}
}

// readableRemote is a canned target whose files can be read.
type readableRemote struct {
	*fakeRemote
	files map[string]string
}

func (r *readableRemote) ReadFile(ctx context.Context, path string, sudo bool, sudoPass string) (string, error) {
	if content, ok := r.files[path]; ok {
		return content, nil
	}
	return "", fmt.Errorf("cat: %s: Permission denied", path)
}

func TestDeployToThisMachineWordsEverythingForIt(t *testing.T) {
	st, dashPort := newDeployTarget(t)
	fr := &fakeRemote{scanOut: foreignFrpsScan()}
	req := e2eRequest(st, dashPort)
	req.Local, req.Host = true, " " // no address: the loopback one
	req.applyDefaults(st)
	lg := &deployLogger{}
	_, err := deployConnected(context.Background(), st, fr, req, lg)
	var se *ServerExistsError
	if !errors.As(err, &se) || se.Scan == nil || !se.Scan.Local {
		t.Fatalf("want a ServerExistsError about this machine, got %v", err)
	}
	for _, want := range []string{"本机已有 frps 或端口冲突（未对本机做任何修改）", "frpdeck server login --local（", "加 --force"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error lacks %q:\n%s", want, err)
		}
	}
	if strings.Contains(err.Error(), "目标机") || strings.Contains(strings.Join(lg.logs, "\n"), "目标机") {
		t.Errorf("a deploy to this machine talks about a remote one:\n%s\n%s", err, strings.Join(lg.logs, "\n"))
	}
	if !strings.Contains(strings.Join(lg.logs, "\n"), "[3/8] 探查本机是否已有 frps") {
		t.Errorf("the log lacks the probe step for this machine:\n%s", strings.Join(lg.logs, "\n"))
	}
	if len(fr.uploads) != 0 || len(fr.writes) != 0 || len(fr.scripts) != 0 {
		t.Errorf("the machine was modified: uploads %v writes %v scripts %v", fr.uploads, fr.writes, fr.scripts)
	}

	// Forced, the deploy takes over on this machine and saves a local node.
	fr = &fakeRemote{scanOut: foreignFrpsScan(), tkOut: "TK 已停止服务: frps.service\n"}
	req = e2eRequest(st, dashPort)
	req.Local, req.Host, req.Force = true, "", true
	req.applyDefaults(st)
	lg = &deployLogger{}
	res, err := deployConnected(context.Background(), st, fr, req, lg)
	if err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(lg.logs, "\n"))
	}
	joined := strings.Join(lg.logs, "\n")
	for _, want := range []string{"[3/8] 探查本机是否已有 frps", "[5/8] 放置 frps"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the log lacks %q:\n%s", want, joined)
		}
	}
	if !res.Local || !res.Forced || res.Host != LocalHost {
		t.Errorf("result: local %v forced %v host %q", res.Local, res.Forced, res.Host)
	}
	if n := KnownNodeForHost(st, LocalHost, true); n == nil || !n.Local || n.Name != "e2e" {
		t.Errorf("the local node was not saved: %+v", n)
	}
	// An address given for a local deploy is where clients find the service.
	req = e2eRequest(st, dashPort)
	req.Local, req.Host, req.Force = true, "192.0.2.10", true
	req.applyDefaults(st)
	res, err = deployConnected(context.Background(), st, fr, req, &deployLogger{})
	want := fmt.Sprintf("http://192.0.2.10:%d", dashPort)
	if err != nil || res.Host != "192.0.2.10" || res.DashboardURL != want {
		t.Errorf("local deploy with an address: %v host %q dashboard %q (want %s)", err, res.Host, res.DashboardURL, want)
	}
}

// A service updated in place keeps the credentials its clients use, whether the
// store knows it or only the machine does.
func TestInPlaceUpdateKeepsCredentials(t *testing.T) {
	ctx := context.Background()

	t.Run("from the node the store knows", func(t *testing.T) {
		st, dashPort := newDeployTarget(t)
		first := e2eRequest(st, dashPort)
		first.Local = true
		res, err := deployConnected(ctx, st, &fakeRemote{scanOut: cannedScan()}, first, &deployLogger{})
		if err != nil {
			t.Fatal(err)
		}
		again := func() *ServerRequest {
			req := &ServerRequest{Local: true, DashboardPort: dashPort, FrpVersion: "0.0.1", InstallDir: "/opt/frpdeck-frps", ServiceName: "frps", SaveSSH: true}
			req.applyDefaults(st)
			return req
		}
		updated, err := deployConnected(ctx, st, &fakeRemote{scanOut: ourFrpsScan()}, again(), &deployLogger{})
		if err != nil {
			t.Fatal(err)
		}
		if updated.Token != res.Token || updated.DashboardPass != res.DashboardPass {
			t.Errorf("an update in place changed the credentials: token %q → %q", res.Token, updated.Token)
		}
		// What the request names is what gets deployed.
		named := again()
		named.Token = "a-token-chosen-now"
		named.applyDefaults(st)
		updated, err = deployConnected(ctx, st, &fakeRemote{scanOut: ourFrpsScan()}, named, &deployLogger{})
		if err != nil || updated.Token != "a-token-chosen-now" || updated.DashboardPass != res.DashboardPass {
			t.Errorf("named credentials: %v %+v", err, updated)
		}
	})

	// runningConfig is what an frps writes that frpdeck, or anyone, deployed earlier.
	const runningConfig = "bindAddr = \"0.0.0.0\"\nbindPort = 7000\n\n[auth]\nmethod = \"token\"\ntoken = \"token-from-the-config\"\n\n[webServer]\naddr = \"0.0.0.0\"\nport = 7500\nuser = \"boss\"\npassword = \"pass-from-the-config\"\n"
	newRequest := func(st *store.Store, dashPort int) *ServerRequest {
		// The store does not know the service yet; the credentials are left open.
		req := &ServerRequest{Local: true, Host: "127.0.0.1", BindPort: 7000, DashboardPort: dashPort, FrpVersion: "0.0.1",
			InstallDir: "/opt/frpdeck-frps", ServiceName: "frps", SaveSSH: true}
		req.applyDefaults(st)
		return req
	}

	t.Run("from the running configuration", func(t *testing.T) {
		st, dashPort := newDeployTarget(t)
		rr := &readableRemote{fakeRemote: &fakeRemote{scanOut: ourFrpsScan()}, files: map[string]string{"/opt/frpdeck-frps/frps.toml": runningConfig}}
		lg := &deployLogger{}
		res, err := deployConnected(ctx, st, rr, newRequest(st, dashPort), lg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Token != "token-from-the-config" || res.DashboardPass != "pass-from-the-config" || res.DashboardUser != "boss" {
			t.Errorf("credentials after the update: token %q, dashboard %s/%q", res.Token, res.DashboardUser, res.DashboardPass)
		}
		if written := rr.contents["/opt/frpdeck-frps/frps.toml"]; !strings.Contains(written, "token = \"token-from-the-config\"") || !strings.Contains(written, "password = \"pass-from-the-config\"") {
			t.Errorf("the new configuration does not carry them:\n%s", written)
		}
		if logs := strings.Join(lg.logs, "\n"); !strings.Contains(logs, "沿用现有配置里的 Token 与 Dashboard 账号密码") {
			t.Errorf("the log does not say the credentials were kept:\n%s", logs)
		}
	})

	t.Run("when the configuration cannot be read", func(t *testing.T) {
		st, dashPort := newDeployTarget(t)
		lg := &deployLogger{}
		res, err := deployConnected(ctx, st, &readableRemote{fakeRemote: &fakeRemote{scanOut: ourFrpsScan()}}, newRequest(st, dashPort), lg)
		if err != nil {
			t.Fatal(err)
		}
		if res.Token == "token-from-the-config" || res.DashboardPass == "pass-from-the-config" || res.Token == "" {
			t.Errorf("without the old configuration the credentials are new: %+v", *res)
		}
		if logs := strings.Join(lg.logs, "\n"); !strings.Contains(logs, "注意: 读不到现有配置") || !strings.Contains(logs, "使用旧值的客户端需要更新配置") {
			t.Errorf("the log does not warn about the new credentials:\n%s", logs)
		}
	})

	t.Run("not across a forced takeover", func(t *testing.T) {
		st, dashPort := newDeployTarget(t)
		rr := &readableRemote{fakeRemote: &fakeRemote{scanOut: foreignFrpsScan(), tkOut: "TK 已停止服务: frps.service\n"},
			files: map[string]string{"/etc/frps.toml": runningConfig}}
		req := newRequest(st, dashPort)
		req.Force = true
		lg := &deployLogger{}
		res, err := deployConnected(ctx, st, rr, req, lg)
		if err != nil || !res.Forced {
			t.Fatalf("%v", err)
		}
		if res.Token == "token-from-the-config" || strings.Contains(strings.Join(lg.logs, "\n"), "沿用现有配置") {
			t.Errorf("a takeover does not continue the credentials of what it replaced: %+v", *res)
		}
	})
}

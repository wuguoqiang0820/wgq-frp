package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// cliRun runs command lines against one data directory, so that what one
// command saves the next one finds.
type cliRun func(args ...string) (code int, out, errOut string)

func newCLI(t *testing.T) cliRun {
	t.Helper()
	home := t.TempDir()
	return func(args ...string) (code int, out, errOut string) {
		var o, e bytes.Buffer
		oldOut, oldErr := stdout, stderr
		stdout, stderr = &o, &e
		defer func() { stdout, stderr = oldOut, oldErr }()
		code = Run(append([]string{"--home", home}, args...))
		return code, o.String(), e.String()
	}
}

// json runs a command in JSON mode and returns its envelope.
func (run cliRun) json(t *testing.T, args ...string) (int, map[string]any) {
	t.Helper()
	code, out, errOut := run(append([]string{"--json"}, args...)...)
	var env map[string]any
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("exit %d: not a JSON envelope (%v); stdout:\n%s\nstderr:\n%s", code, err, out, errOut)
	}
	return code, env
}

func runCLI(t *testing.T, args ...string) (code int, out, errOut string) {
	t.Helper()
	return newCLI(t)(args...)
}

func runJSON(t *testing.T, args ...string) (int, map[string]any) {
	t.Helper()
	return newCLI(t).json(t, args...)
}

func field(t *testing.T, m map[string]any, path ...string) any {
	t.Helper()
	var cur any = m
	for _, key := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = obj[key]
	}
	return cur
}

// isSet reads a boolean; one that JSON left out is false.
func isSet(t *testing.T, m map[string]any, path ...string) bool {
	t.Helper()
	return field(t, m, path...) == true
}

func needsLocalProbe(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the local probe reads /proc")
	}
}

func TestVersionAndSchema(t *testing.T) {
	code, env := runJSON(t, "version")
	if code != ExitOK || env["ok"] != true || field(t, env, "data", "version") != Version {
		t.Errorf("version: exit %d, %v", code, env)
	}
	code, env = runJSON(t, "schema")
	if code != ExitOK {
		t.Fatalf("schema: exit %d", code)
	}
	commands, _ := env["data"].(map[string]any)["commands"].([]any)
	var scan, deploy, login map[string]any
	for _, c := range commands {
		cmd, _ := c.(map[string]any)
		switch cmd["command"] {
		case "server scan":
			scan = cmd
		case "server deploy":
			deploy = cmd
		case "server login":
			login = cmd
		}
	}
	for name, cmd := range map[string]map[string]any{"scan": scan, "deploy": deploy, "login": login} {
		if cmd == nil {
			t.Errorf("the schema has no %s command", name)
			continue
		}
		if !strings.Contains(fmt.Sprint(cmd["flags"]), "--local") {
			t.Errorf("the schema's %s command does not list --local: %v", name, cmd["flags"])
		}
	}
	if scan != nil && !strings.Contains(fmt.Sprint(scan["summary"]), "--local") {
		t.Errorf("the schema's scan entry does not say how to scan this machine: %v", scan["summary"])
	}
	if deploy != nil && !strings.Contains(fmt.Sprint(deploy["summary"]), "--local") {
		t.Errorf("the schema's deploy entry does not say how to deploy to this machine: %v", deploy["summary"])
	}
}

// Every subcommand must be able to reject an unknown flag. One that registers
// the same flag twice does not get that far: it panics before parsing.
func TestSubcommandsRejectAnUnknownFlag(t *testing.T) {
	for _, args := range [][]string{
		{"server", "deploy"}, {"server", "scan"}, {"server", "test-ssh"}, {"server", "login"},
		{"server", "update", "x"}, {"server", "list"}, {"server", "get", "x"}, {"server", "credentials", "x"},
		{"server", "status", "x"}, {"server", "clear-offline", "x"}, {"server", "service", "x", "status"},
		{"server", "logs", "x"}, {"server", "config-get", "x"}, {"server", "config-set", "x"},
		{"server", "probe", "x"}, {"server", "delete", "x"},
		{"client", "list"}, {"client", "create"}, {"client", "update", "x"}, {"client", "delete", "x"},
		{"client", "proxy", "add", "x"}, {"client", "visitor", "add", "x"}, {"client", "start", "x"},
		{"client", "stop", "x"}, {"client", "reload", "x"}, {"client", "logs", "x"}, {"client", "toml", "x"},
		{"client", "install-script", "x"}, {"client", "deploy-local", "x"}, {"client", "local", "x", "status"},
		{"settings", "set"}, {"auth", "init-password"}, {"auth", "set-password"},
		{"skill", "install"}, {"skill", "show"}, {"skill"},
	} {
		code, out, errOut := runCLI(t, append(args, "--no-such-flag")...)
		if code != ExitUsage && code != ExitOK {
			t.Errorf("%s --no-such-flag: exit %d\n%s%s", strings.Join(args, " "), code, out, errOut)
		}
	}
}

func TestScanNeedsATarget(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"server", "scan"}, "--local"},
		{[]string{"server", "test-ssh"}, "--host"},
		{[]string{"server", "test-ssh", "--local"}, "server scan --local"},
		{[]string{"server", "login"}, "--local"},
	} {
		code, out, errOut := runCLI(t, tc.args...)
		if code != ExitUsage || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, stderr %q, stdout %q", strings.Join(tc.args, " "), code, errOut, out)
		}
	}
}

// A remote probe that cannot connect is a failed command (exit 4), never a
// report of "nothing found".
func TestRemoteProbeFailsWhenSSHIsUnreachable(t *testing.T) {
	closed := freeTCPPort(t)
	for _, args := range [][]string{
		{"server", "scan", "--host", "127.0.0.1", "--ssh-port", closed},
		{"server", "test-ssh", "--host", "127.0.0.1", "--ssh-port", closed},
	} {
		code, out, errOut := runCLI(t, append([]string{"--json"}, args...)...)
		var env map[string]any
		_ = json.Unmarshal([]byte(out), &env)
		if code != ExitNetwork || env["ok"] == true || field(t, env, "details", "scan") != nil {
			t.Errorf("%s: exit %d, %v %s", strings.Join(args, " "), code, env, errOut)
		}
	}
}

// list returns a JSON array, or nothing.
func list(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

// strangerPort starts a program that is no frps and listens on a loopback port;
// it answers HTTP at once, so a probe of the port does not wait on it.
func strangerPort(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not an frps dashboard", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	return port
}

func freeTCPPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return strconv.Itoa(port)
}

// `server scan --local` is the probe of the machine frpdeck runs on, through
// the whole command line: the real probe script runs here, and what it reports
// is this machine.
func TestScanThisMachine(t *testing.T) {
	needsLocalProbe(t)
	code, env := runJSON(t, "server", "scan", "--local")
	if code != ExitOK || env["ok"] != true {
		t.Fatalf("exit %d: %v", code, env)
	}
	data, _ := env["data"].(map[string]any)
	root := os.Geteuid() == 0
	if data["local"] != true || data["root"] != root || data["host"] != LocalHost || data["user"] == "" || data["connected"] != true {
		t.Errorf("facts about this machine: %v", data)
	}
	if data["hasSystemd"] == true {
		scan := field(t, env, "data", "scan")
		if scan == nil {
			t.Fatal("systemd is here, but no probe ran")
		}
		if field(t, scan.(map[string]any), "local") != true || field(t, scan.(map[string]any), "host") != LocalHost {
			t.Errorf("the probe is not about this machine: %v", scan)
		}
		s := scan.(map[string]any)
		if s["methods"] == "" || len(list(s["checks"])) == 0 || list(s["summary"]) == nil {
			t.Errorf("the probe reports nothing: %v", s)
		}
	}

	// For a person: the same probe in words, with what is in the way of the
	// planned deploy last, as the part to act on.
	held := strangerPort(t)
	code, out, errOut := runCLI(t, "server", "scan", "--local", "--dashboard-port", held)
	if code != ExitOK || errOut != "" || !strings.Contains(out, "探查本机: 127.0.0.1") ||
		!strings.Contains(out, "与计划中的部署冲突") || !strings.Contains(out, "端口 "+held+" 已被") {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	// What the person was told is what the JSON says.
	code, env = runJSON(t, "server", "scan", "--local", "--dashboard-port", held)
	conflicts := list(field(t, env, "data", "scan", "conflicts"))
	if code != ExitOK || len(conflicts) == 0 || !strings.Contains(fmt.Sprint(conflicts[0]), "端口 "+held+" 已被") {
		t.Errorf("exit %d, conflicts for the taken port: %v", code, conflicts)
	}
}

const LocalHost = "127.0.0.1"

// A deploy to this machine that the probe stops ends with exit 6, and the
// probe's findings are in details.scan: the contract agents rely on.
func TestDeployThisMachineStopsWithExit6OnAConflict(t *testing.T) {
	needsLocalProbe(t)
	held := strangerPort(t)
	install := filepath.Join(t.TempDir(), "opt", "frpdeck-cli-test")

	code, env := runJSON(t, "server", "deploy", "--local", "--bind-port", held, "--dashboard-port", freeTCPPort(t),
		"--install-dir", install, "--service-name", fmt.Sprintf("frpdeck-test-%d", os.Getpid()))
	if code != ExitConflict || env["code"] != float64(ExitConflict) {
		t.Fatalf("exit %d, want %d: %v", code, ExitConflict, env)
	}
	if msg := fmt.Sprint(env["error"]); !strings.Contains(msg, "未对本机做任何修改") || !strings.Contains(msg, "端口 "+held+" 已被") || strings.Contains(msg, "目标机") {
		t.Errorf("error: %s", msg)
	}
	if field(t, env, "details", "scan", "local") != true || field(t, env, "details", "scan", "host") != LocalHost {
		t.Errorf("details.scan is not about this machine: %v", field(t, env, "details", "scan"))
	}
	if _, err := os.Stat(install); !os.IsNotExist(err) {
		t.Errorf("the aborted deploy left %s behind: %v", install, err)
	}
	// For a person, the findings are on stderr and the exit code is the same.
	code, out, errOut := runCLI(t, "server", "deploy", "--local", "--bind-port", held, "--dashboard-port", freeTCPPort(t),
		"--install-dir", install, "--service-name", fmt.Sprintf("frpdeck-test-%d", os.Getpid()))
	if code != ExitConflict || out != "" || !strings.Contains(errOut, "端口 "+held+" 已被") {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
}

// An frps on this machine is adopted as a node of this machine: managed
// without SSH, and switchable to and from that in the stored record.
func TestAdoptThisMachinesFrps(t *testing.T) {
	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/serverinfo" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"version":"0.0.1","bindPort":7000}`))
	}))
	defer dash.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(dash.URL, "http://"))
	run := newCLI(t)

	code, env := run.json(t, "server", "login", "--local", "--dashboard-port", port, "--user", "admin", "--password", "secret")
	node, _ := field(t, env, "data", "node").(map[string]any)
	if code != ExitOK || node == nil {
		t.Fatalf("exit %d: %v", code, env)
	}
	if node["local"] != true || node["host"] != LocalHost || node["name"] != "local" || node["hasSsh"] != true {
		t.Errorf("the adopted node: %v", node)
	}
	// The same service again is the same node.
	if code, _ := run.json(t, "server", "login", "--local", "--dashboard-port", port, "--user", "admin", "--password", "secret"); code != ExitConflict {
		t.Errorf("adopting it a second time: exit %d", code)
	}
	// The record says how the node is reached; it can be changed without touching the service.
	if code, env = run.json(t, "server", "update", "local", "--local=false"); code != ExitOK || isSet(t, env, "data", "local") || isSet(t, env, "data", "hasSsh") {
		t.Errorf("update --local=false: exit %d %v", code, env)
	}
	if code, env = run.json(t, "server", "get", "local"); code != ExitOK || isSet(t, env, "data", "local") {
		t.Errorf("get: exit %d %v", code, env)
	}
	if code, env = run.json(t, "server", "update", "local", "--local"); code != ExitOK || !isSet(t, env, "data", "local") {
		t.Errorf("update --local: exit %d %v", code, env)
	}
	code, out, _ := run("server", "list")
	if code != ExitOK || !strings.Contains(out, "\tlocal\t") || !strings.Contains(out, "127.0.0.1:7000") {
		t.Errorf("list: exit %d\n%s", code, out)
	}
}

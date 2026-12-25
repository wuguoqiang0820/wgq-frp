package deploy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
)

// scan.sh is the read-only probe executed on the target through "bash -lc".
// See the header of that file for the record format and the methods used.
//
//go:embed scan.sh
var scanScript string

// ErrServerExists is wrapped by every *ServerExistsError so callers can use
// errors.Is / errors.As (the deploy package cannot import app.ErrConflict).
var ErrServerExists = errors.New("目标机已有 frps 或端口冲突")

// defaultFindTimeout bounds each of the two filesystem passes of the probe.
const defaultFindTimeout = 6 * time.Second

// frpsSig is the build signature of an frps binary. It is assembled at run time
// so that frpdeck's own executable never contains it: the probe greps binaries
// for it and must not report frpdeck itself as an frps.
var frpsSig = strings.Join([]string{"cmd/frp", "s/"}, "")

// ScanOptions tunes the read-only pre-deploy probe.
type ScanOptions struct {
	FindTimeout   time.Duration // budget per filesystem pass; 0 = default, <0 = skip the passes
	ExtraUnitDirs []string      // extra systemd unit directories to grep (tests)
}

// remoteRunner is the command surface of an open SSH session used by the probe
// and the forced takeover. *sshx.Client satisfies it; tests use a local shell.
type remoteRunner interface {
	Run(ctx context.Context, cmd string) (sshx.Result, error)
	RunSudo(ctx context.Context, cmd, password string) (sshx.Result, error)
}

// ---- findings collected on the target ----

// ScanProcess is a process named like frps or owning a requested port.
// Verified is "frps" when the executable carries the frps build signature, so
// renamed binaries are recognised too; "unknown" when the name matched but the
// executable could not be read (unprivileged scan); "no" when the name matched
// but the content did not.
type ScanProcess struct {
	PID           int    `json:"pid"`
	User          string `json:"user,omitempty"`
	Exe           string `json:"exe"`
	Args          string `json:"args,omitempty"`
	Verified      string `json:"verified"`
	Container     string `json:"container,omitempty"` // runtime:id, from the cgroup
	ContainerName string `json:"containerName,omitempty"`
	Unit          string `json:"unit,omitempty"`      // systemd unit inferred from the cgroup
	UnitScope     string `json:"unitScope,omitempty"` // system | user
	Via           string `json:"via"`                 // name | content | port:NNNN | hint:NNNN

	FRPS   bool `json:"frps"`
	Ours   bool `json:"ours"`   // runs under a unit deployed by frpdeck
	Target bool `json:"target"` // the very service this deploy updates in place
}

// ScanPort is a listening TCP socket on a requested port, or on an frp default
// port when frps owns it.
type ScanPort struct {
	Port      int    `json:"port"`
	PID       int    `json:"pid"` // 0 = owning process not visible
	Process   string `json:"process,omitempty"`
	Addr      string `json:"addr,omitempty"`
	Requested bool   `json:"requested"`
}

// ScanUnit is a systemd unit (system or user scope) related to frp.
type ScanUnit struct {
	Scope     string `json:"scope"` // system | user
	Name      string `json:"name"`
	Load      string `json:"load,omitempty"`
	Active    string `json:"active,omitempty"`
	FileState string `json:"fileState,omitempty"`
	Fragment  string `json:"fragment,omitempty"`
	ExecStart string `json:"execStart,omitempty"`
	Desc      string `json:"desc,omitempty"`
	Owner     string `json:"owner,omitempty"`  // user units
	Config    string `json:"config,omitempty"` // config path taken from ExecStart
	CfgPorts  []int  `json:"cfgPorts,omitempty"`
	MainPID   int    `json:"mainPid,omitempty"` // main process of the unit, when systemd runs it

	FRPS      bool `json:"frps"`
	Ambiguous bool `json:"ambiguous,omitempty"` // mentions frp, but nothing says server
	Ours      bool `json:"ours"`                // unit deployed by frpdeck
	Target    bool `json:"target"`              // the service this deploy updates in place
	Live      bool `json:"live"`
	AutoStart bool `json:"autoStart"`
}

// ScanContainer is a docker/podman/nerdctl container that packages or runs frps.
type ScanContainer struct {
	Runtime string                   `json:"runtime"`
	ID      string                   `json:"id"`
	Name    string                   `json:"name"`
	Image   string                   `json:"image"`
	State   string                   `json:"state"`
	Restart string                   `json:"restart,omitempty"`
	Command string                   `json:"command,omitempty"`
	Ports   map[string][]ScanPortMap `json:"ports,omitempty"`

	FRPS      bool `json:"frps"`
	Ambiguous bool `json:"ambiguous,omitempty"`
	Live      bool `json:"live"`
	AutoStart bool `json:"autoStart"`
}

// ScanPortMap is one host-side binding of a container port.
type ScanPortMap struct {
	HostIP   string `json:"hostIp,omitempty"`
	HostPort string `json:"hostPort"`
}

// ScanBoot is a non-systemd entry that starts frps: OpenRC, SysV init, rc
// symlinks, runit, supervisord, cron or rc.local.
type ScanBoot struct {
	Kind    string `json:"kind"` // openrc | sysv | rc | runit | supervisor | supervisor-conf | cron
	Target  string `json:"target"`
	State   string `json:"state,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Enabled bool   `json:"enabled"`
	FRPS    bool   `json:"frps"`
}

// ScanPackage is an frp package known to a package manager.
type ScanPackage struct {
	Manager string `json:"manager"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// ScanFile is an frps binary, config, unit template or install directory on disk.
type ScanFile struct {
	Kind     string   `json:"kind"` // bin | config | unitfile | dir
	Path     string   `json:"path"`
	Verified string   `json:"verified,omitempty"`
	Size     int64    `json:"size,omitempty"`
	Modified int64    `json:"modified,omitempty"` // unix seconds
	Cfg      []string `json:"cfg,omitempty"`      // port lines of a config, e.g. bindPort=7000
	Ports    []int    `json:"ports,omitempty"`
	Pkg      string   `json:"pkg,omitempty"` // owning package
	Version  string   `json:"version,omitempty"`
	FRPS     bool     `json:"frps"`
}

// ScanDashboard is an HTTP fingerprint of /api/serverinfo taken on the target.
type ScanDashboard struct {
	Port int    `json:"port"`
	Code int    `json:"code"`
	Auth string `json:"auth,omitempty"`
	Body string `json:"body,omitempty"`
}

// IsFRPS reports whether the response matches an frps dashboard: the basic-auth
// challenge of a protected one, or the server info of an unprotected one.
func (d ScanDashboard) IsFRPS() bool {
	if d.Code == 401 && strings.Contains(strings.ToLower(d.Auth), `basic realm="restricted"`) {
		return true
	}
	return d.Code == 200 && strings.Contains(d.Body, "total_proxies") && strings.Contains(d.Body, "version")
}

// ScanCheck records whether one detection method ran.
type ScanCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | skip | fail | partial
	Detail string `json:"detail,omitempty"`
}

// ScanConflict is one reason the deploy must not continue silently.
type ScanConflict struct {
	Kind    string `json:"kind"` // port | unit | container | process | boot | dashboard
	Hard    bool   `json:"hard"` // cannot be overridden by Force
	Message string `json:"message"`
}

// ScanHubUnit is a systemd unit for frpdeck-hub detected on the target.
type ScanHubUnit struct {
	Name      string `json:"name"`
	Active    string `json:"active,omitempty"`
	Fragment  string `json:"fragment,omitempty"`
	ExecStart string `json:"execStart,omitempty"`
	Desc      string `json:"desc,omitempty"`
}

// ScanHubProc is a running `frpdeck hub` process detected on the target.
type ScanHubProc struct {
	PID  int    `json:"pid"`
	Exe  string `json:"exe,omitempty"`
	Args string `json:"args,omitempty"`
}

// ScanHubFile is a hub.json or hub-state.json file detected on disk.
type ScanHubFile struct {
	Path       string `json:"path"`
	ListenAddr string `json:"listenAddr,omitempty"`
}

// ServerScan is the pre-deploy picture of the target host: what exists, found
// with which methods, and how it relates to the intended deploy.
type ServerScan struct {
	Host       string          `json:"host"`
	Local      bool            `json:"local,omitempty"` // probed on the machine frpdeck itself runs on
	User       string          `json:"user,omitempty"`
	Privileged bool            `json:"privileged"`
	Processes  []ScanProcess   `json:"processes"`
	Ports      []ScanPort      `json:"ports"`
	Units      []ScanUnit      `json:"units"`
	Containers []ScanContainer `json:"containers"`
	Boot       []ScanBoot      `json:"bootEntries"`
	Packages   []ScanPackage   `json:"packages"`
	Files      []ScanFile      `json:"files"`
	Dashboards []ScanDashboard `json:"dashboards"`
	HubUnits   []ScanHubUnit   `json:"hubUnits,omitempty"`
	HubProcs   []ScanHubProc   `json:"hubProcs,omitempty"`
	HubFiles   []ScanHubFile   `json:"hubFiles,omitempty"`
	HubPorts   []int           `json:"hubPorts,omitempty"`
	Checks     []ScanCheck     `json:"checks"`
	Warnings   []string        `json:"warnings,omitempty"`
	Methods    string          `json:"methods,omitempty"` // which detection methods ran
	// Namesake is the system service that already uses the service name of this
	// deploy without being an frps (an frps of that name is among Units): the new
	// unit would replace it.
	Namesake *ScanUnit `json:"namesake,omitempty"`

	// Assessment relative to the intended deploy, filled by Assess.
	KnownNode       string         `json:"knownNode,omitempty"`     // this host is already a node in the local store
	Existing        bool           `json:"existing"`                // some trace of an frps server
	HubDetected     bool           `json:"hubDetected,omitempty"`   // frpdeck-hub is already deployed on target
	AlreadyDeployed bool           `json:"alreadyDeployed"`         // strict no-redeploy block triggered
	InPlace         bool           `json:"inPlace"`                 // a frpdeck-deployed service will be updated in place
	Coexisting      bool           `json:"coexisting,omitempty"`    // an frps stays and keeps running beside the new service
	StaleFiles      []string       `json:"staleFiles,omitempty"`
	Conflicts       []ScanConflict `json:"conflicts"`
	Summary         []string       `json:"summary"` // human-readable lines
}

// ServerExistsError is returned by DeployServer when the pre-deploy probe found
// an existing frps or a port collision and the request did not allow a
// takeover. Nothing has been modified on the target at that point.
type ServerExistsError struct {
	Scan *ServerScan
	// Force is set when the request already asked for a takeover: the conflicts
	// that remain are then the ones a takeover cannot resolve.
	Force bool
}

func (e *ServerExistsError) Error() string {
	var b strings.Builder
	if e.Scan.AlreadyDeployed {
		fmt.Fprintf(&b, "部署已中止：%s已经部署了 frps / frpdeck 服务端，不可重复部署（未对%s做任何修改）\n发现的已有部署:\n", e.Scan.hostWord(), e.Scan.hostWord())
		for _, c := range e.Scan.Conflicts {
			fmt.Fprintf(&b, "  - %s\n", c.Message)
		}
		b.WriteString("处理建议:\n")
		b.WriteString("  · 如需接入和管理已有服务：请通过 SSH 注册账号，或直接使用已有账号密码登录\n")
		b.WriteString("  · 如需重新部署：请先通过 SSH 执行「卸载回收远程 frps」彻底清理旧服务后再部署\n")
		return strings.TrimRight(b.String(), "\n")
	}
	fmt.Fprintf(&b, "部署已中止：%s已有 frps 或端口冲突（未对%s做任何修改）\n发现的问题:\n", e.Scan.hostWord(), e.Scan.hostWord())
	for _, c := range e.Scan.Conflicts {
		fmt.Fprintf(&b, "  - %s\n", c.Message)
	}
	b.WriteString("处理建议:\n")
	if e.Scan.HasHardConflicts() {
		b.WriteString("  · 被其他程序占用的端口不能用 --force 覆盖: 请更换端口，或先在" + e.Scan.hostWord() + "停止占用端口的程序\n")
	}
	if e.Scan.HasSoftConflicts() && !e.Force {
		login := fmt.Sprintf("frpdeck server login --host %s", e.Scan.loginHost())
		if e.Scan.Local {
			login = "frpdeck server login --local"
			if e.Scan.Host != "" && e.Scan.Host != LocalHost {
				login += " --host " + e.Scan.Host
			}
		}
		fmt.Fprintf(&b, "  · 想改为管理已有的 frps: %s（填它的 Dashboard 账号密码）\n", login)
		b.WriteString("  · 确认要继续部署: 加 --force（与本次部署冲突的旧 frps 会被停用，被替换的文件先备份到 安装目录/backup-<时间>/）\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (e *ServerExistsError) Unwrap() error { return ErrServerExists }

// hostWord names the machine that was probed in a message: this machine for a
// local deploy, the target host for one over SSH.
func hostWord(local bool) string {
	if local {
		return "本机"
	}
	return "目标机"
}

func (sc *ServerScan) hostWord() string { return hostWord(sc.Local) }

// loginHost is the address to give `server login` for the probed machine.
func (sc *ServerScan) loginHost() string {
	if sc.Host != "" {
		return sc.Host
	}
	return "<host>"
}

// HasHardConflicts reports whether some conflict cannot be forced through.
func (sc *ServerScan) HasHardConflicts() bool {
	for _, c := range sc.Conflicts {
		if c.Hard {
			return true
		}
	}
	return false
}

// HasSoftConflicts reports whether some conflict can be forced through.
func (sc *ServerScan) HasSoftConflicts() bool {
	for _, c := range sc.Conflicts {
		if !c.Hard {
			return true
		}
	}
	return false
}

// methodsLine lists the detection methods that ran, for the log.
func (sc *ServerScan) methodsLine() string {
	ok := []string{"进程"}
	var missing []string
	for _, c := range sc.Checks {
		switch c.Status {
		case "ok":
			ok = append(ok, checkLabel(c.Name))
		case "skip":
			missing = append(missing, checkLabel(c.Name))
		}
	}
	line := "探查方式: " + strings.Join(ok, " / ")
	if len(missing) > 0 {
		line += "（" + sc.hostWord() + "未安装: " + strings.Join(missing, "、") + "）"
	}
	if sc.Privileged {
		return line + "，以 root 权限"
	}
	return line + "，非 root 权限"
}

// ---- running the probe ----

func buildScanScript(ports []int, dashPort int, installDir, serviceName string, opts ScanOptions) string {
	ps := make([]string, 0, len(ports))
	for _, p := range ports {
		ps = append(ps, strconv.Itoa(p))
	}
	extra := make([]string, 0, len(opts.ExtraUnitDirs))
	for _, d := range opts.ExtraUnitDirs {
		extra = append(extra, `"`+dq(d)+`"`)
	}
	budget := defaultFindTimeout
	if opts.FindTimeout != 0 {
		budget = opts.FindTimeout
	}
	secs := int(budget / time.Second)
	if secs < 0 {
		secs = 0 // negative: skip the filesystem passes
	}
	return strings.NewReplacer(
		`REQ="__PORTS__"`, `REQ="`+strings.Join(ps, " ")+`"`,
		`DASH=__DASH__`, fmt.Sprintf("DASH=%d", dashPort),
		`INSTALL="__INSTALL__"`, `INSTALL="`+dq(installDir)+`"`,
		`UNIT="__UNIT__"`, `UNIT="`+dq(serviceName)+`"`,
		`UNIT_EXTRA=(__UNIT_EXTRA__)`, `UNIT_EXTRA=(`+strings.Join(extra, " ")+`)`,
		`FIND_TIMEOUT=__FIND_TIMEOUT__`, fmt.Sprintf("FIND_TIMEOUT=%d", secs),
	).Replace(scanScript)
}

// root, so it runs through sudo when possible and otherwise falls back to what
// the user running it may see (reported in Privileged and Warnings). The findings
// are not assessed; the caller knows the deploy intent and the local store.
func ScanExisting(ctx context.Context, r remoteRunner, req ServerRequest, sudoPass string, opts ScanOptions) (*ServerScan, error) {
	script := buildScanScript(requestedPorts(req), req.DashboardPort, req.InstallDir, req.ServiceName, opts)
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	res, err := r.RunSudo(ctx, script, sudoPass)
	privileged := true
	if errors.Is(err, sshx.ErrSudoPasswordRequired) {
		// No sudo without a password: still collect what the SSH user can see.
		privileged = false
		res, err = r.Run(ctx, "bash -lc "+sq(script))
	}
	if err != nil {
		return nil, fmt.Errorf("无法在%s执行探查脚本: %w", hostWord(req.Local), err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("探查脚本异常退出 (exit %d): %s", res.ExitCode, clip(oneLine(res.Output()), 300))
	}
	sc, err := parseScanOutput(res.Stdout)
	if err != nil {
		return nil, err
	}
	sc.Host, sc.Privileged, sc.Local = req.Host, privileged, req.Local
	if !privileged {
		sc.Warnings = append(sc.Warnings, "非 root 探查：其他用户进程的归属、容器和部分系统目录可能不可见")
	}
	for _, c := range sc.Checks {
		switch c.Status {
		case "fail":
			sc.Warnings = append(sc.Warnings, checkLabel(c.Name)+" 探查失败: "+c.Detail)
		case "partial":
			sc.Warnings = append(sc.Warnings, checkLabel(c.Name)+" 探查不完整: "+c.Detail)
		}
	}
	sc.Methods = sc.methodsLine()
	return sc, nil
}

// ProbeServer is the probe as used by an SSH connection test: the same
// read-only scan and assessment a deploy would run, with the deploy defaults
// filled in for whatever the request left unset.
func ProbeServer(ctx context.Context, st *store.Store, r remoteRunner, req ServerRequest) (*ServerScan, error) {
	if strings.TrimSpace(req.BackupID) != "" && st != nil {
		if bak, err := LoadBackupForDeploy(st, req.BackupID); err == nil {
			applyBackupToRequest(&req, bak)
		}
	}
	if req.BindPort == 0 {
		req.BindPort = 7000
	}
	if req.DashboardPort == 0 {
		req.DashboardPort = 7500
	}
	if req.InstallDir == "" {
		req.InstallDir = "/opt/frpdeck-frps"
	}
	if req.ServiceName == "" {
		req.ServiceName = "frps"
	}
	if req.SudoPassword == "" {
		req.SudoPassword = req.SSHPassword
	}
	sc, err := ScanExisting(ctx, r, req, req.SudoPassword, ScanOptions{})
	if err != nil {
		return nil, err
	}
	sc.Assess(req, KnownNodeForHost(st, req.Host, req.Local))
	return sc, nil
}

// ---- parsing the record stream ----

const fieldUS = "\x1f"

func parseScanOutput(out string) (*ServerScan, error) {
	sc := ServerScan{
		Processes:  []ScanProcess{},
		Ports:      []ScanPort{},
		Units:      []ScanUnit{},
		Containers: []ScanContainer{},
		Boot:       []ScanBoot{},
		Packages:   []ScanPackage{},
		Files:      []ScanFile{},
		Dashboards: []ScanDashboard{},
		Checks:     []ScanCheck{},
	}
	began, ended := false, false
	seenPort := map[[2]int]bool{}
	seenFile := map[string]bool{}
	seenHubUnit := map[string]bool{}
	seenHubFile := map[string]bool{}
	seenHubPort := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !began {
			if strings.HasPrefix(line, "BEGIN"+fieldUS) {
				began = true
			}
			continue
		}
		if line == "END" {
			ended = true
			break
		}
		f := strings.Split(line, fieldUS)
		if len(f) < 2 {
			continue
		}
		get := func(i int) string {
			if i < len(f) {
				return f[i]
			}
			return ""
		}
		switch f[0] {
		case "meta":
			sc.User = get(2)
		case "check":
			sc.Checks = append(sc.Checks, ScanCheck{Name: get(1), Status: get(2), Detail: get(3)})
		case "proc":
			if len(f) < 10 || len(sc.Processes) >= 200 {
				continue
			}
			p := ScanProcess{PID: scanAtoi(get(1)), User: get(2), Exe: get(4), Args: get(5), Verified: get(6), Container: get(7), Via: get(9)}
			if scope, name, ok := strings.Cut(get(8), ":"); ok {
				p.UnitScope, p.Unit = scope, name
			}
			sc.Processes = append(sc.Processes, p)
		case "listen":
			if len(f) < 5 {
				continue
			}
			key := [2]int{scanAtoi(get(1)), scanAtoi(get(2))}
			if seenPort[key] {
				continue
			}
			seenPort[key] = true
			sc.Ports = append(sc.Ports, ScanPort{Port: key[0], PID: key[1], Process: get(3), Addr: get(4)})
		case "unit":
			if len(f) < 11 {
				continue
			}
			u := ScanUnit{Scope: get(1), Name: get(2), Load: get(3), Active: get(4), FileState: get(5), Fragment: get(6), ExecStart: get(7), Desc: get(8), Owner: get(9), MainPID: scanAtoi(get(11))}
			u.Config, u.CfgPorts = parseCfgRef(get(10))
			if u.Fragment == "-" {
				u.Fragment = ""
			}
			replaced := false
			for i := range sc.Units {
				x := &sc.Units[i]
				if x.Scope == u.Scope && x.Name == u.Name && x.Owner == u.Owner && x.Load == "-" {
					*x = u // runtime state for a unit first seen in its file alone
					replaced = true
					break
				}
			}
			if !replaced {
				sc.Units = append(sc.Units, u)
			}
		case "namesake":
			if len(f) >= 9 {
				n := ScanUnit{Scope: get(1), Name: get(2), Load: get(3), Active: get(4), FileState: get(5), Fragment: get(6), ExecStart: get(7), Desc: get(8)}
				if n.Fragment == "-" {
					n.Fragment = ""
				}
				sc.Namesake = &n
			}
		case "container":
			if len(f) < 9 {
				continue
			}
			c := ScanContainer{Runtime: get(1), ID: get(2), Name: get(3), Image: get(4), State: get(5), Restart: get(6), Command: get(8)}
			_ = json.Unmarshal([]byte(get(7)), &c.Ports)
			sc.Containers = append(sc.Containers, c)
		case "package":
			if len(f) >= 4 {
				sc.Packages = append(sc.Packages, ScanPackage{Manager: get(1), Name: get(2), Version: get(3)})
			}
		case "dir":
			if p := get(1); p != "" && !seenFile[p] {
				seenFile[p] = true
				sc.Files = append(sc.Files, ScanFile{Kind: "dir", Path: p})
			}
		case "file":
			if len(f) < 8 || len(sc.Files) >= 300 {
				continue
			}
			p := get(2)
			if p == "" || seenFile[p] {
				continue
			}
			seenFile[p] = true
			size, mtime, _ := strings.Cut(get(4), " ")
			cfg, ports := parsePortLines(get(5))
			pkg := get(6)
			if pkg == "-" {
				pkg = ""
			}
			sc.Files = append(sc.Files, ScanFile{
				Kind: get(1), Path: p, Verified: get(3), Size: int64(scanAtoi(size)), Modified: int64(scanAtoi(mtime)),
				Cfg: cfg, Ports: ports, Pkg: pkg, Version: get(7),
			})
		case "boot":
			if len(f) >= 5 {
				sc.Boot = append(sc.Boot, ScanBoot{Kind: get(1), Target: get(2), State: get(3), Detail: get(4)})
			}
		case "http":
			if len(f) >= 6 {
				sc.Dashboards = append(sc.Dashboards, ScanDashboard{Port: scanAtoi(get(2)), Code: scanAtoi(get(3)), Auth: get(4), Body: get(5)})
			}
		case "hubunit":
			if len(f) >= 5 {
				name := get(1)
				if name != "" && !seenHubUnit[name] {
					seenHubUnit[name] = true
					sc.HubUnits = append(sc.HubUnits, ScanHubUnit{
						Name:      name,
						Active:    get(2),
						Fragment:  get(3),
						ExecStart: get(4),
						Desc:      get(5),
					})
				}
			}
		case "hubproc":
			if len(f) >= 4 {
				sc.HubProcs = append(sc.HubProcs, ScanHubProc{PID: scanAtoi(get(1)), Exe: get(2), Args: get(3)})
			}
		case "hubfile":
			if p := get(1); p != "" && !seenHubFile[p] {
				seenHubFile[p] = true
				sc.HubFiles = append(sc.HubFiles, ScanHubFile{Path: p, ListenAddr: get(2)})
			}
		case "hubhttp":
			if port := scanAtoi(get(1)); port > 0 && !seenHubPort[port] {
				seenHubPort[port] = true
				sc.HubPorts = append(sc.HubPorts, port)
			}
		}
	}
	if !began || !ended {
		return nil, fmt.Errorf("探查脚本输出不完整 (begin=%v end=%v)", began, ended)
	}
	sort.SliceStable(sc.Files, func(i, j int) bool { return sc.Files[i].Path < sc.Files[j].Path })
	return &sc, nil
}

// parseCfgRef reads "path|key=value,key=value" emitted for a unit.
func parseCfgRef(s string) (string, []int) {
	cfg, ports, _ := strings.Cut(s, "|")
	_, nums := parsePortLines(ports)
	return strings.TrimSpace(cfg), nums
}

// parsePortLines reads "bindPort=7000,port=7500,".
func parsePortLines(s string) ([]string, []int) {
	var cfg []string
	var ports []int
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		cfg = append(cfg, tok)
		if _, v, ok := strings.Cut(tok, "="); ok {
			if n := scanAtoi(strings.TrimSpace(v)); n > 0 && n <= 65535 {
				ports = append(ports, n)
			}
		}
	}
	return cfg, ports
}

// ---- assessment relative to the intended deploy ----

// frpcOnly reports whether the text speaks of an frp client but never of a server.
func frpcOnly(text string) bool {
	l := strings.ToLower(text)
	return !strings.Contains(l, "frp") || (strings.Contains(l, "frpc") && !strings.Contains(l, "frps"))
}

// Assess classifies the raw findings against the intended deploy and fills
// Conflicts and Summary. Only what would interfere with the new service blocks
// the deploy: the same service name, a requested port, files in the install
// dir, or something that would start another frps later. An frps that clearly
// runs beside it is reported but left alone. "Deployed by frpdeck" is decided
// by the remote unit's Description, never by the local store: nodes added with
// `server login` carry a default service name there too.
func (sc *ServerScan) Assess(req ServerRequest, known *store.Node) {
	target := req.ServiceName + ".service"
	reqPorts := requestedPorts(req)
	sc.Conflicts = nil
	sc.Existing, sc.InPlace, sc.Coexisting = false, false, false
	sc.HubDetected, sc.AlreadyDeployed = false, false
	sc.StaleFiles, sc.KnownNode = nil, ""
	if known != nil && known.Host == req.Host {
		sc.KnownNode = fmt.Sprintf("%s（服务 %s）", known.Name, known.ServiceName)
	}

	for i := range sc.Processes {
		sc.Processes[i].FRPS = sc.Processes[i].Verified == "frps" || sc.Processes[i].Verified == "unknown"
	}
	for i := range sc.Units {
		u := &sc.Units[i]
		// Do not classify frpdeck-hub companion units as frps units; record them under HubUnits instead.
		if isHubUnit(u.Name, u.Desc, u.ExecStart) {
			sc.HubDetected = true
			if !sc.hasHubUnit(u.Name) {
				sc.HubUnits = append(sc.HubUnits, ScanHubUnit{
					Name:      u.Name,
					Active:    u.Active,
					Fragment:  u.Fragment,
					ExecStart: u.ExecStart,
					Desc:      u.Desc,
				})
			}
			continue
		}
		text := u.Name + " " + u.Desc + " " + u.ExecStart
		// A unit that runs a server process as its main process is a server unit whatever it is
		// called: a renamed binary under a service of another name says frp nowhere else.
		// Its main process only: an frps started by cron or a getty lives in their cgroups.
		runs := sc.unitRunsServer(u)
		if frpcOnly(text) && !runs {
			continue
		}
		u.FRPS = true
		u.Ambiguous = !strings.Contains(strings.ToLower(text), "frps") && !runs
		u.Live, u.AutoStart = unitIsActive(*u), unitIsEnabled(*u)
		if u.Config == "" {
			if _, args := execCommand(u.ExecStart); len(args) > 0 {
				u.Config = configArg(args)
			}
		}
		u.Ours = containsI(u.Desc, "frpdeck")
		bin, _ := execCommand(u.ExecStart)
		// In place only when it is the same installation: ours, same service name, same install dir.
		u.Target = u.Scope == "system" && u.Ours && sameUnit(u.Name, target) && (bin == "" || underDir(bin, req.InstallDir))
	}

	for i := range sc.Processes {
		p := &sc.Processes[i]
		if !p.FRPS {
			continue
		}
		if u := sc.unitByName(p.UnitScope, p.Unit); u != nil && (u.FRPS || u.Ambiguous) {
			p.Ours, p.Target = u.Ours, u.Target
		}
		if p.Target {
			sc.InPlace = true
		}
	}

	for i := range sc.Containers {
		c := &sc.Containers[i]
		c.Live = c.State == "running"
		c.AutoStart = c.Restart == "always" || c.Restart == "unless-stopped"
		text := strings.ToLower(c.Image + " " + c.Name + " " + c.Command)
		switch {
		case strings.Contains(text, "frps"):
			c.FRPS = true
		case strings.Contains(text, "frp") && !strings.Contains(text, "frpc"):
			c.FRPS, c.Ambiguous = true, true
		}
	}
	// Server processes visible in a container the runtime's own listing did not tie to frp.
	for i := range sc.Processes {
		p := &sc.Processes[i]
		if !p.FRPS || p.Container == "" {
			continue
		}
		runtime, id, ok := strings.Cut(p.Container, ":")
		if !ok || len(id) < 12 {
			continue
		}
		for j := range sc.Containers {
			c := &sc.Containers[j]
			if c.Runtime == runtime && strings.HasPrefix(strings.ToLower(c.ID), strings.ToLower(id)) {
				c.FRPS, c.Ambiguous = true, false
				p.ContainerName = c.Name
				break
			}
		}
	}
	// An ambiguous unit whose visible processes are definitely not frps is not a server.
	for i := range sc.Units {
		u := &sc.Units[i]
		if !u.Ambiguous {
			continue
		}
		servers := 0
		for _, p := range sc.Processes {
			if p.UnitScope == u.Scope && p.Unit == u.Name && p.FRPS {
				servers++
			}
		}
		if servers == 0 && sc.unitHasNonFRPSProcess(u) {
			u.FRPS = false
		}
	}

	for i := range sc.Boot {
		b := &sc.Boot[i]
		switch b.Kind {
		case "sysv":
			b.FRPS = strings.TrimSpace(b.Detail) != ""
			b.Enabled = b.State == "executable"
		case "rc", "runit", "openrc":
			b.FRPS = !frpcOnly(path.Base(b.Target))
			b.Enabled = true
		case "supervisor":
			b.FRPS = true
			b.Enabled = strings.Contains(strings.ToUpper(b.Target), "RUNNING")
		case "supervisor-conf", "cron":
			b.FRPS = strings.TrimSpace(b.Detail) != ""
			switch {
			case b.Kind == "supervisor-conf":
				b.Enabled = !containsI(b.Detail, "autostart=false") && !containsI(b.Detail, "autostart = false")
			case path.Base(b.Target) == "rc.local":
				b.Enabled = true
			default:
				b.Enabled = b.State == "1"
			}
		}
	}

	for i := range sc.Files {
		f := &sc.Files[i]
		switch f.Kind {
		case "config", "dir":
			f.FRPS = true
		case "bin":
			f.FRPS = f.Verified != "no"
		case "unitfile":
			f.FRPS = !frpcOnly(path.Base(f.Path))
		}
	}
	sc.Existing = sc.hasServer()
	if len(sc.HubUnits) > 0 || len(sc.HubProcs) > 0 || len(sc.HubFiles) > 0 || len(sc.HubPorts) > 0 {
		sc.HubDetected = true
	}
	for i := range sc.Ports {
		sc.Ports[i].Requested = containsInt(reqPorts, sc.Ports[i].Port)
	}

	add := func(kind string, hard bool, format string, a ...any) {
		sc.Conflicts = append(sc.Conflicts, ScanConflict{Kind: kind, Hard: hard, Message: fmt.Sprintf(format, a...)})
	}

	// ---- what blocks the deploy ----

	// The ports this deploy is about to bind.
	for _, port := range reqPorts {
		var others, frpsNotes []string
		soft, unknown := false, false
		published := sc.containerPublishing(port)
		if published != nil && !(published.Live || published.AutoStart) {
			published = nil
		}
		for _, o := range sc.listeners(port) {
			p := sc.processByPID(o.PID)
			switch {
			case o.PID == 0:
				unknown = true
			case p != nil && p.Target:
				// the service being updated in place
			case p != nil && p.FRPS:
				soft = true
				frpsNotes = append(frpsNotes, fmt.Sprintf("frps (pid %d)", o.PID))
			case p == nil && published != nil && isPortProxy(o.Process):
				// docker-proxy / rootlessport in front of the container, reported below
			default:
				others = append(others, fmt.Sprintf("%s (pid %d)", orDash(o.Process), o.PID))
			}
		}
		if published != nil {
			soft = true
			frpsNotes = append(frpsNotes, fmt.Sprintf("%s 容器 %s 的端口映射", published.Runtime, orDash(published.Name)))
		}
		switch {
		case len(others) > 0:
			add("port", true, "端口 %d 已被其他程序占用: %s", port, strings.Join(others, "、"))
		case soft:
			add("port", false, "端口 %d 已被已有 frps 占用: %s", port, strings.Join(frpsNotes, "、"))
		case unknown && sc.Privileged:
			add("port", true, "端口 %d 已被占用，但无法识别所属进程", port)
		case unknown:
			add("port", false, "端口 %d 已被占用，但非 root 探查看不到是谁在用（提供 sudo 密码重新探查可以确认）", port)
		}
	}

	// systemd units: the name being reused, or a service in the way.
	for _, u := range sc.Units {
		if !u.FRPS || u.Target {
			continue
		}
		bin, _ := execCommand(u.ExecStart)
		sameName := u.Scope == "system" && sameUnit(u.Name, target)
		switch {
		case sameName && !u.Ours:
			add("unit", false, "同名服务 %s 已存在且并非本工具部署，继续会覆盖它（%s）", u.Name, shortExec(u.ExecStart))
		case sameName && u.Ours:
			add("unit", false, "服务名 %s 已被本工具部署的另一套 frps 使用（%s），继续会把它改为指向 %s", u.Name, shortExec(u.ExecStart), req.InstallDir)
		case sc.unitHoldsPort(u, reqPorts):
			add("unit", false, "%s服务 %s 正占用本次部署的端口（%s）", u.where(), u.Name, shortExec(u.ExecStart))
		case len(intersect(u.CfgPorts, reqPorts)) > 0:
			add("unit", false, "%s服务 %s 的配置使用了本次部署的端口（%s）", u.where(), u.Name, shortExec(u.ExecStart))
		case (bin != "" && underDir(bin, req.InstallDir)) || underDir(u.Config, req.InstallDir):
			add("unit", false, "%s服务 %s 的程序或配置位于安装目录 %s 内，继续会覆盖它", u.where(), u.Name, req.InstallDir)
		}
	}
	// The service name is about to be registered: an unrelated service of that name would be replaced.
	if n := sc.namesakeClash(req); n != nil {
		add("unit", false, "服务名 %s 已被占用: %s（不是 frps 服务端），继续部署会替换它", n.Name, namesakeDesc(n))
	}

	// Processes started outside systemd and containers, running from the install dir.
	for _, p := range sc.Processes {
		if p.FRPS && !p.Target && underDir(p.Exe, req.InstallDir) {
			add("process", false, "有 frps 进程正从安装目录 %s 运行: pid %d", req.InstallDir, p.PID)
		}
	}

	// Anything that would start another frps later.
	for _, b := range sc.Boot {
		if b.FRPS {
			add("boot", false, "已有会启动 frps 的%s: %s", bootKindLabel(b.Kind), b.Target)
		}
	}

	// A dashboard answering where ours is about to listen, with no listener seen on the port.
	for _, d := range sc.Dashboards {
		if d.IsFRPS() && containsInt(reqPorts, d.Port) && len(sc.listeners(d.Port)) == 0 {
			add("dashboard", false, "%s %d 端口上已有 frps Dashboard 在响应，但未发现对应的监听进程", sc.hostWord(), d.Port)
		}
	}

	// Strict no-duplicate-deployment guard: when Hub mode or NoRedeploy is enabled,
	// refuse any deployment on a host that already has frpdeck-hub or frps installed.
	if req.EnableHub || req.NoRedeploy {
		if sc.HubDetected || sc.InPlace || sc.Existing {
			sc.AlreadyDeployed = true
			if sc.HubDetected {
				add("deployed", true, "%s已部署 frpdeck-hub 控制服务，不可重复部署（请直接用账号密码登录或通过 SSH 注册新账号，如需重装请先通过 SSH 卸载回收）", sc.hostWord())
			} else if sc.InPlace {
				add("deployed", true, "%s已部署本工具管理的 frps 服务 (%s)，不可重复部署（如需重装请先通过 SSH 卸载回收）", sc.hostWord(), target)
			} else {
				add("deployed", true, "%s检测到已有 frps 服务或安装文件，不可重复部署（请先清理或通过 SSH 卸载回收后再部署）", sc.hostWord())
			}
		}
	}

	// Old frps files sitting in the install dir: backed up before the install, never a reason to stop.
	if !sc.InPlace {
		for _, f := range sc.Files {
			if f.FRPS && f.Kind != "dir" && underDir(f.Path, req.InstallDir) && !inBackupDir(f.Path, req.InstallDir) {
				sc.StaleFiles = append(sc.StaleFiles, f.Path)
			}
		}
	}

	sc.Summary = sc.summaryLines(req)
}

// hasServer reports whether any finding is a trace of an frps server, after
// classification: a unit, a process, a container, an autostart entry, a file or
// a package that is not a client only.
func (sc *ServerScan) hasServer() bool {
	has := func(ok func(int) bool, n int) bool {
		for i := 0; i < n; i++ {
			if ok(i) {
				return true
			}
		}
		return false
	}
	return has(func(i int) bool { return sc.Units[i].FRPS }, len(sc.Units)) ||
		has(func(i int) bool { return sc.Processes[i].FRPS }, len(sc.Processes)) ||
		has(func(i int) bool { return sc.Containers[i].FRPS }, len(sc.Containers)) ||
		has(func(i int) bool { return sc.Boot[i].FRPS }, len(sc.Boot)) ||
		has(func(i int) bool { return sc.Files[i].FRPS }, len(sc.Files)) ||
		has(func(i int) bool { return !frpcOnly(sc.Packages[i].Name) }, len(sc.Packages))
}

func (u ScanUnit) where() string {
	if u.Scope != "user" {
		return "systemd "
	}
	if u.Owner != "" && u.Owner != "-" {
		return "systemd 用户级(" + u.Owner + ") "
	}
	return "systemd 用户级 "
}

// namesakeClash returns the service that already uses the service name of this deploy
// when it is no frps server (an frps of that name is handled as a unit conflict).
func (sc *ServerScan) namesakeClash(req ServerRequest) *ScanUnit {
	n := sc.Namesake
	if n == nil || n.Scope != "system" || !sameUnit(n.Name, req.ServiceName) || sc.unitByName("system", n.Name) != nil {
		return nil
	}
	return n
}

// namesakeDesc names the unrelated service in a few words: its description, or else its command.
func namesakeDesc(u *ScanUnit) string {
	if d := strings.TrimSpace(u.Desc); d != "" {
		return clip(d, 60)
	}
	if e := shortExec(u.ExecStart); e != "" {
		return clip(e, 60)
	}
	if u.Active == "active" {
		return "运行中"
	}
	return "状态 " + orDash(u.Load)
}

func procWhere(p ScanProcess) string {
	if p.Unit == "" {
		return ""
	}
	if p.UnitScope == "user" {
		return "用户级 unit " + p.Unit
	}
	return "unit " + p.Unit
}

func unitTag(ours, target bool) string {
	switch {
	case target:
		return "本工具部署，将就地更新"
	case ours:
		return "本工具部署的另一套服务"
	}
	return ""
}

func (sc *ServerScan) unitByName(scope, name string) *ScanUnit {
	for i := range sc.Units {
		if sc.Units[i].FRPS && sc.Units[i].Scope == scope && sc.Units[i].Name == name {
			return &sc.Units[i]
		}
	}
	return nil
}

func (sc *ServerScan) unitHasNonFRPSProcess(u *ScanUnit) bool {
	for _, p := range sc.Processes {
		if p.UnitScope == u.Scope && p.Unit == u.Name && !p.FRPS {
			return true
		}
	}
	return false
}

// unitRunsServer reports whether a server process seen by the probe is the main
// process of unit, i.e. the unit exists to run it.
func (sc *ServerScan) unitRunsServer(u *ScanUnit) bool {
	if u.MainPID <= 0 {
		return false
	}
	for _, p := range sc.Processes {
		if p.FRPS && p.PID == u.MainPID && p.UnitScope == u.Scope && p.Unit == u.Name {
			return true
		}
	}
	return false
}

func (sc *ServerScan) processByPID(pid int) *ScanProcess {
	if pid == 0 {
		return nil
	}
	for i := range sc.Processes {
		if sc.Processes[i].PID == pid {
			return &sc.Processes[i]
		}
	}
	return nil
}

// sameContainer compares two ids of one runtime: a process cgroup names a
// container by the first characters of its id, a listing by the whole id.
func sameContainer(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if len(a) > len(b) {
		a, b = b, a
	}
	return len(a) >= 12 && strings.HasPrefix(b, a)
}

// containerFor resolves "runtime:id" taken from a process cgroup to its container.
func (sc *ServerScan) containerFor(ref string) *ScanContainer {
	runtime, id, ok := strings.Cut(ref, ":")
	if !ok || len(id) < 12 {
		return nil
	}
	for i := range sc.Containers {
		c := &sc.Containers[i]
		if c.FRPS && c.Runtime == runtime && sameContainer(id, c.ID) {
			return c
		}
	}
	return nil
}

// containerPublishing returns the frps container that publishes host port.
func (sc *ServerScan) containerPublishing(port int) *ScanContainer {
	s := strconv.Itoa(port)
	for i := range sc.Containers {
		c := &sc.Containers[i]
		if !c.FRPS {
			continue
		}
		for _, binds := range c.Ports {
			for _, b := range binds {
				if b.HostPort == s {
					return c
				}
			}
		}
	}
	return nil
}

func (sc *ServerScan) listeners(port int) []ScanPort {
	var out []ScanPort
	for _, l := range sc.Ports {
		if l.Port == port {
			out = append(out, l)
		}
	}
	return out
}

// pidHoldsAny reports whether pid owns a listening socket on one of ports.
func (sc *ServerScan) pidHoldsAny(pid int, ports []int) bool {
	if pid == 0 {
		return false
	}
	for _, l := range sc.Ports {
		if l.PID == pid && containsInt(ports, l.Port) {
			return true
		}
	}
	return false
}

// unitHoldsPort reports whether a server process of the unit listens on a requested port.
func (sc *ServerScan) unitHoldsPort(u ScanUnit, ports []int) bool {
	for _, p := range sc.Processes {
		if p.FRPS && !p.Target && p.UnitScope == u.Scope && p.Unit == u.Name && sc.pidHoldsAny(p.PID, ports) {
			return true
		}
	}
	return false
}

// containerHoldsPort reports whether a server process of the container listens on a requested port.
func (sc *ServerScan) containerHoldsPort(c *ScanContainer, ports []int) bool {
	for _, p := range sc.Processes {
		if p.FRPS && !p.Target && sc.containerFor(p.Container) == c && sc.pidHoldsAny(p.PID, ports) {
			return true
		}
	}
	return false
}

// inPlacePorts returns the requested ports held by the service that is updated in
// place: it keeps running until its binary is replaced.
func (sc *ServerScan) inPlacePorts(ports []int) []int {
	var out []int
	for _, p := range sc.Processes {
		if p.Target {
			out = append(out, intersect(ports, sc.pidPorts(p.PID))...)
		}
	}
	return out
}

func (sc *ServerScan) pidPorts(pid int) []int {
	var out []int
	for _, l := range sc.Ports {
		if l.PID == pid && !containsInt(out, l.Port) {
			out = append(out, l.Port)
		}
	}
	return out
}

// inBackupDir reports whether path is one of frpdeck's own earlier backups.
func inBackupDir(p, installDir string) bool {
	rest, ok := strings.CutPrefix(p, strings.TrimSuffix(installDir, "/")+"/")
	return ok && strings.HasPrefix(rest, "backup-")
}

// ---- human-readable summary ----

var checkLabels = map[string]string{
	"ss": "端口 ss", "netstat": "端口 netstat", "listeners": "端口 /proc", "systemd": "systemd",
	"docker": "docker", "podman": "podman", "nerdctl": "nerdctl", "dpkg": "dpkg", "rpm": "rpm",
	"pacman": "pacman", "apk": "apk", "snap": "snap", "portage": "portage", "find": "文件遍历",
	"sweep": "改名二进制扫描", "openrc": "OpenRC", "supervisor": "supervisor", "http": "HTTP 指纹",
}

func checkLabel(name string) string {
	if l, ok := checkLabels[name]; ok {
		return l
	}
	return name
}

func bootKindLabel(kind string) string {
	switch kind {
	case "openrc":
		return " OpenRC 服务"
	case "sysv":
		return " SysV init 脚本"
	case "rc":
		return " SysV 启动链接"
	case "runit":
		return " runit 服务"
	case "supervisor", "supervisor-conf":
		return " supervisord 托管项"
	case "cron":
		return " crontab / rc.local 项"
	}
	return "自启项"
}

func (sc *ServerScan) summaryLines(req ServerRequest) []string {
	var lines, coexisting []string
	reqPorts := requestedPorts(req)

	for _, hu := range sc.HubUnits {
		lines = append(lines, fmt.Sprintf("frpdeck-hub 服务: %s (状态 %s) %s", hu.Name, orDash(hu.Active), shortExec(hu.ExecStart)))
	}
	for _, hp := range sc.HubProcs {
		lines = append(lines, fmt.Sprintf("frpdeck-hub 进程: pid %d %s", hp.PID, clip(oneLine(hp.Args), 100)))
	}
	for _, hf := range sc.HubFiles {
		extra := ""
		if hf.ListenAddr != "" {
			extra = " (监听 " + hf.ListenAddr + ")"
		}
		lines = append(lines, fmt.Sprintf("frpdeck-hub 文件: %s%s", hf.Path, extra))
	}
	for _, hp := range sc.HubPorts {
		lines = append(lines, fmt.Sprintf("frpdeck-hub 端口: %d 正在响应健康检查", hp))
	}

	for _, p := range sc.Processes {
		if !p.FRPS {
			continue
		}
		what := "frps"
		if p.Verified == "unknown" {
			what = "疑似 frps"
		}
		tags := []string{procWhere(p), unitTag(p.Ours, p.Target)}
		if p.ContainerName != "" {
			tags = append(tags, "容器 "+p.ContainerName)
		}
		if p.Exe != "" && p.Exe != "?" && path.Base(p.Exe) != "frps" {
			tags = append(tags, p.Exe)
		}
		lines = append(lines, fmt.Sprintf("运行进程: %s pid %d (%s) %s", what, p.PID, orDash(p.User), clip(oneLine(p.Args), 100))+tagSuffix(tags))
	}

	for _, u := range sc.Units {
		if !u.FRPS {
			continue
		}
		tags := []string{unitTag(u.Ours, u.Target)}
		if !u.Ours {
			tags = append(tags, "非本工具部署")
		}
		if u.Ambiguous {
			tags = append(tags, "名称含 frp，未发现服务端特征")
		}
		switch {
		case u.Live:
			tags = append(tags, "运行中")
		case u.Load != "" && u.Load != "-" && u.Load != "unknown":
			tags = append(tags, "已停止")
		}
		if u.AutoStart {
			tags = append(tags, "开机自启")
		}
		// The line already says systemd; only a user unit has more to say about where it is.
		where := ""
		if u.Scope == "user" {
			where = strings.TrimPrefix(u.where(), "systemd ")
		}
		lines = append(lines, fmt.Sprintf("systemd 服务: %s%s %s", where, u.Name, shortExec(u.ExecStart))+tagSuffix(tags))
		if len(sc.Conflicts) == 0 && (u.Live || u.AutoStart) && !u.Target {
			coexisting = append(coexisting, u.Name)
		}
	}
	if n := sc.namesakeClash(req); n != nil {
		tags := []string{"不是 frps 服务端"}
		if n.Active == "active" {
			tags = append(tags, "运行中")
		}
		lines = append(lines, "同名服务: systemd "+n.Name+" "+namesakeDesc(n)+tagSuffix(tags))
	}

	for _, c := range sc.Containers {
		if !c.FRPS {
			continue
		}
		state := orDash(c.State)
		if c.Live {
			state = "运行中"
		}
		tags := []string{c.publishedPortsText()}
		if c.Restart != "" {
			tags = append(tags, "restart="+c.Restart)
		}
		lines = append(lines, fmt.Sprintf("容器: %s %s (镜像 %s, %s)", c.Runtime, orDash(c.Name), c.Image, state)+tagSuffix(tags))
	}

	for _, b := range sc.Boot {
		tags := []string{bootKindLabel(b.Kind)}
		if b.Enabled {
			tags = append(tags, "已启用"+stateSuffix(b.State))
		} else {
			tags = append(tags, "未启用")
		}
		lines = append(lines, "自启项: "+b.Target+tagSuffix(tags))
		if b.Detail != "" {
			lines = append(lines, "          ↳ "+clip(b.Detail, 110))
		}
	}

	for _, p := range sc.Packages {
		if !frpcOnly(p.Name) {
			lines = append(lines, fmt.Sprintf("软件包: %s %s %s", p.Manager, p.Name, p.Version))
		}
	}

	var files []string
	for _, f := range sc.Files {
		if !f.FRPS || inBackupDir(f.Path, req.InstallDir) {
			continue
		}
		inDir := underDir(f.Path, req.InstallDir)
		if inDir && sc.InPlace {
			continue // the installation being updated
		}
		switch f.Kind {
		case "bin":
			desc := "frps 二进制"
			if f.Verified != "frps" {
				desc = "疑似 frps 二进制"
			}
			if f.Version != "" {
				desc += " v" + f.Version
			}
			if f.Size > 0 {
				desc += fmt.Sprintf(" %.1fMB", float64(f.Size)/(1<<20))
			}
			if f.Modified > 0 {
				desc += " " + time.Unix(f.Modified, 0).Format("2006-01-02")
			}
			if f.Pkg != "" {
				desc += "，属于软件包 " + f.Pkg
			}
			files = append(files, f.Path+" ("+desc+")")
		case "config":
			files = append(files, f.Path+" (配置"+cfgText(f.Cfg)+")")
		case "unitfile":
			files = append(files, f.Path+" (frp 的 unit 文件)")
		case "dir":
			files = append(files, f.Path+" (frp 目录)")
		}
	}
	for i, f := range files {
		if i == 12 {
			lines = append(lines, fmt.Sprintf("文件: … 另有 %d 个（详见 scan.files）", len(files)-12))
			break
		}
		lines = append(lines, "文件: "+f)
	}

	for _, d := range sc.Dashboards {
		if d.IsFRPS() {
			note := "已有 frps 面板"
			if d.Code == 200 {
				note = "已有 frps 面板（未设置密码！）"
			}
			lines = append(lines, fmt.Sprintf("HTTP 指纹: %s 127.0.0.1:%d → %s", sc.hostWord(), d.Port, note))
		}
	}

	if !sc.Existing {
		lines = append([]string{"未发现已有的 frps 服务端"}, lines...)
	}
	if len(coexisting) > 0 {
		lines = append(lines, "以上 "+strings.Join(coexisting, "、")+" 与本次部署的服务名、端口、安装目录均不冲突，将保留不动")
	}
	if len(sc.StaleFiles) > 0 {
		lines = append(lines, fmt.Sprintf("安装目录内已有 %d 个旧的 frps 文件，部署前会先备份", len(sc.StaleFiles)))
	}
	// With nothing in the way, every frps that is not the service being updated stays.
	sc.Coexisting = len(sc.Conflicts) == 0 && (len(coexisting) > 0 || sc.hasRunningFRPS())
	if len(reqPorts) > 0 {
		parts := make([]string, 0, len(reqPorts))
		for _, port := range reqPorts {
			parts = append(parts, fmt.Sprintf("%d=%s", port, sc.portOwnerText(port)))
		}
		lines = append(lines, "本次部署端口: "+strings.Join(parts, "    "))
	}
	if sc.KnownNode != "" {
		lines = append(lines, "管理器中已有"+sc.hostWord()+"的节点: "+sc.KnownNode)
	}
	return lines
}

// hasRunningFRPS reports whether an frps is up, or would come up by itself, that
// is not the service a deploy updates in place.
func (sc *ServerScan) hasRunningFRPS() bool {
	for _, p := range sc.Processes {
		if p.FRPS && !p.Target {
			return true
		}
	}
	for _, c := range sc.Containers {
		if c.FRPS && (c.Live || c.AutoStart) {
			return true
		}
	}
	return false
}

func (sc *ServerScan) portOwnerText(port int) string {
	ls := sc.listeners(port)
	if len(ls) == 0 {
		if c := sc.containerPublishing(port); c != nil {
			return fmt.Sprintf("映射给了 %s 容器 %s", c.Runtime, orDash(c.Name))
		}
		return "空闲"
	}
	var parts []string
	for _, o := range ls {
		switch {
		case o.PID == 0:
			parts = append(parts, "已被占用 (所属进程不可见)")
		case o.Process != "":
			parts = append(parts, fmt.Sprintf("%s (pid %d)", o.Process, o.PID))
		default:
			parts = append(parts, fmt.Sprintf("pid %d", o.PID))
		}
	}
	return strings.Join(parts, "、")
}

func (c ScanContainer) publishedPortsText() string {
	var out []string
	for cport, binds := range c.Ports {
		for _, b := range binds {
			if b.HostPort != "" {
				out = append(out, b.HostPort+"→"+cport)
			}
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return ""
	}
	if len(out) > 6 {
		return "端口 " + strings.Join(out[:6], ", ") + "…"
	}
	return "端口 " + strings.Join(out, ", ")
}

// ---- forced takeover ----

var (
	unitNameRe   = regexp.MustCompile(`^[A-Za-z0-9:\\._@-]+\.service$`)
	ownerNameRe  = regexp.MustCompile(`^[a-z_][a-z0-9_-]*\$?$`)
	containerID  = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	supervisorNm = regexp.MustCompile(`^[A-Za-z0-9_:.\-]+$`)
)

// takeoverPlan is what a forced deploy has to take out of the way, and what it
// backs up first. Only frps that collides with the new service is touched.
type takeoverPlan struct {
	Stop      []string    // system units to stop and disable
	Replace   []string    // system units to stop only: their name is being reused
	UserUnits []ScanUnit  // user units, stopped through the owner's session when possible
	Contain   [][2]string // runtime, container id
	PIDs      []int       // processes owned by no unit and no container
	Boot      []ScanBoot
	Backup    []string // existing files copied before anything is changed
	Retained  []string // frps found but left untouched
}

func (sc *ServerScan) takeoverPlan(req ServerRequest) *takeoverPlan {
	target := req.ServiceName + ".service"
	reqPorts := requestedPorts(req)
	p := &takeoverPlan{}
	seenUnit, seenContainer, backup := map[string]bool{}, map[string]bool{}, map[string]bool{}
	addBackup := func(paths ...string) {
		for _, f := range paths {
			if safeRemotePath(f) && !backup[f] {
				backup[f] = true
				p.Backup = append(p.Backup, f)
			}
		}
	}

	for _, u := range sc.Units {
		if !u.FRPS || u.Target {
			continue
		}
		bin, _ := execCommand(u.ExecStart)
		sameName := u.Scope == "system" && sameUnit(u.Name, target)
		collides := sc.unitHoldsPort(u, reqPorts) || len(intersect(u.CfgPorts, reqPorts)) > 0 ||
			(bin != "" && underDir(bin, req.InstallDir)) || underDir(u.Config, req.InstallDir)
		if !collides && !sameName {
			state := "已停止"
			if u.Live {
				state = "运行中"
			}
			if u.AutoStart {
				state += "，开机自启"
			}
			p.Retained = append(p.Retained, fmt.Sprintf("%s服务 %s（%s，与本次部署不冲突）", u.where(), u.Name, state))
			continue
		}
		addBackup(u.Fragment, u.Config)
		if u.Scope != "system" {
			p.UserUnits = append(p.UserUnits, u)
			continue
		}
		if !unitNameRe.MatchString(u.Name) || seenUnit[u.Name] {
			continue
		}
		seenUnit[u.Name] = true
		if sameName {
			p.Replace = append(p.Replace, u.Name)
		} else {
			p.Stop = append(p.Stop, u.Name)
		}
	}
	// An unrelated service of the deploy's name is stopped for the new unit; its unit file is kept.
	if n := sc.namesakeClash(req); n != nil && unitNameRe.MatchString(n.Name) && !seenUnit[n.Name] {
		seenUnit[n.Name] = true
		addBackup(n.Fragment)
		p.Replace = append(p.Replace, n.Name)
	}

	for i := range sc.Containers {
		c := &sc.Containers[i]
		if !c.FRPS {
			continue
		}
		hits := sc.containerHoldsPort(c, reqPorts)
		for _, port := range reqPorts {
			if sc.containerPublishing(port) == c {
				hits = true
			}
		}
		if !hits {
			if c.Live || c.AutoStart {
				state := orDash(c.State)
				if c.AutoStart {
					state += "，自动重启 " + c.Restart
				}
				p.Retained = append(p.Retained, fmt.Sprintf("%s 容器 %s（%s，与本次部署不冲突）", c.Runtime, orDash(c.Name), state))
			}
			continue
		}
		if isRuntime(c.Runtime) && containerID.MatchString(strings.ToLower(c.ID)) && !seenContainer[c.Runtime+c.ID] {
			seenContainer[c.Runtime+c.ID] = true
			p.Contain = append(p.Contain, [2]string{c.Runtime, c.ID})
		}
	}

	inPlanContainer := func(ref string) bool {
		runtime, id, ok := strings.Cut(ref, ":")
		if !ok || len(id) < 12 {
			return false
		}
		for _, c := range p.Contain {
			if runtime == c[0] && sameContainer(id, c[1]) {
				return true
			}
		}
		return false
	}
	// Server processes inside a container the runtime did not tie to frps (renamed image).
	for _, pr := range sc.Processes {
		if !pr.FRPS || pr.Target || !sc.pidHoldsAny(pr.PID, reqPorts) || sc.containerFor(pr.Container) != nil {
			continue
		}
		runtime, id, ok := strings.Cut(pr.Container, ":")
		if ok && isRuntime(runtime) && containerID.MatchString(id) && !seenContainer[runtime+id] {
			seenContainer[runtime+id] = true
			p.Contain = append(p.Contain, [2]string{runtime, id})
		}
	}

	for _, pr := range sc.Processes {
		if !pr.FRPS || pr.Target || pr.PID <= 1 {
			continue
		}
		if !sc.pidHoldsAny(pr.PID, reqPorts) && !underDir(pr.Exe, req.InstallDir) {
			continue
		}
		if (pr.UnitScope == "system" && seenUnit[pr.Unit]) || inPlanContainer(pr.Container) {
			continue // stopped together with its unit or container
		}
		p.PIDs = append(p.PIDs, pr.PID)
	}

	for _, b := range sc.Boot {
		if !b.FRPS {
			continue
		}
		p.Boot = append(p.Boot, b)
		if b.Kind == "cron" || b.Kind == "supervisor-conf" || b.Kind == "sysv" {
			addBackup(b.Target)
		}
	}

	addBackup(append([]string{
		filepath.Join(req.InstallDir, "frps"),
		filepath.Join(req.InstallDir, "frps.toml"),
		"/etc/systemd/system/" + target,
	}, sc.StaleFiles...)...)
	return p
}

// backupBlock returns script lines that copy the existing files among paths
// into dir on the target, keeping their absolute paths, and report each one.
// Every line the target prints for frpdeck starts with "TK ".
func backupBlock(dir string, paths []string) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	w("BK=" + sq(dir))
	w(`mkdir -p "$BK" || { say "无法创建备份目录: $BK"; exit 1; }`)
	if len(paths) > 0 {
		w(`for f in ` + sqList(paths) + `; do`)
		w(`  [ -f "$f" ] || continue`)
		w(`  mkdir -p "$BK$(dirname "$f")" && cp -a "$f" "$BK$f" || { say "备份失败: $f"; exit 1; }`)
		w(`  say "已备份: $f"`)
		w(`done`)
	}
	return b.String()
}

// buildTakeoverScript stops what collides with the new deploy, after copying
// everything that will be replaced or edited into backupDir.
func buildTakeoverScript(backupDir string, plan *takeoverPlan, summary []string) string {
	var b strings.Builder
	w := func(s string) { b.WriteString(s); b.WriteByte('\n') }
	w(`umask 077`)
	w(`say() { printf 'TK %s\n' "$1"; }`)
	b.WriteString(backupBlock(backupDir, plan.Backup))
	if len(summary) > 0 {
		w(`printf '%s\n' ` + sqList(summary) + ` > "$BK/scan.txt" 2>/dev/null || true`)
	}

	if len(plan.Stop)+len(plan.Replace) > 0 {
		w(`for u in ` + sqList(append(append([]string{}, plan.Stop...), plan.Replace...)) + `; do`)
		w(`  if systemctl stop "$u" >/dev/null 2>&1; then say "已停止服务: $u"; else say "停止服务未成功(可能未在运行): $u"; fi`)
		w(`done`)
	}
	if len(plan.Stop) > 0 {
		w(`for u in ` + sqList(plan.Stop) + `; do systemctl disable "$u" >/dev/null 2>&1 && say "已取消开机自启: $u"; done`)
	}

	if len(plan.Contain) > 0 {
		specs := make([]string, 0, len(plan.Contain))
		for _, c := range plan.Contain {
			specs = append(specs, c[0]+":"+c[1])
		}
		w(`for spec in ` + sqList(specs) + `; do`)
		w(`  rt=${spec%%:*}; id=${spec#*:}`)
		w(`  if "$rt" stop -t 10 "$id" >/dev/null 2>&1; then say "已停止容器: $rt ${id:0:12}"`)
		w(`    "$rt" update --restart=no "$id" >/dev/null 2>&1 || say "注意: 未能取消容器的自动重启: $rt ${id:0:12}"`)
		w(`  else say "未能停止容器: $rt ${id:0:12}（命令不可用或无权操作）"; fi`)
		w(`done`)
	}

	if len(plan.UserUnits) > 0 {
		specs := make([]string, 0, len(plan.UserUnits))
		for _, u := range plan.UserUnits {
			specs = append(specs, u.Owner+"|"+u.Name)
		}
		w(`for spec in ` + sqList(specs) + `; do`)
		w(`  o=${spec%%|*}; u=${spec#*|}; uid=$(id -u "$o" 2>/dev/null) || continue`)
		w(`  if [ -S "/run/user/$uid/bus" ]; then`)
		w(`    runuser -u "$o" -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user disable --now "$u" >/dev/null 2>&1 && say "已停止用户级服务: $u (用户 $o)" || say "停止用户级服务未成功: $u (用户 $o)"`)
		w(`  else say "未停止用户级服务: $u (用户 $o 的会话未运行，其进程将被直接结束)"; fi`)
		w(`done`)
	}

	if len(plan.PIDs) > 0 {
		pids := make([]string, 0, len(plan.PIDs))
		for _, pid := range plan.PIDs {
			pids = append(pids, strconv.Itoa(pid))
		}
		w(`PIDS="` + strings.Join(pids, " ") + `"; KILLED=" "`)
		w(`# A pid is only signalled while it still is an frps binary: pids get reused.`)
		w(`isfrps() { grep -a -q -m1 -F ` + sq(frpsSig) + ` "/proc/$1/exe" 2>/dev/null; }`)
		w(`alive() { [ -d "/proc/$1" ] && [ "$(awk '/^State:/{print $2}' "/proc/$1/status" 2>/dev/null)" != "Z" ]; }`)
		w(`for pid in $PIDS; do`)
		w(`  if isfrps "$pid" && kill "$pid" 2>/dev/null; then KILLED="$KILLED$pid "; say "已结束进程: pid $pid"`)
		w(`  else say "跳过 pid $pid: 已退出或无法确认是 frps"; fi`)
		w(`done`)
		w(`for i in 1 2 3 4 5 6 7 8 9 10; do`)
		w(`  alive_pids=""; for pid in $KILLED; do alive "$pid" && alive_pids="$alive_pids $pid"; done`)
		w(`  [ -z "$alive_pids" ] && break`)
		w(`  sleep 0.5`)
		w(`done`)
		w(`for pid in $alive_pids; do`)
		w(`  if isfrps "$pid" && kill -9 "$pid" 2>/dev/null; then say "已强制结束进程: pid $pid"; fi`)
		w(`done`)
	}

	var rcLinks, openrc, supNames, supConfs, cronFiles []string
	for _, b := range plan.Boot {
		switch b.Kind {
		case "rc", "runit":
			if plainRemotePath(b.Target) {
				rcLinks = append(rcLinks, b.Target)
			}
		case "openrc":
			if b.Target != "" && b.State != "" && len(b.Target) < 128 && len(b.State) < 32 &&
				!strings.ContainsAny(b.Target+b.State, " \t\n\r") {
				openrc = append(openrc, b.Target+":"+b.State)
			}
		case "supervisor":
			if name, _, _ := strings.Cut(b.Target, " "); supervisorNm.MatchString(name) {
				supNames = append(supNames, name)
			}
		case "supervisor-conf", "sysv":
			// A supervisord program file or an init script is disabled by renaming it.
			if plainRemotePath(b.Target) {
				supConfs = append(supConfs, b.Target)
			}
		case "cron":
			if plainRemotePath(b.Target) {
				cronFiles = append(cronFiles, b.Target)
			}
		}
	}
	if len(rcLinks) > 0 {
		w(`for l in ` + sqList(rcLinks) + `; do rm -f "$l" && say "已移除启动链接: $l"; done`)
	}
	if len(openrc) > 0 {
		w(`if command -v rc-update >/dev/null 2>&1; then`)
		w(`  for spec in ` + sqList(openrc) + `; do svc=${spec%%:*}; lvl=${spec#*:}`)
		w(`    rc-update del "$svc" "$lvl" >/dev/null 2>&1 && say "已从 OpenRC 启动项移除: $svc ($lvl)"`)
		w(`    rc-service "$svc" stop >/dev/null 2>&1 || true`)
		w(`  done`)
		w(`fi`)
	}
	if len(supNames) > 0 {
		w(`if command -v supervisorctl >/dev/null 2>&1; then`)
		w(`  for n in ` + sqList(supNames) + `; do supervisorctl stop "$n" >/dev/null 2>&1 && say "已停止 supervisord 程序: $n"; done`)
		w(`fi`)
	}
	if len(supConfs) > 0 {
		w(`for f in ` + sqList(supConfs) + `; do mv "$f" "$f.frpdeck-disabled" 2>/dev/null && say "已停用(改名): $f"; done`)
		w(`if command -v supervisorctl >/dev/null 2>&1; then supervisorctl reread >/dev/null 2>&1; supervisorctl update >/dev/null 2>&1 || true; fi`)
	}
	if len(cronFiles) > 0 {
		w(`for f in ` + sqList(cronFiles) + `; do sed -i -E 's/^([[:space:]]*[^#[:space:]][^#]*[Ff][Rr][Pp][Ss])/# [frpdeck 已停用] &/' "$f" && say "已注释其中的 frps 行: $f"; done`)
	}
	w(`exit 0`)
	return b.String()
}

// runTakeoverScript executes a takeover script and returns the lines it reported.
func runTakeoverScript(ctx context.Context, r remoteRunner, script, sudoPass string) ([]string, error) {
	res, err := r.RunSudo(ctx, script, sudoPass)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(res.Stdout, "\n") {
		if t, ok := strings.CutPrefix(strings.TrimSuffix(l, "\r"), "TK "); ok {
			lines = append(lines, t)
		}
	}
	if !res.OK() {
		return lines, fmt.Errorf("停用/备份脚本异常退出 (exit %d): %s", res.ExitCode, clip(oneLine(res.Output()), 300))
	}
	return lines, nil
}

// backupRemote copies the existing files among paths into dir on the target,
// keeping their absolute paths. Nothing else is touched.
func backupRemote(ctx context.Context, r remoteRunner, dir string, paths []string, sudoPass string) ([]string, error) {
	script := "umask 077\nsay() { printf 'TK %s\\n' \"$1\"; }\n" + backupBlock(dir, paths) + "exit 0\n"
	return runTakeoverScript(ctx, r, script, sudoPass)
}

// takeoverStoppedSomething reports whether a takeover script took at least one
// service, container or process down, as opposed to only copying backups: what
// a failed deploy afterwards has to tell the operator depends on it.
func takeoverStoppedSomething(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "已停止") || strings.HasPrefix(l, "已结束") || strings.HasPrefix(l, "已强制结束") {
			return true
		}
	}
	return false
}

// busyRemotePorts returns which of ports still have a TCP listener on the
// target. It reads /proc/net/tcp directly: no tooling is needed on the target
// and no privilege either, and an unreadable file is reported rather than
// mistaken for "free".
func busyRemotePorts(ctx context.Context, r remoteRunner, ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	set := make([]string, 0, len(ports))
	for _, p := range ports {
		set = append(set, strconv.Itoa(p))
	}
	script := `if [ ! -r /proc/net/tcp ]; then echo NOPROC; exit 0; fi
cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4 == "0A" { p = substr($2, index($2, ":") + 1); v = 0
  for (i = 1; i <= length(p); i++) v = v * 16 + index("0123456789ABCDEF", substr(p, i, 1)) - 1; print v }' | grep -Ex 'PORTSET' | sort -un || true`
	script = strings.Replace(script, "PORTSET", strings.Join(set, "|"), 1)
	res, err := r.Run(ctx, script)
	if err != nil {
		return nil, err
	}
	out := strings.TrimSpace(res.Stdout)
	if out == "NOPROC" {
		return nil, errors.New("无法读取目标机器上的 /proc/net/tcp，不能确认端口是否已释放")
	}
	var busy []int
	for _, l := range strings.Split(out, "\n") {
		if n := scanAtoi(l); containsInt(ports, n) {
			busy = append(busy, n)
		}
	}
	sort.Ints(busy)
	return busy, nil
}

// ---- helpers ----

func requestedPorts(req ServerRequest) []int {
	var ports []int
	seen := map[int]bool{}
	cands := []int{req.BindPort, req.DashboardPort, req.VhostHTTPPort, req.VhostHTTPSPort}
	if req.EnableHub {
		hp, dp, pp := resolveHubPorts(req)
		cands = append(cands, hp, dp, pp)
	}
	for _, p := range cands {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	return ports
}

func isHubUnit(name, desc, execStart string) bool {
	nl := strings.ToLower(name)
	dl := strings.ToLower(desc)
	el := strings.ToLower(execStart)
	if strings.HasSuffix(nl, "-hub.service") && (strings.Contains(dl, "frpdeck") || strings.Contains(el, "frpdeck") || strings.Contains(nl, "frp")) {
		return true
	}
	return strings.Contains(el, "frpdeck") && strings.Contains(el, " hub")
}

func (sc *ServerScan) hasHubUnit(name string) bool {
	for _, u := range sc.HubUnits {
		if sameUnit(u.Name, name) {
			return true
		}
	}
	return false
}

// KnownNodeForHost returns the stored node for host, or nil. A node reached the
// same way (locally or over SSH) is preferred over one reached the other way.
func KnownNodeForHost(st *store.Store, host string, local bool) *store.Node {
	if st == nil || host == "" {
		return nil
	}
	var found, other *store.Node
	_ = st.Read(func(state *store.State) error {
		for i := range state.Nodes {
			n := state.Nodes[i]
			if n.Host != host {
				continue
			}
			if n.Local == local {
				copied := *n // copy out: the state object is only valid inside Read
				found = &copied
				return nil
			}
			if other == nil {
				copied := *n
				other = &copied
			}
		}
		return nil
	})
	if found != nil {
		return found
	}
	return other
}

var (
	execArgvRe   = regexp.MustCompile(`argv\[\]=(.*?)(?: ; | *\} *$)`)
	execPathRe   = regexp.MustCompile(`path=([^ ;}]+)`)
	envAssignRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	sudoOperand  = map[string]bool{"-u": true, "-g": true, "-C": true, "-D": true, "-h": true, "-p": true, "-r": true, "-t": true, "-T": true, "--user": true, "--group": true, "--chdir": true, "--chroot": true, "--host": true, "--prompt": true}
	shellCluster = regexp.MustCompile(`^-[a-zA-Z]*[a-zA-Z]c$`)
)

// execCommand interprets an ExecStart value either in systemd's serialized form
// ("{ path=/x ; argv[]=/x -c y ; ... }") or as the raw body of a unit line, and
// returns the program it really starts with its own arguments.
func execCommand(execStart string) (bin string, args []string) {
	s := strings.TrimSpace(execStart)
	if s == "" {
		return "", nil
	}
	if m := execArgvRe.FindStringSubmatch(s); m != nil {
		if toks := strings.Fields(m[1]); len(toks) > 0 {
			return unwrapCommand(strings.TrimLeft(toks[0], "-+!@"), toks[1:])
		}
	}
	if strings.HasPrefix(s, "{") {
		if m := execPathRe.FindStringSubmatch(s); m != nil {
			return m[1], nil
		}
		return "", nil
	}
	toks := strings.Fields(strings.TrimPrefix(s, "ExecStart="))
	if len(toks) == 0 {
		return "", nil
	}
	return unwrapCommand(strings.TrimLeft(toks[0], "-+!@"), toks[1:])
}

// unwrapCommand takes off the wrappers a unit line commonly puts around a
// program: sudo with its options, env with its assignments, a shell's
// "-c command" and a leading exec. The words come from splitting on whitespace,
// so the command of a shell wrapper is read again with its quotes.
func unwrapCommand(bin string, args []string) (string, []string) {
	for range 4 {
		switch path.Base(bin) {
		case "sudo", "doas":
			j := 0
			for j < len(args) && args[j] != "--" && strings.HasPrefix(args[j], "-") {
				if sudoOperand[args[j]] {
					j++ // the option's operand
				}
				j++
			}
			if j < len(args) && args[j] == "--" {
				j++
			}
			if j >= len(args) {
				return bin, args
			}
			bin, args = args[j], args[j+1:]
		case "env":
			j := 0
			for j < len(args) {
				a := args[j]
				if a == "--" || envAssignRe.MatchString(a) {
					j++
					continue
				}
				if !strings.HasPrefix(a, "-") {
					break
				}
				j++
				if a == "-u" || a == "-C" || a == "-S" {
					j++
				}
			}
			if j >= len(args) {
				return bin, args
			}
			bin, args = args[j], args[j+1:]
		case "sh", "bash", "dash", "zsh", "ksh", "ash":
			k := -1
			for i, a := range args {
				if a == "-c" || shellCluster.MatchString(a) {
					k = i
					break
				}
			}
			if k < 0 || k+1 >= len(args) {
				return bin, args
			}
			toks := splitShellWords(strings.Join(args[k+1:], " "))
			if len(toks) == 1 && (strings.HasPrefix(args[k+1], `"`) || strings.HasPrefix(args[k+1], "'")) {
				// One quoted word holding spaces is the command line itself: sh -c "exec …".
				toks = splitShellWords(toks[0])
			}
			if len(toks) == 0 {
				return bin, args
			}
			bin, args = toks[0], toks[1:]
		case "exec":
			if len(args) == 0 {
				return bin, args
			}
			bin, args = args[0], args[1:]
		default:
			return bin, args
		}
	}
	return bin, args
}

// splitShellWords splits a command line the way a shell reads it: whitespace
// outside quotes separates words, quotes group them and are dropped.
func splitShellWords(s string) []string {
	var toks []string
	var cur strings.Builder
	inWord, quote := false, byte(0)
	flush := func() {
		if inWord {
			toks = append(toks, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			flush()
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return toks
}

func shortExec(execStart string) string {
	bin, args := execCommand(execStart)
	if bin == "" {
		return ""
	}
	return clip(strings.Join(append([]string{bin}, args...), " "), 120)
}

// configArg returns the config path named on an frps command line.
func configArg(args []string) string {
	cand := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "-c" || args[i] == "--config" {
			if i+1 < len(args) {
				return args[i+1]
			}
		}
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			return v
		}
		switch strings.ToLower(path.Ext(args[i])) {
		case ".toml", ".ini", ".yaml", ".yml", ".json", ".conf":
			cand = args[i]
		}
	}
	return cand
}

func unitIsActive(u ScanUnit) bool {
	return u.Active == "active" || u.Active == "activating" || u.Active == "reloading"
}

func unitIsEnabled(u ScanUnit) bool {
	s := u.FileState
	return strings.HasPrefix(s, "enabled") || strings.HasPrefix(s, "linked") || s == "alias"
}

// sameUnit compares unit names, adding the implicit .service suffix.
func sameUnit(a, b string) bool { return unitRef(a) == unitRef(b) }

func unitRef(n string) string {
	n = strings.TrimSpace(n)
	if n == "" {
		return ""
	}
	if !strings.Contains(path.Base(n), ".") {
		n += ".service"
	}
	return n
}

// isPortProxy reports whether a listener name is a container runtime port forwarder.
func isPortProxy(name string) bool {
	switch strings.ToLower(path.Base(name)) {
	case "docker-proxy", "rootlessport", "slirp4netns":
		return true
	}
	return false
}

func isRuntime(name string) bool {
	return name == "docker" || name == "podman" || name == "nerdctl"
}

func underDir(p, dir string) bool {
	if p == "" || dir == "" {
		return false
	}
	p, dir = path.Clean("/"+p), path.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+"/")
}

// safeRemotePath accepts an absolute path that can be put in a remote script.
func safeRemotePath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) < 4096 && strings.TrimSpace(p) == p && !strings.ContainsAny(p, "\x00\n\r\t")
}

// plainRemotePath accepts the paths a takeover removes, renames or edits in
// place. Every path is quoted, so this is a second line of defence: a path read
// from the target that carries shell syntax is not one frpdeck should touch.
func plainRemotePath(p string) bool {
	return safeRemotePath(p) && !strings.ContainsAny(p, " \"'`\\;$&|<>()*?[]{}!~#")
}

func intersect(a, b []int) []int {
	var out []int
	for _, x := range a {
		if containsInt(b, x) && !containsInt(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func exceptInts(xs, remove []int) []int {
	var out []int
	for _, x := range xs {
		if !containsInt(remove, x) {
			out = append(out, x)
		}
	}
	return out
}

func joinInts(xs []int) string {
	parts := make([]string, 0, len(xs))
	for _, x := range xs {
		parts = append(parts, strconv.Itoa(x))
	}
	return strings.Join(parts, ", ")
}

func cfgText(cfg []string) string {
	if len(cfg) == 0 {
		return ""
	}
	return ": " + strings.Join(cfg, ", ")
}

func stateSuffix(s string) string {
	if s == "" {
		return ""
	}
	return " " + s
}

func tagSuffix(tags []string) string {
	var kept []string
	for _, t := range tags {
		if strings.TrimSpace(t) != "" {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return "  [" + strings.Join(kept, " · ") + "]"
}

func containsI(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func scanAtoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// sqList quotes each item for the remote shell.
func sqList(items []string) string {
	q := make([]string, 0, len(items))
	for _, s := range items {
		q = append(q, sq(s))
	}
	return strings.Join(q, " ")
}

// dq quotes s for use inside double quotes in a bash script.
func dq(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")
	return r.Replace(s)
}

// Package cli implements the command-line and Agent-oriented JSON interface
// for frpdeck.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/embedded"
	"frpdeck/internal/skill"
	"frpdeck/internal/sshx"
	"frpdeck/internal/store"
	"frpdeck/internal/web"
)

const Version = "0.1.0"

// Exit codes stable for AI agents & automation scripts.
const (
	ExitOK       = 0
	ExitGeneral  = 1
	ExitUsage    = 2
	ExitAuth     = 3
	ExitNetwork  = 4
	ExitNotFound = 5
	ExitConflict = 6
)

type GlobalOpts struct {
	Home string
	JSON bool
}

// stdout and stderr are where the commands write; tests put their own in place.
var (
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
)

type Envelope struct {
	OK      bool   `json:"ok"`
	Data    any    `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Code    int    `json:"code,omitempty"`
	Details any    `json:"details,omitempty"` // structured payload of an error, e.g. details.scan
}

// scanDetails returns {"scan": ...} for errors that carry a pre-deploy probe.
func scanDetails(err error) any {
	var se *deploy.ServerExistsError
	if errors.As(err, &se) {
		return map[string]any{"scan": se.Scan}
	}
	return nil
}

func Run(args []string) int {
	opts, rest, err := extractGlobalFlags(args)
	if err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if len(rest) == 0 {
		printRootHelp()
		return ExitOK
	}

	cmd := rest[0]
	subArgs := rest[1:]

	switch cmd {
	case "help", "-h", "--help":
		printRootHelp()
		return ExitOK
	case "version":
		emb := embedded.Info()
		human := fmt.Sprintf("frpdeck %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		if emb.FrpVersion != "" && len(emb.FRPS) > 0 {
			human += fmt.Sprintf("内置服务端: frps v%s (%s)", emb.FrpVersion, strings.Join(emb.FRPS, ", "))
			if len(emb.Hub) > 0 {
				human += fmt.Sprintf(" + Hub (%s)", strings.Join(emb.Hub, ", "))
			}
			human += "\n"
		}
		return emitOK(opts, map[string]any{"version": Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "embedded": emb}, human)
	case "hub":
		return cmdHub(opts, subArgs)
	case "schema":
		return cmdSchema(opts, subArgs)
	case "skill":
		return cmdSkill(skill.MachineEnv(), opts, subArgs)
	}

	dir := opts.Home
	if dir == "" {
		dir = store.DefaultDir()
	}
	st, err := store.Open(dir)
	if err != nil {
		return emitErr(opts, ExitGeneral, fmt.Sprintf("初始化本地数据目录失败: %v", err))
	}
	svc := app.New(st)

	switch cmd {
	case "serve":
		return cmdServe(svc, opts, subArgs)
	case "auth":
		return cmdAuth(svc, opts, subArgs)
	case "settings":
		return cmdSettings(svc, opts, subArgs)
	case "server":
		return cmdServer(svc, opts, subArgs)
	case "client":
		return cmdClient(svc, opts, subArgs)
	default:
		return emitErr(opts, ExitUsage, fmt.Sprintf("未知命令 %q，运行 `frpdeck help` 或 `frpdeck schema --json` 查看可用命令", cmd))
	}
}

// extractGlobalFlags pulls --json / --home from anywhere in args so agents can
// place flags before or after subcommands interchangeably.
func extractGlobalFlags(args []string) (GlobalOpts, []string, error) {
	var opts GlobalOpts
	if v := os.Getenv("FRPDECK_JSON"); v == "1" || strings.EqualFold(v, "true") {
		opts.JSON = true
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			opts.JSON = true
		case a == "--home":
			if i+1 >= len(args) {
				return opts, nil, errors.New("--home 需要指定目录路径")
			}
			opts.Home = args[i+1]
			i++
		case strings.HasPrefix(a, "--home="):
			opts.Home = strings.TrimPrefix(a, "--home=")
		default:
			rest = append(rest, a)
		}
	}
	return opts, rest, nil
}

// ---------- serve ----------

func cmdServe(svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("serve")
	addr := fs.String("addr", "127.0.0.1:17500", "HTTP listen address")
	initPass := fs.String("admin-password", os.Getenv("FRPDECK_ADMIN_PASSWORD"), "Initialize admin password on first run")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if err := svc.Store.EnsureDirs(); err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	tok, err := svc.Store.EnsureAPIToken()
	if err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	if *initPass != "" {
		if init, _ := svc.AuthInitialized(); !init {
			if err := svc.SetupAdminPassword(*initPass); err != nil {
				return emitErr(opts, ExitUsage, err.Error())
			}
		}
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           web.NewServer(svc),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go svc.StartAutoStartClients(ctx, func(f string, a ...any) {
		fmt.Fprintf(stderr, "[autostart] "+f+"\n", a...)
	})

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	fmt.Fprintf(stderr, "frpdeck v%s listening on http://%s\n", Version, *addr)
	fmt.Fprintf(stderr, "Data dir : %s\n", svc.Store.Dir())
	fmt.Fprintf(stderr, "API token: %s (saved at %s)\n", tok, svc.Store.TokenPath())

	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	return ExitOK
}

// ---------- auth ----------

func cmdAuth(svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return emitErr(opts, ExitUsage, "用法: frpdeck auth <token|init-password|set-password>")
	}
	switch args[0] {
	case "token":
		tok, err := svc.Store.EnsureAPIToken()
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, map[string]any{"token": tok, "tokenPath": svc.Store.TokenPath()}, tok+"\n")
	case "init-password":
		fs := newFlagSet("auth init-password")
		pass := fs.String("password", "", "Admin password (min 6 chars)")
		if err := fs.Parse(args[1:]); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		if err := svc.SetupAdminPassword(*pass); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		return emitOK(opts, map[string]any{"initialized": true}, "管理员密码已初始化\n")
	case "set-password":
		fs := newFlagSet("auth set-password")
		oldP := fs.String("old", "", "Old password")
		newP := fs.String("new", "", "New password")
		if err := fs.Parse(args[1:]); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		if err := svc.ChangeAdminPassword(*oldP, *newP); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"updated": true}, "管理员密码已更新\n")
	default:
		return emitErr(opts, ExitUsage, "未知 auth 子命令: "+args[0])
	}
}

// ---------- settings ----------

func cmdSettings(svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 || args[0] == "get" {
		set, err := svc.Settings()
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, set, fmt.Sprintf("frpVersion=%s\nmirror=%s\n", set.FrpVersion, set.Mirror))
	}
	if args[0] == "set" {
		fs := newFlagSet("settings set")
		ver := fs.String("frp-version", "", "Default frp version")
		mirror := fs.String("mirror", "", "GitHub download mirror prefix")
		if err := fs.Parse(args[1:]); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		cur, _ := svc.Settings()
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "frp-version" {
				cur.FrpVersion = *ver
			}
			if f.Name == "mirror" {
				cur.Mirror = *mirror
			}
		})
		saved, err := svc.UpdateSettings(cur)
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, saved, "设置已更新\n")
	}
	return emitErr(opts, ExitUsage, "用法: frpdeck settings <get|set>")
}

// ---------- server ----------

func cmdServer(svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return emitErr(opts, ExitUsage, "用法: frpdeck server <deploy|scan|test-ssh|key-info|login|list|get|update|credentials|status|clear-offline|service|logs|config-get|config-set|probe|delete>")
	}
	ctx := context.Background()
	switch args[0] {
	case "deploy":
		return cmdServerDeploy(ctx, svc, opts, args[1:])
	case "scan":
		return cmdServerScan(ctx, svc, opts, args[1:])
	case "test-ssh":
		return cmdServerTestSSH(ctx, svc, opts, args[1:])
	case "key-info":
		return cmdServerKeyInfo(opts, args[1:])
	case "login":
		return cmdServerLogin(ctx, svc, opts, args[1:])
	case "register":
		return cmdServerRegister(ctx, svc, opts, args[1:])
	case "hub-login":
		return cmdServerHubLogin(ctx, svc, opts, args[1:])
	case "uninstall":
		return cmdServerUninstall(ctx, svc, opts, args[1:])
	case "backups", "backup":
		return cmdServerBackups(svc, opts, args[1:])
	case "users":
		return cmdServerUsers(ctx, svc, opts, args[1:])
	case "update":
		return cmdServerUpdate(svc, opts, args[1:])
	case "list", "ls":
		if len(args) > 1 {
			return emitErr(opts, ExitUsage, "多余的参数: "+strings.Join(args[1:], " "))
		}
		nodes, err := svc.ListNodes()
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		var b strings.Builder
		if len(nodes) == 0 {
			b.WriteString("(无纳管服务端节点)\n")
		} else {
			for _, n := range nodes {
				via := "ssh"
				if n.HubEnabled {
					if n.HubLoggedIn {
						via = fmt.Sprintf("hub(%s/%s)", n.HubUsername, n.HubRole)
					} else {
						via = "hub(未登录)"
					}
				} else if n.Local {
					via = "local"
				} else if !n.HasSSH {
					via = "dashboard-only"
				} else if n.SSHAuth != "" {
					via = "ssh(" + n.SSHAuth + ")"
				}
				mgmtPort := n.DashboardPort
				if n.HubEnabled && n.HubPort > 0 {
					mgmtPort = n.HubPort
				}
				fmt.Fprintf(&b, "%s\t%s\t%s:%d\tmgmt=:%d\tv%s\t%s\n",
					n.ID, n.Name, n.Host, n.BindPort, mgmtPort, n.FrpVersion, via)
			}
		}
		return emitOK(opts, nodes, b.String())

	case "get":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server get <id-or-name>")
		}
		v, err := svc.GetNodeView(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, v, formatJSON(v))

	case "credentials", "creds":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server credentials <id-or-name>")
		}
		c, err := svc.GetNodeCredentials(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		human := fmt.Sprintf("Host: %s:%d\nToken: %s\nDashboard: %s\nUser: %s\nPassword: %s\n",
			c.Host, c.BindPort, c.Token, c.DashboardURL, c.DashboardUser, c.DashboardPass)
		return emitOK(opts, c, human)

	case "status", "overview":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server status <id-or-name>")
		}
		ov, err := svc.NodeOverview(ctx, args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Node: %s (%s:%d) online=%v\n", ov.Node.Name, ov.Node.Host, ov.Node.BindPort, ov.Online)
		if ov.Error != "" {
			fmt.Fprintf(&b, "Error: %s\n", ov.Error)
		}
		if ov.Info != nil {
			fmt.Fprintf(&b, "Version: %s  Clients: %d  Conns: %d  Proxies: %d\n",
				ov.Info.Version, ov.Info.ClientCounts, ov.Info.CurConns, len(ov.Proxies))
		}
		for _, p := range ov.Proxies {
			fmt.Fprintf(&b, "  - %s [%s] %s conns=%d\n", p.Name, p.Type, p.Status, p.CurConns)
		}
		return emitOK(opts, ov, b.String())

	case "clear-offline":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server clear-offline <id-or-name>")
		}
		if err := svc.ClearOfflineProxies(ctx, args[1]); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"cleared": true}, "已清理离线隧道\n")

	case "service":
		fs := newFlagSet("server service")
		removeRecord := fs.Bool("remove-record", false, "Also remove local node record when action is uninstall")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server service <id-or-name> <start|stop|restart|status|uninstall> [--remove-record]")
		}
		n, err := svc.FindNode(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		out, err := svc.NodeServiceAction(ctx, n.ID, pos[1])
		if err != nil {
			return emitErr(opts, codeForKeyOr(err, ExitNetwork), keyError(err, "").Error())
		}
		removed := false
		if pos[1] == "uninstall" && *removeRecord {
			if err := svc.DeleteNode(n.ID); err == nil {
				removed = true
			}
		}
		return emitOK(opts, map[string]any{"nodeId": n.ID, "action": pos[1], "output": out, "recordRemoved": removed}, out+"\n")

	case "logs":
		fs := newFlagSet("server logs")
		lines := fs.Int("lines", 100, "Number of log lines")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server logs <id-or-name> [--lines 100]")
		}
		n, err := svc.FindNode(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		out, err := svc.NodeLogs(ctx, n.ID, *lines)
		if err != nil {
			return emitErr(opts, codeForKeyOr(err, ExitNetwork), keyError(err, "").Error())
		}
		return emitOK(opts, map[string]any{"nodeId": n.ID, "logs": out}, out)

	case "config-get":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server config-get <id-or-name>")
		}
		n, err := svc.FindNode(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		cfgPath, content, err := svc.NodeReadConfig(ctx, n.ID)
		if err != nil {
			return emitErr(opts, codeForKeyOr(err, ExitNetwork), keyError(err, "").Error())
		}
		return emitOK(opts, map[string]any{"nodeId": n.ID, "configPath": cfgPath, "content": content}, content)

	case "config-set":
		fs := newFlagSet("server config-set")
		file := fs.String("file", "", "Path to new frps.toml (or '-' for stdin)")
		restart := fs.Bool("restart", true, "Restart frps after saving")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 || *file == "" {
			return emitErr(opts, ExitUsage, "用法: frpdeck server config-set <id-or-name> --file <path|-> [--restart=true]")
		}
		n, err := svc.FindNode(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		var data []byte
		if *file == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(*file)
		}
		if err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		if err := svc.NodeWriteConfig(ctx, n.ID, string(data), *restart); err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, map[string]any{"nodeId": n.ID, "saved": true, "restarted": *restart}, "配置校验通过并已写入\n")

	case "probe":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server probe <id-or-name>")
		}
		n, err := svc.FindNode(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		bOK, bDur, bMsg := deploy.ProbeTCP(n.Host, n.BindPort, 3*time.Second)
		dOK, dDur, dMsg := deploy.ProbeTCP(n.Host, n.DashboardPort, 3*time.Second)
		res := map[string]any{
			"host": n.Host,
			"bindPort": map[string]any{
				"port": n.BindPort, "reachable": bOK, "latencyMs": bDur.Milliseconds(), "message": bMsg,
			},
			"dashboardPort": map[string]any{
				"port": n.DashboardPort, "reachable": dOK, "latencyMs": dDur.Milliseconds(), "message": dMsg,
			},
		}
		human := fmt.Sprintf("bindPort %d: reachable=%v (%dms)\ndashboardPort %d: reachable=%v (%dms)\n",
			n.BindPort, bOK, bDur.Milliseconds(), n.DashboardPort, dOK, dDur.Milliseconds())
		return emitOK(opts, res, human)

	case "delete", "rm":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server delete <id-or-name>")
		}
		n, err := svc.FindNode(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		if err := svc.DeleteNode(n.ID); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"deleted": true, "nodeId": n.ID}, "已移除节点记录\n")

	default:
		return emitErr(opts, ExitUsage, "未知 server 子命令: "+args[0])
	}
}

func cmdServerDeploy(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server deploy")
	req := deploy.ServerRequest{SaveSSH: true}
	var keyFile string
	fs.BoolVar(&req.Local, "local", false, "Deploy on the machine frpdeck itself runs on (no SSH); --host then only names the address clients use")
	fs.StringVar(&req.Name, "name", "", "Display name")
	fs.StringVar(&req.Host, "host", "", "Target server IP/domain (with --local: this machine's address for clients and the dashboard link, default 127.0.0.1)")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHUser, "user", "root", "SSH user")
	fs.StringVar(&req.SSHPassword, "password", "", "SSH password (tried after the private key when both are given)")
	keyFileFlags(fs, &keyFile)
	fs.StringVar(&req.SSHKey, "key", "", "SSH private key content instead of a file")
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password (remote: defaults to SSH password; local: needed unless frpdeck runs as root or has passwordless sudo)")
	fs.BoolVar(&req.SSHInsecure, "insecure", false, "Skip SSH host key check")
	fs.BoolVar(&req.SaveSSH, "save-ssh", true, "Save encrypted SSH credentials for later ops")

	fs.StringVar(&req.FrpVersion, "frp-version", "", "frp version (default latest)")
	fs.StringVar(&req.Mirror, "mirror", "", "GitHub download mirror prefix")
	fs.IntVar(&req.BindPort, "bind-port", 7000, "frps bindPort")
	fs.IntVar(&req.DashboardPort, "dashboard-port", 7500, "Dashboard port")
	fs.StringVar(&req.DashboardUser, "dashboard-user", "admin", "Dashboard user")
	fs.StringVar(&req.DashboardPass, "dashboard-password", "", "Dashboard password (auto-generated if empty)")
	fs.StringVar(&req.Token, "token", "", "Auth token (auto-generated if empty)")
	fs.BoolVar(&req.TLSOnly, "tls-only", false, "Force TLS only")
	fs.IntVar(&req.VhostHTTPPort, "vhost-http-port", 0, "vhostHTTPPort")
	fs.IntVar(&req.VhostHTTPSPort, "vhost-https-port", 0, "vhostHTTPSPort")
	fs.StringVar(&req.SubdomainHost, "subdomain-host", "", "subDomainHost")
	fs.StringVar(&req.AllowPorts, "allow-ports", "", "Allowed port ranges e.g. 20000-30000")
	fs.StringVar(&req.InstallDir, "install-dir", "/opt/frpdeck-frps", "Install dir on the target (remote host, or this machine with --local)")
	fs.StringVar(&req.ServiceName, "service-name", "frps", "systemd service name on the target")
	fs.BoolVar(&req.OpenFirewall, "open-firewall", true, "Attempt to open ufw/firewalld ports")
	fs.BoolVar(&req.Force, "force", false, "Deploy although frps already exists on the target (legacy non-Hub mode only)")
	noHub := fs.Bool("no-hub", false, "Legacy mode: deploy plain frps without frpdeck-hub")
	fs.IntVar(&req.HubPort, "hub-port", 0, "Remote Hub HTTPS port (default 7500)")
	fs.StringVar(&req.HubBinPath, "hub-bin", "", "Explicit Linux frpdeck ELF binary path for cross-OS/arch deploy")
	fs.StringVar(&req.HubBinaryURL, "hub-url", "", "Download URL template for Linux frpdeck Hub binary")
	fs.BoolVar(&req.DisableHubTLS, "disable-hub-tls", false, "Disable TLS on remote Hub (not recommended)")
	fs.BoolVar(&req.AllowLegacyTokenClients, "allow-legacy-clients", false, "Allow traditional frpc clients that authenticate with auth.token only (no Hub user)")
	fs.StringVar(&req.InitUsername, "init-user", "", "Optional initial Hub account username to register over SSH during deploy")
	fs.StringVar(&req.InitPassword, "init-password", "", "Optional initial Hub account password")
	fs.StringVar(&req.InitRole, "init-role", "admin", "Optional initial Hub account role: admin | user")
	fs.StringVar(&req.BackupID, "from-backup", "", "Restore original frps.toml, Hub accounts and TLS cert (same host) from a local backup ID or name")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if strings.TrimSpace(req.BackupID) != "" {
		// Let the backup provide original paths/ports unless caller explicitly overrides them.
		if !visited["install-dir"] {
			req.InstallDir = ""
		}
		if !visited["service-name"] {
			req.ServiceName = ""
		}
		if !visited["bind-port"] {
			req.BindPort = 0
		}
		if !visited["dashboard-port"] {
			req.DashboardPort = 0
		}
		if !visited["dashboard-user"] {
			req.DashboardUser = ""
		}
	}
	if !*noHub && !req.Local {
		req.EnableHub = true
		req.NoRedeploy = true
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}

	var emitLog func(string)
	if !opts.JSON {
		emitLog = func(line string) { fmt.Fprintln(stderr, line) }
	}
	res, err := deploy.DeployServer(ctx, svc.Store, req, emitLog)
	if err != nil {
		// Exit 6: the target already runs an frps or a port is taken; details.scan says what was found.
		return emitErrWith(opts, codeForErr(err), keyError(err, keyFile), scanDetails(err))
	}
	if !opts.JSON {
		where := "目标机"
		if req.Local {
			where = "本机"
		}
		note := ""
		switch {
		case res.InPlace:
			note = where + "上本工具部署的 frps 已就地更新"
		case res.Forced:
			// the takeover line below says it
		case res.Coexisting:
			note = where + "已有 frps，与本次部署不冲突，已保留"
		case len(res.ScanSummary) > 0:
			note = "未发现已有的 frps 服务端"
		}
		if note != "" {
			fmt.Fprintf(stderr, "部署前探查: %s\n", note)
		}
		if res.Forced {
			fmt.Fprintf(stderr, "已接管: 与本次部署冲突的旧 frps 已停用，被替换的文件备份在 %s\n", res.BackupDir)
		}
	}
	var human string
	if res.HubEnabled {
		acctLine := "尚未注册（可通过 `frpdeck server register` 或 Web 界面「SSH 注册账号」创建管理员或普通账号）"
		if res.RegisteredUser != nil {
			acctLine = fmt.Sprintf("%s (%s)", res.RegisteredUser.Username, res.RegisteredUser.Role)
		} else if res.RestoredFromBackup != "" {
			acctLine = fmt.Sprintf("已从备份 %s 原样恢复 %d 个账号，原账号密码直接可用", res.RestoredFromBackup, res.RestoredUserCount)
		}
		backupLine := ""
		if res.RestoredFromBackup != "" {
			backupLine = fmt.Sprintf("恢复自备份     : %s (含 %d 个账号)\n", res.RestoredFromBackup, res.RestoredUserCount)
		}
		human = fmt.Sprintf(`部署成功！
Node ID        : %s
Server         : %s:%d
Hub URL        : %s
TLS 指纹       : %s
初始账号       : %s
%sFRP Version    : v%s
Health         : %v (%s)
Ports To Open  : %s
`, res.NodeID, res.Host, res.BindPort, res.HubURL, res.HubCertFingerprint, acctLine,
			backupLine, res.FrpVersion, res.HealthOK, res.HealthNote, strings.Join(res.PortsToOpen, ", "))
	} else {
		human = fmt.Sprintf(`部署成功！
Node ID        : %s
Server         : %s:%d
Token          : %s
Dashboard      : %s
Dashboard User : %s
Dashboard Pass : %s
FRP Version    : v%s
Health         : %v (%s)
Ports To Open  : %s
`, res.NodeID, res.Host, res.BindPort, res.Token, res.DashboardURL,
			res.DashboardUser, res.DashboardPass, res.FrpVersion,
			res.HealthOK, res.HealthNote, strings.Join(res.PortsToOpen, ", "))
	}
	return emitOK(opts, res, human)
}

// probeFlags are the flags a probe of a planned deploy takes: where to look,
// how to get in, and what the deploy would use.
func probeFlags(fs *flag.FlagSet, req *deploy.ServerRequest, keyFile *string) {
	fs.BoolVar(&req.Local, "local", false, "Probe the machine frpdeck itself runs on (no SSH)")
	fs.StringVar(&req.Host, "host", "", "Remote host IP/domain (SSH); with --local: the address this machine's frps is reached under")
	fs.StringVar(&req.SSHUser, "user", "root", "SSH user")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHPassword, "password", "", "SSH password")
	keyFileFlags(fs, keyFile)
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password, for a full (root) probe")
	fs.BoolVar(&req.SSHInsecure, "insecure", false, "Skip host key verification (SSH only)")
	fs.IntVar(&req.BindPort, "bind-port", 7000, "Planned frps bindPort")
	fs.IntVar(&req.DashboardPort, "dashboard-port", 7500, "Planned Dashboard port")
	fs.StringVar(&req.InstallDir, "install-dir", "/opt/frpdeck-frps", "Planned install dir")
	fs.StringVar(&req.ServiceName, "service-name", "frps", "Planned systemd service name")
}

// cmdServerScan only looks: it runs the read-only pre-deploy probe where the
// flags point at, this machine (--local) or a remote host over SSH, and reports
// what is there and what would keep a planned deploy from going ahead.
func cmdServerScan(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server scan")
	var req deploy.ServerRequest
	var keyFile string
	probeFlags(fs, &req, &keyFile)
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的参数: "+strings.Join(fs.Args(), " "))
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Local {
		if req.Host == "" {
			req.Host = deploy.LocalHost
		}
	} else if req.Host == "" {
		return emitErr(opts, ExitUsage, "请用 --host 指定要探查的远程主机，或用 --local 探查本机")
	} else if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}
	info, err := svc.TestSSH(ctx, req)
	if err != nil {
		// The probe could not run: that is no finding, so the command fails instead of reporting "nothing there".
		code := ExitNetwork
		if req.Local {
			code = ExitGeneral
		}
		return emitErr(opts, codeForKeyOr(err, code), keyError(err, keyFile).Error())
	}
	return emitOK(opts, info, formatScan(info))
}

// formatScan renders a probe for a person: the machine, then what was found
// there, the conflicts with the planned deploy last because they are what to act on.
func formatScan(info map[string]any) string {
	var b strings.Builder
	osName, arch := orUnknown(info["os"]), orUnknown(info["arch"])
	if info["local"] == true {
		priv := "非 root"
		if info["root"] == true {
			priv = "root"
		}
		fmt.Fprintf(&b, "探查本机: %v (%s/%s, 用户 %v, %s, systemd=%s)\n", info["host"], osName, arch, info["user"], priv, systemdWord(info))
	} else {
		fmt.Fprintf(&b, "探查远程主机: %v@%v (%s/%s, systemd=%s)\n", info["user"], info["host"], osName, arch, systemdWord(info))
	}
	writeFindings(&b, info)
	return b.String()
}

func orUnknown(v any) string {
	if v == nil || v == "" {
		return "未知"
	}
	return fmt.Sprint(v)
}

func systemdWord(info map[string]any) string {
	if info["hasSystemd"] == true {
		return "可用"
	}
	return "不可用"
}

// writeFindings appends what the probe found: the methods, the findings, the
// warnings, then the conflicts with a deploy planned the same way.
func writeFindings(b *strings.Builder, info map[string]any) {
	scan, _ := info["scan"].(*deploy.ServerScan)
	where := "目标机"
	if info["local"] == true {
		where = "本机"
	}
	switch {
	case scan == nil && info["scanError"] != nil:
		fmt.Fprintf(b, "已有 frps 探查失败: %v\n", info["scanError"])
	case scan == nil:
		fmt.Fprintf(b, "%s没有 systemd，未做探查；一键部署仅支持带 systemd 的 Linux。\n", where)
	case scan != nil:
		fmt.Fprintln(b, scan.Methods)
		for _, line := range scan.Summary {
			fmt.Fprintln(b, "  "+line)
		}
		for _, w := range scan.Warnings {
			fmt.Fprintln(b, "  注意: "+w)
		}
		if len(scan.Conflicts) > 0 {
			fmt.Fprintf(b, "与计划中的部署冲突 %d 项（直接部署会被中止）:\n", len(scan.Conflicts))
			for _, c := range scan.Conflicts {
				hard := ""
				if c.Hard {
					hard = " [必须先处理，--force 也无法覆盖]"
				}
				fmt.Fprintf(b, "  - %s%s\n", c.Message, hard)
			}
		}
	}
}

func cmdServerTestSSH(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server test-ssh")
	var req deploy.ServerRequest
	var keyFile string
	probeFlags(fs, &req, &keyFile)
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的参数: "+strings.Join(fs.Args(), " "))
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Local {
		// A connection test is about SSH; this machine is probed without one.
		return emitErr(opts, ExitUsage, "test-ssh 连接的是远程主机；探查本机请用: frpdeck server scan --local")
	}
	if req.Host == "" {
		return emitErr(opts, ExitUsage, "请用 --host 指定要测试的远程主机")
	}
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}
	info, err := svc.TestSSH(ctx, req)
	if err != nil {
		return emitErr(opts, codeForKeyOr(err, ExitNetwork), keyError(err, keyFile).Error())
	}
	return emitOK(opts, info, formatTestSSH(info))
}

// formatTestSSH renders a connection test for a person.
func formatTestSSH(info map[string]any) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SSH 连接成功: %v@%v (%s/%s, systemd=%s)\n", info["user"], info["host"], orUnknown(info["os"]), orUnknown(info["arch"]), systemdWord(info))
	writeFindings(&b, info)
	return b.String()
}

func cmdServerLogin(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server login")
	var req app.NodeLoginRequest
	var keyFile string
	var local bool
	fs.StringVar(&req.Name, "name", "", "Node name")
	fs.StringVar(&req.Host, "host", "", "Server host")
	fs.IntVar(&req.BindPort, "bind-port", 0, "Bind port (auto-detected if 0)")
	fs.IntVar(&req.DashboardPort, "dashboard-port", 7500, "Dashboard port")
	fs.StringVar(&req.DashboardUser, "user", "admin", "Dashboard user")
	fs.StringVar(&req.DashboardPass, "password", "", "Dashboard password")
	fs.BoolVar(&req.DashboardTLS, "tls", false, "Use HTTPS for dashboard")
	fs.StringVar(&req.Token, "token", "", "FRP auth token")
	fs.StringVar(&req.SSHUser, "ssh-user", "", "Optional SSH user")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "Optional SSH port")
	fs.StringVar(&req.SSHPassword, "ssh-password", "", "Optional SSH password")
	keyFileFlags(fs, &keyFile)
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.BoolVar(&req.SkipVerify, "skip-verify", false, "Skip dashboard login verification")
	fs.BoolVar(&local, "local", false, "The frps runs on this machine: manage it without SSH (--host then defaults to 127.0.0.1)")
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password, for operations on the machine's frps service")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}
	if local {
		req.Local = &local
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" && !local {
		return emitErr(opts, ExitUsage, "请用 --host 指定 frps 所在主机，或用 --local 纳管本机上的 frps")
	}
	view, info, err := svc.LoginAndAddNode(ctx, req)
	if err != nil {
		return emitErr(opts, codeForLoginErr(err), keyError(err, keyFile).Error())
	}
	return emitOK(opts, map[string]any{"node": view, "serverInfo": info},
		fmt.Sprintf("登录成功，节点已纳管: %s (%s:%d)\n", view.ID, view.Host, view.BindPort))
}

// codeForLoginErr: a failed dashboard login is an authentication error, the
// node being there already a conflict, and a private key that cannot be used
// a usage error.
func codeForLoginErr(err error) int {
	switch {
	case errors.Is(err, app.ErrConflict):
		return ExitConflict
	case errors.Is(err, sshx.ErrKeyUnusable):
		return ExitUsage
	}
	return ExitAuth
}

func cmdServerUpdate(svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server update")
	var req app.NodeUpdateRequest
	var keyFile string
	var dashTLS, tlsOnly, sshInsecure, local bool
	fs.StringVar(&req.Name, "name", "", "Node name")
	fs.StringVar(&req.Host, "host", "", "Server host")
	fs.IntVar(&req.BindPort, "bind-port", 0, "Bind port")
	fs.IntVar(&req.DashboardPort, "dashboard-port", 0, "Dashboard port")
	fs.StringVar(&req.DashboardUser, "user", "", "Dashboard user")
	fs.StringVar(&req.DashboardPass, "password", "", "Dashboard password")
	fs.BoolVar(&dashTLS, "tls", false, "Dashboard HTTPS")
	fs.StringVar(&req.Token, "token", "", "FRP auth token")
	fs.BoolVar(&tlsOnly, "tls-only", false, "Force TLS only")
	fs.StringVar(&req.SSHUser, "ssh-user", "", "SSH user")
	fs.IntVar(&req.SSHPort, "ssh-port", 0, "SSH port")
	fs.StringVar(&req.SSHPassword, "ssh-password", "", "SSH password")
	keyFileFlags(fs, &keyFile)
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password")
	fs.BoolVar(&sshInsecure, "insecure", false, "Skip SSH host key check")
	fs.StringVar(&req.InstallDir, "install-dir", "", "Install dir")
	fs.StringVar(&req.ServiceName, "service-name", "", "systemd service name")
	fs.BoolVar(&local, "local", false, "The frps runs on this machine: service and config operations are done locally, not over SSH (--local=false switches back)")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil || len(pos) != 1 {
		return emitErr(opts, ExitUsage, "用法: frpdeck server update <id-or-name> [--name ...] [--token ...] [--ssh-user ...]")
	}
	keyPassGiven := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tls":
			req.DashboardTLS = &dashTLS
		case "tls-only":
			req.TLSOnly = &tlsOnly
		case "insecure":
			req.SSHInsecure = &sshInsecure
		case "local":
			req.Local = &local
		case "key-pass", "ssh-key-pass":
			keyPassGiven = true
		}
	})
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}
	// A passphrase from the environment belongs to a key given on this line.
	// Without one it would replace the passphrase of the stored key, which it
	// was not meant for, so the stored one stays.
	if !keyPassGiven && keyFile == "" {
		req.SSHKeyPass = ""
	}
	view, err := svc.UpdateNode(pos[0], req)
	if err != nil {
		return emitErr(opts, codeForErr(err), keyError(err, keyFile).Error())
	}
	return emitOK(opts, view, fmt.Sprintf("节点已更新: %s (%s)\n", view.ID, view.Name))
}

// ---------- client ----------

func cmdClient(svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return emitErr(opts, ExitUsage, "用法: frpdeck client <list|get|create|update|delete|proxy|visitor|start|stop|reload|status|logs|toml|install-script|deploy-local|local>")
	}
	ctx := context.Background()
	switch args[0] {
	case "list", "ls":
		if len(args) > 1 {
			return emitErr(opts, ExitUsage, "多余的参数: "+strings.Join(args[1:], " "))
		}
		list, err := svc.ListClients(ctx)
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		var b strings.Builder
		if len(list) == 0 {
			b.WriteString("(无客户端配置)\n")
		} else {
			for _, c := range list {
				fmt.Fprintf(&b, "%s\t%s\t%s:%d\tproxies=%d\tvisitors=%d\tbuiltin=%v\tlocal=%v\n",
					c.ID, c.Name, c.ServerAddr, c.ServerPort, len(c.Proxies), len(c.Visitors),
					c.Builtin != nil && c.Builtin.Running,
					c.LocalService != nil && c.LocalService.Installed)
			}
		}
		return emitOK(opts, list, b.String())

	case "get", "status":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client status <id-or-name>")
		}
		v, err := svc.GetClientView(ctx, args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, v, formatJSON(v))

	case "create":
		fs := newFlagSet("client create")
		var req app.ClientUpsertRequest
		var tlsFlag, autoStartFlag bool
		fs.StringVar(&req.Name, "name", "", "Client profile name")
		fs.StringVar(&req.NodeID, "node", "", "Managed server node ID or name")
		fs.StringVar(&req.ServerAddr, "server-addr", "", "Server address")
		fs.IntVar(&req.ServerPort, "server-port", 0, "Server port")
		fs.StringVar(&req.Token, "token", "", "Auth token")
		fs.BoolVar(&tlsFlag, "tls", false, "Enable TLS")
		fs.BoolVar(&autoStartFlag, "auto-start", false, "Auto-start built-in frpc on serve")
		fs.StringVar(&req.FrpVersion, "frp-version", "", "frp version")
		if err := fs.Parse(args[1:]); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		if fs.NArg() > 0 {
			return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
		}
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "tls" {
				req.TLSEnable = &tlsFlag
			}
			if f.Name == "auto-start" {
				req.AutoStart = &autoStartFlag
			}
		})
		v, err := svc.CreateClient(ctx, req)
		if err != nil {
			return emitErr(opts, codeForCreateErr(err), err.Error())
		}
		return emitOK(opts, v, fmt.Sprintf("客户端已创建: %s (%s -> %s:%d)\n", v.ID, v.Name, v.ServerAddr, v.ServerPort))

	case "update":
		fs := newFlagSet("client update")
		var req app.ClientUpsertRequest
		var tlsFlag, autoStartFlag bool
		fs.StringVar(&req.Name, "name", "", "Client profile name")
		fs.StringVar(&req.NodeID, "node", "", "Managed server node ID or name")
		fs.StringVar(&req.ServerAddr, "server-addr", "", "Server address")
		fs.IntVar(&req.ServerPort, "server-port", 0, "Server port")
		fs.StringVar(&req.Token, "token", "", "Auth token")
		fs.BoolVar(&tlsFlag, "tls", false, "Enable TLS")
		fs.BoolVar(&autoStartFlag, "auto-start", false, "Auto-start built-in frpc on serve")
		fs.StringVar(&req.FrpVersion, "frp-version", "", "frp version")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client update <id-or-name> [--name ...] [--tls=true|false] [--auto-start=true|false]")
		}
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "tls" {
				req.TLSEnable = &tlsFlag
			}
			if f.Name == "auto-start" {
				req.AutoStart = &autoStartFlag
			}
		})
		v, err := svc.UpdateClient(ctx, pos[0], req)
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, v, fmt.Sprintf("客户端已更新: %s (%s)\n", v.ID, v.Name))

	case "delete", "rm":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client delete <id-or-name>")
		}
		if err := svc.DeleteClient(ctx, args[1]); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"deleted": true}, "客户端已删除\n")

	case "proxy":
		return cmdClientProxy(ctx, svc, opts, args[1:])

	case "visitor":
		return cmdClientVisitor(ctx, svc, opts, args[1:])

	case "start":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client start <id-or-name>")
		}
		st, err := svc.StartBuiltinClient(ctx, args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, st, fmt.Sprintf("内置客户端已启动: PID=%d admin=127.0.0.1:%d\n", st.PID, st.AdminPort))

	case "stop":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client stop <id-or-name>")
		}
		if err := svc.StopBuiltinClient(ctx, args[1]); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"stopped": true}, "内置客户端已停止\n")

	case "reload":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client reload <id-or-name>")
		}
		if err := svc.ReloadBuiltinClient(ctx, args[1]); err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"reloaded": true}, "热重载成功\n")

	case "logs":
		fs := newFlagSet("client logs")
		lines := fs.Int("lines", 100, "Tail lines")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client logs <id-or-name> [--lines 100]")
		}
		c, err := svc.FindClient(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		out, err := svc.Runner.Logs(c.ID, *lines)
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, map[string]any{"clientId": c.ID, "logs": out}, out)

	case "toml":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client toml <id-or-name>")
		}
		out, err := svc.RenderClientTOML(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"toml": out}, out)

	case "install-script":
		if len(args) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client install-script <id-or-name>")
		}
		out, err := svc.RenderClientInstallScript(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"script": out}, out)

	case "deploy-local":
		fs := newFlagSet("client deploy-local")
		var dopt deploy.LocalDeployOpts
		fs.StringVar(&dopt.Mode, "mode", "user", "systemd mode: user | system")
		fs.StringVar(&dopt.ServiceName, "service-name", "", "systemd service name")
		fs.StringVar(&dopt.InstallDir, "install-dir", "", "Install directory")
		fs.StringVar(&dopt.SudoPass, "sudo-password", "", "Sudo password (system mode)")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client deploy-local <id-or-name> [--mode user|system]")
		}
		res, err := svc.DeployLocalClient(ctx, pos[0], dopt)
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		human := fmt.Sprintf("本机 systemd 服务已部署: %s.service (mode=%s, active=%v)\nConfig: %s\n",
			res.ServiceName, res.Mode, res.Active, res.ConfigPath)
		return emitOK(opts, res, human)

	case "local":
		fs := newFlagSet("client local")
		sudoPass := fs.String("sudo-password", "", "Sudo password (system mode)")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 2 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client local <id-or-name> <status|start|stop|restart|sync|uninstall>")
		}
		c, err := svc.FindClient(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		if pos[1] == "status" {
			st := deploy.LocalClientStatus(ctx, c)
			return emitOK(opts, st, formatJSON(st))
		}
		st, err := deploy.LocalClientAction(ctx, svc.Store, c, pos[1], *sudoPass)
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		return emitOK(opts, st, fmt.Sprintf("本地服务 %s 完成 (installed=%v, active=%v)\n", pos[1], st.Installed, st.Active))

	default:
		return emitErr(opts, ExitUsage, "未知 client 子命令: "+args[0])
	}
}

func codeForCreateErr(err error) int {
	if errors.Is(err, app.ErrConflict) {
		return ExitConflict
	}
	return ExitUsage
}

func cmdClientVisitor(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return emitErr(opts, ExitUsage, "用法: frpdeck client visitor <add|rm> <client-id-or-name> ...")
	}
	switch args[0] {
	case "add":
		fs := newFlagSet("client visitor add")
		var v app.VisitorInput
		fs.StringVar(&v.Name, "name", "", "Visitor name")
		fs.StringVar(&v.Type, "type", "stcp", "stcp|xtcp|sudp")
		fs.StringVar(&v.ServerName, "server-name", "", "Target proxy name on server")
		fs.StringVar(&v.SecretKey, "secret-key", "", "Secret key matching the proxy")
		fs.StringVar(&v.BindAddr, "bind-addr", "127.0.0.1", "Local bind address")
		fs.IntVar(&v.BindPort, "bind-port", 0, "Local bind port")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client visitor add <client> --name <n> --type stcp --server-name <proxy> --secret-key <sk> --bind-port <p>")
		}
		res, err := svc.AddVisitor(ctx, pos[0], v)
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, res, fmt.Sprintf("Visitor %q 已添加到客户端 %s\n", v.Name, res.Name))

	case "rm", "remove", "delete":
		if len(args) != 3 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client visitor rm <client> <visitor-name>")
		}
		res, err := svc.RemoveVisitor(ctx, args[1], args[2])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, res, fmt.Sprintf("Visitor %q 已移除\n", args[2]))
	default:
		return emitErr(opts, ExitUsage, "用法: frpdeck client visitor <add|rm> ...")
	}
}

func cmdClientProxy(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) == 0 {
		return emitErr(opts, ExitUsage, "用法: frpdeck client proxy <add|rm> <client-id-or-name> ...")
	}
	switch args[0] {
	case "add":
		fs := newFlagSet("client proxy add")
		var p app.ProxyInput
		var domains string
		fs.StringVar(&p.Name, "name", "", "Proxy name")
		fs.StringVar(&p.Type, "type", "tcp", "tcp|udp|http|https|stcp|xtcp|sudp")
		fs.StringVar(&p.LocalIP, "local-ip", "127.0.0.1", "Local IP")
		fs.IntVar(&p.LocalPort, "local-port", 0, "Local port")
		fs.IntVar(&p.RemotePort, "remote-port", 0, "Remote port (tcp/udp)")
		fs.StringVar(&domains, "domains", "", "Comma-separated custom domains (http/https)")
		fs.StringVar(&p.Subdomain, "subdomain", "", "Subdomain (http/https)")
		fs.StringVar(&p.SecretKey, "secret-key", "", "Secret key (stcp/xtcp/sudp)")
		pos, err := parseFlagsMixed(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client proxy add <client> --name <n> --type tcp --local-port 22 --remote-port 20022")
		}
		if domains != "" {
			for _, d := range strings.Split(domains, ",") {
				if d = strings.TrimSpace(d); d != "" {
					p.CustomDomains = append(p.CustomDomains, d)
				}
			}
		}
		v, err := svc.AddProxy(ctx, pos[0], p)
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, v, fmt.Sprintf("隧道 %q 已添加到客户端 %s\n", p.Name, v.Name))

	case "rm", "remove", "delete":
		if len(args) != 3 {
			return emitErr(opts, ExitUsage, "用法: frpdeck client proxy rm <client> <proxy-name>")
		}
		v, err := svc.RemoveProxy(ctx, args[1], args[2])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, v, fmt.Sprintf("隧道 %q 已移除\n", args[2]))
	default:
		return emitErr(opts, ExitUsage, "用法: frpdeck client proxy <add|rm> ...")
	}
}

// ---------- Helpers & Agent Schema ----------

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseFlagsMixed lets positional arguments appear either before or after flags
// (e.g. `frpdeck client logs mycli --lines 50` or `--lines 50 mycli`).
func parseFlagsMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			break
		}
		pos = append(pos, rem[0])
		args = rem[1:]
	}
	return pos, nil
}

func emitOK(opts GlobalOpts, data any, human string) int {
	if opts.JSON || human == "" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Envelope{OK: true, Data: data})
		return ExitOK
	}
	fmt.Fprint(stdout, human)
	return ExitOK
}

func emitErr(opts GlobalOpts, code int, msg string) int {
	if opts.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Envelope{OK: false, Error: msg, Code: code})
		return code
	}
	fmt.Fprintf(stderr, "error: %s\n", msg)
	return code
}

func codeForErr(err error) int {
	switch {
	case errors.Is(err, app.ErrNotFound):
		return ExitNotFound
	case errors.Is(err, app.ErrAuth):
		return ExitAuth
	case errors.Is(err, app.ErrConflict), errors.Is(err, deploy.ErrServerExists):
		return ExitConflict
	default:
		return codeForKeyOr(err, ExitGeneral)
	}
}

// codeForKeyOr is the exit code for an operation that may have failed on its
// private key: 2 or 3 for one that cannot be used, otherwise other.
func codeForKeyOr(err error, other int) int {
	if sshx.IsKeyError(err) {
		return codeForKey(err)
	}
	return other
}

// emitErrWith prints an error and attaches its structured details in JSON mode.
func emitErrWith(opts GlobalOpts, code int, err error, details any) int {
	if opts.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Envelope{OK: false, Error: err.Error(), Code: code, Details: details})
		return code
	}
	fmt.Fprintf(stderr, "error: %s\n", err.Error())
	return code
}

func formatJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b) + "\n"
}

func printRootHelp() {
	fmt.Fprint(stdout, `frpdeck - 一站式 FRP 部署器 + 远程 Hub 控制面 + 跨平台内置客户端 (Linux / Windows)

用法:
  frpdeck [--json] [--home <dir>] <command> [args...]

全局标志 (可放在任意位置):
  --json                 输出结构化 JSON ({"ok":true,"data":...})，供 Agent/脚本解析
  --home <dir>           数据目录 (默认 ~/.frpdeck 或 $FRPDECK_HOME)

核心命令:
  serve                  启动 Web 控制台与 REST API (--addr 127.0.0.1:17500)
  hub                    运行远程 Hub 伴生控制面 (--config /opt/frpdeck-frps/hub/hub.json)
  schema [command...]    输出面向 AI Agent 的完整命令清单与参数规范 (JSON)；带命令只看那几条，如 schema server deploy
  version                显示版本号
  auth                   管理本地管理员密码与 API Token
  settings               读取/修改默认 frp 版本与镜像源

  server deploy          通过 SSH 一键部署远程 frps + frpdeck-hub（先探查，已部署不可重复部署；支持 --from-backup 原样恢复）
  server uninstall       通过 SSH 彻底卸载并回收远程 frps 与 frpdeck-hub（卸载前默认自动加密备份原配置与账号到本机）
  server backups         管理本机加密保存的服务端配置备份 (list / show / export / import / delete)
  server register        通过 SSH 在已部署的远程服务端注册管理员或普通账号
  server hub-login       在任意电脑使用账号密码登录远程 Hub 并自动同步 FRPC 接入凭证
  server users <id>      管理员查看远程 Hub 已注册账号列表
  server scan            只读探查是否已有 frps / frpdeck-hub，不部署：--local 探查本机，--host <ip> 探查远程主机 (SSH)
  server test-ssh        测试目标机 SSH 连通性，并只读探查目标机是否已有 frps / frpdeck-hub
  server key-info <key>  查看私钥文件（.pem / OpenSSH / PKCS#8）能否使用，以及类型、指纹、公钥
  server login           传统模式：使用 Dashboard 账号密码登录并纳管已有 frps（本机的加 --local）
  server list            列出所有纳管服务端节点
  server get <id>        查看单个服务端节点详情
  server update <id>     更新节点名称、连接参数、Token、SSH 凭证或 --local（本机/远程）
  server status <id>     实时查询服务端信息、在线客户端与隧道列表
  server credentials <id> 查看服务端 Token 与 Dashboard 账密
  server clear-offline <id> 清理离线隧道
  server service <id> <start|stop|restart|status|uninstall> [--remove-record]  运维节点的 frps（远程走 SSH，本机直接执行）
  server logs <id>       拉取节点的 frps 日志（远程走 SSH，本机直接读取）
  server config-get <id> 读取节点的 frps.toml
  server config-set <id> --file <path|->  校验并更新节点的 frps.toml（自动同步本地记录）
  server probe <id>      TCP 拨测服务端端口连通性
  server delete <id>     从本地移除节点记录

  client list            列出所有客户端配置及其内置/本地服务状态
  client create          创建客户端配置 (可用 --node 自动继承服务端地址与 Token)
  client update <id>     更新客户端配置 (如 --tls / --auto-start / --token)
  client status <id>     查看客户端及所有隧道实时状态
  client delete <id>     删除客户端 (自动停止内置进程并卸载本地 systemd 服务)
  client proxy add <id>  添加/更新一条隧道规则 (含远端端口冲突校验，运行中自动热重载)
  client proxy rm <id> <name> 删除一条隧道规则
  client visitor add <id> 添加/更新 STCP/XTCP/SUDP 访问器 (Visitor)
  client visitor rm <id> <name> 删除一条访问器
  client start <id>      启动自带内置 frpc 客户端
  client stop <id>       停止内置 frpc 客户端
  client reload <id>     热重载内置 frpc 配置
  client logs <id>       查看内置客户端日志
  client toml <id>       输出生成的 frpc.toml
  client install-script <id> 输出跨机独立部署 bash 脚本
  client deploy-local <id>   一键将客户端部署为本机 Linux systemd 常驻服务
  client local <id> <status|start|stop|restart|sync|uninstall> 操控本机 systemd 客户端

Agent Skill (让 AI Agent 照着手册自己操作 frpdeck):
  frpdeck skill                    安装指引：各 Agent 的技能目录，以及装好后如何调用
  frpdeck skill install            装进 AI Agent 的技能目录（自动识别本机的 Agent；--agent <key> / --dir <技能目录> / --force）
  frpdeck skill show [file]        直接输出 SKILL.md 或一份参考文件，不安装也能让 Agent 读取

SSH 登录 (deploy / scan / test-ssh / login / update 通用):
  --key-file, --ssh-key-file <path>  私钥文件：云厂商的 .pem (PKCS#1)、OpenSSH、PKCS#8；RSA / ECDSA / Ed25519
  --key-pass, --ssh-key-pass <口令>  加密私钥的口令，也可用环境变量 FRPDECK_SSH_KEY_PASS
  --password <密码>                  SSH 密码；与私钥同时给出时先试私钥，被拒再试密码
  都不给时用本机 ssh-agent 和 ~/.ssh 下的默认密钥 (id_ed25519 / id_ecdsa / id_rsa)

退出码: 0=成功, 1=一般错误, 2=参数错误, 3=认证错误, 4=网络/SSH错误, 5=资源不存在, 6=资源冲突
        server deploy 遇到已有 frps 或端口被占用时退出 6（--json 时 details.scan 为探查结果；--force 可覆盖）
        server deploy 与 server scan 的探查结果在 --json 的 data.scan 中（conflicts / summary / methods / warnings）
        私钥文件无法使用（选错文件、格式不支持、已损坏）退出 2；私钥已加密而口令缺失或错误退出 3
`)
}

type flagSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Required    bool   `json:"required,omitempty"`
	Description string `json:"description,omitempty"`
}

func fspec(name, typ string, req bool, desc string) flagSpec {
	return flagSpec{Name: name, Type: typ, Required: req, Description: desc}
}

// commandSchema returns a machine-readable catalog for AI agents.
func commandSchema() map[string]any {
	return map[string]any{
		"name":        "frpdeck",
		"version":     Version,
		"description": "FRP server deployer and manager (remote hosts over SSH, or the machine frpdeck runs on with --local), built-in frpc runner, and Linux systemd local client deployer.",
		"globalFlags": []flagSpec{
			fspec("--json", "bool", false, "Emit structured JSON envelope {ok, data, error, code}"),
			fspec("--home", "string", false, "State directory override (default ~/.frpdeck or $FRPDECK_HOME)"),
		},
		"exitCodes": map[string]int{
			"ok": 0, "generalError": 1, "usageError": 2, "authError": 3, "networkError": 4, "notFound": 5, "conflict": 6,
		},
		"exitCodeNotes": []string{
			"server deploy exits 6 when the target already runs an frps or a port is taken (details.scan then holds the probe; --force overrides what it can).",
			"A private key that cannot be used (wrong file, unsupported format, damaged) exits 2; an encrypted key whose passphrase is missing or wrong exits 3. Neither reaches the network.",
			"schema exits 5 when the words after it begin no command.",
			"skill install exits 6 when a file of the skill is in the directory with other content (details.differing names the files), unless --force.",
		},
		"sshAuth": "SSH login by private key file (--key-file: a cloud vendor's .pem in PKCS#1, OpenSSH, or PKCS#8; RSA / ECDSA / Ed25519; plain or encrypted, the passphrase in --key-pass or $FRPDECK_SSH_KEY_PASS), by password, or, when neither is given, by the local ssh-agent and the default keys in ~/.ssh. With a key and a password both, the key is tried first. Use `server key-info` to check a key file and get the public key line for the target's authorized_keys.",
		"skill":   skill.Info(skill.MachineEnv(), Version),
		"commands": []map[string]any{
			{"command": "version", "summary": "Print frpdeck version and OS target."},
			{"command": "schema", "summary": "Emit this machine-readable command schema for AI agents."},
			{"command": "schema [command...]", "summary": "Emit only the commands that the words begin, by their leading words: `schema server deploy` is the entry of that one command, `schema client` everyone under client."},
			{"command": "skill", "summary": "Print the install guide of frpdeck's Agent Skill: which AI agent loads skills from which directory, and how it picks a new skill up. skill is the same as JSON."},
			{
				"command": "skill install",
				"summary": "Install frpdeck's Agent Skill (SKILL.md and the reference files of skill.files) where an AI agent loads its skills from, as skill.agents says: for every agent found on this machine, for one with --agent, or into the directory --dir names (a repository's project-level skills directory, for example).",
				"flags": []flagSpec{
					fspec("--agent", "string", false, "Install for this agent only (a key of skill.agents)"),
					fspec("--dir", "string", false, "A skills directory; the skill goes into its frpdeck/ subdirectory"),
					fspec("--force", "bool", false, "Replace files of the skill that have other content"),
				},
			},
			{"command": "skill show [file]", "summary": "Print SKILL.md, the Agent Skill that teaches an agent to operate frpdeck, or one of its files (skill.files): to be read at once, without installing."},
			{
				"command": "serve",
				"summary": "Start the embedded Web UI + JSON REST API daemon (auto-starts clients marked autoStart).",
				"flags": []flagSpec{
					fspec("--addr", "string", false, "Listen address (default 127.0.0.1:17500)"),
					fspec("--admin-password", "string", false, "Initialize admin password on first run"),
				},
			},
			{
				"command": "hub",
				"summary": "Run the remote frpdeck-hub control plane daemon alongside frps (started by systemd on deployed Linux servers).",
				"flags": []flagSpec{
					fspec("--config", "string", false, "Path to hub.json (default /opt/frpdeck-frps/hub/hub.json)"),
				},
			},
			{"command": "auth token", "summary": "Show or initialize the local REST API bearer token and its file path."},
			{
				"command": "auth init-password",
				"summary": "Initialize the local Web UI admin password (first-time setup).",
				"flags":   []flagSpec{fspec("--password", "string", true, "Admin password (min 6 chars)")},
			},
			{
				"command": "auth set-password",
				"summary": "Change the admin password and revoke all existing browser sessions.",
				"flags": []flagSpec{
					fspec("--old", "string", true, "Current admin password"),
					fspec("--new", "string", true, "New admin password (min 6 chars)"),
				},
			},
			{"command": "settings get", "summary": "Read global default frp version and download mirror settings."},
			{
				"command": "settings set",
				"summary": "Update default frp version and/or GitHub download mirror prefix.",
				"flags": []flagSpec{
					fspec("--frp-version", "string", false, "Default frp version (empty = latest)"),
					fspec("--mirror", "string", false, "GitHub download mirror prefix or template with {url}"),
				},
			},
			{
				"command": "server scan",
				"summary": "Read-only probe for an existing frps, without deploying, on either kind of target: this machine (--local, no SSH) or a remote host over SSH (--host). Looks at processes, listening ports, systemd units (system and user), containers, packages, files, other autostart entries and the dashboard HTTP fingerprint. data.scan holds the findings, human-readable summary lines, the methods that ran, and conflicts with a deploy planned by the other flags. Conflicts do not fail the command: read data.scan.conflicts.",
				"flags": []flagSpec{
					fspec("--local", "bool", false, "Probe the machine frpdeck itself runs on (no SSH); --host then only names the address a deploy would use"),
					fspec("--host", "string", false, "Remote host IP or domain to probe over SSH (required unless --local)"),
					fspec("--user", "string", false, "SSH username (default root)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--password", "string", false, "SSH password (tried after the private key when both are given)"),
					fspec("--key-file", "string", false, "Path to an SSH private key file: a cloud vendor's .pem (PKCS#1), an OpenSSH key or PKCS#8; RSA, ECDSA or Ed25519; plain or encrypted. --ssh-key-file is the same flag"),
					fspec("--key-pass", "string", false, "Passphrase of an encrypted private key (default $FRPDECK_SSH_KEY_PASS); a key that is not encrypted ignores it. --ssh-key-pass is the same flag"),
					fspec("--sudo-password", "string", false, "Sudo password, for a full (root) probe (remote: defaults to SSH password; local: needed unless frpdeck runs as root or has passwordless sudo)"),
					fspec("--insecure", "bool", false, "Skip SSH host key verification (remote only)"),
					fspec("--bind-port", "int", false, "Planned frps bindPort (default 7000)"),
					fspec("--dashboard-port", "int", false, "Planned Dashboard port (default 7500)"),
					fspec("--install-dir", "string", false, "Planned install dir (default /opt/frpdeck-frps)"),
					fspec("--service-name", "string", false, "Planned systemd service name (default frps)"),
				},
			},
			{
				"command": "server test-ssh",
				"summary": "Test SSH connectivity, remote OS/arch, user and systemd availability, and probe (read-only) whether the target already runs frps: processes, listening ports, systemd units, containers, packages, files, other autostart entries and the dashboard HTTP fingerprint. data.scan holds the findings, human-readable summary lines and conflicts with a planned deploy.",
				"flags": []flagSpec{
					fspec("--host", "string", true, "Target host IP or domain"),
					fspec("--user", "string", false, "SSH username (default root)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--password", "string", false, "SSH password (tried after the private key when both are given)"),
					fspec("--key-file", "string", false, "Path to an SSH private key file: a cloud vendor's .pem (PKCS#1), an OpenSSH key or PKCS#8; RSA, ECDSA or Ed25519; plain or encrypted. --ssh-key-file is the same flag"),
					fspec("--key-pass", "string", false, "Passphrase of an encrypted private key (default $FRPDECK_SSH_KEY_PASS); a key that is not encrypted ignores it. --ssh-key-pass is the same flag"),
					fspec("--sudo-password", "string", false, "Sudo password, for a full (root) probe (remote: defaults to SSH password; local: needed unless frpdeck runs as root or has passwordless sudo)"),
					fspec("--insecure", "bool", false, "Skip SSH host key verification"),
					fspec("--bind-port", "int", false, "Planned frps bindPort (default 7000)"),
					fspec("--dashboard-port", "int", false, "Planned Dashboard port (default 7500)"),
					fspec("--install-dir", "string", false, "Planned install dir on the target (default /opt/frpdeck-frps)"),
					fspec("--service-name", "string", false, "Planned systemd service name on the target (default frps)"),
				},
			},
			{
				"command": "server key-info <key-file>",
				"summary": "Say what a private key file is and whether it can be used to log in over SSH: format, key type, SHA256 fingerprint, and the public key line to put into the target's authorized_keys. Reads the key locally and connects nowhere. Exits 2 when the file is not a usable private key, 3 when it is encrypted and the passphrase is missing or wrong; details.info then holds what is known about it.",
				"flags": []flagSpec{
					fspec("--key-file", "string", false, "Path to the private key, or '-' for stdin; the same as the argument"),
					fspec("--key-pass", "string", false, "Passphrase of an encrypted private key (default $FRPDECK_SSH_KEY_PASS); a key that is not encrypted ignores it. --ssh-key-pass is the same flag"),
				},
			},
			{
				"command": "server deploy",
				"summary": "Deploy frps and auto-register the node, on either kind of target: a remote Linux host over SSH, or with --local the machine frpdeck itself runs on (root or sudo required, no SSH). Before touching the target it runs the same read-only probe for an existing frps (processes, listening ports, systemd units, containers, packages, files, other autostart entries, dashboard HTTP fingerprint). If something is in the way the deploy stops with exit 6 and details.scan. A frpdeck-deployed service with the same name and install dir is updated in place.",
				"flags": []flagSpec{
					fspec("--local", "bool", false, "Deploy on the machine frpdeck itself runs on instead of over SSH; needs root, passwordless sudo or --sudo-password"),
					fspec("--host", "string", false, "Target server IP or domain (required unless --local; with --local the address clients and the dashboard link use, default 127.0.0.1)"),
					fspec("--user", "string", false, "SSH user (default root)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--password", "string", false, "SSH password (tried after the private key when both are given)"),
					fspec("--key-file", "string", false, "Path to an SSH private key file: a cloud vendor's .pem (PKCS#1), an OpenSSH key or PKCS#8; RSA, ECDSA or Ed25519; plain or encrypted. --ssh-key-file is the same flag"),
					fspec("--key", "string", false, "Private key content instead of a file (same formats as --key-file)"),
					fspec("--key-pass", "string", false, "Passphrase of an encrypted private key (default $FRPDECK_SSH_KEY_PASS); a key that is not encrypted ignores it. --ssh-key-pass is the same flag"),
					fspec("--sudo-password", "string", false, "Sudo password (defaults to SSH password)"),
					fspec("--insecure", "bool", false, "Skip SSH host key check"),
					fspec("--save-ssh", "bool", false, "Persist encrypted SSH credentials (default true)"),
					fspec("--name", "string", false, "Node display name"),
					fspec("--bind-port", "int", false, "frps bindPort (default 7000)"),
					fspec("--dashboard-port", "int", false, "Dashboard port (default 7500)"),
					fspec("--dashboard-user", "string", false, "Dashboard username (default admin)"),
					fspec("--dashboard-password", "string", false, "Dashboard password (auto-generated if empty)"),
					fspec("--token", "string", false, "Auth token (auto-generated if empty)"),
					fspec("--allow-ports", "string", false, "Allowed port ranges e.g. 20000-30000"),
					fspec("--vhost-http-port", "int", false, "vhostHTTPPort"),
					fspec("--vhost-https-port", "int", false, "vhostHTTPSPort"),
					fspec("--subdomain-host", "string", false, "subDomainHost"),
					fspec("--tls-only", "bool", false, "Force TLS-only client connections"),
					fspec("--frp-version", "string", false, "frp version (default latest)"),
					fspec("--mirror", "string", false, "GitHub download mirror prefix"),
					fspec("--install-dir", "string", false, "Install dir on the target (remote host, or this machine with --local) (default /opt/frpdeck-frps)"),
					fspec("--service-name", "string", false, "systemd service name on the target (default frps)"),
					fspec("--open-firewall", "bool", false, "Attempt to open ufw/firewalld ports (default true)"),
					fspec("--force", "bool", false, "Deploy although frps exists on the target (legacy non-Hub mode only)"),
					fspec("--no-hub", "bool", false, "Legacy mode: deploy plain frps without frpdeck-hub"),
					fspec("--hub-port", "int", false, "Remote Hub HTTPS port (default 7500)"),
					fspec("--hub-bin", "string", false, "Explicit Linux frpdeck ELF binary path for cross-OS/arch deploy"),
					fspec("--hub-url", "string", false, "Download URL template for Linux frpdeck Hub binary"),
					fspec("--disable-hub-tls", "bool", false, "Disable TLS on remote Hub"),
					fspec("--allow-legacy-clients", "bool", false, "Allow traditional frpc clients authenticating with auth.token only (auto-enabled when restoring plain frps.toml)"),
					fspec("--init-user", "string", false, "Optional initial Hub account username to register over SSH during deploy"),
					fspec("--init-password", "string", false, "Optional initial Hub account password"),
					fspec("--init-role", "string", false, "Optional initial Hub account role: admin | user"),
					fspec("--from-backup", "string", false, "Restore original frps.toml, Hub accounts, and same-host TLS cert from a local backup ID or name"),
				},
			},
			{
				"command": "server register",
				"summary": "Connect to a deployed remote frpdeck-hub server over SSH to register a new admin or standard user account (admin can configure and operate frps; user can connect FRPC and view own tunnels), then automatically log in over HTTPS.",
				"flags": []flagSpec{
					fspec("--node", "string", false, "Existing local node ID or name (optional)"),
					fspec("--name", "string", false, "Display name for this node"),
					fspec("--host", "string", true, "Remote server IP or domain (SSH)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--ssh-user", "string", false, "SSH user (default root)"),
					fspec("--ssh-password", "string", false, "SSH password"),
					fspec("--key-file", "string", false, "SSH private key file path"),
					fspec("--key", "string", false, "SSH private key content"),
					fspec("--key-pass", "string", false, "Encrypted private key passphrase"),
					fspec("--sudo-password", "string", false, "Sudo password"),
					fspec("--insecure", "bool", false, "Skip SSH host key check"),
					fspec("--install-dir", "string", false, "Optional remote install dir override"),
					fspec("--user", "string", true, "Hub account username to register"),
					fspec("--password", "string", true, "Hub account password (min 6 chars)"),
					fspec("--role", "string", false, "Account role: admin (can configure server) | user (standard FRPC user)"),
				},
			},
			{
				"command": "server hub-login",
				"summary": "Log into a remote frpdeck-hub with username and password from any Linux/Windows computer to connect FRPC and manage frps according to role (no SSH required).",
				"flags": []flagSpec{
					fspec("--node", "string", false, "Existing local node ID or name (optional)"),
					fspec("--name", "string", false, "Display name for this node"),
					fspec("--hub-url", "string", false, "Remote Hub URL (e.g. https://1.2.3.4:7500)"),
					fspec("--host", "string", false, "Remote server IP or domain"),
					fspec("--hub-port", "int", false, "Remote Hub port (default 7500)"),
					fspec("--cert-fp", "string", false, "Expected Hub TLS SHA-256 fingerprint (optional, TOFU if empty)"),
					fspec("--user", "string", true, "Hub account username"),
					fspec("--password", "string", true, "Hub account password"),
				},
			},
			{
				"command": "server uninstall",
				"summary": "Stop, remove and reclaim remote frps and frpdeck-hub strictly over SSH (always requires explicit SSH credentials). Automatically captures an encrypted local backup of frps.toml, Hub accounts and TLS cert before wiping the remote host unless --no-backup is passed.",
				"flags": []flagSpec{
					fspec("--node", "string", false, "Optional local node ID to remove after SSH uninstall"),
					fspec("--host", "string", true, "Target server IP or domain"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--user", "string", false, "SSH user (default root)"),
					fspec("--password", "string", false, "SSH password"),
					fspec("--key-file", "string", false, "SSH private key file path"),
					fspec("--key", "string", false, "SSH private key content"),
					fspec("--key-pass", "string", false, "Encrypted private key passphrase"),
					fspec("--sudo-password", "string", false, "Sudo password"),
					fspec("--insecure", "bool", false, "Skip SSH host key check"),
					fspec("--service-name", "string", false, "Optional service name override"),
					fspec("--install-dir", "string", false, "Optional install dir override"),
					fspec("--no-backup", "bool", false, "Skip automatic encrypted local backup before wiping remote host"),
					fspec("--backup-name", "string", false, "Optional custom label for the local backup snapshot"),
				},
			},
			{
				"command": "server backups list",
				"summary": "List encrypted local server configuration and Hub account backups captured before SSH uninstall.",
			},
			{
				"command": "server backups show <id-or-name>",
				"summary": "Inspect a local server backup snapshot and preview its decrypted frps.toml.",
			},
			{
				"command": "server backups export <id-or-name>",
				"summary": "Export a stored local backup to a portable JSON file (frps.toml, Hub accounts, TLS cert) for archiving or restoring from another computer.",
				"flags": []flagSpec{
					fspec("--out", "string", false, "Output file path (prints JSON to stdout if omitted)"),
				},
			},
			{
				"command": "server backups import",
				"summary": "Import an exported frpdeck backup JSON file or a standalone frps.toml file into local backups so it can be restored onto a new server.",
				"flags": []flagSpec{
					fspec("--file", "string", true, "Path to exported .json backup file or frps.toml"),
					fspec("--name", "string", false, "Optional custom label for the imported backup"),
					fspec("--source-host", "string", false, "Optional original server IP/domain"),
				},
			},
			{
				"command": "server backups delete <id-or-name>",
				"summary": "Delete a stored local server backup snapshot.",
			},
			{
				"command": "server users <node>",
				"summary": "Admin only: list all registered accounts on a remote frpdeck-hub.",
			},
			{
				"command": "server login",
				"summary": "Authenticate to an existing frps dashboard with username/password and register it as a managed node.",
				"flags": []flagSpec{
					fspec("--host", "string", false, "Server host (required unless --local)"),
					fspec("--local", "bool", false, "The frps runs on this machine: manage it without SSH (host defaults to 127.0.0.1)"),
					fspec("--sudo-password", "string", false, "Sudo password, for operations on the machine's frps service"),
					fspec("--dashboard-port", "int", false, "Dashboard port (default 7500)"),
					fspec("--user", "string", true, "Dashboard username"),
					fspec("--password", "string", true, "Dashboard password"),
					fspec("--bind-port", "int", false, "frps bindPort (auto-detected if 0)"),
					fspec("--token", "string", false, "FRP auth token for auto-filling clients"),
					fspec("--tls", "bool", false, "Use HTTPS for dashboard"),
					fspec("--name", "string", false, "Node display name"),
					fspec("--ssh-user", "string", false, "Optional SSH user for remote ops"),
					fspec("--ssh-port", "int", false, "Optional SSH port (default 22)"),
					fspec("--ssh-password", "string", false, "Optional SSH password for remote ops"),
					fspec("--ssh-key-file", "string", false, "Optional SSH private key file for remote ops: a cloud vendor's .pem (PKCS#1), OpenSSH or PKCS#8, plain or encrypted. --key-file is the same flag"),
					fspec("--key-pass", "string", false, "Passphrase of an encrypted private key (default $FRPDECK_SSH_KEY_PASS); a key that is not encrypted ignores it. --ssh-key-pass is the same flag"),
					fspec("--skip-verify", "bool", false, "Skip live Dashboard verification"),
				},
			},
			{"command": "server list", "summary": "List all managed frps server nodes."},
			{"command": "server get <id-or-name>", "summary": "Inspect a single managed server node record."},
			{
				"command": "server update <id-or-name>",
				"summary": "Update stored node metadata, Dashboard/Token credentials, SSH settings (password, private key, its passphrase), or whether the frps is on this machine (--local / --local=false). A private key is checked before it is stored: exit 2 when it cannot be used, 3 when its passphrase is missing or wrong.",
				"flags": []flagSpec{
					fspec("--name", "string", false, "New display name"),
					fspec("--host", "string", false, "New host"),
					fspec("--bind-port", "int", false, "Bind port"),
					fspec("--dashboard-port", "int", false, "Dashboard port"),
					fspec("--user", "string", false, "Dashboard user"),
					fspec("--password", "string", false, "Dashboard password"),
					fspec("--token", "string", false, "FRP auth token"),
					fspec("--tls", "bool", false, "Dashboard HTTPS"),
					fspec("--tls-only", "bool", false, "Force TLS only"),
					fspec("--ssh-user", "string", false, "SSH user"),
					fspec("--ssh-port", "int", false, "SSH port"),
					fspec("--ssh-password", "string", false, "SSH password"),
					fspec("--ssh-key-file", "string", false, "Optional SSH private key file for remote ops: a cloud vendor's .pem (PKCS#1), OpenSSH or PKCS#8, plain or encrypted. --key-file is the same flag"),
					fspec("--key-pass", "string", false, "New passphrase of the node's private key: it must open the new key, or the stored key when only the passphrase changes. A passphrase from $FRPDECK_SSH_KEY_PASS applies only together with a new key. --ssh-key-pass is the same flag"),
					fspec("--sudo-password", "string", false, "Sudo password"),
					fspec("--insecure", "bool", false, "Skip SSH host key check"),
					fspec("--local", "bool", false, "The frps runs on this machine: service and config operations run locally, not over SSH (--local=false switches back)"),
					fspec("--install-dir", "string", false, "Install dir on the target (default /opt/frpdeck-frps)"),
					fspec("--service-name", "string", false, "systemd service name on the target (default frps)"),
				},
			},
			{"command": "server status <id-or-name>", "summary": "Query live frps serverInfo, online clients, proxies and occupied remote ports via Dashboard API."},
			{"command": "server credentials <id-or-name>", "summary": "Return decrypted bindPort, token, dashboard URL and login credentials for a node."},
			{"command": "server clear-offline <id-or-name>", "summary": "Delete offline proxy entries from the frps Dashboard."},
			{
				"command": "server service <id-or-name> <start|stop|restart|status|uninstall>",
				"summary": "Operate a node's frps systemd unit: over SSH for a remote node, directly on this machine for a local one.",
				"flags":   []flagSpec{fspec("--remove-record", "bool", false, "Remove local node record after uninstall")},
			},
			{
				"command": "server logs <id-or-name>",
				"summary": "Tail a node's frps log: over SSH for a remote node, directly on this machine for a local one.",
				"flags":   []flagSpec{fspec("--lines", "int", false, "Number of lines (default 100)")},
			},
			{"command": "server config-get <id-or-name>", "summary": "Read a node's frps.toml: over SSH for a remote node, directly on this machine for a local one."},
			{
				"command": "server config-set <id-or-name>",
				"summary": "Verify with `frps verify`, write the new frps.toml to the node (over SSH for a remote node, directly on this machine for a local one), optionally restart, and sync local node metadata.",
				"flags": []flagSpec{
					fspec("--file", "string", true, "Local frps.toml path or '-' for stdin"),
					fspec("--restart", "bool", false, "Restart frps after saving (default true)"),
				},
			},
			{"command": "server probe <id-or-name>", "summary": "TCP reachability probe for bindPort and dashboardPort."},
			{"command": "server delete <id-or-name>", "summary": "Remove a node record from local storage (does not uninstall the frps on the machine)."},
			{"command": "client list", "summary": "List all client profiles with built-in process and local systemd statuses."},
			{
				"command": "client create",
				"summary": "Create a client profile linked to a managed node (auto-fills serverAddr/port/token) or manual server.",
				"flags": []flagSpec{
					fspec("--name", "string", true, "Unique client profile name"),
					fspec("--node", "string", false, "Managed server node ID or name"),
					fspec("--server-addr", "string", false, "Server address (required if --node omitted)"),
					fspec("--server-port", "int", false, "Server port (default 7000)"),
					fspec("--token", "string", false, "Auth token"),
					fspec("--tls", "bool", false, "Enable TLS transport"),
					fspec("--auto-start", "bool", false, "Auto-start built-in frpc on serve"),
					fspec("--frp-version", "string", false, "frp version"),
				},
			},
			{
				"command": "client update <client>",
				"summary": "Update a client profile (hot-reloads if built-in frpc is running).",
				"flags": []flagSpec{
					fspec("--name", "string", false, "New profile name"),
					fspec("--node", "string", false, "Relink managed node"),
					fspec("--server-addr", "string", false, "Server address"),
					fspec("--server-port", "int", false, "Server port"),
					fspec("--token", "string", false, "Auth token"),
					fspec("--tls", "bool", false, "Enable/disable TLS"),
					fspec("--auto-start", "bool", false, "Enable/disable autoStart"),
					fspec("--frp-version", "string", false, "frp version"),
				},
			},
			{"command": "client delete <client>", "summary": "Delete a client profile (stops built-in frpc, uninstalls local systemd service, removes config dir)."},
			{
				"command": "client proxy add <client>",
				"summary": "Add or update a tunnel rule (with remotePort conflict check) and hot-reload if built-in frpc is running.",
				"flags": []flagSpec{
					fspec("--name", "string", true, "Tunnel name"),
					fspec("--type", "string", false, "tcp|udp|http|https|stcp|xtcp|sudp (default tcp)"),
					fspec("--local-ip", "string", false, "Local target IP (default 127.0.0.1)"),
					fspec("--local-port", "int", true, "Local target port"),
					fspec("--remote-port", "int", false, "Remote exposed port (tcp/udp)"),
					fspec("--domains", "string", false, "Comma-separated custom domains (http/https)"),
					fspec("--subdomain", "string", false, "Subdomain (http/https)"),
					fspec("--secret-key", "string", false, "Secret key (stcp/xtcp/sudp)"),
				},
			},
			{"command": "client proxy rm <client> <proxy-name>", "summary": "Remove a tunnel rule and hot-reload if running."},
			{
				"command": "client visitor add <client>",
				"summary": "Add or update an STCP/XTCP/SUDP visitor rule and hot-reload if running.",
				"flags": []flagSpec{
					fspec("--name", "string", true, "Visitor name"),
					fspec("--type", "string", false, "stcp|xtcp|sudp (default stcp)"),
					fspec("--server-name", "string", true, "Target proxy name exposed on server"),
					fspec("--secret-key", "string", false, "Secret key matching target proxy"),
					fspec("--bind-addr", "string", false, "Local bind address (default 127.0.0.1)"),
					fspec("--bind-port", "int", true, "Local listen port"),
				},
			},
			{"command": "client visitor rm <client> <visitor-name>", "summary": "Remove a visitor rule and hot-reload if running."},
			{"command": "client start <client>", "summary": "Start the built-in managed frpc process (auto-downloads local frpc binary if needed)."},
			{"command": "client stop <client>", "summary": "Stop the built-in managed frpc process."},
			{"command": "client reload <client>", "summary": "Hot-reload configuration into the running built-in frpc process."},
			{"command": "client status <client>", "summary": "Inspect client profile, built-in frpc runtime status, live proxy statuses, and local systemd service status."},
			{
				"command": "client logs <client>",
				"summary": "Read built-in frpc log tail.",
				"flags":   []flagSpec{fspec("--lines", "int", false, "Tail lines (default 100)")},
			},
			{"command": "client toml <client>", "summary": "Render frpc.toml configuration."},
			{"command": "client install-script <client>", "summary": "Render a standalone bash installer script for deploying frpc on another Linux host."},
			{
				"command": "client deploy-local <client>",
				"summary": "Install frpc + config as a persistent Linux systemd service (--mode user|system; stops built-in runner automatically).",
				"flags": []flagSpec{
					fspec("--mode", "string", false, "user (default) or system"),
					fspec("--service-name", "string", false, "Custom systemd service name"),
					fspec("--install-dir", "string", false, "Custom install directory"),
					fspec("--sudo-password", "string", false, "Sudo password (system mode)"),
				},
			},
			{
				"command": "client local <client> <status|start|stop|restart|sync|uninstall>",
				"summary": "Manage the deployed local Linux systemd frpc service.",
				"flags":   []flagSpec{fspec("--sudo-password", "string", false, "Sudo password (system mode)")},
			},
		},
	}
}

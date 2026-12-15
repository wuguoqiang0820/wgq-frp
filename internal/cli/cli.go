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
	"strings"
	"syscall"
	"time"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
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

type Envelope struct {
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
	Code  int    `json:"code,omitempty"`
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
		return emitOK(opts, map[string]any{"version": Version, "os": "linux"}, fmt.Sprintf("frpdeck %s\n", Version))
	case "schema":
		return emitOK(opts, commandSchema(), "")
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
		fmt.Fprintf(os.Stderr, "[autostart] "+f+"\n", a...)
	})

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	fmt.Fprintf(os.Stderr, "frpdeck v%s listening on http://%s\n", Version, *addr)
	fmt.Fprintf(os.Stderr, "Data dir : %s\n", svc.Store.Dir())
	fmt.Fprintf(os.Stderr, "API token: %s (saved at %s)\n", tok, svc.Store.TokenPath())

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
		return emitErr(opts, ExitUsage, "用法: frpdeck server <deploy|test-ssh|login|list|get|update|credentials|status|clear-offline|service|logs|config-get|config-set|probe|delete>")
	}
	ctx := context.Background()
	switch args[0] {
	case "deploy":
		return cmdServerDeploy(ctx, svc, opts, args[1:])
	case "test-ssh":
		return cmdServerTestSSH(ctx, svc, opts, args[1:])
	case "login":
		return cmdServerLogin(ctx, svc, opts, args[1:])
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
				fmt.Fprintf(&b, "%s\t%s\t%s:%d\tdashboard=:%d\tv%s\tssh=%v\n",
					n.ID, n.Name, n.Host, n.BindPort, n.DashboardPort, n.FrpVersion, n.HasSSH)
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
		n, err := svc.FindNode(args[1])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		dc, err := svc.DashboardForNode(n)
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		if err := dc.ClearOfflineProxies(ctx); err != nil {
			return emitErr(opts, ExitNetwork, err.Error())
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
		out, err := deploy.RemoteServiceAction(ctx, svc.Store, n, pos[1])
		if err != nil {
			return emitErr(opts, ExitNetwork, err.Error())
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
		out, err := deploy.RemoteLogs(ctx, svc.Store, n, *lines)
		if err != nil {
			return emitErr(opts, ExitNetwork, err.Error())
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
		content, err := deploy.RemoteReadConfig(ctx, svc.Store, n)
		if err != nil {
			return emitErr(opts, ExitNetwork, err.Error())
		}
		return emitOK(opts, map[string]any{"nodeId": n.ID, "configPath": n.ConfigPath, "content": content}, content)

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
		if err := deploy.RemoteWriteConfig(ctx, svc.Store, n, string(data), *restart); err != nil {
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
	fs.StringVar(&req.Name, "name", "", "Display name")
	fs.StringVar(&req.Host, "host", "", "Target server IP/domain")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHUser, "user", "root", "SSH user")
	fs.StringVar(&req.SSHPassword, "password", "", "SSH password")
	fs.StringVar(&keyFile, "key-file", "", "SSH private key path")
	fs.StringVar(&req.SSHKey, "key", "", "SSH private key content")
	fs.StringVar(&req.SSHKeyPass, "key-pass", "", "SSH key passphrase")
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password")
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
	fs.StringVar(&req.InstallDir, "install-dir", "/opt/frpdeck-frps", "Remote install dir")
	fs.StringVar(&req.ServiceName, "service-name", "frps", "Remote systemd service name")
	fs.BoolVar(&req.OpenFirewall, "open-firewall", true, "Attempt to open ufw/firewalld ports")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return emitErr(opts, ExitUsage, fmt.Sprintf("读取私钥文件失败: %v", err))
		}
		req.SSHKey = string(b)
	}

	var emitLog func(string)
	if !opts.JSON {
		emitLog = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}
	res, err := deploy.DeployServer(ctx, svc.Store, req, emitLog)
	if err != nil {
		return emitErr(opts, ExitNetwork, err.Error())
	}
	human := fmt.Sprintf(`部署成功！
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
	return emitOK(opts, res, human)
}

func cmdServerTestSSH(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server test-ssh")
	var req deploy.ServerRequest
	var keyFile string
	fs.StringVar(&req.Host, "host", "", "Host")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHUser, "user", "root", "SSH user")
	fs.StringVar(&req.SSHPassword, "password", "", "SSH password")
	fs.StringVar(&keyFile, "key-file", "", "SSH key file")
	fs.StringVar(&req.SSHKeyPass, "key-pass", "", "SSH key passphrase")
	fs.BoolVar(&req.SSHInsecure, "insecure", false, "Skip host key verification")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		req.SSHKey = string(b)
	}
	info, err := svc.TestSSH(ctx, req)
	if err != nil {
		return emitErr(opts, ExitNetwork, err.Error())
	}
	return emitOK(opts, info, formatJSON(info))
}

func cmdServerLogin(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server login")
	var req app.NodeLoginRequest
	var keyFile string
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
	fs.StringVar(&keyFile, "ssh-key-file", "", "Optional SSH key file")
	fs.BoolVar(&req.SkipVerify, "skip-verify", false, "Skip dashboard login verification")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		req.SSHKey = string(b)
	}
	view, info, err := svc.LoginAndAddNode(ctx, req)
	if err != nil {
		return emitErr(opts, codeForLoginErr(err), err.Error())
	}
	return emitOK(opts, map[string]any{"node": view, "serverInfo": info},
		fmt.Sprintf("登录成功，节点已纳管: %s (%s:%d)\n", view.ID, view.Host, view.BindPort))
}

func codeForLoginErr(err error) int {
	if errors.Is(err, app.ErrConflict) {
		return ExitConflict
	}
	return ExitAuth
}

func cmdServerUpdate(svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server update")
	var req app.NodeUpdateRequest
	var keyFile string
	var dashTLS, tlsOnly, sshInsecure bool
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
	fs.StringVar(&keyFile, "ssh-key-file", "", "SSH key file")
	fs.StringVar(&req.SSHKeyPass, "ssh-key-pass", "", "SSH key passphrase")
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password")
	fs.BoolVar(&sshInsecure, "insecure", false, "Skip SSH host key check")
	fs.StringVar(&req.InstallDir, "install-dir", "", "Remote install dir")
	fs.StringVar(&req.ServiceName, "service-name", "", "Remote systemd service name")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil || len(pos) != 1 {
		return emitErr(opts, ExitUsage, "用法: frpdeck server update <id-or-name> [--name ...] [--token ...] [--ssh-user ...]")
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tls":
			req.DashboardTLS = &dashTLS
		case "tls-only":
			req.TLSOnly = &tlsOnly
		case "insecure":
			req.SSHInsecure = &sshInsecure
		}
	})
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		req.SSHKey = string(b)
	}
	view, err := svc.UpdateNode(pos[0], req)
	if err != nil {
		return emitErr(opts, codeForErr(err), err.Error())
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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Envelope{OK: true, Data: data})
		return ExitOK
	}
	fmt.Print(human)
	return ExitOK
}

func emitErr(opts GlobalOpts, code int, msg string) int {
	if opts.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(Envelope{OK: false, Error: msg, Code: code})
		return code
	}
	fmt.Fprintf(os.Stderr, "error: %s\n", msg)
	return code
}

func codeForErr(err error) int {
	switch {
	case errors.Is(err, app.ErrNotFound):
		return ExitNotFound
	case errors.Is(err, app.ErrAuth):
		return ExitAuth
	case errors.Is(err, app.ErrConflict):
		return ExitConflict
	default:
		return ExitGeneral
	}
}

func formatJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b) + "\n"
}

func printRootHelp() {
	fmt.Print(`frpdeck - 一站式 FRP 部署器 + 服务端管理器 + 内置/本地客户端 (Linux)

用法:
  frpdeck [--json] [--home <dir>] <command> [args...]

全局标志 (可放在任意位置):
  --json                 输出结构化 JSON ({"ok":true,"data":...})，供 Agent/脚本解析
  --home <dir>           数据目录 (默认 ~/.frpdeck 或 $FRPDECK_HOME)

核心命令:
  serve                  启动 Web 控制台与 REST API (--addr 127.0.0.1:17500)
  schema                 输出面向 AI Agent 的完整命令清单与参数规范 (JSON)
  version                显示版本号
  auth                   管理本地管理员密码与 API Token
  settings               读取/修改默认 frp 版本与镜像源

  server deploy          通过 SSH 一键部署 frps 并自动纳管，返回完整连接信息
  server test-ssh        测试目标机 SSH 连通性与系统架构
  server login           使用 Dashboard 账号密码登录并纳管已有 frps
  server list            列出所有纳管服务端节点
  server get <id>        查看单个服务端节点详情
  server update <id>     更新节点名称、连接参数、Token 或 SSH 凭证
  server status <id>     实时查询服务端信息、在线客户端与隧道列表
  server credentials <id> 查看服务端 Token 与 Dashboard 账密
  server clear-offline <id> 清理离线隧道
  server service <id> <start|stop|restart|status|uninstall> [--remove-record]  SSH 运维远端 frps
  server logs <id>       通过 SSH 拉取远端 frps 日志
  server config-get <id> 通过 SSH 读取远端 frps.toml
  server config-set <id> --file <path|->  校验并更新远端 frps.toml（自动同步本地记录）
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

退出码: 0=成功, 1=一般错误, 2=参数错误, 3=认证错误, 4=网络/SSH错误, 5=资源不存在, 6=资源冲突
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
		"description": "FRP server SSH deployer, dashboard/SSH server manager, built-in frpc runner, and Linux systemd local client deployer.",
		"globalFlags": []flagSpec{
			fspec("--json", "bool", false, "Emit structured JSON envelope {ok, data, error, code}"),
			fspec("--home", "string", false, "State directory override (default ~/.frpdeck or $FRPDECK_HOME)"),
		},
		"exitCodes": map[string]int{
			"ok": 0, "generalError": 1, "usageError": 2, "authError": 3, "networkError": 4, "notFound": 5, "conflict": 6,
		},
		"commands": []map[string]any{
			{"command": "version", "summary": "Print frpdeck version and OS target."},
			{"command": "schema", "summary": "Emit this machine-readable command schema for AI agents."},
			{
				"command": "serve",
				"summary": "Start the embedded Web UI + JSON REST API daemon (auto-starts clients marked autoStart).",
				"flags": []flagSpec{
					fspec("--addr", "string", false, "Listen address (default 127.0.0.1:17500)"),
					fspec("--admin-password", "string", false, "Initialize admin password on first run"),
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
				"command": "server test-ssh",
				"summary": "Test SSH connectivity, remote OS/arch, user and systemd availability.",
				"flags": []flagSpec{
					fspec("--host", "string", true, "Target host IP or domain"),
					fspec("--user", "string", false, "SSH username (default root)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--password", "string", false, "SSH password"),
					fspec("--key-file", "string", false, "Path to SSH private key file"),
					fspec("--key-pass", "string", false, "SSH key passphrase"),
					fspec("--insecure", "bool", false, "Skip SSH host key verification"),
				},
			},
			{
				"command": "server deploy",
				"summary": "Deploy frps to a remote Linux host via SSH, configure systemd, verify health, auto-register node, and return credentials.",
				"flags": []flagSpec{
					fspec("--host", "string", true, "Target server IP or domain"),
					fspec("--user", "string", false, "SSH user (default root)"),
					fspec("--ssh-port", "int", false, "SSH port (default 22)"),
					fspec("--password", "string", false, "SSH password"),
					fspec("--key-file", "string", false, "Path to SSH private key"),
					fspec("--key", "string", false, "Inline SSH private key"),
					fspec("--key-pass", "string", false, "SSH key passphrase"),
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
					fspec("--install-dir", "string", false, "Remote install directory (default /opt/frpdeck-frps)"),
					fspec("--service-name", "string", false, "Remote systemd service name (default frps)"),
					fspec("--open-firewall", "bool", false, "Attempt to open ufw/firewalld ports (default true)"),
				},
			},
			{
				"command": "server login",
				"summary": "Authenticate to an existing frps dashboard with username/password and register it as a managed node.",
				"flags": []flagSpec{
					fspec("--host", "string", true, "Server host"),
					fspec("--dashboard-port", "int", false, "Dashboard port (default 7500)"),
					fspec("--user", "string", true, "Dashboard username"),
					fspec("--password", "string", true, "Dashboard password"),
					fspec("--bind-port", "int", false, "frps bindPort (auto-detected if 0)"),
					fspec("--token", "string", false, "FRP auth token for auto-filling clients"),
					fspec("--tls", "bool", false, "Use HTTPS for dashboard"),
					fspec("--name", "string", false, "Node display name"),
					fspec("--ssh-user", "string", false, "Optional SSH user for remote ops"),
					fspec("--ssh-port", "int", false, "Optional SSH port (default 22)"),
					fspec("--ssh-password", "string", false, "Optional SSH password"),
					fspec("--ssh-key-file", "string", false, "Optional SSH private key path"),
					fspec("--skip-verify", "bool", false, "Skip live Dashboard verification"),
				},
			},
			{"command": "server list", "summary": "List all managed frps server nodes."},
			{"command": "server get <id-or-name>", "summary": "Inspect a single managed server node record."},
			{
				"command": "server update <id-or-name>",
				"summary": "Update stored node metadata, Dashboard/Token credentials, or SSH settings.",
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
					fspec("--ssh-key-file", "string", false, "SSH private key path"),
					fspec("--ssh-key-pass", "string", false, "SSH key passphrase"),
					fspec("--sudo-password", "string", false, "Sudo password"),
					fspec("--insecure", "bool", false, "Skip SSH host key check"),
					fspec("--install-dir", "string", false, "Remote install directory"),
					fspec("--service-name", "string", false, "Remote service name"),
				},
			},
			{"command": "server status <id-or-name>", "summary": "Query live frps serverInfo, online clients, proxies and occupied remote ports via Dashboard API."},
			{"command": "server credentials <id-or-name>", "summary": "Return decrypted bindPort, token, dashboard URL and login credentials for a node."},
			{"command": "server clear-offline <id-or-name>", "summary": "Delete offline proxy entries from the frps Dashboard."},
			{
				"command": "server service <id-or-name> <start|stop|restart|status|uninstall>",
				"summary": "Operate remote frps systemd unit via SSH.",
				"flags":   []flagSpec{fspec("--remove-record", "bool", false, "Remove local node record after uninstall")},
			},
			{
				"command": "server logs <id-or-name>",
				"summary": "Tail remote frps logs via SSH.",
				"flags":   []flagSpec{fspec("--lines", "int", false, "Number of lines (default 100)")},
			},
			{"command": "server config-get <id-or-name>", "summary": "Read remote frps.toml via SSH."},
			{
				"command": "server config-set <id-or-name>",
				"summary": "Verify with `frps verify`, upload new frps.toml via SSH, optionally restart, and sync local node metadata.",
				"flags": []flagSpec{
					fspec("--file", "string", true, "Local frps.toml path or '-' for stdin"),
					fspec("--restart", "bool", false, "Restart frps after saving (default true)"),
				},
			},
			{"command": "server probe <id-or-name>", "summary": "TCP reachability probe for bindPort and dashboardPort."},
			{"command": "server delete <id-or-name>", "summary": "Remove a node record from local storage (does not uninstall remote frps)."},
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

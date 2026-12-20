package cli

import (
	"context"
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/hub"
)

// cmdHub runs the remote frpdeck-hub daemon (invoked by frps-hub.service on
// deployed Linux servers).
func cmdHub(opts GlobalOpts, args []string) int {
	fs := newFlagSet("hub")
	cfgPath := fs.String("config", "/opt/frpdeck-frps/hub/hub.json", "Path to hub.json")
	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if fs.NArg() > 0 {
		return emitErr(opts, ExitUsage, "多余的位置参数: "+strings.Join(fs.Args(), " "))
	}

	cfg, err := hub.LoadConfig(*cfgPath)
	if err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	hs, err := hub.OpenStore(cfg.DataDir, cfg.InitRegisterKey)
	if err != nil {
		return emitErr(opts, ExitGeneral, fmt.Sprintf("初始化 Hub 数据目录失败: %v", err))
	}
	srv := hub.NewServer(*cfg, *cfgPath, hs)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	err = srv.Run(ctx, func(f string, a ...any) {
		fmt.Fprintf(stderr, "[frpdeck-hub] "+f+"\n", a...)
	})
	if err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	return ExitOK
}

func cmdServerRegister(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server register")
	var req app.HubRegisterRequest
	fs.StringVar(&req.NodeID, "node", "", "Existing local node ID or name (optional)")
	fs.StringVar(&req.Name, "name", "", "Display name for this node")
	fs.StringVar(&req.HubURL, "hub-url", "", "Remote Hub URL (e.g. https://1.2.3.4:7500)")
	fs.StringVar(&req.Host, "host", "", "Remote server IP/domain")
	fs.IntVar(&req.HubPort, "hub-port", hub.DefaultHubPort, "Remote Hub port")
	fs.StringVar(&req.CertFingerprint, "cert-fp", "", "Expected Hub TLS certificate SHA-256 fingerprint (optional, TOFU if empty)")
	fs.StringVar(&req.RegisterKey, "key", "", "Registration Key returned on first deployment")
	fs.StringVar(&req.Username, "user", "", "Account username to register")
	fs.StringVar(&req.Password, "password", "", "Account password")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if strings.TrimSpace(req.RegisterKey) == "" || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return emitErr(opts, ExitUsage, "必须提供 --key、--user 和 --password")
	}

	view, authRes, err := svc.HubRegisterNode(ctx, req)
	if err != nil {
		return emitErr(opts, codeForErr(err), err.Error())
	}
	human := fmt.Sprintf("注册并登录成功！\nNode ID  : %s (%s)\nHub URL  : %s\n账号     : %s\n角色     : %s\n绑定端口 : %s:%d\n",
		view.ID, view.Name, view.HubURL, authRes.User.Username, authRes.User.Role, view.Host, view.BindPort)
	return emitOK(opts, map[string]any{"node": view, "user": authRes.User}, human)
}

func cmdServerHubLogin(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server hub-login")
	var req app.HubLoginRequest
	fs.StringVar(&req.NodeID, "node", "", "Existing local node ID or name (optional)")
	fs.StringVar(&req.Name, "name", "", "Display name for this node")
	fs.StringVar(&req.HubURL, "hub-url", "", "Remote Hub URL (e.g. https://1.2.3.4:7500)")
	fs.StringVar(&req.Host, "host", "", "Remote server IP/domain")
	fs.IntVar(&req.HubPort, "hub-port", hub.DefaultHubPort, "Remote Hub port")
	fs.StringVar(&req.CertFingerprint, "cert-fp", "", "Expected Hub TLS certificate SHA-256 fingerprint (optional, TOFU if empty)")
	fs.StringVar(&req.Username, "user", "", "Hub account username")
	fs.StringVar(&req.Password, "password", "", "Hub account password")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return emitErr(opts, ExitUsage, "必须提供 --user 和 --password")
	}

	view, authRes, err := svc.HubLoginNode(ctx, req)
	if err != nil {
		return emitErr(opts, codeForErr(err), err.Error())
	}
	human := fmt.Sprintf("登录远程 Hub 成功！\nNode ID  : %s (%s)\nHub URL  : %s\n账号     : %s\n角色     : %s\n绑定端口 : %s:%d\n",
		view.ID, view.Name, view.HubURL, authRes.User.Username, authRes.User.Role, view.Host, view.BindPort)
	return emitOK(opts, map[string]any{"node": view, "user": authRes.User}, human)
}

func cmdServerUninstall(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server uninstall")
	var req deploy.UninstallRequest
	var keyFile string
	fs.StringVar(&req.NodeID, "node", "", "Optional local node ID to remove after SSH uninstall")
	fs.StringVar(&req.Host, "host", "", "Target server IP/domain (required)")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHUser, "user", "root", "SSH user")
	fs.StringVar(&req.SSHPassword, "password", "", "SSH password")
	keyFileFlags(fs, &keyFile)
	fs.StringVar(&req.SSHKey, "key", "", "SSH private key content")
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password")
	fs.BoolVar(&req.SSHInsecure, "insecure", false, "Skip SSH host key check")
	fs.StringVar(&req.ServiceName, "service-name", "", "Optional service name override")
	fs.StringVar(&req.InstallDir, "install-dir", "", "Optional install dir override")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}

	var emitLog func(string)
	if !opts.JSON {
		emitLog = func(line string) { fmt.Fprintln(stderr, line) }
	}
	res, err := svc.UninstallRemoteServer(ctx, req, emitLog)
	if err != nil {
		return emitErr(opts, codeForKeyOr(err, ExitNetwork), keyError(err, keyFile).Error())
	}
	human := fmt.Sprintf("卸载回收完成！\nHost          : %s\nFound         : %v\nRemoved Units : %s\nRemoved Dirs  : %s\nLocal Removed : %v\n",
		res.Host, res.Found, strings.Join(res.RemovedUnits, ", "), strings.Join(res.RemovedDirs, ", "), res.RemovedLocalNode)
	return emitOK(opts, res, human)
}

func cmdServerRegisterKey(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server register-key")
	rotate := fs.Bool("rotate", false, "Generate a new registration key (old key stops working for new registrations)")
	pos, err := parseFlagsMixed(fs, args)
	if err != nil || len(pos) != 1 {
		return emitErr(opts, ExitUsage, "用法: frpdeck server register-key <node-id-or-name> [--rotate]")
	}
	var rk string
	if *rotate {
		rk, err = svc.HubRotateRegisterKey(ctx, pos[0])
	} else {
		rk, err = svc.HubGetRegisterKey(ctx, pos[0])
	}
	if err != nil {
		return emitErr(opts, codeForErr(err), err.Error())
	}
	return emitOK(opts, map[string]any{"registerKey": rk, "rotated": *rotate}, fmt.Sprintf("Register Key: %s\n", rk))
}

func cmdServerUsers(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	if len(args) != 1 {
		return emitErr(opts, ExitUsage, "用法: frpdeck server users <node-id-or-name>")
	}
	users, err := svc.HubListUsers(ctx, args[0])
	if err != nil {
		return emitErr(opts, codeForErr(err), err.Error())
	}
	var b strings.Builder
	for _, u := range users {
		st := "active"
		if u.Disabled {
			st = "disabled"
		}
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", u.ID, u.Username, u.Role, st)
	}
	return emitOK(opts, users, b.String())
}

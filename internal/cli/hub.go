package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"frpdeck/internal/app"
	"frpdeck/internal/deploy"
	"frpdeck/internal/hub"
)

// cmdHub runs the remote frpdeck-hub daemon (`frpdeck hub --config ...`) or
// registers a local Hub account (`frpdeck hub register ...`, invoked over SSH).
func cmdHub(opts GlobalOpts, args []string) int {
	if len(args) > 0 && args[0] == "register" {
		return cmdHubLocalRegister(opts, args[1:])
	}
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}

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
	hs, err := hub.OpenStore(cfg.DataDir)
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

// cmdHubLocalRegister creates a Hub account directly in the local HubStore on
// the remote server. Invoked over SSH by `frpdeck server register` or deploy.
func cmdHubLocalRegister(opts GlobalOpts, args []string) int {
	fs := newFlagSet("hub register")
	cfgPath := fs.String("config", "/opt/frpdeck-frps/hub/hub.json", "Path to hub.json")
	username := fs.String("user", "", "Username to create")
	password := fs.String("password", "", "Account password")
	passwordFile := fs.String("password-file", "", "Read password from file (deleted after reading)")
	passwordStdin := fs.Bool("password-stdin", false, "Read password from stdin")
	role := fs.String("role", "", "Account role: admin | user (default: first=admin, subsequent=user)")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}

	pw := *password
	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		_ = os.Remove(*passwordFile)
		if err != nil {
			return emitErr(opts, ExitGeneral, fmt.Sprintf("读取密码文件失败: %v", err))
		}
		pw = strings.TrimRight(string(b), "\r\n")
	} else if *passwordStdin {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return emitErr(opts, ExitGeneral, fmt.Sprintf("读取标准输入密码失败: %v", err))
		}
		pw = strings.TrimRight(string(b), "\r\n")
	}

	if strings.TrimSpace(*username) == "" || pw == "" {
		return emitErr(opts, ExitUsage, "必须提供 --user 和密码 (--password / --password-file / --password-stdin)")
	}

	cfg, err := hub.LoadConfig(*cfgPath)
	if err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	hs, err := hub.OpenStore(cfg.DataDir)
	if err != nil {
		return emitErr(opts, ExitGeneral, err.Error())
	}
	u, _, err := hs.CreateUser(*username, pw, *role)
	if err != nil {
		code := ExitGeneral
		if err == hub.ErrUserExists {
			code = ExitConflict
		}
		return emitErr(opts, code, err.Error())
	}

	hubPort := hub.DefaultHubPort
	if _, pStr, err := net.SplitHostPort(cfg.ListenAddr); err == nil {
		if p, cerr := strconv.Atoi(pStr); cerr == nil && p > 0 {
			hubPort = p
		}
	}
	certFP := ""
	if !cfg.DisableTLS {
		if fpBytes, err := os.ReadFile(filepath.Join(cfg.DataDir, "tls.fingerprint")); err == nil {
			certFP = hub.NormalizeFingerprint(string(fpBytes))
		}
	}

	payload := map[string]any{
		"user":            u,
		"hubPort":         hubPort,
		"bindPort":        cfg.FrpsBindPort,
		"disableTls":      cfg.DisableTLS,
		"certFingerprint": certFP,
	}
	human := fmt.Sprintf("账号注册成功: %s (角色=%s, id=%s)\n", u.Username, u.Role, u.ID)
	return emitOK(opts, payload, human)
}

func cmdServerRegister(ctx context.Context, svc *app.Service, opts GlobalOpts, args []string) int {
	fs := newFlagSet("server register")
	var req deploy.SSHRegisterRequest
	var keyFile string
	fs.StringVar(&req.NodeID, "node", "", "Existing local node ID or name (optional)")
	fs.StringVar(&req.Name, "name", "", "Display name for this node")
	fs.StringVar(&req.Host, "host", "", "Remote server IP/domain (SSH)")
	fs.IntVar(&req.SSHPort, "ssh-port", 22, "SSH port")
	fs.StringVar(&req.SSHUser, "ssh-user", "root", "SSH user")
	fs.StringVar(&req.SSHPassword, "ssh-password", "", "SSH password")
	keyFileFlags(fs, &keyFile)
	fs.StringVar(&req.SSHKey, "key", "", "SSH private key content")
	keyPassFlags(fs, &req.SSHKeyPass)
	fs.StringVar(&req.SudoPassword, "sudo-password", "", "Sudo password")
	fs.BoolVar(&req.SSHInsecure, "insecure", false, "Skip SSH host key check")
	fs.StringVar(&req.InstallDir, "install-dir", "", "Optional remote install dir override")
	fs.StringVar(&req.Username, "user", "", "Hub account username to register")
	fs.StringVar(&req.Password, "password", "", "Hub account password")
	fs.StringVar(&req.Role, "role", "", "Account role: admin (can configure server) | user (FRPC access only)")

	if err := fs.Parse(args); err != nil {
		return emitErr(opts, ExitUsage, err.Error())
	}
	if code := useKeyFile(opts, keyFile, func(k string) { req.SSHKey = k }); code != ExitOK {
		return code
	}
	if strings.TrimSpace(req.Host) == "" || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		return emitErr(opts, ExitUsage, "必须提供 --host、--user 和 --password（以及 SSH 认证信息）")
	}

	res, err := svc.HubSSHRegisterNode(ctx, req)
	if err != nil {
		return emitErr(opts, codeForKeyOr(err, codeForErr(err)), keyError(err, keyFile).Error())
	}
	var b strings.Builder
	fmt.Fprintf(&b, "通过 SSH 注册账号成功！\n账号     : %s\n角色     : %s\n", res.User.Username, res.User.Role)
	if res.Node != nil {
		fmt.Fprintf(&b, "Node ID  : %s (%s)\nHub URL  : %s\n绑定端口 : %s:%d\n自动登录 : %v\n",
			res.Node.ID, res.Node.Name, res.Node.HubURL, res.Node.Host, res.Node.BindPort, res.LoggedIn)
	}
	if res.LoginWarning != "" {
		fmt.Fprintf(&b, "提示     : %s\n", res.LoginWarning)
	}
	return emitOK(opts, res, b.String())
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
	fs.BoolVar(&req.SkipBackup, "no-backup", false, "Skip automatic encrypted local backup before wiping remote host")
	fs.StringVar(&req.BackupName, "backup-name", "", "Optional custom label for the local backup snapshot")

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
	var hb strings.Builder
	fmt.Fprintf(&hb, "卸载回收完成！\nHost          : %s\nFound         : %v\nRemoved Units : %s\nRemoved Dirs  : %s\nLocal Removed : %v\n",
		res.Host, res.Found, strings.Join(res.RemovedUnits, ", "), strings.Join(res.RemovedDirs, ", "), res.RemovedLocalNode)
	if res.BackupID != "" {
		fmt.Fprintf(&hb, "Backup ID     : %s (%s, 含 %d 个账号)\n恢复命令      : frpdeck server deploy --host <IP> --from-backup %s ...\n",
			res.BackupID, res.BackupName, res.BackupUserCount, res.BackupID)
	}
	return emitOK(opts, res, hb.String())
}

func cmdServerBackups(svc *app.Service, opts GlobalOpts, args []string) int {
	sub := "list"
	rest := args
	if len(args) > 0 {
		sub = args[0]
		rest = args[1:]
	}
	switch sub {
	case "list", "ls":
		if len(rest) > 0 {
			return emitErr(opts, ExitUsage, "多余的参数: "+strings.Join(rest, " "))
		}
		list, err := svc.ListBackups()
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		var b strings.Builder
		if len(list) == 0 {
			b.WriteString("(暂无本地服务端配置备份)\n")
		} else {
			for _, item := range list {
				mode := "frps"
				if item.HubEnabled {
					mode = fmt.Sprintf("hub:%d/users=%d", item.HubPort, item.UserCount)
				}
				fmt.Fprintf(&b, "%s\t%s\t%s:%d\t%s\t%s\n",
					item.ID, item.Name, item.SourceHost, item.BindPort, mode, item.CreatedAt.Format("2006-01-02 15:04"))
			}
		}
		return emitOK(opts, list, b.String())

	case "show", "get":
		if len(rest) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server backups show <id-or-name>")
		}
		detail, err := svc.GetBackupDetail(rest[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Backup ID  : %s\n名称       : %s\n来源主机   : %s\n绑定端口   : %d\nHub 端口   : %d (启用=%v, 账号=%d, 含TLS证书=%v)\n安装目录   : %s (%s.service)\n创建时间   : %s\n",
			detail.ID, detail.Name, detail.SourceHost, detail.BindPort, detail.HubPort, detail.HubEnabled, detail.UserCount, detail.HasTLSCert, detail.InstallDir, detail.ServiceName, detail.CreatedAt.Format("2006-01-02 15:04:05"))
		if detail.FrpsTOML != "" {
			fmt.Fprintf(&b, "\n--- frps.toml ---\n%s\n", strings.TrimRight(detail.FrpsTOML, "\n"))
		}
		return emitOK(opts, detail, b.String())

	case "export":
		fs := newFlagSet("server backups export")
		outPath := fs.String("out", "", "Output file path (prints JSON to stdout if empty)")
		pos, err := parseFlagsMixed(fs, rest)
		if err != nil || len(pos) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server backups export <id-or-name> [--out <file>]")
		}
		pb, err := svc.ExportBackup(pos[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		data, err := json.MarshalIndent(pb, "", "  ")
		if err != nil {
			return emitErr(opts, ExitGeneral, err.Error())
		}
		if *outPath != "" {
			if err := os.WriteFile(*outPath, data, 0o600); err != nil {
				return emitErr(opts, ExitGeneral, fmt.Sprintf("写入备份文件失败: %v", err))
			}
			return emitOK(opts, map[string]any{"exported": true, "path": *outPath, "name": pb.Name}, fmt.Sprintf("已导出备份到 %s\n", *outPath))
		}
		if opts.JSON {
			return emitOK(opts, pb, "")
		}
		_, _ = stdout.Write(append(data, '\n'))
		return ExitOK

	case "import":
		fs := newFlagSet("server backups import")
		filePath := fs.String("file", "", "Path to exported .json backup or frps.toml file")
		name := fs.String("name", "", "Optional custom label for imported backup")
		sourceHost := fs.String("source-host", "", "Optional original server IP/domain")
		if err := fs.Parse(rest); err != nil {
			return emitErr(opts, ExitUsage, err.Error())
		}
		if strings.TrimSpace(*filePath) == "" {
			return emitErr(opts, ExitUsage, "用法: frpdeck server backups import --file <path> [--name <label>]")
		}
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			return emitErr(opts, ExitUsage, fmt.Sprintf("读取备份文件失败: %v", err))
		}
		view, err := svc.ImportBackup(app.ImportBackupRequest{
			Name:       *name,
			Filename:   filepath.Base(*filePath),
			SourceHost: *sourceHost,
			Content:    string(raw),
		})
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, view, fmt.Sprintf("已导入本地备份 %s (%s)\n", view.ID, view.Name))

	case "delete", "rm":
		if len(rest) != 1 {
			return emitErr(opts, ExitUsage, "用法: frpdeck server backups delete <id-or-name>")
		}
		deleted, err := svc.DeleteBackup(rest[0])
		if err != nil {
			return emitErr(opts, codeForErr(err), err.Error())
		}
		return emitOK(opts, map[string]any{"deleted": true, "backup": deleted}, fmt.Sprintf("已删除本地备份 %s (%s)\n", deleted.ID, deleted.Name))

	default:
		return emitErr(opts, ExitUsage, "用法: frpdeck server backups <list|show|export|import|delete> [args...]")
	}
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

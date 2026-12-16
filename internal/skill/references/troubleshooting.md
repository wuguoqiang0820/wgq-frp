# 排错

命令失败了、SKILL.md 里的退出码对照表解释不了，或者一切成功却仍然访问不到结果时，读这份文件。

## frp 下载失败或很慢

frpdeck 在它运行的机器上从 `github.com/fatedier/frp/releases` 下载 frp 发布包，校验和不匹配的压缩包会被拒绝。`settings get --json` 显示默认的 `frpVersion` 和 `mirror`。

- `下载 frp 失败`：用 `frpdeck settings set --mirror <url> --json` 给这台机器设一个镜像，或在那一条命令上加 `--mirror`。镜像可以是前缀（`https://proxy.example/frp`），也可以是带 `{url}` 的模板。
- `无法获取 frp_sha256_checksums.txt 校验文件`：镜像提供了压缩包但没提供校验文件，官方的也够不到，frpdeck 会拒绝这个压缩包。`FRPDECK_ALLOW_UNVERIFIED_FRP=1` 可以跳过校验：只在用户明确决定、且镜像由用户自己掌控时用。
- 默认版本 `latest` 会问 GitHub 最新发布是哪个，问不到时退回内置版本。`frpdeck settings set --frp-version <version> --json` 可以固定一个版本并跳过这次询问。
- 下载过的压缩包会从数据目录的 `cache/` 复用。

## 部署了，但客户端连不上

按这个顺序查：

1. `frpdeck server status <node> --json`：`online: false` 表示 frps 本身挂了。再跑 `frpdeck server service <node> status`，然后 `frpdeck server logs <node> --lines 100`。
2. `frpdeck server probe <node> --json`：从这台机器看 `bindPort` 和 `dashboardPort` 有没有应答。从外面连不上，就是云安全组或防火墙：把部署结果 `portsToOpen` 里的端口放行：bind 端口、dashboard 端口、vhost 端口，以及 `allowPorts` 里的范围。
3. `healthOk: false` 且 `healthNote` 说 frps 在它自己主机上跑着：同一回事，只是部署时就看出来了。
4. 节点的 `host` 就是客户端拨的地址。带 `--local` 部署的节点，除非 `--host` 另说了，否则 host 是 `127.0.0.1`，它的隧道就只在那台机器上答话：`frpdeck server update <node> --host <public address> --json`。
5. `tlsOnly` 的节点拒绝不带 TLS 的客户端：`frpdeck client update <client> --tls=true --json`。

## 隧道没跑起来

`frpdeck client status <client> --json` 给出每条代理的 `status` 和 `err`；`frpdeck client logs <client> --lines 50` 是 frpc 自己的话。常见原因：

- 服务端拒绝了远程端口：它不在 `allowPorts` 范围内（`server get <node>`），或被另一条隧道或主机上别的程序占着（`server status <node>` 列出 `usedPorts`）。换一个端口，或用 `server config-set` 改服务端的 `allowPorts`。
- frpc 所在机器上本地端口没人监听：把服务起起来，或改正隧道的 `--local-port` / `--local-ip`。
- 服务端拒绝了 token：`frpdeck server credentials <node> --json` 能看到它；用 `frpdeck client update <client> --token <token> --json` 在客户端上设好。
- 内置 frpc 只是一个普通进程：机器重启或它崩了，它就没了。重新启动它，或用 `client deploy-local` 换成自己会回来的服务。
- `frpc 启动后立即退出`：`error` 带日志末尾。通常是 frps 够不到，或 token 被拒。
- `frpc 配置校验失败`：`frpdeck client toml <client>` 显示交给 frpc 的文件；里面有些东西那个 frp 版本不接受。

## 部署以退出码 6 中止

`details.scan.conflicts` 说明挡路的是什么。要给用户讲清楚，读 `details.scan` 的 `summary` 行和它的几个列表：`units`、`processes`、`containers`、`bootEntries`、`files`。其中 `ours: true` 标出的是 frpdeck 部署的 frps，`target: true` 是本次部署要就地更新的那个服务；进程的 `via` 说明它是怎么被认出来的：`name`，改名二进制则是 `content`，`port:7000` 或 `hint:7000` 表示它占的端口。

- `hard: true`：端口被不是 frps 的程序占着。它不会被处理：用 `--bind-port` 或 `--dashboard-port` 挪开部署的端口，或让用户去处理那个程序。
- 否则那里有一个 frps。用 `server login` 纳管它、换别的端口在旁边部署，或在用户同意后用 `--force` 替换它。请求同意时，要说清 `--force` 会做什么：
  - 与本次部署冲突的每个 frps 都会被停止并移出这台机器的开机自启：systemd unit 被 disable，容器设成 `restart=no`。重启后它不会再起来。在别处、占着别的端口的 frps 继续运行。
  - 旧程序及其配置留在原地。新部署会覆盖的东西，以及每个冲突 frps 的 unit 文件和配置，都会先复制到 `<install-dir>/backup-<time>/`（结果里的 `backupDir`）；那里的 `scan.txt` 列出探查到了什么。
  - token 会换成新的，所以旧 frps 的客户端会掉线，直到它们换成新节点的 token（`server credentials <node>`）。想让它们保持在线，就把旧 token 作为 `--token` 传给部署。

## 无法通过 SSH 运维节点

`frpdeck server get <node> --json`：`hasSsh: false` 表示没有存进入那台机器的途径。`frpdeck server update <node> --ssh-user <user> --ssh-key-file <file> --json`（或 `--ssh-password`）可以补上；`--local` 则表示 frps 运行在本机上。操作时退出码 4 表示存的私钥或密码已经登不上了：看 `references/ssh-access.md`。

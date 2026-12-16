# 隧道：把本地服务挂到节点后面

要把本机上的服务暴露在节点的公网地址上、要让两台机器之间私有互通（STCP / XTCP / SUDP），或要让 frpc 作为 systemd 服务常驻时，读这份文件。

frpc 跑在 frpdeck 所在的机器上，所以隧道的本机一端就是那台机器上的服务。

## 1. 建客户端

`frpdeck client create --name <name> --node <node> --json` 把配置绑定到一个节点，并继承它的地址、bind 端口、token 和 frp 版本；节点是 `tlsOnly` 时也继承 TLS。要连的不是节点里的服务端时：用 `--server-addr`、`--server-port` 和 `--token`。退出码 6：名字已被占用。

## 2. 加隧道

`frpdeck client proxy add <client> --name <tunnel> --type <type> ...`；同名隧道会被替换。

| `--type` | 标志 | 之后通过什么访问服务 |
| --- | --- | --- |
| `tcp`、`udp` | `--local-port`、`--remote-port` | `<node host>:<remote-port>` |
| `http`、`https` | `--local-port`、`--domains a.example.com,b.example.com` 或 `--subdomain <name>` | 那个域名，它必须解析到节点。节点需要启用该类型的 vhost 端口，子域名方式还需要 `subdomainHost`（部署标志 `--vhost-http-port`、`--vhost-https-port`、`--subdomain-host`） |
| `stcp`、`xtcp`、`sudp` | `--local-port`、`--secret-key` | 只有持有同一密钥的 visitor（下一节）才能访问 |

`--local-ip` 默认是 `127.0.0.1`。`tcp` 和 `udp` 的远程端口必须落在节点的 `allowPorts` 范围内（节点设了的话，`server get <node>` 可查），而且另一个本地隧道已用的端口会被以退出码 6 拒绝。用户没指定远程端口时，可以先建议用本地端口的数字。`frpdeck server status <node> --json` 的 `usedPorts` 列出 frps 已分配出去的端口；被节点上其他程序占着的端口，要等 frpc 跑起来后才会出现。

## 3. Visitor：私有隧道的另一端

在要访问服务的那台机器上，在同一个节点下建一个客户端，然后运行 `frpdeck client visitor add <client> --name <visitor> --type stcp --server-name <tunnel> --secret-key <same key> --bind-port <port>`。服务就出现在那台机器的 `127.0.0.1:<port>` 上。

## 4. 运行 frpc

一次只能选一种方式：`client deploy-local` 会把内置 frpc 停掉。

| 方式 | 命令 | 重启后还在吗 | 适合 |
| --- | --- | --- | --- |
| 内置进程 | `frpdeck client start <client> --json` | 不在。命令返回后 frpc 独立运行，直到 `client stop` 或机器重启；`client update <client> --auto-start=true` 让它在 `frpdeck serve` 运行时自动启动 | 临时隧道，或本来就跑着 `frpdeck serve` 的机器 |
| systemd 服务 | `frpdeck client deploy-local <client> --mode user --json`（`--mode system` 需要 root 或 `--sudo-password`） | 在 | 需要长期提供服务的机器 |
| 导出 | `frpdeck client toml <client>`、`frpdeck client install-script <client>` | 看目标机怎么跑 | 另一台机器 |

首次启动某个 frp 版本时会下载 frpc；`settings set --mirror <url>` 可以给机器设下载镜像。

## 5. 验证

内置 frpc：`frpdeck client status <client> --json` 到 `builtin.running` 为 true 且 `builtin.proxies` 列出该配置的每条隧道、`status: running` 才算完成。`tcp` 条目的 `remote_addr` 就是对外连接用的地址：连它，和本地服务对照。别的机器能不能连上这个端口，还取决于节点的防火墙和云安全组是否放行：部署结果的 `portsToOpen` 给出的是 bind 和 dashboard 端口，所以新隧道的远程端口要自己加进去。

- `start error`：`err` 说明原因。`port not allowed` 是远程端口不在节点的 `allowPorts` 里；`port unavailable` 是远程端口被节点上别的程序占了：换一个。`type [http] not supported when vhost http port is not set` 是节点没开 vhost 端口。
- `running: true` 但没列出任何代理：frpc 起来了但登不上去。`frpdeck client logs <client> --lines 50` 会告诉你是 token 还是地址的问题。

systemd 服务：`client status` 只知道 `localService.installed` 和 `localService.active`。隧道要从另一侧看：每条出现在 `frpdeck server status <node> --json` 的 `proxies` 里，`status: online`。服务的日志在 journal 里：`journalctl --user -u <serviceName> -n 50`，`--mode system` 的去掉 `--user`。

## 6. 修改与移除

- 隧道或 visitor 改动时，正在运行的内置 frpc 会自动重载。systemd 服务要用 `frpdeck client local <client> sync --json` 取新文件。
- `frpdeck client proxy rm <client> <tunnel>` 和 `frpdeck client visitor rm <client> <visitor>` 删除单条规则。
- `frpdeck client stop <client>` 停掉内置进程；`frpdeck client local <client> uninstall` 移除 systemd 服务；`frpdeck client delete <client>` 连配置带文件一起删。每条都要先和用户确认。

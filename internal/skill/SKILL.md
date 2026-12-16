---
name: frpdeck
description: 用 frpdeck CLI 部署 frps 服务端、管理 FRP 节点、创建 frpc 隧道。当用户提到 frp、frps、frpc、frpdeck 或内网穿透时使用：通过 SSH 或在本机部署 frps，用 dashboard 账号密码纳管已有 frps，运维受管服务端（状态、日志、重启、配置、卸载），或把本地服务通过 TCP/UDP/HTTP/STCP 隧道暴露出去。
---

# frpdeck

`frpdeck` 是一个 Linux 二进制，用来部署和运行 FRP。它在数据目录（`~/.frpdeck`，或 `--home` 指定的目录；`--home` 是全局标志，放在命令行任何位置都行）里保存两类记录：

- **节点**：一台 frps 服务端，由 frpdeck 部署，或通过它的 dashboard 账号密码纳管。远程节点走 SSH 运维；本机节点（`local: true`）运行在 frpdeck 所在的机器上。
- **客户端**：绑定到一个节点的 frpc 配置，包含若干隧道和 visitor。

记录只存在于创建它的数据目录里：从另一台机器部署的 frps，在纳管之前这里并不知道它。

参考文件放在本文件旁边，位于 references/ 下。如果本文来自 `frpdeck skill show` 而不是某个技能目录，`frpdeck skill show references/<file>` 可以打印其中一份。

## 基本规则

1. **命令和标志以二进制为准。** `frpdeck schema server deploy` 按开头的词给出单条命令的条目；`frpdeck schema --json` 给出全部命令。`schema` 不读任何状态，所以不带 `--home` 也能跑。凭记忆拼命令行之前先查一遍：标志会随版本变化，而本手册只点名了少数几个。
2. **带 `--json` 运行，按 `code` 分支。** 标准输出只有一个信封：成功是 `{ok: true, data}`，失败是 `{ok: false, error, code, details}`。`error` 是中文描述；按 `code` 和 `details` 做判断。
3. **从已有的状态出发。** 先跑 `frpdeck server list --json` 和 `frpdeck client list --json`；能复用已有且合适的节点或客户端就复用。
4. **`--local` 指运行命令的这台机器。** 在容器里、或在一台不属于用户的远程 shell 里执行时，尤其注意这一点。

## 退出码：下一步

| 退出码 | 含义 | 下一步 |
| --- | --- | --- |
| 0 | 完成 | 读 `data` |
| 1 | 其他失败：`server deploy` 期间 SSH 登录被拒、缺少或写错 sudo 密码、下载或某一步失败 | 读 `error` 和 `details`；修正原因后重跑 |
| 2 | 命令行写错，或私钥文件用不了 | 改正参数；私钥文件的问题看 `details.info` |
| 3 | 加密私钥没有口令，或 dashboard / 管理员登录被拒 | 向用户要凭据：反复用错密码可能锁定目标上的账号 |
| 4 | 节点操作没走通：SSH 或网络（连不上、登录被拒、主机密钥变了），或目标机器上没有这个文件 | `error` 会说明是哪种；SSH 和网络问题看 `references/ssh-access.md` |
| 5 | 没有这个节点或客户端，或 `schema` 的过滤词不是任何命令的开头 | `server list` 或 `client list`，然后用准确的 id；schema 没匹配上时，`frpdeck schema --json` 列出全部命令 |
| 6 | 冲突 | 停下；部署时把 `details.scan` 给用户看 |

## 部署一个 frps 服务端

1. **先检查私钥文件。** `frpdeck server key-info <file> --json` 只在本机读文件，不连接任何地方：退出码 0 表示能用，2 或 3 表示先把文件或口令修好。其余登录问题（口令、非 root 用户、sudo、换端口、登录被拒、主机密钥告警）读 `references/ssh-access.md`。
2. **用部署时要用的同一组标志先探查。** 远程主机：`frpdeck server test-ssh --host <ip> --user <user> --password <password> --json`，或用 `--key-file <file>` 代替密码。本机：`frpdeck server scan --local --json`。计划中的 `--bind-port`、`--dashboard-port`、`--install-dir`、`--service-name` 和默认值不同时一并带上。然后按这个顺序读结果：
   - `hasSystemd: false`：frpdeck 没法在那台机器上把 frps 跑成服务。到此为止。
   - `privileged: false`：探查只看到了登录用户能看到的东西。用 sudo 密码再探查一次，再信任结果。
   - `scan.conflicts`（没有挡路的就为 `null`）：每一条都会让部署以退出码 6 中止；`hard: true` 的条目没法强制覆盖。
   - `scan.existing: true` 且没有冲突：那里有 frps 的痕迹，正在跑的东西会和新部署并存（`scan.coexisting: true`）。
   - `scan.knownNode`，存在时：这台主机在这里已经是节点了；部署会更新那条节点记录。
3. **确实有东西在时，和用户敲定要哪一种：**
   - 直接用正在跑的 frps：纳管它（下一节），不要部署；
   - 替换它：`--force`。它会怎么处置旧 frps 写在 `references/troubleshooting.md` 的退出码 6 一节：问用户之前先读一遍；
   - 其他：停下，把冲突报告给用户。
4. **用和探查相同的标志部署：** `frpdeck server deploy ... --json`。它会下载 frp 并上传，所以给这条命令留足超时。从 `data` 里读 `nodeId`、`portsToOpen`、`healthOk`，以及结果类型：`inPlace`、`coexisting`，或 `forced` 加 `backupDir`。除非传 `--open-firewall=false`，部署会在目标机自己的 ufw 或 firewalld 里放行它的端口：结果 `logs` 里的 `防火墙:` 一行说明做得怎么样。云安全组不归它管。
5. **验证。** `frpdeck server status <nodeId> --json` 到 `online: true` 才算完成。部署结果里 `healthOk: false` 表示 frps 在跑，但 frpdeck 通过网络够不到它的 dashboard：把 `portsToOpen` 和云安全组对照（`references/troubleshooting.md`）。
6. **汇报** 节点 id 和名称、`host:bindPort`、dashboard 地址和登录方式、token（客户端要用）、要放行的端口，以及任何被替换或备份的东西。`portsToOpen` 覆盖 bind 端口和 dashboard 端口：每条隧道还要加上它自己的远程端口。手工跑的 frpc，要写的是连接参数 `serverAddr`、`serverPort` 和 `auth.token`。
7. **写进汇报前的那一步，从 `frpdeck server credentials <nodeId>` 重新读 token 和 dashboard 密码。** 从对话更早的地方抄来的密钥可能丢一个字符，而错一个字符就要用户搭上一个小时。汇报里点名这条命令，作为以后重新查看的地方。

## 纳管已有的 frps

`frpdeck server login ... --json` 用 dashboard 账号密码把一个已有的 frps 登记为受管节点（frps 在本机时加 `--local`）；bind 端口、版本和 vhost 设置从服务端读取。不给 `--name` 时，节点用主机名当名称。

- 向用户要 dashboard 用户名和密码，以及 token：dashboard 不会交出 token，而 `client create` 会把它从节点复制进每条新隧道。登录本身不需要 token：用户手头有就顺手传 `--token`，没有就先不带它登录，之后再 `server update <node> --token <token>` 补上。token 通常是启动 frps 的配置文件里的 `auth.token` 一行。
- SSH 标志（`--ssh-user` 搭配 `--ssh-password` 或 `--ssh-key-file`）让节点可以走 SSH 运维（`hasSsh: true`）。没有它们，节点只能走 dashboard。
- 不是 frpdeck 部署的 frps 跑在别的名字的 unit 下，而新记录带着默认的 `serviceName: frps`：刚登录完 `server service` 会回答 `Unit frps.service could not be found`。第一次操作之前，用真实名字设好，不带 `.service` 后缀：`server update <node> --service-name <unit>`。带 SSH 标志的 `frpdeck server scan` 会给出这个名字（`units` 里的 `name`）。
- `server config-get` 和 `server config-set` 只对 frpdeck 自己的布局有效：`<installDir>/frps` 校验 `<installDir>/frps.toml`。frps 就在这样一个目录里时才把 `--install-dir` 指过去；布局不同就保持默认值，改用别的办法改配置文件（`config-get` 会以退出码 4 和 `No such file or directory` 结束，而且 `uninstall` 会删掉记录里的 `installDir`，保持默认才会把旧文件留在原地）。
- 退出码 3：dashboard 拒绝登录，或 `host:dashboardPort` 上无人应答。
- 退出码 6：已经有同名节点：`server list`，然后复用它或换一个 `--name`。
- 按部署之后那样汇报（部署那节的第 6、7 步）。要放行的端口是 bind 端口、dashboard 端口、`serverInfo` 显示的 vhost 端口，以及每条隧道自己的远程端口。登录不会开任何防火墙规则，机器的防火墙当前放行什么从 frpdeck 上看不到：`server probe` 只说明这些端口从这台机器能不能连上。

## 运维节点

节点命令接受节点 id 或名称。`frpdeck schema server <command>` 给出每条命令的标志。

- `server status`：实时的服务端信息、在线客户端、隧道（`proxies`）、被占用的端口（`usedPorts`）。`online: false` 时原因在 `error` 里。
- `server probe`：从这台机器看 `bindPort` 和 `dashboardPort` 能不能连上，各自带 `reachable`。
- `server service`：退出码 0 只说明命令在那台机器上跑了；结果看 `output`，unit 不存在时 `status` 会说 `could not be found`。
- `server logs`：`<installDir>/frps.log` 存在就读它，否则读该 unit 的 systemd journal；frps 写到别处（配置里的 log.to）的日志文件读不到。
- `server credentials`、`server probe`、`server logs`、`server service`、`server config-get`、`server config-set`、`server update`、`server clear-offline`、`server delete`。
- `server service`、`server logs`、`server config-get`、`server config-set` 需要进入那台机器的途径：本机节点，或存了 SSH 凭据的远程节点（`hasSsh: true`）。用 `server update <node> --ssh-user <user> --ssh-key-file <file>` 加上。
- `server config-set` 写入前先用 `frps verify` 校验文件，除非 `--restart=false` 否则重启 frps；文件里新的 token 或 bind 端口会同步进节点记录。

## 暴露本地服务

要把本机上的服务暴露在节点的公网地址上、要在两台机器之间建私有隧道（STCP / XTCP / SUDP），或要让 frpc 作为 systemd 服务常驻：读 `references/tunnels.md`。简写：`client create --name <name> --node <node>` 继承节点的地址和 token，`client proxy add` 加隧道，`client status` 列出每条代理直到其 `status` 为 `running`。

## 动手前先确认

会停止或移除正在运行的东西的命令，执行前先问用户，并点明是哪个节点或客户端：

- `server deploy --force`：它会停掉那里原有的 frps，而且是彻底停掉，不管它是不是 frpdeck 部署的。
- `server service` 的 `stop`、`restart` 或 `uninstall`。
- `server config-set` 带重启时：已连接的客户端会断开，等 frps 回来。
- `client stop`、`client delete`、`client local` 的 `uninstall`。
- `server delete` 只删记录；frps 继续运行。

`--insecure` 和 `--skip-verify` 关掉的是分辨真目标与仿冒机器的检查。在用户听完这项检查发现了什么、仍然要求时才用。

密钥方面：私钥用文件路径传，口令走环境变量 `FRPDECK_SSH_KEY_PASS`，token 让 `client create --node` 自己带。用户需要看到 token 或密码时再展示；不要写进仓库、日志或草稿文件。

## 出问题时

- 命令失败了，退出码对照表解释不了，或服务端在跑但连不上：`references/troubleshooting.md`。
- frpdeck 没法在保存记录的机器上运行，但能连到某个 `frpdeck serve`：`references/rest-api.md`。

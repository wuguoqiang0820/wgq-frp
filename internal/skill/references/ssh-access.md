# SSH 访问目标主机

`server deploy`、`server scan`、`server test-ssh`、`server login`、`server update` 需要登录远程主机，而登录方式不是 root 加密码，或者失败退出码是 2、3、4 时，读这份文件。

## frpdeck 用什么登录

| 给出的东西 | frpdeck 的做法 |
| --- | --- |
| `--key-file <path>`（与 `--ssh-key-file` 是同一个标志） | 用这把私钥；`~/` 会展开 |
| 带口令的私钥 | 需要 `--key-pass`，或环境变量 `FRPDECK_SSH_KEY_PASS`（口令不出现在进程列表里） |
| `--password` | 用密码；同时给了私钥时先试私钥，不通过再试密码 |
| 都没给 | 用 `SSH_AUTH_SOCK` 处的 ssh-agent，然后试 `~/.ssh` 里的默认密钥 |
| `--user`、`--ssh-port` | 默认 `root` 和 `22` |

可用的私钥文件：云厂商的 `.pem`（PKCS#1）、OpenSSH、PKCS#8 和 SEC1，算法支持 RSA、ECDSA、Ed25519。`--password` 和 `--sudo-password` 会出现在命令行里，命令运行期间进程列表可见。

## 目标机上的 root 权限

在目标机上安装和运行 frps 需要 root。登录用户不是 root 时，frpdeck 按顺序尝试：免密 `sudo -n`，然后 `--sudo-password`，然后（远程主机上）在给过 SSH 密码时用这个 SSH 密码。所以带密码的非 root 用户开箱即用；用私钥的则需要 `--sudo-password`。

| `error` 里的字样 | 含义 | 处理 |
| --- | --- | --- |
| `目标机 sudo 需要密码` | 没有免密 sudo，也没给 sudo 密码（部署时退出码 1） | 传 `--sudo-password`，或改用 root 登录 |
| `sudo 密码错误或该用户无 sudo 权限` | sudo 拒绝了密码，或该用户不能用 sudo | 改正密码，或换一个能用 sudo 的用户 |
| `scan.warnings` 里的 `非 root 探查` | 探查没用 root 跑，看到的东西少 | 带 sudo 密码再探查一次；部署本来也需要它 |

## 连接前先检查私钥文件

`frpdeck server key-info <file> --json` 只在本机读文件，不连接任何地方。

- 退出码 0：`data` 里有 `format`、`algorithm`、`bits`、`fingerprint` 和 `publicKey`。
- 退出码 2：不是可用的私钥；`details.info` 会说明这个文件是什么。PuTTY 的 `.ppk` 用 `puttygen <file> -O private-openssh -o <file>.key` 转换。
- 退出码 3：私钥带加密，而口令缺失或不对。

`publicKey` 就是要写进目标用户 `~/.ssh/authorized_keys` 的那一行。

## 登录失败

| 退出码 | 失败在哪 | 下一步 |
| --- | --- | --- |
| 2 | 私钥文件，还没碰网络 | 修文件（见上） |
| 3 | 加密私钥的口令，或 dashboard 登录 | 向用户要凭据 |
| `scan` / `test-ssh` 上是 4，`deploy` 上是 1 | SSH 连接或登录 | 找下表中匹配的那一行 |

| `error` 里包含 | 含义 | 下一步 |
| --- | --- | --- |
| `连接被拒绝` | 端口没开或 sshd 没在跑 | 检查 `--ssh-port` 和主机防火墙 |
| `连接超时` | 到端口没有路由 | 安全组、防火墙、地址写错 |
| `主机密钥发生变化` | 主机的密钥和首次连接时记住的不一样：重装过，或有人在中间 | 问用户是哪种。确认是重装后，把该主机的行从数据目录的 `known_hosts` 里删掉，或用 `--insecure` 跑一次 |
| `认证次数超限` | ssh-agent 提供的密钥太多 | 指定一个私钥文件，或改用密码 |
| `认证失败` | 密码或私钥被拒 | 用私钥时 `error` 里带着它的指纹：`server key-info <file>` 要显示同一个指纹，且它的 `publicKey` 要在目标机的 `authorized_keys` 里 |
| `no authentication method available` | 没有任何可用来登录的东西 | 给私钥文件或密码 |

## 保存了什么，之后怎么改

`server deploy` 把 SSH 凭据加密保存在数据目录里（`--save-ssh=false` 则不保存，之后的节点操作要用 `server update` 补上）。`server get <node>` 显示 `sshAuth` 和 `sshKeyInfo`：私钥的类型、格式和指纹，从不显示私钥本身。要更换节点的私钥或口令：`server update <node> --ssh-key-file <file> [--key-pass ...]`。

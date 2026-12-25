# frpdeck

Linux / Windows 跨平台单二进制一体化 **FRP 远程部署回收器 + Hub 多账号控制面 + 服务端管理器 + 内置客户端 + Agent CLI**。

## 多机接入与远程 Hub 工作流

每台日常电脑（Linux / Windows）只需运行本程序的 Web 控制台（`frpdeck serve`）：

1. **通过 SSH 部署远程 `frps + frpdeck-hub`（先探查、不可重复部署）**
   - 部署前只读探查目标 Linux 服务器是否已部署 `frps` 或 `frpdeck-hub`；**如果已经部署则直接拒绝重复部署**（不修改目标机任何文件）。
   - 部署成功后安装并启动 `frps.service`（内置 Dashboard 仅监听 `127.0.0.1`）与伴生控制面 `frps-hub.service`（默认 HTTPS 端口 `7500`，自签证书 + TOFU 指纹校验）；部署时即可一并注册初始管理员账号。
2. **通过 SSH 注册管理员账号与普通账号（无需任何注册 Key）**
   - 只有具备服务器 SSH 权限的操作者可注册新账号，支持明确选择注册 **管理员账号 (`admin`)** 或 **普通账号 (`user`)**。
   - `frps` 通过本地 `[[httpPlugins]]` 对每个账号的专属 `frpcToken` 与隧道前缀进行真实鉴权；停用账号会立即吊销登录态并阻断 `frpc` 重连。
3. **多台电脑凭账号密码统一接入与管理（无需再传 SSH / Token）**
   - 在任意 Linux / Windows 电脑打开 Web 界面，输入远程服务器地址 + 账号密码即可登录接入多台远程 `frps`：
     - **管理员账号 (`admin`)**：拥有配置与管理服务器的权利（完整监控大盘、清理离线隧道、无 SSH 在线查看日志、编辑并校验 `frps.toml`、启停/重启 `frps`、管理全部账号角色与启停）。
     - **普通账号 (`user`)**：自动获取专属 FRPC 凭据启停本机穿透隧道、查看自己名下在线隧道与流量、修改本人密码（无权修改服务器配置）。
4. **强制通过 SSH 卸载回收 + 卸载前自动本地备份与原样恢复**
   - Hub API 刻意不提供免 SSH 卸载接口；需要回收服务器时，点击「SSH 卸载回收」（或执行 `frpdeck server uninstall`）并**重新提供 SSH 信息**，自动清理 `frps` 与 `frpdeck-hub` 两个 `systemd` 服务及安装目录。
   - **卸载前自动加密备份到本地客户端**（除非显式勾选跳过或传入 `--no-backup`）：在清空远端前自动拉取原 `frps.toml`、全部 Hub 账号/登录态与 TLS 证书加密保存在本机（`frpdeck server backups list` / `show` / `export` / `import` / `delete`），支持导出为便携 `.json` 文件跨电脑携带。
   - **重新部署原样恢复到原机或新服务器**：在 Web 部署页切换到「从备份恢复」即可选择本机备份或导入 `.json` 备份文件 / 旧 `frps.toml`（CLI 使用 `frpdeck server deploy --from-backup <backup-id>`）——**同机重装**保留原 TLS 证书指纹，其他电脑免重登直接恢复连接；**换新服务器迁移**则保留配置与账号并为新主机签发独立 TLS 证书。

```bash
# 编译自带内置服务端 (frps + 精简版 frpdeck-hub, linux/amd64 & linux/arm64) 的全平台单二进制到 ./dist
# 部署远程服务器时直接解压内置二进制推送，无需临时从 GitHub 下载（Windows 同样单文件离线部署 Linux 服务器）
./scripts/build-all.sh ./dist
```

## 核心能力

1. **一键部署 FRP 服务端 (`frps`)：远程主机走 SSH，本机加 `--local`**
   - 两种部署目标走同一套流程：**远程 Linux 主机**（SSH，root 或非 root `sudo`）与 **frpdeck 所在的本机**（`--local`，不经过 SSH，需要 root、免密 `sudo` 或 `--sudo-password`）
   - 自动探测目标机 Linux 架构（`amd64` / `arm64` / `arm` / `riscv64` 等）与 `systemd` 环境
   - 本地拉取对应版本 `frp` Release（支持自定义镜像源 + SHA256 校验），经 SFTP 推送（或直接放置）安装到目标（兼容 root 与非 root `sudo`）
   - **部署前只读探查**：动手之前先查目标上是否已有 `frps`、端口是否被占（详见下文「部署前探查」）。有冲突时以退出码 `6` 中止并附上探查结果，不修改任何内容；加 `--force` 才会备份并停用冲突的旧 `frps`
   - 自动生成现代 `frps.toml`、随机高强度 Token 与 Dashboard 账密、`frps verify` 语法校验、注册并启动 `systemd` 服务、自动放行 `ufw`/`firewalld` 端口、公网 Dashboard 连通性验活
   - 返回完整部署信息并**自动纳管**到管理器

2. **账号登录管理 FRP 服务端**
   - 自动接管一键部署的节点，也支持使用 Dashboard 账号密码登录纳管已有 `frps` 服务端（远程主机，或本机上手动安装的 `frps`）
   - 远程节点支持私钥登录：云厂商的 `.pem`、OpenSSH、PKCS#8 格式的 RSA / ECDSA / Ed25519 私钥，可带口令加密（详见下文「SSH 私钥登录」）；部署、纳管、编辑节点时可选择 `.pem` 文件或粘贴内容，Web UI 会即时显示私钥类型与指纹
   - 实时监控大盘（在线客户端、隧道列表、流量统计、已占用远程端口汇总、一键清理离线隧道）
   - 节点运维，远程节点走 SSH、本机节点直接执行：启停/重启/卸载 `frps`、拉取日志、在线编辑 `frps.toml`（自动 `frps verify` 后生效）、TCP 端口拨测；重启与保存配置后会等 `frps` 端口重新监听再返回，起不来时直接说明原因

3. **自带内置客户端 + 本地化部署客户端**
   - **内置 `frpc` 托管运行**：绑定服务端自动填充地址/端口/Token，可视化或 CLI 增删 TCP/UDP/HTTP/HTTPS/STCP/XTCP/SUDP 隧道与 STCP/XTCP/SUDP 访问器（Visitor），支持 Admin API 热重载、`autoStart` 随 `serve` 自启与实时日志
   - **一键部署为本机 Linux `systemd` 常驻服务**：支持免 root 的用户级 `--mode user`（默认）与系统级 `--mode system`，并支持状态查看、推送最新配置同步重启、启停与一键卸载；内置与本地服务互斥切换，避免重复连接与端口冲突
   - **跨机部署导出**：支持导出标准 `frpc.toml` 与独立 `install-frpc.sh` 脚本

4. **面向 AI Agent 的结构化 CLI、Agent Skill 与 REST API**
   - 所有命令支持 `--json` 输出统一信封 `{"ok": true, "data": ...}` / `{"ok": false, "error": ..., "code": ...}` 与稳定退出码（`0` 成功、`1` 一般错误、`2` 参数错误、`3` 认证错误、`4` 网络/SSH 错误、`5` 不存在、`6` 资源冲突）；私钥文件用不了退出 `2`，私钥已加密而口令缺失或错误退出 `3`，这两种情况都不会去连接目标机
   - 提供 `frpdeck schema --json` 供 Agent 自动发现全部命令、参数类型与必填项，`frpdeck schema server deploy` 只看其中一条
   - **Agent Skill**：`frpdeck skill install` 一条命令，把写给 Agent 的操作手册（`SKILL.md` 与参考文件）装进 Claude Code、Codex、Cursor、Gemini CLI 等 AI Agent 的技能目录，之后让 Agent 自己完成部署、纳管和隧道配置（详见下文「Agent Skill」）
   - CLI 与 Web UI 共享加密本地状态（`~/.frpdeck/state.json`，凭证 AES-256-GCM 加密，flock 并发安全）

5. **安全与可靠性**
   - 下载包默认强制 SHA256 校验（校验文件不可用时拒绝安装；仅自建无校验镜像可显式设置 `FRPDECK_ALLOW_UNVERIFIED_FRP=1`）
   - SSH TOFU `known_hosts`，主机密钥变更时拒绝连接；私钥/密码可选加密保存
   - 提权阶梯对 SSH 与本机一致：已是 root 直接执行 → 免密 `sudo -n` → `--sudo-password`；sudo 密码只经标准输入传给 `sudo -S`，不出现在命令行参数与日志里
   - 部署前探查完全只读；接管只停用与本次部署冲突的旧 `frps`，被替换的文件先按原路径备份，其他程序占用的端口永不覆盖
   - Web UI 会话 Cookie `HttpOnly + SameSite=Strict`，改密后吊销全部旧会话；跨源/跨端口 Cookie 写请求拒绝（CSRF 防护）
   - 部署任务日志保留 15 分钟并自动清理，任务结果中的 Token/Dashboard 密码 2 分钟后自动脱敏
   - 隧道远端端口冲突前置校验（本地状态 + 在线 Dashboard），节点/客户端重名返回冲突错误而非静默覆盖

---

## 编译与启动

```bash
go build -o ./bin/frpdeck ./cmd/frpdeck
```

启动 Web 控制台（默认监听 `127.0.0.1:17500`）：

```bash
./bin/frpdeck serve
# 或指定监听地址与初始管理员密码
./bin/frpdeck serve --addr 0.0.0.0:17500 --admin-password 'your-strong-password'
```

数据目录默认为 `~/.frpdeck`（可通过 `--home <dir>` 或环境变量 `FRPDECK_HOME` 覆盖）。

---

## 部署前探查：本机与远程主机

无论部署目标是**远程主机**（`--host`，走 SSH）还是 **frpdeck 所在的本机**（`--local`，不经过 SSH），`server deploy` 在修改任何内容之前都会先做一次只读探查；也可以单独执行探查而不部署：

```bash
# 探查远程主机
./bin/frpdeck server scan --host 1.2.3.4 --user root --key-file ~/.ssh/id_ed25519 --json
# 探查本机（frpdeck 以 root 运行或有免密 sudo；否则加 --sudo-password）
./bin/frpdeck server scan --local --json
```

探查不会因为有冲突而失败：有冲突时 `server scan` 仍以退出码 `0` 返回，冲突列在 `data.scan.conflicts` 里（探查本身跑不起来才算错误，例如连不上远程主机）：

| 字段 | 含义 |
| --- | --- |
| `data.scan.local` | `true` 表示探查的是本机 |
| `data.scan.privileged` | 是否以 root 权限探查（非 root 时会降级并在 `warnings` 里提示） |
| `data.scan.processes` / `ports` / `units` / `containers` / `bootEntries` / `packages` / `files` / `dashboards` | 各项发现，`frps: true` 表示已确认是服务端 |
| `data.scan.summary` / `methods` / `warnings` / `checks` | 人可读的汇总行、实际跑过的探查方式、提醒、每种方式的状态 |
| `data.scan.conflicts` | 与本次计划部署（由 `--bind-port`、`--dashboard-port`、`--install-dir`、`--service-name` 描述）冲突的事项；`hard: true` 的无法用 `--force` 覆盖 |

探查覆盖：

- **进程**：按名字匹配，并读取可执行文件内容里的 frps 构建特征，改了名字的二进制同样认得出
- **监听端口**：`ss` / `netstat` / `/proc`，找出占用计划端口的进程
- **systemd 单元**：系统级与用户级；既按单元名、描述、单元文件内容查找，也顺着进程的 cgroup 反查——单元名、程序名、描述里都没有 `frp` 字样时，只要它跑的是 `frps` 就能关联上
- **容器**：`docker` / `podman` / `nerdctl` 中打包或运行 `frps` 的容器
- **软件包**：`dpkg` / `rpm` / `pacman` / `apk` / `portage` 登记的 frp 包
- **文件**：常见安装路径与家目录，加一次限时全盘遍历（跳过系统库和缓存目录）；并在常见的手动安装目录里按内容识别改了名的 `frps` 二进制
- **其他自启项**：OpenRC、SysV init、`rc.local`、runit / s6、supervisor、cron
- **HTTP 指纹**：计划中的 Dashboard 端口上是否已有 `frps` 面板

`server deploy` 据此决定怎么走：

| 探查结果 | 行为 |
| --- | --- |
| 没有已有 `frps`，端口空闲 | 直接部署 |
| 本工具之前部署的服务（服务名、安装目录相同） | 就地更新；未显式给出的 Token 与 Dashboard 账号密码沿用原值，已连接的客户端不受影响 |
| 已有 `frps` 但与本次部署不冲突 | 保留不动，在旁边部署新的 |
| 已有 `frps` 占用本次端口，或同名/同目录的服务 | 退出码 `6`，`--json` 的 `details.scan` 带探查结果，**未做任何修改**；加 `--force` 才接管 |
| 端口被**其他程序**占用 | 退出码 `6`；`--force` 也不会覆盖，需先处理占用程序 |

`--force` 接管时：先把会被替换或改动的文件按原路径备份到 `<install-dir>/backup-<时间>/`（连同探查结果 `scan.txt`），再停用与本次部署冲突的旧 `frps`（systemd 单元、用户级单元、容器、进程、自启项）。停用之后会确认端口确实已释放才报告「接管完成」；仍有占用则如实说明停掉了什么、哪些端口还被占着。

被停用的旧 `frps` 不会再随开机启动。它的 Token 不会被沿用：已连接的客户端要换成新节点的 Token（`frpdeck server credentials <node>`），想沿用就给部署加 `--token <旧的>`。

### 本机作为部署目标

```bash
# 部署到本机：root 或免密 sudo 下直接执行；否则给 --sudo-password
./bin/frpdeck server deploy --local --sudo-password '***' --json

# 纳管本机上手动安装的 frps（填它的 Dashboard 账号密码）
./bin/frpdeck server login --local --user admin --password '***' --dashboard-port 7500 --json

# 在「本机节点」与「远程节点」之间切换（切换后运维走 SSH / 直接执行）
./bin/frpdeck server update <node-id-or-name> --local=false --host 1.2.3.4 --ssh-user root --json
```

- 本机节点在节点记录里是 `local: true`，默认地址 `127.0.0.1`；`--host` 仅用于指定客户端连接它时使用的地址
- 之后对它执行 `server service` / `server logs` / `server config-get` / `server config-set` 都在本机直接完成，不经过 SSH
- 纳管的 `frps` 不是 frpdeck 部署的、systemd 服务名也不是默认的 `frps` 时：纳管后用 `server update <node> --service-name <服务名>`（不带 `.service`）改成实际的，`server service` / `server logs` 才找得到；`server config-get` / `server config-set` 只读写 `<install-dir>/frps.toml`，布局不同的旧安装要改配置得另行处理，也建议别把 `--install-dir` 指到旧安装目录（`server service ... uninstall` 会删掉记录里的安装目录）
- Web UI 的部署页可在「远程服务器 / 本机」之间切换，「测试连接并探查」对本机同样可用；纳管弹窗勾选「frps 就在本机」后可直接管理本机上的 `frps`

---

## SSH 私钥登录（.pem）

所有走 SSH 的命令（`server deploy` / `scan` / `test-ssh` / `login` / `update`）都支持用私钥文件登录，密码登录照旧可用：

```bash
# 云厂商控制台下载的 .pem（AWS / 阿里云 / 腾讯云等云主机的默认登录密钥）
./bin/frpdeck server deploy --host 1.2.3.4 --user root --key-file ~/Downloads/server.pem --json

# 带口令的私钥：用 --key-pass 给私钥口令，或放进环境变量（口令不出现在进程列表里）
./bin/frpdeck server test-ssh --host 1.2.3.4 --user root --key-file ~/.ssh/id_ed25519 --key-pass '***' --json
FRPDECK_SSH_KEY_PASS='***' ./bin/frpdeck server scan --host 1.2.3.4 --user root --key-file ~/.ssh/id_ed25519 --json

# 先看看这个文件是不是能用的私钥：能否使用、类型、指纹，以及要放进 authorized_keys 的公钥
./bin/frpdeck server key-info ~/Downloads/server.pem
./bin/frpdeck server key-info ~/.ssh/id_rsa --json      # --json 时公钥在 data.publicKey

# 纳管已有 frps 时一并保存 SSH 私钥，供之后的运维使用
./bin/frpdeck server login --host 1.2.3.4 --dashboard-port 7500 --user admin --password '***' \
  --ssh-user root --ssh-key-file ~/Downloads/server.pem --json

# 给已纳管的节点更换私钥，或只补私钥口令
./bin/frpdeck server update <node-id-or-name> --key-file ~/.ssh/new_key --key-pass '***' --json
```

- 标志在上述命令上通用，两种拼写等价：`--key-file` = `--ssh-key-file`，`--key-pass` = `--ssh-key-pass`；路径里的 `~/` 会展开
- 同时给出私钥和密码时先试私钥，被拒再试密码；都不给时用本机 `ssh-agent` 和 `~/.ssh` 下的默认密钥（`id_ed25519` / `id_ecdsa` / `id_rsa`）
- 私钥文件在读取时就校验：选错文件（拿到的是公钥或证书）、文件损坏、格式不支持，都不会带着它去连接目标机

| 文件内容（`-----BEGIN` 那一行） | 谁会写出这种文件 | 口令加密方式 |
| --- | --- | --- |
| `RSA PRIVATE KEY`（PKCS#1） | AWS / 阿里云 / 腾讯云的 `.pem`、`ssh-keygen -m PEM`、`openssl genrsa` | `DEK-Info`（AES-128/192/256-CBC、3DES） |
| `OPENSSH PRIVATE KEY` | `ssh-keygen` 的默认格式（`~/.ssh/id_*`） | bcrypt + AES-256-CTR/CBC（`ssh-keygen -p`） |
| `EC PRIVATE KEY`（SEC1） | `openssl ecparam -genkey`、`ssh-keygen -m PEM` 的 ECDSA 密钥 | `DEK-Info`，同上 |
| `PRIVATE KEY` / `ENCRYPTED PRIVATE KEY`（PKCS#8） | `openssl genpkey`、`openssl pkcs8 -topk8`、`ssh-keygen -m PKCS8` | PBES2：PBKDF2（HMAC-SHA1 / SHA-2）+ AES-CBC / 3DES |

支持 RSA、ECDSA、Ed25519 三类密钥。不支持 DSA、PuTTY 的 `.ppk`（先用 puttygen 转成 OpenSSH 格式）、旧版 ssh.com 格式和证书文件；选到这类文件时会直接说明它是什么、该怎么转换。

**保存与安全**

- 需要后续运维（`--save-ssh`，默认开启；`server login` / `server update` 保存的私钥）时，私钥与私钥口令和密码一样用 AES-256-GCM 加密后存进 `~/.frpdeck/state.json`
- 节点信息（`server get` / `server list` / Web UI）只返回这把私钥的**类型、格式、指纹**（`sshAuth`、`sshKeyInfo`），不返回私钥本身；私钥内容与口令不会出现在日志、报错信息和 API 响应里
- 被目标机拒绝时，报错会带上私钥的指纹，提示去核对目标机的 `~/.ssh/authorized_keys`；需要公钥时用 `frpdeck server key-info <私钥文件>` 查看
- Web UI 里选择或粘贴私钥后，会调用 `POST /api/v1/ssh/key-info` 即时显示识别结果：可用的私钥显示类型与指纹，已加密的私钥会多出一个口令输入框，选错文件则直接说明问题

---

## Agent / CLI 常用命令示例

```bash
# 1. Agent 自发现命令规范：全部命令，或只看其中一条
./bin/frpdeck schema --json
./bin/frpdeck schema server deploy

# 2. SSH 一键部署服务端（返回 Node ID、Token、Dashboard 地址与账密）
./bin/frpdeck server deploy \
  --host 1.2.3.4 --user root --key-file ~/.ssh/id_ed25519 \
  --bind-port 7000 --dashboard-port 7500 --allow-ports 20000-30000 \
  --json

# 2b. 部署到 frpdeck 所在的本机（不经过 SSH）；遇到已有 frps 时退出 6，
#     --json 的 details.scan 是探查结果，确认后加 --force 接管
./bin/frpdeck server deploy --local --json
./bin/frpdeck server deploy --local --force --json

# 3. 使用账号密码登录并纳管已有 frps 服务端（本机的加 --local；远程运维可用 --ssh-key-file 指定私钥）
./bin/frpdeck server login \
  --host 1.2.3.4 --dashboard-port 7500 --user admin --password '***' \
  --token '***' --json
./bin/frpdeck server login --local --user admin --password '***' --dashboard-port 7500 --json

# 4. 查看/更新服务端实时状态与节点信息
./bin/frpdeck server status <node-id-or-name> --json
./bin/frpdeck server credentials <node-id-or-name> --json
./bin/frpdeck server update <node-id-or-name> --name new-name --token '***' --json
./bin/frpdeck server logs <node-id-or-name> --lines 100 --json
./bin/frpdeck server service <node-id-or-name> restart --json
./bin/frpdeck server config-set <node-id-or-name> --file ./frps.toml --restart=true --json

# 5. 创建客户端（绑定服务端自动填充连接信息）并添加穿透隧道
./bin/frpdeck client create --name local-dev --node <node-id-or-name> --auto-start --json
./bin/frpdeck client proxy add local-dev \
  --name web --type tcp --local-port 3000 --remote-port 23000 --json
./bin/frpdeck client update local-dev --tls=true --json

# 6. 启动自带内置客户端（自动下载匹配架构的 frpc），支持热重载与日志
./bin/frpdeck client start local-dev --json
./bin/frpdeck client status local-dev --json
./bin/frpdeck client logs local-dev --lines 50 --json

# 7. STCP/XTCP 访问器（Visitor）
./bin/frpdeck client visitor add local-dev --name db-visitor --type stcp \
  --server-name db --secret-key '***' --bind-port 15432 --json
./bin/frpdeck client visitor rm local-dev db-visitor --json

# 8. 一键部署客户端为本机 Linux systemd 常驻服务（免 root）
./bin/frpdeck client deploy-local local-dev --mode user --json
./bin/frpdeck client local local-dev sync --json
./bin/frpdeck client local local-dev uninstall --json

# 9. 导出 frpc.toml 或独立安装脚本给其他 Linux 机器
./bin/frpdeck client toml local-dev
./bin/frpdeck client install-script local-dev > install-frpc.sh

# 10. 给 AI Agent 安装 Agent Skill
./bin/frpdeck skill
./bin/frpdeck skill install
```

## Agent Skill：让 AI Agent 自己操作 frpdeck

Skill 是一份写给 Agent 的操作手册（`SKILL.md`，加上 `references/` 下按需读取的参考文件），随二进制一起发布，讲的就是这个版本的 CLI：怎样按退出码决定下一步、部署前先探查、哪些操作要先问用户、SSH 登录与隧道怎么配、出问题查哪里。装好之后，对 Agent 说“帮我把 frps 部署到这台机器”或“把本地 3000 端口穿透出去”，它自己运行 `frpdeck` 完成。

### 安装

```bash
frpdeck skill            # 安装指引：各 Agent 的技能目录，装好后怎么调用
frpdeck skill install    # 装进本机已安装的全部 Agent（按 ~/.claude、~/.codex 这类目录自动识别）
```

`frpdeck skill install` 不带参数就会找出本机所有的 Agent 并逐个安装，输出里写明装到了哪里、这个 Agent 怎样调用：

| Agent | `--agent` | 个人技能目录 | 项目级目录 |
| --- | --- | --- | --- |
| Claude Code | `claude` | `~/.claude/skills` | `.claude/skills` |
| Codex | `codex` | `~/.agents/skills` | `.agents/skills` |
| Gemini CLI | `gemini` | `~/.gemini/skills` | `.agents/skills` |
| Cursor | `cursor` | `~/.cursor/skills` | `.agents/skills` |
| GitHub Copilot | `copilot` | `~/.copilot/skills` | `.agents/skills` |
| OpenCode | `opencode` | `~/.config/opencode/skills` | `.agents/skills` |
| Goose | `goose` | `~/.config/goose/skills` | `.agents/skills` |
| Amp | `amp` | `~/.config/agents/skills` | `.agents/skills` |
| Crush | `crush` | `~/.config/crush/skills` | `.crush/skills` |
| Windsurf | `windsurf` | `~/.codeium/windsurf/skills` | `.windsurf/skills` |
| Kiro | `kiro` | `~/.kiro/skills` | `.kiro/skills` |
| Qoder | `qoder` | `~/.qoder/skills` | `.qoder/skills` |
| Trae | `trae` | `~/.trae/skills` | `.trae/skills` |
| Qwen Code | `qwen` | `~/.qwen/skills` | `.qwen/skills` |
| Factory Droid | `droid` | `~/.factory/skills` | `.agents/skills` |
| Cline | `cline` | `~/.agents/skills` | `.agents/skills` |
| Kimi Code | `kimi` | `~/.agents/skills` | `.agents/skills` |

目录以 `frpdeck skill` 的输出为准（设置了 `$CLAUDE_CONFIG_DIR`、`$XDG_CONFIG_HOME` 这类变量时上表会随之变化）。

- **只装一个 Agent**：`frpdeck skill install --agent claude`
- **项目级安装**：`frpdeck skill install --dir .claude/skills`。技能目录在仓库里，随仓库提交，克隆了仓库的成员各自的 Agent 直接可用；上表「项目级目录」一列是各 Agent 在仓库里找技能的位置
- **升级**：frpdeck 升级后重新执行 `frpdeck skill install --force`，用新版手册替换旧文件。目录里已有内容不同的同名文件时默认拒绝、退出 `6`（`--json` 的 `details.differing` 列出是哪些文件），不会悄悄覆盖你改过的内容
- **卸载**：删除对应的技能目录，例如 `~/.claude/skills/frpdeck`

Claude Code 当前会话就能用（对话里输入 `/frpdeck`，或直接提需求）；Codex 会自动识别新技能，在请求里提到 frpdeck 或输入 `$frpdeck`；其余 Agent 重新打开会话后按技能名 `frpdeck` 调用。

### 不安装也能用

```bash
frpdeck skill show                        # 输出 SKILL.md，让 Agent 读完照做
frpdeck skill show references/tunnels.md  # 输出其中一份参考文件
```

也可以把安装交给 Agent：在对话里说“运行 `frpdeck skill`，按指引把这个 Skill 装好”，或者直接让它执行 `frpdeck skill install`。

### Skill 里写了什么

`SKILL.md` 是主手册，只讲做法和判断，命令和参数以 `frpdeck schema` 为准：

- 四条基本规则：带 `--json` 运行并按退出码分支、先看已有状态再动手、`--local` 指的是运行命令的那台机器
- 退出码对照表：每个退出码对应的下一步
- 部署流程：检查私钥 → 带着部署参数先探查 → 按顺序读探查结果 → 已有 frps 时先和用户确认 → 部署 → 验活 → 汇报
- 纳管已有 frps、节点运维、隧道入口
- 要先问用户的操作：`--force` 覆盖部署（会停掉目标上原有的 `frps` 并取消它的开机自启）、停止/重启/卸载服务、删除客户端等

细节放在按需读取的参考文件里：

| 文件 | 内容 |
| --- | --- |
| `references/ssh-access.md` | SSH 登录方式、私钥格式、非 root 与 sudo、登录失败的排查、凭证保存 |
| `references/tunnels.md` | 隧道类型与参数、运行方式（内置 frpc 或 systemd）、验证与排错 |
| `references/troubleshooting.md` | 下载失败、部署后连不上、隧道不通、退出码 6 的分析 |
| `references/rest-api.md` | REST API 路由与 CLI 命令对照 |

Skill 正文用中文写，`description` 同样用中文并带上 frp、frps、frpc、frpdeck、内网穿透等触发词，中文对话直接能触发；命令名、标志和输出字段名保持二进制里的英文写法。

## HTTP REST API 认证（供远程 Agent 操控）

运行 `frpdeck serve` 时会自动在 `~/.frpdeck/api.token`（权限 `0600`）生成 API Token，也可通过 `frpdeck auth token --json` 获取。调用任意 `/api/v1/*` 接口时附加：

```http
Authorization: Bearer <api-token>
```

部署、探查与纳管接口用请求体里的 `local: true` 表示目标是本机（而不是 `host` 指向的远程主机），例如 `POST /api/v1/deploy/server`、`POST /api/v1/deploy/test-ssh`、`POST /api/v1/nodes/login`；非 root 时用 `sudoPassword` 提权。

这些接口以及 `PUT /api/v1/nodes/{id}` 都接受 `sshKey`（私钥内容）与 `sshKeyPass`（私钥口令）。私钥用不了时返回 `400`，响应里的 `code` 说明原因（`key_unusable` / `key_passphrase_required` / `key_passphrase_wrong`），错误信息里不含私钥内容。`POST /api/v1/ssh/key-info`（请求体 `{"key": "...", "passphrase": "..."}`）只做识别、不连接也不保存：私钥可用时返回它的格式、类型、位数、指纹和公钥（`data.publicKey`），否则同样返回 `400`，`details.info` 里是已经能看出来的部分（例如已加密的 OpenSSH 私钥不解锁也能知道类型和指纹）。节点接口返回的 `sshAuth`（`key` / `password` / `key+password`）和 `sshKeyInfo` 说的就是保存的私钥是什么，不含私钥本身。

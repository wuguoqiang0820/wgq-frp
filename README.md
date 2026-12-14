# frpdeck

Linux 单二进制一体化 **FRP 部署器 + 服务端管理器 + 内置/本地客户端 + Agent CLI**。

## 核心能力

1. **SSH 一键部署 FRP 服务端 (`frps`)**
   - 自动探测远端 Linux 架构（`amd64` / `arm64` / `arm` / `riscv64` 等）与 `systemd` 环境
   - 本地拉取对应版本 `frp` Release（支持自定义镜像源 + SHA256 校验），经 SFTP 推送安装到目标机（兼容 root 与非 root `sudo`）
   - 自动生成现代 `frps.toml`、随机高强度 Token 与 Dashboard 账密、`frps verify` 语法校验、注册并启动 `systemd` 服务、自动放行 `ufw`/`firewalld` 端口、公网 Dashboard 连通性验活
   - 返回完整部署信息并**自动纳管**到管理器

2. **账号登录管理 FRP 服务端**
   - 自动接管一键部署的节点，也支持使用 Dashboard 账号密码登录纳管已有 `frps` 服务端
   - 实时监控大盘（在线客户端、隧道列表、流量统计、已占用远程端口汇总、一键清理离线隧道）
   - 基于 SSH 通道执行远程运维：启停/重启/卸载 `frps`、拉取远端日志、在线编辑 `frps.toml`（自动 `frps verify` 后生效）、TCP 端口拨测

3. **自带内置客户端 + 本地化部署客户端**
   - **内置 `frpc` 托管运行**：绑定服务端自动填充地址/端口/Token，可视化或 CLI 增删 TCP/UDP/HTTP/HTTPS/STCP/XTCP/SUDP 隧道与 STCP/XTCP/SUDP 访问器（Visitor），支持 Admin API 热重载、`autoStart` 随 `serve` 自启与实时日志
   - **一键部署为本机 Linux `systemd` 常驻服务**：支持免 root 的用户级 `--mode user`（默认）与系统级 `--mode system`，并支持状态查看、推送最新配置同步重启、启停与一键卸载；内置与本地服务互斥切换，避免重复连接与端口冲突
   - **跨机部署导出**：支持导出标准 `frpc.toml` 与独立 `install-frpc.sh` 脚本

4. **面向 AI Agent 的结构化 CLI & REST API**
   - 所有命令支持 `--json` 输出统一信封 `{"ok": true, "data": ...}` / `{"ok": false, "error": ..., "code": ...}` 与稳定退出码（`0` 成功、`1` 一般错误、`2` 参数错误、`3` 认证错误、`4` 网络/SSH 错误、`5` 不存在、`6` 资源冲突）
   - 提供 `frpdeck schema --json` 供 Agent 自动发现全部命令、参数类型与必填项
   - CLI 与 Web UI 共享加密本地状态（`~/.frpdeck/state.json`，凭证 AES-256-GCM 加密，flock 并发安全）

5. **安全与可靠性**
   - 下载包默认强制 SHA256 校验（校验文件不可用时拒绝安装；仅自建无校验镜像可显式设置 `FRPDECK_ALLOW_UNVERIFIED_FRP=1`）
   - SSH TOFU `known_hosts`，主机密钥变更时拒绝连接；私钥/密码可选加密保存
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

## Agent / CLI 常用命令示例

```bash
# 1. Agent 自发现全部命令规范
./bin/frpdeck schema --json

# 2. SSH 一键部署服务端（返回 Node ID、Token、Dashboard 地址与账密）
./bin/frpdeck server deploy \
  --host 1.2.3.4 --user root --key-file ~/.ssh/id_ed25519 \
  --bind-port 7000 --dashboard-port 7500 --allow-ports 20000-30000 \
  --json

# 3. 使用账号密码登录并纳管已有 frps 服务端
./bin/frpdeck server login \
  --host 1.2.3.4 --dashboard-port 7500 --user admin --password '***' \
  --token '***' --json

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
```

## HTTP REST API 认证（供远程 Agent 操控）

运行 `frpdeck serve` 时会自动在 `~/.frpdeck/api.token`（权限 `0600`）生成 API Token，也可通过 `frpdeck auth token --json` 获取。调用任意 `/api/v1/*` 接口时附加：

```http
Authorization: Bearer <api-token>
```

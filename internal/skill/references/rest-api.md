# REST API：别处的 `frpdeck serve`

frpdeck 没法在保存节点和客户端的机器上运行时，但能访问它的 Web 服务时，读这份文件。

## 调用方式

- `frpdeck serve` 默认监听 `127.0.0.1:17500`；`--addr 0.0.0.0:17500` 可暴露给其他机器。它必须运行在数据目录保存记录的那台机器上。
- Token：`frpdeck auth token --json`，或数据目录里的文件 `api.token`。在请求头里用 `Authorization: Bearer <token>`，或用 `X-API-Key`。
- 响应沿用 CLI 的信封：`{"ok": true, "data": ...}`，或 `{"ok": false, "error": "..."}` 加 HTTP 状态码。400 表示请求有问题：用不了的私钥会附带 `code`（`key_unusable`、`key_passphrase_required`、`key_passphrase_wrong`）。401 是 token 不对，404 是没有这个节点或客户端，409 是冲突（被拦下的部署带 `details.scan`），502 是 SSH 一侧失败。
- 请求体里的字段名与对应 CLI 命令 `--json` 输出里的 camelCase 名称一致：`host`、`sshUser`、`sshPassword`、`sshKey`（私钥内容）、`sshKeyPass`、`sudoPassword`、`bindPort`、`local`。
- SKILL.md 的规则原样适用：先 `POST /api/v1/deploy/test-ssh` 探查，再 `POST /api/v1/deploy/server`；会停止或移除服务的操作之前先确认。

## 路由

所有路由都在 `/api/v1` 下。右列是在那台机器上做同样事情的 CLI 命令。

| 方法与路径 | 等价的命令 |
| --- | --- |
| `GET /api/v1/health` | 不需要 token：看服务在不在 |
| `POST /api/v1/ssh/key-info` | `server key-info`；请求体 `{"key": "...", "passphrase": "..."}` |
| `POST /api/v1/deploy/test-ssh` | `server scan` / `server test-ssh` |
| `POST /api/v1/deploy/server` | `server deploy`；带 `"async": true` 时响应里有 `jobId`，带 `"backupId"` 可从本机备份原样恢复 |
| `POST /api/v1/deploy/uninstall` | `server uninstall`；必须提供 SSH 凭证卸载回收远程 frps 与 frpdeck-hub，默认卸载前自动加密备份到本机，支持 `"async": true` |
| `GET /api/v1/backups` | `server backups list`；列出本机加密保存的服务端配置与账号备份 |
| `POST /api/v1/backups/import` | `server backups import`；导入 `.json` 备份包或 `frps.toml` 文件到本机备份列表 |
| `GET /api/v1/backups/{id}` | `server backups show`；查看备份元数据与解密后的 `frps.toml` |
| `GET /api/v1/backups/{id}/export` | `server backups export`；导出便携 `.json` 备份文件（可跨电脑恢复到新服务器） |
| `DELETE /api/v1/backups/{id}` | `server backups delete`；删除指定的本机配置备份 |
| `GET /api/v1/deploy/jobs/{id}` | 那个任务的 `status`、`logs`、`result`、`error`、`details` |
| `GET /api/v1/deploy/jobs/{id}/stream` | 任务运行期间以 SSE 流式给出同样的内容 |
| `POST /api/v1/hub/register` | `server register`；通过 SSH 在远程服务器注册管理员 (`admin`) 或普通 (`user`) 账号并自动登录 |
| `POST /api/v1/hub/login` | `server hub-login`；使用账号密码登录远程 Hub 接入 FRPC 与管理 |
| `GET /api/v1/nodes` | `server list` |
| `POST /api/v1/nodes/login` | `server login` |
| `GET /api/v1/nodes/{id}` | `server get` |
| `PUT /api/v1/nodes/{id}` | `server update`；也接受 `sshKey` 和 `sshKeyPass`，保存前会检查私钥 |
| `DELETE /api/v1/nodes/{id}` | `server delete` |
| `GET /api/v1/nodes/{id}/credentials` | `server credentials` |
| `GET /api/v1/nodes/{id}/overview` | `server status` |
| `DELETE /api/v1/nodes/{id}/proxies/offline` | `server clear-offline` |
| `POST /api/v1/nodes/{id}/service/{action}` | `server service`；`uninstall` 时可带 `?removeRecord=true` |
| `GET /api/v1/nodes/{id}/logs` | `server logs`，`?lines=100` |
| `GET /api/v1/nodes/{id}/config` | `server config-get` |
| `PUT /api/v1/nodes/{id}/config` | `server config-set`；请求体 `content` 和 `restart`（不传则视为 false） |
| `GET /api/v1/nodes/{id}/probe` | `server probe` |
| `POST /api/v1/nodes/{id}/hub/logout` | 退出当前远程 Hub 账号会话 |
| `POST /api/v1/nodes/{id}/hub/sync` | 从远程 Hub 同步最新角色、FRPC 凭证与端口信息 |
| `POST /api/v1/nodes/{id}/hub/password` | 修改当前远程 Hub 账号密码 |
| `POST /api/v1/nodes/{id}/hub/frpc-token/rotate` | 重置当前账号的个人 FRPC Token 并同步本机客户端 |
| `GET /api/v1/nodes/{id}/hub/users` | `server users`；管理员查看远程 Hub 所有已注册账号 |
| `PUT /api/v1/nodes/{id}/hub/users/{uid}` | 管理员修改远程 Hub 账号角色（`admin`/`user`）或启停状态 |
| `DELETE /api/v1/nodes/{id}/hub/users/{uid}` | 管理员删除远程 Hub 账号 |
| `GET /api/v1/clients` | `client list` |
| `POST /api/v1/clients` | `client create` |
| `GET /api/v1/clients/{id}` | `client status` |
| `PUT /api/v1/clients/{id}` | `client update` |
| `DELETE /api/v1/clients/{id}` | `client delete` |
| `POST /api/v1/clients/{id}/proxies` | `client proxy add` |
| `DELETE /api/v1/clients/{id}/proxies/{name}` | `client proxy rm` |
| `POST /api/v1/clients/{id}/visitors` | `client visitor add` |
| `DELETE /api/v1/clients/{id}/visitors/{name}` | `client visitor rm` |
| `POST /api/v1/clients/{id}/start` | `client start` |
| `POST /api/v1/clients/{id}/stop` | `client stop` |
| `POST /api/v1/clients/{id}/reload` | `client reload` |
| `GET /api/v1/clients/{id}/logs` | `client logs`，`?lines=100` |
| `GET /api/v1/clients/{id}/toml` | `client toml`；`?raw=1` 返回裸文件 |
| `GET /api/v1/clients/{id}/install.sh` | `client install-script`，以 shell 脚本返回 |
| `POST /api/v1/clients/{id}/deploy-local` | `client deploy-local` |
| `POST /api/v1/clients/{id}/local/{action}` | `client local` |
| `GET /api/v1/settings` | `settings get` |
| `PUT /api/v1/settings` | `settings set` |
| `GET /api/v1/auth/token` | `auth token` |
| `POST /api/v1/auth/password` | `auth set-password` |
| `GET /api/v1/auth/status` | Web UI 自己的密码登录 |
| `POST /api/v1/auth/setup` | Web UI 自己的密码登录 |
| `POST /api/v1/auth/login` | Web UI 自己的密码登录 |
| `POST /api/v1/auth/logout` | Web UI 自己的密码登录 |

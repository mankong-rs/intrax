# intrax 使用指南

本文覆盖 **服务端 / 客户端 / Web 面板** 的完整使用方法。配置字段的逐项说明见
[server.toml.example](../packaging/server.toml.example) 与
[client.toml.example](../packaging/client.toml.example)。

相关文档：[README](../README.md) · [协议参考](protocol.md) · [开发与发布流程](development-workflow.md) · [路线图](roadmap.md) · [安全策略](../SECURITY.md) · [贡献指南](../CONTRIBUTING.md) · [变更日志](../CHANGELOG.md) · [配置示例包](../packaging/README.md)

> **构建与依赖**：从源码构建需 **Rust 1.88+** 与 C 编译器（构建 `ring`）；依赖版本统一在根目录
> `[workspace.dependencies]` 管理，CI 与发布使用 `--locked`。完整环境要求、构建与交叉编译命令见
> [README 快速开始](../README.md#4-快速开始)。运行时无额外系统依赖；Linux 的 kTLS/splice 平台加速为可选增强且默认关闭
> （见 [README Linux 部署](../README.md#6-linux-部署) 与下文「Linux 平台加速」）。

## 目录

- [0. 角色与拓扑](#0-角色与拓扑)
- [1. 准备证书与 Token](#1-准备证书与-token)
- [2. 服务端](#2-服务端)
  - [2.1 配置文件与可选能力](#21-配置文件与可选能力)
  - [2.2 启动](#22-启动)
  - [2.3 验证](#23-验证)
  - [2.4 热加载与 Token 轮换](#24-热加载与-token-轮换)
- [3. 客户端](#3-客户端)
  - [3.1 配置文件](#31-配置文件)
  - [3.2 启动](#32-启动)
  - [3.3 隧道类型](#33-隧道类型)
- [4. Web 面板使用](#4-web-面板使用)
- [5. 常见任务速查](#5-常见任务速查)
- [6. 故障排查](#6-故障排查)
- [7. 安全建议](#7-安全建议)

## 0. 角色与拓扑

```
访客 ──► server（公网）──► 隧道 ──► client（内网）──► local_host:local_port
```

- **server**：部署在有公网地址的机器，负责在 `public_port` / `http_port` / `https_port`
  接受访客连接，并把流量经隧道转给 client。
- **client**：部署在要暴露服务的内网机器，主动连 server（无需公网 IP），把本机
  `local_host:local_port` 暴露出去。
- 控制与数据复用同一条 TLS 连接（ALPN 区分）；两端强制 mTLS。

## 1. 准备证书与 Token

在任意机器执行一次即可：

```bash
intrax-server gencert ./certs
# 生成：
#   ca.crt / server.crt / server.key   服务端用（ca.crt 双方共用）
#   ca.key                             服务端用（v0.15 [enrollment] 签发客户端证书；仅留服务端/离线，0600）
#   client.crt / client.key            客户端用
#   token.txt                          注册 Token
```

分发：

- 服务端需要 `ca.crt`、`server.crt`、`server.key`。
- 客户端需要 `ca.crt`、`client.crt`、`client.key`。
- 两端 `token` 必须相同（`token.txt` 的内容）。

> 证书文件包含私钥，注意权限（`gencert` 在 Unix 上把 `*.key` 与 `token.txt` 写为 0600）。生产环境请替换为受信任 CA 签发的证书。`ca.key` 仅用于 v0.15 `[enrollment]` 签发/轮换客户端证书，禁止分发给客户端；其权限过宽（含组/其他位）会使 `[enrollment]` 启动/`--check-files` 失败。

## 2. 服务端

### 2.1 配置文件与可选能力

从示例开始：

```bash
cp packaging/server.toml.example server.toml
```

最小可用：

```toml
bind = "0.0.0.0"
control_port = 7000
ca_cert_path = "/etc/intrax/certs/ca.crt"
tls_cert_path = "/etc/intrax/certs/server.crt"
tls_key_path = "/etc/intrax/certs/server.key"
token = "change-me"
```

按需追加：`transport = "quic"`、`http_port`/`https_port`（访客侧 HTTP/HTTPS 终结）、
`dashboard_port`/`dashboard_bind`/`dashboard_token`（面板）、`ledger_*`（流量账本）、
`audit_log`/`audit_max_bytes`/`audit_max_files`（审计 JSONL 与轮转）、`[limits.*]`（隧道/客户端配额与限速，含 `[limits.client_default]`、
`[limits.clients."office-nas"]`）、`[auth]`/`[access]`（v0.7/v0.9 零信任注册表与访客访问策略，默认关闭/兼容）、
`data_mux`/`data_mux_connections`/`data_mux_streams`（TCP 数据面多路复用，默认关闭）、
`[acme]`（v0.8 ACME HTTP-01 自动证书，默认关闭）、`[telemetry]`（v0.8 OTLP 导出，默认关闭）、
`[share]`/`[inspector]`（v0.9 临时分享与请求观测，默认关闭）、`[oidc]`（v0.10 访客 OIDC/SSO，默认关闭）、
`[linux]`（Linux 平台加速，默认关闭，见第 5 节）。客户端可选 `local_dial_timeout_secs`（v0.12，本地目标拨号超时，
默认 10，范围 1..=60；本地拨号失败时对 >=0.12.0 服务端直接发 `FlowClosed` 结束 pending flow，不再为失败拨号建数据连接）。完整字段见
[server.toml.example](../packaging/server.toml.example) 或
[README 配置参考](../README.md#5-配置参考)。

审计示例：

```toml
audit_log = "/var/lib/intrax/audit.jsonl"   # 可选；JSONL 追加，创建权限 0600
# audit_max_bytes = 67108864  # 单文件上限，默认 64 MiB；0 关闭轮转
# audit_max_files = 5         # 含当前文件在内的保留数（1..=100），轮转为 .1..N
```

审计默认按大小轮转（当前文件 + `.1..N` 备份，超出保留数的旧备份删除）；启动时会按从旧到新顺序
扫描备份与当前文件回填最近事件供 Audit 页查询，损坏行会跳过。

v0.6 可选配置（默认关闭/兼容旧行为）：

```toml
# 多身份面板 token（legacy dashboard_token 视为 admin；viewer 只读，写操作返回 403）
[[dashboard_tokens]]
name = "audit-viewer"
role = "viewer"   # viewer | admin
token = "${VIEWER_TOKEN}"

# 客户端身份绑定：client_id -> 客户端叶子证书 SHA-256（64 位小写 hex）
[identity]
bind = "enforce"  # off | warn | enforce；warn 仅审计/指标，enforce 拒绝握手（错误码 11）
[identity.clients."office-nas"]
fingerprint_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

#### 零信任认证注册表（v0.7，可选，默认 legacy）

```toml
[auth]
mode = "registry"           # legacy（默认，v0.6 共享 token）| registry（每客户端凭据）
registry_file = "/var/lib/intrax/clients.json"
```

- `clients.json`（权限 0600，原子写）保存每客户端 `client_id`、token 加盐 SHA-256、证书指纹、启用/过期/吊销与 `allow_tunnels` ACL；不保存明文 token。token 仅在创建/轮换时显示一次。
- 客户端 Hello 必须带 `client_id` 与有效 token；服务端校验启用/未吊销/未过期/token 哈希/证书指纹；未配置指纹时首次成功握手 TOFU 绑定（审计 `client.cert_bound`）；失败统一返回认证失败 code 1，审计 `session.auth_failed` 细分 `unknown|disabled|expired|revoked|token|fingerprint`。legacy `[identity]` 规则在 registry 模式下仍叠加生效。
- 文件 mtime 变化自动热加载；格式错误保留旧表并写 `registry.reload` 错误审计/日志；吊销/禁用/过期会立即踢在线会话（先走既有清理/落账流程）。`registry_file` 路径变更需重启。
- `allow_tunnels` 为空表示允许全部；规则匹配 `tunnel_type`、`public_ports`（空表示任意端口）与 `domain_suffix`（精确或 `.example.com` 后缀，大小写不敏感）；拒绝返回 `TunnelOpened.error` code 14，审计 `tunnel.reject` reason=acl，指标 `intrax_tunnel_rejects_total{reason="acl"}`。
- CLI（在服务端主机执行，支持 `--config server.toml` 或 `--registry clients.json`）：
  ```bash
  intrax-server client add office-nas --allow tcp:2222 --fingerprint <64位hex> --expires 2027-01-01
  intrax-server client list
  intrax-server client rotate-token office-nas
  intrax-server client bind-cert office-nas <64位hex>
  intrax-server client revoke office-nas
  ```
- 面板 admin 角色 API（viewer 写操作 403）：`GET /api/v1/clients`、`POST /api/v1/clients`（一次性返回 token）、`POST /api/v1/clients/{id}/revoke|rotate-token|bind-cert`；全部写 `client.*` 审计；Clients 页面「客户端凭据」tab 提供创建/列表/吊销/轮换/绑定指纹。

#### 客户端零信任接入与证书自动轮换（v0.15，可选，默认关闭）

用于替代“共享 `client.crt/key` 手工分发 + 人工轮换”：每客户端本地生成密钥，通过独立 TLS 1.3 注册端点用一次性令牌换取证书与独立 token，并可在临期前自动续期。需要服务端已有 `[auth] mode="registry"` + `registry_file`、顶层 `ca_cert_path` 与 CA 私钥 `ca_key_path`（`gencert` 生成的 `ca.key`，Unix 0600；不支持 RSA CA），TLS 身份复用顶层 `tls_cert_path`/`tls_key_path`。控制/数据协议仍 v1.4，现有手工流程不变。

```toml
[auth]
mode = "registry"
registry_file = "/var/lib/intrax/clients.json"

[enrollment]
enabled = true                    # 默认关闭；变更需重启
bind = "0.0.0.0"                  # 可选；缺省使用顶层 bind
port = 7443                       # enabled=true 必填；不能与 control/http/https/dashboard 端口冲突
token_file = "/var/lib/intrax/enrollment.json" # 必填；0600 原子写、仅存加盐哈希；父目录须存在可写
ca_key_path = "/etc/intrax/certs/ca.key"       # 必填；与顶层 ca_cert_path 配对
cert_validity_days = 90           # 1..=3650（默认 90 天）
token_default_ttl_secs = 1800     # 60..=604800（默认 30 分钟）
max_tokens = 1000                 # 1..=10000
max_connections = 64              # 1..=512（并发 enrollment 连接上限）
handshake_timeout_secs = 10       # 1..=60（TLS 握手 + 请求/响应读写总超时）
```

- 监听仅 TCP + TLS 1.3 + ALPN `intrax-enroll`；每连接单请求/单响应（4 字节大端长度 + UTF-8 JSON，请求 ≤16 KiB、响应 ≤32 KiB），来源 IP 失败限速 60 秒/10 次 → 封禁 60 秒；未协商 `intrax-enroll` 或携带证书做首次注册会被拒绝。`token_file` 每次读取最新内容（mtime/文件级热读取），`[enrollment]` 其余字段与端口变更需重启；`token_file` 与 `ca_key_path` 不得复用 CA/注册表/审计/账本路径。
- 令牌格式 `enr_<12 hex id>_<43 char base64url secret>`，服务端只存 `SHA-256(salt || secret)`；默认 1 次使用、TTL 1800 秒，可创建多用途（`max_uses` 1..=10）或 `--replace` 替换已有客户端；容量达到 `max_tokens` 时自动清理已过期/已撤销/已耗尽记录，否则报错。状态：`active|consumed|expired|revoked`。
- 服务端 CLI（管理令牌，明文仅创建时输出一次；`--config` 默认 `server.toml`）：
  ```bash
  intrax-server enroll --config server.toml create office-nas \
    [--ttl-secs 1800] [--max-uses 1] [--allow tcp:2222] [--replace] [--client-expires-at 1800000000]
  intrax-server enroll --config server.toml list
  intrax-server enroll --config server.toml revoke <token_id>
  ```
- 客户端首次接入（生成 P-256 密钥/CSR，私钥不出本机；验证服务端证书链与 `--server-name`/`--server` 主机名）：
  ```bash
  intrax-client enroll --server your-server.example.com --enrollment-port 7443 \
    --ca-cert /path/ca.crt --client-id office-nas \
    --token-file /path/enroll.token --out-dir ./client-creds \
    --server-name your-server.example.com --control-port 7000 \
    --config-out client.toml
  ```
  - 令牌来源优先级 `--token` > `--token-file` > `INTRAX_ENROLL_TOKEN`（推荐文件/环境变量，避免 shell 历史/进程列表泄露）；`--out-dir` 写出 `client.crt`、`client.key`（0600）、`client.token`（0600）；目标文件已存在默认拒绝覆盖（`--force` 强制），预检查发生在联网/消费令牌之前（避免白耗令牌）。`--config-out` 仅在文件不存在或 `--force` 时生成新 `client.toml`（0600，含 `client_id`/`server_addr`/`server_port`/`token`/路径及 `[rotation] enabled=true, port=<enrollment-port>, server_name`），`--control-port` 缺省 7000，请按实际服务端 `control_port` 调整。
  - 服务端验证令牌（存在/未撤销/未过期/未耗尽/绑定 `client_id`）后接受 CSR：忽略 CSR 的 DN/扩展并重建 `CN=client_id`、`IsCa::NoCa`、`KeyUsage=DigitalSignature`、`EKU=ClientAuth`、随机 16 字节序列号；`not_before=now-300s`、`not_after=now+cert_validity_days*86400`；仅接受 ECDSA P-256/P-384、Ed25519 客户端公钥（拒绝 RSA/未知算法）；在进程内互斥下写 `clients.json`（含 `cert_not_after`），随后消费 `enrollment.json` 令牌并 `AuthRegistry.reload()`；`--replace` 替换已有客户端（恢复 enabled、清除 revoked，沿用旧 `allow_tunnels`/过期时间除非令牌显式指定）并踢掉该客户端旧在线会话。
- 手动续期与自动轮换（已接入客户端）：
  ```toml
  [rotation]
  enabled = true                 # 默认 false；SIGHUP 可热更新并唤醒检查
  port = 7443                    # 服务端 [enrollment] port；enabled=true 或手动 renew 时必填
  server_name = "your-server.example.com" # 可选；缺省取各服务端 addr（IP 用 IP SAN）
  renew_before_days = 14         # 1..=3650；剩余 <= 阈值时续期
  check_interval_secs = 3600     # 60..=86400；启动后立即检查一次，之后按周期检查
  ```
  ```bash
  intrax-client renew --config client.toml [--port 7443]
  ```
  - `renew` 使用当前客户端证书做 mTLS + 每客户端 token（按 `[[servers]]` priority 顺序依次尝试，各服务端取自己的 per-server `token` 或顶层 `token`），服务端校验活跃/未吊销/未过期 + token 哈希 + 当前证书指纹后签发新证书并原子更新 `clients.json` 指纹与 `cert_not_after`（不返回新 client token）；旧证书随后无法新建控制连接，但**普通续期不踢活跃会话**。客户端校验新证书与新私钥配对后原子替换 `client.crt`/`client.key`，后台任务更新状态/告警并重连控制通道（`ReloadableDialer` 重新读取文件）；失败保留旧文件、记录 warning，并在最多 60 秒内再次检查重试（成功恢复 `check_interval_secs`）。`[rotation].server_name` 若设置则对所有服务端生效，否则取各服务端 `addr`（IP 使用 IP SAN）。手动 `renew` 与后台任务不要并发执行。
  - `intrax-client config validate --config client.toml --check-files` 会校验 `[rotation]` 并在启用且证书临期时告警；`intrax-server config validate --check-files` 校验 `[enrollment]` 的 CA 私钥权限/配对、`token_file` 位置/可写与格式（不创建文件、不联网、不输出 secret）。
- API/面板/指标/审计：`GET|POST /api/v1/enrollment/tokens`（列表不返回 token/hash；创建返回 `{token, record}` 仅此一次；viewer 只读，admin 写）、`POST /api/v1/enrollment/tokens/{id}/revoke`；`/api/v1/system.enrollment` 返回 `{enabled, port, active_tokens, total_tokens, clients_with_cert, clients_expiring_soon, cert_validity_days, token_default_ttl_secs, max_tokens, max_connections}`；面板 Clients 页「注册令牌」tab 与「客户端凭据」证书到期列、System 页 Enrollment 卡片；Prometheus `intrax_enrollment_enabled`、`intrax_enroll_total{result}`、`intrax_enrollment_tokens_active`（并保留设计别名 `intrax_enroll_tokens_active`）、`intrax_enrollment_connections_active`、`intrax_client_cert_rotations_total{result}`，OTLP 同步；审计 `enrollment_token.create/revoke`、`client.enroll`、`client.cert_rotated`（不含 token/私钥/CSR 原文）。
- v0.15.2 补强：`[rotation]` 与 `intrax-client renew` 支持多服务端回退（按 priority 依次尝试，per-server token 优先；全部失败才报错）及失败后最多 60 秒快速重试；客户端 Prometheus/OTLP 新增 `intrax_client_cert_rotation_enabled`/`_failed`/`_last_check_timestamp_seconds`/`_last_success_timestamp_seconds`/`_cert_not_after_timestamp_seconds`（OTLP `intrax.client.cert_rotation.*`）；`/api/v1/system.enrollment` 新增 `cert_validity_days`/`token_default_ttl_secs`/`max_tokens`/`max_connections` 并在 System Enrollment 卡片显示；服务端 Prometheus 新增 `intrax_enrollment_clients_with_cert`/`intrax_enrollment_clients_expiring_soon`。
- v0.15.1 补强：TLS 握手失败、ALPN 错误/缺失、损坏帧、超时均计入 `intrax_enroll_total{result="denied|error"}`、`client.enroll` 审计（reason `alpn`/`tls_handshake`/`invalid_frame`/`timeout`）并按来源 IP 记入失败限速（连接上限拒绝计入 `result="error"` 指标；不泄露内部错误细节；`internal` 对外统一为 `internal enrollment error`）；客户端面板 System 页在 `[rotation]` 存在时显示「客户端证书自动轮换」卡片（配置字段、最近检查/续期成功/错误、证书到期；`/api/v1/system.rotation`，错误中的本地路径与 token 已脱敏），服务端 System 页仍显示 Enrollment 卡片、客户端页不再误显示该卡片；CLI `enroll` 在联网前拒绝 `--enrollment-port 0`/`--control-port 0` 并输出下一步提示；`config validate --check-files` 的轮换告警显示实际剩余天数；Clients 证书列显示剩余天数，注册令牌表展示 `allow_tunnels`/`client_expires_at` 并支持复制反馈。

#### 访客访问策略（v0.7，可选）

```toml
[access.tunnels."tcp:2222"]
allow_cidrs = ["10.0.0.0/8", "fd00::/8"]
deny_cidrs = ["10.1.0.0/16"]     # deny 优先；allow 非空时仅允许匹配项
[access.tunnels."http:app.example.com"]
basic_auth_user = "guest"
basic_auth_password_hash = "$2b$12$..." # 仅支持 argon2id/bcrypt 哈希，禁止明文
```

- IP CIDR 策略在 TCP/UDP/HTTP/HTTPS 入口生效（v4/v6，deny 优先）；TCP 拒绝直接关闭，HTTP/HTTPS 终结返回 403（不泄露规则细节），审计 `access.denied`、指标 `intrax_access_denied_total{tunnel,reason="ip"}`。
- Basic Auth 仅对 HTTP/HTTPS **终结模式**生效（透传 HTTPS 服务端无法解密 HTTP，限制同前）；缺失或错误凭据返回 401 + `WWW-Authenticate: Basic`，不记录明文密码；审计/指标 reason=basic_auth。

#### HTTP 访问策略 v2（v0.9，可选）

在 `[access.tunnels."http:..."/"https:..."]` 上新增字段（仅 HTTP/HTTPS **终结**生效；`https` 透传 `tls_terminate=false` 配置这些字段会在隧道注册时被拒绝，access reload 后既有透传隧道命中 HTTP-only 策略时路由 fail-closed 并告警）：

```toml
[access]
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"] # 可选：可信反向代理/CDN 的 CIDR

[access.tunnels."http:app.example.com"]
basic_auth_user = "guest"
basic_auth_password_hash = "$2b$12$..." # 可选：与分享/限速叠加
allow_methods = ["GET", "HEAD", "POST"] # 空 = 不限；必须为合法大写 method token
rate_limit_rps = 20                     # 每访客 IP 每隧道请求速率，0 = 关闭（上限 10000）
rate_limit_burst = 40                   # 0 时默认等于 rate_limit_rps（上限 100000）
require_share = true                    # 需要有效分享链接会话（需同时启用 [share] enabled=true）
```

- 检查顺序：ACME challenge（仅 `/.well-known/acme-challenge/`）→ Host+path 路由 → IP CIDR allow/deny → 方法白名单（405 + `Allow`）→ 每访客 IP 请求令牌桶（429 + `Retry-After`，按 tunnel+IP 有界表）→ Basic Auth（401 + `WWW-Authenticate`）→ Share 会话/兑换（401；或 302 兑换）→ OIDC 会话（v0.10，302 登录或 401/403）→ 准入/配额（429）→ 转发。
- 方法名大小写敏感且配置必须大写；`HEAD`/`OPTIONS` 不做隐式放行。`rate_limit_burst` 必须与 `rate_limit_rps` 成对（rps=0 时 burst 必须为 0）。
- v0.10 起 HTTP/HTTPS 终结路径统一由完整 HTTP/1.1 代理逐请求处理（见下节）：访客连接可 keep-alive 复用，但每个请求都会重新执行上述检查顺序；每个上游请求使用独立 flow 并发送 `Connection: close`，避免上游跨请求身份/策略串扰。HTTP/HTTPS 终结不再进入 Linux splice 快路径（用户态代理转发）；TCP/UDP 与 HTTPS 透传路径不变。
- 拒绝请求写 `access.denied` 审计（reason=`ip|method|rate_limit|basic_auth|share`），指标 `intrax_http_requests_total{tunnel,status_class}`、`intrax_http_rate_limited_total{tunnel}`，并在 Inspector 开启时记录事件。
- **可信代理与真实访客 IP**（`[access] trusted_proxies`，随 access 配置热更新）：仅当 TCP 对端 IP 属于 `trusted_proxies` 时，从请求 `X-Forwarded-For` 自右向左跳过可信代理取第一个非可信地址作为有效访客 IP；缺失/非法时回退对端 IP。有效访客 IP 用于 IP CIDR allow/deny、请求令牌桶、分享兑换失败限速与审计/事件、Inspector `client_ip`，并作为 `X-Forwarded-For`/`X-Real-IP` 注入上游（访客自带转发头始终剥离）。直连访客伪造的 XFF 不生效；HTTPS 透传（`tls_terminate=false`）无法读取 HTTP 头，仍按对端 IP 处理（不要在其前放置需要识别真实客户端 IP 的代理）。v0.16 起同一列表还约束可信 `X-Forwarded-Proto`/`X-Request-Id` 与 PROXY protocol（v1/v2），详见下文「独立监听绑定与反向代理前置」。

#### 临时分享链接与访客会话（v0.9，可选，默认关闭）

```toml
[share]
enabled = true                          # Settings/API 与 reload 可热更新
registry_file = "/var/lib/intrax/shares.json" # 0600 原子写；mtime 热加载
max_ttl_secs = 2592000                  # 创建链接最大有效期 1..=2592000（默认 30 天）
session_ttl_secs = 86400                # 访客会话 Cookie 上限 60..=604800
max_sessions = 10000                    # 内存活跃会话上限 100..=100000
cookie_secure = "auto"                  # auto（HTTPS 终结加 Secure）| always（TLS 卸载在前）| never（仅测试）
public_http_port = 18081                # v0.10 可选：链接中展示的公开 HTTP 端口（80 则省略）
public_https_port = 8443                # v0.10 可选：链接中展示的公开 HTTPS 端口（443 则省略）
```

- 目标隧道必须在 `[access.tunnels]` 配置 `require_share = true`；未配置 `require_share` 的隧道访问行为不变（分享链接不会生效）。`require_share` 支持根精确 host 与路径前缀隧道（`http:app.example.com`、`http:app.example.com/docs`），不支持通配符隧道（分享链接需要具体主机，配置校验拒绝）。
- CLI（服务端主机执行，服务端进程可同时运行；CLI 修改 `shares.json` 后服务端按 mtime 热加载）：
  ```bash
  intrax-server share --config server.toml create --tunnel https:app.example.com --ttl 3600 --max-uses 3 --label "客户预览" [--path-prefix /docs]
  intrax-server share --config server.toml list
  intrax-server share --config server.toml revoke <id>
  ```
  创建时 stdout 打印完整链接（仅显示一次）与 id；`list` 只展示元数据（不显示 token/哈希）。
- 链接格式：`https://app.example.com/.well-known/intrax/share/<token>`（HTTP 隧道为 `http://...`；路径前缀隧道为 `https://app.example.com/docs/.well-known/intrax/share/<token>`，保留命名空间相对隧道路径前缀执行）；配置 `public_http_port`/`public_https_port` 且非默认端口时链接为 `http://host:18081/...`；可附加 `?next=/相对路径`（仅允许站内相对路径，拒绝 `//`/scheme/`..`/控制字符/反斜杠/`#`，且必须同时位于隧道路径前缀与分享 `path_prefix` 内）。访问该路径成功兑换后返回 `302` + `Set-Cookie: intrax_share=<sid>; Path=/; HttpOnly; SameSite=Lax[; Secure]`，随后跳转 `next`（未提供时默认分享 `path_prefix`，其次隧道路径前缀，最后 `/`）；普通请求无有效会话或访问范围超出 `path_prefix`/隧道前缀返回 `401`（不销毁会话）。Inspector 对 `<tunnel-prefix>/.well-known/intrax/share/<token>` 统一脱敏为 `<tunnel-prefix>/.well-known/intrax/share/<redacted>`。
- `path_prefix`（可选，规范化如 `/docs`，不允许 `..`/query/fragment/控制字符，根 `/` 视为全路径；对路径前缀隧道必须位于隧道路径前缀内，如隧道 `/docs` 时可用 `/docs/private`，`/private` 拒绝）：把链接限定为只访问该路径前缀（边界匹配 `/docs` 或 `/docs/...`，不匹配 `/docs2`）；`next` 越出隧道前缀或分享前缀返回 400 且不消耗次数。
- Token：32 字节 CSPRNG base64url，仅创建时显示一次，`shares.json` 仅存 SHA-256；`max_uses` 仅限制兑换次数（达到上限后再次兑换 410，已发放会话仍有效直到过期/撤销）；过期/撤销/达上限/不存在分别返回 410/410/410/404；兑换失败按来源 IP 限速（60s 内 10 次失败封禁 60s，429）。
- 文件与并发：`shares.json` 0600 原子写；格式损坏时保留旧表并写 `share.registry_reload_failed` 审计/告警。`enabled`、`max_ttl_secs`、`session_ttl_secs`、`max_sessions` 可经 Settings 页、`PUT /api/v1/runtime-features` 或 reload 热更新；关闭 Share 会立即清空内存会话但保留 `shares.json`，重新开启时重新加载并校验该文件（损坏则拒绝开启）。`registry_file`、`cookie_secure`、`public_http_port`、`public_https_port` 仍为启动期字段。进程重启后内存会话清空（访客需重新打开链接，未超 max_uses 时可用同一链接再次兑换）。
- 管理 API：`GET /api/v1/shares`（返回 `{enabled, shares}`，无 token/哈希；viewer 可读）、`POST /api/v1/shares`（admin，body `{tunnel,label?,path_prefix?,ttl_secs,max_uses?}`，返回 `{share,url}`，url 仅此一次）、`POST /api/v1/shares/{id}/revoke`（admin）；viewer 写操作 403，未启用返回 501。审计 `share.create`/`share.revoke`/`share.redeem`（不记录 token）；指标 `intrax_share_enabled`、`intrax_share_redemptions_total{result}`、`intrax_share_sessions_active`。面板 **Shares** 页支持创建/复制一次性链接/列表/撤销。
- 会话 Cookie 校验绑定分享 id 与隧道键；撤销/过期/注册表重载移除后立即失效；会话只存内存，不写盘。

#### HTTP 请求观测 Inspector（v0.9，可选，默认关闭）

```toml
[inspector]
enabled = true            # Settings/API 与 reload 可热更新
max_events = 500          # 环形缓冲事件数 10..=5000
capture_headers = false   # 默认关闭；开启仅保存脱敏后的请求/响应头
strip_query = true        # 默认剥离 query string，仅记录 path
```

- Settings 页「运行时功能」卡片与 `GET/PUT /api/v1/runtime-features` 可在线开关 Inspector 并调整 `max_events`、`capture_headers`、`strip_query`。关闭会立即停止采集并清空内存事件；调低 `max_events` 会裁剪最旧事件并计入 `evicted_total`；关闭 `capture_headers` 会清除当前缓冲中已记录的请求/响应 Header。
- 仅采集 HTTP / HTTPS **终结**请求（HTTPS 透传 `tls_terminate=false` 无法解析 HTTP，不采集）；HTTP/1.x。事件字段：`id/ts/request_id/tunnel/scheme/method/host/path/query_stripped/status/status_class/decision/client_ip/latency_ms/request_bytes/response_bytes/user_agent/request_headers/response_headers/error`；`decision` 含 `allow/oidc_redirect/deny_ip/deny_method/deny_rate_limit/deny_basic_auth/deny_share/deny_oidc/deny_admission/route_not_found/bad_request/forward_error`。
- 有界内存环形缓冲，满时淘汰最旧并累加 `evicted_total`，不落盘、不进账本/审计、重启清空；默认不捕获正文、不记录 query（`strip_query=false` 时保留完整 target，注意 query 可能含敏感参数）、不捕获 Header。`capture_headers=true` 时 Header 总量上限 4 KiB/事件、值截断到 1 KiB，`Authorization`/`Proxy-Authorization`/`Cookie`/`Set-Cookie`/`X-Api-Key`/`X-Auth-Token` 及名称含 `token/secret/password/api-key` 的字段统一替换为 `[REDACTED]`。
- 启用时每个请求生成 16 hex `request_id`，覆盖/注入上游 `X-Request-Id` 并把同一值写入响应头（拒绝响应同样带）；`flow.relay` span 附带 `request_id` 属性；响应状态/Header 通过观察器解析（最多缓存 16 KiB 响应头，不改变转发字节），若 Inspector 开启则 HTTP/HTTPS 终结流走用户态 relay（跳过 splice 快路径，Linux kTLS 为 ktls_copy）。
- API：`GET /api/v1/inspector/events?limit=100&before_id=&tunnel=&method=&status=&status_class=&decision=&search=`（viewer/admin 可读；limit 1..=500，默认 100；返回 `{enabled,max_events,stored_events,evicted_total,events}`，按 id 倒序，`search` 仅匹配 host/path）；`DELETE /api/v1/inspector/events`（admin 清空并写 `inspector.clear` 审计，viewer 403，未启用 501）。
- 状态/指标：`/api/v1/system.inspector`（enabled/max_events/stored_events/evicted_total）与 System 页「请求观测 Inspector」卡片；Prometheus `intrax_http_requests_total{tunnel,status_class}`、`intrax_http_rate_limited_total{tunnel}`、`intrax_inspector_enabled`、`intrax_inspector_stored_events`、`intrax_inspector_events_evicted_total`；OTLP 同步导出 `intrax.inspector.*`/`intrax.http.*`/`intrax.share.*` 指标与 `flow.relay` `request_id` 属性。面板 **Inspector** 页支持过滤/搜索/暂停刷新/详情 Sheet（脱敏 Header、字节、耗时、request_id）与 admin 清空。
- 安全提示：Inspector 事件可能包含 URL path 与客户端 IP；生产环境请限制面板访问并仅在需要时开启。分享 token 仅出现在兑换 URL 中，Inspector 对 `/.well-known/intrax/share/`（含 `<tunnel-prefix>` 下的相对保留路径）统一记录为 `<redacted>`，OIDC 保留路径同理，不会把 token/code/state 写入事件/日志/指标。

#### 完整 HTTP/1.1 终结代理、路径/通配符路由与 Header 策略（v0.10，默认生效于终结路径）

HTTP `http_port` 与 HTTPS 终结（`https_port`，需 `tls_terminate=true` 或 ACME）由统一代理处理：

- **keep-alive 与逐请求治理**：HTTP/1.1 连接可连续发送多个请求（HTTP/1.0 需 `Connection: keep-alive`）；每个请求独立重新执行路由/IP/方法/限速/Basic/Share/OIDC/准入与 Inspector 检查。`Connection: close` 或不可复用响应（无分帧的 EOF body、Upgrade 请求）在响应后关闭连接；空闲 60 秒关闭。
- **请求/响应分帧**：支持 `Content-Length`、`Transfer-Encoding: chunked`（含 chunk extension/trailers）流式转发与 `Expect: 100-continue`（代理在放行并建流后先回 `100 Continue`、剥离上游 `Expect`）；HEAD/1xx/204/304 无 body。请求头上限 16 KiB / 100 个 Header；严格拒绝同时携带 `Content-Length` 与 `Transfer-Encoding`、冲突的多个 `Content-Length`、非法 Header/折叠行、缺失或重复 `Host`（400；不支持 HTTP 版本 505；未知 `Expect` 417；非 chunked `Transfer-Encoding` 501）。
- **上游改写**：每个上游请求独立 flow 并发送 `Connection: close`（移除 `Keep-Alive`/`Proxy-Connection`），剥离访客伪造的 `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto`/`X-Request-Id` 后注入服务端计算值（可信代理规则见访问策略 v0.9；v0.16 起可信代理的 `X-Forwarded-Proto` 决定有效外部协议，合法可信 `X-Request-Id` 直接沿用，否则 Inspector 启用时生成 `X-Request-Id`）；响应头剥离上游逐跳头，按需注入本次 `X-Request-Id` 并改写 `Connection: keep-alive|close`。`101 Switching Protocols`（WebSocket 等 Upgrade）在策略放行后转发 101 头并进入双向原始字节透传（支持 half-close），Inspector 记录状态 101。
- **路径前缀与通配符路由**（隧道 `domain` / `[[tunnels]] domain`）：
  - `app.example.com/docs`：该隧道仅匹配 `/docs` 与 `/docs/...`（段边界，不匹配 `/docs2`）；同 host 多条路径按最长前缀优先；规范化尾斜杠，路径区分大小写；非法路径/`..`/query/fragment/反斜杠/控制字符在客户端/服务端配置校验拒绝。
  - `*.example.com`：匹配任意子域（`a.example.com`、`x.y.example.com`），不匹配裸域 `example.com`；精确 host 优先于通配符，通配符按最长后缀优先；精确 host 已存在但路径不匹配时不回退通配符（404）。
  - HTTP 与 HTTPS 路由按端口/隧道类型隔离（同域名可分别配置 `http:` 与 `https:`）；同一 host（含通配符）下所有路径隧道必须具有相同 `tls_terminate`，否则注册拒绝；HTTPS 透传（`tls_terminate=false`）禁止路径前缀。旧服务端收到带 `/path` 或 `*.` 的 domain 不会匹配真实 Host（失败关闭）；协议仍为 v1.3。
  - 访问规则/分享/Inspector/指标/审计键为完整 metrics id，如 `http:app.example.com/docs`、`http:*.example.com`。
- **Header/响应策略**（`[access.tunnels]`，仅 HTTP/HTTPS 终结生效，默认空）：
  ```toml
  [access.tunnels."http:app.example.com/docs"]
  set_request_headers = { "X-Env" = "prod" }
  remove_request_headers = ["X-Internal"]
  set_response_headers = { "X-Frame-Options" = "DENY", "Strict-Transport-Security" = "max-age=31536000" }
  remove_response_headers = ["Server"]
  ```
  - 应用顺序：请求 = 剥离伪造转发/逐跳头 → remove → set → 注入转发头/`X-Request-Id`/Connection；响应 = 剥离上游逐跳头与上游 `X-Request-Id` → remove → set → 注入本次 `X-Request-Id`/Connection。同名 Header 先移除再添加。
  - 校验：Header 名为合法 token（≤128）、值仅可打印 ASCII/制表符且 ≤4096、每类最多 64 项；set 与 remove 同名校验拒绝（大小写不敏感）；禁止策略设置/移除逐跳与帧界定/转发敏感头（请求：`host`/`content-length`/`transfer-encoding`/`connection`/`keep-alive`/`proxy-connection`/`upgrade`/`te`/`trailer`/`expect`/`x-forwarded-for`/`x-real-ip`/`x-forwarded-proto`/`x-request-id`；响应：`content-length`/`transfer-encoding`/`connection`/`keep-alive`/`proxy-connection`/`upgrade`/`te`/`trailer`/`x-request-id`）。Header 策略属于 HTTP-only 策略：非 HTTP/HTTPS 键与 HTTPS 透传隧道拒绝。
- **限制与性能**：不支持 HTTP/2/gRPC 终结、上游连接复用或并发请求体流式与早期响应（`Expect` 除外）；请求体按顺序流式发送后读取响应。所有 HTTP/HTTPS 终结请求走用户态逐请求转发（不参与 splice 快路径），启用配额/限速对 egress 仍生效；Inspector 逐请求记录状态、字节、延迟与脱敏 Header。
- **错误**：入站非法请求 400/417/501/505 并关闭；建流/响应头解析/写上游失败返回 502 并关闭；响应已开始后出错直接关闭连接并在 Inspector 记录 error。

#### 访客 OIDC/SSO 认证（v0.10，可选，默认关闭）

```toml
[oidc]
enabled = true                                # 需重启
issuer_url = "https://idp.example.com"        # Discovery: <issuer>/.well-known/openid-configuration
client_id = "intrax"
client_secret_env = "INTRAX_OIDC_CLIENT_SECRET" # 可选：环境变量名保存 client secret（Basic 客户端认证）
scopes = ["openid", "email", "profile"]       # 必须包含 openid
allowed_emails = ["alice@example.com"]        # 可选：精确邮箱（大小写不敏感）
allowed_domains = ["example.com"]             # 可选：邮箱域名
allowed_groups = ["devs"]                     # 可选：组（groups_claim，默认 groups）
groups_claim = "groups"                       # 支持点路径如 "realm.groups"
session_ttl_secs = 28800                      # 60..=604800
max_sessions = 10000                          # 100..=100000
cookie_secure = "auto"                        # auto | always | never

[access.tunnels."https:app.example.com"]
require_oidc = true                           # 需 oidc.enabled=true；支持根/路径前缀/通配符隧道
```

- 登录流程（保留命名空间 `<tunnel-prefix>/.well-known/intrax/oidc/`，仅对 `require_oidc=true` 隧道拦截；根隧道前缀为空即 `/.well-known/intrax/oidc/`；Inspector 中路径脱敏为 `<tunnel-prefix>/.well-known/intrax/oidc/<redacted>`，永不记录 code/state/token）：
  1. 未认证的普通请求（无有效 `intrax_oidc` Cookie）→ `302` 跳转 `<tunnel-prefix>/.well-known/intrax/oidc/login?next=<原相对路径+query>`（`Cache-Control: no-store`；`next` 仅允许站内相对路径，拒绝 `//`/scheme/`..`/控制字符/`#`，且必须位于隧道路径前缀内；未提供时默认跳转隧道前缀或 `/`）。
  2. `GET <tunnel-prefix>/.well-known/intrax/oidc/login`：懒加载并缓存 Discovery（1 小时），生成一次性随机 `state`/`nonce`/PKCE `verifier`（S256），302 跳转 IdP `authorization_endpoint`（`response_type=code`、`client_id`、`redirect_uri={scheme}://{Host}<tunnel-prefix>/.well-known/intrax/oidc/callback`、`scope`、`state`、`nonce`、`code_challenge`/`code_challenge_method=S256`）。pending state 仅内存、TTL 300 秒、容量 4096、一次性使用。
  3. `GET <tunnel-prefix>/.well-known/intrax/oidc/callback?code=&state=`：校验 state/nonce 与回调所属隧道；向 `token_endpoint` 以 `application/x-www-form-urlencoded` + PKCE `code_verifier` 交换（配置 `client_secret_env` 时使用 HTTP Basic `client_id:secret`；`client_secret_env` 必须在服务端进程环境变量中存在）；校验 `id_token` JWT 签名（JWKS 缓存 1 小时，未知 kid 强制刷新一次）与 claims：`iss`（去尾斜杠等于配置）、`aud` 包含 `client_id`、`exp` 未过期（60s 时钟偏差）、`nbf` 未到未来、`nonce` 等于本次、`sub` 非空；算法白名单 `RS256/RS384/RS512/ES256/ES384/EdDSA`（拒绝 `none`/`HS*`）。
  4. 白名单：`allowed_emails`/`allowed_domains`/`allowed_groups` 各自非空时均须匹配（多白名单之间为 AND；同列表内任一匹配）；`email` 缺失时邮箱/域名白名单判定失败。组来自 `groups_claim`（字符串或字符串数组，支持点路径）。
  5. 成功创建随机 256-bit 内存会话（上限 `max_sessions`，过期清理；满返回 503），`302` 跳回 `next` 并 `Set-Cookie: intrax_oidc=<sid>; Path=/; HttpOnly; SameSite=Lax; Max-Age=<ttl>[; Secure]`（`cookie_secure` 同分享策略）。已认证请求向上游注入可信身份头 `X-Intrax-Oidc-Subject`、`X-Intrax-Oidc-Email`（有邮箱时）、`X-Intrax-Oidc-Groups`（逗号连接，有组时）：访客传入的同名/任意 `X-Intrax-Oidc-*` 头始终剥离，Header 策略禁止设置或移除这些头；仅注入可打印 ASCII 且非空值（非法/非 ASCII 值对应头跳过，不产生非法 Header）。
  6. 失败返回通用状态（400 state/code/参数错误；401 token 无效/验签失败；403 白名单拒绝；429 失败限速；502 IdP Discovery/JWKS/Token 失败；503 容量满）；不向访客回显 IdP/令牌细节。回调按来源 IP 限速：60 秒内 20 次失败封禁 60 秒。
- `GET <tunnel-prefix>/.well-known/intrax/oidc/logout`：删除当前 Cookie 对应会话并下发 `intrax_oidc=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax[; Secure]`，返回 200。
- 检查顺序：Share 在 OIDC 之前；同时配置 `require_share` 与 `require_oidc` 时两个会话都必须具备，但 `<tunnel-prefix>/.well-known/intrax/share/*` 与 `<tunnel-prefix>/.well-known/intrax/oidc/*` 彼此豁免（先兑换分享链接、再完成 OIDC 登录）；`require_oidc` 支持根精确、路径前缀与通配符 host 隧道（回调按请求 Host 与隧道路径前缀生成）；HTTPS 透传不支持 OIDC。
- 面板/API/观测：`/api/v1/system.oidc` 返回 `{enabled,issuer_url,client_id,client_secret_configured,scopes,allowed_emails,allowed_domains,allowed_groups,groups_claim,active_sessions,max_sessions,session_ttl_secs,cookie_secure}`（不返回 secret）；System 页「访客 OIDC/SSO」卡片；Prometheus `intrax_oidc_enabled`、`intrax_oidc_sessions_active`、`intrax_oidc_logins_total{result="ok|denied|error|rate_limited"}` 并同步 OTLP `intrax.oidc.*`；审计 `oidc.login`（ok/denied，detail 含 client_ip/email/sub 或 reason，不含 token/code/secret）、`oidc.logout`、`oidc.metadata_error`（Discovery/JWKS/Token 拉取失败，同时触发告警）。会话仅存内存，重启后需重新登录；不请求 refresh token，会话有效期仅由 `session_ttl_secs` 控制（不随 ID Token exp 自动失效）；仅支持单 IdP；不实现 RP-initiated end_session 跳转。
- 部署提示：在 IdP 为每个访问主机/路径登记回调地址 `<scheme>://<tunnel-host><tunnel-prefix>/.well-known/intrax/oidc/callback`（路径前缀隧道含前缀，如 `https://app.example.com/docs/.well-known/intrax/oidc/callback`；通配符隧道需登记通配符/对应子域回调）；`issuer_url` 使用 HTTPS（`http://` 仅允许 loopback 用于本地测试）；`client_secret_env` 仅存环境变量名，避免把密钥写入配置文件/仓库；公共 PKCE 客户端可不配 secret。

#### HTTP/2/gRPC 终结（v0.11）

```toml
[http2]
enabled = true                      # HTTPS ALPN 同时提供 h2 与 http/1.1；false 时仅 http/1.1（需重启）
enable_h2c = false                  # HTTP 端口明文 h2c prior knowledge（默认关闭）
max_concurrent_streams = 128        # 1..=1024
max_header_list_size = 32768        # 4096..=131072
upstream_handshake_timeout_secs = 5 # 1..=30
```

- HTTPS 终结（`https_port`、`tls_terminate=true` 或 ACME）默认协商 ALPN `h2`/`http/1.1`；`enable_h2c=true` 时 `http_port` 同端口识别 `PRI * HTTP/2.0` 前言（默认关闭）。h2 请求逐流复用路由/IP/方法/限速/Basic/Share/OIDC/准入/Header 策略/Inspector/流量指标；Host 由 `:authority` 生成，剥离连接相关头与伪造 `X-Forwarded-*`/`X-Request-Id`/`X-Intrax-Oidc-*`，注入可信值与 `X-Request-Id`。
- 默认（`upstream_http2=false`）将 h2 请求翻译为 HTTP/1.1 上游（无 Content-Length 的 body 使用 chunked；响应 chunked/trailers 映射回 h2）；`content-type: application/grpc*` 且未开启 `upstream_http2` 返回 502。
- 按隧道开启 h2c 上游（gRPC/双向流/trailers）：

```toml
[access.tunnels."http:grpc.example.com"]
upstream_http2 = true   # 需 [http2] enabled=true；上游本地服务需支持 h2c prior knowledge
```

- 上游 TLS（v0.12，仅 HTTP/HTTPS 隧道；服务端经隧道 flow 与本地服务做 TLS 握手，客户端仍只转发字节，协议不变）：

```toml
[access.tunnels."https:api.example.com"]
upstream_scheme = "https"       # http（默认）| https
upstream_sni = "api.internal"   # 可选；缺省取隧道 domain（通配符隧道取访客 Host）
upstream_ca_cert_path = "/etc/intrax/upstream-ca.pem" # 可选；自签/私有 CA（PEM），缺省使用内置根证书；无跳过校验
```

  ALPN 随 `upstream_http2`：`true` 仅 `h2`，`false` 仅 `http/1.1`；`upstream_http2=true` 但对端未协商到 `h2` 返回 502 并计入 `intrax_http_upstream_alpn_mismatch_total{tunnel}`（不静默降级）。`config validate --check-files` 校验 `upstream_ca_cert_path` 可解析。

- 上游连接复用池（v0.12 M4.2，默认关闭）：在目标隧道上配置 `[access.tunnels."https:api.example.com"] upstream_pool = "on"` 后，同一 `(隧道键, 成员 owner, 上游地址, 协议)` 复用服务端经隧道 flow 建立的上游连接，减少每请求新建 flow 与上游握手的额外 RTT：
  - h2 上游（`upstream_http2=true`）：单连接多路复用，多个访客请求只开新流；每连接并发流上限取 `[upstream_pool] max_streams_per_conn` 与上游 SETTINGS 较小值。
  - HTTP/1.1 上游：请求头改为 `Connection: keep-alive`，连接独占借出；仅响应完整、上游未要求关闭且无额外缓冲字节时归还，否则淘汰。达到 `max_conns_per_tunnel` 且无空闲连接时最多等待 `drain_timeout_secs`，超时后打开一条不归还的溢出连接。
  - 池化连接本身占用该客户端的一个 flow 名额（经同一 `open_http_flow` 配额/计量路径），隧道级字节计量不变；每请求字节数仍由 HTTP 层记录给 Inspector。连接级错误（GOAWAY/IO/握手失败）立即淘汰且只计一次成员被动失败；仅方法幂等（GET/HEAD/OPTIONS/TRACE）且尚未写入请求字节的复用过连接失败会在新连接重试一次。101/Upgrade 连接离开池转为独占。成员移除、隧道注销、会话断开与访问规则热更新会排空对应连接（h2 先停止新流，在途请求最多等待 `drain_timeout_secs`）。
  - 观测：Inspector 事件 `upstream_reused`；Prometheus `intrax_http_upstream_pool_connections{tunnel,state="idle|active"}`、`intrax_http_upstream_reuse_total{tunnel,reused="true|false"}`。

```toml
[upstream_pool]
max_idle_per_tunnel = 8      # 1..=64：每隧道空闲连接上限
max_conns_per_tunnel = 64    # 1..=1024：每隧道 pooled 连接上限（含在用）
max_streams_per_conn = 100   # 1..=1000：每 h2 pooled 连接并发流上限（与上游 SETTINGS 取小）
idle_timeout_secs = 60       # 1..=3600
max_lifetime_secs = 600      # 1..=86400
drain_timeout_secs = 5       # 0..=60
```

- 已知限制：不支持 HTTP/3；HTTP/1.1 访客普通请求访问 `upstream_http2=true` 隧道仍走 HTTP/1.1 上游（WebSocket Upgrade 例外，见下）。

#### HTTP/3 终结（v0.13，默认关闭）

`[http3]` 在 HTTPS 终结端口上同时提供 QUIC/UDP 的 HTTP/3（TLS 1.3 only、ALPN `h3`、无客户端证书、无 0-RTT）。默认 `enabled=false`；启用时要求已配置 `https_port` 且 `http3.port == https_port`（同一数字端口的 TCP 与 UDP）。

```toml
https_port = 8443
https_cert_path = "/etc/intrax/certs/server.crt"
https_key_path = "/etc/intrax/certs/server.key"

[http3]
enabled = true
port = 8443
max_concurrent_streams = 128   # 1..=1024，每 QUIC 连接并发请求流上限
max_connections = 1024         # 1..=65535，每进程活跃 QUIC 连接上限（超额 refuse）
idle_timeout_secs = 30         # 5..=300
advertise_alt_svc = true       # 监听成功时对 HTTPS h1/h2 响应广告 Alt-Svc
```

- 证书复用 HTTPS 有效终结证书（启用 `[acme]` 时为 ACME `cert.pem`/`key.pem`）；启动时证书加载或 UDP 绑定失败会直接启动失败并输出原因（不静默退回）。ACME 续期/面板 reload/SIGHUP 通过 `Endpoint::set_server_config` 热轮换：新连接使用新证书，旧连接继续使用旧配置；新证书无效时保留旧配置并记录错误。
- 请求头大小上限复用 `[http2] max_header_list_size`（同时约束 HTTP/2 与 HTTP/3），单请求最多 100 个头；`CONNECT` 返回 405，Extended CONNECT（`:protocol=websocket`/`connect-udp` 等）返回 501；h3 仅支持普通 HTTP 方法，经统一路由/访问策略/Share/OIDC/Header 策略/Inspector/上游 h1 或 h2（含 TLS 与连接池）转发，支持流式请求/响应与 trailers；gRPC 需 `[access.tunnels."https:..."] upstream_http2=true`（与 h2 相同）。
- 不支持：h3 上游、h3 WebSocket（RFC 9220）、h3/QUIC CONNECT 隧道、0-RTT、WebTransport/QUIC datagram（请求被拒绝或忽略，不提供对应能力）。WebSocket/CONNECT 仍使用 HTTP/1.1 或 HTTP/2。
- `advertise_alt_svc=true` 且监听成功时，HTTPS h1/h2 响应（含策略拒绝、Share/OIDC 重定向等由 HTTPS 终结层生成的响应）追加 `Alt-Svc: h3=":<port>"; ma=86400`；不覆盖上游或 `set_response_headers` 已有 `Alt-Svc`；若规则 `remove_response_headers` 包含 `alt-svc`（大小写不敏感）则不注入；plain HTTP/h2c 与 h3 自身响应不追加。
- 关闭 `[http3]` 或 `advertise_alt_svc=false` 时响应逐字节保持 v0.12 行为。`[http3]` 其他字段变更需重启（reload warnings 提示）。
- 验证：`curl --http3-only -v https://localhost:8443/`（curl 需支持 HTTP/3；证书与域名匹配）、`curl --http3-only --resolve localhost:8443:127.0.0.1 --cacert ca.crt https://localhost:8443/`；防火墙需放行 `https_port/UDP`，可按需调大 `sysctl net.core.rmem_max/wmem_max`（QUIC 大窗口推荐 16–32 MiB；不是强制项）。浏览器在 HTTPS 响应收到 `Alt-Svc` 后会尝试 h3，失败自动回退 h2/h1。
- 负载/基准：`intrax-bench target --proto h3 --cert server.crt --key server.key --port P --body-size N` 与 `intrax-bench load --workload h3 --host 127.0.0.1 --port P --sni localhost --ca ca.crt --streams-per-conn 8 --body-size N`；经 intrax 服务端测量可用 `python3 scripts/bench-run.py --bin-dir target/release --workload h3 --seconds 15 --warmup 5 --streams-per-conn 8 --body-size 1048576`（自动启用 `[http3]`；仅短基准参考，不恢复 v0.12 M1 长测/默认值决策）。
- 指标：Prometheus `intrax_http3_enabled`、`intrax_http3_connections_active`、`intrax_http3_connections_total{result="accepted|closed|rejected|handshake_failed"}`、`intrax_http3_streams_active`（HTTP 请求计数继续复用 `intrax_http_requests_total`）；OTLP `intrax.http3.*`；`/api/v1/system.http3` 与 System 页「HTTP/3」卡片展示状态与计数；Inspector 记录 `protocol="h3"`。

#### h2 WebSocket（RFC 8441，v0.12 M4.3）

```toml
[http2]
enable_connect_protocol = true      # 广告 SETTINGS_ENABLE_CONNECT_PROTOCOL（默认 false）
websocket_idle_timeout_secs = 3600   # 10..=86400：升级后的流空闲超时
```

- 入口：h2 流 `:method = CONNECT` 且 `:protocol = websocket`；其他 `:protocol` 返回 501；未开启 `enable_connect_protocol` 返回 405。握手按 GET 评估路径/访问策略（`allow_methods` 按 GET 比对），必须包含合法 `:authority`、`:path`、`sec-websocket-key`（base64 16 字节）与 `sec-websocket-version: 13`，禁止 `content-length` 与连接相关头；`sec-websocket-protocol`/`sec-websocket-extensions` 透传上游。
- 转换矩阵：
  - 访客 h2 → HTTP/1.1 上游：合成 `Upgrade: websocket` 请求并转发访客 `Sec-WebSocket-Key`；上游返回 101 后向访客返回 `:status=200` 与上游选定的 `sec-websocket-protocol`/`sec-websocket-extensions`。RFC 8441 不处理 `Sec-WebSocket-Key`/`Sec-WebSocket-Accept`，因此 h2 的 200 响应不包含 `Sec-WebSocket-Accept`。
  - 访客 h2 → h2 上游（`upstream_http2=true`）：上游必须广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`，否则返回 502 并给出明确原因（prior-knowledge h2c 上游无法降级到 HTTP/1.1）。
  - 访客 HTTP/1.1 → h2 上游（`upstream_http2=true`）：把 `Upgrade: websocket` 翻译为 Extended CONNECT；成功后向访客返回 `101 Switching Protocols`，`Sec-WebSocket-Accept` 按访客 key 计算并透传上游选定子协议/扩展。
- 升级后双向字节流（h2 DATA / 原始字节）；WebSocket 连接不进入上游连接池；空闲超时后关闭；RST_STREAM/断开时释放上游流与 flow。指标 `intrax_websocket_streams_active`、`intrax_websocket_streams_total{tunnel,visitor,h2_upstream,result}`；Inspector 记录 `method=CONNECT`（h2）、`protocol=h2|h2c`、`upgrade=websocket`。

#### CONNECT 隧道（固定目标，v0.12 M4.4）

```toml
[http2]
enable_connect_tunnel = true        # 默认 false；未开启时 CONNECT 返回 405

[access.tunnels."tcp:2222"]
connect_hosts = ["ssh.example.com", "*.svc.example.com"] # 精确或 *. 通配（小写）；空表示拒绝
```

- 语义：无 `:protocol` 的 CONNECT，`:authority = host[:port]`（缺省 443）映射到已注册的 `tcp:<port>` 隧道；`host` 必须命中该隧道访问规则的 `connect_hosts`（精确或 `*.` 通配，通配不匹配裸域）。不是正向代理：只进入已注册隧道客户端的本地服务，服务端不解析/拨号任意地址。
- 访问控制：按该隧道 `TunnelAccessRule` 评估 CIDR（允许/拒绝）、每访客限速（429 + `Retry-After`）与 Basic Auth（校验 `Proxy-Authorization` 或 `Authorization`，401 + `Proxy-Authenticate`）；配置了 `require_share`/`require_oidc` 时拒绝 403。错误码：400 非法 authority、401 认证、403 策略/host、404 无匹配隧道、405 未开启、429 限速、503 无健康成员、502 其他上游错误。
- 响应：h2 返回 `:status=200`；HTTP/1.1 返回 `HTTP/1.1 200 Connection Established` 后独占连接。半关闭映射为各方向一次写侧关闭/END_STREAM；同一 h2 连接可并发多个 CONNECT 流。按 TCP 隧道 flow 计量（占用客户端 flow 配额、账本/限流口径一致）；成功写审计 `connect.open`（tunnel/authority/host/port/visitor_ip）。


- v0.12 LB 观测与探测补强：`[lb] health_success_threshold`（默认 1，1..=10，连续成功达标才恢复）；`[lb.tunnels."<key>"]` 可配 `health_http_version`（`auto`/`http1`/`h2`）、`health_scheme`（`http`/`https`，复用访问规则 `upstream_ca_cert_path`/`upstream_sni`）、`health_host`、`health_method`（`GET`/`HEAD`）、`health_grpc_service`（gRPC Health/Check，需 h2，期望 `grpc-status: 0`）。OTLP 增加 `intrax.lb.*` 指标（members/members_healthy/health_checks_total/selections_total/health_transitions_total），Prometheus 增加 `intrax_lb_health_transitions_total`、`intrax_lb_probe_duration_seconds` 直方图；成员视图含 `last_probe_latency_ms`。`[alerts] lb_transitions`（默认 true）与 `lb_min_interval_secs`（默认 60）控制 `lb.member_unhealthy`/`lb.member_recovered`/`lb.no_healthy_member` 告警；`GET /api/v1/lb/events?limit=` 返回最近 200 条健康转换事件。

#### 隧道分组与健康检查（v0.11，协议 v1.4）

```toml
[lb]
strategy = "round_robin"          # round_robin | least_connections
max_members = 16                  # 1..=64，每隧道键成员上限
failure_threshold = 3             # 连续失败阈值 1..=20
cooldown_secs = 30                # 不健康冷却 1..=600，之后 half-open 单试探
health_interval_secs = 0          # 0=关闭主动探测；>0 周期探测 1..=3600
health_timeout_secs = 2           # 单次探测超时 1..=30
[lb.tunnels."http:app.example.com"]
health_path = "/healthz"          # HTTP/HTTPS 主动探测（仅 http/https，需 / 开头）
health_expected_status_min = 200
health_expected_status_max = 299
```

- 客户端在 `[[tunnels]]` 增加 `group = "web"`；多个客户端以相同隧道键（同域名/端口）与同组名注册即加入同一组（同组 `tls_terminate` 必须一致；UDP 不支持分组；TCP 分组必须显式 `public_port`）。未配置 `group` 的隧道保持原有单成员冲突语义。
- 协议 v1.4 新增能力位 `EXT_TUNNEL_GROUP`；带 `group` 的隧道在协商版本 <1.4 或服务端不支持时拒绝（`ERR_TUNNEL_GROUP=15`），非分组隧道仍兼容 v1.3。
- 选中成员后按该成员客户端配额检查并归属流量/流计数/Inspector；全不健康 HTTP/2 返回 503（Retry-After: 1）、HTTP/1 返回 503、TCP 关闭连接。被动失败来源含建流错误、流等待超时、上游连接/响应头失败、h2c 握手失败、relay 错误（正常 4xx/5xx 与访客策略拒绝不计）。
- `health_interval_secs>0` 时后台主动探测：TCP 建流探测（v0.11.3 起客户端在本地拨号成功后才打开数据流，后端拒绝连接或不可达均判失败；v0.11.2 及更早客户端先开流后拨号，探测可能把不可达后端判为健康）、HTTP/HTTPS `health_path` 探测（GET HTTP/1.1，校验状态区间，不读取正文；本地服务仅支持 h2c 时请用 TCP 建流/仅被动），探测 flow 绕过策略/配额/限速/账本/Inspector/连接指标。状态转换写审计 `lb.member_unhealthy`/`lb.member_recovered`；成员加入/离开写 `lb.member_join`/`lb.member_leave`；指标 `intrax_lb_members{key}`、`intrax_lb_members_healthy{key}`、`intrax_lb_health_checks_total{key,result}`、`intrax_lb_selections_total{key,member_result}`。
- 面板 `/api/v1/tunnels` 返回 `group`/`member_count`/`healthy_members`/`members`（含 owner/client_id/active_flows/health）；Tunnels 页显示 group 徽标与健康摘要，点击成员摘要打开 Sheet 查看健康/最近错误/活跃流。

#### ACME DNS-01 与通配符证书（v0.11/v0.12）

```toml
[acme]
enabled = true
domains = ["example.com", "*.example.com"]   # 通配符仅 dns-01；根域与通配符需分别列出
email = "ops@example.com"
https_port = 8443                            # 仍需要（或服务端顶层 https_port）
challenge = "dns-01"                         # http-01（默认）| dns-01
dns_provider = "cloudflare"                  # hook（默认）| cloudflare | alidns | dnspod
# dns_hook = "/usr/local/libexec/intrax-acme-dns-hook" # provider=hook 时 dns-01 必填：可执行绝对路径
dns_timeout_secs = 30                        # 1..=300：内置 provider 单次 API 超时
dns_propagation_secs = 15                    # 0..=600：present 后等待传播
dns_hook_timeout_secs = 30                   # 1..=120：单次 hook 超时
[acme.dns]                                   # 可选（仅内置 provider）：托管区，缺省按域名逐级推断
zone = "example.com"
```

- dns-01 不需要 `http_port`；每个待验证授权计算 TXT 值 `base64url(SHA256(key_authorization))`，按 `dns_provider` 对 `_acme-challenge.<domain>`（通配符 `*.example.com` 去掉 `*.` 前缀）执行 present/cleanup：
  - `hook`（默认，v0.11）：调用 `dns_hook present|cleanup <dns_name> <txt_value>`，环境变量提供 `INTRAX_ACME_ACTION`/`INTRAX_ACME_DOMAIN`/`INTRAX_ACME_TOKEN`/`INTRAX_ACME_TXT_VALUE`/`INTRAX_ACME_DNS_NAME`；不使用 shell，单次 `dns_hook_timeout_secs` 超时 kill。
  - `cloudflare`（v0.12）：Cloudflare API v4（`INTRAX_CF_API_TOKEN`，Zone:Read + DNS:Edit 权限），按 `[acme.dns] zone` 或域名后缀推断 zone。
  - `alidns`（v0.12）：阿里云 DNSPod/Alidns RPC（`INTRAX_ALICLOUD_ACCESS_KEY_ID`/`INTRAX_ALICLOUD_ACCESS_KEY_SECRET`，HMAC-SHA1 签名，`AddDomainRecord`/`DeleteDomainRecord`）。
  - `dnspod`（v0.12）：腾讯云 DNSPod API（`INTRAX_TENCENTCLOUD_SECRET_ID`/`INTRAX_TENCENTCLOUD_SECRET_KEY`，TC3-HMAC-SHA256 签名，`CreateRecord`/`DeleteRecord`）。
  - 内置 provider 仅支持 `challenge="dns-01"`，不读取 `dns_hook`；凭据只从环境变量读取（不写入配置/日志/审计），缺变量时启动/检查失败并列出变量名。API 请求走统一出站客户端（超时 `dns_timeout_secs` 1..=300、有限重试含 `Retry-After`）；所有已创建记录在成功/失败/超时后都会尽力 cleanup（失败记录告警 `acme.dns_cleanup_failed`）。
- 所有 provider 在 present 成功后等待 `dns_propagation_secs` 再触发验证；hook 非零退出/超时/不可执行、内置 provider 鉴权/API 错误/超时在签发前/失败审计中明确报告，不影响现有证书；续期/热替换/账本/指标沿用 v0.8。
- 观测：`/api/v1/system.acme` 新增 `challenge`/`dns_hook_configured`/`dns_provider`；Prometheus `intrax_acme_dns_operations_total{provider,result}`；审计 `acme.dns_present`/`acme.dns_cleanup`（记录 provider/domain/dns_name/结果，不含凭据与 TXT 值）。`--check-files` 对内置 provider 在缺少环境变量时输出警告。

##### ACME DNS-01 RFC 2136 provider（v0.13）

```toml
[acme]
enabled = true
domains = ["example.com", "*.example.com"]
email = "ops@example.com"
challenge = "dns-01"
dns_provider = "rfc2136"
dns_timeout_secs = 30

[acme.dns]
zone = "example.com"              # rfc2136 必填，不做逐级推断

[acme.dns.rfc2136]
server = "dns.internal:53"        # host[:port]，缺省端口 53；仅 UDP
tsig_key_name = "acme-key"
tsig_algorithm = "hmac-sha256"    # hmac-sha1 | hmac-sha256（默认）| hmac-sha512
tsig_secret_env = "INTRAX_ACME_RFC2136_SECRET" # env 值为 base64 密钥，不写入配置/日志
ttl = 60                          # 1..=86400
```

- present 发送精确删除同名同值 TXT + 新增 TXT；cleanup 按精确 TXT 值删除；均带 RFC 8945 TSIG 请求签名并校验响应 TSIG MAC/时间窗口（fudge 300s）与 RCODE（仅 `NOERROR` 成功）。
- 仅 UDP；响应 TC（截断）按错误提示且**不回落 TCP**。UDP 超时/网络错误最多重试 3 次（指数退避，总时长受 `dns_timeout_secs` 约束）；DNS RCODE/TSIG 校验失败为永久错误不重试。
- 缺少 `tsig_secret_env` 指定环境变量时，签发前报清晰错误（仅变量名），`config validate --check-files` 输出 warning；`[acme.dns.rfc2136]` 仅在 `dns_provider="rfc2136"` 时允许。v0.13.1 起 UPDATE 记录名必须位于配置的 `[acme.dns] zone` 之下，越界记录在发网络包前明确报错；请求 ID 使用系统随机数。
- 状态/Prometheus/审计沿用：`/api/v1/system.acme` 的 `dns_provider`、`intrax_acme_dns_operations_total{provider="rfc2136",result}`、`acme.dns_present`/`acme.dns_cleanup`。真实 BIND/Windows DNS 服务器验收本次未执行，仅通过本地 mock UDP RFC 2136/TSIG 服务器验证。

#### Inspector 实时流、服务端导出与 Trace Context（v0.11）

- `GET /api/v1/inspector/stream`：SSE 实时流（viewer 可读；未启用 501；并发上限 32 超限 503）。支持与 events 相同过滤参数、`Last-Event-ID` 头或 `last_event_id` query 断线续传；仅推送已完成事件（`id: <id>\nevent: request\ndata: <json>\n\n`），15 秒发送 `: keepalive`，慢客户端 lagged 发送 `event: resync`。前端 Inspector 页「实时流」开关使用 `fetch` + `ReadableStream`（Authorization 头）解析 SSE，`resync` 自动重新拉取列表。
- `GET /api/v1/inspector/export?format=csv|jsonl`：导出有界缓冲中匹配的事件（过滤参数同 events；`limit` 1..=5000 默认 1000，按 id 升序；CSV 列包含 UI 导出列 + `protocol`/`trace_id`/`error`；`Content-Disposition` 附件文件名 `intrax-inspector-<ts>.<ext>`），不返回正文。
- `[telemetry] trace_context = "off" | "propagate" | "generate"`（默认 off）：
  - `off`：不解析/不注入 traceparent/tracestate。
  - `propagate`：仅当访客 `traceparent` 合法（`00-<32 hex trace-id>-<16 hex parent-id>-<2 hex flags>`，小写、非全零）时生成新 child span-id 并注入上游 `traceparent: 00-<trace-id>-<child>-<flags>`；`tracestate` 仅透传合法可打印 ASCII ≤512 字节；缺失/非法/重复则剥离访客 trace 头且不注入。
  - `generate`：有合法父上下文按 propagate 处理，否则生成新 trace-id/span-id 并设 sampled(`01`) 注入，同时剥离访客非法 trace 头。
  - HTTP/1.1 与 h2 统一生效；Inspector 事件记录 `trace_id` 并支持过滤；`flow.relay` OTel span 使用该 trace-id。

#### 配置校验 CLI（v0.11）

```bash
intrax-server config validate --config server.toml [--check-files]
intrax-client config validate --config client.toml [--check-files]
```

- 严格解析 + `ServerConfig/ClientConfig::validate`，成功输出 `ok`，失败输出原因并以非 0 退出；不启动监听、不联网、不写配置、不输出 token/secret。
- `--check-files` 检查证书/私钥/CA 可读与可解析、过期/临期警告、私钥权限非 0600 警告；`[acme]` 启用时检查 `storage_dir` 与（dns-01）`dns_hook` 可执行性（内置 dns_provider 检查所需环境变量是否设置）；不创建文件或目录。

#### 独立监听绑定与反向代理前置（v0.16）

```toml
# 顶层服务端配置（均可选；缺省保持旧行为）
# control_bind = "0.0.0.0"   # 缺省 = bind
# http_bind = "127.0.0.1"    # 缺省 = bind；含 ACME HTTP-01 启动临时监听
# https_bind = "127.0.0.1"   # 缺省 = bind；同时约束 [http3] UDP 监听
# tunnel_bind = "127.0.0.1"  # 缺省 0.0.0.0；TCP/UDP 隧道 public_port

[access]
trusted_proxies = ["127.0.0.1/32", "::1/128"]
proxy_protocol = false       # true：TCP 隧道默认要求可信代理发送 PROXY protocol（v1/v2）

# v0.16：按 TCP 隧道覆盖全局 proxy_protocol（None 继承全局）
# [access.tunnels."tcp:16443"]
# proxy_protocol = true
```

- **独立监听地址**：`control_bind`/`http_bind`/`https_bind`/`tunnel_bind` 仅影响服务端监听，修改需重启（reload warnings 提示）；`[enrollment].bind` 与 `dashboard_bind` 保持独立。`tunnel_bind` 缺省仍为 `0.0.0.0` 以兼容既有配置。`http_bind` 也作用于 ACME HTTP-01 启动临时监听；启用 HTTP-01 时需保证对应地址可达，或改用 DNS-01/外部 nginx 证书。
- **可信 `X-Forwarded-Proto`**：仅当直连对端属于 `trusted_proxies` 时读取，取最右侧逗号分隔 token（仅接受 `http`/`https`，大小写不敏感）；否则回退监听器协议。有效协议用于上游 `X-Forwarded-Proto`、Inspector/审计 `scheme`、OIDC 登录回调 `redirect_uri` 与 Secure Cookie 自动判断；**路由仍按监听器协议**（`http_port` 匹配 `http:*`，`https_port` 匹配 `https:*`）。明文监听器上的可信 `X-Forwarded-Proto: https` 不会注入 `Alt-Svc`。非可信来源的 XFP 始终忽略并在转发前剥离。
- **可信 `X-Request-Id`**：仅可信代理传入且值为 1..=128 个 `[A-Za-z0-9._:-]` 字符时沿用，用于上游/响应 `X-Request-Id`、Inspector 与审计关联（即使 Inspector 禁用也会透传）；否则保持旧行为。非可信来源伪造值会被剥离。
- **PROXY protocol v1/v2（TCP 隧道）**：`[access] proxy_protocol = true` 时校验 `trusted_proxies` 非空；所有 TCP 隧道默认要求连接来自可信代理，并在 5 秒内携带合法 PROXY 头，提取的源 IP 用于 `[access.tunnels] allow_cidrs/deny_cidrs`、访问拒绝审计与指标。非可信来源、缺失/损坏头会以 `access.denied` reason=`proxy_protocol` 拒绝并计数。UDP 隧道不支持。支持：
  - **v1 文本头**（nginx 开源版 `stream` 的 `proxy_protocol on` 默认发送）：`PROXY TCP4|TCP6 <src> <dst> <sport> <dport>\r\n` 或 `PROXY UNKNOWN\r\n`，单行上限 108 字节；
  - **v2 二进制头**：PROXY IPv4/IPv6 TCP 与 LOCAL，TLV 跳过，单头长度上限 1024 字节。
  - v0.16.1 修复 v0.16.0 只接受 v2 与 nginx 默认 v1 不兼容的问题；`[access.tunnels."tcp:<port>"]` 可用 `proxy_protocol = true|false` 覆盖全局值（仅 tcp 规则允许；任一全局/隧道规则为 `true` 都要求 `trusted_proxies` 非空）：全局开启时可用 `false` 为直连 TCP 隧道豁免；全局关闭时可为单个代理隧道显式开启 `true`。
- **安全边界**：`trusted_proxies` 是唯一信任来源；不要将公网来源加入该列表。反向代理转发 `X-Forwarded-For` 时应覆盖客户端自带值（如 nginx `proxy_set_header X-Forwarded-For $remote_addr`），否则仅能依赖 intrax 的右向左解析规则。

nginx 前置示例（HTTP Web 入口 + K8s API stream）：

```nginx
# nginx: 443 终结公网 TLS 后回源到 intrax http_port
location / {
    proxy_pass http://127.0.0.1:18080;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Request-Id $request_id;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
}
# nginx stream: TCP 隧道（K8s API / 数据库）发送 PROXY v1（nginx proxy_protocol on 默认）
stream {
    server {
        listen 6443;
        proxy_pass 127.0.0.1:16443;
        proxy_protocol on;
    }
}
```

对应服务端 `http_port = 18080`，客户端 HTTP 隧道保持 `type = "http"`（`http_port` 按监听器协议匹配 `http:*`）；intrax 会把上游看到的 `X-Forwarded-Proto` 设为 `https`。nginx 侧 `X-Forwarded-For`/`X-Request-Id` 仅作为可信代理头生效，需把 nginx 回环或内网地址加入 `trusted_proxies`。若 nginx `stream` 配置了 `proxy_protocol on`，服务端对应启用 `[access] proxy_protocol = true`（或仅对相应 TCP 隧道规则设置 `proxy_protocol = true`）。可直接参考 [packaging/nginx/README.md](../packaging/nginx/README.md) 与 `packaging/nginx/intrax-{http,stream}.conf.example`。

#### 数据面多路复用（v0.7，可选，默认关闭）

TCP 传输下可在两端同时配置（两端均为 `auto`、协商协议 v1.3 且双方支持 `EXT_DATA_MUX` 才启用）：

```toml
data_mux = "auto"           # off（默认）| auto
data_mux_connections = 4    # 客户端持久连接池上限 / 服务端每会话连接上限，1..=16
data_mux_streams = 512      # 单连接最大流数，1..=4096（协商取双方较小值）
```

- 控制握手后服务端在 `HelloResponse` 下发与 session 绑定的 16 字节 `mux_token`；客户端按需经
  ALPN=`intrax-mux` mTLS 连接发送 `Bind` 绑定，服务端校验会话/token/连接上限后回 `BindAck`。
- 逻辑流仍由服务端通过控制通道 `OpenFlow` 分配 `stream_id`，客户端用 `Open` 携带 `TunnelKey` 打开；
  数据帧 `DATA` 受每流 256 KiB / 连接 4 MiB 初始窗口流控，支持 `WINDOW_UPDATE`、半关闭 `FIN`、`RESET`/`GOAWAY`。
- 任一方关闭、能力不满足、mux 连接失败或流打开失败时自动回退 v1.2 逐流 `DataOpen` 连接并保持原行为；QUIC 不使用 mux。
- 指标：服务端 `intrax_mux_connections_active`、`intrax_mux_connections_total`、`intrax_mux_streams_total`、
  `intrax_mux_auth_failures_total`；客户端 `/metrics` 另有 `intrax_mux_enabled`、`intrax_mux_connections_active`、
  `intrax_mux_streams_total`、`intrax_mux_fallbacks_total`；`/api/v1/system` 与 System 页展示 mux 配置和计数。
- 服务端 `data_mux*` 变更需重启（reload warnings 提示）；客户端 `data_mux*` 可随 SIGHUP 热更新并在重连后生效。首版 mux 数据连接走用户态 TLS。
- mux 数据连接两端每 15 秒发送 `Ping` 并在 5 秒内等待 `Ping ACK`，防止 NAT/LB 把空闲连接静默丢弃；连续打开失败时客户端会短暂熔断并直接回退逐流数据连接。
- 面板侧边栏“指标”进入 `/observability`，前端使用当前登录 token 读取受保护的 `/metrics`；System 页同时展示心跳超时与连接淘汰计数。浏览器/访问方主动断开造成的 `BrokenPipe`/连接重置按正常断连处理，不作为隧道失败告警。

#### 流路由、控制优先调度与出口容量（v0.19）

```toml
# client.toml 的 [[tunnels]] 或服务目录 ManagedService JSON 均可设置
data_transport = "auto"    # auto | mux | direct
traffic_class = "standard" # standard | interactive | bulk

# server.toml（可选，仅作为容量展示参考）
[capacity]
public_egress_bps = 0      # 字节/秒；0 表示只展示观测吞吐
```

- **mux 调度**：`OPEN`/`OPEN_ACK`/`WINDOW_UPDATE`/`RESET`/`GOAWAY` 进入独立高优先控制队列；
  DATA/FIN 进入每流有界队列并由 writer 公平调度。底层单次写不超过 32 KiB，新流打开等待
  `OPEN_ACK` 超过 2 秒即清理双端流表并回退逐流 `DataOpen`，不会把成员标记为不健康。
- **自动直连**：`data_transport="auto"` 下，普通 API 请求可使用 mux；HTTP `Range`、`Upgrade`
  以及 `traffic_class="bulk"` 直接走独立数据连接。`direct` 强制直连；`mux` 优先 mux，失败仍
  回退直连。显式 `mux` + `bulk` 在连接池数量大于 1 时使用独立 bulk 池，交互连接保留给普通流量。
- **能力协商**：服务端仅在连接协商到 `EXT_FLOW_ROUTING=4` 时在 `OpenFlow` 中附带可选的
  `transport_hint`（`Mux`/`Direct`/`MuxBulk`）。字段保持 v1.4，旧客户端忽略未知可选 TLV 并继续
  原有 mux/逐流行为；提示只影响性能路由，不参与鉴权和访问控制。
- **容量参考**：System 页显示实测出口/入口与 `public_egress_bps` 利用率，超过 80% 显示提示，
  超过 95% 显示严重提示；它不会自动限速。需要保护交互流量时，使用
  `[limits.tunnels."http:s3.example.com"].egress_bps` 给 bulk 服务设置明确上限。
- **媒体带宽**：`峰值码率 × 同时观看人数 × 1.5` 应小于云主机公网出口。高码率视频应直传
  OSS/CDN；经 Intrax/RustFS 播放时建议 S3 服务配置 `data_transport="direct"`、
  `traffic_class="bulk"`，并为该隧道配置 `egress_bps` headroom。

#### 主动告警（v0.6，可选，默认关闭）

```toml
[alerts]
enabled = true
webhook_url = "https://hooks.example.com/intrax"  # 也可同时配置 SMTP
webhook_timeout_secs = 5
min_interval_secs = 300  # 同事件+dedupe 冷却去重
cert_warn_days = 30
# smtp_host = "smtp.example.com"
# smtp_port = 587
# smtp_from = "intrax@example.com"
# smtp_to = ["ops@example.com"]
# smtp_username = "intrax"
# smtp_password_env = "INTRAX_SMTP_PASSWORD"  # 或 smtp_password_file = "/etc/intrax/smtp.pass"
# smtp_tls = "starttls"  # starttls | tls | none
```

- 内置事件：`certificate.expiring` / `certificate.expired` / `certificate.error`、`config.reload_failed`、`audit.write_error`。
- 有界队列（满时丢弃并计数）、每事件 3 次重试、冷却去重；发送不阻塞主流程。Webhook 发送 JSON，SMTP 密码只从 env/文件读取。
- Prometheus 输出 `intrax_alerts_sent_total{event,result="ok|error|skipped|dropped"}` 与 `intrax_alerts_queue_depth`。
- 支持热更新 `[alerts]`（面板 reload/SIGHUP）；失败仅记录告警/日志。

##### 告警 Webhook HMAC 签名（v0.13）

配置 `[alerts] webhook_secret_env = "INTRAX_ALERT_WEBHOOK_SECRET"`（环境变量名，非密钥本身）后，webhook 投递追加：

- `X-Intrax-Timestamp: <unix_seconds>`（每次投递/重试使用当前时间重新生成）
- `X-Intrax-Signature: sha256=<小写 hex>`，签名输入为 `"{timestamp}." + raw_body_bytes`，算法 HMAC-SHA256，密钥为环境变量值原始字节；JSON body 与原行为一致。

未配置 `webhook_secret_env` 时请求逐字节不变（无签名头）；配置后环境变量缺失/为空使服务端启动失败并指出变量名，`--check-files` 给出 warning；密钥值不写入日志/审计/配置/面板。建议接收端校验时间戳在 ±300s 内并按签名/事件 ID 防重放。验证示例：

```python
import hmac, hashlib
expected = "sha256=" + hmac.new(secret_bytes, f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
assert hmac.compare_digest(expected, header_signature)
```

```js
const expected = "sha256=" + crypto.createHmac("sha256", secret).update(`${ts}.`).update(rawBody).digest("hex");
```

```go
mac := hmac.New(sha256.New, []byte(secret))
mac.Write([]byte(ts + "."))
mac.Write(rawBody)
expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
```

#### ACME 自动证书（v0.8，可选，默认关闭）

```toml
[acme]
enabled = true
domains = ["app.example.com"]       # 必填；仅 DNS 主机名（不支持通配符）
email = "ops@example.com"           # 可选 ACME 联系人
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
storage_dir = "/var/lib/intrax/acme" # account.json/cert.pem/key.pem 均 0600 原子写
renew_before_days = 30              # 剩余天数 <= 该值时自动续期
check_interval_secs = 3600          # 后台检查间隔
timeout_secs = 120                  # 单次 ACME 下单/挑战/签发超时（1..=600 秒）
# eab_kid = "your-eab-key-id"       # 可选：External Account Binding Key ID（部分服务商要求）
# eab_hmac_env = "INTRAX_ACME_EAB_HMAC" # 环境变量保存 base64url/base64 编码的 EAB HMAC 密钥（与 eab_kid 成对）
```

- ACME 通过 **HTTP-01** 为 HTTPS 访客终结（`https_port`）签发证书；启用时必须同时配置 `http_port` 与 `https_port`。`http_port` 上的 `GET /.well-known/acme-challenge/<token>` 会由服务端直接响应挑战（优先于隧道 Host 路由，不进入访客 ACL/Basic Auth/流计数）；请确保公网 80 端口可达该 `http_port`（或通过端口映射）。
- ACME 证书仅用于 `https_port` 的 HTTPS 终结；控制面 mTLS、数据面与 QUIC 仍使用内部 CA 的 `tls_cert_path`/`tls_key_path`/`ca_cert_path`，不会被 ACME 覆盖。启用后 HTTPS 终结证书路径自动解析为 `<storage_dir>/cert.pem`/`key.pem`（无需手工维护 `https_cert_path`/`https_key_path`）。
- 首次启动若 ACME 证书缺失/无效/过期，会在启动阶段临时绑定 `http_port` 完成首次签发再启动 HTTPS 终结；失败则启动失败并输出原因（不会带着缺失证书静默启动）。已有有效证书时正常启动，后台按 `check_interval_secs` 检查并在临近到期时续期；成功后写入新证书并自动热替换 HTTPS 终止证书（旧连接保持），失败保留旧证书并按退避重试。
- 账号凭据位于 `storage_dir/account.json`；更换 `directory_url` 后旧账号凭据会拒绝复用并提示清理，避免意外重建账号。测试/预发可指向 Pebble 等本地 ACME directory。
- 观测：审计 `acme.issued`/`acme.renewed`/`acme.failed`/`acme.reload_failed`；告警事件 `acme.renewed`/`acme.failed`/`acme.reload_failed`；`/api/v1/system` 返回 `acme` 状态（domains/directory、最近成功/尝试/错误、成功/失败计数、下次检查时间），System 页展示「ACME 自动证书」卡片；Prometheus 输出 `intrax_acme_enabled`、`intrax_acme_renewals_total{result}`、`intrax_acme_last_{success,attempt,error}_timestamp_seconds`，证书有效期仍在 `certificates`（kind=`acme`）与证书指标中。
- 手动续期：面板 admin 可点击 System 页「立即检查/续期」按钮，或调用 `POST /api/v1/acme/renew`（viewer 403，ACME 未启用返回 501），后台续期任务会立即执行一次强制签发并写 `acme.renew_requested` 审计；重复请求会合并处理。单次签发受 `timeout_secs` 限制，超时按失败处理并清理 HTTP-01 挑战 token。
- External Account Binding：ZeroSSL/Google Trust Services 等要求 EAB 的 ACME 目录可配置 `eab_kid` 与环境变量名 `eab_hmac_env`（环境变量值为 base64url 或标准 base64 编码的 HMAC 密钥，建议通过权限受限的 env 文件提供，不要把密钥写入 `server.toml`）。EAB 仅在新账号创建时发送 `externalAccountBinding`；已有 `account.json` 时按既有账号恢复，无需保留该环境变量。
- `[acme]` 配置变更需重启；证书自动续期本身通过既有热轮换生效。

#### OpenTelemetry 导出（v0.8，可选，默认关闭）

```toml
[telemetry]
enabled = true
otlp_endpoint = "http://127.0.0.1:4318" # 导出 /v1/metrics 与 /v1/traces；支持 http/https
service_name = "intrax-server"          # 可选；默认 intrax-server / intrax-client
headers_env = "OTEL_EXPORTER_OTLP_HEADERS" # 可选；env 内容为 key=value,key2=value2（值支持 %XX 编码）
interval_secs = 15                      # 1..=3600
timeout_secs = 5                        # 1..=30
```

- 轻量 OTLP/HTTP JSON exporter，不引入完整 OpenTelemetry SDK/运行时；默认关闭，Prometheus 仍是主指标通道。server/client 均支持（客户端在 `client.toml` 配置同名 `[telemetry]`）。
- 指标覆盖主机/进程（内存、RSS、CPU%、fd）、运行态（会话/握手失败/mux/ACL/admission/config reload）、tunnel/client 计数、fastpath flows/fallbacks、ACME 状态；traces 以有界队列导出 session、flow.relay、mux.connection、config.reload、acme.issue、failover spans，附带 `request.id`、tunnel/client/session 等脱敏属性。队列满时丢弃 span 并计数，不阻塞数据面。
- 状态与指标：`/api/v1/system.telemetry`（enabled/endpoint/service/headers_env/headers_configured/interval/最近成功与错误/成功失败计数/spans dropped）、System 页「OpenTelemetry 导出」卡片；Prometheus 输出 `intrax_telemetry_enabled`、`intrax_telemetry_exports_total{signal,result}`、`intrax_telemetry_spans_dropped_total`。
- 退出与安全：进程优雅退出时会尽力发送队列中尚未导出的 span（单次请求受 `timeout_secs` 限制）。仅发送脱敏指标/属性，不包含 token、证书/私钥或完整路径；HTTPS endpoint 使用系统根证书校验（不支持跳过 TLS 验证）。若 collector 需要认证头，用 `headers_env` 指向环境变量（例如 `OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer%20<token>"`），不要把凭据直接写入配置文件；非法/空头条目会被忽略且值中的 CR/LF 会被拒绝，`headers_configured` 反映是否成功解析出非空附加头（不回显值）。`[telemetry]` 变更需重启（reload warnings/客户端 SIGHUP 会提示）。

`server.toml` 的 SIGHUP/面板重载会重新读取 TLS/HTTPS/CA/QUIC 证书、注册 token、identity、面板 tokens、
`[limits]`、`[alerts]`、`[access]`、`clients.json` 注册表内容、`ledger_flush_secs`，以及 Share/Inspector 的运行时字段；新连接/新请求生效、旧连接保持，
失败保留旧运行态并写错误审计/告警。QUIC 证书通过 `quinn::Endpoint::set_server_config` 热替换且旧连接不断开；
`auth` 模式/registry_file、`bind`/`control_bind`/`http_bind`/`https_bind`/`tunnel_bind`/端口、审计日志路径/轮转参数、`data_mux*`、`ledger_dir`、`[linux]`、`[acme]`、`[telemetry]`，以及 Share 的 `registry_file`/`cookie_secure`/`public_*_port` 仍需重启
（reload warnings 会明确列出）。客户端 SIGHUP 会重新读取证书/CA/token、多服务端 `[[servers]]` 列表、
failover/failback、`data_mux*` 与面板 tokens，成功后触发重连并写日志；top-level `transport`/`[linux]`/`[telemetry]` 变更仍需重启。

#### 服务目录与远程客户端配置（v0.17）

服务端可将 HTTP/TCP 服务集中保存为「服务目录」，并按客户端下发远程配置，免去逐台修改 `client.toml`/重启客户端：

- **存储**：`<server.toml 所在目录>/services.json`（version=1，权限 0600，原子写并 fsync；首次写入时创建）。不修改 `server.toml` 字段，也不引入新配置键。
- **字段**（每条服务）：`id`（1..=64 `[A-Za-z0-9._-]`）、`name`、`client_id`、`tunnel_type`（仅 `tcp`/`http`/`https`；UDP 不在服务目录范围）、`local_host`、`local_port`、`public_port`（tcp 必填，http/https 必须为空）、`domain`（http/https 必填，支持路径前缀与通配符）、`tls_terminate`、`group`、`allow_cidrs`/`deny_cidrs`、`upstream_scheme`（`http|https`）、`upstream_sni`、`upstream_ca_cert_path`、`proxy_protocol`（`null` 继承全局 / `true` / `false`），以及 v0.19 可选 `data_transport`（默认 `auto`）、`traffic_class`（默认 `standard`）、`upstream_pool`（默认 `off`；仅 HTTP/HTTPS 终结服务可设为 `on`）。
- **校验**：复用 `TunnelSpec` 与 `[access.tunnels]` 访问策略校验；`upstream_ca_cert_path` 必须为绝对路径、位于 `tls_cert_path` 所在证书目录内、不含 `./..`、存在且可被 PEM 解析（防止任意文件读取）；同一 id/隧道键唯一；若与静态 `[access.tunnels]` 规则同键，创建/更新返回 400（静态规则保持原优先级）；校验或写盘失败不改变内存状态。每次成功增删改/导入 `revision` 递增。
- **访问策略合并**：`ServerCore::access_rule` 优先读取服务目录中该隧道键的规则（含访客 IP CIDR、上游 HTTPS/SNI/CA、`proxy_protocol`）；现有客户端注册表 `allow_tunnels`/mTLS/token 校验仍在 `OpenTunnel` 阶段生效，不被绕过。
- **远程下发协议**：线协议仍为 v1.4，新增可选能力扩展 `EXT_REMOTE_CONFIG=3`；仅当客户端与服务端在 `Hello` 能力交集中同时声明该扩展时才启用。消息类型 `0x0101 RemoteConfig`（`revision` + 最多 128 条 `service_id`/`TunnelSpec`）与 `0x0102 RemoteConfigResult`（`revision`、`applied`、`rejected[{service_id,reason}]`）。
  - 服务端在握手完成时向对应稳定 `client_id` 的会话下发当前列表；目录变更后向在线目标客户端推送（变更 `client_id` 时旧/新客户端都推送）；离线客户端重连后自动重新下发。
  - 客户端在初始本地隧道注册期间收到 `RemoteConfig` 会暂存，注册完成后统一应用：与本地 `client.toml` 隧道同键、远程条目间同键、非法 id/spec/类型均在结果中 `rejected` 且不影响其他条目；本地隧道永不覆盖。其余条目按 diff 发送 `OpenTunnel`/`TunnelClosed`（已存在且未变的条目保持，不中断现有流）。
  - 客户端**不写回** `client.toml`；远程状态不持久化到磁盘，重连后由服务端重新下发。客户端面板 Tunnels 页将远程托管隧道标为「服务端托管」并禁用编辑/删除；通过本地面板 API 修改/删除托管隧道会被拒绝并记录事件。
  - 服务端仅在内存保存每客户端最近一次回报；面板 `status` 为 `offline`（客户端离线）/`applied`（最近回报 revision 等于当前且包含该 id）/`rejected`（最近同 revision 回报拒绝并展示原因）/`pending`（等待回报）。服务端重启后需客户端重新连接/回报才恢复为 `applied`。
  - 不协商该扩展的旧客户端不会收到 `RemoteConfig`，其静态隧道完全保持原行为；旧服务端也不会要求该能力。
- **HTTP API**（服务端面板 Bearer 鉴权；viewer 只读，写操作需 admin）：
  - `GET /api/v1/services` → `{revision, services:[{...service, key, client_online, status, reject_reason?, last_result?, egress_bps?, ingress_bps?, egress_limit_bps?}]}`
  - `POST /api/v1/services`、`PUT /api/v1/services/{id}`、`DELETE /api/v1/services/{id}`
  - `GET /api/v1/services/export`（下载 `services.json`）、`POST /api/v1/services/import`（整表 JSON 原子替换，revision 递增）
  - 写操作审计：`service.create`/`service.update`/`service.delete`/`service.import`（target 为 `service:<id>` 或 `services`，detail 不含 token/密钥）。
- **CLI**（读取 `server.toml` 同目录 `services.json`，复用同一校验/原子写与审计）：
  ```bash
  intrax-server service --config server.toml list
  intrax-server service --config server.toml get pve
  intrax-server service --config server.toml add --file service.json
  intrax-server service --config server.toml add --id pve --client pve-gw --type http \
    --local-host 10.0.0.6 --local-port 8006 --domain pve.apps.example.com \
    --upstream-scheme https --upstream-sni pve.example.com \
    --upstream-ca /etc/intrax/certs/pve-root-ca.pem --allow 203.0.113.0/24
  intrax-server service --config server.toml update pve --local-port 8443 --allow 203.0.113.0/24
  intrax-server service --config server.toml remove pve
  intrax-server service --config server.toml export --out services.json
  intrax-server service --config server.toml import services.json
  ```
  `--file` 接受完整 `ManagedService` JSON；`update` 未提供的字段沿用现有值；`--allow`/`--deny` 可重复或逗号分隔；`--proxy-protocol inherit|true|false`；v0.19 支持 `--data-transport auto|mux|direct`、`--traffic-class standard|interactive|bulk`、`--upstream-pool off|on`。
- CLI 运行注意：`service` 子命令离线读写 `<config_dir>/services.json`，运行中的服务端只在启动时加载该文件并在内存中维护目录；需要在线生效请使用面板/API（`POST/PUT/DELETE /api/v1/services`），或停止/重启服务端后再用 CLI。`client`/`service` CLI 应使用与服务端进程相同的运行用户（如 `runuser -u intrax -- intrax-server ...`），避免 root 原子重写 `clients.json`/`services.json` 后权限为 `root:root 0600` 导致服务端无法读取/热加载。
- 客户端配置兼容（v0.17.1）：纯远程托管客户端可以省略本地 `[[tunnels]]`（或写 `tunnels = []`）；Helm 生成的 `client.toml` 会显式包含 `tunnels = []`。本地静态隧道仍按原格式配置。

### 2.2 启动

```bash
intrax-server server.toml
# 期望输出：
#   2026-... INFO intrax-server control listening on 0.0.0.0:7000
#   2026-... INFO intrax-dashboard listening on http://127.0.0.1:7500   （如启用面板）
```

后台方式：systemd 或 pm2，见 [README Linux 部署](../README.md#6-linux-部署)。

### 2.3 验证

```bash
curl -s http://127.0.0.1:7500/healthz          # 200
curl -s http://127.0.0.1:7500/readyz           # 200/503，JSON 含 checks/errors
curl -s -H "Authorization: Bearer <token>" http://127.0.0.1:7500/api/v1/sessions
```

`SIGINT`/`SIGTERM` 会优雅关闭（含账本最终 flush）。

### 2.4 热加载与 Token 轮换

修改 `server.toml` 后，以下字段可免重启热应用：`[limits]`（含隧道/客户端作用域）、`dashboard_token`、
Share 的 `enabled`/`max_ttl_secs`/`session_ttl_secs`/`max_sessions`，以及 Inspector 的全部配置字段。

```bash
# Unix：向进程发送 SIGHUP；或调用面板 API（需 token）
kill -HUP <intrax-server-pid>
curl -X POST -H "Authorization: Bearer <token>" http://127.0.0.1:7500/api/v1/config/reload
```

- 返回 `{"changed": [...], "warnings": [...]}`；`warnings` 列出需重启才生效的字段（bind/端口、auth 模式、data_mux*、ledger_dir、audit_log/audit_max_*、linux、Share 启动期字段等）。
- 配置解析或校验失败时保持旧运行态，返回 400（SIGHUP 仅记录日志），并写 `config.reload` 错误审计。
- 轮换 `dashboard_token` 后旧 token 立即对新请求失效，已有 `/ws` 连接会收到关闭帧；请在面板 Settings 更新 token。
- 面板 Limits 页保存该页时已自动写回并热应用，无需额外 reload。
- 面板 Settings 页「运行时功能」卡片可直接保存 Share/Inspector 并立即应用，同时写回 `server.toml`（保留注释与其它配置段）；写接口为 `PUT /api/v1/runtime-features`，仅 admin 可调用，变更记录 `config.runtime_features_update` 审计。磁盘上对应可热更新字段已被外部修改时返回 409，需先 reload。

## 3. 客户端

### 3.1 配置文件

```bash
cp packaging/client.toml.example client.toml
```

完整字段见 [client.toml.example](../packaging/client.toml.example) 或
[README 配置参考](../README.md#5-配置参考)。

最小可用：

```toml
client_id = "office-nas"     # 可选但建议：稳定身份（1..64，字母/数字/._-）
server_addr = "your-server.example.com"
server_port = 7000
token = "change-me"
ca_cert_path = "certs/ca.crt"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
```

- `client_id` 跨重连保持一致，用于客户端维度计量、配额与审计；未配置时按 `session-N` 计量且重连会分段（启动日志会 warning 提示）。v0.17.1 起纯远程托管客户端可省略 `[[tunnels]]`（默认空列表）。
- 同一服务端上相同 `client_id` 的新连接会**接管**旧会话：旧会话被踢并完成账本落账/资源清理后新会话才注册；接管超时返回错误码 `9`（客户端按退避重试）。请勿在多台设备复用同一 `client_id`。
- 可选 `data_mux` / `data_mux_connections` / `data_mux_streams`（TCP 数据面多路复用，默认 `off`，需服务端同时 `auto`）、多服务端 `[[servers]]` 与 `failover_*`/`failback`（见下文）、`[telemetry]`（v0.8 OTLP 导出，默认关闭）以及 `[linux]` 表；其中 `data_mux*`/`[[servers]]`/failover 可经 SIGHUP 热更新并在重连后生效，`transport`/`[linux]`/`[telemetry]` 仍需重启。说明见第 2.1 节与第 5 节。

#### 多服务端故障转移（v0.7）

客户端可用 `[[servers]]` 替代 `server_addr`/`server_port`（互斥，至少配置一项）：

```toml
[[servers]]
name = "primary"
addr = "primary.example.com"
port = 7000
priority = 1                 # 越小越优先；同优先级按配置顺序
# transport = "tcp"          # 可选，缺省使用顶层 transport
# token = "..."              # 可选，缺省使用顶层 token
[[servers]]
name = "backup"
addr = "backup.example.com"
port = 7000
priority = 2

failover_after_failures = 3  # 连续连接失败阈值 1..=10，默认 3
failover_backoff_max_secs = 30
failback = "auto"            # auto（稳定后探测更高优先级）| manual
```

- 连接/握手失败按指数退避重试当前 server；连续失败达到阈值后切换到下一 priority 条目并记录切换历史/事件；握手成功后重置失败计数与退避。
- 当前会话稳定 `60s` 后若 `failback="auto"` 且有更高优先级 server，客户端在后台做一次 TLS/Hello 轻量探测；探测成功才在下一轮切换到高优先级 server，失败不影响当前会话并延后重试（`manual` 不自动回切）。
- 状态与观测：`/api/v1/status` 返回 `servers`（name/addr/port/priority/transport/active/status/last_error/last_success）、`failover`（total/last）与 `failover_history`；`/api/v1/system` 返回 `servers`/`failover`；客户端面板显示多服务端表格与最近切换；`/metrics` 输出 `intrax_client_failover_total{from,to,reason}`。`[[servers]]`/token/`failover_*`/`failback`/`data_mux*` 变更可在 SIGHUP 后随重连热生效；admin 可通过 `POST /api/v1/switch-server {"name":"primary"}` 或面板服务端表格「切换」按钮立即手动切换（写入切换事件，reason=manual）。

### 3.2 启动

```bash
intrax-client client.toml
# 2026-... INFO intrax-client connecting to your-server.example.com
# 2026-... INFO session established
# 2026-... INFO tunnel registered: Port(2222)
```

客户端会**永不放弃**地重连（指数退避 1s→30s，握手成功即重置）。

### 3.3 隧道类型

| type | 路由键 | 必填 | 说明 |
|------|--------|------|------|
| `tcp` | `public_port` | `public_port` | 服务端在 public_port 监听，转发到本地 |
| `udp` | `public_port` | `public_port` | 同上；`transport="quic"` 走原生 datagram |
| `http` | `domain` | `domain` | 服务端 `http_port` 按 Host 路由 |
| `https` | `domain` | `domain` | 服务端 `https_port`；`tls_terminate` 决定是否服务端终结 TLS |

多条隧道直接并列多个 `[[tunnels]]`。示例：

```toml
[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 5432
public_port = 15432

[[tunnels]]
type = "https"
domain = "app.example.com"
local_host = "127.0.0.1"
local_port = 8443
tls_terminate = true
```

## 4. Web 面板使用

两端共用同一套前端，访问后自动按角色渲染：服务端面板（server）与客户端面板（client）。
角色及版本/构建信息由 `GET /api/v1/meta` 返回（v0.4 起包含 `version`、`protocol_version`、`build`、`started_at`、`uptime_secs`）。v0.5 起客户端 `/metrics` 与 `/api/v1/system.fastpath` 输出真实流模式/回退计数，两端 `/readyz` 返回依赖检查 JSON；审计默认按大小轮转。

### 4.1 通用

- 地址：`http://<host>:<dashboard_port>`。
- **界面语言（v0.14.0）**：服务端与客户端面板均支持简体中文（`zh-CN`）与英文（`en`）；首次访问按浏览器语言自动选择（`zh*`→`zh-CN`、`en*`→`en`，其余回退英文），可通过 Header 右侧语言按钮即时切换，选择保存在 `localStorage["intrax_locale"]` 并同步 `<html lang>`。配置键/API 字段名、`action`/`outcome` 等枚举值与 CSV 列名保持原样，其余界面文案与无障碍标签全部本地化。
- **鉴权**：`dashboard_bind` 为 loopback 时免登录；非 loopback 必须在配置里设置
  `dashboard_token`，否则进程拒绝启动。配置了 token 时，`/api/*`、`/ws`、`/metrics`
  都需要 `Authorization: Bearer <token>`。
- **角色**：v0.6 起支持多 token 与 `viewer`/`admin` 角色；viewer 仅可读（GET/metrics/ws），写操作
  （修改 limits、reload、断开会话、客户端隧道增删改/reconnect、创建/撤销分享、清空 Inspector 事件）返回 403。legacy `dashboard_token`
  视为 `admin`。`/api/v1/auth` 返回当前 `{name, role}`，审计 actor 记录真实操作者。
- **鉴权失败限速**：同一来源 IP 在 60 秒内连续 10 次 token 校验失败后，封禁该 IP 60 秒，
  受保护路径返回 `429 Too Many Requests` 与 `Retry-After` 秒数（封禁期间即使 token 正确也返回 429）；
  其他 IP 不受影响；认证成功清除该 IP 记录，轮换 `dashboard_token` 清空全部限速状态。
  控制端口握手 token 失败同样按对端 IP 限速：60 秒内 10 次 `AuthFailed` 后封禁 60 秒，期间
  `HelloResponse` 返回稳定错误码 `10`（`too many authentication failures; retry in Ns`），并计入
  `intrax_handshake_failures_total{reason="rate_limit"}`。
- 浏览器里设置 token：配置了 token 时，首次打开面板若 `/api/v1/meta` 返回 401，启动页会直接显示 `dashboard_token` 输入框，填写后点击「保存并重试」即可进入面板（存入 `localStorage["intrax_token"]`）；进入后也可在 **Settings** 页修改（刷新当前页生效）。未授权时接口返回 401，页面提示并保留输入框。
- 健康检查：`/healthz`、`/readyz`（公开，无需 token）。`/healthz` 仅表示进程存活；`/readyz` 深度检查依赖——服务端检查 config 可读、ledger 目录可写、audit 父目录可写/已有文件可追加、证书未过期/可解析，客户端检查 config 可读、`server_addr`/`server_port` 有效与证书未过期/可解析；失败返回 503 与 `{ready:false, checks:{...}, errors:[...]}`。

### 4.2 服务端面板（server）

| 页面 | 内容 | 可做的操作 |
|------|------|-----------|
| **Overview** | 4 个 KPI（egress/s、ingress/s、活跃流/在线会话、真实进程 uptime）、构建/系统摘要、Linux fastpath 探针与计数、吞吐曲线、Top 隧道（速率/流量/配额/错误）、客户端摘要（版本） | 观察实时负载，跳转 System |
| **Tunnels** | 全部隧道：类型/路由/本地目标/owner/client 版本/流/速率/累计流量/配额/错误/`limited` 状态 | 排序、按 id/type/route/client 过滤 |
| **Services**（v0.17） | 服务目录托管服务：名称/id、客户端与在线状态、类型、入口（域名或端口）、目标、ACL/上游 TLS 摘要、最近应用状态（applied/pending/rejected/offline 与拒绝原因） | 新建/编辑/删除、复制连接摘要、导出/导入 `services.json`；admin 写、viewer 只读；旧后端显示空列表/不支持提示 |
| **Clients** | 在线会话：稳定 `client_id`（遗留显示 legacy）、客户端版本/平台/协议/传输、连接时长、隧道、实时流/速率/流量、版本偏差徽标（legacy 显示 unknown）；另有「客户端凭据」tab（含 v0.15 证书到期列/徽标）与「注册令牌」tab（一次性令牌创建/状态/撤销） | 过滤、刷新、**断开**某会话（踢下线）；注册令牌 admin 创建/撤销（token 仅创建时展示一次），viewer 只读；旧后端显示不支持提示 |
| **Shares** | v0.9 临时分享链接列表（id/tunnel/label/status/expires/uses/created_by）；创建后一次性展示完整链接与复制按钮 | 新建分享（需 admin 且 `[share] enabled=true`）、撤销；可在 Settings「运行时功能」在线开关与调整参数；viewer 只读；未启用/旧后端显示明确提示 |
| **Inspector** | v0.9/v0.10 HTTP 请求事件表（时间/方法/host+path/状态/decision/延迟/客户端 IP/tunnel/request_id）、buffer/evicted 状态；详情 Sheet 展示脱敏 Header 与字节数 | 按 tunnel/method/status class/精确 status code/decision/path 搜索过滤、刷新/暂停自动刷新、当前结果导出 JSON/CSV、admin 清空；可在 Settings「运行时功能」在线开关与调整参数；viewer 只读 |
| **Traffic** | 按区间的账本报表（需 `ledger_dir`）：总 egress/ingress/flows/errors、Top 隧道图与表、客户端表 | 今日/7 天/30 天/自定义区间、导出 CSV |
| **Limits** | 实时用量（quota/used/reserved/remaining/limited）+ `[limits]` 编辑：隧道 `default`/per-tunnel，及客户端 `client_default`/per-client | 新增/移除客户端覆盖、保存并**热应用**（同时写回 `server.toml`） |
| **Audit** | 审计 JSONL 最近事件（时间/action/actor/target/outcome/detail；需 `audit_log`） | 按 action/outcome 过滤、翻页加载、**导出 CSV**（当前过滤条件） |
| **System** | 版本/构建（git sha/target/features）、主机/进程资源、脱敏配置摘要、Linux 探针能力（basic kTLS/online rekey/splice/enabled/降级原因）、流模式与 fallback、在线客户端版本分布、证书有效期状态、账本/审计存储占用、ACME/Telemetry/Inspector/OIDC/Enrollment（v0.15，端口/活跃令牌/证书客户端/临期数）状态卡片 | 复制版本、查看兼容性/降级原因与证书/存储健康（不展示 token/证书/私钥路径） |
| **Settings** | 版本与构建摘要（入口到 System）、dashboard token 设置、Share/Inspector 运行时功能、重载配置 | 保存 token、热更新 Share/Inspector 并写回配置、重载配置并查看 warnings |

典型操作：

- **限额调整**：Tunnels 里点进 Limits，改 `default` 或某隧道额度 → 保存 → Tunnels 立即反映。
- **踢下线**：Clients → 目标会话 → 断开。该客户端控制通道关闭并走重连。
- **报表**：Traffic 选区间（默认今日）→ 看各隧道/客户端 egress/ingress。

### 4.3 客户端面板（client）

- v0.15.1：System 页展示「客户端证书自动轮换」卡片（`[rotation]` 配置与最近检查/成功/错误/到期时间，数据来自 `/api/v1/system.rotation`；错误已脱敏路径/token）。

在 `client.toml` 启用：

```toml
dashboard_port = 7600
dashboard_bind = "127.0.0.1"
```

| 页面 | 内容 | 可做的操作 |
|------|------|-----------|
| **Overview** | 连接状态、`client_id`、服务端地址/版本/平台/协议/session/连接时长/重连倒计时、RTT/last pong、版本偏差提示、上/下行速率与总量、uptime、Linux fastpath 探针摘要、吞吐图、结构化最近事件 | 观察连接与流量 |
| **Tunnels** | 已配置隧道（类型、本地目标、public/domain、TLS 终结、active/total flows、上下行总量、errors） | **新增 / 编辑 / 删除**隧道；**重连** |
| **Logs** | 最近事件（级别/时间/target/message） | 级别过滤、行数选择、关键词搜索、暂停/继续刷新 |
| **System** | 版本/构建、主机/进程资源、脱敏配置摘要、Linux 探针能力与降级原因、对端服务端版本/协议/session、客户端/CA 证书有效期状态 | 查看客户端运行态、兼容性与证书健康 |
| **Settings** | 版本与构建摘要、dashboard token 设置 | 保存 |

- 增删改隧道会**热应用**（走现有控制通道，无需重启）并**写回 `client.toml`**，重启后仍生效。
- v0.17：服务端服务目录下发的托管隧道在 Tunnels 页显示「服务端托管」且编辑/删除按钮禁用，不写回 `client.toml`，重连后由服务端重新下发。
- 校验：`tcp`/`udp` 需 `public_port`；`http`/`https` 需 `domain`（v0.10 支持 `app.example.com/docs` 路径前缀与 `*.example.com` 通配符，HTTPS 透传 `tls_terminate=false` 不支持路径前缀）；端口/域名（规范化后）冲突会被拒绝。
- 断开/重连：Tunnels 页「重连」立即结束当前会话并重连。

### 4.4 Kubernetes Connector（v0.17）

在 Kubernetes 集群内运行 `intrax-client` connector，目标直接使用集群 Service DNS（如 `my-service.default.svc.cluster.local:8080`）：

- 镜像：`packaging/docker/Dockerfile.client`（多阶段构建 `intrax-client`，Debian bookworm-slim 运行，非 root UID 10001，入口 `/usr/local/bin/intrax-client /etc/intrax/client.toml`，暴露 7600 供健康探针）。
- Helm：`packaging/helm/intrax-connector/`（`values.yaml`、`examples/values-production.yaml` 与 [chart README](../packaging/helm/intrax-connector/README.md)）。
  - 必填：`server.addr`、`server.port`、`clientId`、`token`（或 `existingSecret` 提供含 `client.toml` 的 Secret）；证书 Secret 提供 `ca.crt`/`client.crt`/`client.key` 并挂载到 `/etc/intrax/certs`。
  - Deployment 固定 1 副本（相同 `clientId` 多副本会互相接管会话）、`Recreate` 策略、非 root/只读根文件系统；启用 dashboard 时自动附加 `/healthz` liveness 与 `/readyz` readiness 探针（端口 7600）。
  - 可选 `service.enabled=true` 创建 ClusterIP Service 供 `/metrics` 抓取，`serviceMonitor.enabled=true` 生成 `ServiceMonitor`（需集群 Prometheus Operator CRD），使用 Secret 中 `dashboard-token` key 作为 Bearer 凭证；chart 不暴露面板到集群外。
  - 证书自动轮换：`rotation.enabled=true` 需同时 `certs.writable=true`（initContainer 将证书 Secret 复制到可写卷），建议设置 `certs.existingClaim` 持久化续期结果；需要服务端 `[enrollment]`。默认关闭。
  - 兼容旧服务端：可设置 `clientToml` 直接提供完整原始配置（支持 `[[servers]]`/`[[tunnels]]`/rotation 等）；此时须自行配置 dashboard 端口/绑定/token 以匹配探针。
- 验证：
  ```bash
  helm lint packaging/helm/intrax-connector
  helm template k8s-connector packaging/helm/intrax-connector \
    --set server.addr=intrax.example.com --set clientId=k8s-connector --set token=test >/dev/null
  kubectl -n intrax port-forward deploy/k8s-connector 7600:7600
  curl -s http://127.0.0.1:7600/readyz
  ```
- 工作流：部署 connector 后，在服务端 Services 页添加/修改服务，目标填集群内 Service DNS 与端口；服务端下发后 connector 自动注册，无需 NodePort 或重启 Pod。

## 5. 常见任务速查

**暴露本地 SSH**

```toml
[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
```
→ `ssh -p 2222 user@server`

**暴露本地 Web（按域名）**：服务端设 `https_port`，客户端：

```toml
[[tunnels]]
type = "https"
domain = "app.example.com"
local_host = "127.0.0.1"
local_port = 3000
tls_terminate = true
```

**每日 egress 配额 + 限速**（服务端 `server.toml` 或面板 Limits 页）：

```toml
[limits.default]
daily_egress_bytes = 1073741824   # 1 GiB/日
egress_bps = 10485760             # 10 MiB/s

# 客户端维度（仅配置了 client_id 的会话生效）
[limits.clients."office-nas"]
daily_egress_bytes = 536870912    # 512 MiB/日
egress_bps = 5242880              # 5 MiB/s
```

> 隧道与客户端配额同时生效，任一超限即拒绝/限速；修改后可在面板 Limits 保存或 `kill -HUP` / reload API 热应用。

### Linux 平台加速（v0.3，默认关闭）

两端都可配置（客户端示例）：

```toml
[linux]
ktls = "auto"       # off | auto，默认 off；需重启
zero_copy = "auto"  # off | auto，默认 off；需 ktls=auto 且需重启
```

- 启动时对本机回环执行 kTLS TLS1.3 + 双向 `splice(2)` 探针，并验证 TX/RX 在线换钥能力（不支持重复
  `setsockopt(TLS_TX/TLS_RX)` 的旧内核会返回 `EBUSY`，探针判为不支持）；日志会打印
  `linux fastpath probe: ktls=... splice=...`；失败则自动禁用对应能力，连接继续使用用户态 TLS / 普通拷贝。
- `ktls=auto` 仅用于 TLS1.3 AES-128-GCM / AES-256-GCM 数据连接；控制连接、HTTP/HTTPS 的 TLS 终结以及
  TLS1.2 不受影响。数据连接关闭会话票据与 0-RTT。内核 `rec_seq` 达到机密性预算一半时主动更新 TX 密钥，
  RX 达上限关闭连接；KeyUpdate、close_notify、ticket 控制记录由 record driver 处理。
- `zero_copy=auto` 仅在 kTLS 生效且该 TCP 流无速率限制时走 `splice(2)` 零拷贝 relay；配置了限速的流或
  `zero_copy=off` 时走 kTLS copy；kTLS 握手/密钥提取失败会在新建连接时回退用户态 TLS 并重连。
- 缓冲未清空或单连接 ULP 不可用时，连接在移交前改用同一 rustls unbuffered 连接继续用户态 TLS；移交后
  提取/安装失败会关闭该数据连接，客户端对新流做 1s→60s 有界退避后回退用户态 TLS。splice 运行期遇到
  不支持 splice 的错误会保留 pipe 中数据并在同一连接降级到 kTLS copy；热启用速率限制也会切到 copy+pacer。
- 限速热更新：策略变更递增 watch 版本并立即唤醒正在等待的读取/splice pacer，新的速率或突发值立即生效。
- 配额在 egress 分块前按隧道/客户端双作用域原子预留、读后提交，取消/错误释放未用预留。
- 内核返回 `EKEYEXPIRED`（等待 RX KeyUpdate）时会主动派生并安装新 RX 密钥、保守回应 KeyUpdate 后恢复读取/splice。
- 当前已知限制：性能基准与默认 auto 决策待完成；`[linux]` 不支持热加载；需要内核加载 `tls` 模块（`sudo modprobe tls`）。发行版默认值保持 `off`。
- mux 指标：服务端输出 `intrax_mux_connections_active`、`intrax_mux_connections_total`、`intrax_mux_streams_total`、
  `intrax_mux_auth_failures_total`；客户端输出 `intrax_mux_enabled`、`intrax_mux_connections_active`、
  `intrax_mux_streams_total`、`intrax_mux_fallbacks_total`。
- Prometheus 指标：两端均输出 `intrax_linux_fastpath_flows_total{mode="splice|ktls_copy|userspace"}` 与
  `intrax_linux_fastpath_fallbacks_total`（服务端 reason 为 `rate_limited|zero_copy_off|splice_unsupported`，
  客户端另含 `ktls_unavailable`）；客户端 `/metrics` 另含 `intrax_client_connected{state}`、`intrax_client_reconnects_total`、
  `intrax_client_heartbeat_rtt_ms`、`intrax_client_uptime_seconds`。服务端握手失败指标新增 `reason="rate_limit"`。
- **基准脚本（P0 辅助）**：单次测量用 `scripts/bench-linux-fastpath.py`，矩阵/重复/soak 编排用
  `python3 scripts/bench-linux-fastpath-matrix.py --bin-dir target/release --modes userspace,ktls_copy,splice --workloads download,upload,latency --connections 1,32,128 --repeats 5 --seconds 60 --warmup 10 [--soak] --out matrix.json`。
  在 Linux 仓库根目录运行
  `python3 scripts/bench-linux-fastpath.py --bin-dir target/release --fastpath splice --workload download --seconds 60 --warmup 10 --out bench.json`；
  支持 `userspace|ktls_copy|splice` 与 `download|upload|latency`，可配 `--connections/--chunk`，输出吞吐、两端 CPU 秒/GiB、
  RSS/fd/上下文切换、延迟 p50/p99 与实际 probe/flows；脚本不替代 §7.2 完整门禁，默认值仍保持 `off`。
- **证书与存储指标（v0.5）**：两端 `/metrics` 输出 `intrax_certificate_expiry_seconds{kind}`（剩余秒数，可为负）、
  `intrax_certificate_expired{kind}`、`intrax_certificate_expiring_soon{kind}`；服务端另输出
  `intrax_storage_bytes{kind="ledger|audit"}` 与 `intrax_storage_files{kind="ledger|audit"}`。
  证书剩余 <= 30 天启动时输出 warning，已过期或无法解析时 `/readyz` 返回 503；临期不阻止就绪。
  `/api/v1/system` 的 `certificates` 返回 kind/subject/issuer/not_before/not_after/days_remaining/expired/expiring_soon/error，
  `storage` 返回账本/审计文件数、字节数与 audit 备份数（不含路径/内容）。

**导出报表**

```bash
intrax-server report /var/lib/intrax/ledger 2026-09-01 2026-09-30
```

**备份与恢复（v0.6）**

```bash
# 建议先停止服务后备份；默认不覆盖非空目标目录
intrax-server backup /var/lib/intrax/server.toml /var/backups/intrax-2026-12-18
# 恢复到配置指向的 ledger_dir / audit_log（默认拒绝已存在目标；--force 覆盖）
intrax-server restore /var/backups/intrax-2026-12-18 /var/lib/intrax/server.toml --force
```

备份目录包含 `manifest.json`（format_version/时间/版本/文件清单/sha256/大小）以及 `ledger/`、`audit/`
文件；**不包含** token、证书、私钥或配置。恢复前完整校验 manifest/大小/SHA-256 与路径安全
（拒绝 `..`/绝对路径/非 ledger|audit 前缀），校验失败不会写入任何文件；恢复后重启服务并检查
`/readyz`、`/api/v1/audit` 与账本报表。**降配额语义**：新预留严格不超过新 remaining；
已发出的在途 chunk（≤ 当前读取块，约 64 KiB）允许完成，下一块立即拒绝。

上述 `backup`/`restore` 只处理账本和审计。v0.18 的服务目录、DNS 所有权和发布观测使用独立的
`state-backup`/`state-restore`，见下文。

**导出审计（API）**

```bash
# CSV（默认按时间正序，支持 action/outcome/before_ts/limit，limit 最大 2000）
curl -s -H "Authorization: Bearer <token>" \
  "http://127.0.0.1:7500/api/v1/audit/export?format=csv&action=tunnel.open" -o audit.csv
# JSONL
curl -s -H "Authorization: Bearer <token>" \
  "http://127.0.0.1:7500/api/v1/audit/export?format=jsonl&outcome=denied" -o audit.jsonl
```

## 6. 故障排查

| 故障现象 | 排查 |
|----------|------|
| 从源码构建失败 | 确认 Rust ≥ 1.88 且可用的 C 编译器（`ring`）；需要构建面板时确认 Node/npm 或 Vite+ 可用（见 [README 快速开始](../README.md#4-快速开始) 与 [README Web 面板](../README.md#7-web-面板)） |
| 客户端一直重连 | 服务端 `control_port` 可达？token 一致？证书/CA 正确？ |
| 新客户端报接管超时（code=9） | 旧会话被其他设备占用/清理慢；确认 `client_id` 唯一并稍后重试（旧会话清理通常 <5s） |
| 客户端计量每次重连分段 | 未配置 `client_id`：在 `client.toml` 设置稳定 `client_id` 并重启客户端 |
| Services 页显示 `pending` | 目标客户端离线、尚未协商 `EXT_REMOTE_CONFIG` 或尚未回报；确认客户端版本 >= v0.17、`client_id` 一致且在线，等待下一次回报/重连 |
| Services 页显示 `rejected` 并提示 conflicts with local tunnel | 远程服务与客户端本地 `client.toml` 隧道键相同（或远程条目间重复）；修改客户端本地隧道或服务目录配置，本地隧道始终优先保留 |
| 创建服务返回 400 `already has a static [access.tunnels] rule` | 先在 `server.toml` 删除同键静态规则并 reload/重启服务端，或在客户端本地保留该隧道并移除对应服务 |
| 服务 `upstream_ca_cert_path` 校验失败 | 必须为绝对路径、位于 `tls_cert_path` 所在目录内、不含 `..` 且文件存在可解析；可复制到 `/etc/intrax/certs/`（权限 0644）后重试 |
| 旧后端访问 `/api/v1/services` 返回 404/501 | 服务端版本低于 v0.17 或目录服务未初始化；升级服务端并确认 `server.toml` 可读、同目录可写 |
| 客户端配额不生效 | 确认隧道所属客户端配置了 `client_id`，且 `[limits.clients."<id>"]`/`client_default` 已热应用 |
| Audit 页为空 | 服务端未配置 `audit_log` 或文件无权限；配置后重启服务端 |
| 热加载无变化/提示 warnings | 可热更新 limits/token/证书（TLS/HTTPS/CA/QUIC）/identity/alerts/access（含 proxy_protocol）/registry/ledger_flush_secs/Share 运行时字段/Inspector；bind/control_bind/http_bind/https_bind/tunnel_bind/端口/auth 模式/data_mux*/ledger_dir/audit_log/audit_max_*/acme/telemetry/oidc 及 Share 的 registry_file/cookie_secure/公开端口需重启 |
| 面板 401 | 配置了 `dashboard_token`；在启动页或 Settings 填 token（浏览器 `localStorage`），或请求带 `Authorization: Bearer <token>` |
| 面板 429 | 同一 IP 在 60 秒内鉴权失败达到 10 次被封禁 60 秒；等待 `Retry-After` 后重试或轮换 token（轮换会清空限速状态） |
| 客户端握手错误码 10 / too many authentication failures | 同一对端 IP token 校验失败达到 10 次/60 秒被封禁 60 秒；确认客户端 token 正确，等待后重连（服务端重启会清空限速状态） |
| `/readyz` 503 且 `checks.certificates=false` | 证书已过期或无法解析；更新证书文件并重启进程，查看启动日志/System 证书表 |
| 证书即将到期通知 | 查看 `/metrics` 的 `intrax_certificate_expiry_seconds`/`intrax_certificate_expiring_soon` 或 System 证书卡片；默认 30 天内启动 warning |
| 服务端拒绝启动（dashboard_token） | `dashboard_bind` 非 loopback 必须配 `dashboard_token` |
| 端口冲突 / 隧道被拒 | 该 `public_port` 已被占用（含旧会话残留）；换端口或稍后重试 |
| HTTP 隧道 404 | `domain` 与 `Host` 不匹配（注意 Host 端口的处理）或服务端未开 `http_port` |
| 本地面板打不开 | 确认 `dashboard_port` 已设置、进程在跑、`dashboard_bind` 与访问地址一致 |
| Windows/无 kTLS | 未启用 `[linux]` 时走用户态 TLS / 普通拷贝；启用后探针失败也会自动回退并打印原因，无需处理 |
| `[linux]` 配置修改后不生效 | `[linux]` 需重启进程（不可热加载）；确认已显式配置 `ktls="auto"`/`zero_copy="auto"`，默认 `off` |
| ACME 启动失败/续期失败 | 查看日志与 `/api/v1/system.acme.last_error`（审计 `acme.failed`）；确认 `http_port` 公网可达（HTTP-01 路径 `/.well-known/acme-challenge/`）、域名指向正确、`directory_url`/`storage_dir` 可写；`directory_url` 变更需清理旧 `account.json`；首次无有效证书需能绑定 `http_port` |
| ACME 证书未生效 | 确认启用时同时配置 `http_port` 与 `https_port`，HTTPS 终结证书自动使用 `<storage_dir>/cert.pem`/`key.pem`（控制面 mTLS 仍用 `tls_cert_path`/`ca_cert_path`）；续期成功后自动热替换，`/api/v1/system.certificates` kind=`acme` 可查看有效期 |
| OTel 导出无数据/失败 | 检查 `telemetry.enabled=true`、`otlp_endpoint` http(s) 可达与 collector 的 `/v1/metrics`、`/v1/traces`；查看 `/api/v1/system.telemetry.last_error` 与 `intrax_telemetry_exports_total{signal,result}`；需要认证头时检查 `headers_env` 指向的环境变量是否为 `key=value,key2=value2` 且启动时已设置；`[telemetry]` 修改需重启 |
| 分享链接创建失败/未生效 | 确认 `[share] enabled=true`（或已在 Settings「运行时功能」开启）且目标隧道为 `http:`/`https:` 终结（`tls_terminate=true`）并在 `[access.tunnels]` 配置 `require_share=true`；`https` 透传不被允许；链接是否过期/撤销/已达 max_uses（410）或 token 错误（404）；查看 `/api/v1/system` 日志与 `share.*` 审计 |
| 分享兑换后仍 401 | 浏览器未携带 `Cookie: intrax_share=...`（检查 cookie_secure：HTTP 部署使用 `always` 需要 TLS 关闭前置或改 `auto/never`）；分享已撤销/过期；服务端重启后会话清空（重新打开仍在有效期与次数内的链接）；请求 Host 需匹配目标隧道；请求路径超出分享 `path_prefix` 范围 |
| Inspector 无事件/无 Header | 确认 `[inspector] enabled=true` 或已在 Settings「运行时功能」开启，且访问的是 HTTP 或 HTTPS 终结隧道（`tls_terminate=false` 透传不采集）；`capture_headers=false` 时 Header 为未捕获；环形缓冲满会淘汰旧事件（看 `evicted_total`）；关闭会清空内存事件；旧后端不支持会显示降级提示 |
| HTTP 400/505/417/501 | 请求走私防护/语法校验：不要同时发送 `Content-Length` 与 `Transfer-Encoding`，不要重复/缺失 Host、非法 Header 或折叠行；`Expect` 仅支持 `100-continue`，`Transfer-Encoding` 仅支持 `chunked`；代理仅支持 HTTP/1.0、HTTP/1.1 |
| 上游收到意外 Header/连接关闭 | 检查 `[access.tunnels]` Header 策略（禁止逐跳/转发敏感头，配置校验会报错）；上游每个请求固定 `Connection: close` 属预期；`X-Request-Id` 仅在 Inspector 启用时注入并覆盖上游值 |
| 路径/通配符路由 404 或命中错误隧道 | 精确 host 优先于通配符，精确 host 存在但路径不匹配不会回退通配符；路径前缀按段边界且区分大小写（`/docs` 不匹配 `/docs2`）；通配符 `*.example.com` 不匹配裸域；HTTP/HTTPS 路由按端口隔离；访问规则/分享键需使用完整 metrics id（如 `http:app.example.com/docs`） |
| OIDC 登录 400/401/403/502/429 | 400：state 过期/重放、`next` 非法、缺少 code/state 或 IdP 返回 error；401：ID Token 验签/iss/aud/exp/nonce 失败或 token endpoint 拒绝（检查 `client_secret_env` 环境变量、client_id 与 PKCE）；403：邮箱/域名/组白名单不匹配；502：Discovery/JWKS/Token 拉取失败（查看 `oidc.metadata_error` 审计/告警与 `/api/v1/system.oidc`）；429：失败过多等待 `Retry-After`；确认 IdP 登记了 `<scheme>://<host>/.well-known/intrax/oidc/callback` |
| OIDC 始终跳转登录/会话失效 | 会话仅存内存：服务端重启后需重新登录；超过 `session_ttl_secs` 或点击 logout 后失效；Cookie 为 host-only，访问不同域名需分别登录；ID Token 校验通过后不再逐请求回源 IdP |
| 分享/OIDC 配置校验失败 | `require_share` 支持根精确与路径前缀隧道（通配符拒绝，需具体主机）；`require_oidc` 支持根精确/路径前缀/通配符；两者同时启用时两个 Cookie 都需具备，带隧道前缀的保留路径彼此豁免；`path_prefix` 输入必须位于隧道路径前缀内 |
| 分享链接端口/路径不对 | 确认隧道 domain 是否含路径前缀（保留路径为 `<prefix>/.well-known/intrax/share/<token>`）；非 80/443 端口请配置 `[share] public_http_port`/`public_https_port`；反向代理场景同时核对公开主机/端口与 Host 头（v0.16 起可信 `X-Forwarded-Proto: https` 会使 Secure Cookie 自动带上 `Secure`） |
| 反向代理后上游仍看到 `http` 或丢失 `X-Request-Id` | 确认直连对端 IP 属于 `[access] trusted_proxies`；`X-Forwarded-Proto` 取值仅接受 `http`/`https`（多段取最右）；nginx 未覆盖客户端自带 `X-Forwarded-For`；路由仍按监听器类型匹配（`http_port` 使用 `type=http` 隧道） |
| TCP 隧道连接立即关闭/审计 reason=`proxy_protocol` | 确认代理地址在 `trusted_proxies` 且 nginx `stream` 已配置 `proxy_protocol on`；服务端 `[access] proxy_protocol=true` 后若某 TCP 隧道需要直连，为该隧道设置 `[access.tunnels."tcp:<port>"] proxy_protocol = false`（或仅对代理隧道单独开启 true） |
| 上游看不到 OIDC 用户信息 | 确认隧道启用 `require_oidc=true` 且访问带有效 `intrax_oidc` 会话；注入头为 `X-Intrax-Oidc-Subject/Email/Groups`，访客伪造值会被剥离；subject/email/groups 仅可打印 ASCII 值注入（非 ASCII 跳过）；Header 策略不能设置/移除这些头 |

- **HTTP/3 无法连接**：确认 `[http3] enabled=true` 且 `http3.port == https_port`、防火墙放行 UDP `https_port`；检查启动日志是否有 `bind http3 udp ...` 失败；客户端需信任签发该终结证书的 CA（启用 ACME 时使用 ACME 证书）；curl 需支持 HTTP/3 并加 `--http3-only`。
- **Alt-Svc 未出现或未切换**：检查 `advertise_alt_svc` 是否被设为 false、是否在 plain HTTP 请求上观察、规则 `remove_response_headers` 是否含 `Alt-Svc`、上游是否已返回 `Alt-Svc`（已有值不覆盖）；h3 响应自身不添加 Alt-Svc。
- **ACME rfc2136 更新失败**：确认 `[acme.dns] zone` 精确匹配托管区、`[acme.dns.rfc2136] server` 仅走 UDP 且 DNS 服务器允许来自本机的 UPDATE；查看错误中的 RCODE/TSIG 信息；`config validate --check-files` 会警告缺失 `tsig_secret_env` 环境变量；TSIG 密钥为 base64；响应 TC 表示需要改用 TCP（本实现不支持 TCP 回落）。
- **告警 webhook 验签失败**：确认使用原始请求体字节与 `X-Intrax-Timestamp` 头组成 `"{ts}.{body}"`，不要重新序列化 JSON；检查服务端启动/check-files 是否提示 `webhook_secret_env` 缺失；重试会带新时间戳与新签名。
- **Enrollment 启动失败/不监听**：确认 `[enrollment] enabled=true`、`auth.mode="registry"` 与 `registry_file`、`token_file` 父目录存在可写、`ca_key_path` 权限 0600 且与 `ca_cert_path` 配对（不支持 RSA CA），端口不与 control/http/https/dashboard 冲突；`config validate --check-files` 会提前报告。
- **enroll 返回 token_invalid/client_exists/csr_invalid**：令牌仅一次性（默认 `max_uses=1`、TTL 30 分钟），过期/撤销/已用/`client_id` 不匹配统一报 `token_invalid`；已有客户端需用 `--replace` 令牌；CSR 仅允许 ECDSA P-256/P-384 或 Ed25519 且不得请求 CA；`--server-name` 需匹配服务端证书 SAN（IP 需 IP SAN），客户端校验失败不会消费令牌。
- **renew / 自动轮换失败**：确认 `[rotation].port` 指向服务端 enrollment 端口、当前证书未过期且注册表指纹/token 匹配；普通续期成功后旧证书无法新建连接但旧活跃会话保持；手动 renew 与 daemon 自动轮换勿并发；`[rotation]` 变更可 SIGHUP 生效，服务端 `[enrollment]` 变更需重启。

## 7. 安全建议

- 面板绑定非 loopback 时务必设置强 `dashboard_token`，并用防火墙限制来源。
- `*.key` 与 `token.txt` 权限 `600`。
- 定期轮换证书与 token；`gencert` 生成的为自签名测试证书，生产请用正规 PKI 或 ACME 自动证书。启用 `[acme]` 时确保 `storage_dir` 仅运行用户可读写（文件原子写为 0600）；ACME 仅用于 `https_port` 终结证书，不要让公网证书覆盖控制面内部 CA 的 `tls_cert_path`/`ca_cert_path`。
- 发布校验：公开仓库 Release 的平台构建附带 GitHub artifact attestations，可用 `gh attestation verify <下载的归档文件> --repo mankong-rs/intrax` 校验来源；若 Release 提供 `sha256.sum.asc` 与公钥 `intrax-signing-key.asc`，用 `gpg --import intrax-signing-key.asc`、`gpg --show-keys --with-fingerprint intrax-signing-key.asc` 确认指纹与发布说明一致，再执行 `gpg --verify sha256.sum.asc sha256.sum` 与 `sha256sum -c sha256.sum`；未配置 GPG 密钥的 Release 不含签名附件，工作流会显式标注未签名。
- 启用 `[telemetry]` 时仅向受信任的 collector 发送数据（HTTPS endpoint 校验系统根证书，不提供跳过验证选项）；导出仅包含脱敏指标/属性，不包含 token、证书或私钥。
- 分享链接 Token 相当于临时访问凭据：仅在创建时显示一次，按需设置较短 TTL 与 `max_uses`，通过 HTTPS 发送并避免在不可信日志/聊天中留存；泄露或不再需要时立即在面板/CLI 撤销。`shares.json` 权限 0600，仅保存 token 哈希。
- Inspector 默认不捕获 Header、不捕获 query、永不保存正文；如开启 `capture_headers=true` 或 `strip_query=false`，请确认面板访问者可信并适配隐私要求。事件仅存内存，清空操作由 admin 执行并审计。
- 启用 OIDC 时保持 `issuer_url` 为 HTTPS（仅 loopback 测试允许 `http://`），在 IdP 严格登记回调地址；client secret 只通过 `client_secret_env` 指向环境变量提供，不写入配置/仓库/日志；白名单遵循最小权限；会话 Cookie 为 HttpOnly/SameSite=Lax，HTTPS 终结请使用 `cookie_secure="auto"` 或 `"always"`；logout 仅清理本服务会话，如需同时退出 IdP 请在 IdP 侧配置。上游只应通过 `X-Intrax-Oidc-*` 头信任经服务端校验的身份，且要求上游不可被访客直连；Header 值仅注入可打印 ASCII，其他字符跳过以避免头注入。
- 使用 `[share] public_http_port/public_https_port` 时请确认对外真实端口与防火墙/反代一致，避免生成指向错误端口的凭据链接；分享 `path_prefix` 越窄越安全。
- HTTP 终结复用访客连接时每个请求都会重新验证会话/策略；不要依赖上游连接复用传递认证状态（上游每请求独立连接且 `Connection: close`）。Header 策略可能影响缓存/安全策略，请避免注入不可信值并在变更后重载/验证。
- 关注 `/metrics` 的证书有效期指标与 `/readyz` 的 `checks.certificates`，在过期前完成轮换；证书内容替换后 SIGHUP/reload 即可热更新（TCP/HTTPS/QUIC 均支持，旧连接保持），证书路径变更需重启。
- 用 `[limits]` 限制单隧道带宽与每日流量，防止被滥用。
- 启用 `[enrollment]` 时保护好 `ca_key_path`（Unix 0600、不随配置分发、不放客户端/面板；`gencert` 生成的 `ca.key` 仅作服务端/离线备份），注册令牌明文仅创建时显示一次并尽快交付（推荐 `--token-file` 或 `INTRAX_ENROLL_TOKEN`，避免命令历史泄露）；按需缩短 TTL/`max_uses`、用 `--allow` 限制隧道并在泄露后撤销令牌或吊销客户端；客户端 `client.key`/`client.token` 与生成的 `client.toml` 为 0600。

## v0.18 开发中功能

以下能力位于 v0.18 功能分支，尚未发布。旧配置保持默认行为。

### 服务健康检查

在 services.json 的服务条目增加可选 health，例如 `"health":{"path":"/health/ready","interval_secs":30,"timeout_secs":3}`。省略字段关闭检查，interval_secs 为 0 时仅手动检查，周期允许 15–3600 秒，timeout_secs 允许 1–5 秒。TCP 不设置 path。HTTP 路径要求无副作用，不允许查询、片段、通配域名、分组或 HTTPS 透传。

检查绑定当前客户端会话、配置 revision 与注册实例，通过现有隧道访问上游。Services 页分别显示配置回执与上游状态，提供手动复查和最近检查时间。POST /api/v1/services/{id}/check 需要 admin 或该服务范围内的 operator，返回本次检查结果。手动每项限频 10 秒，全局最多 16 个检查，其中周期最多 14 个。超载可能导致结果过期，面板会显示 stale。已有同键 LB 主动探测时返回冲突，避免重复探测。

探测绕过访客 ACL、限额和 Inspector，仅观测上游，不影响 LB 调度。HTTP 只接受 2xx，不跟随重定向，不保存正文。外层 DNS、网关证书与公网访问策略需要单独验收。指标包括 intrax_service_checks_total{kind,result} 与 intrax_service_health_services{state}。

API 更新服务时，省略 health 保留原策略，显式 null 关闭。全量导入仍按替换处理。CLI 可通过 JSON 文件配置该字段。动态结果不持久化。升级前导出目录，降级前停止写入并移除 health，再用目标旧版验证。

### 管理面权限与 SSO

服务端支持 viewer、operator、admin。operator 必须显式配置 scope，admin 使用全局权限。scope.services 是允许访问的精确服务 id 列表，空列表无权限。创建和修改目标还要求 scope.clients 包含目标客户端，HTTP 域名位于 scope.domains 的允许区域内，TCP 端口位于 scope.ports。受限身份只能访问服务目录与自身身份，列表与导出过滤服务，禁止全量导入、全局日志、Inspector、指标和实时流。客户端本地面板不支持 operator 或服务作用域。

[dashboard.oidc] 复用访客 OIDC 的配置字段，但使用独立实例，配合 [dashboard].public_url 与 [[dashboard.bindings]] 使用。public_url 是明确的面板公开源，HTTPS 反向代理应使用该公开地址；HTTP 仅用于回环开发。回调路径为 /auth/oidc/callback。示例见 packaging/server.toml.example。

每条绑定通过 subject 或 group 匹配已验证的身份，绑定 issuer 来自该管理面 OIDC 配置。无匹配或同时命中多条绑定会拒绝登录。管理面会话使用独立 HttpOnly Cookie，写请求要求 X-CSRF-Token 与同源 Origin，前端自动处理。重启后重新登录，配置热加载更改绑定或 token、撤销 token、退出登录会断开旧管理连接并使现有浏览器会话失效。保留一个不设过期的本地 admin token 作为恢复方式。

GET /api/v1/auth/me 返回身份、角色、scope、expires_at 与浏览器会话的 csrf_token，响应禁止缓存。现有 /api/v1/auth 保持兼容。

admin 可通过 GET/POST /api/v1/auth/tokens 列出和创建 API token，POST /api/v1/auth/tokens/{id}/revoke 撤销。创建体包含 name、role、scope、expires_at（必填未来 Unix 秒），明文仅创建时返回，后续使用 Bearer 头。服务端在配置目录的 dashboard-tokens.json 保存加盐摘要，Unix 权限 0600，原子写入，最多保留 1024 条记录。需要单独备份该文件，禁止通过服务目录导出共享凭据。旧版静态 dashboard_tokens 的 token 格式与角色保留兼容，可选添加 scope 和 expires_at。

启用管理面 OIDC 后，全局 admin 可在服务端 Settings 中添加、修改或删除绑定。新建 viewer 默认无服务权限，选择全局 viewer 才可读全局信息。修改生效后所有管理面 OIDC 会话需要重新登录。至少保留一条绑定，并确认本地恢复 token 可用。绑定写入原配置文件，需有目录写入权限，建议先备份。绑定段内的注释会被重写。

`GET /api/v1/auth/bindings` 返回 issuer、client_id 和 bindings。`PUT /api/v1/auth/bindings` 提交 expected（上次 GET 的完整对象）和 bindings（新的完整列表）。保存前验证整个配置，成功后仅热应用绑定。输入不合法返回 400。若原绑定已变、磁盘管理配置与运行态不一致或写入失败，返回 409，检查文件和权限后刷新再编辑。避免同时从外部编辑配置文件。

v0.18.0 已正式发布。AliDNS、Cloudflare、DNSPod 的自动 DNS 与 staging 证书链路、外部 IdP 联调、M4 综合流程、128 服务长时验收、唯一一次最终 SHA 跨平台 CI、发布 preflight 和 Release 28 资产校验均已完成。

### 业务 DNS 记录预览（开发中）

已有通配解析和网关证书的服务可以继续使用 external 模式，无需生成业务记录。准备为一个未配置 publication 的托管服务规划独立解析时，可在服务端运行以下命令。默认只读本地文件，不需要云凭据。

```bash
intrax-server service --config server.toml dns-plan api --file dns-policy.json
```

假设服务路由为 `api.apps.example.com/v1`，云厂商托管区域为 `example.com`，`dns-policy.json` 可以写成以下内容。示例 IP 属于文档保留地址，使用时替换为管理员确认的入口。

```json
{
  "provider": "alidns",
  "zone": "example.com",
  "target": {"type": "A", "value": "192.0.2.8"},
  "ttl": 600
}
```

- provider 可选 `"alidns"`、`"dnspod"` 或 `{"cloudflare":{"zone_id":"实际区域ID"}}`。预览只输出厂商名称。
- target 支持 A、AAAA、CNAME。IP 类型须匹配，CNAME 使用小写完整域名，不能指向本身。TTL 范围为 60–86400 秒，厂商套餐可能有额外限制。
- 命令从已保存的路由提取主机名和相对记录名。上例得到 `api.apps.example.com` 和 `api.apps`。仅允许托管区域的具体子域，暂不接受根域、通配符、组、HTTPS 透传或已配置 publication 的服务。
- 加 `--check-provider` 会访问对应官方 API，只查询同名记录。使用进程环境中的 `INTRAX_ALICLOUD_ACCESS_KEY_ID` 与 `INTRAX_ALICLOUD_ACCESS_KEY_SECRET`、`INTRAX_TENCENTCLOUD_SECRET_ID` 与 `INTRAX_TENCENTCLOUD_SECRET_KEY`，或 `INTRAX_CF_API_TOKEN`。建议使用只读授权。命令不会读取 acme.sh 凭据或自动签发证书。

| observation | 含义 |
| --- | --- |
| unchecked | 离线预览，未查询厂商 |
| absent | 厂商未返回该名称的显式记录，通配解析仍可能生效 |
| matching | 单条记录与目标等字段一致，归属仍需单独确认 |
| conflict | 同名多条或内容、TTL、线路等不符合预期 |

查询失败或分页数据不完整时命令返回错误。预览不会修改目录、申请记录所有权或写入 DNS。托管模式的自动创建需另行授权，见下文。

### 复用外部 DNS 与证书

如果已有基础域/通配解析和 nginx + acme.sh 等外部证书管理器，受覆盖的服务可继续复用该入口与证书。在 external 发布模式下，intrax 负责路由、配置状态和上游健康，外部工具继续管理 DNS 与证书续期。外部工具配置了阿里云凭据，并不意味着 intrax 进程中已经设置了 INTRAX_ALICLOUD_* 环境变量；显式调用 AliDNS 读写接口时需要单独配置凭据。公开证书可用于检查 SAN 与有效期，现有凭据文件不应暴露给面板。该发布模式仍在 v0.18 开发范围内。

### 外部公网入口发布检查（v0.18 开发中）

服务端配置 `[service_publication]`，默认 enabled=false。启用后声明 external_zones，每个区域指定 domain、addresses、include_apex（默认 false）、https_port（默认 443）与可选 ca_cert_path。缺省使用公共根证书，配置自有 CA 时仍执行证书链、有效期与域名验证。check_interval_secs 默认 300（60–3600），timeout_secs 默认 10（1–10），max_concurrent 默认 2（1–2）。策略变更需要重启；`config validate --check-files` 会检查启用策略中的自有 CA 文件。

在 services.json 的具体 HTTP 服务上添加 `"publication":{"mode":"external","zone":"apps.example.com"}`。区域支持一个层级的具体子域；需要基础域时显式启用 include_apex，证书也须包含基础域。分组、通配路由和 HTTPS 透传不能启用本阶段的外部检查。路由路径要求 ASCII 且不含查询/片段。服务端、CLI 与 API 复用策略校验；总开关关闭时允许保留配置，状态显示 disabled。

检查先确认当前会话、配置回执和隧道注册，再解析域名。所有解析地址都必须在该区域的 addresses 内，通过后只连接这些已校验地址，防止校验后再次解析产生地址变化。选择一个可连接入口进行 TLS 验证，并向路由路径发送无凭据 HEAD 请求，不跟随重定向、保存正文或写入 DNS。2xx/3xx 及 401/403/405 表示入口可响应，404、5xx 等显示异常。公网入口状态不代表访客已获授权或上游业务健康；地址列表中的每个入口也不视作都已完成独立 TLS 验收。证书剩余不足 14 个整天时显示临期异常。

Services 页可选外部区域，独立显示公网入口状态、HTTP 状态和证书到期日期。POST /api/v1/services/{id}/publish 请求一次检查，需要 admin 或有该服务范围的 operator；viewer 只读。手动限频 10 秒，同一服务最多一个任务。GET /api/v1/services/publication-options 返回可见区域与端口，以及有权发布的匹配服务授权摘要，不返回信任文件路径、厂商区域 ID 或允许 IP 列表。状态指标为 intrax_service_publication_services{state}。

状态包括 disabled、pending、ready、degraded、stale。超过两倍周期加超时时间、进程重启或注册实例变化后，旧结果显示 stale，并重新检查。目录变更、会话切换及删除后的迟到结果丢弃。观测保存在配置目录 service-publication.json，Unix 权限 0600，原子写入；导出服务目录不含观测。运行中的保存失败会显示 degraded/storage，成功保存后清除异常。该状态文件损坏或版本不兼容会使目录加载报错，修复时先单独备份并移开观测文件，服务配置保留，后续检查会重建。外部模式删除服务不会删除 DNS、证书或续期任务。

更新服务时省略 publication 保留原策略，显式 null 清除。导入仍为完整替换。降级前停止写入并移除 publication 与新增的服务端策略字段，然后使用目标旧版验证。

### 托管 DNS 与现有网关证书（v0.18 实验功能）

适用于需要单独创建子域名记录、网关已装载相应证书的服务。已有通配解析覆盖的服务建议继续使用 external。AliDNS、Cloudflare 与 DNSPod 均已在真实隔离测试中验证业务记录创建/精确清理和 ACME staging DNS-01 签发、续期、热替换。请先使用最小权限凭据和默认的预检模式。

1. 在服务端定义公网入口和授权。以下示例中的地址是文档保留地址，需要换成实际测试入口。凭据变量与上文的 `dns-plan --check-provider` 相同。

```toml
[service_publication]
enabled = true

[[service_publication.external_zones]]
domain = "apps.example.com"
addresses = ["192.0.2.10"]

[[service_publication.managed_records]]
service_id = "web"
client_id = "connector"
host = "web.apps.example.com"
ingress_zone = "apps.example.com"
apply = false

[service_publication.managed_records.policy]
provider = "alidns"
zone = "example.com"
target = { type = "A", value = "192.0.2.10" }
ttl = 600
```

2. 运行 `intrax-server config validate --config server.toml --check-files`，确认 CA 和 DNS 环境变量已配置。重启服务端加载策略。主机名全局唯一，最多 128 条授权；同一服务在改域后可为旧主机和新主机分别保留精确授权。厂商托管区域 `zone` 可以是入口区域的父域。DNSPod 使用 `provider = "dnspod"`，Cloudflare 使用 `provider = { cloudflare = { zone_id = "实际区域ID" } }`。A 和 AAAA 必须在入口地址列表内。CNAME 目标使用小写完整域名，解析出的全部地址都必须通过入口允许列表检查。
3. 在 Services 页选中公网检查及对应区域，再勾选托管 DNS。也可在服务 JSON 中设置 `"publication":{"mode":"managed","zone":"apps.example.com"}`。服务 ID、客户端 ID、主机名和入口区域必须与本地授权一致。预检模式会访问目标网关和云厂商查询接口，显示预检通过或冲突，保留现有记录。
4. 确认是隔离测试区域并需要真实创建时，管理员才可在本地设置 `apply = true`、授予最小必要的写权限并重启。**重启后已有匹配的 managed 服务就会自动执行**。新建服务、编辑、导入、手动重试和周期检查均可触发发布。只勾选 external 不会触发写入。面板无法修改本地授权、目标或云凭据。

服务端先确认 Connector 已应用当前版本并注册路由，随后直接连接配置目标，使用服务域名校验证书并向服务路径发送 HEAD。全部目标通过后才查询同名记录，创建前再次核对配置版本和注册实例。自动创建默认不接管任何已有记录；字段完全一致的单条记录只能由全局 admin 在厂商回读后显式接管，见下文。厂商回读须与本地记录 ID 和内容一致，服务域名解析结果须落在先前验证过的目标内，最后再次验证 HTTPS 入口。预检和最终入口检查分别受 `timeout_secs` 限制，单次云 API 请求上限 10 秒。云厂商查询错误、限流及解析等待会退避重试，通常从 15 秒起，带随机抖动、上限 15 分钟，厂商要求更长等待时以其为准。重试时间随观测结果保存，手动重试也受限制。

`service-dns.json` 保存创建意图、服务代次、记录 ID、目标快照和清理退避。停服备份时将其与 `services.json`、`server.toml` 一并保护，服务导出不包含该文件。只有一个进程可管理同一份状态。创建结果不确定时停止重复创建，先在厂商侧检查记录，不要删除状态文件来重试。切换到 external、清空 publication、关闭总开关或删除服务都会默认保留远端记录。已提交给厂商的请求无法撤回。当前不自动改写已有记录或接管外部证书管理器的续期任务。

#### 显式接管已有精确记录

只有全局 admin 可以接管，自动发布与管理服务编辑都不会隐式取得已有记录所有权。本地授权必须 `apply = true`，服务使用匹配的 managed 发布；Connector 短时离线不阻止管理员登记所有权，但后续发布检查仍需恢复在线。

1. Services 页在托管状态的 `provider_conflict` 记录上显示“接管已有记录”，或由管理员调用 `POST /api/v1/services/{id}/publish/adopt/preview`。预览只向已配置的厂商 API 查询，不写任何状态；仅当返回唯一记录且类型、内容、TTL、线路、代理和启用状态完全符合本地授权时，才显示厂商记录 ID 与当前服务目录 revision。
2. 管理员核对主机、记录 ID 和目标后调用 `POST /api/v1/services/{id}/publish/adopt`，请求体包含预览返回的 `record_id` 与 `catalog_revision`。目录 revision 变化、记录 ID 不符、多条记录、内容/TTL 不同、已由 intrax 持有或其他操作正在进行时拒绝，不自动修改记录。
3. 确认后再次查询厂商并要求相同 ID 与字段，然后以 `Owned + Retain` 保存服务、主机、策略快照和当前代次。该项不创建、不删除、不改写 DNS，也不预先确认清理；之后删除服务仍需管理员在受控清理界面单独确认。重复提交同一已接管记录是幂等的。

字段不一致的同名记录不能接管；请先在云厂商处备份、人工修正或删除该外部记录，再重新预览。当前仍不自动改写已有记录，也不接管外部证书管理器的续期任务。

### 托管服务的原生 ACME 证书（v0.18 开发中）

已有 nginx、acme.sh 或其他外部证书管理器时继续使用 `certificate = "existing"` 和 external 模式。原生 ACME 仅用于明确由 intrax 管理共享 HTTPS 终结证书、且需要为托管服务补充 DNS-01 SAN 的场景。

服务端需先启用 `[acme]`、选择 `challenge = "dns-01"` 并保留至少一个基础域名。随后在具体的 `[[service_publication.managed_records]]` 授权中设置 `apply = true` 和 `certificate = "acme"`。匹配的服务必须实际存在并使用相同区域的 managed 发布和 HTTPS 终结。仅写成 `allow_cleanup = true`、只处于预检模式或服务不存在时不会签发新域名。

`acme.domains` 是始终保留的基础集合。后台最多每 60 秒根据活动服务的当前路由主机重新计算所需名字，只为当前域名对应的授权，或显式设置 `preprovision = true` 的待切换授权签发；同一服务保留的旧域名授权不会继续扩展 SAN。未被基础名字精确覆盖或单个通配符 `*.example.com` 覆盖的上述主机加入共享证书；已有通配符不会展开成具体 SAN。基础域名与活动 ACME 授权合计最多 100 个，超出时配置校验失败。域名增加不会触发额外独立账户或竞争续期任务，仍由同一个共享证书续期任务处理。

启动时有效的原证书与私钥若配对正常会先继续服务，扩展 SAN 在后台签发。DNS-01 新证书写入前会核对叶子 SAN、有效期和私钥配对，安装失败保留旧密钥或恢复它。签发后如果加载失败，后台只重试热加载，不会重复向 CA 下单。为新托管域名发布 DNS 前，入口实际返回的叶子证书指纹还必须与 intrax 刚写入的共享证书一致，否则保持等待而不会提前开通解析。删除服务或撤销授权不会立即重签或缩小 SAN，证书按正常续期窗口处理，也不会自动吊销。切换前备份证书存储并停止其他会写同一文件的续期任务。

### 受控 DNS 资源清理（v0.18 开发中）

删除服务默认只停止路由并保留 DNS、证书和续期任务。只有本地授权显式设置 `apply = true` 与 `allow_cleanup = true`，并且厂商记录仍与 intrax 保存的所有权快照一致时，才可清理。可清理对象包括两类。第一类是已从目录移除的原服务；第二类是仍在运行的服务的旧域名，但当前目录版本必须已改用另一个 managed 域名、新域名对应的授权存在且 `apply = true`、新入口发布状态为 `ready`，同时旧主机名已不再被任何服务路由引用。后台重试同样要求新入口状态保持有效；服务离线、观测过期或目录变化会撤销已保存的删除意图。

清理只能由全局 admin 发起。Services 页底部的记录区域或 `GET /api/v1/services/dns-cleanup` 只展示可确认或等待重试的记录；`POST /api/v1/services/dns-cleanup` 必须回传主机、服务、客户端、厂商记录 ID、原服务代次和当前目录版本。Operator、viewer 和受 scope 限制的 admin 均不可见也不可调用。界面确认前会再次显示影响的主机名。

确认后先持久化删除意图，再查询厂商。厂商必须返回唯一的同名、同记录 ID、内容、TTL、线路和启用状态均相符的记录，才发送删除。手工改过内容、TTL、线路或替换记录 ID 会显示冲突并保留记录。运行中服务的旧域名在清理列表中标记为旧域名，并要求额外确认。目录版本变化、同一 ID 被重建、新入口不再就绪或出现覆盖旧主机名的新路由时，后台会撤销尚未完成的意图并回到保留状态，需要管理员重新核对确认。

失败重试从 15 秒起按随机抖动指数退避至 15 分钟，厂商明确要求更长等待时遵守其提示，持久上限为一天。重启后只恢复仍满足目录版本与安全条件的删除意图。关闭 `service_publication.enabled` 会暂停所有写入，包括已确认的清理；Services 页和 `GET /api/v1/services/dns-cleanup` 仍以只读清单列出 intrax 保存所有权的记录及其使用中、已保留或清理暂停状态，不提供删除按钮。重新启用时仍按同一快照复核。清理只删除明确属于 intrax 的单条记录，不接管、改写或批量扫描外部记录，也不会删除共享证书或调用吊销接口。

运行中服务改域前先在本地授权中同时保留旧主机和拟用新主机两条记录，并仅为拟用主机设置 `preprovision = true`。管理员可先在 Services 页点击该主机的“预创建”按钮，或调用 `POST /api/v1/services/{id}/publish/preprovision`，请求体给出新主机和当前目录 revision。操作要求旧服务已有在线 Connector、当前配置和应用结果一致、新授权为 `apply = true` 且 `preprovision = true`。检查经现有服务目标复用当前路由路径，以新域名作为 SNI/Host 完成 TLS 和 HEAD 验证，然后创建并核验新 DNS；不会切换当前服务路由或覆盖旧解析。原生 ACME 会因 `preprovision = true` 先把新主机加入共享证书。每主机 10 秒内只允许一次准备尝试，并与发布任务共享并发额度。

预创建返回 `ready` 后，管理员再修改服务域名并等待当前路由的新发布检查完成。旧解析原样保留，新域名 `ready` 后可按上文单独确认清理旧域名。改域完成后应移除新授权的 `preprovision` 或将其保留为当前主机授权，避免不需要的旧待切换授权继续进入 ACME SAN。预创建不自动执行服务域名切换或旧记录删除，因此实际切换瞬间仍需维护安排；若使用外部证书，必须先由外部管理器让证书覆盖新主机。

### 服务治理状态备份与恢复（v0.18 开发中）

`state-backup` 和 `state-restore` 管理 `services.json`、`service-dns.json` 与 `service-publication.json` 的一致快照。先正常停止服务端，再执行备份或恢复；运行中虽然会进行两次读取比对并在变化时拒绝，但独立原子文件的两次比对不能代替停服，不能保证比对窗口之后没有新写入。

```bash
intrax-server state-backup server.toml /var/backups/intrax-state
intrax-server state-restore /var/backups/intrax-state server.toml --force
```

备份目录保存 `manifest.json` 及 `control/` 下的服务目录、DNS 所有权日志和发布观测。仅接受普通文件且每文件不超过 8 MiB；输出目录非空时默认拒绝，`--force` 才重建，输出目录包含配置目录时拒绝。快照不包含 `server.toml`、dashboard/OIDC token、客户端注册文件、DNS/ACME 云凭据、证书或私钥。ACME 证书和账户仍须单独保护；恢复环境缺少证书时按本地证书配置和原生 ACME 流程处理，不能把状态快照当作证书备份。

恢复前先校验全部文件的固定路径、大小、SHA-256，服务目录按目标配置的区域、静态隧道和文件路径重新验证，DNS 日志与发布观测按各自 schema 验证；任一失败不写入目标。当前目标文件存在时默认拒绝；`--force` 才替换快照包含的文件，并把快照未包含但目标已有的 `service-dns.json` 或 `service-publication.json` 归档为同目录的 `*.pre-restore-*`，避免旧所有权或旧观测静默残留。Unix 权限设为 0600。

恢复会保留 DNS 记录所有权与厂商记录 ID，但将所有 `Deleting`/待清理动作转为 `Owned` + `Retain`，清零退避时间和失败计数。**旧备份中的删除确认不会在恢复后自动执行**，即使总开关仍开启；管理员必须基于恢复后的版本重新确认。`Creating` 等结果不确定状态保持原样，仍禁止自动重放。恢复后启动服务，检查服务目录、只读 DNS 资源清单、发布状态、审计和健康结果，再决定是否重新发布或清理。

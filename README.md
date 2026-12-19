# intrax

内网穿透 / 反向隧道工具：将内网服务通过一条受 TLS 保护的控制通道暴露到公网服务器。
支持 TCP、UDP（含 QUIC 原生 datagram）、HTTP/HTTPS（按域名路由 + 服务端 TLS 终结）。

- 传输层：`tcp` 或 `quic`（QUIC 下 UDP 隧道走原生 datagram，零额外封装）；v0.7 支持 TCP 数据面多路复用（协议 v1.3，`data_mux="auto"`，默认 `off`）
- 加密：双向 TLS（mTLS），客户端必须持有 CA 签发的客户端证书
- Linux 加速（v0.3，默认关闭）：kTLS TLS1.3 数据面卸载与 `splice(2)` 零拷贝 relay，启动探针验证并支持逐流回退用户态 TLS
- 多路复用、零信任与高可用（v0.7，默认安全回退）：TCP 数据面 mux（`intrax-mux` ALPN、流控/回退）、客户端凭据注册表/TOFU/隧道 ACL、访客 IP CIDR/Basic Auth、`[[servers]]` 多服务端故障转移/自动回切、客户端/服务端完整热轮换（含 QUIC 证书）与基准回归/GPG 签名工程
- 生产收口、ACME 与可观测增强（v0.8，默认关闭）：ACME HTTP-01 自动签发/续期并热替换 HTTPS 终结证书（`[acme]`）、可选 OTLP/HTTP JSON 指标与 span 导出（`[telemetry]`，保留 Prometheus）、客户端/服务端 mux 流级观测与 fuzz/压力测试、公开仓库 artifact attestations 与 Dependabot/安全文档
- 访客安全分享与请求观测（v0.9，默认关闭）：HTTP 访问策略 v2（方法白名单、按访客 IP 请求限速、与 IP/Basic/分享统一检查顺序）、临时分享链接与访客会话（`[share]`、`shares.json`、TTL/次数/撤销、面板/CLI/API）、HTTP/HTTPS 终结请求观测 Inspector（`[inspector]` 有界内存缓冲、脱敏 Header/query 剥离、过滤 API、面板/指标）
- HTTP/2/gRPC、隧道分组与实时观测（v0.11，协议 v1.4）：HTTPS ALPN `h2`（默认开启 h2+http/1.1，明文 h2c 默认关闭）终结与 HTTP/1.1 上游翻译/按隧道 `upstream_http2` h2c 上游；`group` 多成员隧道负载均衡（`[lb]` round_robin/least_connections、被动失败摘除/冷却/half-open、可选主动 HTTP/TCP 健康探测、成员健康 API/指标/面板）；ACME DNS-01 本地 hook 与通配符证书；Inspector SSE 实时流/服务端 CSV/JSONL 导出、W3C Trace Context（`[telemetry] trace_context`）与 `intrax-server/client config validate --check-files`
- 访客 OIDC/SSO 与完整 HTTP/1.1 代理（v0.10，默认关闭）：HTTP/HTTPS 终结路径改为完整 HTTP/1.1 keep-alive 代理（逐请求鉴权/限速/分享/OIDC/Inspector、流式 CL/chunked body、`Expect: 100-continue`、`101`/WebSocket Upgrade 透传、每上游请求独立 flow + `Connection: close`）；路径前缀与通配符域名路由（`app.example.com/docs`、`*.example.com`）及请求/响应 Header 策略；访客 OIDC/SSO 认证（`[oidc]` Authorization Code + PKCE、Discovery/JWKS、RS/ES/EdDSA ID Token 验签、邮箱/域名/组白名单、面板/指标/展示）
- HTTP/3 终结与运维补强（v0.13，协议仍 v1.4）：`[http3]` QUIC/h3 访客终结（TLS 1.3 + ALPN h3，默认关闭、需与 `https_port` 同端口；复用策略/Share/OIDC/Inspector/上游 h1/h2 与连接池；Alt-Svc 注入、连接/流指标、`/api/v1/system.http3` 与 System 卡片、证书热替换）；ACME DNS-01 新增 `rfc2136`（UDP UPDATE + RFC 8945 TSIG hmac-sha1/256/512，环境变量 base64 密钥）；告警 webhook 可选 HMAC-SHA256 签名（`X-Intrax-Timestamp`/`X-Intrax-Signature`）；`intrax-bench` 新增 `target --proto h3` 与 `load --workload h3`
- HTTP/3 与运维补强 v0.13.1 补丁：ACME RFC 2136 provider 校验记录归属配置 zone、随机 DNS 请求 ID、完整 mock ACME + 独立 mock UDP RFC2136/TSIG 签发 e2e（通配符/REFUSED 映射）；告警签名重试复算测试；HTTP/3 流取消清理 e2e；无协议/配置默认值变更
- v0.13.2 补丁：修复 HTTP/3 优雅关闭末段响应被 QUIC `CONNECTION_CLOSE` 丢弃的竞态（在途请求结束后短暂 flush 再关闭）；HTTP/3 请求头上限与 h2 对齐（99 请求头+Host，超出 431）；Alt-Svc 同步覆盖 h2 WebSocket 200 响应；新增 HTTP/3 优雅关闭在途请求、完整 OIDC 登录/回调/登出与 ARM64 VM 验证
- 前端面板多语言（v0.14.0）：内置简体中文（`zh-CN`）与英文（`en`），按浏览器语言自动检测或通过 Header 语言菜单即时切换并持久化到 `localStorage["intrax_locale"]`，同步 `<html lang>`；覆盖服务端/客户端全部页面、状态/错误提示、表单与无障碍标签，配置键/API 字段与 CSV 列名保持原样；无新增前端依赖，协议/配置默认值不变
- 客户端零信任接入与证书自动轮换（v0.15.0，默认关闭，协议仍 v1.4）：`[enrollment]` 独立 TLS 1.3 监听（ALPN `intrax-enroll`、可选客户端证书 + 一次性加盐哈希注册令牌）与 `[rotation]`；`intrax-client enroll` 本地生成 P-256 密钥/CSR 获取客户端证书与每客户端 token，`renew`/后台任务在临期前 mTLS 续期并原子替换证书/私钥后重连（活跃会话不受影响，旧证书拒绝新建连）；`clients.json` 增加 `cert_not_after`，面板 Clients 页新增「注册令牌」tab 与证书到期状态，System 页新增 Enrollment 卡片；CLI/API/指标/审计同步，需 `auth.mode="registry"` 且取得 `ca.key`
- v0.15.1 收口补强：Enrollment 连接层 TLS/ALPN/无效帧/超时失败纳入指标、审计与来源 IP 限速（`internal` 响应脱敏）；算法覆盖测试补齐（P-384/Ed25519 接受、RSA 拒绝）；`intrax-client enroll` 端口预检/下一步提示与轮换告警改进；客户端面板新增 `/api/v1/system.rotation` 与 System「客户端证书自动轮换」卡片（含最近检查/成功/错误与证书到期，错误脱敏路径/token）；Clients 证书剩余天数与注册令牌字段/复制反馈；修复客户端 System 页误显示服务端 Enrollment 卡片
- v0.15.2 轮换可靠性与指标完善：`intrax-client renew` 与 `[rotation]` 按 `[[servers]]` priority 依次尝试所有服务端（各用 per-server token/顶层 token），主服务端续期失败自动回退备用；失败后最多 60 秒快速重试（成功恢复配置检查周期）；客户端新增 Prometheus/OTLP 轮换指标（enabled/failed/last_check/last_success/cert_not_after）；服务端 Enrollment 摘要补充证书有效期/默认令牌 TTL/令牌与连接上限并显示在 System 卡片，Prometheus 新增已签发/临期客户端证书 gauge
- 版本可观测性（v0.4）：协议 v1.2 可选交换客户端/服务端版本与平台、构建元数据与 `/api/v1/system`、`/api/v1/tunnels`、System 页面及更丰富的运维面板
- 安全边界、热轮换与运维闭环（v0.6）：客户端 `client_id` 证书指纹绑定、面板 viewer/admin 多角色、服务端/客户端证书与 token 热轮换、Webhook/SMTP 主动告警、账本审计备份恢复、Playwright E2E 与发布签名证明/跨版本 CI
- 生产可靠性与运维加固（v0.5）：客户端 fastpath/运行时指标补齐、限额热更新即时唤醒、审计日志按大小轮转（默认 64 MiB × 5）与 CSV/JSONL 导出、server/client 深度 `/readyz` 检查、协议 v1.1 兼容回归；另含证书有效期解析/告警、面板与控制端口握手鉴权失败限速、账本/审计存储占用观测、前端路由拆包与 Linux 基准脚本
- 可选实验特性：`io-uring` feature 仍为实验模块，不参与生产数据面

文档：[使用指南](docs/usage.md) · [协议参考](docs/protocol.md) · [开发与发布流程](docs/development-workflow.md) · [路线图](docs/roadmap.md) · [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [v0.2 设计](docs/superpowers/specs/2026-12-18-v0.2-operability-design.md) · [v0.3 Linux 优化设计](docs/superpowers/specs/2026-12-18-v0.3-linux-optimization-design.md) · [v0.4 可观测性与 Web 设计](docs/superpowers/specs/2026-12-18-v0.4-observability-web-design.md) · [v0.5 可靠性与运维加固设计](docs/superpowers/specs/2026-12-18-v0.5-reliability-ops-design.md) · [v0.6 安全边界与性能门禁设计](docs/superpowers/specs/2026-12-18-v0.6-security-perf-design.md) · [v0.7 高速多路复用与零信任多租户设计](docs/superpowers/specs/2026-12-18-v0.7-mux-zerotrust-design.md) · [v0.8 生产收口与 ACME 设计](docs/superpowers/specs/2026-12-18-v0.8-production-acme-design.md) · [v0.9 访客分享、访问策略与请求观测设计](docs/superpowers/specs/2026-12-18-v0.9-access-inspector-design.md) · [v0.10 身份感知访客认证与完整 HTTP/1.1 代理设计](docs/superpowers/specs/2026-12-18-v0.10-oidc-http-proxy-design.md) · [v0.11 HTTP/2、隧道分组与自动化设计](docs/superpowers/specs/2026-12-18-v0.11-http2-tunnel-groups-design.md) · [v0.13 HTTP/3 与运维补强设计](docs/superpowers/specs/2026-12-19-v0.13-http3-ops-design.md) · [v0.13 验证记录](docs/experiments/2026-12-19-v0.13-http3-ops-validation.md) · [v0.14 前端多语言设计](docs/superpowers/specs/2026-12-19-v0.14-frontend-i18n-design.md) · [v0.14 验证记录](docs/experiments/2026-12-19-v0.14-frontend-i18n-validation.md) · [变更日志](CHANGELOG.md) · 配置示例：[server](packaging/server.toml.example) / [client](packaging/client.toml.example)

---

## 1. 构建

环境要求：

- **Rust 1.88+**（MSRV 见根 `Cargo.toml` 的 `[workspace.package]`；`rust-toolchain.toml` 默认使用 stable）
- C 编译器（`cc`），用于构建 `ring`；不依赖 `aws-lc-rs` / `cmake`
- 首次构建或前端输入有变更时需 Node.js + npm（或 Vite+ `vp`）自动构建 `web/`；已有最新 `web/dist` 时可跳过
- 依赖版本与共用特性统一在根 `Cargo.toml` 的 `[workspace.dependencies]` 管理，CI 与发布统一带 `--locked`

```bash
# 本机原生构建
cargo build --release --locked -p intrax-server -p intrax-client

# 本机检查（与 CI 一致）
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# macOS → Linux 交叉编译（需 zig + cargo-zigbuild）
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu -p intrax-server -p intrax-client
# 启用 io_uring splice 卸载（feature 定义在 intrax-io）
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu \
  -p intrax-server -p intrax-client --features intrax-io/io-uring
# 或直接使用脚本：scripts/cross-build.sh

# 发布（cargo-dist，见第 6 节）
cargo dist build --tag=v0.11.0
```

产物：`target/{debug,release}/intrax-server` 与 `target/{debug,release}/intrax-client`。

---

## 2. 生成证书与 Token

证书体系由一条命令一次性生成（自带自签名 CA，签发服务端 + 客户端证书）：

```bash
intrax-server gencert ./certs
# 生成：
#   ca.crt         共享根 CA（双方都要用）
#   ca.key         共享 CA 私钥（仅服务端/离线备份；v0.15 enrollment 签发用，权限 0600）
#   server.crt/server.key   服务端身份（仅服务端用）
#   client.crt/client.key   客户端身份（仅客户端用）
#   token.txt      注册 Token（非证书）
```

- 服务端需要：`ca.crt`、`server.crt`、`server.key`、`token.txt`（启用 v0.15 `[enrollment]` 时另需 `ca.key`）
- 客户端需要：`ca.crt`、`client.crt`、`client.key`、`token.txt`
- 私钥文件（`ca.key`/`server.key`/`client.key`/`token.txt`）在 Unix 上为 0600；`ca.key` 只留在服务端/离线备份，不得分发给客户端，权限过宽会使 `[enrollment]` 启动失败

`ca.crt` 在两端必须是同一次 `gencert` 产出的同一文件（服务端用它校验客户端证书，客户端用它校验服务端）。
把 `token.txt` 的内容填到 **服务端和客户端配置里相同的 `token` 字段**。

---

## 3. 服务端配置（`server.toml`）

字段（严格模式，`deny_unknown_fields`，只允许下列键）：

| 字段                 | 类型    | 说明                                         |
| -------------------- | ------- | -------------------------------------------- |
| `bind`               | string  | 监听地址，如 `0.0.0.0`                       |
| `control_port`       | u16     | 控制/数据复用端口（TLS，ALPN 区分）          |
| `tls_cert_path`      | string  | 服务端证书                                   |
| `tls_key_path`       | string  | 服务端私钥                                   |
| `ca_cert_path`       | string  | 根 CA（用于校验客户端证书，强制 mTLS）       |
| `token`              | string  | 注册 Token，须与客户端一致                   |
| `transport`          | string  | `tcp`（默认）或 `quic`                       |
| `http_port`          | u16?    | 访客侧 HTTP 监听端口（域名路由用）           |
| `https_port`         | u16?    | 访客侧 HTTPS 监听端口（TLS 终结用）          |
| `https_cert_path`    | string? | HTTPS 终结证书；缺省复用 `tls_cert_path`     |
| `https_key_path`     | string? | HTTPS 终结私钥；缺省复用 `tls_key_path`      |
| `dashboard_port`     | u16?    | metrics 仪表盘端口                           |
| `dashboard_bind`     | string? | 面板绑定地址，默认 `127.0.0.1`               |
| `dashboard_token`    | string? | 面板鉴权 Token；非 loopback 绑定时必填       |
| `ledger_dir`         | string? | 流量账本目录；缺省则仅进程内计量（不持久化） |
| `ledger_flush_secs`  | u64?    | 账本 flush 周期（秒），默认 60               |
| `ledger_retain_days` | u32?    | 账本保留天数；缺省不自动清理                 |
| `audit_log`          | string? | 审计日志 JSONL 路径；缺省关闭审计            |
| `audit_max_bytes`    | u64?    | 审计单文件上限（字节），默认 64 MiB；`0` 关闭轮转 |
| `audit_max_files`    | u32?    | 审计保留文件数（含当前，1..=100），默认 5；轮转为 `.1..N` |
| `[auth]`             | table?  | v0.7 客户端认证：`mode = "legacy|registry"`，registry 需 `registry_file`（clients.json） |
| `[access.tunnels."<id>"]` | table? | v0.7/v0.9/v0.10 访客访问策略：`allow_cidrs`/`deny_cidrs`（v4/v6 CIDR，deny 优先）、HTTP/HTTPS 终结 Basic Auth（argon2id/bcrypt 哈希）、v0.9 `allow_methods`/`rate_limit_rps`/`rate_limit_burst`/`require_share`、v0.10 `require_oidc` 与请求/响应 Header 策略（`set_request_headers`/`remove_request_headers`/`set_response_headers`/`remove_response_headers`；仅 HTTP/HTTPS 终结生效，顺序 IP→方法→限速→Basic→Share→OIDC→准入）；`[access] trusted_proxies` 可配置可信代理 CIDR 以信任其 `X-Forwarded-For`；HTTP/HTTPS 键支持 `host/path` 路径前缀与 `*.example.com` 通配符；v0.12 HTTP/HTTPS 键新增 `upstream_pool`(off/on) 与 `connect_hosts`(仅 `tcp:<port>` 键，CONNECT 目标主机白名单，精确或 `*.` 通配) |
| `[http2]`            | table?  | v0.11/v0.12 HTTP/2/gRPC 终结：`enabled`(默认 true)/`enable_h2c`(默认 false)/`max_concurrent_streams`/`max_header_list_size`/`upstream_handshake_timeout_secs`/`enable_connect_protocol`(v0.12 h2 WebSocket，默认 false)/`websocket_idle_timeout_secs`(3600, 10..=86400)/`enable_connect_tunnel`(v0.12 CONNECT 隧道，默认 false)；需重启 |
| `[http3]`            | table?  | v0.13 HTTP/3（QUIC）访客终结（默认关闭）：`enabled`(默认 false，启用需 `https_port` 且 `port == https_port`)/`port`(443)/`max_concurrent_streams`(128, 1..=1024)/`max_connections`(1024, 1..=65535)/`idle_timeout_secs`(30, 5..=300)/`advertise_alt_svc`(true)；需重启（证书热重载仍生效） |
| `[lb]`               | table?  | v0.11 隧道分组负载均衡与健康检查：`strategy`(round_robin/least_connections)/`max_members`/`failure_threshold`/`cooldown_secs`/`health_interval_secs`(0 关闭主动探测)/`health_timeout_secs` 与 `[lb.tunnels."http:..."]` `health_path`/`health_expected_status_min/max`；需重启 |
| `[upstream_pool]`    | table?  | v0.12 上游连接复用池（默认关闭；按隧道 `upstream_pool="on"` 启用）：`max_idle_per_tunnel`(8)/`max_conns_per_tunnel`(64)/`max_streams_per_conn`(100)/`idle_timeout_secs`(60)/`max_lifetime_secs`(600)/`drain_timeout_secs`(5)；需重启 |
| `[acme]`             | table?  | v0.8/v0.11/v0.12 ACME 自动证书（默认关闭）：`enabled`/`domains`/`email`/`directory_url`/`storage_dir`/`renew_before_days`/`check_interval_secs`/`timeout_secs`/`eab_kid`/`eab_hmac_env`/`challenge`(http-01/dns-01)/`dns_provider`(hook/cloudflare/alidns/dnspod/rfc2136)/`dns_hook`/`dns_timeout_secs`/`dns_propagation_secs`/`dns_hook_timeout_secs` 与 `[acme.dns] zone`（rfc2136 需 `[acme.dns.rfc2136]` 的 `server`/`tsig_key_name`/`tsig_algorithm`/`tsig_secret_env`/`ttl`）；http-01 需 `http_port`+`https_port`，dns-01 仅需 `https_port` 且支持通配符 |
| `[telemetry]`        | table?  | v0.8/v0.11 可选 OTLP/HTTP JSON 导出（默认关闭）：`enabled`/`otlp_endpoint`/`service_name`/`headers_env`/`interval_secs`/`timeout_secs`/`trace_context`(off/propagate/generate) |
| `[share]`            | table?  | v0.9/v0.10 临时分享链接与访客会话（默认关闭）：`enabled`/`registry_file`/`max_ttl_secs`/`session_ttl_secs`/`max_sessions`/`cookie_secure`/`public_http_port`/`public_https_port`（公开链接端口，默认省略 80/443）；需重启 |
| `[inspector]`        | table?  | v0.9 HTTP 请求观测 Inspector（默认关闭）：`enabled`/`max_events`/`capture_headers`/`strip_query`；需重启 |
| `[oidc]`             | table?  | v0.10 访客 OIDC/SSO 认证（默认关闭）：`enabled`/`issuer_url`/`client_id`/`client_secret_env`/`scopes`/`allowed_emails`/`allowed_domains`/`allowed_groups`/`groups_claim`/`session_ttl_secs`/`max_sessions`/`cookie_secure`；需重启 |
| `data_mux`           | string? | TCP 数据面多路复用 `off`（默认）/`auto`；双方 auto 且协议 v1.3 协商成功启用 |
| `data_mux_connections` | u32?  | mux 持久连接数上限 1..=16，默认 4（服务端为每会话连接上限） |
| `data_mux_streams`   | u32?    | 单条 mux 连接最大流数 1..=4096，默认 512（协商取双方较小值） |

> **客户端零信任接入与证书轮换（v0.15）**：`[enrollment] enabled=true` 时服务端另启独立 TCP TLS 1.3 监听（默认 `port=7443`，ALPN `intrax-enroll`；关闭默认），要求 `[auth] mode="registry"`、`registry_file`、`token_file`（`enrollment.json` 0600，仅存加盐哈希）与 `ca_key_path`（默认 0600；仅支持 ECDSA P-256/P-384 或 Ed25519 CA，不支持 RSA）。`intrax-server enroll create <client_id>` 生成一次性令牌（默认 TTL 1800s、`max_uses=1`，支持 `--ttl-secs`/`--max-uses`/`--allow`/`--replace`/`--client-expires-at`；明文仅显示一次）；客户端 `intrax-client enroll --server <host> --enrollment-port 7443 --ca-cert ca.crt --client-id <id> --token <token>|--token-file <path> --out-dir <dir> [--server-name <name>] [--config-out client.toml]` 本地生成 P-256 密钥/CSR，经 TLS 1.3 + 服务端证书校验（`--ca-cert`）获取新客户端证书与每客户端 token；`--config-out` 可生成含 `[rotation] enabled=true` 的 `client.toml`。已启用客户端可使用 `intrax-client renew --config client.toml [--port 7443]` 或 `[rotation] enabled=true`（默认关闭；`renew_before_days=14`、`check_interval_secs=3600`）用当前证书 mTLS + token 续期，服务端校验当前指纹后原子更新 `clients.json` 的指纹与 `cert_not_after`；普通续期不踢活跃会话，旧证书无法新建连接；重注册 `--replace` 会踢该客户端旧会话。`client.crt/client.key/client.token` 与生成的 `client.toml` 在 Unix 上为 0600（证书 0644），已存在时拒绝覆盖（除 `--force`）。[rotation] 变更可经 SIGHUP 生效并唤醒检查；[enrollment] 变更需重启。详见 [使用指南](docs/usage.md) 与 [配置示例](packaging/server.toml.example)。
>
> `[limits]` 除 `default`/`tunnels`（隧道作用域）外，还支持 `client_default`/`clients`（客户端作用域，仅配置了稳定 `client_id` 的会话生效）。v0.6/v0.7 起 SIGHUP/面板 reload 热更新证书（TLS/HTTPS/CA/QUIC）、注册 token、`[identity]`、`[[dashboard_tokens]]`、`[limits]`、`[alerts]`、`[access]`（新连接/新请求生效，旧连接保持）、`ledger_flush_secs` 与 `clients.json` 注册表；QUIC 与 HTTP/3 经 `Endpoint::set_server_config` 轮换证书且不中断旧连接（HTTP/3 新连接用新证书，旧连接保持）；审计轮转/日志路径、bind/端口、`auth` 模式/registry_file、`data_mux*`、`transport`、`[linux]`、`[acme]`、`[telemetry]`、`[share]`、`[inspector]`、`[oidc]` 等需重启（reload warnings 明确提示）。客户端 SIGHUP 重新加载凭据、多服务端列表、failover/failback 与 data_mux/面板 tokens 后重连生效；`[telemetry]` 变更需重启。
>
> **ACME 自动证书（v0.8）**：`[acme] enabled=true` 时为 HTTPS 访客终结（`https_port`）通过 HTTP-01 自动签发/续期证书；`http_port` 用于响应 `/.well-known/acme-challenge/<token>`（不进入隧道路由/ACL/计数），证书与账号密钥以 0600 原子写入 `storage_dir`（`account.json`/`cert.pem`/`key.pem`），单次 ACME 操作受 `timeout_secs` 限制；需要外部账户绑定的服务商可配置 `eab_kid` 与 `eab_hmac_env`（成对，HMAC 密钥经环境变量 base64url/base64 提供，不写入配置）；续期成功后自动热替换 HTTPS 终止证书；控制面 mTLS/QUIC 仍使用内部 CA 的 `tls_cert_path`/`ca_cert_path`，不会被 ACME 覆盖。状态与指标见 `/api/v1/system.acme`、`intrax_acme_*`、System 页「ACME 自动证书」卡片，admin 可点击「立即检查/续期」或调用 `POST /api/v1/acme/renew` 触发一次强制续期（审计 `acme.renew_requested`）。首次无有效证书启动时需可绑定 `http_port`，失败则启动失败并输出原因。
>
> **OpenTelemetry 导出（v0.8）**：`[telemetry] enabled=true` 且配置 `otlp_endpoint` 时，server/client 周期向 `<endpoint>/v1/metrics` 与 `/v1/traces` 发送 OTLP/HTTP JSON（默认 15s 一次，默认关闭）；导出主机/进程、运行态、mux/fastpath、隧道/客户端与 ACME 指标，以及 session/flow/mux/config.reload/acme/failover spans（有界队列、丢弃计数、不阻塞热路径）。可选 `headers_env` 指向环境变量（`key=value,key2=value2`，`%XX` 编码值）附加 collector 认证头，避免写入配置文件；退出时尽力发送已排队 span（受单次 timeout 限制）。状态见 `/api/v1/system.telemetry`（含 `headers_env`/`headers_configured`）、`intrax_telemetry_*` 与 System 页「OpenTelemetry 导出」卡片；`[telemetry]`/`[acme]` 变更需重启，续期证书热轮换不受影响。
>
> **访客访问策略 v2 与临时分享（v0.9）**：`[access.tunnels]` 新增 `allow_methods`（405 + `Allow`）、`rate_limit_rps`/`rate_limit_burst`（每访客 IP 请求令牌桶，429 + `Retry-After`）与 `require_share`。`[share] enabled=true` 后可经 CLI `intrax-server share --config server.toml create --tunnel https:app.example.com --ttl 3600 [--max-uses N] [--label TEXT] [--path-prefix /docs]`、`list`/`revoke` 或面板 Shares 页 / `GET|POST /api/v1/shares`、`POST /api/v1/shares/{id}/revoke`（admin，viewer 403）生成一次性链接；服务端仅在 `shares.json`（0600、mtime 热加载）保存 token SHA-256，访问 `/.well-known/intrax/share/<token>` 兑换 HttpOnly 会话 Cookie（TTL 受链接有效期与会话上限约束；过期/撤销/达上限即失效），并写 `share.redeem` 审计与 `intrax_share_*` 指标；可选 `path_prefix`（`--path-prefix /docs`）把链接限定到隧道内子路径，默认跳转到该前缀且会话仅在范围内有效；路径前缀隧道 `http:app.example.com/docs` 的保留兑换路径为 `http://app.example.com/docs/.well-known/intrax/share/<token>`（`next`/`path_prefix` 必须位于隧道路径前缀内），非 80/443 端口可通过 `[share] public_http_port/public_https_port` 写入链接。`[access] trusted_proxies` 仅对来自可信代理的 HTTP/HTTPS 终结请求解析 `X-Forwarded-For` 作为有效访客 IP（用于 IP ACL/限速/分享兑换限速/审计/Inspector/上游转发头），直连请求的 XFF 仍被剥离，HTTPS 透传无法解析 HTTP 仍按对端 IP 处理。v0.10 起 HTTP/HTTPS 终结流统一由完整 HTTP/1.1 代理处理（keep-alive 逐请求鉴权、流式请求/响应体、Upgrade 透传），每个上游请求仍使用独立 flow 且 `Connection: close`；HTTPS 透传（`tls_terminate=false`）不支持 HTTP-only 策略/分享/OIDC。`require_share` 支持根精确 host 与路径前缀隧道（不支持通配符，分享链接需要具体主机）；`require_oidc` 支持根精确、路径前缀与通配符隧道（保留端点相对隧道路径前缀执行）。
>
> **HTTP 请求观测 Inspector（v0.9）**：`[inspector] enabled=true` 后在内存环形缓冲（默认 500 条，不落盘）记录 HTTP/HTTPS 终结请求的方法、host、path（`strip_query=true` 默认剥离 query）、状态码、延迟、字节数、决策原因与客户端 IP；默认不捕获 Header、永不捕获正文，开启 `capture_headers=true` 时对 Authorization/Cookie/Set-Cookie/API key 等强制脱敏并截断；启用时为请求生成/覆盖 `X-Request-Id` 并回注响应头与 `flow.relay` span。`GET /api/v1/inspector/events`（过滤/分页）与 `DELETE /api/v1/inspector/events`（admin 清空，审计 `inspector.clear`）、`/api/v1/system.inspector`、面板 Inspector 页与 System 卡片展示；Prometheus `intrax_http_requests_total{tunnel,status_class}`、`intrax_http_rate_limited_total`、`intrax_inspector_*`，OTLP 同步导出；HTTPS 透传不采集。
>
> **完整 HTTP/1.1 终结代理、路由与 Header 策略（v0.10）**：HTTP/HTTPS 终结连接支持 HTTP/1.1 keep-alive 多请求复用，逐请求做 IP/方法/限速/Basic/Share/OIDC/准入与 Inspector 记录；请求/响应体按 Content-Length / chunked 流式转发（16 KiB 头上限、拒绝 CL+TE 走私与非法 Header、支持 `Expect: 100-continue` 与 `101 Switching Protocols`/WebSocket 双向透传）；每个上游请求仍使用独立 flow 并发送 `Connection: close`，上游响应头/体统一改写（剥离伪造 `X-Forwarded-*`/`X-Request-Id`、注入可信转发头与请求 ID）。隧道域名支持路径前缀 `app.example.com/docs`（最长前缀优先、段边界匹配）与通配符 `*.example.com`（精确 host 优先、裸域不匹配），`http`/`https` 路由按端口隔离；`[access.tunnels]` 新增 `set_request_headers`/`remove_request_headers`/`set_response_headers`/`remove_response_headers`（禁止逐跳/帧界定/转发敏感头，值≤4096）。不实现 HTTP/2/gRPC 终结与上游连接复用；启用终结代理后全部 HTTP/HTTPS 终结请求走用户态逐请求转发。
>
> **访客 OIDC/SSO 认证（v0.10）**：`[oidc] enabled=true` 后为 `require_oidc=true` 的隧道启用 `<tunnel-prefix>/.well-known/intrax/oidc/{login,callback,logout}`（根隧道即 `/.well-known/intrax/oidc/*`）：Authorization Code + PKCE(S256)、Discovery 与 JWKS 缓存、ID Token（RS256/384/512、ES256/384、EdDSA）验签与 iss/aud/exp/nbf/nonce 校验、邮箱/域名/组白名单（多白名单 AND，`groups_claim` 支持点路径）；会话 Cookie `intrax_oidc`（HttpOnly/SameSite=Lax/Secure 策略、内存有界、TTL 到期）、id_token/code/secret 不入审计/日志/Inspector，保留路径脱敏。已认证请求向上游注入 `X-Intrax-Oidc-Subject`/`X-Intrax-Oidc-Email`/`X-Intrax-Oidc-Groups`（剥离访客伪造值；仅可打印 ASCII 值注入，Header 策略禁止设置/移除这些头）。服务端仅通过环境变量名引用 client secret（Basic 认证）；IdP 需登记 `<scheme>://<tunnel-host><tunnel-prefix>/.well-known/intrax/oidc/callback`。新增 `/api/v1/system.oidc` 状态、`intrax_oidc_*` Prometheus/OTLP 指标、审计 `oidc.login`/`oidc.logout`/`oidc.metadata_error` 与 System 页「访客 OIDC/SSO」卡片；会话不持久化、不请求 refresh token。

> **HTTP/2/gRPC 终结（v0.11）**：HTTPS 终结 TLS ALPN 默认提供 `h2` 与 `http/1.1`（`[http2] enabled=false` 时仅 `http/1.1`）；`enable_h2c=true` 时 HTTP 端口按 prior knowledge 识别明文 h2（默认关闭）。h2 流复用 v0.10 逐请求路由/策略/Share/OIDC/Inspector/流量计数，默认翻译为 HTTP/1.1 上游（chunked/trailers/HEAD/204 等完整映射）；`[access.tunnels."http:..."] upstream_http2=true` 时经 `DataRead/DataWrite` 适配 h2c 上游以支持 gRPC 双向流/trailers（需 `[http2] enabled=true`；`application/grpc` 且未开启时返回 502；上游需 h2c prior knowledge）。v0.12 起 `[access.tunnels]` 新增 `upstream_scheme`（`http`/`https`，默认 `http`）、`upstream_sni`（默认隧道 domain，通配符隧道用访客 Host）与 `upstream_ca_cert_path`（自签/私有 CA，缺省内置根证书，无跳过校验）：`upstream_scheme="https"` 时服务端在隧道 flow 上做上游 TLS 握手（HTTP/1.1 与 h2 上游均支持），ALPN 随 `upstream_http2`（`true` 仅 `h2`、`false` 仅 `http/1.1`），`upstream_http2=true` 但未协商到 `h2` 返回 502 并计 `intrax_http_upstream_alpn_mismatch_total{tunnel}`。客户端 v0.12 新增 `local_dial_timeout_secs`（1..=60，默认 10），本地拨号失败时对新服务端直接发 `FlowClosed` 免建数据连接（协议保持 v1.4，无新增 TLV/能力位）。v0.13 起支持 HTTPS 访客侧 HTTP/3 终结（见下）；仍不支持 h3 上游、h3 WebSocket/CONNECT 与 0-RTT。`upstream_handshake_timeout_secs` 与流/头限制见 `[http2]` 示例。

> **HTTP/3 终结（v0.13）**：`[http3] enabled=true` 且 `port == https_port` 时在 `bind:port` 绑定 UDP，使用 HTTPS 有效终结证书（ACME 启用时为 ACME 证书），TLS 1.3 only + ALPN `h3`，默认关闭；`max_concurrent_streams`/`max_connections`/`idle_timeout_secs` 约束 QUIC，超额连接 refuse，握手超时 10s，优雅关闭发 GOAWAY 并等待在途请求最多 5s。h3 仅支持普通 HTTP 请求（不支持 h3 上游、h3 WebSocket RFC 9220、Extended CONNECT、0-RTT、datagram/WebTransport）：`CONNECT` 返回 405，`:protocol` 返回 501；请求同样经过路由、访问策略/Share/OIDC/Header 策略/Inspector/上游 h1/h2（含 TLS 与连接池）。`max_header_list_size` 复用 `[http2]`（同时约束 HTTP/2 与 HTTP/3）；头/请求体全程流式，无整包缓冲。`advertise_alt_svc=true` 且监听成功时，对 HTTPS h1/h2 响应追加 `Alt-Svc: h3=":<port>"; ma=86400`（不覆盖已有 `Alt-Svc`，尊重 `remove_response_headers` 中的 `alt-svc`；plain HTTP 与 h3 响应不追加）。Prometheus 新增 `intrax_http3_enabled`/`intrax_http3_connections_active`/`intrax_http3_connections_total{result="accepted|closed|rejected|handshake_failed"}`/`intrax_http3_streams_active`；OTLP 新增 `intrax.http3.enabled`/`connections_active`/`connections_total`/`streams_active`；系统 API `/api/v1/system.http3` 与面板 System「HTTP/3」卡片展示状态/计数。UDP 绑定失败使启动失败；证书热重载（ACME/面板/SIGHUP）同步新 h3 连接，失败保留旧配置。防火墙需放行 `https_port` UDP。
>
> **上游连接复用池（v0.12 M4.2）**：`[access.tunnels] upstream_pool = "on"` 启用按 `(隧道键, 成员 owner, 上游地址, 协议)` 复用隧道 flow 上游连接（默认 `off`，全局 `[upstream_pool]` 控制上限）；h2 上游单连接多路复用（并发流取 `max_streams_per_conn` 与上游 SETTINGS 较小值），HTTP/1.1 上游 keep-alive 独占借出且仅完整读完响应、上游未要求关闭且无残留字节时归还；连接级错误立即淘汰并只计一次成员被动失败，幂等请求（GET/HEAD/OPTIONS/TRACE）且未写入请求字节时在新连接重试一次；达到 `max_conns_per_tunnel` 最多等待 `drain_timeout_secs` 后开不归还的溢出连接；成员移除/会话断开/访问规则热更新排空连接（h2 停止新流并在 drain_timeout 后强制关闭）；101/Upgrade 连接不归还。Inspector 事件新增 `upstream_reused`，Prometheus `intrax_http_upstream_pool_connections{tunnel,state}` 与 `intrax_http_upstream_reuse_total{tunnel,reused}`。
>
> **h2 WebSocket 与 CONNECT 隧道（v0.12 M4.3/M4.4，协议仍 v1.4）**：`[http2] enable_connect_protocol=true` 广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL` 后支持 RFC 8441 Extended CONNECT（`:method=CONNECT` + `:protocol=websocket`）；握手按 GET 评估路径/访问策略，校验 `:authority`/`:path`/`sec-websocket-key`（base64 16 字节）/`sec-websocket-version: 13` 且禁止 `content-length`/连接相关头，其他 `:protocol` 返回 501，未开启时 405。访客 h2 → HTTP/1.1 上游合成 Upgrade 并转发访客 key，上游 101 后转为 h2 200（RFC 8441 不处理 `Sec-WebSocket-Accept`，h2 响应不包含该头）与选定子协议/扩展；访客 h2 → h2 上游要求上游广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`（否则 502 并说明原因）；HTTP/1.1 访客 → h2 上游把 `Upgrade: websocket` 翻译为 Extended CONNECT，向访客返回 101 与按访客 key 计算的 `Sec-WebSocket-Accept`。升级后流空闲超时 `websocket_idle_timeout_secs`，WebSocket 连接不进入连接池，Prometheus `intrax_websocket_streams_active` 与 `intrax_websocket_streams_total{tunnel,visitor,h2_upstream,result}`，Inspector 记 `method=CONNECT`（HTTP/1.1 访客为 GET）、`upgrade=websocket`。`[http2] enable_connect_tunnel=true` 时允许无 `:protocol` 的 CONNECT（h2 与 HTTP/1.1）进入已注册 `tcp:<port>` 隧道：`:authority=host[:port]`（缺省 443）仅映射到该端口的 TCP 隧道，host 必须命中 `[access.tunnels."tcp:<port>"] connect_hosts`（精确或 `*.host`，空拒绝）；按该规则评估 CIDR、每访客限速与 Basic（取 `Proxy-Authorization` 或 `Authorization`），`require_share`/`require_oidc` 一律 403；不是正向代理，不解析/拨号任意地址。错误码 400/401/403/404/405/429/502/503；`HTTP/1.1 200 Connection Established`，半关闭映射为写侧 shutdown / END_STREAM，按 TCP 隧道 flow 计量并写 `connect.open` 审计（tunnel/authority/host/port/visitor_ip）。
>
> **隧道分组与健康检查（v0.11，协议 v1.4）**：多个客户端以相同隧道键 + `group` 注册同组（仅 TCP/HTTP/HTTPS，UDP 拒绝；TCP 分组必须显式 `public_port`；同组需同名且 `tls_terminate` 一致；成员上限 `[lb] max_members`；`clients.json` ACL/访问策略仍按隧道键生效）。按 `strategy=round_robin|least_connections` 选择健康成员；被动失败（建流/响应头/relay/h2c 上游失败）达 `failure_threshold` 后进入 `cooldown_secs` 冷却并摘除，冷却后 half-open 单试探，成功恢复；`health_interval_secs>0` 时后台主动探测（TCP 建流/HTTP(S) `[lb.tunnels."http:..."] health_path` 状态区间），探测走独立内部 flow 绕过策略/配额/限速/账本/Inspector/连接指标。全部成员不健康时 HTTP/2 返回 503、TCP 关闭连接并限频审计 `lb.no_healthy_member`；成员加入/离开/断开仅增删成员，最后一个成员离开才释放监听/路由/指标（审计 `lb.member_join`/`lb.member_leave`/`lb.member_unhealthy`/`lb.member_recovered`）。协议 v1.4 协商新增 `EXT_TUNNEL_GROUP`；旧客户端/旧服务端 fail-closed（`ERR_TUNNEL_GROUP=15`），非分组行为保持 v1.3 兼容。面板 `/api/v1/tunnels` 与 Tunnels 页显示 `group`、健康摘要与成员健康 Sheet，Prometheus `intrax_lb_members{key}`/`intrax_lb_members_healthy{key}`/`intrax_lb_health_checks_total{key,result}`/`intrax_lb_selections_total{key,member_result}`。
>
> **LB 可观测性与探测补强（v0.12 M2）**：OTLP 新增 `intrax.lb.members`/`intrax.lb.members_healthy`/`intrax.lb.health_checks_total`/`intrax.lb.selections_total`/`intrax.lb.health_transitions_total`，Prometheus 新增 `intrax_lb_health_transitions_total{tunnel,from,to}` 与探测延迟直方图 `intrax_lb_probe_duration_seconds{tunnel,le}` 及成员 `last_probe_latency_ms`。`[lb] health_success_threshold`（1..=10，默认 1）抑制探测抖动；`[lb.tunnels]` 新增 `health_http_version`（`auto`/`http1`/`h2`）/`health_scheme`（`http`/`https`，复用上游 TLS 与 `upstream_ca_cert_path`）/`health_host`/`health_method`（`GET`/`HEAD`）/`health_grpc_service`（gRPC `grpc.health.v1.Health/Check`，期望 200 + `grpc-status: 0`）。`[alerts]` 新增 `lb_transitions`（默认 `true`）与 `lb_min_interval_secs`（默认 60，独立限频窗口），成员摘除/恢复/无健康成员分别触发 `lb.member_unhealthy`/`lb.member_recovered`/`lb.no_healthy_member` 告警（details 含 tunnel/group/owner/client_id/from/to/reason/source/consecutive_failures/members_total/members_healthy 与 dedupe=`tunnel/owner/to`）。`GET /api/v1/lb/events?limit=1..=200` 返回最近有界健康转换事件。

> **ACME DNS-01 RFC 2136 provider（v0.13）**：`[acme] dns_provider="rfc2136"` 使用 RFC 2136 UDP UPDATE（仅 UDP；TC 截断按错误处理，不回落 TCP）与 RFC 8945 TSIG（`hmac-sha1`/`hmac-sha256` 默认/`hmac-sha512`）。配置 `[acme.dns] zone`（必填）与 `[acme.dns.rfc2136] server = "dns.internal:53"`（仅 UDP，缺省端口 53）、`tsig_key_name`、`tsig_algorithm`、`tsig_secret_env`（环境变量名，值为 base64 密钥，不落配置/日志）、`ttl = 60`（1..=86400）。present 发送精确删除同名同值 TXT + 新增 TXT，cleanup 按精确 TXT 值删除；响应校验 TSIG MAC/时间窗口与 RCODE，UDP 超时/网络错误有限重试（最多 3 次，总时长受 `dns_timeout_secs` 约束），RCODE 永久错误不重试。`config validate --check-files` 对缺失密钥环境变量告警；本次未提供真实 BIND/Windows DNS 验收（仅本地 mock RFC 2136/TSIG 测试）。
>
> **告警 Webhook HMAC 签名（v0.13）**：`[alerts] webhook_secret_env = "INTRAX_ALERT_WEBHOOK_SECRET"` 为 webhook 投递增加 `X-Intrax-Timestamp: <unix_seconds>` 与 `X-Intrax-Signature: sha256=<hex(HMAC-SHA256(secret, "{timestamp}.{raw_body}"))>` 请求头（每次重试使用当前时间戳重新签名；body 仍为原 JSON）。未配置环境变量名时请求逐字节不变；配置后环境变量缺失/为空使服务端启动失败并指出变量名，`--check-files` 输出 warning；密钥值不写日志/审计/面板。
>
> **ACME DNS-01 与通配符证书（v0.11/v0.12）**：`[acme] challenge="dns-01"` 时按 `dns_provider` 增删 `_acme-challenge.<domain>` TXT：默认 `hook`（本地可执行绝对路径，固定 argv `present|cleanup <dns_name> <txt_value>` 与 `INTRAX_ACME_ACTION/DOMAIN/TOKEN/TXT_VALUE/DNS_NAME` 环境变量，无 shell，单次 `dns_hook_timeout_secs` 超时 kill），或 v0.12 内置 `cloudflare`/`alidns`/`dnspod`（HTTPS API、重试含 `Retry-After`、单次 `dns_timeout_secs` 1..=300，凭据仅从环境变量 `INTRAX_CF_API_TOKEN`/`INTRAX_ALICLOUD_ACCESS_KEY_ID`+`INTRAX_ALICLOUD_ACCESS_KEY_SECRET`/`INTRAX_TENCENTCLOUD_SECRET_ID`+`INTRAX_TENCENTCLOUD_SECRET_KEY` 读取，可选 `[acme.dns] zone` 指定托管区否则按域名逐级推断）。present 成功后等待 `dns_propagation_secs` 再触发验证，失败/超时后对所有已 present 挑战执行 cleanup（失败记告警 `acme.dns_cleanup_failed`）；仅 `dns-01` 允许 `*.example.com` 通配符域且无需 `http_port`（仍需 `https_port`）；状态 `/api/v1/system.acme` 增加 `challenge`/`dns_hook_configured`/`dns_provider`，Prometheus `intrax_acme_dns_operations_total{provider,result}`，审计 `acme.dns_present`/`acme.dns_cleanup`。通配符证书需在 `domains` 同时列出根域与通配符（两者 SAN 不同）。

> **Inspector 实时流与导出（v0.11）**：`GET /api/v1/inspector/stream`（viewer 可读，未启用 501，并发上限 32 超限 503；`Accept: text/event-stream`、过滤参数同 events、`Last-Event-ID`/`last_event_id` 断线续传与 `event: resync`、15s `: keepalive`）仅在事件完成后推送脱敏 JSON；慢客户端触发 lagged 时返回 resync 不阻塞写入路径。`GET /api/v1/inspector/export?format=csv|jsonl&limit=1..=5000` 导出按 id 升序的有界缓冲匹配事件（CSV 含 `protocol`/`trace_id`/`error`）。面板 Inspector 页新增「实时流」开关、`trace_id` 过滤、详情协议/trace 字段与服务端导出按钮。

> **W3C Trace Context 与配置校验（v0.11）**：`[telemetry] trace_context="off"|"propagate"|"generate"`（默认 off）：`propagate` 仅对合法小写 `00-<32hex>-<16hex>-<2hex>`（非全零）生成新 child span-id 并安全透传 `tracestate`（≤512 可打印 ASCII），缺失/非法则剥离访客 `traceparent/tracestate` 且不注入；`generate` 在无合法父上下文时生成新 128-bit trace-id/64-bit span-id 并设 sampled 标志；HTTP/1.1 与 h2 统一生效，Inspector 事件记录 `trace_id`，`flow.relay` OTel span 关联该 trace-id。`intrax-server config validate --config server.toml [--check-files]` 与 `intrax-client config validate --config client.toml [--check-files]` 严格解析/校验配置，`--check-files` 校验证书/私钥/CA/ACME storage 与 DNS hook 可执行性（警告私钥权限/证书临期，不创建文件、不联网、不输出 secret）。
> 面板支持多 token 角色（`viewer`/`admin`，legacy `dashboard_token` 视为 admin，viewer 写操作 403）；`[identity] bind="warn|enforce"` 可将 `client_id` 绑定到客户端叶子证书 SHA-256 指纹（错误码 11）。`[alerts]` 可选配置 Webhook JSON 与 SMTP 告警（默认关闭，支持热更新）。详见 `docs/usage.md` 与 `packaging/*.toml.example`。
>
> 可选 `[linux]` 表控制 Linux 平台加速：`ktls = "off" | "auto"`、`zero_copy = "off" | "auto"`（默认均为 `off`，需重启生效）；详见第 5 节。
> TCP 数据面多路复用（v0.7）：两端设置 `data_mux = "auto"` 且协商协议 v1.3 后，数据面使用 ALPN=`intrax-mux` 持久 TLS 连接承载多条逻辑流（每流/连接窗口流控、半关闭与重置）；任一方关闭、能力不满足或 mux 握手失败时自动回退原有 v1.2 逐流数据连接。QUIC 传输不受影响。指标见 `intrax_mux_*`，System 页面展示 mux 配置与计数。
> 
> **零信任准入与访客策略（v0.7）**：`[auth] mode="registry"` 使用 `registry_file`（`clients.json`）按客户端凭据校验：每客户端 token 加盐 SHA-256、证书指纹绑定（未指定时首次成功握手 TOFU 绑定）、启用/过期/吊销检查；不匹配统一返回认证失败（code 1）并写细分原因审计 `session.auth_failed`；吊销/禁用/过期经文件 mtime 热加载后踢在线会话。CLI：`intrax-server client --config server.toml add <id> [--fingerprint HEX] [--expires TS] [--allow tcp:2222]`、`list`、`revoke <id>`、`rotate-token <id>`、`bind-cert <id> <HEX>`（token 仅创建/轮换时显示一次；`--registry` 可显式指定文件）。客户端注册隧道受 `allow_tunnels` ACL 约束（空表示不限；拒绝返回错误码 14、审计 `tunnel.reject` reason=acl、指标 `intrax_tunnel_rejects_total{reason="acl"}`）。访客侧 `[access.tunnels."<id>"]` 支持 IP CIDR allow/deny（TCP/UDP/HTTP/HTTPS 全入口，deny 优先）与 HTTP/HTTPS 终结 Basic Auth（401 + `WWW-Authenticate`，透传 HTTPS 无法解析限制见 usage）；面板 Clients 页「客户端凭据」tab 支持 admin CRUD/吊销/轮换/绑定指纹，viewer 只读。
>
> **客户端身份**：配置 `client_id` 后，重连保持同一计量/配额/审计身份；同一服务端上相同 `client_id` 的新连接会接管旧会话（旧会话被踢并先完成账本落账清理）。未配置时按 `session-N` 计量（重连会分段，且不套用客户端配额）。

示例：

```toml
bind = "0.0.0.0"
control_port = 7000
ca_cert_path   = "/opt/intrax/certs/ca.crt"
tls_cert_path = "/opt/intrax/certs/server.crt"
tls_key_path  = "/opt/intrax/certs/server.key"
token = "粘贴 token.txt 的内容"
transport = "tcp"

# 可选：访客侧 HTTP/HTTPS 终结
# http_port = 8080
# https_port = 8443
# dashboard_port = 9000

# 可选：流量账本（跨重启持久化、可导出报表）
# ledger_dir = "/var/lib/intrax/ledger"
# ledger_flush_secs = 60

# 可选：审计日志（JSONL，权限 0600；默认 64 MiB × 5 文件轮转）
# audit_log = "/var/lib/intrax/audit.jsonl"
# audit_max_bytes = 67108864  # 0 关闭轮转
# audit_max_files = 5         # 含当前文件，1..=100

# 可选：配额与限速（隧道 + 客户端双作用域）
# [limits.default]
# daily_egress_bytes = 0   # 字节/日；0 = 不限
# egress_bps = 0           # 字节/秒；0 = 不限
# burst_bytes = 0          # 令牌桶突发；0 = 取 egress_bps
#
# [limits.tunnels."tcp:2222"]
# daily_egress_bytes = 1073741824
# egress_bps = 10485760
#
# [limits.client_default]  # 仅稳定 client_id 生效
# daily_egress_bytes = 0
# egress_bps = 0
#
# [limits.clients."office-nas"]
# daily_egress_bytes = 1073741824
# egress_bps = 10485760

# 可选：TCP 数据面多路复用（v0.7，默认 off；需服务端与客户端同时 auto）
# data_mux = "off"            # off | auto
# data_mux_connections = 4    # 1..=16
# data_mux_streams = 512      # 1..=4096

# 可选：Linux 平台加速（v0.3，默认 off；需重启生效）
# [linux]
# ktls = "off"       # off | auto（TLS1.3 AES-GCM 数据连接尝试内核 TLS）
# zero_copy = "off"  # off | auto（需 ktls=auto；TCP 无速率限制流尝试 splice 零拷贝）
```

> 完整带注释示例：`packaging/server.toml.example`；使用流程见 [docs/usage.md](docs/usage.md)。

启动：

```bash
intrax-server server.toml
# 期望输出：intrax-server control listening on 0.0.0.0:7000
```

### 流量计量与报表

服务端在 relay 点按 `egress`（服务端→访客，计费大头）/ `ingress` 方向统计每隧道、每客户端的字节数：

- 实时：dashboard（`dashboard_port`）的 tunnels/clients 表显示累计与速率；`/metrics` 提供 Prometheus 序列。
- 持久化：配置 `ledger_dir` 后，每 `ledger_flush_secs` 秒将增量写入 `YYYY-MM-DD.jsonl`，累计写入 `totals.json`；重启自动恢复。提交期间使用 `pending.json` 保存恢复信息，写盘失败后重试或重启会重放未完成提交，避免增量漏记或重复追加。账本目录仅供一个服务端进程写入，请勿手动删除未完成的 `pending.json`。
- 报表：`intrax-server report <ledger_dir> [from] [to]`（`from`/`to` 为 unix 秒或 `YYYY-MM-DD`，缺省为当日起始至今）。
- 备份/恢复（v0.6）：`intrax-server backup <server.toml> <out-dir> [--force]` 备份 ledger/audit 与 `manifest.json`（含 sha256；不含 token/证书/私钥/配置）；`intrax-server restore <backup-dir> <server.toml> [--force]` 校验后恢复（默认拒绝非空/已存在目标，建议停服操作）。

### 配额与限速

- 每隧道每日 **egress 字节配额**：用尽后拒绝新流（HTTP/HTTPS 返回 429，TCP 直接关闭，UDP 丢弃数据报），UTC 次日自动恢复。
- 每隧道 **egress 速率上限**（令牌桶）：超限对 TCP 背压延迟（不丢数据），UDP 丢弃。
- egress 配额在每次分块取数前按隧道+客户端两层原子预留（上限为 chunk 与两层 remaining 最小值），读取后提交实际字节、释放未用预留；取消/出错通过 RAII 释放，copy 与 kTLS/splice 路径同口径，避免并发末块超额。
- 按稳定客户端（`client_id`）的每日配额/速率上限：`[limits.client_default]` 与 `[limits.clients."<client_id>"]`，与隧道作用域同时生效，任一超限即拒绝/限速。
- 未单独配置的隧道套用 `[limits.default]`；启用 `ledger_dir` 时当日已用量跨重启继承。
- dashboard 的 tunnels 表显示 `quota / used / remaining / limited`；`/api/v1/limits` 提供 JSON；`/metrics` 输出 `intrax_tunnel_quota_*` / `intrax_client_quota_*` 指标。

---

## 4. 客户端配置与端口转发（`client.toml`）

隧道在**客户端**声明。服务端按 `type` 路由：

- `tcp` / `udp` → 按 `public_port` 路由：服务端在 `public_port` 上监听，访客流量经隧道转发到客户端本地的 `local_host:local_port`
- `http` / `https` → 按 `domain`（Host 头）路由：需服务端开启 `http_port`/`https_port`，访客打到该端口，按域名匹配

字段：

| 字段               | 类型    | 说明                                   |
| ------------------ | ------- | -------------------------------------- |
| `client_id`        | string? | 稳定客户端身份（1..64，`[A-Za-z0-9._-]`）；建议配置 |
| `server_addr`      | string? | 服务端地址/IP（与 `[[servers]]` 互斥）  |
| `server_port`      | u16?    | 服务端 `control_port`（与 `[[servers]]` 互斥） |
| `[[servers]]`      | list?   | 多服务端列表：`name`/`addr`/`port`/`priority`/可选 `transport`/`token` |
| `failover_after_failures` | u32? | 连续失败阈值 1..=10，默认 3 |
| `failover_backoff_max_secs` | u64? | 重连退避封顶秒数 1..=600，默认 30 |
| `failback`         | string? | 回切策略 `auto`（默认，稳定后后台探测高优先级）或 `manual` |
| `token`            | string  | 与服务端一致；多服务端时可用每个 server 的 `token` 覆盖 |
| `client_cert_path` | string  | 客户端证书                             |
| `client_key_path`  | string  | 客户端私钥                             |
| `ca_cert_path`     | string  | 根 CA                                  |
| `transport`        | string  | `tcp`（默认）或 `quic`                 |
| `tunnels`          | list    | 见下                                   |
| `dashboard_port`   | u16?    | 本地面板端口（可选；见第 7 节）        |
| `dashboard_bind`   | string? | 面板绑定地址，默认 `127.0.0.1`         |
| `dashboard_token`  | string? | 面板鉴权 Token；非 loopback 绑定时必填 |
| `data_mux`         | string? | TCP 数据面多路复用 `off`（默认）/`auto`；需服务端同时 auto |
| `data_mux_connections` | u32? | 客户端持久 mux 连接池上限 1..=16，默认 4 |
| `data_mux_streams` | u32?    | 单连接最大流数 1..=4096，默认 512 |
| `local_dial_timeout_secs` | u64? | v0.12 本地目标拨号超时 1..=60，默认 10 |
| `[telemetry]`      | table?  | v0.8 可选 OTLP/HTTP JSON 导出（默认关闭）：`enabled`/`otlp_endpoint`/`service_name`/`headers_env`/`interval_secs`/`timeout_secs` |
| `[linux]`          | table?  | Linux 平台加速开关 `ktls`/`zero_copy`（`off`/`auto`，默认 `off`） |

`tunnels[].` 字段：`type`(`tcp`/`udp`/`http`/`https`)、`local_host`、`local_port`、`public_port`(tcp/udp 必填)、`domain`(http/https 必填)、`tls_terminate`(默认 false)。

> **多服务端故障转移（v0.7）**：客户端可用 `[[servers]]` 替代 `server_addr`/`server_port`（二者互斥）。连接失败按 `failover_after_failures` 阈值切换到下一个 priority 服务端（同优先级按配置顺序），退避封顶 `failover_backoff_max_secs`；`failback="auto"` 在当前会话稳定后后台探测更高优先级 server，探测成功才回切；`failback="manual"` 不自动回切。面板 `/api/v1/status` 与 `/api/v1/system` 返回 `servers`/`failover` 状态与历史，`/metrics` 输出 `intrax_client_failover_total{from,to,reason}`；admin 可经客户端面板 `POST /api/v1/switch-server`（ClientOverview 服务端表格「切换」按钮）立即手动切换。客户端 SIGHUP 可热更新 `[[servers]]`/token/failover 策略与 `data_mux*`，重连生效。
>


启动：

```bash
intrax-client client.toml
```

> 完整带注释示例：`packaging/client.toml.example`；使用流程见 [docs/usage.md](docs/usage.md)。

### 示例 1：TCP 端口转发（暴露本地 SSH）

```toml
client_id = "office-nas"   # 建议配置的稳定身份
server_addr = "203.0.113.10"
server_port = 7000
token = "粘贴 token.txt 的内容"
client_cert_path = "certs/client.crt"
client_key_path  = "certs/client.key"
ca_cert_path     = "certs/ca.crt"
transport = "tcp"
# 可选：与服务端同时配置 data_mux = "auto" 启用 TCP 数据面多路复用
# data_mux = "auto"
# 可选：多服务端（与上面 server_addr/server_port 互斥；删除旧字段后启用）
# [[servers]]
# name = "primary"
# addr = "primary.example.com"
# port = 7000
# priority = 1
# [[servers]]
# name = "backup"
# addr = "backup.example.com"
# port = 7000
# priority = 2
# failover_after_failures = 3
# failback = "auto"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
```

访问 `服务端:2222` → 隧道 → 本地 `127.0.0.1:22`。

### 示例 2：UDP 转发

```toml
[[tunnels]]
type = "udp"
local_host = "127.0.0.1"
local_port = 53
public_port = 5353
```

`transport = "quic"` 时 UDP 载荷走原生 QUIC datagram；`transport = "tcp"` 时按流转发。

### 示例 3：HTTPS 按域名路由 + 服务端终结 TLS

```toml
[[tunnels]]
type = "https"
domain = "app.example.com"
local_host = "127.0.0.1"
local_port = 8443
tls_terminate = true
```

- `tls_terminate = true`：服务端用 `https_cert_path`/`https_key_path`（缺省复用服务端证书）终结访客 TLS，转发明文给本地服务。
- `tls_terminate = false`：原样透传加密字节，由本地服务自行终结 TLS。

服务端须同时配置 `https_port`（访客流量入口）。

### 示例 4：一个客户端同时开多条隧道

多个 `[[tunnels]]` 直接依次排列即可，四种子类型可以任意混用：

```toml
server_addr = "203.0.113.10"
server_port = 7000
token = "粘贴 token.txt 的内容"
client_cert_path = "certs/client.crt"
client_key_path  = "certs/client.key"
ca_cert_path     = "certs/ca.crt"
transport = "quic"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 5432
public_port = 15432

[[tunnels]]
type = "udp"
local_host = "127.0.0.1"
local_port = 53
public_port = 5353

[[tunnels]]
type = "http"
domain = "web.example.com"
local_host = "127.0.0.1"
local_port = 3000

[[tunnels]]
type = "https"
domain = "app.example.com"
local_host = "127.0.0.1"
local_port = 8443
tls_terminate = true
```

对应关系：`服务端:2222 → 本机 SSH`、`服务端:15432 → 本机 PostgreSQL`、`服务端:5353/udp → 本机 DNS`、`服务端 http_port 上 Host=web.example.com → 本机:3000`、`服务端 https_port 上 Host=app.example.com → 本机:8443`。服务端记得放行 `control_port`、各 `public_port`、`http_port`、`https_port`。

---

## 5. Linux 部署要点

- **防火墙**：开放 `control_port`（客户端↔服务端复用通道），以及所有对外 `public_port` / `http_port` / `https_port`。
- **TCP 数据面多路复用（v0.7，默认关闭）**：两端配置 `data_mux = "auto"` 后，协议 v1.3 协商成功时经 ALPN=`intrax-mux` 的持久 mTLS 连接承载逻辑流（流控/半关闭/重置），任一方关闭或 mux 失败自动回退 v1.2 逐流连接；QUIC 不参与。指标 `intrax_mux_connections_active`、`intrax_mux_connections_total`、`intrax_mux_streams_total`、`intrax_mux_auth_failures_total`（客户端另有 `intrax_mux_enabled`/`intrax_mux_fallbacks_total`），System 页展示 mux 配置与计数。服务端 `data_mux*` 变更需重启；客户端 `data_mux*` 可经 SIGHUP 重连生效。
- **Linux 平台加速（v0.3，默认关闭）**：在两端配置中显式开启后才启用：
  ```toml
  [linux]
  ktls = "auto"
  zero_copy = "auto"
  ```
  启动时会在本机回环执行 kTLS + 双向 splice 探针，并验证 TX/RX 在线换钥能力（旧内核重复 `setsockopt(TLS_TX/TLS_RX)` 返回 `EBUSY` 时判为不支持）；日志输出 `linux fastpath probe: ktls=... splice=...`。`ktls=auto` 仅对 TLS1.3 AES-128/256-GCM 数据连接启用内核 TLS，控制连接、HTTP/HTTPS TLS 终结与 TLS1.2 继续走用户态；探针或单连接握手失败会记录原因并回退用户态 TLS。`zero_copy=auto` 仅在 `ktls` 生效且流无速率限制的 TCP 数据面使用 `splice(2)` 零拷贝 relay；有速率限制或 `zero_copy=off` 时使用 kTLS copy 路径。
  - 需要内核 `tls` 模块（`sudo modprobe tls`）与 `splice(2)`；缺失时探针失败并安全回退。`[linux]` 变更需重启服务端/客户端，不能热加载。
  - 回退与安全边界：握手缓冲未清空或单连接 ULP 不可用时，在消费 rustls 连接对象前改用同一 unbuffered 连接继续用户态 TLS，不重新握手、不丢弃已收数据；密钥提取/安装失败（不可逆移交点之后）关闭该数据连接并记录阶段错误，客户端对新流做有界退避（1s→60s）后回退用户态 TLS。splice 运行期遇到已分类“不支持 splice”错误时排空 pipe 后在同一连接降级为 kTLS copy（不丢已读数据、不重复计量/扣额度）；热启用速率限制也会切到 copy+pacer 并唤醒校验。
  - 限制：仅 TLS1.3 AES-GCM、数据连接禁用会话票据/0-RTT；自动按内核 `rec_seq` 在 TLS 机密性预算一半时主动更新密钥，RX 达到上限即关闭连接；控制记录（KeyUpdate/NewSessionTicket/alert）做长度与消息数上限校验，裸 TCP FIN 不视为 close_notify；egress 配额按隧道+客户端双作用域原子预留（chunk 前预留、读后提交、取消 Drop 释放，按预留 UTC day 归属）；内核 `EKEYEXPIRED`（等待 RX KeyUpdate）会主动派生/安装 RX 密钥并保守回应 KeyUpdate 后继续传输。尚未完成跨平台性能基准与默认值决策；`[linux]` 需重启生效。
  - Prometheus 指标：两端均输出 `intrax_linux_fastpath_flows_total{mode="splice|ktls_copy|userspace"}` 与 `intrax_linux_fastpath_fallbacks_total`（服务端 reason 为 `rate_limited|zero_copy_off|splice_unsupported`，客户端另含 `ktls_unavailable`）；客户端 `/metrics` 还包含连接状态/重连/RTT/uptime 指标。
  - 证书与存储观测（v0.5）：两端 `/metrics` 输出 `intrax_certificate_expiry_seconds{kind}`、`intrax_certificate_expired{kind}`、`intrax_certificate_expiring_soon{kind}`；服务端另输出 `intrax_storage_bytes{kind="ledger|audit"}` 与 `intrax_storage_files{kind}`。`/api/v1/system` 对应返回 `certificates` 与 `storage`。
  - 发布门禁（性能基准、ARM64 Linux 实机验证、默认值启用）通过前，发行版保持默认 `off`。
- **io_uring feature**：`--features intrax-io/io-uring` 仍为实验模块，不参与生产数据面；生产 splice 使用非阻塞 `splice(2)` + Tokio `AsyncFd`。
- **特权端口（<1024）**：以 root 运行、前置反向代理，或 `setcap`。

### systemd 单元（示例）

仓库提供带加固选项的服务端与客户端示例：[packaging/intrax-server.service](packaging/intrax-server.service)、[packaging/intrax-client.service](packaging/intrax-client.service)；配置文件放在 `/var/lib/intrax/`（`StateDirectory=intrax` 可写，面板保存配置需要写权限），证书建议放 `/etc/intrax/certs/`。部署步骤见 [packaging/README.md](packaging/README.md)。最小示例：

```ini
[Unit]
Description=intrax server
After=network.target

[Service]
ExecStart=/usr/local/bin/intrax-server /var/lib/intrax/server.toml
WorkingDirectory=/var/lib/intrax
StateDirectory=intrax
Restart=on-failure
User=intrax

[Install]
WantedBy=multi-user.target
```

> 启用 `ledger_dir` 或 `audit_log` 时，确保对应目录对运行用户可写（打包的 `intrax-server.service` 已设置 `StateDirectory=intrax` 与 `ReadWritePaths=/var/lib/intrax`）。

### pm2 启动脚本（示例）

用 pm2 托管两端二进制（适合无 root/systemd 的环境，pm2 会自动拉起崩溃进程并支持开机自启）。

**只启动 server：**

```bash
pm2 start /opt/intrax/intrax-server \
  --name intrax-server \
  --cwd /opt/intrax \
  -- /opt/intrax/server.toml
```

**只启动 client：**

```bash
pm2 start /opt/intrax/intrax-client \
  --name intrax-client \
  --cwd /opt/intrax \
  -- /opt/intrax/client.toml
```

无论哪种方式，最后都要保存进程列表并设置开机自启（在启动的那台机器上执行）：

```bash
pm2 save          # 保存当前进程列表
pm2 startup       # 按提示执行输出命令，设置开机自启
```

也可以用 ecosystem 文件统一管理。**只启动 server**（`/opt/intrax/ecosystem.server.js`）：

```js
module.exports = {
  apps: [
    {
      name: "intrax-server",
      script: "/opt/intrax/intrax-server",
      args: "/opt/intrax/server.toml",
      cwd: "/opt/intrax",
      restart_delay: 3000,
    },
  ],
};
```

**只启动 client**（`/opt/intrax/ecosystem.client.js`）：

```js
module.exports = {
  apps: [
    {
      name: "intrax-client",
      script: "/opt/intrax/intrax-client",
      args: "/opt/intrax/client.toml",
      cwd: "/opt/intrax",
      restart_delay: 3000,
    },
  ],
};
```

**server + client 一起**（同一台机器调试时，`/opt/intrax/ecosystem.config.js`）：

```js
module.exports = {
  apps: [
    {
      name: "intrax-server",
      script: "/opt/intrax/intrax-server",
      args: "/opt/intrax/server.toml",
      cwd: "/opt/intrax",
      restart_delay: 3000,
    },
    {
      name: "intrax-client",
      script: "/opt/intrax/intrax-client",
      args: "/opt/intrax/client.toml",
      cwd: "/opt/intrax",
      restart_delay: 3000,
    },
  ],
};
```

```bash
pm2 start /opt/intrax/ecosystem.server.js   # 只起 server
pm2 start /opt/intrax/ecosystem.client.js   # 只起 client
pm2 start /opt/intrax/ecosystem.config.js   # 两端一起

pm2 logs intrax-server   # 查看日志
```

> 注意：`cwd` 建议指向配置文件所在目录，这样配置中的相对路径（如 `certs/client.crt`）能正确解析；证书路径也可直接写绝对路径避免歧义。

---

## 6. 发布（cargo-dist）

仓库已配置 cargo-dist（`dist-workspace.toml`）。推送版本 tag 即触发 GitHub Release 构建：

```bash
git tag v0.5.0
git push origin v0.5.0
```

CI（`.github/workflows/ci.yml`）在每次 PR / 推送到 `main` 时运行：

- `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`
- `cargo-deny`（advisories / bans / licenses / sources）
- Linux `io-uring` feature 测试：`cargo test -p intrax-io --features io-uring --locked`
- 前端：`npm ci && npm run check && npm run test && npm run build`

Release 工作流（`.github/workflows/release.yml`）在打 tag 时构建 `aarch64`/`x86_64` 的 Linux、macOS，以及 `x86_64-pc-windows-msvc` 的 Windows 二进制，附 shell 安装脚本与校验和；公开仓库启用 `github-attestations`（为平台构建生成 GitHub artifact attestation，可用 `gh attestation verify <artifact> --repo mankong-rs/intrax` 校验）；发布后由 `release-notes.yml` 用 `CHANGELOG.md` 对应章节更新 Release Notes。`release-sign.yml` 在配置仓库 Secrets `GPG_PRIVATE_KEY`（ASCII-armored 私钥；可选 `GPG_PASSPHRASE`/`GPG_PUBLIC_KEY`）时为 `sha256.sum` 生成并上传分离签名 `sha256.sum.asc`（可选上传 `intrax-signing-key.asc` 公钥）；未配置密钥时工作流显式告警跳过，不声称已签名。校验示例：
```bash
# 若发布了公钥附件：
gpg --import intrax-signing-key.asc
# 查看公钥指纹（发布页/工作流 Summary 也会记录签名密钥指纹）
gpg --show-keys --with-fingerprint intrax-signing-key.asc
gpg --verify sha256.sum.asc sha256.sum
sha256sum -c sha256.sum
```

- **配置示例附件**：`cargo-dist` 额外构建平台无关的 `intrax-config-examples.tar.gz` 及 `.sha256` 校验文件（由 `scripts/package-config-examples.sh` 生成，仅挂在服务端发布产物上避免重复），包含与版本一致的 `server.toml.example`、`client.toml.example`、`intrax-server.service`、`intrax-client.service`、`README.md` 与 `VERSION`。本地生成需要 GNU tar（macOS 可 `brew install gnu-tar` 后 `TAR=gtar sh scripts/package-config-examples.sh`）。
- 发布前本地校验：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、`cargo deny check`、`cargo dist plan --tag=vX.Y.Z`、`cargo dist generate --check` 与前端 `npm run check && npm run test && npm run build`。

> **Windows 支持**：代码无 Unix 专属假设，Windows 可原生构建运行。仅 Linux kTLS/splice 平台加速为 Linux 专有，在 Windows 上安全回退（用户态 TLS / 普通拷贝），功能不受影响。

---

## 7. Dashboard 前端

前端工程在 `web/`，技术栈：React 19 + TypeScript + **Vite+**（`vp`，Vite 8 / Rolldown）+ Tailwind CSS v4 + Zustand + React Router + Recharts。构建产物 `web/dist` 由 `intrax-dashboard-web` 的 `build.rs` 按需自动构建，并由 `rust-embed` 嵌入二进制，axum 提供静态资源与 SPA fallback。v0.5 起页面按路由 `React.lazy` 拆包，首屏不再加载全部页面与图表代码。

### 开发与构建

- **开发**：
  - 终端 A：`cargo run -p intrax-server server.toml`（提供 API/WS）
  - 终端 B：`cd web && npm ci && npm run dev`（`vp dev`，proxy `/api`、`/ws`、`/metrics` 到 `dashboard_port`，默认 7500）
- **构建**：`cd web && npm run build`。`cargo build` 也会在 `web/dist` 缺失或前端输入变更时通过 `build.rs` 自动构建（需要 `vp` 或 Node + 包管理器）。
- **检查/测试**：`cd web && npm run check`（`vp check`：Oxlint + Oxfmt + tsgo）、`npm run test`（`vp test`，Vitest）、`npm run test:e2e`（Playwright；首次需 `npx playwright install chromium`）。
- **访问**：启动服务端后打开 `http://<host>:<dashboard_port>`；客户端面板同理配置 `dashboard_port`（如 7600）。
- 安装 Vite+（可选，若已有 Node + 包管理器可跳过）：`curl -fsSL https://vite.plus | bash`，或使用 `web/node_modules/.bin/vp`（`npm run` 会自动使用它）。

### 面板要点

两端共用同一前端产物，由 `GET /api/v1/meta` 返回 `{role: "server" | "client", version, protocol_version, build, ...}` 决定渲染：

- **界面多语言（v0.14.0）**：支持简体中文（`zh-CN`）与英文（`en`）；首次访问按 `navigator.languages` 自动选择（`zh*`→`zh-CN`、`en*`→`en`，其余回退 `en`），Header 右侧语言按钮可即时切换并持久化到 `localStorage["intrax_locale"]`，同步 `<html lang>`；覆盖两端全部页面、表格、状态徽章、表单、Toast/空态与 aria/title；配置键/API 字段名、枚举值与 CSV 列名保持原样。
- **全局版本信息（v0.4）**：Sidebar/Header 显示角色、版本与协议徽标；`/system` 页面展示构建信息（版本/协议/git sha/target/profile/features）、主机与进程资源、脱敏配置摘要、Linux 探针能力细分（basic kTLS / online rekey / splice / 启用状态 / 降级原因）、流模式/回退计数、在线客户端版本分布或对端服务端版本。
- **证书与存储观测（v0.5）**：`/system` 展示各叶子证书 subject/有效期/剩余天数/状态（正常、即将到期 <=30 天、已过期、解析失败），以及服务端账本/审计文件数、备份数与磁盘占用；启动日志对过期/临期/无法解析证书输出 warning；过期或无法解析证书使 `/readyz` 返回 503（临期仅告警）。
- **ACME 与 OpenTelemetry 状态（v0.8）**：`/system` 增加「ACME 自动证书」卡片（domains/directory、成功/失败计数、最近成功/尝试/下次检查与错误）和「OpenTelemetry 导出」卡片（enabled/endpoint/service、metrics/traces 成功失败计数、spans dropped 与最近错误）；对应 `/api/v1/system.acme`/`.telemetry` 与 Prometheus `intrax_acme_*`/`intrax_telemetry_*`。
- **分享与请求观测（v0.9/v0.10）**：服务端侧新增 **Shares** 页（创建一次性链接并复制、查看 TTL/次数/状态、admin 撤销；viewer 只读）与 **Inspector** 页（事件表、tunnel/method/status class/精确 status code/decision/search 过滤、2s 轮询可暂停、当前结果 JSON/CSV 导出、详情 Sheet 查看脱敏 Header/字节/request_id、admin 清空）；`/system` 增加「请求观测 Inspector」与「访客 OIDC/SSO」状态卡片（enabled、issuer/白名单计数、active/max sessions、TTL、cookie_secure）。
- **客户端接入与证书状态（v0.15.0）**：服务端面板 Clients 页新增「注册令牌」tab（admin 创建一次性令牌/查看到期与使用次数/撤销；viewer 只读，token 仅创建时显示一次）与「客户端凭据」表的证书到期列（正常/即将到期/已过期），System 页新增「客户端接入（Enrollment）」卡片（启用/端口/活跃令牌/已签发客户端/即将到期客户端；旧后端显示兼容空态）；Audit 页可过滤 `enrollment_token.create|revoke`、`client.enroll`、`client.cert_rotated`；相关 API `GET|POST /api/v1/enrollment/tokens`、`POST /api/v1/enrollment/tokens/{id}/revoke`。
- **服务端面板**：Overview / Tunnels / Clients / Shares / Inspector / Traffic / Limits / Audit / System / Settings；Clients 显示稳定 `client_id`、客户端版本/平台/协议/传输与版本偏差提示；Tunnels 合并 `/api/v1/tunnels` 元数据（类型/路由/本地目标/owner/版本/配额）；Traffic 支持预设区间、汇总与 CSV 导出；Limits 展示 used/reserved/remaining；Audit 支持 action/outcome 过滤；支持在线编辑 `[limits]`（含客户端作用域，写回 `server.toml` 并热应用）并断开在线会话；Settings 可重载配置（热更新 `limits` 与 `dashboard_token`，旧 WS 连接会被关闭）。
- **客户端面板**：Overview / Tunnels / Logs / System / Settings；Overview 显示服务端版本/平台/协议/session/重连状态/uptime/Linux 加速摘要与结构化事件；Tunnels 支持增删改（热应用并写回 `client.toml`）；Logs 支持级别/关键词过滤、行数选择与暂停刷新；支持手动重连。
- **审计**：配置 `audit_log` 后，会话/隧道/限额/配置重载/面板鉴权失败写入 JSONL；默认单文件 64 MiB、保留 5 个文件（`.1..N` 轮转，`audit_max_bytes=0` 关闭轮转），启动时从备份环回填最近事件；`GET /api/v1/audit`（需鉴权）与 Audit 页可查询过滤；`GET /api/v1/audit/export?format=csv|jsonl&action=&outcome=&before_ts=&limit=` 导出（Audit 页“导出 CSV”按钮）。
- **限速热更新**：限制策略变更会递增策略版本并即时唤醒等待中的限速读取/splice pacer，无需等旧等待到期。
- **健康检查**：`/healthz` 始终返回 200；`/readyz` 深度检查配置路径、ledger 目录、audit 路径可写性与证书有效期（服务端）或配置路径、server endpoint 与证书有效期（客户端），就绪返回 200，否则 503 JSON `{ready, checks, errors}`。
- **鉴权**：`dashboard_bind` 默认 `127.0.0.1`；绑定非 loopback 时必须配置 `dashboard_token`，否则拒绝启动。配置 token 后 `/metrics`、`/api/*`、`/ws` 需要 `Authorization: Bearer`；`/healthz`、`/readyz` 公开。面板 **Settings** 页可保存 token（浏览器 `localStorage`，刷新生效）。v0.5 起按来源 IP 对鉴权失败限速：60 秒内连续 10 次失败封禁 60 秒并返回 429 + `Retry-After`（封禁期间正确 token 也返回 429）；认证成功或轮换 token 会清除限速状态。控制端口握手 token 失败也按对端 IP 限速（60s/10 次 -> 封禁 60s，返回 HelloResponse 错误码 10，指标 `reason="rate_limit"`）。
- **基准与回归门禁（v0.7 扩展）**：单次测量 `python3 scripts/bench-linux-fastpath.py --bin-dir target/release --fastpath splice --workload download --seconds 60 --warmup 10 --mux off --out bench.json`；矩阵/重复聚合使用 `scripts/bench-linux-fastpath-matrix.py`（支持 modes/workloads/connections/repeats、`--mux off|auto`、`--soak` 追加 128 并发 1800s soak）。脚本记录请求的 fastpath/mux 配置与实际 `/api/v1/system` probe/flows/mux 计数（支持 `--sample-interval` 采集 RSS/fd 时间线用于 soak），验证模式是否真正生效；静默回退（如 ARM 6.12 内核 online_rekey 不支持）会标记 `inconclusive` 并给出原因。`scripts/bench-compare.py` 对比历史矩阵，对 shortconn p50/p99/fd/CPU 与吞吐/CPU/GiB 回归超阈值返回非 0；`.github/workflows/bench.yml` 手动/nightly 运行缩减矩阵（含 mux）并上传 JSON artifact、下载上次成功 run 基线比较（只告警回归，不修改默认值）。完整 §7.2 门禁编排见 `scripts/bench-full-gate.sh`（60s×5、1/32/128 并发、download/upload/latency/shortconn、30 分钟 soak）。完整门禁通过前 `[linux]` 默认仍为 `off`。
- **优雅关闭**：进程支持 `SIGINT` / `SIGTERM`（含账本最终 flush）。

> 页面说明、典型操作与故障排查见 **[docs/usage.md](docs/usage.md)**。

---

## License

MIT — 见 [LICENSE](LICENSE)。

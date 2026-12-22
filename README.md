# intrax

内网穿透 / 反向隧道工具：把内网服务通过一条受 mTLS 保护的控制通道暴露到公网服务器。

- 当前发布：[`v0.20.1`](https://github.com/mankong-rs/intrax/releases/tag/v0.20.1)（变更见 [CHANGELOG.md](CHANGELOG.md)）
- v0.20.1 修复 HTTP 响应在访问方取消、视频拖动或连接重置时被误计为隧道错误的问题，并确保这类中断不会把半读上游连接放回复用池。
- v0.20.0 在服务端 Settings 页增加 Share 与 Inspector 运行时热开关，支持在线启停、参数调整、持久化写回 `server.toml` 与审计；SIGHUP/面板 reload 同步支持两个配置段。
- v0.18.0 已接入服务健康检查、管理面权限/SSO、角色绑定编辑、外部入口检查，以及[托管 DNS、原生 ACME 共享证书、受控清理与服务治理状态备份](docs/usage.md#托管-dns-与现有网关证书v018-实验功能)。AliDNS、Cloudflare、DNSPod 的真实业务记录、ACME staging 签发/续期/热替换，外部 Dex OIDC、无本地 tunnels 的 M4 综合流程和 128 服务长时可观测性均已实测。见 [设计](docs/superpowers/specs/2026-12-20-v0.18-service-health-design.md)、[DNSPod/ACME](docs/experiments/2026-12-21-v0.18-live-dnspod-validation.md)、[Cloudflare/ACME](docs/experiments/2026-12-21-v0.18-live-cloudflare-acme-validation.md)、[外部 IdP](docs/experiments/2026-12-21-v0.18-live-external-idp-validation.md)、[M4](docs/experiments/2026-12-21-v0.18-live-m4-validation.md) 与[健康检查长时验收](docs/experiments/2026-12-21-v0.18-health-soak-validation.md)。
- 线协议：`v1.4`（详见 [docs/protocol.md](docs/protocol.md)）
- 许可：[MIT](LICENSE)

---

## 目录

- [1. 项目简介](#1-项目简介)
- [2. 核心特性](#2-核心特性)
- [3. 文档导航](#3-文档导航)
- [4. 快速开始](#4-快速开始)
- [5. 配置参考](#5-配置参考)
- [6. Linux 部署](#6-linux-部署)
- [7. Web 面板](#7-web-面板)
- [8. 开发与测试](#8-开发与测试)
- [9. 发布](#9-发布)
- [10. License](#10-license)

---

## 1. 项目简介

intrax 由两个二进制组成：

| 组件 | 部署位置 | 职责 |
| --- | --- | --- |
| `intrax-server` | 有公网地址的服务器 | 接受客户端 mTLS 控制连接，监听公网端口（TCP/UDP/HTTP/HTTPS），按隧道转发流量；提供面板 API、指标、审计、账本与证书管理 |
| `intrax-client` | 内网机器 | 主动连接服务端并注册本地服务（TCP/UDP/HTTP/HTTPS），无需公网 IP；支持多服务端故障转移、本地凭据自动轮换与可选客户端面板 |

默认安全设计：

- 控制与数据连接强制双向 TLS（mTLS），客户端证书由同一个 CA 签发；客户端可选 `client_id` 做稳定身份与隧道 ACL。
- 面板默认仅监听 `127.0.0.1`；绑定非 loopback 地址时必须配置面板 token，并支持 `viewer`/`admin` 角色。
- 可选能力默认关闭，按需在配置中显式启用；未验证的实验能力不会默认开启。
- 私钥、token 文件与生成的配置文件在 Unix 上以 `0600` 写入；`ca.key` 不进入客户端或面板。

---

## 2. 核心特性

### 传输与代理

- **传输层**：`tcp` 或 `quic`；QUIC 下 UDP 隧道使用原生 QUIC datagram，无额外封装。
- **TCP/UDP 隧道**：按 `public_port` 监听与转发；TCP 支持可选数据面多路复用（`data_mux="auto"`，默认 `off`）。
- **HTTP/HTTPS 终结**：完整 HTTP/1.1 keep-alive 逐请求代理（方法/限速/Basic/分享/OIDC/Header 策略/Inspector 逐请求生效，流式传输与 `101`/WebSocket 透传）；支持路径前缀（`app.example.com/docs`）与通配符域名（`*.example.com`）。
- **HTTP/2/gRPC 与 WebSocket**：HTTPS ALPN 默认支持 `h2` + `http/1.1`；支持 h2c 上游（`upstream_http2`）、RFC 8441 h2 WebSocket 与固定目标 CONNECT 隧道；`enable_h2c`、WebSocket、CONNECT 隧道默认关闭。
- **HTTP/3 终结**：`[http3] enabled=true` 时在 `https_port` 绑定 UDP（QUIC/h3，默认关闭，需与 `https_port` 同端口）。
- **上游 TLS 与连接复用**：`[access.tunnels]` 支持 `upstream_scheme="https"`、`upstream_sni`、`upstream_ca_cert_path`；可选上游连接池（`upstream_pool="on"`，默认 `off`）。
- **媒体数据面隔离（v0.19）**：mux 改为独立控制高优先队列、每流有界队列与 32 KiB 写切片，流打开 2 秒超时后回退逐流连接；服务/隧道可用 `data_transport="auto|mux|direct"` 与 `traffic_class="standard|interactive|bulk"`，`auto` 下 Range/Upgrade/bulk 直连，显式 bulk+mux 使用独立池。可选 `[capacity] public_egress_bps` 只用于观测利用率，不参与限速。
- **反向代理前置（v0.16）**：可选 `control_bind`/`http_bind`/`https_bind`/`tunnel_bind` 独立监听地址；`[access] trusted_proxies` 决定是否信任 `X-Forwarded-Proto`/`X-Request-Id`；`[access] proxy_protocol=true` 让 TCP 隧道默认接受来自可信代理的 PROXY protocol（v1/v2，兼容 nginx 默认 v1），并可按隧道 `[access.tunnels."tcp:<port>"] proxy_protocol` 覆盖。
- **服务目录与远程配置（v0.17）**：服务端面板 **Services** 页 / API / CLI 统一管理 HTTP/TCP 服务（目标客户端、域名或端口、本地目标、访客 ACL、上游 HTTPS/SNI/CA、`proxy_protocol`），保存到 `<config_dir>/services.json`（`0600` 原子写）；通过协议 v1.4 可选扩展 `EXT_REMOTE_CONFIG`（消息 `0x0101`/`0x0102`）向目标客户端下发 `RemoteConfig` 并回报 applied/rejected，客户端按 diff 增删改托管隧道且不写回 `client.toml`，本地静态隧道冲突时整条拒绝并保留本地配置；旧版客户端/服务端不协商该扩展，行为不变。
- **Kubernetes Connector（v0.17）**：`packaging/docker/Dockerfile.client` 客户端镜像与 `packaging/helm/intrax-connector/` Helm Chart（非 root、探针、可选 ServiceMonitor、证书自动轮换可写卷、`clientToml` 兼容旧服务端），可在集群内运行 connector 直接访问 ClusterIP/Service DNS，配合服务目录由服务端下发隧道，无需 NodePort 或重启 Pod。

### 安全与访问控制

- **客户端凭据注册表（v0.7）**：`[auth] mode="registry"` 使用 `clients.json` 保存每客户端 token 哈希、证书指纹、启用/过期/吊销与 `allow_tunnels` ACL；支持首次握手 TOFU 指纹绑定与 `[identity] bind="off|warn|enforce"`。
- **客户端零信任接入与证书自动轮换（v0.15）**：`[enrollment]` 独立 TLS 1.3 端点（ALPN `intrax-enroll`）用一次性令牌换取客户端证书；`intrax-client enroll`/`renew` 与 `[rotation]` 支持本地生成密钥/CSR、临期自动续期、多服务端回退、失败快速重试与面板可见；默认关闭，需 `auth.mode="registry"` 与 `ca_key_path`。
- **访客认证与访问策略**：IP CIDR allow/deny、HTTP/HTTPS Basic Auth、HTTP 访问策略 v2（`allow_methods`/按 IP 限速/`require_share`/`require_oidc`）与请求/响应 Header 策略；`[access] trusted_proxies` 支持可信反向代理的真实访客 IP。
- **访客 OIDC/SSO（v0.10）**：Authorization Code + PKCE、Discovery/JWKS、ID Token 验签、邮箱/域名/组白名单、内存会话 Cookie 与可信身份头注入；默认关闭。
- **临时分享链接（v0.9）**：一次性/限次/限时/可撤销链接与访客会话 Cookie，支持路径前缀与自定义公开端口；默认关闭。
- **ACME 自动证书（v0.8+）**：HTTP-01 与 DNS-01（本地 hook、Cloudflare、阿里云、DNSPod、RFC 2136）自动签发/续期并热替换 HTTPS 终结证书；不影响控制面内部 CA。
- **告警与签名**：Webhook / SMTP 告警；Webhook 可选 HMAC-SHA256 签名，凭据仅通过环境变量读取。

### 可靠性与高可用

- **多服务端故障转移**：`[[servers]]` 按 priority 切换、指数退避、`failback="auto|manual"`；证书续期同样按 priority 回退备用服务端。
- **隧道分组与健康检查（v0.11）**：相同隧道键 + `group` 的多成员负载均衡（`round_robin`/`least_connections`）、被动摘除/冷却/half-open 与可选主动 HTTP/TCP 健康探测；协议 v1.4 扩展能力。
- **热更新**：SIGHUP/面板 reload 可热更新证书、token、`[limits]`、`[access]`、`[alerts]`、`[identity]`、`dashboard_tokens`、注册表、Share/Inspector 运行时字段与客户端多服务端/mux/轮换配置；Settings 页可直接保存 Share/Inspector 开关并立即生效。端口、模式、存储路径等变更需重启。
- **数据与运维保护**：账本持久化（`ledger_dir`）、审计 JSONL 按大小轮转、备份/恢复 CLI、断言式证书到期/就绪检查（`/readyz`）。

### 可观测性与运维

- **指标**：Prometheus `/metrics`（连接/转发/限额/证书/池/HTTP/HTTP3/Enrollment/轮换等）与可选 OTLP/HTTP JSON（`[telemetry]`，默认关闭）。
- **请求观测 Inspector（v0.9/v0.11）**：有界内存缓冲、脱敏 Header、过滤 API、SSE 实时流、JSON/CSV/JSONL 导出；默认不捕获正文，可剥离 query。
- **账本与限额**：按隧道/客户端双作用域的每日 egress 配额与令牌桶限速；面板 Limits 页热更新并写回配置。
- **Web 面板**：服务端与客户端共用 React SPA，按 `/api/v1/meta` 角色渲染；支持简体中文 / English。

### 默认值边界

| 能力 | 默认 | 说明 |
| --- | --- | --- |
| 线协议 | v1.4 | 未更改帧/TLV 版本；v0.17 新增可选能力扩展 `EXT_REMOTE_CONFIG`（不协商则该功能不启用） |
| `[enrollment]` / `[rotation]` | 关闭 | 需显式启用并配置 CA 私钥/服务端端口 |
| `data_mux` | `off` | 两端同时 `auto` 且协议 v1.3 协商成功才启用 |
| 服务/隧道路由字段 | `auto` / `standard` | `data_transport`、`traffic_class`；旧端忽略未知可选提示并保持原行为 |
| `[capacity] public_egress_bps` | `0` | 仅作为出口利用率参考；实际限速仍由 `[limits]` 控制 |
| `[linux] ktls/zero_copy` | `off` | 需真实 Linux 探针；性能基准与默认值决策仍挂起 |
| `[http3]` | 关闭 | 需 `https_port` 且 `port == https_port` |
| `[upstream_pool]` | 关闭 | 按隧道 `upstream_pool="on"` 启用 |
| `[share]` / `[oidc]` / `[inspector]` / `[acme]` / `[telemetry]` | 关闭 | 可选能力按需启用 |
| `[auth] mode` | `legacy` | registry 模式推荐用于每客户端凭据 |

---

## 3. 文档导航

| 文档 | 内容 |
| --- | --- |
| [docs/usage.md](docs/usage.md) | 完整使用指南：配置、隧道类型、客户端接入、访问策略、分享/OIDC/Inspector、故障排查、安全建议 |
| [docs/protocol.md](docs/protocol.md) | 线路协议参考（当前 v1.4：帧、TLV、消息类型、能力协商、数据面 mux） |
| [docs/development-workflow.md](docs/development-workflow.md) | 分支与提交规范、本地门禁、Linux 专项验证、发布顺序与事故处理 |
| [docs/roadmap.md](docs/roadmap.md) | 架构回顾、演进路线图、版本设计与验证记录索引 |
| [CHANGELOG.md](CHANGELOG.md) | 各版本变更日志与验证摘要 |
| [SECURITY.md](SECURITY.md) | 支持版本、漏洞报告方式与安全模型范围 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 贡献流程、分支/提交规范与 PR 前检查 |
| [packaging/README.md](packaging/README.md) | 配置示例包内容与 Linux 部署步骤 |
| [packaging/nginx/README.md](packaging/nginx/README.md) | v0.16 nginx 反向代理/stream 样例说明（`http_bind`、可信代理头、PROXY protocol v1/v2） |
| [packaging/helm/intrax-connector/README.md](packaging/helm/intrax-connector/README.md) | v0.17 Kubernetes Connector Helm Chart、镜像构建与 `clientToml`/证书轮换说明 |
| [packaging/server.toml.example](packaging/server.toml.example) / [packaging/client.toml.example](packaging/client.toml.example) | 带注释的服务端/客户端配置示例 |
| [AGENTS.md](AGENTS.md) | 仓库开发与发布约束（面向自动化代理与维护者） |

- 设计文档归档：`docs/superpowers/specs/`；验证与实验记录归档：`docs/experiments/`；路线图与 CHANGELOG 提供入口链接。
- 生成配置示例附件：`intrax-config-examples.tar.gz`（包含 `VERSION`、`README.md`、两个示例配置与 systemd 单元；仓库源文件在 `packaging/`）。

---

## 4. 快速开始

### 4.1 环境要求

- **Rust 1.88+**（MSRV 见根 `Cargo.toml` 的 `[workspace.package]`；`rust-toolchain.toml` 默认 stable）
- C 编译器（`cc`，构建 `ring`）；不依赖 `aws-lc-rs` / `cmake`
- 首次构建或前端输入变化时需要 Node.js + npm（或 Vite+ `vp`）构建 `web/`；之后可复用 `web/dist`
- 依赖与共用特性统一由根 `Cargo.toml` 的 `[workspace.dependencies]` 管理；构建/测试统一带 `--locked`

### 4.2 构建

```bash
# Release 构建（server + client）
cargo build --release --locked -p intrax-server -p intrax-client

# 平台产物
target/release/intrax-server
target/release/intrax-client
```

macOS → Linux 交叉编译（需 zig + cargo-zigbuild）：

```bash
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu \
  -p intrax-server -p intrax-client

# 实验性 io-uring feature（仅 Linux，feature 定义在 intrax-io）
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu \
  -p intrax-server -p intrax-client --features intrax-io/io-uring

# 或一次构建 x86_64 + aarch64：scripts/cross-build.sh
```

### 4.3 生成证书与 Token

首次联调可使用内置自签名 CA 测试证书：

```bash
intrax-server gencert ./certs
```

生成文件：

| 文件 | 用途 | 权限（Unix） |
| --- | --- | --- |
| `ca.crt` | 根 CA（服务端与客户端共用） | 常规文件 |
| `ca.key` | CA 私钥（仅服务端/离线备份，`[enrollment]` 签发客户端证书用） | `0600` |
| `server.crt` / `server.key` | 服务端 mTLS 身份 | `0644` / `0600` |
| `client.crt` / `client.key` | 默认手工测试客户端身份 | `0644` / `0600` |
| `token.txt` | 共享注册 token | `0600` |

> `gencert` 用于本地测试/演示；生产环境请使用受信任 PKI 或 `[acme]`（仅 HTTPS 终结证书）。
> `ca.key` 仅留在服务端/离线备份，不得分发给客户端；权限过宽（含组/其他位）会使 `[enrollment]` 启动失败。

### 4.4 最小配置与启动

将 `certs/token.txt` 的内容填入服务端与客户端配置的 `token`。

**服务端 `server.toml`：**

```toml
bind = "0.0.0.0"
control_port = 7000
ca_cert_path = "./certs/ca.crt"
tls_cert_path = "./certs/server.crt"
tls_key_path = "./certs/server.key"
token = "<替换为 certs/token.txt 内容>"

# 可选：访客入口与面板
# http_port = 8080
# https_port = 8443
# dashboard_port = 7500
```

**客户端 `client.toml`：**

```toml
client_id = "office-nas"
server_addr = "<服务端公网地址>"
server_port = 7000
token = "<替换为 certs/token.txt 内容>"
ca_cert_path = "./certs/ca.crt"
client_cert_path = "./certs/client.crt"
client_key_path = "./certs/client.key"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
```

**启动：**

```bash
intrax-server server.toml
intrax-client client.toml
```

- 客户端日志出现 `session established` 与 `tunnel registered` 后，访问 `服务端:2222` 即转发到客户端本机 `127.0.0.1:22`。
- 服务端 `dashboard_port = 7500` 时，打开 `http://<服务端>:7500` 查看面板；默认仅本机监听。
- 启用 `[enrollment]`/`[rotation]`、访问策略、分享、OIDC、Inspector、ACME、HTTP/2/HTTP/3、分组等完整配置见
  [第 5 节](#5-配置参考) 与 [docs/usage.md](docs/usage.md)。

### 4.5 健康检查

```bash
curl -s http://127.0.0.1:7500/healthz   # 200：进程存活
curl -s http://127.0.0.1:7500/readyz    # 200/503：深度检查 JSON {ready, checks, errors}
```

---

## 5. 配置参考

完整字段、默认值、校验规则与热更新边界见
[packaging/server.toml.example](packaging/server.toml.example)、
[packaging/client.toml.example](packaging/client.toml.example) 与 [docs/usage.md](docs/usage.md)。
配置文件为严格模式（`deny_unknown_fields`），未知键会直接报错。

### 5.1 服务端 `server.toml`

| 键 | 类型 / 默认 | 说明 |
| --- | --- | --- |
| `bind` | string / `0.0.0.0` | 控制面与默认监听地址 |
| `control_bind` / `http_bind` / `https_bind` | string? / 同 `bind` | v0.16：可选独立监听地址（HTTPS 同时约束 `[http3]` UDP） |
| `tunnel_bind` | string? / `0.0.0.0` | v0.16：TCP/UDP 隧道 `public_port` 监听地址（缺省保持旧行为） |
| `control_port` | u16 / `7000` | mTLS 控制/数据复用端口 |
| `tls_cert_path` / `tls_key_path` | string / 必填 | 服务端 mTLS 身份；未单独配置时也作为 HTTPS 终结证书 |
| `ca_cert_path` | string / 必填 | 校验客户端证书的根 CA |
| `token` | string | legacy 共享 token（registry 模式客户端使用各自凭据；服务端仍可保留兼容） |
| `transport` | string / `tcp` | `tcp` 或 `quic` |
| `http_port` / `https_port` | u16? | 访客 HTTP/HTTPS 终结监听端口 |
| `https_cert_path` / `https_key_path` | string? | HTTPS 终结证书；缺省复用 `tls_cert_path` / `tls_key_path` |
| `dashboard_port` | u16? | 仪表盘端口（启用面板时配置） |
| `dashboard_bind` | string? / `127.0.0.1` | 面板绑定地址；非 loopback 时必须配置 `dashboard_token` 或 `[[dashboard_tokens]]` |
| `dashboard_token` / `[[dashboard_tokens]]` | string? / list? | legacy 单 token（视为 admin）或 `name`/`role`/`token` 多身份（`viewer`/`admin`） |
| `ledger_dir` / `ledger_flush_secs` / `ledger_retain_days` | string? / `60` / u32? | 流量账本目录、flush 周期与保留天数（缺省仅进程内计量） |
| `audit_log` / `audit_max_bytes` / `audit_max_files` | string? / 64 MiB / `5` | 审计 JSONL 路径与轮转（`audit_max_bytes=0` 关闭轮转，保留 1..=100 个文件） |
| `data_mux` / `data_mux_connections` / `data_mux_streams` | `off` / `4` / `512` | TCP 数据面多路复用（`off|auto`，需两端同时启用） |
| `[capacity] public_egress_bps` | u64 / `0` | v0.19 公网出口容量参考（字节/秒）；只展示利用率与告警，不限速 |
| `[limits]` | table? | 默认/按隧道/按客户端的每日 egress 字节配额与令牌桶速率 |
| `[enrollment]` | table? | 客户端注册与证书轮换端点（默认关闭；详见 [使用指南](docs/usage.md)） |
| `[auth]` / `[identity]` / `[access]` | table? | 客户端凭据注册表、证书指纹绑定、访客访问策略；`[access] trusted_proxies` 同时约束可信 `X-Forwarded-Proto`/`X-Request-Id`，`proxy_protocol=true` 启用 TCP PROXY protocol v1/v2（仅可信代理，可按 TCP 隧道规则覆盖） |
| `[lb]` / `[upstream_pool]` | table? | 隧道分组负载均衡/健康探测、上游连接复用池 |
| `[http2]` / `[http3]` | table? | HTTP/2/gRPC/WebSocket/CONNECT 与 HTTP/3 终结 |
| `[share]` / `[oidc]` / `[inspector]` | table? | 分享链接/访客会话、访客 OIDC、请求观测 Inspector |
| `[acme]` / `[alerts]` / `[telemetry]` | table? | ACME 自动证书、Webhook/SMTP 告警、OTLP 导出 |
| `[linux]` | table? | Linux kTLS/splice 加速（默认 `off`；需重启） |
| `<config_dir>/services.json` | 文件? | v0.17 服务目录（与 `server.toml` 同目录；面板/API/CLI 首次写入时创建，`0600` 原子写；与静态 `[access.tunnels]` 同键时报错） |

> 可选能力速查见 [packaging/server.toml.example](packaging/server.toml.example) 的带注释示例；各能力的状态/指标/排障详见 [docs/usage.md](docs/usage.md)。

### 5.2 客户端 `client.toml`

| 键 | 类型 / 默认 | 说明 |
| --- | --- | --- |
| `client_id` | string? | 稳定客户端身份（1..64，`[A-Za-z0-9._-]`）；强烈建议配置 |
| `server_addr` / `server_port` | string? / u16? | 单服务端地址与 `control_port`（与 `[[servers]]` 互斥） |
| `[[servers]]` | list? | 多服务端列表：`name` / `addr` / `port` / `priority` / 可选 `transport` / `token` |
| `failover_after_failures` / `failover_backoff_max_secs` / `failback` | `3` / `30` / `auto` | 故障转移阈值、退避封顶与回切策略（`auto|manual`） |
| `token` | string | 客户端 token；多服务端可由每个 `[[servers]]` 的 `token` 覆盖 |
| `client_cert_path` / `client_key_path` / `ca_cert_path` | string / 必填 | 客户端证书、私钥与 CA |
| `transport` | string / `tcp` | `tcp` 或 `quic` |
| `[[tunnels]]` | list | 隧道声明：`type`（`tcp|udp|http|https`）、`local_host`、`local_port`、`public_port`（tcp/udp 必填）、`domain`（http/https 必填）、`tls_terminate`（默认 false）、`group`（可选）、v0.19 `data_transport`（默认 `auto`）、`traffic_class`（默认 `standard`） |
| `dashboard_port` / `dashboard_bind` / `dashboard_token` | u16? / `127.0.0.1` / string? | 可选客户端面板与鉴权 |
| `data_mux` / `data_mux_connections` / `data_mux_streams` | `off` / `4` / `512` | TCP 数据面多路复用 |
| `local_dial_timeout_secs` | u64 / `10` | 本地目标拨号超时（1..=60） |
| `[rotation]` | table? | 客户端证书自动轮换（默认关闭；`port`/`server_name`/`renew_before_days`/`check_interval_secs`） |
| `[telemetry]` / `[linux]` | table? | OTLP 导出、Linux 平台加速 |

示例集合（TCP/UDP/HTTPS 透传与终结、多隧道、多服务端、客户端接入）见
[docs/usage.md 第 3 节](docs/usage.md) 与 [packaging/client.toml.example](packaging/client.toml.example)。

### 5.3 配置校验、热加载与回滚

```bash
intrax-server config validate --config server.toml [--check-files]
intrax-client config validate --config client.toml [--check-files]
```

- `--check-files` 检查证书/私钥/CA 可读与可解析、到期/临期告警、私钥权限、ACME 存储与 DNS hook、Enrollment CA 私钥与 `token_file` 位置等；不创建文件、不联网、不输出 secret。
- **热加载**：服务端 SIGHUP/面板 reload 可热更新证书、token、`[limits]`、`[access]`、`[alerts]`、`[identity]`、`[[dashboard_tokens]]`、注册表、Share/Inspector 运行时字段与部分 mux 字段；客户端 SIGHUP 重新读取凭据、`[[servers]]`、failover、mux/面板 token 与 `[rotation]` 并重连。
- **需重启**：`bind`/`control_bind`/`http_bind`/`https_bind`/`tunnel_bind`/端口、`transport`、`auth` 模式/`registry_file`、存储路径、`[linux]`、`[telemetry]`、`[enrollment]`、`[acme]`/`[oidc]`/`[http3]` 与 Share 的 `registry_file`/`cookie_secure`/公开端口等；reload warnings 会明确提示。
- 修改配置前建议保留备份；解析/校验失败时进程保持旧运行态。发布后问题按补丁版本前向修复，已发布 tag 不移动。

---

## 6. Linux 部署

### 6.1 网络与权限要点

- 防火墙放行 `control_port`（客户端↔服务端）、所有 `public_port`、`http_port`、`https_port`；启用 `[http3]` 时同时放行 `https_port` 的 **UDP**。
- 服务端运行用户需要可写配置目录（面板保存 `[limits]`/隧道会原子写回配置）、账本/审计目录；证书与 `token` 文件建议放在 `/etc/intrax/certs` 并保持 `0600`。
- 特权端口（`<1024`）建议使用 `CAP_NET_BIND_SERVICE` 或前置反向代理，不建议直接以 root 运行。
- Windows 支持原生构建运行；仅 Linux kTLS/splice 平台加速不适用，会自动回退用户态 TLS/普通拷贝。

### 6.2 systemd

仓库提供带加固选项的单元示例：[intrax-server.service](packaging/intrax-server.service)、[intrax-client.service](packaging/intrax-client.service)，完整步骤见 [packaging/README.md](packaging/README.md)。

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

> 启用 `ledger_dir` 或 `audit_log` 时，确保对应目录对运行用户可写；打包的 `intrax-server.service` 已配置 `StateDirectory=intrax` 与 `ReadWritePaths=/var/lib/intrax`。

### 6.3 pm2（无 systemd 环境）

```bash
# 启动
pm2 start /opt/intrax/intrax-server --name intrax-server --cwd /opt/intrax -- /opt/intrax/server.toml
pm2 start /opt/intrax/intrax-client --name intrax-client --cwd /opt/intrax -- /opt/intrax/client.toml

# 保存进程列表并设置开机自启
pm2 save
pm2 startup

# 查看日志
pm2 logs intrax-server
```

进程的 `cwd` 建议指向配置文件所在目录，确保配置中的相对路径（如 `./certs/client.crt`）正确解析；也可全部使用绝对路径。

### 6.4 Linux 平台加速（默认关闭）

在两端配置中显式启用后才生效，需重启进程：

```toml
[linux]
ktls = "auto"
zero_copy = "auto"
```

- 启动时在回环执行 kTLS + 双向 splice 探针与 TX/RX 在线换钥能力检查；需要内核 `tls` 模块（`sudo modprobe tls`）与 `splice(2)`，缺失或探针失败时自动回退用户态 TLS。
- `ktls="auto"` 仅对 TLS 1.3 AES-128/256-GCM 数据连接启用内核 TLS；控制连接、HTTP/HTTPS 终结与 TLS 1.2 保持用户态。`zero_copy="auto"` 仅在 kTLS 生效且流无速率限制时使用 `splice(2)` 零拷贝 relay，受速率限制时走 kTLS copy 路径。
- 逐流/连接级失败按阶段回退或关闭并重试，不重新握手、不重复计量/扣额度；详细边界、指标与探针分级见 [docs/usage.md](docs/usage.md)。
- **默认值决策仍挂起**：完整性能基准、30 分钟 soak、ARM64 强制环境验证未完成前，发行版保持 `off`；`io-uring` feature 仍为实验模块，不参与生产数据面。

---

## 7. Web 面板

服务端与客户端共用同一 React SPA（`web/`），技术栈：React 19 + TypeScript + Vite+（`vp`）+ Tailwind CSS v4 + shadcn/ui + Zustand + React Router + Recharts。构建产物 `web/dist` 由 `intrax-dashboard-web` 的 `build.rs` 自动构建并嵌入二进制。

### 7.1 开发与构建

```bash
# 终端 A：启动服务端（提供 API/WS）
cargo run -p intrax-server server.toml
# 默认 dashboard_port = 7500

# 终端 B：前端开发（/api、/ws、/metrics 代理到 localhost:7500）
cd web && npm ci && npm run dev
```

```bash
cd web
npm run check     # vp check：Oxlint + Oxfmt + tsgo
npm run test      # vp test：Vitest
npm run build     # 生成 web/dist（cargo build 会在输入变化时自动调用）
npm run test:e2e  # Playwright（首次需 npx playwright install chromium）
```

- 面板地址：`http://<host>:<dashboard_port>`；客户端面板另配置 `dashboard_port`（如 `7600`）。
- 可选安装 Vite+：`curl -fsSL https://vite.plus | bash`，或直接使用 `web/node_modules/.bin/vp`。

### 7.2 页面与能力

- **服务端面板**：Overview / Tunnels / **Services** / Clients / Shares / Inspector / Traffic / Limits / Audit / System / Settings。
  - Services（v0.17/v0.19）：托管服务列表（客户端在线状态、类型/入口/目标/ACL/上游 TLS/路由类别/实测吞吐/最近应用状态）；新建/编辑/删除、复制连接摘要、导出/导入 `services.json`；写操作需 admin，viewer 只读。
  - Clients：在线会话断开、稳定 `client_id`/版本/平台/协议/传输/流量；「客户端凭据」tab（创建/吊销/轮换 token/绑定指纹）；「注册令牌」tab（v0.15 一次性注册令牌、`allow_tunnels`/`client_expires_at`、复制反馈、证书剩余天数）。
  - System：版本/构建、主机/进程、配置摘要与出口容量利用率、Linux 探针与回退计数、证书有效期与剩余天数、账本/审计存储、ACME/Telemetry/Inspector/OIDC/Enrollment 卡片（含策略字段）。
  - Shares / Inspector / Limits / Audit / Settings：分享管理、请求观测过滤/导出/SSE、限额实时用量与编辑（热写回）、审计过滤/CSV 导出、面板 token、配置重载与服务端「运行时功能」卡片（Share/Inspector 热开关与参数保存）。
- **客户端面板**：Overview / Tunnels / Logs / System / Settings。
  - Overview：连接状态/服务端版本/平台/协议/重连/uptime/mux/事件；Tunnels 支持增删改并写回 `client.toml`（服务器下发的托管隧道显示「服务端托管」且只读）；Logs 支持级别/关键词过滤与暂停刷新；System 展示证书有效期与「客户端证书自动轮换」卡片（v0.15.1+：配置、最近检查/成功/错误、证书到期；错误脱敏）。
- **鉴权与语言**：默认面板仅监听 `127.0.0.1`；绑定非 loopback 时必须配置 token。配置 token 后首屏未授权会直接显示 token 输入框（保存后自动重试并进入面板），进入后可在 Settings 修改；支持 `viewer`/`admin` 角色与 `localStorage["intrax_locale"]` 语言切换（`zh-CN`/`en`，首次按浏览器语言自动选择）。面板鉴权失败与控制端口握手失败均按来源 IP 限速（60s/10 次 → 封禁 60s）。
- **健康检查**：`/healthz` 返回 200；`/readyz` 深度检查配置/存储/证书等依赖，状态见 JSON `{ready, checks, errors}`（状态码 200/503）。

---

## 8. 开发与测试

```bash
# 格式、静态检查与测试（--no-fail-fast 便于一次看到全部失败项）
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo deny check

# 前端
cd web
npm run check
npm run test
npm run build
cd ..

# 配置示例归档确定性（macOS 需要 GNU tar：brew install gnu-tar）
TAR=gtar scripts/package-config-examples.sh
```

- 依赖下载或 GitHub 访问受限时可复用本机 HTTP/SOCKS 代理环境变量（`HTTPS_PROXY`/`HTTP_PROXY`）；不要把代理地址或任何 token/私钥/私网地址提交到仓库。
- **跨平台约束**：TOML 路径不得直接拼接 `Path::display()`/`to_string_lossy()` 到双引号基本字符串；使用 `intrax_control::config_file::toml_path_value`/`toml_basic_string_escape`（由 `crates/intrax-control/tests/toml_path_guard.rs` 守卫）。Unix 权限/信号断言必须 `#[cfg(unix)]`；Windows 测试不要依赖连接被拒绝的即时返回。
- **Linux 专项**：修改 `crates/intrax-io/src/linux/`、kTLS/splice 或 Linux 配置时，须在真实 Linux x86_64 环境执行 workspace 检查与 `linux_ktls_*`/`linux_ktls_splice_e2e` 集成测试；明确区 `probe_basic`/`probe` 能力差异并输出 skip 原因，不得把 skip 当作通过。完整命令见 [docs/development-workflow.md](docs/development-workflow.md)。
- 分支、提交、设计/实验记录与发布流程详见 [docs/development-workflow.md](docs/development-workflow.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 9. 发布

使用本地跨平台构建发布 macOS/Linux/Windows 五个目标（macOS/Linux `aarch64`/`x86_64` 与
Windows `x86_64`），不再依赖 GitHub-hosted CI 或自动 Release 构建 runner。
本地 macOS 主机需要：

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin \
  aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu x86_64-pc-windows-msvc
rustup component add llvm-tools
cargo install cargo-zigbuild cargo-xwin --locked
brew install zig gnu-tar
```

发布流程：

```bash
# 1. 在功能/修复分支完成开发和本地门禁，fast-forward 合并并推送 main
git checkout main && git pull --ff-only origin main
git merge --ff-only feat/vX.Y-<topic>   # 或 fix/<topic>
git push origin main

# 2. 在干净 main 执行发布前强制门禁；脚本会跑本地全量门禁并实际构建、打包五个目标
scripts/release-preflight.sh vX.Y.Z

# 3. 创建并推送版本 tag（不会触发 GitHub 构建 workflow）
git tag vX.Y.Z
git push origin vX.Y.Z

# 4. 复用已校验的本地产物上传 GitHub Release
scripts/release-local.sh vX.Y.Z --skip-build --publish
```

发布产物与校验：

- GitHub Release 包含 `intrax-server`/`intrax-client` 的 5 目标二进制归档及 `.sha256`、
  2 个 shell 安装脚本、`source.tar.gz`（及 `.sha256`）、`sha256.sum`、
  `intrax-config-examples.tar.gz`（及 `.sha256`）与 `dist-manifest.json`，共 28 个资产。
- `scripts/release-local.sh` 在打包后自动校验全部 `.sha256`、`sha256.sum`、归档内可执行文件
  和配置归档 `VERSION`；`intrax-config-examples.tar.gz` 连续两次生成必须 SHA-256 一致。
- 本地发布不产生 GitHub artifact attestations；校验和以 `sha256.sum` 与各资产 `.sha256`
  为准。仓库现有 `release-sign.yml` 可在配置 `GPG_PRIVATE_KEY` secret 时为 `sha256.sum`
  上传 GPG 签名，不阻塞本地发布。
- 发布后检查资产数量、校验和与归档内 `VERSION`；已发布 tag 不移动，问题通过补丁版本前向修复。
- preflight 本地门禁：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、
  `cargo test --workspace --locked --no-fail-fast`、`cargo deny check`、前端
  `npm run check && npm run test && npm run build`、`cargo dist plan --tag=vX.Y.Z`、
  `cargo dist generate --check`、配置示例归档确定性，以及五目标本地 release 构建。

完整细节与事故案例见 [docs/development-workflow.md](docs/development-workflow.md)。

---

## 10. License

MIT — 见 [LICENSE](LICENSE)。

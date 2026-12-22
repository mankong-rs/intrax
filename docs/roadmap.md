# intrax 设计评审与演进路线图

- 日期：2026-09-11
- 定位回顾：**把内网服务安全地暴露给外部访客**的反向隧道（ngrok/frp 类），**不做 P2P**（对端是任意公网访客，无法打洞）。
- 最近更新：2026-12-23（当前发布 **v0.20.1**；修复访问方取消 HTTP 响应被误计为隧道故障，最新验收见 [v0.20.1 记录](experiments/2026-12-23-v0.20.1-http-disconnect-validation.md)，历史版本与发布数字见 [CHANGELOG](../CHANGELOG.md) 与下文第 4 节）
- 关联文档：[使用指南](usage.md) · [协议参考](protocol.md) · 加固整改设计 `docs/superpowers/specs/2026-09-11-hardening-remediation-design.md` · [v0.2.0 可运营基础设计](superpowers/specs/2026-12-18-v0.2-operability-design.md) · [v0.3.0 Linux 数据面加速设计](superpowers/specs/2026-12-18-v0.3-linux-optimization-design.md) · [v0.4.0 可观测性与 Web 设计](superpowers/specs/2026-12-18-v0.4-observability-web-design.md) · [v0.5.0 生产可靠性与运维加固设计](superpowers/specs/2026-12-18-v0.5-reliability-ops-design.md) · [v0.6.0 安全边界、热轮换与性能门禁设计](superpowers/specs/2026-12-18-v0.6-security-perf-design.md) · [v0.7.0 高速多路复用与零信任多租户设计](superpowers/specs/2026-12-18-v0.7-mux-zerotrust-design.md) · [v0.8.0 生产收口、ACME 与可观测设计](superpowers/specs/2026-12-18-v0.8-production-acme-design.md) · [v0.9.0 访客分享、访问策略与请求观测设计](superpowers/specs/2026-12-18-v0.9-access-inspector-design.md) · [v0.10 竞品差距分析与规划参考](superpowers/specs/2026-12-18-v0.10-competitor-gap-analysis.md) · [v0.10.0 身份感知访客认证与完整 HTTP/1.1 代理设计](superpowers/specs/2026-12-18-v0.10-oidc-http-proxy-design.md) · [v0.10.0 验证记录](experiments/2026-12-18-v0.10-oidc-http-proxy-validation.md) · [v0.11.0 HTTP/2、隧道分组与自动化设计](superpowers/specs/2026-12-18-v0.11-http2-tunnel-groups-design.md) · [v0.11.0 验证记录](experiments/2026-12-18-v0.11-http2-tunnel-groups-validation.md) · [v0.12.0 性能门禁收口与 HTTP 数据面补全设计](superpowers/specs/2026-12-19-v0.12-perf-gate-dataplane-design.md) · [v0.13.0 HTTP/3 与运维补强设计（草案）](superpowers/specs/2026-12-19-v0.13-http3-ops-design.md) · [v0.14.0 前端面板多语言设计](superpowers/specs/2026-12-19-v0.14-frontend-i18n-design.md) · [v0.15.0 客户端零信任接入与证书轮换设计](superpowers/specs/2026-12-19-v0.15-client-enrollment-design.md) · [v0.15.0 验证记录](experiments/2026-12-19-v0.15-client-enrollment-validation.md) · [v0.17.0 服务目录与 Kubernetes Connector 设计](superpowers/specs/2026-12-20-v0.17-managed-services-design.md) · [v0.17.0 验证记录](experiments/2026-12-20-v0.17-managed-services-validation.md) · [v0.17.1 验证记录](experiments/2026-12-20-v0.17.1-connector-empty-tunnels-validation.md) · [v0.20.0 运行时功能热开关设计](superpowers/specs/2026-12-22-v0.20-runtime-feature-toggles-design.md)

---

## 1. 现状架构

### 1.1 Crate 分层

| Crate | 职责 |
|-------|------|
| `intrax-core` | 协议层（零 I/O）：帧/TLV/消息/隧道键/能力协商/版本/配置类型/错误 |
| `intrax-io` | 传输层：`transport` trait、TCP+TLS、QUIC（原生 datagram）、帧读写、转发（half-close）、证书、Linux kTLS/unbuffered 回退与 splice 快路径、限额预留/限速、实验模块 io_uring |
| `intrax-control` | 控制面：握手鉴权、隧道注册表、服务端会话/监听/准入、客户端重连与命令通道、HTTP/HTTPS 路由、UDP 桥、客户端状态/日志、配置解析与写回 |
| `intrax-metrics` | 计量：per-tunnel/client 计数、Prometheus、账本（totals + JSONL，跨日切分/保留/报表） |
| `intrax-dashboard-web` | 共享：嵌入前端产物、SPA fallback、Bearer 鉴权中间件 |
| `intrax-dashboard` | 服务端面板后端：snapshot/ledger/limits/sessions/meta/health |
| `intrax-client-dashboard` | 客户端面板后端：status/tunnels CRUD/logs/meta/health |
| `server` / `client` | 二进制：配置加载、信号与优雅关闭、账本 flush、面板启动 |
| `web/` | 单 SPA（React 19 + Vite+ + Tailwind v4 + Zustand + Router + Recharts），按 `/api/v1/meta` 角色渲染 |

### 1.2 数据流与控制流

```
访客 ──(TLS/明文)──► server:public_port / http_port / https_port
        │路由：Port(public_port) 或 Domain(Host)
        ▼
   server 发 OpenFlow(stream_id) ──控制通道(mTLS, ALPN=intrax-ctl)──► client
        ▲                                                                │
        └────── 数据连接(ALPN=intrax-data, DataOpen 首帧) ◄──────────────┘
                                    │
                             client ──► local_host:local_port
访客 ◄── server 双向 relay（join，支持 half-close）◄── 隧道 ◄── client
```

- **认证**：mTLS（CA 校验客户端/服务端证书）+ 注册 token（常量时间比较）。
- **多路复用**：控制与数据复用同一条 TLS 连接，按 ALPN 区分；QUIC 下数据走 `bi` 流、UDP 走原生 datagram。
- **可靠性**：客户端永不放弃重连（指数退避，握手成功重置）；心跳/Ping-Pong；服务端准入上限（`max_clients`、每会话流上限）；流等待超时。
- **计量与治理**：egress（服务端→访客，计费方向）/ingress 计数；账本跨重启；per-tunnel 每日配额 + 令牌桶限速（热应用）。

### 1.3 已具备能力

- 隧道类型：TCP、UDP、HTTP、HTTPS（域名路由 + 服务端 TLS 终结/透传）。
- 传输：TCP+TLS、QUIC。
- 双端 Web 面板（服务端：实时/报表/限额/会话管理；客户端：状态/隧道增删改/日志）。
- 服务端面板：在线编辑 `[limits]`（写回 `server.toml` 并热应用）、断开会话。
- 客户端面板：增删改隧道（热应用 + 写回 `client.toml`）、手动重连。
- 可观测：Prometheus（含配额 gauge）、`/healthz`/`/readyz`、账本报表 CLI/API、tracing 日志。
- Linux 数据面加速：可选 kTLS TLS1.3 数据连接与 `splice(2)` 零拷贝 relay、启动探针、用户态 unbuffered 回退、splice→copy 降级、控制记录/换钥/安全预算、双作用域原子配额预留（默认 `off`）。
- 工程：三 OS CI、cargo-deny、Linux `--all-features` 与 ARM64 CI、cargo-dist 发布（Linux/macOS/Windows + 配置示例归档）、交叉编译脚本、LICENSE/协议/使用文档。

---

## 2. 设计评估

### 2.1 优点

- 协议自描述（TLV + 版本/能力协商），扩展位为后续演进留了口子。
- trait 边界清晰（`transport`），TCP/QUIC 可替换；加固后新增 Linux 快速路径不影响上层。
- 安全默认（mTLS + token、面板默认 loopback、写盘 0600、常量时间比较）。
- 计量 → 账本 → 配额/限速 形成成本治理闭环。
- 单 SPA 双角色，维护成本低。

### 2.2 主要约束（与定位相关）

- **单服务端**：无多边缘/就近接入；单点带宽与故障。
- **无稳定客户端身份**：一个 CA 下客户端证书可能共享；计量/配额以 `session-N` 与会话绑定，跨重连不连续，无法做 per-client 策略。
- **认证单一**：面板一个静态 token，无 RBAC/多用户/审计。
- **配置半热**：`[limits]` 可热应用，其余（端口、证书、传输）需重启。
- **账本为单机文件**：无跨节点聚合。

### 2.3 技术债 / 风险（本轮加固后仍存）

- Linux kTLS/splice 快路径已接入但默认关闭；性能基准、ARM64 强制环境验证与默认 auto 决策待完成；io_uring 仍仅实验模块（不参与生产数据面）。v0.12.0 M1 计划执行完整 §7.2 门禁并做出书面默认值决策。
- `data_mux` 默认 `off`：短连接收益明确但大流量吞吐低于逐流连接，完整门禁与默认值决策同样在 v0.12.0 M1 处理。
- 无压缩；无 TLS 会话复用/0-RTT 调优。
- 前端无 e2e；dashboard HTTP 覆盖有限。
- kTLS/splice 仅在 x86_64 PVE 测试机验证；ARM64 与真实双机性能/尾延迟尚未验证，io_uring 未在生产路径验证。
- 无告警、无速率公平性、无 per-client 额度。
- 协议尚无“线协议稳定版”与变更策略文档化。

---

## 3. 演进路线图

### P0 · 稳定化与验证（收尾本轮）
**目标**：把已实现能力在真实环境验证并补齐测试。

- Linux 实机验证 kTLS(ULP)/io_uring：探针 → 基准 → 回落链。
- 真实负载压测（单隧道吞吐/并发流/内存），产出性能基线。
- dashboard HTTP 集成测试补齐（limits 往返、sessions、report）。
- 前端关键流程测试（token、隧道 CRUD、错误态）。
- 验收：压测报告 + 覆盖率提升 + 无回归。

### P1 · 可运营性与多租户基础
**目标**：从“能用”到“可运营”。

- **每客户端稳定身份**：独立客户端证书或 client-id，贯穿注册/计量/配额/面板。
- **管理 API + 审计日志**：会话/隧道/限额变更可审计；面板多用户/token 轮换。
- **配置热加载**：除连接参数外尽量免重启；面板触发 reload。
- **可观测增强**：连接客户端数、握手失败、限流丢弃、dashboard 请求指标；告警钩子（webhook）。
- 验收：可按客户端出账单级用量；所有管理操作有审计。

### P2 · 性能与成本
**目标**：加密前提下逼近无加密吞吐，降低单位成本。

- **kTLS Phase B**：从 rustls 导出记录层密钥并安装 TX/RX（Linux）。
- **io_uring splice 全链路**：两端 kTLS socket 直通零拷贝。
- **多边缘节点 / 就近接入**：客户端选择最近边缘；边缘间或集中式控制面。
- **可选压缩**（按隧道，zstd）、QUIC 优先 / 0-RTT、TLS 会话复用。
- 验收：单加密隧道 ≥1 Gbps、CPU 下降 ≥30%（对比用户态）。

### P3 · 平台化
**目标**：从单机工具到平台。

- **集群控制面**：多边缘统一注册/路由/配额；服务发现与健康。
- **策略中心**：配额/限流/访问策略由中心下发，边缘执行。
- **计费/额度**：按客户端/隧道的用量账单与阈值。
- **插件化隧道类型**：利用 `TunnelType::Ext` / 能力扩展。
- 验收：水平扩展（多边缘）不掉线；策略一致下发。

### P4 · 生态
- 客户端桌面 GUI（托盘/一键隧道）；K8s Operator / Helm；Terraform Provider；SDK（Rust/Go）。
- 验收：一条命令把服务在 K8s 中暴露并可观测。

---

## 4. 版本演进与近期规划

竞品（frp/ngrok/Cloudflare Tunnel/Access/Pangolin/sish 等）调研结论：intrax 的核心优势是自托管单二进制、强制 mTLS、零信任注册表与完整运维治理；下一阶段优先补齐“访客安全分享 + 请求级可观测”，暂不追逐云控制面/overlay/P2P/插件生态。

- **v0.9.0（实现与本地/PVE/ARM 验证完成）**：访客安全分享、访问策略升级与 HTTP 请求观测，详见 [v0.9.0 设计](superpowers/specs/2026-12-18-v0.9-access-inspector-design.md)
  1. HTTP 访问策略 v2：方法白名单、按访客 IP 请求限速、与 Basic/IP/分享策略统一检查顺序；必要时 HTTP 终结走单请求语义（`Connection: close`）；
  2. 临时分享链接与会话：`shares.json`（0600/mtime 热加载）、一次性 token、TTL/次数/撤销、HttpOnly 会话 cookie、CLI/API/面板管理；
  3. HTTP 请求观测 Inspector：有界内存环形缓冲、元数据 + 可选脱敏 Header（默认无 Header/无 query/无正文）、过滤 API、面板页与指标，HTTPS 透传不采集；
  4. 协议保持 v1.3 不变，默认关闭，Observe/Share 启用时记录快路径回退与性能折衷。
- **v0.10.0（已实现与验证）**：身份感知访客认证与完整 HTTP/1.1 终结代理，详见 [v0.10.0 设计](superpowers/specs/2026-12-18-v0.10-oidc-http-proxy-design.md) 与 [验证记录](experiments/2026-12-18-v0.10-oidc-http-proxy-validation.md)
  1. 完整 HTTP/1.1 keep-alive 终结代理：逐请求路由/鉴权/限速/分享/OIDC/Inspector，流式 CL/chunked 请求/响应体、`Expect: 100-continue`、`101`/WebSocket 透传；每上游请求独立 flow + `Connection: close`；HTTP/HTTPS 终结统一用户态转发；
  2. 路径前缀/通配符路由：`app.example.com/docs`、`*.example.com`，精确 host/最长前缀/最长后缀优先级，http/https 端口隔离；`[access.tunnels]` 请求/响应 Header 增删策略与严格校验；分享/OIDC 保留端点支持路径前缀隧道，分享公开端口配置与分享通配符限制（需具体主机）写入校验；
  3. 访客 OIDC/SSO：`[oidc]` Authorization Code + PKCE、Discovery/JWKS 缓存、RS/ES/EdDSA ID Token 验签、邮箱/域名/组白名单、内存会话 Cookie、上游可信身份头（`X-Intrax-Oidc-*`）、保留端点/审计/指标/System 卡片；协议保持 v1.3；分享/OIDC 保留端点支持路径前缀隧道，分享链接支持公开端口配置；
  4. 面板 Inspector 精确状态码过滤/JSON-CSV 导出、System OIDC 卡片与客户端 Tunnels 路由提示。
- **v0.11.0（已发布；v0.11.1/v0.11.2 为 Windows 测试夹具修复补丁）**：HTTP/2/gRPC 终结、隧道分组负载均衡与健康检查、ACME DNS-01 通配符、Inspector 实时流/导出与配置校验 CLI，详见 [v0.11.0 设计](superpowers/specs/2026-12-18-v0.11-http2-tunnel-groups-design.md)
  1. HTTP/2/gRPC 终结（服务端能力，协议 v1.3 不变）：HTTPS ALPN `h2` + 可选 h2c；流式多路复用、trailers、策略/Share/OIDC/Inspector 复用；上游翻译 HTTP/1.1 或按 `upstream_http2=true` h2c 端到端（gRPC）；
  2. 隧道分组与健康检查（协议 v1.4）：`group` 多成员同键负载均衡（round_robin/least_connections）、被动失败摘除 + 冷却 half-open + 可选主动 HTTP/TCP 探测、成员状态/面板/指标/审计；`group` 支持 TCP/HTTP/HTTPS（UDP 仅被动不分组）；
  3. ACME DNS-01 通配符：本地 hook 进程（present/cleanup、约束 env/argv、超时/清理兜底）、`*.example.com` 证书与 v0.10 通配符路由联动；
  4. Inspector SSE 实时流（Last-Event-ID/resync）、W3C `traceparent` 传播（off/propagate/generate）、服务端导出 API 与 `intrax-server/client config validate` CLI。
- **v0.12.0（已发布，tag `v0.12.0`→`b17c1c4`）**：清偿 v0.11 遗留技术债，详见 [v0.12.0 设计](superpowers/specs/2026-12-19-v0.12-perf-gate-dataplane-design.md) 与 [验证记录](experiments/2026-12-19-v0.12-perf-gate-dataplane-validation.md)；M1 完整性能门禁/soak 与默认值决策挂起，`data_mux`/`[linux]`/`upstream_pool` 默认仍为 `off`
  1. §7.2 性能/长稳门禁收口：Rust 负载生成器 `intrax-bench`、双机链路、60s×5/1·32·128 矩阵与 30 分钟 soak，按预登记规则对 `data_mux` 与 `[linux] ktls/zero_copy` 做出书面默认值决策；
  2. LB 可观测补强：OTLP `intrax.lb.*`、h2c/TLS/gRPC health 主动探测、成员健康转换告警；
  3. ACME DNS-01 收口：进程内 mock CA + DNS 全流程 e2e、内置 Cloudflare/阿里云/DNSPod provider；
  4. HTTP 数据面补全：上游 TLS、上游连接复用池、h2 WebSocket（RFC 8441）、固定目标 CONNECT 隧道；协议保持 v1.4。
- **v0.13.2（补丁，已发布，tag `v0.13.2`→`6d8c296`）**：HTTP/3 优雅关闭 flush 修复、请求头边界/h2 WS Alt-Svc、h3 完整 OIDC e2e 与 ARM64 VM 门禁；详见 [v0.13.2 验证记录](experiments/2026-12-19-v0.13.2-http3-ops-finalization-validation.md)。
- **v0.13.1（补丁，已发布，tag `v0.13.1`→`ea6c2b3`）**：完善 RFC 2136（zone 校验/随机 ID/完整 mock ACME 签发 e2e）、webhook 重试签名测试与 HTTP/3 流取消清理 e2e；详见 [v0.13.1 验证记录](experiments/2026-12-19-v0.13.1-http3-ops-completion-validation.md)。
- **v0.13.0（已发布，tag `v0.13.0`→`b93dc1e`）**：HTTP/3 终结与运维补强（`[http3]` QUIC/h3、ACME RFC 2136 provider、告警 webhook HMAC 签名、`intrax-bench` h3），详见 [v0.13.0 设计](superpowers/specs/2026-12-19-v0.13-http3-ops-design.md) 与 [验证记录](experiments/2026-12-19-v0.13-http3-ops-validation.md)；默认 `[http3] enabled=false`、`data_mux/[linux]/upstream_pool` 仍 `off`；未做真实 BIND/Windows DNS 验收
  1. HTTP/3（默认关闭，`[http3]`）：`h3` 0.0.9 依赖门禁、共享 HTTP 访客流抽象、QUIC/TLS1.3 监听、普通请求/流式 body/trailers 复用策略/Share/OIDC/Inspector/上游池、Alt-Svc、证书热替换、连接上限/空闲超时/优雅关闭、h3 短基准；协议仍 v1.4；不做 h3 上游/WebSocket/CONNECT；
  2. ACME DNS-01 新增 `rfc2136` provider（UDP + TSIG，凭据仅环境变量，本地 mock DNS UPDATE 测试）；
  3. 告警 webhook 可选 HMAC-SHA256 签名（`webhook_secret_env`）；M1 长测/soak 与默认值决策保持挂起，默认仍 `off`/`false`。
- **v0.14.0（前端面板多语言，已发布，tag `v0.14.0`→`63c3f86`）**：简体中文（`zh-CN`）与英文（`en`）词典/插值/响应式切换、浏览器语言检测、`intrax_locale` 持久化、Header 语言菜单与 `<html lang>` 同步；覆盖服务端/客户端全部页面与公共组件，无协议/配置默认值变更，M1 完整门禁/soak 与默认值决策仍挂起；分支 CI `50465910534` / main CI `50466575620` 全绿、Release `50467416801` 全绿且 28 资产校验通过；详见 [v0.14.0 设计](superpowers/specs/2026-12-19-v0.14-frontend-i18n-design.md) 与 [验证记录](experiments/2026-12-19-v0.14-frontend-i18n-validation.md)。
- **v0.15.0（客户端零信任接入与自动证书轮换，已发布，tag `v0.15.0`→`522c532`，Release `50480583249` 全绿/28 资产）**：一次性 enrollment token（加盐哈希/绑定 client_id/TTL/允许隧道/替换恢复）、独立 TLS 1.3 + ALPN `intrax-enroll` 端点（可选客户端证书）、`intrax-client enroll`（本地 P-256 密钥/CSR → 签发证书 + 每客户端 token）、`renew`/后台 `[rotation]` 自动证书轮换（校验当前指纹、原子更新 `clients.json` 指纹与 `cert_not_after`、活跃会话保持、旧证书拒绝、SIGHUP 热更新）、`ClientRecord.cert_not_after`、服务端 CLI/API 与中英文面板注册令牌/证书到期/System 卡片；协议仍 v1.4，`[enrollment]`/`[rotation]` 默认关闭，M1 性能门禁默认值决策仍挂起；详见 [v0.15.0 设计](superpowers/specs/2026-12-19-v0.15-client-enrollment-design.md) 与 [验证记录](experiments/2026-12-19-v0.15-client-enrollment-validation.md)。
- **v0.15.1（收口补强，已发布，tag `v0.15.1`→`724b40c`，Release `50485925818` 全绿/28 资产）**：Enrollment TLS/ALPN/损坏帧/超时/连接上限失败计入指标、审计与来源 IP 限速（`internal` 响应脱敏）；补齐 ECDSA P-384/Ed25519 接受、Ed25519 CA、RSA CSR 拒绝测试；客户端 CLI 端口预检/下一步提示/轮换告警实际剩余天数；客户端 `RotationStatus` 状态与 `/api/v1/system.rotation`、System 页「客户端证书自动轮换」卡片（最近检查/成功/错误/证书到期，错误脱敏路径/token）并修复客户端页误显示服务端 Enrollment 卡片；Clients 证书剩余天数与注册令牌字段/复制反馈；默认值与协议仍不变。详见 [验证记录](experiments/2026-12-19-v0.15.1-enrollment-hardening-validation.md)。
- **v0.15.2（轮换可靠性与指标补强，已发布，tag `v0.15.2`→`eba35c3`，Release `50492001019` 全绿/28 资产）**：`intrax-client renew`/`[rotation]` 多服务端回退（priority 顺序、per-server token、全部失败才报错）；失败后最多 60 秒快速重试；客户端 Prometheus/OTLP 轮换指标（enabled/failed/timestamps）；`/api/v1/system.enrollment` 新增策略字段并在 System 卡片展示，Prometheus 新增已签发/临期客户端证书 gauge；详见 [验证记录](experiments/2026-12-19-v0.15.2-rotation-resilience-validation.md)。
- **v0.16.0（反向代理/网关后端适配，已发布，tag `v0.16.0`→`8a15749`，Release `50509610283` 全绿/28 资产）**：新增服务端独立监听绑定 `control_bind`/`http_bind`/`https_bind`/`tunnel_bind`（控制面支持 IPv4/IPv6 字面量解析）；`[access] trusted_proxies` 作为可信代理边界采纳 `X-Forwarded-Proto`/`X-Request-Id` 并驱动上游协议/OIDC/Secure Cookie/Inspector/审计；TCP 隧道支持可选 PROXY protocol v2（按隧道 `proxy_protocol=true|false` 覆盖全局，真实源 IP 用于 ACL/审计/指标）；新增 `packaging/nginx/` 配置示例与文档；协议仍 v1.4，所有既有默认值不变；详见 [设计](superpowers/specs/2026-12-19-v0.16-gateway-proxy-support-design.md) 与 [验证记录](experiments/2026-12-19-v0.16-gateway-proxy-support-validation.md)。
- **v0.16.1（补丁，已发布，tag `v0.16.1`→`f275911`，Release `50526643094` 全绿/28 资产）**：修复 v0.16.0 仅解析 PROXY protocol v2、与 nginx 开源版 `stream proxy_protocol on` 默认发送 v1 不兼容的问题；解析器同时支持 v1 文本头（PROXY TCP4/TCP6/UNKNOWN，108 字节上限）与 v2 二进制头；已升级云主机/PVE 并使 kubectl、Web 与数据库隧道、真实源 IP ACL 端到端通过；详见 [v0.16.1 验证记录](experiments/2026-12-20-v0.16.1-proxy-protocol-v1-validation.md)。
- **v0.16.2（补丁，已发布，tag `v0.16.2`→`f10f0a9`，Release `50535000817` 全绿/28 资产）**：修复配置 `dashboard_token` 后浏览器首屏 `GET /api/v1/meta` 401 只显示“无法连接面板 API”、无 token 输入入口的问题（unknown 页面新增输入框，保存到 `localStorage["intrax_token"]` 后重新 bootstrap）；修复 HTTP 隧道请求结束直接 drop 上游连接导致客户端 relay 刷 `unexpected EOF` WARN 的问题（`UpstreamConn` 优雅关闭并发送 TLS `close_notify`）；客户端 Overview 最近事件卡片固定最大高度滚动/最新 10 条/两行截断，`/api/v1/status` 内嵌事件由 100 条降为 20 条；协议/配置默认值不变；已升级云主机与 PVE 并验证两端 token 鉴权、0 新增 WARN 与业务隧道正常，详见 [v0.16.2 验证记录](experiments/2026-12-20-v0.16.2-panel-token-and-http-close-validation.md)。
- **v0.17.0（服务目录、远程客户端配置与 Kubernetes Connector，已发布，tag `v0.17.0`→`32210f1`，Release `50549255483` 全绿/28 资产）**：服务端 `<config_dir>/services.json` 服务目录（HTTP/TCP、ACL/上游 TLS/`proxy_protocol`、0600 原子写、CA 路径约束、静态规则冲突拒绝）、协议 v1.4 可选扩展 `EXT_REMOTE_CONFIG=3`（`RemoteConfig`/`RemoteConfigResult`，会话下发/变更推送/重连重发/diff 应用与结果回报，本地隧道冲突拒绝且不写回 `client.toml`）、面板 Services 页/API/CLI 与审计、`packaging/docker/Dockerfile.client` + `packaging/helm/intrax-connector` Helm Chart（探针/ServiceMonitor/可选证书轮换可写卷），详见 [v0.17.0 设计](superpowers/specs/2026-12-20-v0.17-managed-services-design.md)。
- **v0.17.1（补丁，已发布，tag `v0.17.1`→`9ee702b`，Release `50554055555` 全绿/28 资产，修复纯远程托管客户端无本地 tunnels 解析失败）**：`ClientToml.tunnels` 增加 `#[serde(default)]`，无 `[[tunnels]]`/`tunnels = []` 的远程托管/Connector 配置可正常启动；Helm 生成配置显式写 `tunnels = []`（Chart/appVersion 0.17.1）；v0.17.0 在 Kubernetes Connector 集群验收时发现并修复该问题，详见 [v0.17.1 验证记录](experiments/2026-12-20-v0.17.1-connector-empty-tunnels-validation.md)。
- **v0.18.0（已发布，tag `v0.18.0`→`6e004dc`，Release `50912165258` 全绿/28 资产）**：服务治理、管理员权限与自动发布，合并原拟 v0.18/v0.19/v0.20 范围。已接入健康检查、管理员 OIDC/本地 IdP/RBAC/作用域 token、外部入口检查、托管 DNS 预检/创建/精确接管/预创建/受控清理、旧域名退场、原生 ACME 共享证书与备份恢复；AliDNS/Cloudflare/DNSPod 真实 DNS 与 ACME staging、外部 IdP、M4 和 128 服务长时验收均已通过。详见 [v0.18.0 设计](superpowers/specs/2026-12-20-v0.18-service-health-design.md) 与[实验记录](experiments/2026-12-21-v0.18-live-m4-validation.md)。
- **v0.19.1（2026-12-22，mux 长连接活性热修）**：v0.19.0 媒体流可靠性与高吞吐数据面已交付；生产启用 `data_mux="auto"` 后发现空闲 mux 连接会被中间网络静默半开，导致每个请求重复等待打开超时再逐流回退。v0.19.1 增加双向 15 秒心跳/5 秒 ACK 超时、失效连接上限淘汰、连续两次失败后的 30 秒熔断与单探针恢复，并输出心跳超时和连接淘汰计数。`data_mux` 默认值仍为 `off`。详见 [v0.19.0 设计](superpowers/specs/2026-12-22-v0.19-media-dataplane-bandwidth-design.md) 与[v0.19.1 验收记录](experiments/2026-12-22-v0.19.1-mux-liveness-validation.md)。
- **v0.19.2（2026-12-22，面板与断连收口）**：新增需要携带当前登录凭据的内置指标页和 Mux 心跳/淘汰面板字段；System 页卡片、Linux 快路径及长文本支持收缩换行，管理 API 凭据表单拉齐 label/input 间距；用户态与 splice relay 将正常对端断连按成功结束处理，消除无关 WARN 和错误成员惩罚。详见[验证记录](experiments/2026-12-22-v0.19.2-panel-metrics-validation.md)。
- **v0.20.0（2026-12-22，运行时功能热开关）**：Settings 页新增 Share/Inspector 运行时控制卡片；通过 `GET/PUT /api/v1/runtime-features` 在线启停和调整参数、保留注释原子写回 `server.toml`、校验运行服务与注册表并写审计；SIGHUP/reload 同步热应用可编辑字段，启动期字段继续给出重启提示。详见[设计](superpowers/specs/2026-12-22-v0.20-runtime-feature-toggles-design.md)与[验证记录](experiments/2026-12-22-v0.20-runtime-feature-toggles-validation.md)。
- **v0.20.1（2026-12-23，HTTP 访问方中断收口）**：视频拖动、页面切走等访问方主动 RST/Broken pipe 不再计为隧道 `errors` 或成员失败，仍丢弃未完整消费的上游连接避免错误复用；新增 16 MiB 响应 RST e2e。详见[验证记录](experiments/2026-12-23-v0.20.1-http-disconnect-validation.md)。
- **后续候选**：多边缘与就近接入、Inspector 正文 opt-in/重放与 SIEM 转发、SDK/K8s Operator/Terraform；完整差距矩阵与优先级见 [v0.10 竞品差距分析与规划参考](superpowers/specs/2026-12-18-v0.10-competitor-gap-analysis.md)。

## 5. 明确不做 / 暂缓

- **P2P 打洞**：已决策不做（对端是任意访客）；若未来转向“设备组网”，需单独立项（TUN/overlay）。
- **通用计费/复杂多租户**：随 P3 视需求引入，避免过早复杂化。
- **服务端强制关闭客户端隧道**：需扩协议，按需求再评估（当前仅在服务端侧断开会话）。

---

## 6. 关键指标（用于衡量演进）

| 维度 | 指标 |
|------|------|
| 性能 | 单加密隧道吞吐、CPU/字节、P99 延迟 |
| 可靠性 | 重连成功率、会话存活时长、隧道注册成功率 |
| 成本 | 每隧道 egress 字节、边缘带宽利用率 |
| 安全 | mTLS+token 失败率、面板未授权尝试、证书有效期余量 |
| 运营 | 在线客户端数、配额/限流触发次数、告警数 |

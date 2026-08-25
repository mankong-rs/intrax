# intrax 设计文档

高性能内网穿透工具，对标 frp，使用 Rust 实现。

日期：2026-08-25

## 定位与目标

通用型内网穿透工具，对标 frp 的功能集。核心差异点在数据面：采用 io_uring + 零拷贝追求极致吞吐与低延迟，同时协议设计为易于扩展。

**性能目标**：
- 单隧道吞吐 >= 1 Gbps
- 连接建立毫秒级
- 万级并发连接

**功能范围**：TCP / UDP / HTTP / HTTPS 隧道全支持；服务端单进程多客户端；QUIC 作为可选内部传输；Web 仪表盘 + Prometheus 指标。

**首版范围外（明确排除）**：
- 热重载配置、插件系统、多进程微服务架构
- STCP（加密点对点）——首版只做经服务端中转
- 流量配额（保留每客户端连接数上限）
- 客户端图形界面（保留 CLI）

## 架构方案

采用 **tokio-uring 混合架构**：

- **控制面**（控制通道、TLS 握手、HTTP/HTTPS 域名路由、鉴权、仪表盘、指标）跑标准 `tokio` + `tokio-rustls`
- **数据面**（TCP/UDP 转发）跑 `tokio-uring` + **kTLS**，registered files + `splice`/`sendfile` 实现内核态零拷贝
- 非 Linux 平台数据面降级为 tokio `AsyncFd` + `splice`（sendfile 同样零拷贝，性能略逊）

**传输层抽象——可插拔双传输**：

```
        intrax-core（协议，与传输无关）
                │  Transport trait
        ┌───────┴───────────────┐
    TcpTransport            QuicTransport
  （kTLS 零拷贝路径）      （quinn，韧性优先）
```

- **TcpTransport**：控制连接为 rustls TLS 1.3（用户态加解密，只跑低频控制消息）；数据流为 kTLS 专用 TCP 连接（握手在用户态 rustls 完成，`setsockopt(TCP_ULP, "tls")` 移交内核后加解密在内核态完成）——这是 **splice/sendfile 零拷贝与数据加密同时成立**的前提
- **QuicTransport**：单一 QUIC 连接（quinn + rustls）承载控制流与数据流，提供 0-RTT 重连、连接迁移（客户端 IP 变化不断流）、多路复用抗丢包；UDP 隧道天然走 QUIC 数据报
- 每个客户端在 `Hello` 中声明支持哪些传输，两端协商取交集；默认 TcpTransport，配 QUIC 场景选 QuicTransport

## 工作区布局

Cargo workspace，4 个库 crate + 2 个二进制：

```
intrax/
├── Cargo.toml              # workspace
├── crates/
│   ├── intrax-core/        # 协议编解码、TLV、消息定义、版本/能力协商、配置模型（无 I/O，纯逻辑）
│   ├── intrax-io/          # 传输层：Transport trait + TcpTransport(kTLS零拷贝) + QuicTransport + 平台降级
│   ├── intrax-control/     # 控制通道：握手/能力协商、Token 校验、隧道生命周期管理、注册表
│   ├── intrax-metrics/     # 指标采集、Prometheus exporter、仪表盘数据源
│   └── intrax-dashboard/   # Web 仪表盘（axum + WebSocket 实时刷新）
├── server/                 # 二进制：intrax-server
└── client/                 # 二进制：intrax-client
```

**解耦原则**：
- `intrax-core` 零 I/O 依赖，协议与配置可独立单测；协议编码与传输解耦，同一协议可跑在 TCP 或 QUIC 上
- 传输与协议面通过 trait 接口隔离，`tokio-uring`/`quinn` 只存在于 `intrax-io` 内部，未来可替换
- 控制与数据分离：控制连接承载低频控制消息，数据流走独立通道，互不阻塞

## 控制通道与协议

### 连接模型

每个客户端与服务端建立一条**长期连接**，其形态取决于协商出的传输：

- **TcpTransport**：控制连接 = TCP + rustls TLS 1.3；数据流 = 每条外部流对应一条专用 kTLS TCP 连接
- **QuicTransport**：一条 QUIC 连接，控制流（双向，流 0）+ 数据流（按需开流）+ UDP 数据报

建连毫秒级的关键：数据连接复用 TLS 1.3 会话票据（rustls 握手 + 移交内核 kTLS / QUIC 0-RTT 会话票据），省去 frp 每个数据连接单独用户态握手的开销。

### 帧协议

`intrax-core` 定义，长度前缀 + 版本化帧头 + TLV 消息体：

```
┌────────────────────────────────────────────────────────────┐
│ len: u32 BE        # 消息体长度                              │
│ version: u8        # 帧版本 (major<<4 | minor)               │
│ mtype: u16 BE      # 消息类型（注册表，见下）                  │
│ flags: u8          # bit0=ack-required bit1=error-frame bit2=extension │
│ body: TLV 序列     # 见"TLV 编码与字段演进"                   │
└────────────────────────────────────────────────────────────┘
```

### 消息类型

核心消息类型注册表（`mtype < 0x0100`，`>= 0x0100` 为扩展位，见"扩展性机制"）：

| Type | 方向 | 用途 |
|------|------|------|
| `Hello` | C→S | 携带协议版本、token、能力列表（传输/隧道类型/扩展 ID），建立会话 |
| `HelloResponse` | S→C | 协商结果：降级后的版本、能力交集、会话 ID；拒绝则带错误码 |
| `OpenTunnel` | 双向 | 请求注册一条隧道（隧道类型 + 该类型专属配置 TLV） |
| `TunnelOpened` | S→C | 确认注册，返回分配的公网端口/域名 |
| `TunnelClosed` | 双向 | 隧道生命周期终止 |
| `OpenFlow` | S→C | 流协调：外部连接到达，通知客户端开数据流（带流 ID） |
| `FlowClosed` | 双向 | 数据流结束通知 |
| `Heartbeat` | 双向 | 保活（默认 30s，超时 3 次判定断开） |
| `Ping/Pong` | 双向 | 延迟测量（用于仪表盘） |
| `Error` | 双向 | 带 `IntraxError` 错误码的控制面错误上报 |

### TLV 编码与字段演进

每个消息体是 TLV 序列——这是**向后兼容加字段**的基础：

```
TLV { tag: u16 BE │ flags: u8 (bit7=critical) │ len: u16 BE │ value: bytes }
```

- **新增字段 = 新增 tag**，老对端遇到未知非 critical TLV 直接跳过，无需版本号升级
- **critical 位**：该字段对正确性必须 → 对端若无法识别则回 `Error(UnsupportedField)`
- 字段是可选而非必备：删除/弃用字段不再下发，对端忽略缺省即默认值

### 版本与能力协商

- `Hello` 携带 `proto_version`（major.minor）与 `capabilities` TLV
- **版本规则**：major 不匹配 → `Error(VersionMismatch)`（附服务端版本）；minor 兼容 → 取双方支持的交集功能
- **能力协商**：传输列表、隧道类型列表、扩展 ID 列表，两端取交集，只用双方都支持的特性
- 结果是：老服务端 + 新客户端、新服务端 + 老客户端均可互操作

### 扩展性机制

1. **扩展消息类型**：`mtype >= 0x0100` 的扩展消息，对端不认识时按 flags 处理——非 critical 则忽略（记日志），critical 则回 `Error(UnsupportedMessage)`
2. **隧道类型注册表**：`TunnelType: u16`，核心为 TCP=1 / UDP=2 / HTTP=3 / HTTPS=4，`>= 0x8000` 为自定义类型；`OpenTunnel` 的配置 TLV 内容按类型自解释（类型专属子 schema）
3. **传输扩展**：新增传输只需实现 `Transport` trait 并在能力协商中声明，协议层零改动

### 数据面传输

数据面**不**复用控制连接，按传输而异：

- **TcpTransport**：
  - TCP：外部连接到达 → 服务端经控制通道发 `OpenFlow(流ID)` → 客户端建立到本地端口的连接 + 与服务端的 kTLS 数据连接 → 双向 splice 转发。两腿 splice 均在 Linux 内核完成（kTLS 保证 socket 层面为明文流，内核边收发边加解密）
  - UDP：每隧道一条 AEAD 加密数据报通道，每个数据报带流/会话 ID 用于往返映射
- **QuicTransport**：
  - TCP：外部连接 → `OpenFlow` → 客户端开本地连接 + QUIC 数据流（流 ID 关联），两端读写 QUIC 流转发
  - UDP：QUIC 数据报（quinn datagram）天然承载，带会话 ID；QUIC 自身的流控与重传协议兜底

**流控制**：TcpTransport 靠每流独立 TCP 内核缓冲 + 有界应用层发送队列（默认 64KB）；QuicTransport 靠 QUIC 原生流控。隧道之间天然隔离，单条慢流不影响其他隧道。

### 隧道注册表

服务端内存态：`HashMap<TunnelKey, TunnelState>`，`TunnelKey` 为 (类型, 端口/域名)。状态含：分配端口、绑定客户端 ID、当前活动连接数、累计字节数（喂给指标层）。

### 配置下发

隧道注册由两个方向触发：
- **客户端主动请求**：客户端配置文件声明隧道
- **服务端反向推送**：服务端可主动 `OpenTunnel` 把服务端配置的隧道注册给客户端

## 隧道类型与数据转发路径

公共链路：外部流量到达服务端监听端口后，进入对应隧道处理器，经控制通道协调建立数据通道（kTLS 连接或 QUIC 流），转发到客户端，客户端再转发到本地服务。所有路径共享同一套 `intrax-io` 转发引擎，协议层对隧道类型无感知。

### TCP 隧道（原始端口映射）

```
外部连接 ──► 服务端监听 ──► OpenFlow 协调 ──► kTLS 连接 / QUIC 流 ──► 客户端本地端口
               └──────── splice 零拷贝（TcpTransport 服务端腿） ──┘
```

- TcpTransport 下纯 splice 转发，全程内核态零拷贝；QuicTransport 下走 QUIC 流（用户态一次拷贝）
- 一条外部连接 = 一条专用数据通道（流 ID 关联），关闭时双向 `FlowClosed` 释放

### UDP 隧道（有状态 NAT 会话）

```
外部 UDP ──► 服务端 socket ──► 会话表(5元组→会话ID) ──► AEAD 数据报 / QUIC 数据报 ──► 客户端 socket
```

- 会话表超时淘汰（默认 5min idle），避免 UDP 连接无限累积
- TcpTransport：每隧道一条 AEAD 加密数据报通道；QuicTransport：QUIC 数据报，客户端复用单个 socket 承载多条会话，靠会话 ID 区分

### HTTP 隧道（7 层域名路由）

```
外部 HTTP ──► 服务端 80 端口 ──► 按 Host 头查路由表 ──► 目标客户端隧道 ──► 本地服务
```

- 读 Host 头 + `X-Forwarded-For`/`X-Real-IP` 注入
- 单隧道 = 单域名，路由表 `<domain> → TunnelKey`；未知域名返回 404
- 路由决策在用户态读请求头完成，随后**已读头部字节写回 + 剩余 body 走 splice 零拷贝**（HTTP 只做第一跳路由决策）

### HTTPS 隧道（TLS 终结/透传两种模式）

- **透传模式**：用户态读取 ClientHello 前几个字节解析 SNI 做路由，不解密；已读字节写回后，**整个 TLS 握手与数据流原样 splice 转发**——性能最佳、隐私最安全（默认）
- **终结模式**：服务端持有证书做 TLS 终结，把明文 HTTP 转发给客户端（用于需要服务端做 7 层控制、或客户端本地就是 HTTP 的场景）

HTTP/HTTPS 隧道在服务端共用同一个 80/443 监听端口（通过 Host/SNI 分流），不占用额外端口；TCP/UDP 隧道各自独占一个公网端口。

## 安全模型

四层防线，控制通道基于 rustls（内存安全、无 OpenSSL 依赖），数据通道基于内核 kTLS 或 QUIC：

| 层 | 机制 |
|----|------|
| 控制传输 | rustls TLS 1.3 加密控制连接（用户态），QUIC 传输用 rustls 支持 QUIC 的配置 |
| 数据传输 | **kTLS**（内核态 TLS 1.3）加密 TcpTransport 数据流；QUIC 流/数据报原生加密 |
| 身份 | **双向证书 (mTLS)**：服务端验证客户端证书、客户端验证服务端证书 |
| 会话 | `Hello` 中的 Token 校验，防止未授权客户端接入 |
| 授权 | 隧道注册白名单：服务端配置声明哪些客户端可开哪些隧道 |

- 证书签发：内建 `intrax-gencert` 子命令生成 CA + 客户端证书（或接入外部 PKI）
- TcpTransport 的 UDP 数据报通道用 AEAD 加密（AES-256-GCM），密钥由 mTLS 会话派生
- kTLS 会话密钥由 rustls 完成用户态握手后经 `setsockopt` 移交内核，密钥来源与 mTLS 身份强绑定；QUIC 传输直接复用 rustls 证书体系

## 性能工程

数据面（`intrax-io`）的 io_uring + kTLS 细节（TcpTransport）：

1. **kTLS 前置**：数据连接先在用户态用 rustls 完成 TLS 1.3 握手，随后 `setsockopt(TCP_ULP, "tls")` + `TLS_TX/TLS_RX` 移交内核。此后 splice/sendfile 在该 socket 上合法，加密在内核完成。握手用 TLS 1.3 会话票据复用，建连开销降至 1 次 RTT。
2. **注册文件**：`io_uring_register_files` 预注册 splice 的 in/out fd（外部连接 fd 与数据连接 fd），避免每次 syscall 的查找开销
3. **Linked 链式操作**：`SPLICE(SOCK_IN→PIPE) -> SPLICE(PIPE→SOCK_OUT)` 用 `IOSQE_IO_LINK` 链式提交，一次 submission 完成双向转发，减少 wakeup 次数
4. **多实例**：按 CPU 核数开多个 io_uring 实例，数据流按流 ID 哈希固定到实例，保证无跨线程数据竞争
5. **零拷贝路径**：`sendfile` 用于纯 socket→socket；`splice` + pipe 用于需要解耦的场景
6. **UDP 路径**：用户态封帧 + AEAD，`IORING_OP_RECV` 多缓冲一次收多包

**QUIC 传输（QuicTransport）的取舍**：quinn 用户态实现，无内核零拷贝，但单连接多路复用避免连接风暴、0-RTT 重连、连接迁移抗弱网；吞吐仍可达 1 Gbps+。**默认高吞吐走 TcpTransport，QuicTransport 面向韧性/弱网/重连频繁场景**，二者通过传输协商在 `Hello` 阶段选定，不共存于单条连接。

**背压与流控**：
- TcpTransport：每条数据连接独立 TCP 内核缓冲 + 有界应用层发送队列（默认 64KB），高水位暂停对端写入
- QuicTransport：QUIC 原生流控，不需要额外应用层机制
- 隧道之间天然隔离，单条慢流不影响其他隧道

**控制面开销控制**：
- 心跳/路由/指标都在 tokio 控制面，与数据面零耦合，任何控制面延迟不影响转发吞吐
- 控制消息低频，rustls 用户态加解密开销可忽略
- 指标采集零成本：仅原子计数器，按 15s 间隔聚合导出，不逐包采样

**非 Linux 降级**：`intrax-io` 抽象为 trait，Linux 走 io_uring + kTLS 路径；其他平台数据连接退回 rustls 用户态 TLS（无 kTLS），本地腿仍可 splice（两端皆为明文 fd）；QUIC 传输全平台可用。

## 并发与资源管理

- **万级并发**：tokio 多线程运行时（worker = 核数），每连接轻量任务；io_uring 实例按核拆分，连接哈希路由
- **超时控制**：所有 I/O 有超时（连接 idle、TLS/QUIC 握手、隧道建立），防慢速攻击
- **连接数上限**：服务端可配最大连接数/每客户端配额，超限拒绝
- **QUIC 资源**：QUIC 连接按客户端配额限流，防止单客户端耗竭服务端流配额

## 指标与仪表盘

`intrax-metrics` + `intrax-dashboard`。

**指标收集**（每隧道 + 每客户端 + 全局）：
- 计数器：已建立连接数、活动连接数、累计字节数（in/out）、转发错误数
- 原子计数器零成本采集，无锁无采样

**对外暴露两个端点**：
- `GET /metrics` → Prometheus 文本格式
- `GET /api/v1/*` → JSON（仪表盘数据源）

**仪表盘（axum + 原生 WebSocket）**：
- 隧道列表：类型、公网端口/域名、状态、活动连接、流量
- 客户端列表：ID、在线状态、已注册隧道、所用传输（TCP/QUIC）
- 实时刷新：WebSocket 推送（不轮询）
- 图表：连接数/吞吐量时间序列（服务端内存 1h 环形缓冲）

## 错误处理

**核心原则**：`intrax-core` 定义统一错误枚举 `IntraxError`，每个子系统映射自己的错误，上报时携带语义上下文（`TunnelNotFound`/`AuthFailed`/`PortConflict`/`StreamClosed`/`VersionMismatch`/`UnsupportedMessage` 等），杜绝裸字符串错误。

- **控制面错误**：`Error` 帧带错误码返回给对端（如端口冲突 `TunnelOpened(Err(PortConflict))`），可重试的错误由客户端侧退避重试
- **数据面错误**：转发中断记录到指标，不 panic；通过 `TunnelClosed` 通知注册表清理
- **配置错误**：启动时 fail-fast 校验（端口冲突、证书缺失、域名重复），不静默
- **崩溃安全**：服务端崩溃 → 客户端心跳超时重连 + 隧道自动重注册；QUIC 0-RTT 使重连开销近乎为零

## 测试策略

| 层 | 方式 |
|----|------|
| 单元 | `intrax-core` 帧/TLV 编解码、版本协商、路由表、会话表、配置校验 —— 纯逻辑无 I/O |
| 集成 | 本地起 server+client，分别在 TCP 与 QUIC 传输上打通 TCP/UDP/HTTP 真实数据流（`tokio::test`） |
| 协议演进 | 老客户端↔新服务端、新客户端↔老服务端互操作测试；未知 TLV/未知消息类型忽略测试 |
| 性能基准 | `criterion` 基准 + 单隧道吞吐/并发压测（CI benchmark job），TCP 与 QUIC 传输分别测 |
| 平台矩阵 | 单元测试全平台跑；io_uring + kTLS 专属测试带 `#[cfg(linux)]` 标记 |
| 模糊测试 | 帧/TLV 解析用 `proptest`/`cargo-fuzz` 防畸形输入崩溃 |
| 端到端 | 完整场景：token 鉴权失败、端口冲突、心跳断连重连、UDP 超时淘汰、QUIC 连接迁移 |

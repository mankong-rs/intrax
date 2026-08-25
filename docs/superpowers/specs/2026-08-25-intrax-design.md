# intrax 设计文档

高性能内网穿透工具，对标 frp，使用 Rust 实现。

日期：2026-08-25

## 定位与目标

通用型内网穿透工具，对标 frp 的功能集。核心差异点在数据面：采用 io_uring + 零拷贝追求极致吞吐与低延迟。

**性能目标**：
- 单隧道吞吐 >= 1 Gbps
- 连接建立毫秒级
- 万级并发连接

**功能范围**：TCP / UDP / HTTP / HTTPS 隧道全支持；服务端单进程多客户端；Web 仪表盘 + Prometheus 指标。

**首版范围外（明确排除）**：
- 热重载配置、插件系统、多进程微服务架构
- STCP（加密点对点）——首版只做经服务端中转
- 流量配额（保留每客户端连接数上限）
- 客户端图形界面（保留 CLI）

## 架构方案

采用 **tokio-uring 混合架构**：

- **控制面**（控制通道、TLS 握手、HTTP/HTTPS 域名路由、鉴权、仪表盘、指标）跑标准 `tokio` + `tokio-rustls`
- **数据面**（TCP/UDP 转发）跑 `tokio-uring`，registered buffers + `splice`/`sendfile` 实现用户态零拷贝
- 非 Linux 平台数据面降级为 tokio `AsyncFd` + `splice`（epoll/kqueue 的 sendfile 同样零拷贝，性能略逊）

## 工作区布局

Cargo workspace，4 个库 crate + 2 个二进制：

```
intrax/
├── Cargo.toml              # workspace
├── crates/
│   ├── intrax-core/        # 协议编解码、消息定义、配置模型（无 I/O，纯逻辑）
│   ├── intrax-io/          # 数据面转发引擎（tokio-uring splice/sendfile 零拷贝）+ 平台降级
│   ├── intrax-control/     # 控制通道：TLS 握手、Token 校验、隧道生命周期管理、注册表
│   ├── intrax-metrics/     # 指标采集、Prometheus exporter、仪表盘数据源
│   └── intrax-dashboard/   # Web 仪表盘（axum + WebSocket 实时刷新）
├── server/                 # 二进制：intrax-server
└── client/                 # 二进制：intrax-client
```

**解耦原则**：
- `intrax-core` 零 I/O 依赖，协议与配置可独立单测
- 数据面与协议面通过 trait 接口隔离，`tokio-uring` 只存在于 `intrax-io` 内部，未来可替换
- 控制连接与数据复用同一 TCP 连接上的多路复用（避免每个数据连接单独建 TLS）

## 控制通道与协议

### 连接模型

每个客户端与服务端建立一条**长期控制连接**（TCP + TLS + mTLS），控制消息与数据流在**同一连接上多路复用**。避免 frp 中"每个数据连接单独打隧道"的开销，是连接建立毫秒级的关键。

### 帧协议

`intrax-core` 定义，长度前缀 + 消息体：

```
┌─────────────────────────────────────────────┐
│ 帧头: u32 len (4B, 大端) │ u8 type │ body... │
└─────────────────────────────────────────────┘
```

### 消息类型

| Type | 方向 | 用途 |
|------|------|------|
| `Hello` | C→S | 携带 token + 客户端版本，建立会话 |
| `OpenTunnel` | C→S | 请求注册一条隧道（类型/本地端口/公网端口/域名） |
| `TunnelOpened` | S→C | 确认注册，返回分配的公网端口/域名 |
| `TunnelClosed` | 双向 | 隧道生命周期终止 |
| `Forward` | 双向 | 数据帧：携带流 ID（数据面控制） |
| `FrameAck` | 双向 | 数据面背压与流控制 |
| `Heartbeat` | 双向 | 保活（默认 30s，超时 3 次判定断开） |
| `Ping/Pong` | 双向 | 延迟测量（用于仪表盘） |

### 数据面多路复用

数据面不逐字节加帧——`Forward` 帧只承载**流建立/关闭信号**，实际数据通过：

- **TCP 流**：复用控制连接上按流分段的零拷贝 splice（基于 io_uring linked 操作实现同一 fd 内的 splice，避免数据拷贝到用户态）
- **UDP**：封装为 `Forward` 帧带流 ID 与序号，服务端做有状态 NAT 会话映射

### 隧道注册表

服务端内存态：`HashMap<TunnelKey, TunnelState>`，`TunnelKey` 为 (类型, 端口/域名)。状态含：分配端口、绑定客户端 ID、当前活动连接数、累计字节数（喂给指标层）。

### 配置下发

隧道注册由两个方向触发：
- **客户端主动请求**：客户端配置文件声明隧道
- **服务端反向推送**：服务端可主动 `OpenTunnel` 把服务端配置的隧道注册给客户端

## 隧道类型与数据转发路径

公共链路：外部流量到达服务端监听端口后，进入对应隧道处理器，通过控制连接的多路复用通道转发到客户端，客户端再转发到本地服务。所有路径共享同一套 `intrax-io` 转发引擎。

### TCP 隧道（原始端口映射）

```
外部连接 ──► 服务端监听 ──► [零拷贝 splice] ──► 控制连接流 ──► [零拷贝 splice] ──► 客户端本地端口
```

- 数据面纯 splice 转发，全程用户态零拷贝
- 一条外部连接在控制连接上对应一条虚拟流（4B 流 ID 头），关闭时发 `Forward(Close)` 释放

### UDP 隧道（有状态 NAT 会话）

```
外部 UDP ──► 服务端 socket ──► 会话表(5元组→流ID) ──► 控制连接 Forward 帧 ──► 客户端 socket
```

- 会话表超时淘汰（默认 5min idle），避免 UDP 连接无限累积
- 客户端复用单个 UDP socket 承载多条会话，靠流 ID 区分

### HTTP 隧道（7 层域名路由）

```
外部 HTTP ──► 服务端 80 端口 ──► 按 Host 头查路由表 ──► 目标客户端隧道 ──► 本地服务
```

- 读 Host 头 + `X-Forwarded-For`/`X-Real-IP` 注入
- 单隧道 = 单域名，路由表 `<domain> → TunnelKey`；未知域名返回 404
- 请求头解析后继续走零拷贝数据面（HTTP 只做第一跳路由决策）

### HTTPS 隧道（TLS 终结/透传两种模式）

- **透传模式**：SNI 解析出域名做路由，但不解密，整个 TLS 握手字节原样 splice 转发——性能最佳、隐私最安全（默认）
- **终结模式**：服务端持有证书做 TLS 终结，把明文 HTTP 转发给客户端（用于需要服务端做 7 层控制、或客户端本地就是 HTTP 的场景）

HTTP/HTTPS 隧道在服务端共用同一个 80/443 监听端口（通过 Host/SNI 分流），不占用额外端口；TCP/UDP 隧道各自独占一个公网端口。

## 安全模型

四层防线，全部基于 rustls（内存安全、无 OpenSSL 依赖）：

| 层 | 机制 |
|----|------|
| 传输 | TLS 1.3 加密控制连接与数据面 |
| 身份 | **双向证书 (mTLS)**：服务端验证客户端证书、客户端验证服务端证书 |
| 会话 | `Hello` 中的 Token 校验，防止未授权客户端接入 |
| 授权 | 隧道注册白名单：服务端配置声明哪些客户端可开哪些隧道 |

- 证书签发：内建 `intrax-gencert` 子命令生成 CA + 客户端证书（或接入外部 PKI）
- 数据面沿用控制连接的 TLS 会话加密（无额外握手）

## 性能工程

数据面（`intrax-io`）的 io_uring 细节：

1. **注册文件与固定缓冲**：`io_uring_register_files` + `IORING_REGISTER_BUFFERS`，splice 的 in/out fd 预注册，避免每次 syscall 的查找开销
2. **Linked 链式操作**：`SPLICE(SOCK_IN→PIPE) -> SPLICE(PIPE→SOCK_OUT)` 用 `IOSQE_IO_LINK` 链式提交，一次 submission 完成双向转发，减少 wakeup 次数
3. **Provided buffers**：`IORING_REGISTER_PROVIDED_BUFFERS` 让内核直接提供可复用缓冲，避免用户态内存分配
4. **多实例**：按 CPU 核数开多个 io_uring 实例，数据流按流 ID 哈希固定到实例，保证无跨线程数据竞争
5. **零拷贝路径**：`sendfile` 用于纯 socket→socket；`splice` + pipe 用于需要解耦的场景
6. **UDP 汇合**：`IORING_OP_RECV` 多缓冲一次收多包

**背压与流控**：
- 每流读写各一个有界环形缓冲（默认 64KB），高水位触发 `FrameAck` 暂停对端
- 防止单条慢流拖垮整条控制连接

**控制面开销控制**：
- 心跳/路由/指标都在 tokio 控制面，与数据面零耦合，任何控制面延迟不影响转发吞吐
- 指标采集零成本：仅原子计数器，按 15s 间隔聚合导出，不逐包采样

**非 Linux 降级**：`intrax-io` 抽象为 trait，Linux 走 io_uring 路径，其他平台走 tokio `AsyncFd` + `splice`（sendfile 同样零拷贝，性能仅略逊）。

## 并发与资源管理

- **万级并发**：tokio 多线程运行时（worker = 核数），每连接轻量任务；io_uring 实例按核拆分，连接哈希路由
- **超时控制**：所有 I/O 有超时（连接 idle、TLS 握手、隧道建立），防慢速攻击
- **连接数上限**：服务端可配最大连接数/每客户端配额，超限拒绝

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
- 客户端列表：ID、在线状态、已注册隧道
- 实时刷新：WebSocket 推送（不轮询）
- 图表：连接数/吞吐量时间序列（服务端内存 1h 环形缓冲）

## 错误处理

**核心原则**：`intrax-core` 定义统一错误枚举 `IntraxError`，每个子系统映射自己的错误，上报时携带语义上下文（`TunnelNotFound`/`AuthFailed`/`PortConflict`/`StreamClosed` 等），杜绝裸字符串错误。

- **控制面错误**：带错误码的消息帧返回给对端（如端口冲突 `TunnelOpened(Err(PortConflict))`），可重试的错误由客户端侧退避重试
- **数据面错误**：转发中断记录到指标，不 panic；通过 `TunnelClosed` 通知注册表清理
- **配置错误**：启动时 fail-fast 校验（端口冲突、证书缺失、域名重复），不静默
- **崩溃安全**：服务端崩溃 → 客户端心跳超时重连 + 隧道自动重注册

## 测试策略

| 层 | 方式 |
|----|------|
| 单元 | `intrax-core` 帧编解码、路由表、会话表、配置校验 —— 纯逻辑无 I/O |
| 集成 | 本地起 server+client，打通 TCP/UDP/HTTP 真实数据流（`tokio::test`） |
| 性能基准 | `criterion` 基准 + 单隧道吞吐/并发压测（CI benchmark job） |
| 平台矩阵 | 单元测试全平台跑；io_uring 专属测试带 `#[cfg(linux)]` 标记 |
| 模糊测试 | 帧解析用 `proptest`/`cargo-fuzz` 防畸形输入崩溃 |
| 端到端 | 完整场景：token 鉴权失败、端口冲突、心跳断连重连、UDP 超时淘汰 |

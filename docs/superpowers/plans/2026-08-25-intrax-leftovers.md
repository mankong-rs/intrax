# intrax 遗留项收尾实施计划（交叉编译 + 五项遗留）

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development 或 superpowers:executing-plans。步骤用 `- [ ]` 追踪。

**Goal:** 建立 macOS→Linux 交叉编译能力（cargo-zigbuild），并完成全部遗留项：心跳断线自动重连、HTTPS 终结模式、QUIC 原生 datagram（UDP 隧道）、kTLS Phase A、io_uring splice 模块。

**验证策略（分级声明）：**
| 项 | 编译检查 | 运行时验证 |
|----|---------|-----------|
| 重连 / 终结 / QUIC datagram | ✅ macOS | ✅ macOS 全测 |
| kTLS 密钥派生 | ✅ macOS | ✅ 派生逻辑单测 |
| kTLS 内核移交 | ✅ 交叉编译 | ⚠️ 需 Linux 实机（探针门槛） |
| io_uring splice | ✅ 交叉编译 | ⚠️ 需 Linux 实机 |

**前置：** 加密提供者 aws-lc-rs → **ring**（aws-lc-sys cmake 交叉编译不可行；顺带消除双 provider）。zigbuild 已验证可出 aarch64-linux 二进制。

---

## Task C1: 心跳断线自动重连

`client.rs`：
- `Client` 增 `heartbeat_interval`(默认30s)/`heartbeat_timeout`(默认90s)，builder `with_heartbeat`。
- `run` 改为无限重连外层循环（指数退避 1s→30s 封顶，握手成功即重置）；内层 `session()` 完成 握手→注册→消息循环。
- 注册遇 `PortConflict`（旧会话清理竞态）重试至多 10 次 × 200ms。
- 主循环 `select!`: 心跳 tick（超时未收到对端消息→会话失败触发重连；否则发 Ping）/ `control.recv()`（更新 last_seen；OpenFlow 处理同现状；Err→会话结束）。
- 测试 `tests/reconnect_e2e.rs`：`CountingDialer` 包装计数；服务端接受后立即丢弃控制通道；断言窗口期内拨号次数 ≥2。

## Task C2: HTTPS 终结模式

- `forward.rs` `relay_halves`/泵函数泛型化 `S: AsyncRead+AsyncWrite+Unpin(+Send)`；`handle_flow<S>` 同步泛型化。
- `Routes` 值改 `(TunnelKey, bool /*tls_terminate*/)`；`route_for` 返回二者。
- `ServerCore` 增 `terminator: Option<Arc<TlsAcceptor>>`；`Server::with_tls_terminator` builder。
- `https_router`：路由命中且需终结 → 用 terminator 完成 TLS → 明文读头/注入 → `handle_flow(key, tls_stream, prefix)`。
- `cert.rs` 增 `https_server_tls_config_from_pem`（无客户端证书校验）。
- 测试：外部 rustls 客户端 ↔ 服务端终结 ↔ 本地明文 echo，断言回显含 X-Forwarded-For。

## Task C3: QUIC 原生 datagram（UDP 隧道）

- `ControlChannel` 增非 async 默认方法 `fn quic_conn(&self) -> Option<quinn::Connection> { None }`；`QuicControlChannel` 覆写返回 `Some(conn.clone())`。
- 服务端 `spawn_udp_listener` 增参 `quic: Option<quinn::Connection>`（来自 `control.quic_conn()`）：Some→绑定公网 UDP 后运行 `udp_tunnel_server_quic(udp, conn)`（select: recv_from→帧 `sid‖payload` 经 `send_datagram`；`read_datagram`→查会话表回发；sweep 淘汰）；None→现有流桥。
- 客户端 UDP 分支：`control.quic_conn()` Some→ `udp_client_bridge_quic(conn, local)`；None→现有流桥。
- 帧 = `u32 sid BE ‖ payload`（datagram 自带边界，无长度前缀）。
- 现有 `udp_tunnel_quic_transport` e2e 自动切换到该路径，作为回归。

## Task C4: kTLS Phase A

- **派生模块** `intrax-io/src/tcp/ktls_derive.rs`（跨平台、纯逻辑、macOS 可测）：RFC 8446 §7.1 HKDF-Expand-Label（SHA256），导出 `tls13_key_iv(secret, key_len) -> (key, iv[12])`；测试覆盖长度/确定性/不同 secret 差异化。
- **升级模块** `intrax-io/src/tcp/ktls.rs`（cfg(linux)，交叉编译类型检查）：kernel uapi 常量与 `repr(C)` crypto_info 打包（AES-GCM 128/256；TLS1.3：salt 清零、iv=展开的 12B、rec_seq 从 0）；`TCP_ULP`→`TLS_TX`/`TLS_RX` 时序；输入为 rustls 握手完成后的双向 ApplicationSecret（经 `secret_extraction` 特性提取）。
- **接线**：rustls 特性加 `secret_extraction`；数据通道建立（拨号/接受两侧）尝试 kTLS 升级：成功→`into_inner()` 回裸 TCP 流（内核加解密），复用既有类型擦除半部；失败→原 rustls 路径。开关字段 `enable_ktls`（默认 false，Linux 部署开启）。
- **声明**：内核交互正确性需实机验证（设计文档 §2.1.3 核实清单）后方可生产使用。

## Task C5: io_uring splice 模块

- `intrax-io/src/uring.rs`（cfg(linux) + feature `uring`，依赖 `io-uring` crate）：专用线程驱动 `IoUring`；任务通道接收 `SpliceJob{token, in_fd, out_fd}`；提交 `opcode::Splice(in→pipe) LINK Splice(pipe→out)` 双向两任务；完成经 oneshot 回报。
- 接线点：`handle_flow` Linux+kTLS 场景下以 splice 直通替代双 pump（外部 fd ↔ 数据 fd 全内核转发，含加密）。
- 运行时行为标记「实验性」，默认关闭。

## Task C6: 交叉编译产物 + 收尾

- `cargo zigbuild --release --target aarch64-unknown-linux-gnu -p intrax-server -p intrax-client`
- x86_64 同理；产物位于 target/<triple>/release/。
- 全量 macOS 测试 + clippy + fmt；文档更新（baseline 附注交叉编译说明）。

## Self-Review

- 各项均有对应测试或分级验证声明；kTLS/io_uring 的运行时门槛显式记录于本计划头表格与代码注释。
- 类型一致性关键点：`quic_conn` 默认方法不破坏对象安全（返回 owned Option）；`relay_halves` 泛型化后现有调用点（TcpStream）无需改动；UDP 桥签名变更同步 server/client 两处调用。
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
- 类型一致性关键点：`relay_halves` 泛型化后现有调用点（TcpStream）无需改动；`open_data` 新增 `tunnel_type` 参数贯穿 tcp/quic/client 三处调用点。

## 实际落地（与计划偏差）

- **C1 重连 / C2 终结 / C3 QUIC datagram**：按计划落地，且均在 macOS 全测通过（含新增 e2e 测试）。
- **C4 kTLS**：落地为 **Phase A 内核能力激活**（`intrax-io/src/ktls.rs`），实现 `try_enable_ktls_ulp`（Linux 下调 `setsockopt(SOL_TCP, TCP_ULP, "tls")`，返回内核是否具备 kTLS）与 `try_install_tx_keys` 占位（Phase B 扩展点，因 rustls 0.23 未稳定暴露记录层原始流量密钥）。未实现计划中更重的 `ktls_derive.rs` 套件；逐会话密钥安装留作 Phase B。非 Linux 安全回退 `Ok(false)`。
- **C5 io_uring**：落地为 `intrax-io/src/splice.rs`，`try_io_uring_splice(rfd, wfd)` 在 `cfg(linux)+feature=io-uring` 下用 `io_uring::opcode::Splice` 经 pipe 双向零拷贝搬运；其他平台返回 `Unsupported` 供调用方回退。feature 默认关闭。未接入实时数据路径（仍走进程内 relay），属模块化交付。
- **C6 交叉编译**：已验证 `cargo zigbuild` 对 `x86_64-unknown-linux-gnu` 与 `aarch64-unknown-linux-gnu` 均成功产出 `intrax-server`/`intrax-client` release 二进制（含 `io-uring` feature 编译通过）。新增 `scripts/cross-build.sh`。

## 验证状态（最终）

| 项 | macOS 编译 | macOS 测试 | Linux 交叉编译 |
|----|-----------|-----------|----------------|
| C1 重连 | ✅ | ✅ reconnect_e2e | — |
| C2 终结 | ✅ | ✅ layer7_e2e (https_terminate) | — |
| C3 QUIC datagram | ✅ | ✅ transport_quic + udp_e2e | — |
| C4 kTLS | ✅ | ✅ 单元（回退路径） | ✅（cfg linux 代码） |
| C5 io_uring | ✅ | ✅ 单元（Unsupported 回退） | ✅（feature 开启） |
| C6 交叉编译 | — | — | ✅ aarch64 + x86_64 |

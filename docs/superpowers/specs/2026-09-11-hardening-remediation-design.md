# intrax 全方位加固（审计整改）设计

- 状态：设计定稿，待评审后分批出实施计划
- 日期：2026-09-11
- 来源：三路代码审计（数据面/协议、控制面/生命周期、安全/测试/运维/文档）。
- 关联：既有 spec 与 plan（`docs/superpowers/{specs,plans}/`）。

## 1. 批次划分

- **Batch 1 — 安全 / 正确性（高）**：可本机验证的硬伤，优先。
- **Batch 2 — 健壮性（中）**：超时、上限、并发、账本/指标边界。
- **Batch 3 — 运维 / 测试 / 文档**：发布、可观测、测试补全、文档更正。

每批独立 spec 细化 → plan → 执行；本文件给出统一决策。

## 2. Batch 1 决策（逐项）

1. **帧/消息大小上限**
   - `intrax-core`：新增 `pub const MAX_FRAME_BODY: usize = 64 * 1024;`。
   - `FrameHeader::decode` 与 `StreamDecoder`：`len > MAX_FRAME_BODY` 直接返回 `IntraxError::InvalidData`。
   - 编码侧改 `Frame::encode(&self) -> Result<Vec<u8>, IntraxError>`；`Framed`/`quic` 写出点 `?`。`Tlv::encode`/`put_str` 对 `> u16::MAX` 返回错误（不静默截断）。
   - UDP 单帧上限（`65513`）在限内，不受影响。

2. **`/metrics` 纳入鉴权**
   - `intrax-dashboard-web::with_auth` 保护前缀由 `/api`、`/ws` 扩展为 `+ /metrics`。

3. **数据连接绑定控制会话（防流劫持）**
   - `pending: Arc<Mutex<HashMap<u32, (String /*owner*/, oneshot::Sender<..>)>>>`。
   - `begin_flow` 写入 `(owner, tx)`。
   - data accept 循环：按 `sid` 取 `(owner, tx)`；再用 `registry.get(&key).owner == owner` 校验，否则丢弃并记警告。
   - 会话结束：`pending.lock().await.retain(|_, (o, _)| o != &owner)`。

4. **流等待超时**
   - `handle_flow` 对 `rx.await` 包 `tokio::time::timeout(Duration::from_secs(10), rx)`；超时清理并结束。

5. **`TunnelClosed` / 路由删除 owner 校验**
   - `TunnelClosed`：先校验 `registry.get(&key).owner == owner`，否则忽略并告警。
   - 会话清理删除域名路由前，校验该路由仍由本 `owner` 持有（重连竞态）。

6. **half-close 修复**
   - `relay_halves` 由 `select!` 改为 `tokio::join!` 同时驱动两向至各自结束；各向 EOF 后仅 `shutdown` 自己的写半部（现有 `stream_to_socket`/`socket_to_stream_with_prefix` 行为正确），不再因单向结束丢弃另一向。

7. **隧道监听生命周期**
   - `ServerCore` 新增 `listeners: Arc<Mutex<HashMap<TunnelKey, tokio::task::AbortHandle>>>`。
   - `spawn_tcp_listener`/`spawn_udp_listener` 先 `bind`（失败返回 `Err`），成功再 `tokio::spawn` 并记录 `AbortHandle`。
   - `TunnelClosed`、`unregister_owner`（会话结束）时 `abort()` 对应监听并移除表项。
   - `TunnelOpened` 仅在 bind 成功后回成功，否则回错误。

8. **优雅关闭 / 信号**
   - 引入 `tokio::sync::watch::channel(false)` 作为关机信号。
   - `server/main.rs`：`tokio::signal::ctrl_c` + （unix）SIGTERM → 置位；dashboard `axum::serve(...).with_graceful_shutdown`；`Server::run` 的 accept 循环 `select!` 关机分支退出；退出前**最终 flush 一次账本**。
   - `client/main.rs`：同样信号退出（停止重连、关闭面板）。

9. **准入上限**
   - `handle_control` 握手前：`clients.len() >= max_clients` → 拒绝（返回错误并关闭）。
   - 每 `owner` 活跃流计数：`handle_flow` 在 `begin_flow` 前校验 `active_flows(owner) < max_connections_per_client`；维护 `active: HashMap<String, u32>`，流结束递减。

10. **配置写盘安全**
    - `write_server_limits` / `write_client_tunnels`：tmp 名唯一（pid+随机），写入后 `set_permissions` 继承原文件模式（缺省 `0o600`），`sync_all` 文件，`rename` 后 fsync 父目录。

11. **控制面 token 常量时间比较**
    - 将 `constant_time_eq` 上移到 `intrax-core`（纯函数，无依赖）；`handshake.rs` 用它比较 token；`intrax-dashboard-web` 复用。

12. **前端 token 输入**
    - 新增「设置」入口：输入 dashboard token → 存 `localStorage`，401 时提示；README 更正。
    - WS：仍用 `?token=`，但**改为同源 Cookie 的后续项**记录在 Batch 3（含 CSP/子协议），本批先补 UI 与 `/metrics` 鉴权。

## 3. Batch 2（健壮性）计划项

- TLS/连接/读**超时**：`TcpStream::connect`、`TlsAcceptor::accept`、control/DataOpen 读取、HTTP/HTTPS 头读取均加 `tokio::time::timeout`（默认 10–30s）。
- **UDP**：会话表上限（每隧道）+ 锁序统一（合并为单一结构或固定加锁顺序）；超限不建会话；客户端 session 上限 + 有界 reply 队列。
- **client**：握手成功后重置退避（`session` 上报成功）；维护运行时隧道集合，重连后重新注册；`Reconnecting{attempt}` 真实计数。
- **registry**：`tcp`/`udp` 端口集合分离（`(TunnelType,u16)` 或两个集合）；`alloc_port` 游标。
- **ledger**：flush 跨午夜按日切分；坏行跳过并计数；保留策略（可选 `ledger_retain_days`）；`aggregate` 按范围选文件。
- **限流热应用**：`LimitsConfig` 更新时对**被删除的 override** 重置为默认并同步句柄；`set_default` 同步更新已有句柄规格。
- **指标**：`unregister_*` 改为真正回收（或按 owner 退役后清理），避免 id 无限增长；per-client 以稳定身份（后续）。
- **HTTP 入口**：剥离入站 `X-Forwarded-*` 再注入；`Host` 去端口；监听地址取 `config.bind`。
- **splice**：`make_pipe` 用 `OwnedFd` 持有，避免悬空 fd。
- **锁 poison**：统一改用 `parking_lot` 或对 poison 容错（`unwrap_or_else(|e| e.into_inner())`）。

## 4. Batch 3（运维/测试/文档）计划项

- **文档**：新增 `LICENSE`（MIT）、`docs/protocol.md`（帧/TLV/消息/tag 参考）、`CONTRIBUTING.md`/`SECURITY.md`；更正 README（配置表、`io-uring` 用法 `-p intrax-io --features io-uring`、token UI、默认 bind 变更）。
- **CI/发布**：`cargo-deny`（advisories/bans/licenses/sources）+ `npm audit`；Rust 作业加 `--locked`；`release.yml` 依赖测试并显式 Node `npm ci`（不再让 build.rs 临时装）；缓存 `node_modules`；`setup-node cache: npm`。
- **依赖**：根 `[workspace.dependencies]` 收敛版本；`rust-toolchain.toml` + `rust-version`（MSRV）；`web/package.json` 去掉 `latest` 改精确版本 + 采用 Vite+ 推荐 React 插件。
- **可观测/运维**：`/healthz`、`/readyz`；`println!`→`tracing`；缺失指标（连接客户端数、握手失败、dashboard 请求）；packaging（`server.toml.example`、加固版 systemd、Dockerfile）。
- **前端**：错误边界 + 显式 unknown-role；用用户可见错误替代吞异常；可访问性（label/keyboard/`aria-sort`/`aria-live`/图表文本替代）；CSP 与安全响应头；token 改 Cookie/子协议。
- **测试**：dashboard HTTP 层（auth 401/200、limits 往返、sessions/disconnect）；前端关键页面与 auth 失败路径；Linux `--all-features`（io-uring/kTLS）CI 作业；降低时序 flake（虚拟时钟/轮询）。

## 5. 验收

- 每批：`cargo fmt --check`、`cargo clippy -D warnings`、`cargo test --workspace`、`cd web && npm run check/test/build` 全绿。
- Batch 1 额外冒烟：超大帧被拒；`/metrics` 无 token 401；不接收流的会话超时清理；`TunnelClosed` 跨 owner 被拒；监听在会话结束后释放（可重绑同端口）；SIGTERM 触发最终账本 flush。

## 6. 风险

- 帧上限改动涉及编码签名变更，需逐个调用点更新（受控）。
- 优雅关闭引入 watch/Notify 与 accept 循环选择，需保证不遗漏清理。
- `parking_lot` 引入新依赖；若避免，用 poison 容错封装。
- 前端 token 存储方式（localStorage→Cookie）需后端配合，放 Batch 3 以免阻塞 Batch 1。

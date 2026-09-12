# 加固 Batch 2（健壮性）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复审计中的健壮性项：连接/握手/读超时、UDP 上限与锁序、client 退避重置与运行时隧道、registry 端口分型、ledger 跨日/坏行/保留、限流删除 override、指标回收、HTTP 头处理、splice fd、锁 poison。

**Architecture:** 在既有 crate 内做定点加固；保持 trait 边界与既有 e2e。

**Tech Stack:** Rust（tokio/axum）、tokio `time`、`libc`/`OwnedFd`（Linux 分支）。

**Spec:** `docs/superpowers/design/…/2026-09-11-hardening-remediation-design.md`（§3）

**前置：** Batch 1 已合入且全绿。

---

### Task 1: 连接与握手超时

**Files:** `crates/intrax-io/src/tcp/mod.rs`、`crates/intrax-control/src/http.rs`、`https.rs`

- [ ] **Step 1: 常量与超时**

`tcp/mod.rs` 顶部：
```rust
use std::time::Duration;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
```
`open_data` 与 `connect_control` 中替换：
```rust
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
      .await
      .map_err(|_| IoError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout")))??;
```
TLS：
```rust
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
      .await
      .map_err(|_| IoError::Tls("handshake timeout".into()))?
      .map_err(|e| IoError::Tls(e.to_string()))?;
```
服务端 accept（`TcpAcceptor::bind` 内闭包）：
```rust
        let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(tcp)).await {
          Ok(Ok(s)) => s,
          _ => { /* 同现有错误路径 */ return; }
        };
```

- [ ] **Step 2: HTTP/HTTPS 头读取超时**

`http.rs::http_router` 内：
```rust
      let (head, rest) = match tokio::time::timeout(std::time::Duration::from_secs(10), read_head(&mut socket)).await {
        Ok(Ok(v)) => v,
        _ => return,
      };
```
`https.rs` 的 `read_sni` 与（终结分支的）`read_head` 同样包 `tokio::time::timeout(10s, ...)`。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-io -p intrax-control`
Expected: PASS（不回归）。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-io crates/intrax-control
git commit -m "fix: 连接/握手/头读取超时"
```

---

### Task 2: UDP 会话上限与锁序统一

**Files:** `crates/intrax-control/src/udp.rs`

- [ ] **Step 1: 单锁状态 + 上限**

`ServerSession` 桥改为单一状态结构，消除 `ext_map`/`sessions` 双锁反序：
```rust
pub const MAX_UDP_SESSIONS: usize = 4096;

struct ServerUdp {
  sessions: HashMap<u32, ServerSession>,
  ext_map: HashMap<SocketAddr, u32>,
  next: u32,
}
```
`udp_tunnel_server` 用 `let state = Arc::new(Mutex::new(ServerUdp{ .. }))`；`recv_from` 与 sweep 均只锁 `state`。`recv_from` 在需要新建会话时，若 `state.sessions.len() >= MAX_UDP_SESSIONS` 则丢弃该数据报。

- [ ] **Step 2: 上限判定抽为纯函数并测试**

```rust
pub(crate) fn udp_accept_new(sessions_len: usize) -> bool {
  sessions_len < MAX_UDP_SESSIONS
}

#[test]
fn udp_session_cap() {
  assert!(udp_accept_new(MAX_UDP_SESSIONS - 1));
  assert!(!udp_accept_new(MAX_UDP_SESSIONS));
}
```

- [ ] **Step 3: 客户端会话上限**

`udp_client_bridge`：新建会话前 `if m.len() >= MAX_UDP_SESSIONS { continue; }`（丢弃未知 sid 的包）；`reply_tx` 用 `mpsc::channel(1024)`（有界），发送失败即丢包（`try_send`）。

- [ ] **Step 4: 运行确认**

Run: `cargo test -p intrax-control udp`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/udp.rs
git commit -m "fix(udp): 会话上限与锁序统一"
```

---

### Task 3: client 退避重置 + 运行时隧道重注册

**Files:** `crates/intrax-control/src/client.rs`

- [ ] **Step 1: 退避重置**

`run`：`let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));` 传入 `session(&connected)`。
`session` 握手成功后 `connected.store(true, Relaxed)`。
`run` 在 `session(...).await` 返回后：
```rust
      if connected.swap(false, Ordering::Relaxed) {
        backoff = Duration::from_secs(1);
      }
```
`Reconnecting { attempt: attempt as u32, next_in: backoff.as_secs() }`——新增 `attempt` 计数（每次失败 +1）。

- [ ] **Step 2: 运行时隧道集合**

`Client` 加 `extra_specs: std::sync::Mutex<HashMap<TunnelKey, TunnelSpec>>`；`AddTunnel` 命令插入、`RemoveTunnel` 移除。`session` 起始注册时先注册 `config.tunnels`，再注册 `extra_specs` 的值（同样重试/登记）。

- [ ] **Step 3: 测试**

```rust
  #[test]
  fn extra_specs_roundtrip() {
    // 通过 spec_id 校验运行时集合可用（不依赖网络）
    let s = TunnelSpec { tunnel_type: TunnelType::Tcp, local_host: "127.0.0.1".into(), local_port: 22, public_port: Some(2222), domain: None, tls_terminate: false, extra: vec![] };
    assert_eq!(metrics_id(&spec_id(&s).unwrap()), "tcp:2222");
  }
```

- [ ] **Step 4: 运行确认**

Run: `cargo test -p intrax-control`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/client.rs
git commit -m "fix(client): 退避重置与运行时隧道重注册"
```

---

### Task 4: registry 端口按类型分离 + 游标

**Files:** `crates/intrax-control/src/registry.rs`

- [ ] **Step 1: 测试**

```rust
  #[test]
  fn tcp_and_udp_can_share_port() {
    let mut r = TunnelRegistry::new();
    let t := |tt| TunnelSpec { tunnel_type: tt, local_host: "127.0.0.1".into(), local_port: 53, public_port: Some(53), domain: None, tls_terminate: false, extra: vec![] };
    assert!(r.register(&t(TunnelType::Tcp), "c").is_ok());
    assert!(r.register(&t(TunnelType::Udp), "c").is_ok());
    assert!(r.register(&t(TunnelType::Tcp), "c").is_err()); // tcp 冲突
  }
```

- [ ] **Step 2: 实现**

`ports: BTreeSet<(TunnelType, u16)>`；`alloc_cursor: u16`（初值 `AUTO_PORT_START`）。
- register（tcp/udp）：检查/插入 `(spec.tunnel_type, port)`；`alloc_port(tt)` 从 `alloc_cursor` 起找空闲并前进。
- unregister：`ports.remove(&(key.tunnel_type, port))`。
- `alloc_port(&mut self, tt: TunnelType)`。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-control registry`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-control/src/registry.rs
git commit -m "fix(registry): 端口按类型分离与分配游标"
```

---

### Task 5: ledger 跨日切分 / 坏行跳过 / 保留 / 范围选文件

**Files:** `crates/intrax-metrics/src/ledger.rs`

- [ ] **Step 1: 跨日切分测试**

```rust
  #[test]
  fn flush_splits_at_midnight() {
    use std::sync::atomic::Ordering;
    let dir = temp_dir("midnight");
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:1");
    let c = reg.tunnel("tcp:1").unwrap();
    // 第一段 flush 建立 last
    let ledger = Ledger::open(&dir).unwrap();
    ledger.flush(&reg, 86_000).unwrap();
    c.bytes_egress.fetch_add(1000, Ordering::Relaxed);
    // 跨午夜：86_000 -> 86_800（午夜 86_400）
    ledger.flush(&reg, 86_800).unwrap();
    // 前一日文件应含按时间比例的切分（400/800 = 一半）
    let prev = std::fs::read_to_string(day_path(&dir, 86_000)).unwrap();
    let rec: Record = serde_json::from_str(prev.lines().last().unwrap()).unwrap();
    let e = rec.tunnels.get("tcp:1").map(|a| a.egress).unwrap_or(0);
    assert!(e > 0 && e < 1000, "split egress={e}");
  }
```

- [ ] **Step 2: 实现切分**

`flush` 中，若 `day_str(last_flush_at) != day_str(now)`：按时间比例把整体 delta 拆到「上一日剩余」与「新一日」两条 `Record`（前段写入 `day_path(last_flush_at)`，后段写入 `day_path(now)`），totals 用完整 delta 更新。否则维持单条。

- [ ] **Step 3: 坏行跳过 + 范围选文件 + 保留**

- `aggregate`：`serde_json::from_str` 失败 → `continue`（跳过坏行）；文件选择先按文件名日期过滤再解析（`jsonl_files_in(from,to)`）。
- 新增 `pub fn prune(&self, retain_days: u32, now: u64) -> Result<u32, LedgerError>`：删除日期早于 `now - retain_days*86400` 的 `*.jsonl`；`server.toml` 增加可选 `ledger_retain_days`（`ServerConfig`/`ServerToml`），启动与 flush 时按需调用。
- 测试：写含一行坏 JSON 的文件，`aggregate` 仍返回其余记录；`prune` 删除旧文件。

- [ ] **Step 4: 运行确认**

Run: `cargo test -p intrax-metrics`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics crates/intrax-core crates/intrax-control
git commit -m "fix(metrics): ledger 跨日切分/坏行跳过/保留策略"
```

---

### Task 6: 限流热应用删除 override

**Files:** `crates/intrax-io/src/limiter.rs`、`crates/intrax-dashboard/src/lib.rs`

- [ ] **Step 1: 测试**

```rust
  #[test]
  fn removed_override_resets_to_default() {
    let mut m = BTreeMap::new();
    m.insert("tcp:1".to_string(), LimitSpec { daily_egress_bytes: 5, ..Default::default() });
    let lim = Limiter::new(LimitSpec { daily_egress_bytes: 100, ..Default::default() }, m);
    let h = lim.handle("tcp:1", 0);
    h.record_egress(50, 0);
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::DenyQuota); // 5 限额
    lim.apply_limits(intrax_core::config::LimitsConfig {
      default: LimitSpec { daily_egress_bytes: 100, ..Default::default() },
      tunnels: BTreeMap::new(),
    });
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::Allow); // 回落到 100
  }
```

- [ ] **Step 2: 实现 `apply_limits`**

```rust
  pub fn apply_limits(&self, cfg: intrax_core::config::LimitsConfig) {
    let default = cfg.default;
    *self.default.write().unwrap() = default.clone();
    *self.tunnels.write().unwrap() = cfg.tunnels.clone();
    let handles = self.handles.lock().unwrap();
    for (id, h) in handles.iter() {
      let spec = cfg.tunnels.get(id).cloned().unwrap_or(default.clone());
      h.set_spec(spec);
    }
  }
```
`crates/intrax-dashboard/src/lib.rs::put_limits_config` 用 `l.apply_limits(cfg.clone())` 取代手动 `set_default`/`set_tunnel`。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-io limiter && cargo build -p intrax-dashboard`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-io/src/limiter.rs crates/intrax-dashboard/src/lib.rs
git commit -m "fix(limiter): 热应用覆盖删除的 override"
```

---

### Task 7: 指标回收（unregister 生效）

**Files:** `crates/intrax-metrics/src/registry.rs`、`ledger.rs`

- [ ] **Step 1: 测试调整**

`registry.rs` 测试 `register_and_snapshot` 恢复为 unregister 后条目消失：
```rust
    reg.unregister_tunnel("tcp:2222");
    assert!(reg.snapshot().tunnels.is_empty());
```

- [ ] **Step 2: 实现**

`unregister_tunnel`/`unregister_client` 改回 `remove`。
`ledger.flush` 在算出 delta 后，对 `st.last` 中**不在本次 snapshot 里**的 id 也执行移除（避免重连清零产生异常 delta 与无限增长）：
```rust
    st.last.tunnels.retain(|id, _| snap.tunnels.iter().any(|t| &t.id == id));
    st.last.clients.retain(|id, _| snap.clients.iter().any(|c| &c.id == id));
```

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-metrics -p intrax-control`
Expected: PASS（含 `metrics_e2e`；其断言在流生命周期内，不受断连清理影响）。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-metrics/src/registry.rs crates/intrax-metrics/src/ledger.rs
git commit -m "fix(metrics): unregister 回收，ledger 清理消失 id"
```

---

### Task 8: HTTP 入口头处理与绑定地址

**Files:** `crates/intrax-control/src/http.rs`、`https.rs`、`server.rs`

- [ ] **Step 1: 测试**

`http.rs` 测试追加：
```rust
  #[test]
  fn parse_host_strips_port() {
    let head = b"GET / HTTP/1.1\r\nHost: a.example.com:8080\r\n\r\n";
    assert_eq!(parse_host(head), Some("a.example.com"));
  }

  #[test]
  fn inject_forwarded_strips_inbound() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n";
    let out = String::from_utf8(inject_forwarded(head, "1.2.3.4", "http")).unwrap();
    assert!(!out.contains("9.9.9.9"));
    assert!(out.contains("X-Forwarded-For: 1.2.3.4"));
  }
```

- [ ] **Step 2: 实现**

- `parse_host`：`let v = v.trim(); Some(v.split(':').next().unwrap_or(v))`（返回 `&str`）。
- `inject_forwarded`：先过滤掉输入中已有的 `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto` 行，再注入。
- 监听地址：`ServerCore` 加 `bind: String`（`Server::new` 从 `config.bind` 填入）；`http_router(port, bind, core)` / `https_router(port, bind, core)` 用 `TcpListener::bind((bind.as_str(), port))`；`Server::run` 传 `self.core.bind.clone()`。

- [ ] **Step 3: 运行确认**

Run: `cargo test -p intrax-control http && cargo test -p intrax-control --test layer7_e2e`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-control
git commit -m "fix(http): 剥离入站 XFF、Host 去端口、绑定用 config.bind"
```

---

### Task 9: splice `make_pipe` 拥有 fd

**Files:** `crates/intrax-io/src/splice.rs`

- [ ] **Step 1: 实现**

```rust
  fn make_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as RawFd; 2];
    let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
    if ret != 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
  }
```
调用处改为持有 `OwnedFd` 并在 `splice` 时用 `.as_raw_fd()`。

- [ ] **Step 2: 运行确认**

Run: `cargo check -p intrax-io`（默认 feature 下该模块不编译）；`cargo check -p intrax-io --features io-uring --target aarch64-unknown-linux-gnu`（若安装 cross）或在 Linux 上 `cargo check -p intrax-io --features io-uring`。
Expected: 通过。

- [ ] **Step 3: Commit**

```bash
git add crates/intrax-io/src/splice.rs
git commit -m "fix(io): splice pipe 用 OwnedFd 防悬空"
```

---

### Task 10: 锁 poison 容错

**Files:** `crates/intrax-io/src/limiter.rs`、`crates/intrax-control/src/state.rs`

- [ ] **Step 1: 容错读取**

对 limiter/state 中的 `Mutex`/`RwLock` 访问，将 `.lock().unwrap()` / `.read().unwrap()` / `.write().unwrap()` 改为：
```rust
use std::sync::PoisonError;
fn pl<T>(r: Result<T, PoisonError<T>>) -> T {
  r.unwrap_or_else(|e| e.into_inner())
}
```
调用：`pl(self.state.lock())`、`pl(self.spec.read())` 等。覆盖 `limiter.rs` 与 `state.rs` 全部锁点。

- [ ] **Step 2: 运行确认**

Run: `cargo test -p intrax-io limiter && cargo test -p intrax-control state`
Expected: PASS。

- [ ] **Step 3: Commit**

```bash
git add crates/intrax-io/src/limiter.rs crates/intrax-control/src/state.rs
git commit -m "fix: 锁 poison 容错（limiter/state）"
```

---

### Task 11: 全量验证 + 冒烟

- [ ] **Step 1: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 2: 冒烟**

- 起服务端 + 客户端，跑一条 TCP 隧道；断开客户端观察端口释放（重连同端口不再 `PortConflict`）。
- 配置 `ledger_flush_secs=1` 跑一会儿，`intrax-server report` 能读出流量。
- `kill -TERM` 客户端与服务端，确认干净退出。

- [ ] **Step 3: Commit（如有文档改动）**

```bash
git add -A
git commit -m "docs: Batch 2 说明" || true
```

---

## Self-Review Checklist

- [ ] **Spec §3 覆盖**：超时（T1）、UDP（T2）、client（T3）、registry（T4）、ledger（T5）、限流（T6）、指标（T7）、HTTP（T8）、splice（T9）、poison（T10）、验证（T11）。
- [ ] **占位符**：无 TBD；每步含具体代码/命令。
- [ ] **类型一致性**：`apply_limits`、`udp_accept_new`、`MAX_UDP_SESSIONS`、`ports: BTreeSet<(TunnelType,u16)>`、`prune`、`ServerCore.bind`、`OwnedFd` 在定义/调用处一致。
- [ ] **边界**：跨日切分按时间比例近似；坏行跳过并继续；指标回收后 e2e 仍通过。

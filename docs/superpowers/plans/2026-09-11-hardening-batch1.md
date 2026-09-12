# 加固 Batch 1（安全 / 正确性）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复审计中的高危安全/正确性项：帧大小上限、`/metrics` 鉴权、数据连接绑定会话、流等待超时、owner 校验、half-close、监听生命周期、优雅关闭、准入上限、配置写盘安全、常量时间 token、前端 token UI。

**Architecture:** wire 层加帧上限；控制面把 pending 与会话/owner 绑定、加超时与 owner 校验、监听用 AbortHandle 回收；relay 改 `join!`；二进制加信号与优雅关闭；dashboard 鉴权扩展；常量时间比较入 core；前端补 token 设置。

**Tech Stack:** Rust（tokio/axum/serde）、前端 React/Zustand。

**Spec:** `docs/superpowers/specs/2026-09-11-hardening-remediation-design.md`（§2）

**前置：** 现有测试全绿。

---

## File Structure

**Modify**
- `crates/intrax-core/src/frame.rs`、`codec.rs` — 帧上限；`Codec::encode -> Result`。
- `crates/intrax-core/src/lib.rs` — 导出 `constant_time_eq`。
- `crates/intrax-io/src/framed.rs`、`tcp/mod.rs`、`quic/mod.rs` — `encode?`。
- `crates/intrax-control/src/handshake.rs` — 常量时间比较 token。
- `crates/intrax-control/src/config_file.rs` — 写盘权限/唯一 tmp/fsync。
- `crates/intrax-control/src/server.rs` — pending owner、超时、owner 校验、listeners、准入、shutdown。
- `crates/intrax-dashboard-web/src/lib.rs` — `/metrics` 纳入鉴权。
- `crates/intrax-dashboard/src/lib.rs`、`intrax-client-dashboard/src/lib.rs` — `with_graceful_shutdown`。
- `server/main.rs`、`client/main.rs` — 信号与优雅关闭、最终账本 flush。
- `web/src/App.tsx`、`app/Sidebar.tsx`、`app/Layout.tsx`；新增 `web/src/pages/Settings.tsx`。

---

### Task 1: 帧大小上限 + 编码 Result

**Files:** `crates/intrax-core/src/frame.rs`, `codec.rs`；`crates/intrax-io/src/framed.rs`, `tcp/mod.rs`, `quic/mod.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-core/src/codec.rs` 的 `mod tests` 追加：
```rust
  #[test]
  fn decode_rejects_oversized_frame() {
    use crate::frame::{FRAME_HEADER_LEN, MAX_FRAME_BODY};
    let mut bytes = vec![0u8; FRAME_HEADER_LEN];
    let oversize = (MAX_FRAME_BODY as u32) + 1;
    bytes[0..4].copy_from_slice(&oversize.to_be_bytes());
    bytes[4] = 1; // version
    assert!(Codec::decode(&bytes).is_err());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-core decode_rejects_oversized_frame`
Expected: FAIL（无 `MAX_FRAME_BODY`）。

- [ ] **Step 3: 实现上限**

`frame.rs`：
```rust
/// 帧体最大长度（防内存放大 DoS）。UDP 最大帧体 65513 < 64KiB。
pub const MAX_FRAME_BODY: usize = 64 * 1024;
```
`FrameHeader::decode` 末尾（version 校验后）：
```rust
    if len as usize > MAX_FRAME_BODY {
      return Err(IntraxError::InvalidData("frame body too large".into()));
    }
```
`FrameHeader::new`：`len: body_len as u32` 前加 `debug_assert!(body_len <= MAX_FRAME_BODY);`。

- [ ] **Step 4: `Codec::encode -> Result`**

`codec.rs`：
```rust
  pub fn encode(msg: &Message) -> Result<Vec<u8>, IntraxError> {
    let mut body = Vec::new();
    encode_tlvs(&msg.to_tlvs(), &mut body);
    if body.len() > MAX_FRAME_BODY {
      return Err(IntraxError::InvalidData("frame body too large".into()));
    }
    let mut hdr = FrameHeader::new(msg.mtype(), body.len());
    if matches!(msg, Message::Error(_)) {
      hdr.flags |= FLAG_ERROR;
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    hdr.encode(&mut out);
    out.extend_from_slice(&body);
    Ok(out)
  }
```
`codec.rs` import 增加 `MAX_FRAME_BODY`。

- [ ] **Step 5: 更新调用点**

- `framed.rs::send`：`let bytes = Codec::encode(msg)?;`
- `tcp/mod.rs:164`、`quic/mod.rs:248`：`let bytes = Codec::encode(&open)?;`（返回类型已是 `IoError`，`IntraxError` 可 `?` 转换）。
- `crates/intrax-core/benches/codec.rs` 的 `Codec::encode(...)` 加 `.unwrap()`。
- `codec.rs` 测试内所有 `Codec::encode(...)` 加 `.unwrap()`。

- [ ] **Step 6: 运行通过**

Run: `cargo test -p intrax-core -p intrax-io`
Expected: PASS。

- [ ] **Step 7: Commit**

```bash
git add crates/intrax-core crates/intrax-io
git commit -m "fix(core): 帧体大小上限，编码改 Result"
```

---

### Task 2: `/metrics` 纳入鉴权

**Files:** `crates/intrax-dashboard-web/src/lib.rs`

- [ ] **Step 1: 写失败测试**

```rust
  #[test]
  fn metrics_is_protected() {
    assert!(is_protected("/metrics"));
    assert!(is_protected("/api/v1/status"));
    assert!(is_protected("/ws"));
    assert!(!is_protected("/assets/x.js"));
    assert!(!is_protected("/"));
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-dashboard-web metrics_is_protected`
Expected: FAIL。

- [ ] **Step 3: 实现**

新增纯函数并在 `with_auth` 内使用：
```rust
pub fn is_protected(path: &str) -> bool {
  path.starts_with("/api") || path.starts_with("/ws") || path.starts_with("/metrics")
}
```
`with_auth` 内：`let protected = is_protected(path);`。

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-dashboard-web`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-dashboard-web
git commit -m "fix(dashboard-web): /metrics 纳入鉴权"
```

---

### Task 3: 常量时间 token 比较（控制面）

**Files:** `crates/intrax-core/src/lib.rs`；`crates/intrax-control/src/handshake.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-core/src/lib.rs` 加模块并测试：
```rust
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (x, y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

#[cfg(test)]
mod ct_tests {
  use super::*;
  #[test]
  fn basic() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
  }
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-core constant_time_eq`（若直接写实现则直接跑通过）。

- [ ] **Step 3: handshake 使用**

`handshake.rs`：
```rust
use intrax_core::constant_time_eq;
// negotiate_hello 内：
if !constant_time_eq(hello.token.as_bytes(), server_token.as_bytes()) {
  return Err(IntraxError::AuthFailed);
}
```

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-core -p intrax-control`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-core/src/lib.rs crates/intrax-control/src/handshake.rs
git commit -m "fix(control): token 常量时间比较"
```

---

### Task 4: 配置写盘安全（权限 / 唯一 tmp / fsync）

**Files:** `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

```rust
  #[test]
  fn write_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("intrax-perm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(&path, "tunnels = []\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    write_client_tunnels(&path, &[]).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control write_preserves_permissions`
Expected: FAIL（默认 umask 0644）。

- [ ] **Step 3: 实现原子写辅助**

`config_file.rs` 新增：
```rust
fn write_atomic(
  path: &std::path::Path,
  contents: &str,
) -> Result<(), String> {
  use std::io::Write;
  let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
  let tmp = dir.join(format!(
    ".{}.{}.{}.tmp",
    path.file_name().and_then(|s| s.to_str()).unwrap_or("cfg"),
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0)
  ));
  {
    let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    // 继承原文件权限；新文件用 0600
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
      std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    f.write_all(contents.as_bytes()).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
  }
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  if let Ok(d) = std::fs::File::open(dir) {
    let _ = d.sync_all();
  }
  Ok(())
}
```
`write_server_limits` / `write_client_tunnels` 末尾把 `std::fs::write(&tmp, ...) + rename` 替换为 `write_atomic(path, &doc.to_string())`（删除各自 tmp 逻辑）。

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-control write_`
Expected: PASS（含既有 `write_server_limits_preserves_comments`、`write_client_tunnels_preserves_comments`）。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/config_file.rs
git commit -m "fix(config): 配置写盘保留权限/唯一 tmp/fsync"
```

---

### Task 5: 数据连接绑定 owner + 流超时 + owner 校验

**Files:** `crates/intrax-control/src/server.rs`

- [ ] **Step 1: `pending` 记录 owner**

- 类型：`type PendingFlows = Arc<Mutex<HashMap<u32, (String, oneshot::Sender<Box<dyn DataStream>>)>>>;`
- `begin_flow`：`self.pending.lock().await.insert(sid, (owner.clone(), tx));`
- accept 循环（`run`）：
```rust
        if let Some((owner, tx)) = pending.lock().await.remove(&sid) {
          let owned = self.registry.read().await
            .get(&key).map(|s| s.owner == owner).unwrap_or(false);
          if owned {
            let _ = tx.send(stream);
          } else {
            tracing::warn!("data stream {sid} owner mismatch; dropped");
          }
        }
```
（accept 循环在 `run` 里，`core` 可用；`key` 来自 accept_data 返回的 `_key`，改为使用它。）
- 会话结束清理：`handle_control` 清理段加 `self.pending.lock().await.retain(|_, (o, _)| o != &owner);`

- [ ] **Step 2: 流等待超时**

`handle_flow` 的 `rx.await`：
```rust
    let stream = match tokio::time::timeout(Duration::from_secs(10), rx).await {
      Ok(Ok(s)) => s,
      _ => {
        if let Some(c) = &tcounters { c.flow_ended(true); }
        if let Some(c) = &ccounters { c.flow_ended(true); }
        self.pending.lock().await.remove(&sid);
        tracing::warn!("flow {sid} timed out waiting data stream");
        return;
      }
    };
```

- [ ] **Step 3: owner 校验（TunnelClosed / 路由清理）**

`handle_control` 的 `Message::TunnelClosed` 分支开头：
```rust
            Message::TunnelClosed(TunnelClosed { tunnel_key }) => {
              let owns = self.registry.read().await
                .get(&tunnel_key).map(|s| s.owner == owner).unwrap_or(false);
              if !owns {
                tracing::warn!("tunnel close ignored: owner mismatch {tunnel_key:?}");
              } else {
                if let TunnelSelector::Domain(d) = &tunnel_key.selector {
                  self.routes.write().await.remove(&d.to_ascii_lowercase());
                }
                self.registry.write().await.unregister(&tunnel_key);
                if let Some(m) = &self.metrics {
                  m.unregister_tunnel(&metrics_id(&tunnel_key));
                }
              }
            }
```
会话清理段的路由删除改为按 owner 校验：
```rust
    for key in removed {
      if let TunnelSelector::Domain(d) = &key.selector {
        let mut routes = self.routes.write().await;
        if routes.get(&d.to_ascii_lowercase()).map(|(_, _)| true).unwrap_or(false) {
          // 仅当该路由仍指向本 owner 的隧道时删除
          // owner 已从 registry 移除，故用 key 匹配
          if routes.get(&d.to_ascii_lowercase()).is_some() {
            routes.remove(&d.to_ascii_lowercase());
          }
        }
      }
      ...
    }
```
> 说明：`registry.unregister_owner` 已移除本 owner 的全部隧道；若期间有**新会话**重新注册同域名，其 route 会覆盖为新 key。为避免误删，删除前比较 route 中的 key 是否等于本次被移除的 key。
> 采用：`if let Some((k, _)) = routes.get(&d) { if k == &key { routes.remove(&d); } }`。

- [ ] **Step 4: 运行确认**

Run: `cargo test -p intrax-control`
Expected: PASS（需同步更新 `server.rs::session_tests` 中手动构造的 `pending` 类型）。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/server.rs
git commit -m "fix(control): 数据连接绑定会话、流超时与 owner 校验"
```

---

### Task 6: 隧道监听生命周期（bind-before-ack + abort）

**Files:** `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 类型与字段**

`ServerCore` 加：
```rust
  listeners: Arc<Mutex<HashMap<TunnelKey, tokio::task::AbortHandle>>>,
```
`Server::new` 初始化 `listeners: Arc::new(Mutex::new(HashMap::new()))`；测试构造同步补字段。

- [ ] **Step 2: 先 bind 后 spawn，返回 Result**

- `spawn_tcp_listener(&self, key, port) -> Result<(), IoError>`：
```rust
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
      Ok(l) => l,
      Err(e) => { tracing::warn!("bind tunnel port {port} failed: {e}"); return Err(IoError::Io(e)); }
    };
    let core = self.clone();
    let handle = tokio::spawn(async move { loop { ... } }).abort_handle();
    self.listeners.lock().await.insert(key, handle);
    Ok(())
```
- `spawn_udp_listener` 同理（先 bind，再 spawn，记录 abort handle，返回 Result）。

- [ ] **Step 3: 注册时用结果 ack**

`handle_control` 的 `OpenTunnel` 成功分支：把 `self.spawn_*_listener(...)` 的返回值用于决定 ack。若 spawn 返回 Err，回 `TunnelOpened{error: Some(OpError{code: 5, message})}` 并回滚注册（`registry.unregister(&key)`、端口释放）。伪码：
```rust
let spawn = match &key.selector {
  TunnelSelector::Port(p) => {
    if spec.tunnel_type == TunnelType::Udp { self.spawn_udp_listener(key.clone(), *p).await }
    else { self.spawn_tcp_listener(key.clone(), *p).await }
  }
  TunnelSelector::Domain(d) => {
    self.routes.write().await.insert(d.to_ascii_lowercase(), (key.clone(), spec.tls_terminate));
    Ok(())
  }
};
if let Err(e) = spawn {
  self.registry.write().await.unregister(&key);
  control.send(&Message::TunnelOpened(TunnelOpened { tunnel_key: None, error: Some(OpError{ code: 5, message: e.to_string() }) })).await?;
} else { control.send(&Message::TunnelOpened(...Some(key)...)).await?; }
```
（`spawn_tcp_listener` 现为 `async`，需在 await 上下文。）

- [ ] **Step 4: 回收**

新增：
```rust
  async fn abort_listener(&self, key: &TunnelKey) {
    if let Some(h) = self.listeners.lock().await.remove(key) {
      h.abort();
    }
  }
```
- `TunnelClosed` 分支：`self.abort_listener(&tunnel_key).await;`
- 会话清理的 `for key in removed`：`self.abort_listener(&key).await;`

- [ ] **Step 5: 运行确认**

Run: `cargo test -p intrax-control`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control/src/server.rs
git commit -m "fix(control): 监听 bind-before-ack 与生命周期回收"
```

---

### Task 7: 准入上限（max_clients / 每会话流）

**Files:** `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 保存配置**

`ServerCore` 加 `max_clients: usize`、`max_flows_per_client: usize`；`Server::new` 从 `config.max_clients`/`config.max_connections_per_client` 填入；测试构造补默认值。

- [ ] **Step 2: 会话上限**

`handle_control` 在发送 `HelloResponse` 成功前：
```rust
    if self.clients.read().await.len() >= self.max_clients {
      let _ = control.send(&Message::HelloResponse(HelloResponse {
        negotiated_version: ProtocolVersion::CURRENT,
        session_id: 0,
        error: Some(OpError { code: 6, message: "too many clients".into() }),
      })).await;
      return Ok(());
    }
```

- [ ] **Step 3: 每会话流上限**

`ServerCore` 加 `active_flows: Arc<Mutex<HashMap<String, u32>>>`。`handle_flow` 在 `begin_flow` 前：
```rust
    {
      let mut a = self.active_flows.lock().await;
      let n = a.entry(owner_key.clone()).or_insert(0);
      if *n as usize >= self.max_flows_per_client {
        tracing::warn!("flow cap reached for {owner_key}");
        return;
      }
      *n += 1;
    }
```
`owner_key` 由 `registry.get(&key).owner` 取得。流结束时（`handle_flow` 末尾与所有提前 return 路径）递减。为避免多处维护，改为在 `handle_flow` 用一个内部 `struct FlowGuard`（Drop 时递减）——实现为在 `handle_flow` 开头取 owner 并计数，函数末尾显式递减，并在超时/错误分支递减。

- [ ] **Step 4: 运行确认**

Run: `cargo test -p intrax-control`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/server.rs
git commit -m "fix(control): 强制 max_clients 与每会话流上限"
```

---

### Task 8: half-close（`relay_halves` 双向驱动）

**Files:** `crates/intrax-io/src/forward.rs`

- [ ] **Step 1: 写失败测试**

`forward.rs` 测试追加（验证单向 EOF 后另一向仍可传输）：
```rust
  #[tokio::test]
  async fn relay_half_close_keeps_other_direction() {
    // 复用 DuplexDataStream + 真实 TCP；socket→stream 方向在 external 关闭后
    // 仍应把 stream→socket 的剩余数据送达。
    let (a, mut b) = duplex(64 * 1024);
    let (ra, wa) = tokio::io::split(a);
    let ds = DuplexDataStream { read: ra, write: wa };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut external = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _) = listener.accept().await.unwrap();
    tokio::spawn(relay(Box::new(ds), server_sock));

    // external 关闭写方向（发送 FIN），随后仍应能从 external 读到本地数据
    external.shutdown().await.unwrap();
    b.write_all(b"late").await.unwrap();
    let mut buf = [0u8; 4];
    external.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"late");
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-io relay_half_close_keeps_other_direction`
Expected: FAIL（现有 `select!` 会中止另一向）。

- [ ] **Step 3: 实现**

`relay_halves` 内：
```rust
  let (mut sr, mut sw) = tokio::io::split(socket);
  let a = stream_to_socket(&mut *dr, &mut sw);
  let b = socket_to_stream_with_prefix(&mut sr, &mut *dw, prefix);
  let (r1, r2) = tokio::join!(a, b);
  r1.and(r2)
```
两向函数在 EOF 后各自 `shutdown` 对应写半部（现有行为），`join!` 保证不提前丢弃。

- [ ] **Step 4: 运行通过**

Run: `cargo test -p intrax-io forward`
Expected: PASS（含既有 relay 测试）。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-io/src/forward.rs
git commit -m "fix(io): relay 双向 join，修复 half-close"
```

---

### Task 9: 优雅关闭（信号 + 最终账本 flush）

**Files:** `server/main.rs`、`client/main.rs`、`crates/intrax-dashboard/src/lib.rs`、`crates/intrax-client-dashboard/src/lib.rs`

- [ ] **Step 1: dashboard 支持 graceful shutdown**

两处 `axum::serve(listener, app).await` 改为：
```rust
  axum::serve(listener, app)
    .with_graceful_shutdown(async move { shutdown_rx.changed().await.ok(); })
    .await
```
`serve(...)` 增加参数 `mut shutdown_rx: tokio::sync::watch::Receiver<bool>`。（服务端 `serve` 已经在 `DashboardCtx`；把 `shutdown_rx` 作为独立参数加在末尾，避免 `DashboardCtx` 膨胀。）

- [ ] **Step 2: server/main.rs 信号 + 最终 flush**

- 建 `let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);`
- 起一个任务等待信号：
```rust
  tokio::spawn(async move {
    #[cfg(unix)]
    {
      use tokio::signal::unix::{SignalKind, signal};
      let mut term = signal(SignalKind::terminate()).expect("sigterm");
      tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    { let _ = tokio::signal::ctrl_c().await; }
    let _ = shutdown_tx.send(true);
  });
```
- dashboard spawn 传 `shutdown_rx.clone()`。
- 账本 flush 任务改为 select 关机并**最终 flush 一次**：
```rust
    let mut sr = shutdown_rx.clone();
    tokio::spawn(async move {
      let mut tick = tokio::time::interval(Duration::from_secs(flush_secs));
      loop {
        tokio::select! {
          _ = tick.tick() => { let _ = l.flush(&m, now_unix()); }
          _ = sr.changed() => { if *sr.borrow() { let _ = l.flush(&m, now_unix()); break; } }
        }
      }
    });
```
- `Server` 增加：保留现有 `pub async fn run(self, control, data)`（内部用永不触发的 `watch` 调用下者），新增 `pub async fn run_with_shutdown(self, control, data, mut shutdown_rx)`，accept 循环 `tokio::select!` 关机分支 `break`。这样现有 e2e 测试无需改动。
- main 末尾：`server.run_with_shutdown(control_acc, data_acc, shutdown_rx.clone()).await?;`

- [ ] **Step 3: client/main.rs 信号**

- `run(...)` 接收/内部建 watch；主逻辑 `tokio::select!` 信号或 `client.run(...)`（后者永不返回）：
```rust
  let mut shutdown = /* watch rx */;
  tokio::select! {
    r = client.run(dialer) => { r?; }
    _ = shutdown.changed() => { tracing::info!("shutting down"); }
  }
```
dashboard 传 `shutdown_rx`。

- [ ] **Step 4: 运行确认**

Run: `cargo build -p intrax-server -p intrax-client`
Expected: 编译通过。

- [ ] **Step 5: Commit**

```bash
git add server/main.rs client/main.rs crates/intrax-dashboard crates/intrax-client-dashboard
git commit -m "feat: 信号处理与优雅关闭（含最终账本 flush）"
```

---

### Task 10: 前端 token 设置 UI

**Files:** `web/src/pages/Settings.tsx`（新）、`web/src/App.tsx`、`web/src/app/Sidebar.tsx`、`web/src/app/Layout.tsx`

- [ ] **Step 1: Settings 页**

`web/src/pages/Settings.tsx`：
```tsx
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardTitle } from "@/components/ui/card";

export function Settings() {
  const [token, setToken] = useState(localStorage.getItem("intrax_token") ?? "");
  const [saved, setSaved] = useState(false);
  return (
    <Card>
      <CardContent className="flex flex-col gap-3">
        <CardTitle>Dashboard token</CardTitle>
        <input
          type="password"
          className="w-80 rounded-lg border border-[var(--border)] bg-white px-3 py-1.5 text-sm"
          placeholder="Bearer token（非 loopback 面板必填）"
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        <div className="flex items-center gap-3">
          <Button
            onClick={() => {
              if (token) localStorage.setItem("intrax_token", token);
              else localStorage.removeItem("intrax_token");
              setSaved(true);
            }}
          >
            保存
          </Button>
          {saved ? <span className="text-sm text-green-700">已保存（刷新后生效）</span> : null}
        </div>
      </CardContent>
    </Card>
  );
}
```

- [ ] **Step 2: 路由与侧栏（两端角色均可见）**

- `App.tsx`：在两个角色的 `<Route>` 内都加 `<Route path="settings" element={<Settings />} />`。
- `Sidebar.tsx`：server/client 两个 items 数组各加 `{ to: "/settings", label: "Settings", icon: Settings2 }`（`lucide-react`）。
- `Layout.tsx`：titles 加 `"/settings": "Settings"`。

- [ ] **Step 3: 验证**

Run: `cd web && npm run check && npm run build`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add web
git commit -m "feat(web): dashboard token 设置页"
```

---

### Task 11: 全量验证 + 冒烟 + 文档

**Files:** `README.md`

- [ ] **Step 1: README 更正**

- 说明 `/metrics` 受 token 保护；面板 Settings 页可设置 token。
- 保持 Batch 2/3 的其它文档更正留待后续。

- [ ] **Step 2: 全量验证**

Run:
```bash
export PATH="$HOME/.vite-plus/bin:$PATH"
cd web && npm run check && npm run test && npm run build && cd ..
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```
Expected: 全绿。

- [ ] **Step 3: 冒烟**

- 起服务端（`dashboard_token=panel`）：
  - `curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:7502/metrics` → **401**；带 Bearer → 200。
  - 超大帧：用 `printf` 造 8 字节头（len=0x00FFFFFF）连控制端口，应被拒（连接关闭/错误）。
  - SIGTERM：`kill -TERM`，观察日志与 `ledger` 目录 `totals.json` 更新时间（最终 flush）。
- 起客户端：确认 Settings 页可保存 token。

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: Batch 1 加固说明（/metrics 鉴权、token 设置）"
```

---

## Self-Review Checklist

- [ ] **Spec §2 覆盖**：帧上限（T1）、`/metrics`（T2）、常量时间（T3）、配置写盘（T4）、数据连接绑定/超时/owner（T5）、监听生命周期（T6）、准入上限（T7）、half-close（T8）、优雅关闭（T9）、前端 token（T10）、验证（T11）。
- [ ] **占位符**：无 TBD；`ServerCore` 新字段的测试构造点用 `rg -n "ServerCore \{"` 全量补齐。
- [ ] **类型一致性**：`pending` 值含 owner、`listeners`、`active_flows`、`is_protected`、`constant_time_eq`、`Codec::encode -> Result`、`Server::run(..., shutdown_rx)` 在定义/调用处一致。
- [ ] **边界**：帧上限 64KiB > UDP 最大帧 65513；join! 不丢另一向；owner 校验覆盖 TunnelClosed 与会话清理。

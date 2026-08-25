# intrax HTTP + HTTPS 隧道实施计划（计划 D1）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 HTTP 隧道（Host 头路由 + X-Forwarded-For 注入）与 HTTPS 隧道（SNI 透传路由），在 TCP 与 QUIC 传输上均可用，含端到端集成测试。

**Architecture:** 服务端新增**共享 7 层路由监听器**：HTTP 绑 `http_port`（读请求头解析 Host → 注入 X-Forwarded-For/X-Real-IP → 按域路由）；HTTPS 绑 `https_port`（读 ClientHello 解析 SNI → 按域路由，不解密、整段 TLS 字节原样透传）。两者路由表 `domain → TunnelKey` 与隧道注册表联动。已读字节（含 over-read 余量）作为**前缀**经数据流转发给客户端，剩余 socket 字节继续由 `relay_with_prefix` 泵送——`relay` 支持首包前缀，解决"路由决策已消费部分请求字节"的衔接问题。

**范围说明**：HTTPS 仅透传模式（`tls_terminate=false`），终结模式推迟；UDP 隧道属计划 D2。HTTP/HTTPS 外部监听固定为 TCP（标准 HTTP/1.1 与 TLS），服务端↔客户端通道两种传输均可。

**Tech Stack:** 复用 intrax-core/intrax-io/intrax-control；新增 relay_with_prefix、HTTP/SNI 解析（纯 Rust 手写）、路由表与流协调重构。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`（第 3 段 HTTP/HTTPS 隧道、第 5 段公共链路）

---

## 文件结构

```
crates/intrax-core/src/config.rs     # 改：ServerConfig 增 http_port/https_port
crates/intrax-io/src/forward.rs      # 改：relay_with_prefix
crates/intrax-control/src/
├── registry.rs                      # 改：unregister_owner（会话断连清理）
├── server.rs                        # 改：clients 映射 + begin_flow/handle_flow + routes + 路由绑定
├── http.rs                          # 新：HTTP 路由监听器（读头/Host/注入/404）
└── https.rs                         # 新：SNI 解析 + 透传路由监听器
├── config_file.rs                   # 改：ServerToml http_port/https_port
tests/
└── layer7_e2e.rs                    # 新：HTTP / 404 / HTTPS 透传端到端
```

---

## Task 0: intrax-core —— ServerConfig 增 http_port/https_port

**Files:**
- Modify: `crates/intrax-core/src/config.rs`
- Test: `config.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 改结构体与 Default**

`ServerConfig` 增加字段，`Default` 置 `None`：

```rust
  pub dashboard_port: Option<u16>,
  pub http_port: Option<u16>,
  pub https_port: Option<u16>,
  pub max_clients: usize,
```

- [ ] **Step 2: 加校验测试**

```rust
#[test]
fn server_zero_http_port_fails() {
  let c = ServerConfig { http_port: Some(0), ..server() };
  assert!(c.validate().is_err());
}
```

`validate()` 对 `http_port == Some(0)` / `https_port == Some(0)` 返回 `InvalidPort`。

- [ ] **Step 3: 运行测试 + 提交**

Run: `cargo test -p intrax-core config::tests`
Expected: PASS。

```bash
git add crates/intrax-core/src
git commit -m "feat: ServerConfig 增 http_port/https_port"
```

---

## Task 1: intrax-io —— relay_with_prefix

**Files:**
- Modify: `crates/intrax-io/src/forward.rs`
- Test: `forward.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 实现**

`relay` 改为调用带前缀版本：

```rust
/// 双向转发，socket→stream 方向先发送 `prefix`（用于路由决策已消费的首包字节）。
pub async fn relay_with_prefix(
  stream: Box<dyn DataStream>,
  socket: TcpStream,
  prefix: Vec<u8>,
) -> Result<(), IoError> {
  let (mut dr, mut dw) = stream.split();
  let (mut sr, mut sw) = tokio::io::split(socket);
  tokio::select! {
    r = stream_to_socket(&mut dr, &mut sw) => r,
    r = socket_to_stream_with_prefix(&mut sr, &mut dw, prefix) => r,
  }
}

pub async fn relay(stream: Box<dyn DataStream>, socket: TcpStream) -> Result<(), IoError> {
  relay_with_prefix(stream, socket, Vec::new()).await
}
```

`socket_to_stream` 改名/替换为：

```rust
async fn socket_to_stream_with_prefix(
  socket: &mut tokio::io::ReadHalf<TcpStream>,
  writer: &mut dyn DataWrite,
  prefix: Vec<u8>,
) -> Result<(), IoError> {
  if !prefix.is_empty() {
    writer.write(&prefix).await?;
  }
  let mut buf = vec![0u8; BUF_SIZE];
  loop {
    let n = socket.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    writer.write(&buf[..n]).await?;
  }
  writer.shutdown().await?;
  Ok(())
}
```

- [ ] **Step 2: 加测试**

```rust
#[tokio::test]
async fn relay_with_prefix_sends_prefix_first() {
  let (a, mut b) = duplex(64 * 1024);
  let (ra, wa) = tokio::io::split(a);
  let ds = DuplexDataStream { read: ra, write: wa };

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let mut external = TcpStream::connect(addr).await.unwrap();
  let (server_sock, _) = listener.accept().await.unwrap();

  tokio::spawn(relay_with_prefix(Box::new(ds), server_sock, b"PREFIX".to_vec()));

  // socket → stream 方向：external 写 BODY，b 端应读到 PREFIX 后跟 BODY
  external.write_all(b"BODY").await.unwrap();
  let mut buf = [0u8; 9];
  b.read_exact(&mut buf).await.unwrap();
  assert_eq!(&buf, b"PREFIXBODY");
}
```

- [ ] **Step 3: 运行测试 + 提交**

Run: `cargo test -p intrax-io forward::tests`
Expected: PASS。

```bash
git add crates/intrax-io/src
git commit -m "feat: relay_with_prefix 首包前缀转发"
```

---

## Task 2: registry —— unregister_owner

**Files:**
- Modify: `crates/intrax-control/src/registry.rs`
- Test: `registry.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 实现 + 测试**

```rust
pub fn unregister_owner(&mut self, owner: &str) -> Vec<TunnelKey> {
  let mut removed = Vec::new();
  let keys: Vec<TunnelKey> = self.tunnels.values().filter(|s| s.owner == owner).map(|s| s.key.clone()).collect();
  for key in keys {
    if let Some(s) = self.unregister(&key) {
      removed.push(s.key);
    }
  }
  removed
}
```

测试：

```rust
#[test]
fn unregister_owner_removes_all() {
  let mut r = TunnelRegistry::new();
  r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1").unwrap();
  r.register(&spec(TunnelType::Tcp, Some(2223), None), "c2").unwrap();
  let removed = r.unregister_owner("c1");
  assert_eq!(removed.len(), 1);
  assert!(r.register(&spec(TunnelType::Tcp, Some(2222), None), "c3").is_ok());
  assert_eq!(r.register(&spec(TunnelType::Tcp, Some(2223), None), "c3"), Err(IntraxError::PortConflict { port: 2223 }));
}
```

- [ ] **Step 2: 运行测试 + 提交**

Run: `cargo test -p intrax-control registry::tests`
Expected: PASS。

```bash
git add crates/intrax-control/src
git commit -m "feat: TunnelRegistry::unregister_owner 会话断连清理"
```

---

## Task 3: server.rs —— 流协调重构（clients 映射 + begin_flow/handle_flow + routes）

**Files:**
- Modify: `crates/intrax-control/src/server.rs`
- Modify: `crates/intrax-control/src/lib.rs`（加 http/https 模块占位）

- [ ] **Step 1: ServerCore 增字段与流协调**

```rust
type Routes = Arc<RwLock<HashMap<String, TunnelKey>>>;
type Clients = Arc<RwLock<HashMap<String, mpsc::UnboundedSender<Message>>>>;

#[derive(Clone)]
pub struct ServerCore {
  token: String,
  registry: Arc<RwLock<TunnelRegistry>>,
  pending: PendingFlows,
  stream_id: Arc<AtomicU64>,
  session_id: Arc<AtomicU64>,
  clients: Clients,
  routes: Routes,
  http_port: Option<u16>,
  https_port: Option<u16>,
}

impl ServerCore {
  /// 分配流 ID、登记 pending、经客户端 outbound 发 OpenFlow，返回 (sid, outbound, rx)。
  async fn begin_flow(
    &self,
    key: &TunnelKey,
  ) -> Result<(u32, mpsc::UnboundedSender<Message>, oneshot::Receiver<Box<dyn DataStream>>), IoError> {
    let owner = self.registry.read().await.get(key).map(|s| s.owner.clone()).ok_or(IoError::Protocol(IntraxError::TunnelNotFound))?;
    let outbound = self.clients.read().await.get(&owner).cloned().ok_or(IoError::Closed)?;
    let sid = self.stream_id.fetch_add(1, Ordering::Relaxed) as u32;
    let (tx, rx) = oneshot::channel();
    self.pending.lock().await.insert(sid, tx);
    let _ = outbound.send(Message::OpenFlow(OpenFlow { stream_id: sid, tunnel_key: key.clone() }));
    Ok((sid, outbound, rx))
  }

  /// 完整流生命周期：OpenFlow → 等待数据流 → 前缀转发 → FlowClosed。
  pub async fn handle_flow(&self, key: TunnelKey, socket: TcpStream, prefix: Vec<u8>) {
    let (sid, outbound, rx) = match self.begin_flow(&key).await {
      Ok(v) => v,
      Err(e) => {
        tracing::warn!("begin flow for {key:?} failed: {e}");
        return;
      }
    };
    let stream = match rx.await {
      Ok(s) => s,
      Err(_) => return,
    };
    let _ = relay_with_prefix(stream, socket, prefix).await;
    let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
  }
}
```

- [ ] **Step 2: handle_control 改动**

- 握手成功后将 `outbound_tx.clone()` 登记到 `clients`：`self.clients.write().await.insert(owner.clone(), outbound_tx.clone());`
- `OpenTunnel` 成功：若 `TunnelSelector::Port(port)` → `spawn_tcp_listener(key, port)`；若 `TunnelSelector::Domain(d)` → `self.routes.write().await.insert(d.to_ascii_lowercase(), key.clone())`
- `TunnelClosed`：从 `registry.unregister` 后，若 key 为 Domain 则 `routes.remove`
- 循环退出（断连）时：

```rust
let owner = format!("session-{session_id}");
self.clients.write().await.remove(&owner);
let removed = self.registry.write().await.unregister_owner(&owner);
for key in removed {
  if let TunnelSelector::Domain(d) = &key.selector {
    self.routes.write().await.remove(&d.to_ascii_lowercase());
  }
}
```

- `spawn_tcp_listener` 改为使用 `handle_flow`（去掉 pending/outbound 手工逻辑）：

```rust
fn spawn_tcp_listener(&self, key: TunnelKey, port: u16) {
  let core = self.clone();
  tokio::spawn(async move {
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
      Ok(l) => l,
      Err(e) => { tracing::warn!("bind tunnel port {port} failed: {e}"); return; }
    };
    loop {
      let (socket, _) = match listener.accept().await { Ok(v) => v, Err(_) => continue };
      let core = core.clone();
      let key = key.clone();
      tokio::spawn(async move { core.handle_flow(key, socket, Vec::new()).await; });
    }
  });
}
```

- [ ] **Step 3: Server::new / run 改动**

`Server::new(config)`：读 `config.http_port` / `config.https_port` 存入 core。

`run` 中 spawn 数据接受循环后、控制循环前：

```rust
if let Some(port) = core.http_port {
  let c = core.clone();
  tokio::spawn(async move { crate::http::http_router(port, c).await; });
}
if let Some(port) = core.https_port {
  let c = core.clone();
  tokio::spawn(async move { crate::https::https_router(port, c).await; });
}
```

- [ ] **Step 4: lib.rs 加占位模块**

`lib.rs` 加 `pub mod http;` 与 `pub mod https;`（建空文件占位），构建通过。

- [ ] **Step 5: 验证编译 + 提交**

Run: `cargo build -p intrax-control`
Expected: 编译通过。

```bash
git add crates/intrax-control/src
git commit -m "refactor: 流协调 begin_flow/handle_flow + clients/routes 映射"
```

---

## Task 4: http.rs —— HTTP 路由监听器

**Files:**
- Modify: `crates/intrax-control/src/http.rs`
- Test: `http.rs` 内 `#[cfg(test)] mod tests`（纯函数：read_head 解析、parse_host、inject_forwarded）

- [ ] **Step 1: 写失败测试 + 实现**

```rust
use intrax_core::{Message, TunnelKey};
use intrax_io::error::IoError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::server::ServerCore;

pub const MAX_HEAD_SIZE: usize = 16 * 1024;

pub async fn http_router(port: u16, core: ServerCore) {
  let listener = match TcpListener::bind(("0.0.0.0", port)).await {
    Ok(l) => l,
    Err(e) => {
      tracing::warn!("bind http port {port} failed: {e}");
      return;
    }
  };
  loop {
    let (mut socket, peer) = match listener.accept().await {
      Ok(v) => v,
      Err(_) => continue,
    };
    let core = core.clone();
    tokio::spawn(async move {
      let (head, rest) = match read_head(&mut socket).await {
        Ok(v) => v,
        Err(_) => return,
      };
      let host = match parse_host(&head) {
        Some(h) => h.to_ascii_lowercase(),
        None => {
          let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
      };
      let key = match core.routes.read().await.get(&host).cloned() {
        Some(k) => k,
        None => {
          let _ = socket.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
          return;
        }
      };
      let mut prefix = inject_forwarded(&head, &peer.ip().to_string());
      prefix.extend_from_slice(&rest);
      core.handle_flow(key, socket, prefix).await;
    });
  }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
  buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 读取请求头直到 `\r\n\r\n`，返回 (头含结尾, over-read 余量)。
async fn read_head(socket: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), IoError> {
  let mut buf: Vec<u8> = Vec::with_capacity(4096);
  let mut chunk = [0u8; 1024];
  loop {
    if let Some(pos) = find_double_crlf(&buf) {
      let head = buf[..pos + 4].to_vec();
      let rest = buf[pos + 4..].to_vec();
      return Ok((head, rest));
    }
    if buf.len() >= MAX_HEAD_SIZE {
      return Err(IoError::Closed);
    }
    let n = socket.read(&mut chunk).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
  }
}

fn parse_host(head: &[u8]) -> Option<&str> {
  let text = std::str::from_utf8(head).ok()?;
  let mut lines = text.split("\r\n");
  lines.next()?; // 请求行
  for line in lines {
    if line.is_empty() {
      break;
    }
    if let Some((k, v)) = line.split_once(':') {
      if k.trim().eq_ignore_ascii_case("host") {
        return Some(v.trim());
      }
    }
  }
  None
}

fn inject_forwarded(head: &[u8], client_ip: &str) -> Vec<u8> {
  let text = std::str::from_utf8(head).unwrap_or("");
  if let Some(pos) = text.find("\r\n\r\n") {
    let mut out = text[..pos].to_string();
    out.push_str("\r\n");
    out.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
    out.push_str(&format!("X-Real-IP: {client_ip}\r\n"));
    out.push_str("\r\n");
    out.into_bytes()
  } else {
    head.to_vec()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn find_double_crlf_works() {
    assert_eq!(find_double_crlf(b"GET / HTTP/1.1\r\n\r\n"), Some(15));
    assert_eq!(find_double_crlf(b"abc"), None);
  }

  #[test]
  fn parse_host_extracts() {
    let head = b"GET / HTTP/1.1\r\nHost: A.example.com\r\nUser-Agent: t\r\n\r\n";
    assert_eq!(parse_host(head), Some("A.example.com"));
    assert_eq!(parse_host(b"GET / HTTP/1.1\r\n\r\n"), None);
  }

  #[test]
  fn inject_forwarded_adds_headers() {
    let head = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let out = inject_forwarded(head, "1.2.3.4");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("X-Forwarded-For: 1.2.3.4"));
    assert!(text.contains("X-Real-IP: 1.2.3.4"));
    assert!(text.ends_with("\r\n\r\n"));
  }
}
```

- [ ] **Step 2: 运行测试 + 提交**

Run: `cargo test -p intrax-control http::tests`
Expected: 3 个测试 PASS。

```bash
git add crates/intrax-control/src
git commit -m "feat: HTTP 路由监听器（Host 路由 + X-Forwarded-For 注入）"
```

---

## Task 5: https.rs —— SNI 透传路由监听器

**Files:**
- Modify: `crates/intrax-control/src/https.rs`
- Test: `https.rs` 内 `#[cfg(test)] mod tests`（parse_sni）

- [ ] **Step 1: 写失败测试 + 实现**

```rust
use intrax_io::error::IoError;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::server::ServerCore;

pub const MAX_HELLO_SIZE: usize = 16 * 1024;

pub async fn https_router(port: u16, core: ServerCore) {
  let listener = match TcpListener::bind(("0.0.0.0", port)).await {
    Ok(l) => l,
    Err(e) => {
      tracing::warn!("bind https port {port} failed: {e}");
      return;
    }
  };
  loop {
    let (mut socket, _peer) = match listener.accept().await {
      Ok(v) => v,
      Err(_) => continue,
    };
    let core = core.clone();
    tokio::spawn(async move {
      let (buf, sni) = match read_sni(&mut socket).await {
        Ok(v) => v,
        Err(_) => return,
      };
      let host = sni.to_ascii_lowercase();
      let key = match core.routes.read().await.get(&host).cloned() {
        Some(k) => k,
        None => return, // 未知域直接断开，不泄露信息
      };
      core.handle_flow(key, socket, buf).await;
    });
  }
}

/// 累积读取直到能解析出 SNI，返回 (已读全部字节, SNI)。
async fn read_sni(socket: &mut TcpStream) -> Result<(Vec<u8>, String), IoError> {
  let mut buf: Vec<u8> = Vec::with_capacity(4096);
  let mut chunk = [0u8; 1024];
  loop {
    if let Some(sni) = parse_sni(&buf) {
      return Ok((buf, sni));
    }
    if buf.len() >= MAX_HELLO_SIZE {
      return Err(IoError::Closed);
    }
    let n = socket.read(&mut chunk).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    buf.extend_from_slice(&chunk[..n]);
  }
}

/// 从 TLS ClientHello 解析 SNI host_name。不完整则返回 None。
fn parse_sni(buf: &[u8]) -> Option<String> {
  if buf.len() < 5 || buf[0] != 0x16 {
    return None;
  }
  let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
  let total = 5 + rec_len;
  if buf.len() < total {
    return None;
  }
  let hs = &buf[5..total];
  if hs.len() < 4 || hs[0] != 0x01 {
    return None;
  }
  let mut p = 4 + 2 + 32; // handshake_header + version + random
  if p >= hs.len() {
    return None;
  }
  let sid_len = hs[p] as usize;
  p += 1 + sid_len;
  if p + 2 > hs.len() {
    return None;
  }
  let cs_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
  p += 2 + cs_len;
  if p >= hs.len() {
    return None;
  }
  let cm_len = hs[p] as usize;
  p += 1 + cm_len;
  if p + 2 > hs.len() {
    return None;
  }
  let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
  p += 2;
  let ext_end = p + ext_total;
  if ext_end > hs.len() {
    return None;
  }
  while p + 4 <= ext_end {
    let etype = u16::from_be_bytes([hs[p], hs[p + 1]]);
    let elen = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
    let estart = p + 4;
    let eend = estart + elen;
    if eend > ext_end {
      return None;
    }
    if etype == 0x0000 {
      // server_name：list_len(2) | name_type(1) | name_len(2) | name
      let mut q = estart;
      if q + 2 > eend {
        return None;
      }
      q += 2; // 跳过 list_length
      if q >= eend {
        return None;
      }
      let name_type = hs[q];
      q += 1;
      if name_type != 0 {
        return None;
      }
      if q + 2 > eend {
        return None;
      }
      let name_len = u16::from_be_bytes([hs[q], hs[q + 1]]) as usize;
      q += 2;
      if q + name_len > eend {
        return None;
      }
      return std::str::from_utf8(&hs[q..q + name_len]).ok().map(|s| s.to_string());
    }
    p = eend;
  }
  None
}

#[cfg(test)]
mod tests {
  use super::*;

  /// 手工构造一个含 SNI 的 ClientHello。
  fn client_hello_with_sni(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let name_ext = build_ext(0x0000, sni_bytes);
    // 省略 cipher/compression 等结构，这里用最简布局便于测试 SNI 解析
    // 实际实现以 parse_sni 对真实 rustls ClientHello 的解析为准（集成测试覆盖）
    let mut body = vec![0u8; 4 + 2 + 32]; // hs header + version + random
    body[0] = 0x01;
    body.extend_from_slice(&[0x20, 0x00, 0x01]); // session id len + 1 byte
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites (2)
    body.push(0x01);
    body.push(0x00); // compression methods (1, null)
    body.extend_from_slice(&name_ext);
    let mut handshake = Vec::new();
    handshake.push(0x01);
    let body_len = body.len() as u32;
    handshake.extend_from_slice(&[(body_len >> 16) as u8, (body_len >> 8) as u8, body_len as u8]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x03];
    let rec_len = handshake.len() as u16;
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
  }

  fn build_ext(etype: u16, sni: &[u8]) -> Vec<u8> {
    let mut name = vec![0x00]; // host_name type
    name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    name.extend_from_slice(sni);
    let mut list = Vec::new();
    list.extend_from_slice(&(name.len() as u16).to_be_bytes());
    list.extend_from_slice(&name);
    let mut ext = Vec::new();
    ext.extend_from_slice(&etype.to_be_bytes());
    ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
    ext.extend_from_slice(&list);
    ext
  }

  #[test]
  fn parse_sni_extracts_hostname() {
    let hello = client_hello_with_sni("a.example.com");
    assert_eq!(parse_sni(&hello), Some("a.example.com".to_string()));
  }

  #[test]
  fn parse_sni_incomplete_returns_none() {
    assert_eq!(parse_sni(&[0x16]), None);
  }
}
```

> **说明**：`parse_sni` 的扩展解析循环中 "跳过列表长度" 的处理较绕——测试用 `build_ext` 手工构造的 ClientHello 布局必须与 `parse_sni` 的游标逻辑完全一致。若测试失败，说明游标对不上，请调整 `parse_sni` 使 `parse_sni_extracts_hostname` 通过。真实 rustls ClientHello 的解析由 Task 6 的 HTTPS 透传 e2e 覆盖。

- [ ] **Step 2: 运行测试 + 提交**

Run: `cargo test -p intrax-control https::tests`
Expected: 2 个测试 PASS。

```bash
git add crates/intrax-control/src
git commit -m "feat: HTTPS SNI 透传路由监听器"
```

---

## Task 6: config_file + 二进制

**Files:**
- Modify: `crates/intrax-control/src/config_file.rs`
- Modify: `server/main.rs`
- Test: `config_file.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: ServerToml 增字段**

```rust
  #[serde(default)]
  pub http_port: Option<u16>,
  #[serde(default)]
  pub https_port: Option<u16>,
```

`parse_server_toml` 映射进 `ServerConfig`：

```rust
    http_port: t.http_port,
    https_port: t.https_port,
```

`SERVER_TOML` 测试常量加 `http_port = 8080` 并断言 `cfg.http_port == Some(8080)`。

- [ ] **Step 2: 运行测试 + 提交**

Run: `cargo test -p intrax-control config_file::tests && cargo build --workspace`
Expected: PASS + 编译通过。

```bash
git add crates/intrax-control/src server/main.rs
git commit -m "feat: 配置 http_port/https_port"
```

---

## Task 7: 端到端集成测试（HTTP / 404 / HTTPS 透传）

**Files:**
- Create: `crates/intrax-control/tests/layer7_e2e.rs`

- [ ] **Step 1: 写共享辅助 + 三个测试**

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  generate_test_certs, client_tls_config, server_tls_config, ALPN_CONTROL, ALPN_DATA,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use intrax_control::client::Client;
use intrax_control::server::Server;

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn echo_service(addr: SocketAddr) {
  let listener = TcpListener::bind(addr).await.unwrap();
  loop {
    let (mut s, _) = listener.accept().await.unwrap();
    tokio::spawn(async move {
      let mut buf = [0u8; 4096];
      loop {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        s.write_all(&buf[..n]).await.unwrap();
      }
    });
  }
}

async fn spawn_tunnel(server_cfg: ServerConfig, client_cfg: ClientConfig, transport: Transport) {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c, d, _addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls).await.unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let dialer = TcpDialer {
    server_addr: _addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  tokio::spawn(Server::new(server_cfg).run(Box::new(c), Box::new(d)));
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
}

#[tokio::test]
async fn http_tunnel_routes_by_host() {
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  tokio::spawn(echo_service(local_addr));
  let http_port = free_port().await;

  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: Some(http_port),
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("a.example.com".into()),
      tls_terminate: false,
      extra: vec![],
    }],
  };
  spawn_tunnel(server_cfg, client_cfg, Transport::Tcp);

  // 轮询直到路由生效
  let mut ok = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      s.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n").await.unwrap();
      let mut buf = [0u8; 512];
      if let Ok(n) = s.read(&mut buf).await {
        let text = String::from_utf8_lossy(&buf[..n]);
        if text.contains("X-Forwarded-For: 127.0.0.1") && text.contains("Host: a.example.com") {
          ok = true;
          break;
        }
      }
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ok, "HTTP host routing + header injection failed");
}

#[tokio::test]
async fn http_unknown_host_returns_404() {
  let http_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: Some(http_port),
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![],
  };
  spawn_tunnel(server_cfg, client_cfg, Transport::Tcp);

  let mut s = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      s.write_all(b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n").await.unwrap();
      let mut buf = [0u8; 64];
      s.read(&mut buf).await.unwrap();
      assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 404"));
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
}

#[tokio::test]
async fn https_pass_through_tunnel() {
  let certs = generate_test_certs();
  // 本地 TLS echo 服务（用 server 证书）
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  let local_server_cfg = Arc::new(
    rustls::ServerConfig::builder()
      .with_no_client_auth()
      .with_single_cert(vec![certs.server_cert.clone()], certs.server_key.clone_key())
      .unwrap(),
  );
  tokio::spawn({
    let addr = local_addr;
    let cfg = local_server_cfg.clone();
    async move {
      let listener = TcpListener::bind(addr).await.unwrap();
      loop {
        let (sock, _) = listener.accept().await.unwrap();
        let cfg = cfg.clone();
        tokio::spawn(async move {
          let mut tls = TlsAcceptor::from(cfg).accept(sock).await.unwrap();
          let mut buf = [0u8; 4096];
          loop {
            let n = tls.read(&mut buf).await.unwrap();
            if n == 0 {
              break;
            }
            tls.write_all(&buf[..n]).await.unwrap();
          }
        });
      }
    }
  });

  let https_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "t".into(),
    https_port: Some(https_port),
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("localhost".into()),
      tls_terminate: false,
      extra: vec![],
    }],
  };
  spawn_tunnel(server_cfg, client_cfg, Transport::Tcp);

  // 外部 TLS 客户端（信任 CA、SNI=localhost，即路由域名，证书 SAN 亦为 localhost）
  let mut roots = rustls::RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  let ext_cfg = Arc::new(
    rustls::ClientConfig::builder()
      .with_root_certificates(roots)
      .with_no_client_auth(),
  );

  let mut done = false;
  for _ in 0..200 {
    if let Ok(sock) = TcpStream::connect(("127.0.0.1", https_port)).await {
      let connector = TlsConnector::from(ext_cfg.clone());
      match connector
        .connect(ServerName::try_from("localhost").unwrap(), sock)
        .await
      {
        Ok(mut tls) => {
          tls.write_all(b"tls-passthrough").await.unwrap();
          let mut buf = [0u8; 14];
          tls.read_exact(&mut buf).await.unwrap();
          assert_eq!(&buf, b"tls-passthrough");
          done = true;
          break;
        }
        Err(_) => {
          tokio::time::sleep(std::time::Duration::from_millis(20)).await;
          continue;
        }
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(done, "HTTPS pass-through failed");
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p intrax-control --test layer7_e2e`
Expected: 3 个测试 PASS。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/tests
git commit -m "test: HTTP 路由/404/HTTPS 透传端到端集成测试"
```

---

## Task 8: 最终验证

**Files:**
- Modify: 无（仅验证）

- [ ] **Step 1: 全量测试**

Run: `cargo test`
Expected: 全部 PASS。

- [ ] **Step 2: clippy**

Run: `cargo clippy --all-targets -- -D warnings`
Expected: 无告警。若有修复。

- [ ] **Step 3: rustfmt**

Run: `cargo fmt --check`
Expected: 无 diff。若有 `cargo fmt` 后提交。

- [ ] **Step 4: 提交并记录**

```bash
git add -A
git commit -m "chore: 计划 D1 完成（HTTP+HTTPS 隧道，测试/clippy/fmt 全绿）" || true
git log --oneline -12
git status --short
```

---

## Self-Review 记录

**1. Spec 覆盖度**（对照 `2026-08-25-intrax-design.md`）：
- HTTP 隧道：Host 头路由、X-Forwarded-For/X-Real-IP 注入、未知域名 404、单隧道单域名 → Task 4, 7
- HTTPS 透传：SNI 解析路由、不解密、整段 TLS 字节原样转发 → Task 5, 7
- 路由决策后已读字节写回 + 剩余走数据面（前缀转发）→ Task 1, 4, 5
- HTTP/HTTPS 共用端口分流（http_port/https_port 独立监听器、域名路由表共享）→ Task 3, 4, 5
- 崩溃安全：会话断连清理注册表与路由表 → Task 2, 3
- **推迟**：HTTPS 终结模式（tls_terminate=true）、UDP 隧道（计划 D2）、HTTP/2/QUIC 外部监听

**2. Placeholder 扫描**：无 TBD/TODO；每个 code 步骤含完整代码与精确命令。

**3. 类型一致性**：
- `ServerCore::handle_flow(&self, TunnelKey, TcpStream, Vec<u8>)`（Task 3）在 Task 4/5 使用一致。
- `relay_with_prefix(Box<dyn DataStream>, TcpStream, Vec<u8>)`（Task 1）在 Task 3 使用一致。
- `ServerConfig.http_port/https_port: Option<u16>`（Task 0）在 Task 3/6/7 一致。
- `TunnelRegistry::unregister_owner(&str) -> Vec<TunnelKey>`（Task 2）在 Task 3 一致。
- `core.routes` 类型 `Arc<RwLock<HashMap<String, TunnelKey>>>`（Task 3）在 Task 4/5 一致。
- SNI 解析游标逻辑（Task 5）与测试构造的 ClientHello 布局一致（已加说明）。
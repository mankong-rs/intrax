# intrax UDP 隧道实施计划（计划 D2）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 UDP 隧道：外部 UDP 数据报经服务端公网 UDP socket → 持久数据流（分帧：`u32 session_id | u16 len | payload`）→ 客户端 → 本地 UDP 服务，回程反向。会话表（外部 5 元组 ↔ session_id）两端维护，5min 空闲淘汰。TCP 与 QUIC 传输均可用，含端到端集成测试。

**Architecture:** UDP 隧道在隧道注册时建立**一条持久数据流**（复用 `begin_flow`/OpenFlow 机制），此后所有该隧道的 UDP 数据报经此流分帧双向传输。服务端 `udp_tunnel_server`：`tokio::select!` 同时轮询公网 UDP socket（收外部数据报→查/建会话→帧写流）与数据流（读帧→按会话表回发外部）。客户端 `udp_client_bridge`：读帧→按 session_id 取/建本地 UDP 会话 socket→发本地服务；本地回包经每会话读取任务回填后帧写流。两端 `time::interval` 周期性淘汰空闲会话（5min）。

**范围说明（与 spec 的关系）**：spec 要求 TCP 传输用"AEAD 数据报通道"、QUIC 用"原生 datagram"。本计划统一采用**持久 TLS/QUIC 流承载分帧数据报**——已被传输层加密（满足加密目标）、传输无关、复用流协调。QUIC 原生 datagram 与专用 AEAD 通道推迟到计划 F。

**Tech Stack:** 复用 intrax-control 流协调；新增 `udp.rs`（帧编解码 + 两端桥）；tokio UdpSocket/select/interval。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`（第 3 段 UDP 隧道、会话表超时淘汰）

---

## 文件结构

```
crates/intrax-control/src/
├── udp.rs        # 新：帧编解码 + udp_tunnel_server + udp_client_bridge
├── server.rs     # 改：OpenTunnel(UDP) → spawn_udp_listener
├── client.rs     # 改：OpenFlow 对 UDP 隧道 → udp_client_bridge
└── lib.rs        # 改：pub mod udp
tests/
└── udp_e2e.rs    # 新：UDP 隧道端到端（TCP + QUIC 传输）
```

---

## Task 0: udp.rs —— 帧编解码与两端桥

**Files:**
- Modify: `crates/intrax-control/src/lib.rs`
- Create: `crates/intrax-control/src/udp.rs`
- Test: `udp.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写实现（含帧编解码 + 两端桥）**

```rust
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use intrax_io::error::IoError;
use intrax_io::transport::{DataRead, DataStream, DataWrite};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

pub const SESSION_TTL: Duration = Duration::from_secs(300);
pub const SESSION_SWEEP: Duration = Duration::from_secs(30);
pub const MAX_DATAGRAM: usize = 65507;

/// 数据报帧：u32 session_id BE | u16 len BE | payload
pub fn encode_frame(session_id: u32, payload: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(6 + payload.len());
  out.extend_from_slice(&session_id.to_be_bytes());
  out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
  out.extend_from_slice(payload);
  out
}

async fn read_exact_data(dr: &mut dyn DataRead, buf: &mut [u8]) -> Result<(), IoError> {
  let mut off = 0;
  while off < buf.len() {
    let n = dr.read(&mut buf[off..]).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    off += n;
  }
  Ok(())
}

pub async fn read_frame_data(dr: &mut dyn DataRead) -> Result<(u32, Vec<u8>), IoError> {
  let mut hdr = [0u8; 6];
  read_exact_data(dr, &mut hdr).await?;
  let session_id = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
  let len = u16::from_be_bytes(hdr[4..6].try_into().unwrap()) as usize;
  if len > MAX_DATAGRAM {
    return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
      "datagram too large".into(),
    )));
  }
  let mut payload = vec![0u8; len];
  read_exact_data(dr, &mut payload).await?;
  Ok((session_id, payload))
}

#[derive(Debug, Clone)]
struct ServerSession {
  ext: SocketAddr,
  last_active: Instant,
}

/// 服务端 UDP 隧道桥：公网 UDP socket ↔ 持久数据流。
pub async fn udp_tunnel_server(udp: UdpSocket, stream: Box<dyn DataStream>) -> Result<(), IoError> {
  let (mut dr, mut dw) = stream.split();
  let sessions = Arc::new(Mutex::new(HashMap::<u32, ServerSession>::new()));
  let ext_map = Arc::new(Mutex::new(HashMap::<SocketAddr, u32>::new()));
  let next = Arc::new(AtomicU32::new(1));
  let mut sweep = tokio::time::interval(SESSION_SWEEP);
  sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

  let mut buf = [0u8; MAX_DATAGRAM];
  loop {
    tokio::select! {
      r = udp.recv_from(&mut buf) => {
        let (n, ext) = match r { Ok(v) => v, Err(_) => break };
        let sid = {
          let mut m = ext_map.lock().await;
          match m.get(&ext) {
            Some(&s) => s,
            None => {
              let s = next.fetch_add(1, Ordering::Relaxed);
              m.insert(ext, s);
              sessions.lock().await.insert(s, ServerSession { ext, last_active: Instant::now() });
              s
            }
          }
        };
        if let Some(s) = sessions.lock().await.get_mut(&sid) {
          s.last_active = Instant::now();
        }
        let frame = encode_frame(sid, &buf[..n]);
        if dw.write(&frame).await.is_err() {
          break;
        }
      }
      r = read_frame_data(&mut *dr) => {
        let (sid, payload) = match r { Ok(v) => v, Err(_) => break };
        let ext = match sessions.lock().await.get(&sid).map(|s| s.ext) {
          Some(e) => e,
          None => continue,
        };
        if let Some(s) = sessions.lock().await.get_mut(&sid) {
          s.last_active = Instant::now();
        }
        if udp.send_to(&payload, ext).await.is_err() {
          break;
        }
      }
      _ = sweep.tick() => {
        let now = Instant::now();
        let mut m = sessions.lock().await;
        let expired: Vec<u32> = m
          .iter()
          .filter(|(_, v)| now.duration_since(v.last_active) > SESSION_TTL)
          .map(|(k, _)| *k)
          .collect();
        for sid in expired {
          if let Some(v) = m.remove(&sid) {
            ext_map.lock().await.remove(&v.ext);
          }
        }
      }
    }
  }
  Ok(())
}

/// 客户端 UDP 隧道桥：持久数据流 ↔ 本地 UDP 服务。
pub async fn udp_client_bridge(
  stream: Box<dyn DataStream>,
  local: (&str, u16),
) -> Result<(), IoError> {
  let (mut dr, mut dw) = stream.split();
  let local_addr: SocketAddr = format!("{}:{}", local.0, local.1)
    .parse()
    .map_err(|e| {
      IoError::Protocol(intrax_core::IntraxError::InvalidData(format!("bad local addr: {e}")))
    })?;
  // session_id → (本地 UDP socket, 最后活跃, 回包读取任务)
  let sessions: Arc<Mutex<HashMap<u32, (UdpSocket, Instant, tokio::task::JoinHandle<()>)>>> =
    Arc::new(Mutex::new(HashMap::new()));
  let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<(u32, Vec<u8>)>();
  let mut sweep = tokio::time::interval(SESSION_SWEEP);
  sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

  loop {
    tokio::select! {
      _ = sweep.tick() => {
        let now = Instant::now();
        let mut m = sessions.lock().await;
        let expired: Vec<u32> = m
          .iter()
          .filter(|(_, (_, last, _))| now.duration_since(*last) > SESSION_TTL)
          .map(|(k, _)| *k)
          .collect();
        for sid in expired {
          if let Some((_, _, h)) = m.remove(&sid) {
            h.abort();
          }
        }
      }
      r = read_frame_data(&mut *dr) => {
        let (sid, payload) = match r { Ok(v) => v, Err(_) => break };
        let sock = {
          let mut m = sessions.lock().await;
          match m.get_mut(&sid) {
            Some((s, last, _)) => {
              *last = Instant::now();
              s.try_clone().map_err(IoError::Io)?
            }
            None => {
              let sock = UdpSocket::bind("0.0.0.0:0").await.map_err(IoError::Io)?;
              let reader_sock = sock.try_clone().map_err(IoError::Io)?;
              let tx = reply_tx.clone();
              let sid2 = sid;
              let handle = tokio::spawn(async move {
                let mut buf = [0u8; MAX_DATAGRAM];
                loop {
                  let (n, _) = match reader_sock.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(_) => break,
                  };
                  if tx.send((sid2, buf[..n].to_vec())).is_err() {
                    break;
                  }
                }
              });
              m.insert(sid, (sock.try_clone().map_err(IoError::Io)?, Instant::now(), handle));
              sock.try_clone().map_err(IoError::Io)?
            }
          }
        };
        let _ = sock.send_to(&payload, local_addr).await;
      }
      r = reply_rx.recv() => {
        let (sid, payload) = match r { Some(v) => v, None => break };
        if dw.write(&encode_frame(sid, &payload)).await.is_err() {
          break;
        }
      }
    }
  }

  for (_, (_, _, h)) in sessions.lock().await.iter() {
    h.abort();
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use async_trait::async_trait;
  use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

  struct DuplexRead {
    r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataRead for DuplexRead {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
      Ok(self.r.read(buf).await?)
    }
  }

  struct DuplexWrite {
    w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataWrite for DuplexWrite {
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      self.w.write_all(buf).await?;
      self.w.flush().await?;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.w.shutdown().await?;
      Ok(())
    }
  }

  struct DuplexDataStream {
    read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataStream for DuplexDataStream {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
      Ok(self.read.read(buf).await?)
    }
    async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
      self.write.write_all(buf).await?;
      self.write.flush().await?;
      Ok(())
    }
    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.write.shutdown().await?;
      Ok(())
    }
    fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
      (Box::new(DuplexRead { r: self.read }), Box::new(DuplexWrite { w: self.write }))
    }
  }

  #[test]
  fn encode_frame_layout() {
    let f = encode_frame(0x01020304, b"hi");
    assert_eq!(&f[..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(&f[4..6], &[0x00, 0x02]);
    assert_eq!(&f[6..], b"hi");
  }

  #[tokio::test]
  async fn read_frame_round_trip() {
    let (a, mut b) = duplex(4096);
    let (ra, _wa) = tokio::io::split(a);
    tokio::spawn(async move {
      let _ = b.write_all(&encode_frame(42, b"payload")).await;
    });
    let mut dr = DuplexRead { r: ra };
    let (sid, payload) = read_frame_data(&mut dr).await.unwrap();
    assert_eq!(sid, 42);
    assert_eq!(payload, b"payload");
  }

  #[tokio::test]
  async fn read_frame_rejects_oversized_len() {
    let (a, mut b) = duplex(4096);
    let (ra, _wa) = tokio::io::split(a);
    tokio::spawn(async move {
      // len = 0xFFFF > MAX_DATAGRAM
      let mut f = vec![0u8; 6];
      f[4] = 0xFF;
      f[5] = 0xFF;
      let _ = b.write_all(&f).await;
    });
    let mut dr = DuplexRead { r: ra };
    assert!(read_frame_data(&mut dr).await.is_err());
  }
}
```

- [ ] **Step 2: 注册模块**

`lib.rs` 加 `pub mod udp;`。

- [ ] **Step 3: 运行测试 + 提交**

Run: `cargo test -p intrax-control udp::tests`
Expected: 3 个测试 PASS。

```bash
git add crates/intrax-control/src
git commit -m "feat: UDP 数据报帧编解码 + 服务端/客户端隧道桥"
```

---

## Task 1: server.rs —— UDP 隧道监听

**Files:**
- Modify: `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 接入 spawn_udp_listener**

导入 `use crate::udp::udp_tunnel_server; use tokio::net::UdpSocket; use intrax_core::TunnelType;`。

在 `handle_control` 的 `OpenTunnel` 成功分支，端口选择器按类型分流：

```rust
TunnelSelector::Port(port) => {
  if spec.tunnel_type == TunnelType::Udp {
    self.spawn_udp_listener(key.clone(), *port);
  } else {
    self.spawn_tcp_listener(key.clone(), *port);
  }
}
```

新增方法（在 `spawn_tcp_listener` 旁）：

```rust
fn spawn_udp_listener(&self, key: TunnelKey, port: u16) {
  let core = self.clone();
  tokio::spawn(async move {
    let udp = match UdpSocket::bind(("0.0.0.0", port)).await {
      Ok(s) => s,
      Err(e) => {
        tracing::warn!("bind udp port {port} failed: {e}");
        return;
      }
    };
    let (sid, outbound, rx) = match core.begin_flow(&key).await {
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
    let _ = udp_tunnel_server(udp, stream).await;
    let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
  });
}
```

- [ ] **Step 2: 验证编译 + 提交**

Run: `cargo build -p intrax-control`
Expected: 编译通过。

```bash
git add crates/intrax-control/src
git commit -m "feat: 服务端 UDP 隧道监听（公网 UDP + 持久流桥）"
```

---

## Task 2: client.rs —— UDP 隧道桥接入

**Files:**
- Modify: `crates/intrax-control/src/client.rs`

- [ ] **Step 1: OpenFlow 分支按类型分流**

导入 `use crate::udp::udp_client_bridge; use intrax_core::TunnelType;`。

`OpenFlow` 分支改为：

```rust
Message::OpenFlow(OpenFlow { stream_id, tunnel_key }) => {
  if let Some(spec) = specs.get(&tunnel_key) {
    match control.open_data(stream_id, &tunnel_key).await {
      Ok(stream) => {
        let host = spec.local_host.clone();
        let port = spec.local_port;
        if spec.tunnel_type == TunnelType::Udp {
          tokio::spawn(async move {
            let _ = udp_client_bridge(stream, (host.as_str(), port)).await;
          });
        } else {
          tokio::spawn(async move {
            match TcpStream::connect((host.as_str(), port)).await {
              Ok(socket) => {
                let _ = relay(stream, socket).await;
              }
              Err(e) => tracing::warn!("connect local {host}:{port} failed: {e}"),
            }
          });
        }
      }
      Err(e) => tracing::warn!("open data stream failed: {e}"),
    }
  } else {
    tracing::warn!("OpenFlow for unknown tunnel: {tunnel_key:?}");
  }
}
```

- [ ] **Step 2: 验证编译 + 提交**

Run: `cargo build -p intrax-control`
Expected: 编译通过。

```bash
git add crates/intrax-control/src
git commit -m "feat: 客户端 UDP 隧道桥（会话 socket + 回包回填）"
```

---

## Task 3: 端到端集成测试（TCP + QUIC）

**Files:**
- Create: `crates/intrax-control/tests/udp_e2e.rs`

- [ ] **Step 1: 写共享辅助 + 两个测试**

```rust
use std::net::SocketAddr;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  generate_test_certs, client_tls_config, quic_client_config, quic_server_config,
  server_tls_config, ALPN_CONTROL, ALPN_DATA,
};
use intrax_io::quic::{QuicAcceptor, QuicDialer};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use tokio::net::{TcpListener, UdpSocket};

use intrax_control::client::Client;
use intrax_control::server::Server;

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn udp_echo_service(addr: SocketAddr) {
  let sock = UdpSocket::bind(addr).await.unwrap();
  let mut buf = [0u8; 65507];
  loop {
    let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
    let _ = sock.send_to(&buf[..n], peer).await;
  }
}

async fn e2e(
  control_acc: Box<dyn ControlAcceptor>,
  data_acc: Box<dyn DataAcceptor>,
  dialer: Box<dyn Dialer>,
  transport: Transport,
) {
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  tokio::spawn(udp_echo_service(local_addr));
  let public_port = free_port().await;

  let server_cfg = ServerConfig { token: "t".into(), ..ServerConfig::default() };
  tokio::spawn(Server::new(server_cfg).run(control_acc, data_acc));

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Udp,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }],
  };
  tokio::spawn(Client::new(client_cfg).run(dialer));

  // 外部 UDP 客户端：发送并期望回显
  let ext = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let mut ok = false;
  for _ in 0..200 {
    let _ = ext.send_to(b"udp-echo", ("127.0.0.1", public_port)).await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(std::time::Duration::from_millis(100), ext.recv_from(&mut buf)).await {
      Ok(Ok((n, _))) if &buf[..n] == b"udp-echo" => {
        ok = true;
        break;
      }
      _ => {}
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ok, "UDP tunnel echo failed");
}

#[tokio::test]
async fn udp_tunnel_tcp_transport() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c, d, addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls).await.unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let dialer = TcpDialer { server_addr: addr, control_config: control_cfg, data_config: data_cfg };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Tcp).await;
}

#[tokio::test]
async fn udp_tunnel_quic_transport() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();
  let (c, d, addr) = QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg).await.unwrap();
  let dialer = QuicDialer { server_addr: addr, client_config: client_cfg };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Quic).await;
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p intrax-control --test udp_e2e`
Expected: 2 个测试 PASS。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/tests
git commit -m "test: UDP 隧道端到端集成测试（TCP + QUIC 传输）"
```

---

## Task 4: 最终验证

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
git commit -m "chore: 计划 D2 完成（UDP 隧道，测试/clippy/fmt 全绿）" || true
git log --oneline -10
git status --short
```

---

## Self-Review 记录

**1. Spec 覆盖度**（对照 `2026-08-25-intrax-design.md`）：
- UDP 隧道（外部 UDP → 服务端 socket → 客户端 → 本地服务，回程反向）→ Task 0, 3
- 会话表 5 元组→session_id + 5min idle 淘汰 → Task 0（两端）
- 数据报带会话 ID 用于往返映射 → Task 0
- 每隧道一条通道承载多条会话 → Task 0（持久流 + 会话 socket）
- **推迟**：QUIC 原生 datagram、AEAD 专用通道（计划 F）、HTTP/HTTPS 之外的应用层

**2. Placeholder 扫描**：无 TBD/TODO；每个 code 步骤含完整代码与精确命令。

**3. 类型一致性**：
- `encode_frame(u32, &[u8]) -> Vec<u8>` / `read_frame_data(&mut dyn DataRead) -> Result<(u32, Vec<u8>)>`（Task 0）在两端桥与测试一致。
- `udp_tunnel_server(UdpSocket, Box<dyn DataStream>)`（Task 0）在 Task 1 一致。
- `udp_client_bridge(Box<dyn DataStream>, (&str, u16))`（Task 0）在 Task 2 一致。
- `begin_flow(&TunnelKey) -> (u32, mpsc::UnboundedSender<Message>, oneshot::Receiver<Box<dyn DataStream>>)`（已有）在 Task 1 一致。
- 会话表在 select 循环内 `lock().await` 短持锁，无跨 await 长持锁；客户端会话 socket 用 `try_clone` 实现"一个存 map 发送、一个进读取任务"。
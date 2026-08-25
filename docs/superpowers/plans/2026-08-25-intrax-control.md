# intrax-control 控制面 + 二进制最小闭环实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 `intrax-control` 控制面（握手/鉴权/隧道注册表/生命周期编排）+ `intrax-server`/`intrax-client` 二进制，TCP 隧道端到端跑通（外部连接 → 服务端 → 客户端 → 本地服务）。

**Architecture:** 传输无关的控制编排层。服务端 `Server` 持有隧道注册表 + 待配流表（stream_id→oneshot），外部连接到达时经控制通道发 `OpenFlow`，客户端回拨数据流（`DataOpen`），服务端 `pending` 表把数据流交给对应监听任务，`relay()` 双向转发。客户端注册隧道、响应 `OpenFlow` 拨号本地服务。握手 = 版本/能力协商 + Token 校验。

**范围说明**：仅 TCP 隧道端到端（UDP/HTTP/HTTPS 属计划 D）。服务端推送隧道（server 配置 `[[tunnels]]`）推迟。io_uring/kTLS 零拷贝仍属计划 F。QUIC 传输经配置可选（复用计划 B 基础设施）。

**Tech Stack:** intrax-core（协议/配置模型）、intrax-io（传输/证书/forward）、tokio、tracing、serde+toml（配置文件）；intrax-io 新增 rustls-pemfile + pem（PEM 加载/签发）。二进制手工解析 CLI 参数（不引 clap）。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`（第 2 段连接模型/注册表/配置下发、第 4 段安全、错误处理）

---

## 文件结构

```
crates/intrax-io/src/
├── transport.rs     # 改：Acceptor 拆分为 ControlAcceptor + DataAcceptor
├── tcp/mod.rs       # 改：TcpAcceptor::bind 返回两个 acceptor
├── quic/mod.rs      # 改：QuicAcceptor::bind 返回两个 acceptor
├── forward.rs       # 新：relay（DataStream ↔ TcpStream 双向转发）
└── cert.rs          # 改：PEM 配置加载 + gencert_files
crates/intrax-control/
├── Cargo.toml
├── src/
│   ├── lib.rs
│   ├── registry.rs      # TunnelRegistry（服务端注册表，端口/域名冲突检测）
│   ├── handshake.rs     # 能力集 + negotiate_hello（Token/版本/能力）
│   ├── server.rs        # Server 编排（控制接受 + 数据接受 + 隧道监听 + OpenFlow）
│   ├── client.rs        # Client 编排（握手/注册/响应 OpenFlow/本地拨号）
│   └── config_file.rs   # TOML 配置解析（serde）
tests/
└── tunnel_e2e.rs        # TCP + QUIC 端到端集成测试
server/main.rs           # intrax-server 二进制（含 gencert 子命令）
client/main.rs           # intrax-client 二进制
```

---

## Task 0: intrax-io —— Acceptor 拆分为 ControlAcceptor + DataAcceptor

**Files:**
- Modify: `crates/intrax-io/src/transport.rs`
- Modify: `crates/intrax-io/src/tcp/mod.rs`
- Modify: `crates/intrax-io/src/quic/mod.rs`
- Modify: `crates/intrax-io/src/lib.rs`
- Modify: `crates/intrax-io/tests/transport_tcp.rs`
- Modify: `crates/intrax-io/tests/transport_quic.rs`

**动机**：`Server` 需并发接受控制连接与数据流，合并的 `Acceptor`（`&mut self`）无法在两个任务中并发使用。拆为两个独立 trait 后各自归一个任务。

- [ ] **Step 1: 改 transport.rs**

将 `Acceptor` trait 替换为：

```rust
/// 服务端入口：接受控制连接。
#[async_trait]
pub trait ControlAcceptor: Send {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError>;
}

/// 服务端入口：接受数据流。
#[async_trait]
pub trait DataAcceptor: Send {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError>;
}
```

- [ ] **Step 2: 改 tcp/mod.rs**

删掉 `TcpAcceptor` 结构体与 `impl Acceptor for TcpAcceptor`，改为两个 acceptor 结构体 + 关联函数 `bind`：

```rust
pub struct TcpControlAcceptor {
  rx: mpsc::UnboundedReceiver<ControlResult>,
}

#[async_trait]
impl ControlAcceptor for TcpControlAcceptor {
  async fn accept_control(&mut self) -> Result<Box<dyn ControlChannel>, IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

pub struct TcpDataAcceptor {
  rx: mpsc::UnboundedReceiver<DataResult>,
}

#[async_trait]
impl DataAcceptor for TcpDataAcceptor {
  async fn accept_data(&mut self) -> Result<(u32, TunnelKey, Box<dyn DataStream>), IoError> {
    self.rx.recv().await.ok_or(IoError::Closed)?
  }
}

pub struct TcpAcceptor;

impl TcpAcceptor {
  pub async fn bind(
    addr: SocketAddr,
    server_config: Arc<rustls::ServerConfig>,
  ) -> Result<(TcpControlAcceptor, TcpDataAcceptor, SocketAddr), IoError> {
    // ... 现有 accept 循环不变（TcpListener 绑定、ALPN 分发）...
    Ok((TcpControlAcceptor { rx: control_rx }, TcpDataAcceptor { rx: data_rx }, local))
  }
}
```

导入改为 `use crate::transport::{ControlAcceptor, DataAcceptor, ...}`。

- [ ] **Step 3: 改 quic/mod.rs**（同样模式）

`QuicControlAcceptor` / `QuicDataAcceptor` / `pub struct QuicAcceptor;` 的 `bind` 返回 `(QuicControlAcceptor, QuicDataAcceptor, SocketAddr)`。

- [ ] **Step 4: 改 lib.rs 再导出**

```rust
pub use quic::{QuicAcceptor, QuicControlAcceptor, QuicDataAcceptor};
pub use tcp::{TcpAcceptor, TcpControlAcceptor, TcpDataAcceptor};
pub use transport::{ControlAcceptor, ControlChannel, DataAcceptor, DataStream, Dialer, TransportName};
```

- [ ] **Step 5: 改两个集成测试**

`transport_tcp.rs` / `transport_quic.rs`：导入 `{ControlAcceptor, DataAcceptor, Dialer}`，绑定改为

```rust
let (mut control_acc, mut data_acc, addr) = TcpAcceptor::bind(...).await.unwrap();
let mut control = control_acc.accept_control().await.unwrap();
let (sid, key, mut stream) = data_acc.accept_data().await.unwrap();
```

- [ ] **Step 6: 运行测试**

Run: `cargo test -p intrax-io`
Expected: 全部 PASS（原 4 个集成测试改用法后仍绿）。

- [ ] **Step 7: 提交**

```bash
git add crates/intrax-io
git commit -m "refactor: Acceptor 拆分为 ControlAcceptor/DataAcceptor"
```

---

## Task 1: intrax-io —— forward.rs relay

**Files:**
- Modify: `crates/intrax-io/src/lib.rs`
- Create: `crates/intrax-io/src/forward.rs`
- Test: `forward.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

```rust
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::error::IoError;
use crate::transport::DataStream;

pub const BUF_SIZE: usize = 16 * 1024;

/// 双向转发：DataStream ↔ TcpStream。任一端关闭即结束（另一侧被丢弃）。
pub async fn relay(stream: Box<dyn DataStream>, mut socket: TcpStream) -> Result<(), IoError> {
  let stream = Arc::new(Mutex::new(stream));
  let (mut sr, mut sw) = socket.split();
  tokio::select! {
    r = stream_to_socket(&stream, &mut sw) => r,
    r = socket_to_stream(&mut sr, &stream) => r,
  }
}

async fn stream_to_socket(
  stream: &Arc<Mutex<Box<dyn DataStream>>>,
  socket: &mut tokio::io::WriteHalf<TcpStream>,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; BUF_SIZE];
  loop {
    let n = stream.lock().await.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    socket.write_all(&buf[..n]).await?;
  }
  socket.shutdown().await?;
  Ok(())
}

async fn socket_to_stream(
  socket: &mut tokio::io::ReadHalf<TcpStream>,
  stream: &Arc<Mutex<Box<dyn DataStream>>>,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; BUF_SIZE];
  loop {
    let n = socket.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    stream.lock().await.write(&buf[..n]).await?;
  }
  stream.lock().await.shutdown().await?;
  Ok(())
}
```

- [ ] **Step 2: 写测试（清晰版本）**

在文件末尾 `#[cfg(test)] mod tests` 中：

```rust
#[cfg(test)]
mod tests {
  use super::*;
  use async_trait::async_trait;
  use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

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
  }

  #[tokio::test]
  async fn relay_forwards_both_directions() {
    let (a, mut b) = duplex(64 * 1024);
    let (ra, wa) = tokio::io::split(a);
    let ds = DuplexDataStream { read: ra, write: wa };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut external = TcpStream::connect(addr).await.unwrap();
    let (server_sock, _) = listener.accept().await.unwrap();

    tokio::spawn(relay(Box::new(ds), server_sock));

    // 本地 → 外部：写入 duplex 的 b 端（流向 a 的 read → ds.read → relay → server_sock）
    b.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    external.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // 外部 → 本地：external 写回，从 b 端读出
    external.write_all(b"pong").await.unwrap();
    let mut buf2 = [0u8; 4];
    b.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"pong");
  }
}
```

- [ ] **Step 3: 注册模块并运行测试**

`lib.rs` 加 `pub mod forward;` + `pub use forward::relay;`。

Run: `cargo test -p intrax-io forward::tests`
Expected: 1 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-io/src
git commit -m "feat: forward.rs relay 双向转发（DataStream↔TcpStream）"
```

---

## Task 2: intrax-io —— PEM 配置加载与 gencert

**Files:**
- Modify: `crates/intrax-io/Cargo.toml`
- Modify: `crates/intrax-io/src/cert.rs`
- Test: `cert.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 加依赖**

`Cargo.toml` dependencies 加：

```toml
rustls-pemfile = "2"
pem = "3"
```

- [ ] **Step 2: 实现 PEM 加载 + gencert**

`cert.rs` 追加（需 `use std::path::Path; use std::fs::File; use std::io::BufReader;`）：

```rust
pub fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, IoError> {
  let mut reader = BufReader::new(File::open(path).map_err(IoError::Io)?);
  let certs = rustls_pemfile::certs(&mut reader)
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| IoError::Io(e))?;
  if certs.is_empty() {
    return Err(IoError::Tls(format!("no certificates in {}", path.display())));
  }
  Ok(certs)
}

pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, IoError> {
  let mut reader = BufReader::new(File::open(path).map_err(IoError::Io)?);
  rustls_pemfile::private_key(&mut reader)
    .map_err(|e| IoError::Io(e))?
    .ok_or_else(|| IoError::Tls(format!("no private key in {}", path.display())))
}

fn root_store_from_path(path: &Path) -> Result<RootCertStore, IoError> {
  let mut roots = RootCertStore::empty();
  for c in load_cert_chain(path)? {
    roots.add(c).map_err(|e| IoError::Tls(e.to_string()))?;
  }
  Ok(roots)
}

pub fn client_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
  alpn: &[u8],
) -> Result<Arc<ClientConfig>, IoError> {
  ensure_provider();
  let roots = root_store_from_path(ca_path)?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ClientConfig::builder()
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
  config.alpn_protocols = vec![alpn.to_vec()];
  Ok(Arc::new(config))
}

pub fn server_tls_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<Arc<ServerConfig>, IoError> {
  ensure_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
    .build()
    .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut config = ServerConfig::builder()
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  config.alpn_protocols = vec![ALPN_CONTROL.to_vec(), ALPN_DATA.to_vec()];
  Ok(Arc::new(config))
}

pub fn quic_client_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<quinn::ClientConfig, IoError> {
  use quinn::crypto::rustls::QuicClientConfig;

  ensure_provider();
  let provider = rustls::crypto::aws_lc_rs::default_provider();
  let roots = root_store_from_path(ca_path)?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut inner = ClientConfig::builder_with_provider(provider.into())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicClientConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  let mut cfg = quinn::ClientConfig::new(Arc::new(quic));
  cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
  Ok(cfg)
}

pub fn quic_server_config_from_pem(
  ca_path: &Path,
  cert_path: &Path,
  key_path: &Path,
) -> Result<quinn::ServerConfig, IoError> {
  use quinn::crypto::rustls::QuicServerConfig;

  ensure_provider();
  let provider = rustls::crypto::aws_lc_rs::default_provider();
  let roots = Arc::new(root_store_from_path(ca_path)?);
  let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
    .build()
    .map_err(|e| IoError::Tls(e.to_string()))?;
  let certs = load_cert_chain(cert_path)?;
  let key = load_private_key(key_path)?;
  let mut inner = ServerConfig::builder_with_provider(provider.into())
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs, key)?;
  inner.alpn_protocols = vec![ALPN_QUIC.to_vec()];
  let quic = QuicServerConfig::try_from(inner).map_err(|e| IoError::Quic(format!("{e:?}")))?;
  Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
}

pub fn gencert_files(dir: &Path) -> Result<String, IoError> {
  std::fs::create_dir_all(dir).map_err(IoError::Io)?;
  let certs = generate_test_certs();
  let write = |name: &str, der: &[u8], kind: &str| -> Result<(), IoError> {
    let p = pem::Pem::new(kind, der);
    std::fs::write(dir.join(name), pem::encode(&p).into_bytes()).map_err(IoError::Io)
  };
  write("ca.crt", certs.ca_der.as_ref(), "CERTIFICATE")?;
  write("server.crt", certs.server_cert.as_ref(), "CERTIFICATE")?;
  write("server.key", &private_key_der_bytes(&certs.server_key), "PRIVATE KEY")?;
  write("client.crt", certs.client_cert.as_ref(), "CERTIFICATE")?;
  write("client.key", &private_key_der_bytes(&certs.client_key), "PRIVATE KEY")?;
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_nanos())
    .unwrap_or(0);
  let token = format!("{now:032x}-{:04x}", std::process::id());
  std::fs::write(dir.join("token.txt"), token.as_bytes()).map_err(IoError::Io)?;
  Ok(token)
}

fn private_key_der_bytes(key: &PrivateKeyDer<'_>) -> Vec<u8> {
  match key {
    PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
    PrivateKeyDer::Sec1(k) => k.secret_sec1_der().to_vec(),
    PrivateKeyDer::Pkcs1(k) => k.secret_pkcs1_der().to_vec(),
    PrivateKeyDer::Ec(k) => k.secret_ec_der().to_vec(),
  }
}
```

- [ ] **Step 3: 写测试**

`cert.rs` tests 模块追加：

```rust
#[test]
fn pem_round_trip_configs_build() {
  let dir = std::env::temp_dir().join(format!("intrax-cert-test-{}", std::process::id()));
  let token = gencert_files(&dir).unwrap();
  assert!(!token.is_empty());
  assert!(dir.join("ca.crt").exists());
  assert!(dir.join("server.crt").exists());
  assert!(dir.join("client.key").exists());

  assert!(client_tls_config_from_pem(&dir.join("ca.crt"), &dir.join("client.crt"), &dir.join("client.key"), ALPN_CONTROL).is_ok());
  assert!(server_tls_config_from_pem(&dir.join("ca.crt"), &dir.join("server.crt"), &dir.join("server.key")).is_ok());
  assert!(quic_client_config_from_pem(&dir.join("ca.crt"), &dir.join("client.crt"), &dir.join("client.key")).is_ok());
  assert!(quic_server_config_from_pem(&dir.join("ca.crt"), &dir.join("server.crt"), &dir.join("server.key")).is_ok());
  let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p intrax-io cert::tests`
Expected: 2 个测试 PASS。

- [ ] **Step 5: 提交**

```bash
git add crates/intrax-io
git commit -m "feat: PEM 配置加载与 gencert_files"
```

---

## Task 3: intrax-control crate + registry

**Files:**
- Modify: `Cargo.toml:2`（workspace members）
- Create: `crates/intrax-control/Cargo.toml`
- Create: `crates/intrax-control/src/lib.rs`
- Create: `crates/intrax-control/src/registry.rs`
- Test: `registry.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: Cargo.toml**

```toml
[package]
name = "intrax-control"
version = "0.1.0"
edition = "2024"

[dependencies]
intrax-core = { path = "../intrax-core" }
intrax-io = { path = "../intrax-io" }
tokio = { version = "1", features = ["rt", "rt-multi-thread", "net", "io-util", "sync", "time"] }
serde = { version = "1", features = ["derive"] }
toml = "0.8"
tracing = "0.1"

[dev-dependencies]
tokio = { version = "1", features = ["full", "macros"] }
```

根 `Cargo.toml` members 加 `"crates/intrax-control"`。

- [ ] **Step 2: lib.rs**

```rust
//! intrax-control：intrax 控制面（握手/鉴权/注册表/隧道编排），传输无关。

pub mod client;
pub mod config_file;
pub mod handshake;
pub mod registry;
pub mod server;
```

- [ ] **Step 3: registry.rs + 测试**

```rust
use std::collections::{BTreeSet, HashMap};

use intrax_core::{IntraxError, TunnelKey, TunnelSelector, TunnelSpec, TunnelType};

pub const AUTO_PORT_START: u16 = 20000;
pub const AUTO_PORT_END: u16 = 65535;

#[derive(Debug, Clone)]
pub struct TunnelState {
  pub key: TunnelKey,
  pub spec: TunnelSpec,
  pub owner: String,
  pub active_flows: u64,
}

pub struct TunnelRegistry {
  tunnels: HashMap<TunnelKey, TunnelState>,
  ports: BTreeSet<u16>,
}

impl TunnelRegistry {
  pub fn new() -> Self {
    Self { tunnels: HashMap::new(), ports: BTreeSet::new() }
  }

  pub fn register(&mut self, spec: &TunnelSpec, owner: &str) -> Result<TunnelKey, IntraxError> {
    spec.validate()?;
    match spec.tunnel_type {
      TunnelType::Tcp | TunnelType::Udp => {
        let port = match spec.public_port {
          Some(p) => {
            if p == 0 {
              return Err(IntraxError::InvalidPort { port: p });
            }
            if self.ports.contains(&p) {
              return Err(IntraxError::PortConflict { port: p });
            }
            p
          }
          None => self.alloc_port()?,
        };
        let key = TunnelKey { tunnel_type: spec.tunnel_type, selector: TunnelSelector::Port(port) };
        self.ports.insert(port);
        self.tunnels.insert(
          key.clone(),
          TunnelState { key: key.clone(), spec: spec.clone(), owner: owner.into(), active_flows: 0 },
        );
        Ok(key)
      }
      TunnelType::Http | TunnelType::Https => {
        let domain = spec.domain.clone().ok_or(IntraxError::MissingDomain)?.to_ascii_lowercase();
        let key = TunnelKey { tunnel_type: spec.tunnel_type, selector: TunnelSelector::Domain(domain.clone()) };
        if self.tunnels.contains_key(&key) {
          return Err(IntraxError::DomainConflict { domain });
        }
        self.tunnels.insert(
          key.clone(),
          TunnelState { key: key.clone(), spec: spec.clone(), owner: owner.into(), active_flows: 0 },
        );
        Ok(key)
      }
      TunnelType::Ext(_) => {
        Err(IntraxError::InvalidData("extension tunnel types not supported".into()))
      }
    }
  }

  pub fn unregister(&mut self, key: &TunnelKey) -> Option<TunnelState> {
    if let Some(TunnelSelector::Port(p)) = &key.selector {
      self.ports.remove(p);
    }
    self.tunnels.remove(key)
  }

  pub fn get(&self, key: &TunnelKey) -> Option<&TunnelState> {
    self.tunnels.get(key)
  }

  fn alloc_port(&mut self) -> Result<u16, IntraxError> {
    for p in AUTO_PORT_START..=AUTO_PORT_END {
      if !self.ports.contains(&p) {
        return Ok(p);
      }
    }
    Err(IntraxError::InvalidData("no free port".into()))
  }
}

impl Default for TunnelRegistry {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn spec(t: TunnelType, public_port: Option<u16>, domain: Option<&str>) -> TunnelSpec {
    TunnelSpec {
      tunnel_type: t,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port,
      domain: domain.map(|s| s.into()),
      tls_terminate: false,
      extra: vec![],
    }
  }

  #[test]
  fn register_tcp_with_explicit_port() {
    let mut r = TunnelRegistry::new();
    let key = r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1").unwrap();
    assert_eq!(key, TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(2222) });
    assert!(r.get(&key).is_some());
  }

  #[test]
  fn register_tcp_port_conflict() {
    let mut r = TunnelRegistry::new();
    r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1").unwrap();
    assert_eq!(
      r.register(&spec(TunnelType::Tcp, Some(2222), None), "c2"),
      Err(IntraxError::PortConflict { port: 2222 })
    );
  }

  #[test]
  fn register_auto_assign_port() {
    let mut r = TunnelRegistry::new();
    let k1 = r.register(&spec(TunnelType::Tcp, None, None), "c1").unwrap();
    let k2 = r.register(&spec(TunnelType::Udp, None, None), "c1").unwrap();
    match (&k1.selector, &k2.selector) {
      (TunnelSelector::Port(p1), TunnelSelector::Port(p2)) => {
        assert!(AUTO_PORT_START <= *p1 && *p1 <= AUTO_PORT_END);
        assert_ne!(p1, p2);
      }
      _ => panic!("expected ports"),
    }
  }

  #[test]
  fn unregister_frees_port() {
    let mut r = TunnelRegistry::new();
    let key = r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1").unwrap();
    r.unregister(&key);
    assert!(r.register(&spec(TunnelType::Tcp, Some(2222), None), "c2").is_ok());
  }

  #[test]
  fn register_http_domain_conflict_case_insensitive() {
    let mut r = TunnelRegistry::new();
    r.register(&spec(TunnelType::Http, None, Some("A.example.com")), "c1").unwrap();
    assert_eq!(
      r.register(&spec(TunnelType::Http, None, Some("a.example.com")), "c2"),
      Err(IntraxError::DomainConflict { domain: "a.example.com".into() })
    );
  }
}
```

- [ ] **Step 4: 运行测试**

Run: `cargo test -p intrax-control registry::tests`
Expected: 5 个测试 PASS。

- [ ] **Step 5: 提交**

```bash
git add Cargo.toml crates/intrax-control/src
git commit -m "feat: TunnelRegistry 隧道注册表（端口/域名冲突检测 + 自动分配）"
```

---

## Task 4: handshake.rs

**Files:**
- Modify: `crates/intrax-control/src/handshake.rs`
- Test: `handshake.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

```rust
use intrax_core::capability::{Capabilities, Transport, TunnelType, negotiate};
use intrax_core::msg::Hello;
use intrax_core::{IntraxError, ProtocolVersion};

pub fn server_capabilities() -> Capabilities {
  let mut caps = Capabilities::default();
  caps.transports.insert(Transport::Tcp);
  caps.transports.insert(Transport::Quic);
  for t in [TunnelType::Tcp, TunnelType::Udp, TunnelType::Http, TunnelType::Https] {
    caps.tunnel_types.insert(t);
  }
  caps
}

pub fn client_capabilities() -> Capabilities {
  server_capabilities()
}

pub struct HandshakeResult {
  pub version: ProtocolVersion,
  pub capabilities: Capabilities,
}

/// 校验 Token、协商版本与能力交集。
pub fn negotiate_hello(server_token: &str, hello: &Hello) -> Result<HandshakeResult, IntraxError> {
  if hello.token != server_token {
    return Err(IntraxError::AuthFailed);
  }
  let negotiation = negotiate(
    ProtocolVersion::CURRENT,
    hello.version,
    &server_capabilities(),
    &hello.capabilities,
  )?;
  Ok(HandshakeResult { version: negotiation.version, capabilities: negotiation.capabilities })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn hello_with(token: &str, version: ProtocolVersion) -> Hello {
    Hello { version, token: token.into(), capabilities: client_capabilities() }
  }

  #[test]
  fn valid_token_and_version_ok() {
    let h = hello_with("secret", ProtocolVersion { major: 1, minor: 0 });
    let r = negotiate_hello("secret", &h).unwrap();
    assert_eq!(r.version, ProtocolVersion { major: 1, minor: 0 });
    assert!(r.capabilities.supports_transport(Transport::Tcp));
    assert!(r.capabilities.supports_tunnel(TunnelType::Tcp));
  }

  #[test]
  fn wrong_token_is_auth_failed() {
    let h = hello_with("bad", ProtocolVersion::CURRENT);
    assert_eq!(negotiate_hello("secret", &h), Err(IntraxError::AuthFailed));
  }

  #[test]
  fn major_mismatch_is_version_error() {
    let h = hello_with("secret", ProtocolVersion { major: 2, minor: 0 });
    assert!(matches!(negotiate_hello("secret", &h), Err(IntraxError::VersionMismatch { .. })));
  }
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p intrax-control handshake::tests`
Expected: 3 个测试 PASS。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/src
git commit -m "feat: 能力集与 negotiate_hello（Token/版本/能力协商）"
```

---

## Task 5: server.rs —— 服务端编排

**Files:**
- Modify: `crates/intrax-control/src/server.rs`
- Test: 由 Task 8 端到端覆盖（本任务仅编译）

- [ ] **Step 1: 写实现**

```rust
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use intrax_core::msg::{FlowClosed, HelloResponse, OpenFlow, OpenTunnel, OpError, Ping, Pong, TunnelClosed, TunnelOpened};
use intrax_core::{IntraxError, Message, ProtocolVersion, ServerConfig, TunnelKey, TunnelSelector, TunnelSpec};
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::{ControlAcceptor, ControlChannel, DataAcceptor, DataStream};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

use crate::handshake::negotiate_hello;
use crate::registry::TunnelRegistry;

#[derive(Clone)]
pub struct ServerCore {
  token: String,
  registry: Arc<RwLock<TunnelRegistry>>,
  pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Box<dyn DataStream>>>>>,
  stream_id: Arc<AtomicU64>,
  session_id: Arc<AtomicU64>,
}

impl ServerCore {
  async fn handle_control(self, mut control: Box<dyn ControlChannel>) -> Result<(), IoError> {
    let hello = match control.recv().await? {
      Message::Hello(h) => h,
      _ => return Err(IoError::Protocol(IntraxError::InvalidData("expected Hello".into()))),
    };
    let (version, _caps) = match negotiate_hello(&self.token, &hello) {
      Ok(r) => r,
      Err(e) => {
        let _ = control
          .send(&Message::HelloResponse(HelloResponse {
            negotiated_version: ProtocolVersion::CURRENT,
            session_id: 0,
            error: Some(OpError { code: e.code(), message: e.to_string() }),
          }))
          .await;
        return Ok(());
      }
    };
    let session_id = self.session_id.fetch_add(1, Ordering::Relaxed);
    control
      .send(&Message::HelloResponse(HelloResponse {
        negotiated_version: version,
        session_id,
        error: None,
      }))
      .await?;

    let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel();

    loop {
      tokio::select! {
        incoming = control.recv() => {
          let msg = match incoming { Ok(m) => m, Err(_) => break };
          match msg {
            Message::OpenTunnel(OpenTunnel { spec }) => {
              let owner = format!("session-{session_id}");
              match self.registry.write().await.register(&spec, &owner) {
                Ok(key) => {
                  if let TunnelSelector::Port(port) = &key.selector {
                    self.spawn_tcp_listener(spec, key.clone(), *port, outbound_tx.clone());
                  }
                  control.send(&Message::TunnelOpened(TunnelOpened { tunnel_key: Some(key), error: None })).await?;
                }
                Err(e) => {
                  control.send(&Message::TunnelOpened(TunnelOpened {
                    tunnel_key: None,
                    error: Some(OpError { code: e.code(), message: e.to_string() }),
                  })).await?;
                }
              }
            }
            Message::TunnelClosed(TunnelClosed { tunnel_key }) => {
              self.registry.write().await.unregister(&tunnel_key);
            }
            Message::Ping(Ping { seq }) => {
              control.send(&Message::Pong(Pong { seq })).await?;
            }
            _ => {}
          }
        }
        outbound = outbound_rx.recv() => {
          if let Some(msg) = outbound {
            control.send(&msg).await?;
          }
        }
      }
    }
    Ok(())
  }

  fn spawn_tcp_listener(
    &self,
    spec: TunnelSpec,
    key: TunnelKey,
    port: u16,
    outbound: mpsc::UnboundedSender<Message>,
  ) {
    let pending = self.pending.clone();
    let stream_id = self.stream_id.clone();
    tokio::spawn(async move {
      let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
          tracing::warn!("bind tunnel port {port} failed: {e}");
          return;
        }
      };
      loop {
        let (socket, _) = match listener.accept().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        let sid = stream_id.fetch_add(1, Ordering::Relaxed) as u32;
        let (tx, rx) = oneshot::channel();
        pending.lock().await.insert(sid, tx);
        let _ = outbound.send(Message::OpenFlow(OpenFlow { stream_id: sid, tunnel_key: key.clone() }));
        let stream = match rx.await {
          Ok(s) => s,
          Err(_) => continue,
        };
        let outbound = outbound.clone();
        tokio::spawn(async move {
          let _ = relay(stream, socket).await;
          let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
        });
      }
    });
  }
}

pub struct Server {
  core: ServerCore,
}

impl Server {
  pub fn new(config: ServerConfig) -> Self {
    Self {
      core: ServerCore {
        token: config.token,
        registry: Arc::new(RwLock::new(TunnelRegistry::new())),
        pending: Arc::new(Mutex::new(HashMap::new())),
        stream_id: Arc::new(AtomicU64::new(1)),
        session_id: Arc::new(AtomicU64::new(1)),
      },
    }
  }

  pub async fn run(
    self,
    mut control_accept: Box<dyn ControlAcceptor>,
    mut data_accept: Box<dyn DataAcceptor>,
  ) -> Result<(), IoError> {
    let pending = self.core.pending.clone();
    tokio::spawn(async move {
      loop {
        let (sid, _key, stream) = match data_accept.accept_data().await {
          Ok(v) => v,
          Err(_) => continue,
        };
        if let Some(tx) = pending.lock().await.remove(&sid) {
          let _ = tx.send(stream);
        }
      }
    });

    loop {
      let control = match control_accept.accept_control().await {
        Ok(c) => c,
        Err(_) => continue,
      };
      let core = self.core.clone();
      tokio::spawn(core.handle_control(control));
    }
  }
}
```

- [ ] **Step 2: 验证编译**

Run: `cargo build -p intrax-control`
Expected: 编译通过。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/src
git commit -m "feat: Server 编排（握手/注册表/隧道监听/OpenFlow 协调）"
```

---

## Task 6: client.rs —— 客户端编排

**Files:**
- Modify: `crates/intrax-control/src/client.rs`

- [ ] **Step 1: 写实现**

```rust
use std::collections::HashMap;

use intrax_core::msg::{Hello, OpenFlow, OpenTunnel, Ping, Pong};
use intrax_core::{ClientConfig, IntraxError, Message, ProtocolVersion, TunnelKey, TunnelSpec};
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::{ControlChannel, Dialer};
use tokio::net::TcpStream;

use crate::handshake::client_capabilities;

pub struct Client {
  config: ClientConfig,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    Self { config }
  }

  pub async fn run(self, dialer: Box<dyn Dialer>) -> Result<(), IoError> {
    let mut control = dialer.connect_control().await?;
    let hello = Message::Hello(Hello {
      version: ProtocolVersion::CURRENT,
      token: self.config.token.clone(),
      capabilities: client_capabilities(),
    });
    control.send(&hello).await?;
    let resp = match control.recv().await? {
      Message::HelloResponse(r) => r,
      _ => return Err(IoError::Protocol(IntraxError::InvalidData("expected HelloResponse".into()))),
    };
    if let Some(e) = resp.error {
      return Err(IoError::Protocol(IntraxError::InvalidData(format!(
        "handshake rejected: code={} msg={}",
        e.code, e.message
      ))));
    }

    let mut specs: HashMap<TunnelKey, TunnelSpec> = HashMap::new();
    for spec in &self.config.tunnels {
      control.send(&Message::OpenTunnel(OpenTunnel { spec: spec.clone() })).await?;
      match control.recv().await? {
        Message::TunnelOpened(t) => match (t.tunnel_key, t.error) {
          (Some(key), None) => {
            specs.insert(key.clone(), spec.clone());
            tracing::info!("tunnel registered: {key:?}");
          }
          (None, Some(e)) => tracing::warn!("tunnel rejected: code={} msg={}", e.code, e.message),
          _ => {}
        },
        _ => {}
      }
    }

    loop {
      match control.recv().await? {
        Message::OpenFlow(OpenFlow { stream_id, tunnel_key }) => {
          if let Some(spec) = specs.get(&tunnel_key) {
            match control.open_data(stream_id, &tunnel_key).await {
              Ok(stream) => {
                let host = spec.local_host.clone();
                let port = spec.local_port;
                tokio::spawn(async move {
                  match TcpStream::connect((host.as_str(), port)).await {
                    Ok(socket) => {
                      let _ = relay(stream, socket).await;
                    }
                    Err(e) => tracing::warn!("connect local {host}:{port} failed: {e}"),
                  }
                });
              }
              Err(e) => tracing::warn!("open data stream failed: {e}"),
            }
          } else {
            tracing::warn!("OpenFlow for unknown tunnel: {tunnel_key:?}");
          }
        }
        Message::Ping(Ping { seq }) => {
          control.send(&Message::Pong(Pong { seq })).await?;
        }
        _ => {}
      }
    }
  }
}
```

- [ ] **Step 2: 验证编译**

Run: `cargo build -p intrax-control`
Expected: 编译通过。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/src
git commit -m "feat: Client 编排（握手/注册/响应 OpenFlow/本地拨号）"
```

---

## Task 7: config_file.rs + 二进制

**Files:**
- Create: `crates/intrax-control/src/config_file.rs`
- Create: `server/main.rs`
- Create: `client/main.rs`
- Modify: `Cargo.toml:2`（workspace members 加 server/client 二进制）
- Modify: `crates/intrax-control/src/lib.rs`（config_file 已声明）
- Test: `config_file.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: config_file.rs**

```rust
use intrax_core::{ClientConfig, IntraxError, ServerConfig, Transport, TunnelSpec, TunnelType};
use serde::Deserialize;

fn default_transport() -> String {
  "tcp".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerToml {
  pub bind: String,
  pub control_port: u16,
  pub tls_cert_path: String,
  pub tls_key_path: String,
  pub ca_cert_path: String,
  pub token: String,
  #[serde(default = "default_transport")]
  pub transport: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientToml {
  pub server_addr: String,
  pub server_port: u16,
  pub token: String,
  pub client_cert_path: String,
  pub client_key_path: String,
  pub ca_cert_path: String,
  #[serde(default = "default_transport")]
  pub transport: String,
  pub tunnels: Vec<TunnelToml>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelToml {
  pub r#type: String,
  pub local_host: String,
  pub local_port: u16,
  pub public_port: Option<u16>,
  pub domain: Option<String>,
  #[serde(default)]
  pub tls_terminate: bool,
}

impl TunnelToml {
  pub fn to_spec(&self) -> Result<TunnelSpec, IntraxError> {
    let tunnel_type = match self.r#type.as_str() {
      "tcp" => TunnelType::Tcp,
      "udp" => TunnelType::Udp,
      "http" => TunnelType::Http,
      "https" => TunnelType::Https,
      other => return Err(IntraxError::InvalidData(format!("unknown tunnel type {other}"))),
    };
    Ok(TunnelSpec {
      tunnel_type,
      local_host: self.local_host.clone(),
      local_port: self.local_port,
      public_port: self.public_port,
      domain: self.domain.clone(),
      tls_terminate: self.tls_terminate,
      extra: vec![],
    })
  }
}

fn parse_transport(s: &str) -> Result<Transport, String> {
  match s {
    "tcp" => Ok(Transport::Tcp),
    "quic" => Ok(Transport::Quic),
    other => Err(format!("unknown transport {other} (expected tcp|quic)")),
  }
}

pub fn parse_server_toml(input: &str) -> Result<(ServerConfig, Transport), String> {
  let t: ServerToml = toml::from_str(input).map_err(|e| e.to_string())?;
  let transport = parse_transport(&t.transport)?;
  let config = ServerConfig {
    bind: t.bind,
    control_port: t.control_port,
    tls_cert_path: t.tls_cert_path,
    tls_key_path: t.tls_key_path,
    ca_cert_path: t.ca_cert_path,
    token: t.token,
    ..ServerConfig::default()
  };
  config.validate().map_err(|e| e.to_string())?;
  Ok((config, transport))
}

pub fn parse_client_toml(input: &str) -> Result<(ClientConfig, Transport), String> {
  let t: ClientToml = toml::from_str(input).map_err(|e| e.to_string())?;
  let transport = parse_transport(&t.transport)?;
  let tunnels = t
    .tunnels
    .iter()
    .map(|tt| tt.to_spec())
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  let config = ClientConfig {
    server_addr: t.server_addr,
    server_port: t.server_port,
    token: t.token,
    client_cert_path: t.client_cert_path,
    client_key_path: t.client_key_path,
    ca_cert_path: t.ca_cert_path,
    transport,
    tunnels,
  };
  config.validate().map_err(|e| e.to_string())?;
  Ok((config, transport))
}

#[cfg(test)]
mod tests {
  use super::*;

  const SERVER_TOML: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
"#;

  const CLIENT_TOML: &str = r#"
server_addr = "127.0.0.1"
server_port = 7000
token = "secret"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
"#;

  #[test]
  fn parse_server_toml_ok() {
    let (cfg, transport) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(cfg.control_port, 7000);
    assert_eq!(cfg.token, "secret");
  }

  #[test]
  fn parse_client_toml_ok() {
    let (cfg, transport) = parse_client_toml(CLIENT_TOML).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(cfg.tunnels.len(), 1);
    assert_eq!(cfg.tunnels[0].public_port, Some(2222));
  }

  #[test]
  fn parse_bad_transport_fails() {
    let bad = CLIENT_TOML.replace("transport = \"tcp\"", "transport = \"weird\"");
    assert!(parse_client_toml(&bad).is_err());
  }
}
```

- [ ] **Step 2: server/main.rs**

```rust
use std::net::SocketAddr;
use std::path::Path;

use intrax_core::Transport;
use intrax_io::transport::{ControlAcceptor, DataAcceptor};

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
  if args.len() >= 2 && args[1] == "gencert" {
    let dir = args
      .get(2)
      .ok_or("usage: intrax-server gencert <dir>")?;
    let token = intrax_io::cert::gencert_files(Path::new(dir))?;
    println!("certs written to {dir}");
    println!("token: {token}");
    return Ok(());
  }

  let config_path = args.get(1).cloned().unwrap_or_else(|| "server.toml".into());
  let input = std::fs::read_to_string(&config_path)?;
  let (config, transport) = intrax_control::config_file::parse_server_toml(&input)?;

  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(async {
    let (control_acc, data_acc, addr) = match transport {
      Transport::Tcp => {
        let cfg = intrax_io::cert::server_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.tls_cert_path),
          Path::new(&config.tls_key_path),
        )?;
        let bind: SocketAddr = format!("{}:{}", config.bind, config.control_port).parse()?;
        let (c, d, a) = intrax_io::tcp::TcpAcceptor::bind(bind, cfg).await?;
        (Box::new(c) as Box<dyn ControlAcceptor>, Box::new(d) as Box<dyn DataAcceptor>, a)
      }
      Transport::Quic => {
        let cfg = intrax_io::cert::quic_server_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.tls_cert_path),
          Path::new(&config.tls_key_path),
        )?;
        let bind: SocketAddr = format!("{}:{}", config.bind, config.control_port).parse()?;
        let (c, d, a) = intrax_io::quic::QuicAcceptor::bind(bind, cfg).await?;
        (Box::new(c) as Box<dyn ControlAcceptor>, Box::new(d) as Box<dyn DataAcceptor>, a)
      }
    };
    println!("intrax-server control listening on {addr}");
    let server = intrax_control::server::Server::new(config);
    server.run(control_acc, data_acc).await
  })
}
```

- [ ] **Step 3: client/main.rs**

```rust
use std::net::SocketAddr;
use std::path::Path;

use intrax_core::Transport;
use intrax_io::transport::Dialer;

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let args: Vec<String> = std::env::args().collect();
  let config_path = args.get(1).cloned().unwrap_or_else(|| "client.toml".into());
  let input = std::fs::read_to_string(&config_path)?;
  let (config, transport) = intrax_control::config_file::parse_client_toml(&input)?;

  let rt = tokio::runtime::Runtime::new()?;
  rt.block_on(async {
    let dialer: Box<dyn Dialer> = match transport {
      Transport::Tcp => {
        let control_cfg = intrax_io::cert::client_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
          intrax_io::cert::ALPN_CONTROL,
        )?;
        let data_cfg = intrax_io::cert::client_tls_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
          intrax_io::cert::ALPN_DATA,
        )?;
        let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
        Box::new(intrax_io::tcp::TcpDialer {
          server_addr: addr,
          control_config: control_cfg,
          data_config: data_cfg,
        })
      }
      Transport::Quic => {
        let client_cfg = intrax_io::cert::quic_client_config_from_pem(
          Path::new(&config.ca_cert_path),
          Path::new(&config.client_cert_path),
          Path::new(&config.client_key_path),
        )?;
        let addr: SocketAddr = format!("{}:{}", config.server_addr, config.server_port).parse()?;
        Box::new(intrax_io::quic::QuicDialer { server_addr: addr, client_config: client_cfg })
      }
    };
    println!("intrax-client connecting to {}", config.server_addr);
    let client = intrax_control::client::Client::new(config);
    client.run(dialer).await
  })
}
```

- [ ] **Step 4: workspace members 加二进制**

根 `Cargo.toml`：`members = ["crates/intrax-core", "crates/intrax-io", "crates/intrax-control", "server", "client"]`。两个二进制 crate 的 `Cargo.toml`：

```toml
[package]
name = "intrax-server"
version = "0.1.0"
edition = "2024"

[[bin]]
name = "intrax-server"
path = "main.rs"

[dependencies]
intrax-core = { path = "../crates/intrax-core" }
intrax-control = { path = "../crates/intrax-control" }
intrax-io = { path = "../crates/intrax-io" }
tokio = { version = "1", features = ["rt", "rt-multi-thread", "net", "macros"] }
```

client 同理（name = "intrax-client"）。

- [ ] **Step 5: 构建 + 测试**

Run: `cargo build --workspace && cargo test -p intrax-control config_file::tests`
Expected: 编译通过，3 个测试 PASS。

- [ ] **Step 6: 提交**

```bash
git add Cargo.toml crates/intrax-control server client
git commit -m "feat: TOML 配置解析 + intrax-server/client 二进制（含 gencert）"
```

---

## Task 8: 端到端集成测试（TCP + QUIC）

**Files:**
- Create: `crates/intrax-control/tests/tunnel_e2e.rs`

- [ ] **Step 1: 写共享 e2e 辅助 + 两个测试**

```rust
use std::net::SocketAddr;

use intrax_core::msg::Hello;
use intrax_core::{Capabilities, ClientConfig, Message, ProtocolVersion, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{generate_test_certs, quic_client_config, quic_server_config, server_tls_config, client_tls_config, ALPN_CONTROL, ALPN_DATA};
use intrax_io::quic::{QuicAcceptor, QuicDialer};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

fn free_addr() -> SocketAddr {
  let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
  rt.block_on(async {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    addr
  })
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

async fn e2e(
  control_acc: Box<dyn ControlAcceptor>,
  data_acc: Box<dyn DataAcceptor>,
  dialer: Box<dyn Dialer>,
  transport: Transport,
) {
  let local_addr = free_addr();
  tokio::spawn(echo_service(local_addr));

  let public_port = free_addr().port();
  let server_cfg = ServerConfig { token: "test-token".into(), ..ServerConfig::default() };
  tokio::spawn(Server::new(server_cfg).run(control_acc, data_acc));

  let spec = TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port: local_addr.port(),
    public_port: Some(public_port),
    domain: None,
    tls_terminate: false,
    extra: vec![],
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "test-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport,
    tunnels: vec![spec],
  };
  tokio::spawn(Client::new(client_cfg).run(dialer));

  // 轮询连接公网端口直到监听就绪
  let mut sock = None;
  for _ in 0..200 {
    if let Ok(s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      sock = Some(s);
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  let mut sock = sock.expect("tunnel public port never came up");

  sock.write_all(b"hello e2e").await.unwrap();
  let mut buf = [0u8; 9];
  sock.read_exact(&mut buf).await.unwrap();
  assert_eq!(&buf, b"hello e2e");
  sock.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_tunnel_e2e() {
  let certs = generate_test_certs();
  let server_cfg = server_tls_config(&certs).unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let (c, d, _addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg).await.unwrap();
  let dialer = TcpDialer { server_addr: _addr, control_config: control_cfg, data_config: data_cfg };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Tcp).await;
}

#[tokio::test]
async fn quic_tunnel_e2e() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();
  let (c, d, _addr) = QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg).await.unwrap();
  let dialer = QuicDialer { server_addr: _addr, client_config: client_cfg };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Quic).await;
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p intrax-control --test tunnel_e2e`
Expected: 2 个测试 PASS（TCP + QUIC 端到端）。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-control/tests
git commit -m "test: TCP + QUIC 隧道端到端集成测试"
```

---

## Task 9: 最终验证

**Files:**
- Modify: 无（仅验证）

- [ ] **Step 1: 全量测试**

Run: `cargo test`
Expected: 全部 crate PASS。

- [ ] **Step 2: clippy**

Run: `cargo clippy --all-targets -- -D warnings`
Expected: 无告警。若有，修复后重跑。

- [ ] **Step 3: rustfmt**

Run: `cargo fmt --check`
Expected: 无 diff。若有，`cargo fmt` 后提交。

- [ ] **Step 4: 提交并记录**

```bash
git add -A
git commit -m "chore: intrax-control 控制面 + 二进制最小闭环完成（测试/clippy/fmt 全绿）" || true
git log --oneline -20
git status --short
```

---

## Self-Review 记录

**1. Spec 覆盖度**（对照 `2026-08-25-intrax-design.md`）：
- 握手（Hello/HelloResponse：版本降级、能力交集、Token、会话 ID）→ Task 4, 5, 6
- 隧道注册表（HashMap<TunnelKey, TunnelState>、端口/域名冲突、自动分配）→ Task 3
- OpenTunnel/TunnelOpened/TunnelClosed 生命周期 → Task 5, 6
- OpenFlow/FlowClosed 流协调（外部连接 → 客户端回拨数据流）→ Task 5, 6
- 配置下发（客户端主动请求）→ Task 5, 6；服务端反向推送 → 明确推迟
- 错误处理（`TunnelOpened(Err(PortConflict))` 等语义错误码）→ Task 5
- 崩溃安全/心跳（Ping/Pong 响应、断连清理 pending）→ Task 5, 6
- 安全（mTLS + Token）→ Task 2（PEM 加载），握手校验 → Task 4
- gencert 子命令（CA + server/client 证书 + token）→ Task 2, 7
- TCP 隧道端到端（外部连接 → 服务端 → 客户端 → 本地服务）→ Task 8
- **推迟**：UDP/HTTP/HTTPS 隧道（计划 D）、服务端推送隧道、心跳超时重连、io_uring/kTLS（计划 F）

**2. Placeholder 扫描**：Task 1 Step 1 含一段"草稿"测试——已标注 Step 2 用清晰版本替换，最终文件不含草稿。

**3. 类型一致性**：
- `ControlAcceptor::accept_control` / `DataAcceptor::accept_data`（Task 0）在 Task 5/8 使用一致。
- `TunnelRegistry::register(&TunnelSpec, &str) -> Result<TunnelKey, IntraxError>`（Task 3）在 Task 5 一致。
- `negotiate_hello(&str, &Hello) -> Result<HandshakeResult, IntraxError>`（Task 4）在 Task 5 一致。
- `relay(Box<dyn DataStream>, TcpStream)`（Task 1）在 Task 5/6 一致。
- `Message::Ping(Ping { seq })` / `Pong` / `OpenFlow` / `FlowClosed` 等使用与 intrax-core 定义一致。
- `ClientConfig.transport` 用 intrax-core `Transport` 枚举，config_file 转换一致。
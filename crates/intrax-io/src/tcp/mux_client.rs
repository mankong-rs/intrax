//! 客户端数据面 mux 连接池：按需建立持久 mux TLS 连接并按轮询分配逻辑流。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use intrax_core::TunnelKey;
use intrax_core::mux::{MUX_INITIAL_CONNECTION_WINDOW, MUX_INITIAL_STREAM_WINDOW, MuxBind};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::error::IoError;
use crate::mux::{MUX_OPEN_TIMEOUT, MuxConnection, MuxOptions, MuxStream, connect_mux};
use crate::transport::MuxClientSnapshot;

const MUX_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MUX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn timeout_err(what: &str) -> IoError {
  IoError::Io(std::io::Error::new(
    std::io::ErrorKind::TimedOut,
    format!("{what} timeout"),
  ))
}

struct PoolInner {
  conns: Vec<Arc<MuxConnection>>,
}

pub(crate) struct MuxClientPool {
  server_addr: SocketAddr,
  config: Arc<rustls::ClientConfig>,
  session_id: u64,
  token: [u8; 16],
  max_connections: usize,
  max_streams: u32,
  inner: Mutex<PoolInner>,
  rr: AtomicUsize,
  connections: AtomicUsize,
  streams_opened: AtomicU64,
  fallback_total: AtomicU64,
  open_timeouts_total: AtomicU64,
}

impl MuxClientPool {
  pub(crate) fn new(
    server_addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    session_id: u64,
    token: [u8; 16],
    connections: u32,
    max_streams: u32,
  ) -> Self {
    Self {
      server_addr,
      config,
      session_id,
      token,
      max_connections: connections.clamp(1, 16) as usize,
      max_streams: max_streams.clamp(1, 4096),
      inner: Mutex::new(PoolInner { conns: Vec::new() }),
      rr: AtomicUsize::new(0),
      connections: AtomicUsize::new(0),
      streams_opened: AtomicU64::new(0),
      fallback_total: AtomicU64::new(0),
      open_timeouts_total: AtomicU64::new(0),
    }
  }

  pub(crate) fn snapshot(&self) -> MuxClientSnapshot {
    let runtime = crate::mux::runtime_snapshot();
    MuxClientSnapshot {
      enabled: true,
      connections: self.connections.load(Ordering::Relaxed),
      streams_opened: self.streams_opened.load(Ordering::Relaxed),
      fallback_total: self.fallback_total.load(Ordering::Relaxed),
      open_timeouts_total: self.open_timeouts_total.load(Ordering::Relaxed),
      queued_frames: runtime.queued_frames,
      queued_bytes: runtime.queued_bytes,
      control_frames_total: runtime.control_frames_total,
      flow_control_stalls_total: runtime.flow_control_stalls_total,
    }
  }

  async fn connect_one(&self) -> Result<MuxConnection, IoError> {
    let tcp = timeout(MUX_CONNECT_TIMEOUT, TcpStream::connect(self.server_addr))
      .await
      .map_err(|_| timeout_err("mux connect"))??;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(self.config.clone());
    let name = ServerName::try_from("localhost").map_err(|e| IoError::Tls(e.to_string()))?;
    let tls = timeout(MUX_HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
      .await
      .map_err(|_| timeout_err("mux TLS handshake"))?
      .map_err(|e| IoError::Tls(e.to_string()))?;
    let bind = MuxBind {
      session_id: self.session_id,
      token: self.token,
      max_streams: self.max_streams,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
    };
    let options = MuxOptions {
      max_streams: self.max_streams,
      initial_stream_window: MUX_INITIAL_STREAM_WINDOW,
      initial_connection_window: MUX_INITIAL_CONNECTION_WINDOW,
      auto_ack_open: true,
    };
    let (conn, _ack) = timeout(MUX_HANDSHAKE_TIMEOUT, connect_mux(tls, bind, options))
      .await
      .map_err(|_| timeout_err("mux bind handshake"))??;
    Ok(conn)
  }

  async fn open_stream_inner(&self, stream_id: u32, key: &TunnelKey) -> Result<MuxStream, IoError> {
    // 池锁只保护连接集合的选取/建连；开流要在锁外等待服务端 ACK（一次 RTT），否则并发
    // 打开会被池锁串行化（v0.12 并发建流）。
    let conns: Vec<Arc<MuxConnection>> = {
      let mut inner = self.inner.lock().await;
      inner.conns.retain(|c| !c.is_closed());

      if inner.conns.len() < self.max_connections {
        match self.connect_one().await {
          Ok(conn) => {
            inner.conns.push(Arc::new(conn));
            self.connections.store(inner.conns.len(), Ordering::Relaxed);
          }
          Err(e) => {
            if inner.conns.is_empty() {
              self.connections.store(0, Ordering::Relaxed);
              return Err(e);
            }
            tracing::debug!("mux connect failed, reusing existing connection: {e}");
          }
        }
      }
      if inner.conns.is_empty() {
        return Err(IoError::Closed);
      }
      inner.conns.clone()
    };
    let attempts = conns.len();
    let start = self.rr.fetch_add(1, Ordering::Relaxed) % attempts;
    let mut last_err = IoError::Closed;
    let deadline = tokio::time::Instant::now() + MUX_OPEN_TIMEOUT;
    for offset in 0..attempts {
      let conn = conns[(start + offset) % attempts].clone();
      let remaining_attempts = attempts - offset;
      let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
      if remaining.is_zero() {
        last_err = timeout_err("mux open");
        break;
      }
      // 单次打开的总预算为 2s，并在池内各连接间均分剩余时间，避免 N 条坏连接串行等 N*2s。
      let attempt_timeout = remaining / remaining_attempts as u32;
      match conn
        .open_stream_with_timeout(stream_id, key.clone(), attempt_timeout)
        .await
      {
        Ok(stream) => {
          self.streams_opened.fetch_add(1, Ordering::Relaxed);
          return Ok(stream);
        }
        Err(e) => {
          if matches!(
            &e,
            IoError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut
          ) {
            self.open_timeouts_total.fetch_add(1, Ordering::Relaxed);
          }
          last_err = e;
          if conn.is_closed() {
            let mut inner = self.inner.lock().await;
            inner.conns.retain(|c| !Arc::ptr_eq(c, &conn));
            self.connections.store(inner.conns.len(), Ordering::Relaxed);
          }
        }
      }
    }
    Err(last_err)
  }

  pub(crate) async fn open_stream(
    &self,
    stream_id: u32,
    key: &TunnelKey,
  ) -> Result<MuxStream, IoError> {
    match self.open_stream_inner(stream_id, key).await {
      Ok(stream) => Ok(stream),
      Err(e) => {
        self.fallback_total.fetch_add(1, Ordering::Relaxed);
        Err(e)
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cert::{ALPN_MUX, client_tls_config, generate_test_certs, server_tls_config};
  use crate::mux::{MUX_OPEN_TIMEOUT, MuxOptions, MuxServerHandshake, read_mux_bind};
  use intrax_core::{TunnelSelector, TunnelType};
  use tokio::net::TcpListener;
  use tokio_rustls::TlsAcceptor;

  #[tokio::test]
  async fn pool_counts_connect_failure_as_fallback() {
    let certs = generate_test_certs();
    let cfg = client_tls_config(&certs, ALPN_MUX).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let pool = MuxClientPool::new(addr, cfg, 1, [0u8; 16], 2, 8);
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(12345),
    };
    assert!(pool.open_stream(1, &key).await.is_err());
    let snap = pool.snapshot();
    assert!(snap.enabled);
    assert_eq!(snap.connections, 0);
    assert_eq!(snap.streams_opened, 0);
    assert_eq!(snap.fallback_total, 1);
    assert_eq!(snap.open_timeouts_total, 0);
  }

  #[tokio::test]
  async fn pool_counts_open_timeout_as_fallback() {
    let certs = generate_test_certs();
    let cfg = client_tls_config(&certs, ALPN_MUX).unwrap();
    let server_cfg = server_tls_config(&certs).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (open_tx, open_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
      let (bind, leftover) = read_mux_bind(&mut tls).await.unwrap();
      let handshake = MuxServerHandshake {
        bind,
        transport: Box::new(tls),
        leftover,
      };
      let mut server = handshake
        .accept(
          1,
          MuxOptions {
            auto_ack_open: false,
            ..MuxOptions::default()
          },
        )
        .await
        .unwrap();
      let incoming = server.accept().await.expect("client must send Open");
      let _ = open_tx.send(());
      tokio::time::sleep(Duration::from_secs(5)).await;
      drop(incoming);
    });
    let pool = MuxClientPool::new(addr, cfg, 1, [0u8; 16], 1, 8);
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(12345),
    };
    let started = tokio::time::Instant::now();
    assert!(pool.open_stream(1, &key).await.is_err());
    assert!(started.elapsed() >= MUX_OPEN_TIMEOUT - Duration::from_millis(50));
    tokio::time::timeout(Duration::from_secs(1), open_rx)
      .await
      .expect("server did not receive Open")
      .unwrap();
    let snap = pool.snapshot();
    assert_eq!(snap.connections, 1);
    assert_eq!(snap.streams_opened, 0);
    assert_eq!(snap.open_timeouts_total, 1);
    assert_eq!(snap.fallback_total, 1);
    server_task.abort();
  }
}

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
use crate::mux::{
  MUX_OPEN_TIMEOUT, MuxConnection, MuxOptions, MuxStream, connect_mux, record_connection_evicted,
};
use crate::transport::MuxClientSnapshot;

const MUX_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MUX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MUX_CIRCUIT_FAILURE_THRESHOLD: u32 = 2;
const MUX_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
struct PoolTiming {
  open_timeout: Duration,
  circuit_cooldown: Duration,
}

impl Default for PoolTiming {
  fn default() -> Self {
    Self {
      open_timeout: MUX_OPEN_TIMEOUT,
      circuit_cooldown: MUX_CIRCUIT_COOLDOWN,
    }
  }
}

fn timeout_err(what: &str) -> IoError {
  IoError::Io(std::io::Error::new(
    std::io::ErrorKind::TimedOut,
    format!("{what} timeout"),
  ))
}

fn circuit_open_err() -> IoError {
  IoError::Io(std::io::Error::new(
    std::io::ErrorKind::WouldBlock,
    "mux circuit open",
  ))
}

struct PoolInner {
  conns: Vec<Arc<MuxConnection>>,
  consecutive_failures: u32,
  circuit_open_until: Option<tokio::time::Instant>,
  half_open_in_flight: bool,
}

impl PoolInner {
  fn new() -> Self {
    Self {
      conns: Vec::new(),
      consecutive_failures: 0,
      circuit_open_until: None,
      half_open_in_flight: false,
    }
  }

  fn prune_closed(&mut self) -> usize {
    let before = self.conns.len();
    self.conns.retain(|conn| !conn.is_closed());
    before.saturating_sub(self.conns.len())
  }

  /// 返回本次请求是否作为冷却后的 half-open 探针。
  fn begin_request(&mut self) -> Result<bool, IoError> {
    if self.half_open_in_flight {
      return Err(circuit_open_err());
    }
    let Some(until) = self.circuit_open_until else {
      return Ok(false);
    };
    if tokio::time::Instant::now() < until {
      return Err(circuit_open_err());
    }
    self.circuit_open_until = None;
    self.half_open_in_flight = true;
    Ok(true)
  }

  fn record_failure(&mut self, cooldown: Duration) {
    self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    if self.half_open_in_flight || self.consecutive_failures >= MUX_CIRCUIT_FAILURE_THRESHOLD {
      self.consecutive_failures = 0;
      self.circuit_open_until = Some(tokio::time::Instant::now() + cooldown);
      self.half_open_in_flight = false;
    }
  }

  fn record_success(&mut self) {
    self.consecutive_failures = 0;
    self.circuit_open_until = None;
    self.half_open_in_flight = false;
  }
}

pub(crate) struct MuxClientPool {
  server_addr: SocketAddr,
  config: Arc<rustls::ClientConfig>,
  session_id: u64,
  token: [u8; 16],
  max_connections: usize,
  max_streams: u32,
  open_timeout: Duration,
  circuit_cooldown: Duration,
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
    Self::new_with_timing(
      server_addr,
      config,
      session_id,
      token,
      connections,
      max_streams,
      PoolTiming::default(),
    )
  }

  fn new_with_timing(
    server_addr: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    session_id: u64,
    token: [u8; 16],
    connections: u32,
    max_streams: u32,
    timing: PoolTiming,
  ) -> Self {
    Self {
      server_addr,
      config,
      session_id,
      token,
      max_connections: connections.clamp(1, 16) as usize,
      max_streams: max_streams.clamp(1, 4096),
      open_timeout: timing.open_timeout,
      circuit_cooldown: timing.circuit_cooldown,
      inner: Mutex::new(PoolInner::new()),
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
      ping_timeouts_total: runtime.ping_timeouts_total,
      connections_evicted_total: runtime.connections_evicted_total,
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
    let deadline = tokio::time::Instant::now() + self.open_timeout;
    let (conns, preferred, half_open_probe): (
      Vec<Arc<MuxConnection>>,
      Option<Arc<MuxConnection>>,
      bool,
    ) = {
      let mut inner = self.inner.lock().await;
      let removed = inner.prune_closed();
      if removed > 0 {
        self.connections.store(inner.conns.len(), Ordering::Relaxed);
        self.record_evictions(removed as u64);
      }

      let half_open_probe = inner.begin_request()?;
      let mut preferred = None;

      if inner.conns.len() < self.max_connections {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let connected = if remaining.is_zero() {
          Err(timeout_err("mux connect"))
        } else {
          match timeout(remaining, self.connect_one()).await {
            Ok(result) => result,
            Err(_) => Err(timeout_err("mux connect")),
          }
        };
        match connected {
          Ok(conn) => {
            let conn = Arc::new(conn);
            inner.conns.push(conn.clone());
            preferred = Some(conn);
            self.connections.store(inner.conns.len(), Ordering::Relaxed);
          }
          Err(e) => {
            if inner.conns.is_empty() || half_open_probe {
              self.connections.store(inner.conns.len(), Ordering::Relaxed);
              inner.record_failure(self.circuit_cooldown);
              return Err(e);
            }
            tracing::debug!("mux connect failed, reusing existing connection: {e}");
          }
        }
      }
      if inner.conns.is_empty() {
        return Err(IoError::Closed);
      }
      (inner.conns.clone(), preferred, half_open_probe)
    };
    let attempts = conns.len();
    let start = preferred
      .as_ref()
      .and_then(|preferred| conns.iter().position(|conn| Arc::ptr_eq(conn, preferred)))
      .unwrap_or_else(|| self.rr.fetch_add(1, Ordering::Relaxed) % attempts);
    let mut last_err = IoError::Closed;
    let mut failure_recorded = false;
    for offset in 0..attempts {
      let conn = conns[(start + offset) % attempts].clone();
      let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
      if remaining.is_zero() {
        last_err = timeout_err("mux open");
        self
          .inner
          .lock()
          .await
          .record_failure(self.circuit_cooldown);
        failure_recorded = true;
        break;
      }
      match conn
        .open_stream_with_timeout(stream_id, key.clone(), remaining)
        .await
      {
        Ok(stream) => {
          self.streams_opened.fetch_add(1, Ordering::Relaxed);
          self.inner.lock().await.record_success();
          return Ok(stream);
        }
        Err(e) => {
          let timed_out = matches!(
            &e,
            IoError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut
          );
          let transient = timed_out || conn.is_closed() || matches!(e, IoError::Closed);
          if timed_out {
            self.open_timeouts_total.fetch_add(1, Ordering::Relaxed);
          }
          last_err = e;
          if transient {
            conn.close_now();
            let mut inner = self.inner.lock().await;
            let before = inner.conns.len();
            inner.conns.retain(|c| !Arc::ptr_eq(c, &conn));
            if inner.conns.len() != before {
              self.connections.store(inner.conns.len(), Ordering::Relaxed);
              self.record_evictions(1);
            }
            inner.record_failure(self.circuit_cooldown);
            failure_recorded = true;
            // 一次请求只淘汰首个失效连接，下一次请求交给熔断/半开状态机；
            // 不再把同一请求的 2s 预算拆给其余可能同样半开的连接。
            break;
          }
        }
      }
    }
    if half_open_probe && !failure_recorded {
      let mut inner = self.inner.lock().await;
      if inner.half_open_in_flight {
        inner.record_failure(self.circuit_cooldown);
      }
    }
    Err(last_err)
  }

  fn record_evictions(&self, count: u64) {
    for _ in 0..count {
      record_connection_evicted();
    }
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

  async fn accept_mux(
    listener: &TcpListener,
    server_cfg: &Arc<rustls::ServerConfig>,
    session_id: u32,
    auto_ack_open: bool,
  ) -> MuxConnection {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut tls = TlsAcceptor::from(server_cfg.clone())
      .accept(tcp)
      .await
      .unwrap();
    let (bind, leftover) = read_mux_bind(&mut tls).await.unwrap();
    let handshake = MuxServerHandshake {
      bind,
      transport: Box::new(tls),
      leftover,
    };
    handshake
      .accept(
        session_id,
        MuxOptions {
          auto_ack_open,
          ..MuxOptions::default()
        },
      )
      .await
      .unwrap()
  }

  async fn open_err(pool: &MuxClientPool, stream_id: u32, key: &TunnelKey) -> IoError {
    match pool.open_stream(stream_id, key).await {
      Ok(_) => panic!("mux open unexpectedly succeeded"),
      Err(err) => err,
    }
  }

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
      let mut server = accept_mux(&listener, &server_cfg, 1, false).await;
      let incoming = server.accept().await.expect("client must send Open");
      let _ = open_tx.send(());
      tokio::time::sleep(Duration::from_secs(5)).await;
      drop(incoming);
    });
    let pool = MuxClientPool::new_with_timing(
      addr,
      cfg,
      1,
      [0u8; 16],
      1,
      8,
      PoolTiming {
        open_timeout: MUX_OPEN_TIMEOUT,
        circuit_cooldown: Duration::from_secs(1),
      },
    );
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(12345),
    };
    let started = tokio::time::Instant::now();
    assert!(pool.open_stream(1, &key).await.is_err());
    assert!(started.elapsed() >= Duration::from_millis(40));
    tokio::time::timeout(Duration::from_secs(1), open_rx)
      .await
      .expect("server did not receive Open")
      .unwrap();
    let snap = pool.snapshot();
    assert_eq!(snap.connections, 0);
    assert_eq!(snap.streams_opened, 0);
    assert_eq!(snap.open_timeouts_total, 1);
    assert_eq!(snap.fallback_total, 1);
    server_task.abort();
  }

  #[tokio::test]
  async fn pool_opens_circuit_then_recovers_with_three_connection_budget() {
    let certs = generate_test_certs();
    let cfg = client_tls_config(&certs, ALPN_MUX).unwrap();
    let server_cfg = server_tls_config(&certs).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let server_served = served.clone();
    let server_task = tokio::spawn(async move {
      let mut held = Vec::new();
      for index in 0..3 {
        // 前两条连接只接收 Open 不 ACK；冷却后的探针连接自动 ACK。
        let mut server = accept_mux(&listener, &server_cfg, 1, index == 2).await;
        let incoming = server.accept().await.unwrap();
        server_served.fetch_add(1, Ordering::Relaxed);
        held.push((server, incoming));
      }
      tokio::time::sleep(Duration::from_secs(5)).await;
      drop(held);
    });
    let pool = MuxClientPool::new_with_timing(
      addr,
      cfg,
      1,
      [0u8; 16],
      1,
      8,
      PoolTiming {
        open_timeout: MUX_OPEN_TIMEOUT,
        circuit_cooldown: Duration::from_secs(30),
      },
    );
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(12345),
    };

    for stream_id in 1..=2 {
      let err = open_err(&pool, stream_id, &key).await;
      assert!(matches!(
        err,
        IoError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut
      ));
    }
    assert_eq!(served.load(Ordering::Relaxed), 2);

    let circuit_started = tokio::time::Instant::now();
    let err = open_err(&pool, 3, &key).await;
    assert!(matches!(
      err,
      IoError::Io(ref io) if io.kind() == std::io::ErrorKind::WouldBlock
    ));
    assert!(circuit_started.elapsed() < Duration::from_millis(20));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(served.load(Ordering::Relaxed), 2);

    pool.inner.lock().await.circuit_open_until =
      Some(tokio::time::Instant::now() - Duration::from_millis(1));
    let stream = pool.open_stream(3, &key).await.unwrap();
    assert_eq!(stream.stream_id(), 3);
    let snap = pool.snapshot();
    assert_eq!(snap.connections, 1);
    assert_eq!(snap.streams_opened, 1);
    assert_eq!(snap.open_timeouts_total, 2);
    assert_eq!(snap.fallback_total, 3);
    server_task.abort();
  }

  #[tokio::test]
  async fn one_request_times_out_at_most_one_pooled_connection() {
    let certs = generate_test_certs();
    let cfg = client_tls_config(&certs, ALPN_MUX).unwrap();
    let server_cfg = server_tls_config(&certs).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let opened = Arc::new(AtomicUsize::new(0));
    let server_opened = opened.clone();
    let server_task = tokio::spawn(async move {
      let mut handlers = Vec::new();
      for _ in 0..3 {
        let mut server = accept_mux(&listener, &server_cfg, 1, false).await;
        let opened = server_opened.clone();
        handlers.push(tokio::spawn(async move {
          while let Some(incoming) = server.accept().await {
            opened.fetch_add(1, Ordering::Relaxed);
            drop(incoming);
          }
        }));
      }
      for handler in handlers {
        let _ = handler.await;
      }
    });
    let pool = MuxClientPool::new_with_timing(
      addr,
      cfg,
      1,
      [0u8; 16],
      3,
      8,
      PoolTiming {
        open_timeout: Duration::from_millis(60),
        circuit_cooldown: Duration::from_secs(1),
      },
    );
    let mut existing = Vec::new();
    for _ in 0..3 {
      existing.push(Arc::new(pool.connect_one().await.unwrap()));
    }
    {
      let mut inner = pool.inner.lock().await;
      inner.conns = existing;
    }
    pool.connections.store(3, Ordering::Relaxed);

    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(12345),
    };
    let err = open_err(&pool, 1, &key).await;
    assert!(matches!(
      err,
      IoError::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(opened.load(Ordering::Relaxed), 1);
    let snap = pool.snapshot();
    assert_eq!(snap.connections, 2);
    assert_eq!(snap.open_timeouts_total, 1);
    assert_eq!(snap.fallback_total, 1);
    server_task.abort();
  }
}

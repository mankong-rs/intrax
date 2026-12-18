use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_control::state::ClientState;
use intrax_core::config::{FailbackMode, ServerEndpoint};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::error::IoError;
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlChannel, Dialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

struct MultiDialer {
  primary: SocketAddr,
  backup: SocketAddr,
  primary_up: Arc<AtomicBool>,
  primary_attempts: Arc<AtomicUsize>,
  control_config: Arc<rustls::ClientConfig>,
  data_config: Arc<rustls::ClientConfig>,
}

#[async_trait]
impl Dialer for MultiDialer {
  async fn connect_control(&self) -> Result<Box<dyn ControlChannel>, IoError> {
    let server = ServerEndpoint {
      name: "backup".into(),
      addr: self.backup.ip().to_string(),
      port: self.backup.port(),
      priority: 2,
      transport: Some(Transport::Tcp),
      token: None,
    };
    self.connect_server(&server).await
  }

  async fn connect_server(
    &self,
    server: &ServerEndpoint,
  ) -> Result<Box<dyn ControlChannel>, IoError> {
    let addr = if server.name == "primary" {
      self.primary_attempts.fetch_add(1, Ordering::SeqCst);
      if !self.primary_up.load(Ordering::SeqCst) {
        return Err(IoError::Closed);
      }
      self.primary
    } else {
      self.backup
    };
    TcpDialer {
      server_addr: addr,
      control_config: self.control_config.clone(),
      data_config: self.data_config.clone(),
    }
    .connect_control()
    .await
  }
}

fn server_endpoints(primary: SocketAddr, backup: SocketAddr) -> Vec<ServerEndpoint> {
  vec![
    ServerEndpoint {
      name: "primary".into(),
      addr: primary.ip().to_string(),
      port: primary.port(),
      priority: 1,
      transport: Some(Transport::Tcp),
      token: None,
    },
    ServerEndpoint {
      name: "backup".into(),
      addr: backup.ip().to_string(),
      port: backup.port(),
      priority: 2,
      transport: Some(Transport::Tcp),
      token: None,
    },
  ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_failovers_to_backup_and_forwards_traffic() {
  let certs = generate_test_certs();
  let backup_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, backup_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), backup_tls)
    .await
    .unwrap();
  let server_cfg = ServerConfig {
    token: "failover-token".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(server_cfg).run(Box::new(c_acc), Box::new(d_acc)));

  let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let echo_addr = echo_listener.local_addr().unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo_listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
          let n = match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
          };
          if s.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
      });
    }
  });
  let public_port = free_port().await;
  let primary_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

  let primary_up = Arc::new(AtomicBool::new(false));
  let state = Arc::new(ClientState::new());
  let dialer = MultiDialer {
    primary: primary_addr,
    backup: backup_addr,
    primary_up: primary_up.clone(),
    primary_attempts: Arc::new(AtomicUsize::new(0)),
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    client_id: Some("failover-client".into()),
    token: "failover-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    servers: server_endpoints(primary_addr, backup_addr),
    failover_after_failures: 1,
    failback: FailbackMode::Manual,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: echo_addr.port(),
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let task = tokio::spawn(
    Client::new(client_cfg)
      .with_state(state.clone())
      .with_failback_after(Duration::from_millis(50))
      .run(Box::new(dialer)),
  );

  let payload = b"failover-traffic-payload";
  let mut ok = false;
  for _ in 0..300 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await
      && s.write_all(payload).await.is_ok()
    {
      let mut got = vec![0u8; payload.len()];
      if s.read_exact(&mut got).await.is_ok() && got == payload {
        ok = true;
        break;
      }
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ok, "traffic did not flow via backup after failover");

  let snap = state.snapshot();
  let active = snap
    .servers
    .iter()
    .find(|s| s.active)
    .unwrap_or_else(|| panic!("no active server: {:?}", snap.servers));
  assert_eq!(active.name, "backup");
  assert_eq!(active.status, "connected");
  assert!(snap.failover.total >= 1, "failover={:?}", snap.failover);
  assert_eq!(
    snap.failover.last.as_ref().unwrap().reason,
    "connect_failed"
  );
  assert_eq!(snap.failover.last.as_ref().unwrap().to, "backup");
  assert!(
    state
      .failover_metrics()
      .iter()
      .any(|(from, to, reason, count)| from == "primary"
        && to == "backup"
        && reason == "connect_failed"
        && *count >= 1)
  );
  // failback=manual（配置）时即使 primary 恢复也不自动回切
  primary_up.store(true, Ordering::SeqCst);
  tokio::time::sleep(Duration::from_millis(250)).await;
  let snap = state.snapshot();
  assert!(
    snap.servers.iter().any(|s| s.active && s.name == "backup"),
    "manual failback should stay on backup: {:?}",
    snap.servers
  );
  assert_eq!(snap.failover.total, 1);
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_waits_for_failure_threshold_before_failover() {
  let certs = generate_test_certs();
  let backup_tls = server_tls_config(&certs).unwrap();
  let (bc, bd, backup_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), backup_tls)
    .await
    .unwrap();
  let server_cfg = ServerConfig {
    token: "threshold-token".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(server_cfg).run(Box::new(bc), Box::new(bd)));
  let primary_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
  let primary_attempts = Arc::new(AtomicUsize::new(0));
  let state = Arc::new(ClientState::new());
  let dialer = MultiDialer {
    primary: primary_addr,
    backup: backup_addr,
    primary_up: Arc::new(AtomicBool::new(false)),
    primary_attempts: primary_attempts.clone(),
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "threshold-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    servers: server_endpoints(primary_addr, backup_addr),
    failover_after_failures: 2,
    failback: FailbackMode::Manual,
    tunnels: vec![],
    ..Default::default()
  };
  let task = tokio::spawn(
    Client::new(client_cfg)
      .with_state(state.clone())
      .run(Box::new(dialer)),
  );
  let mut on_backup = false;
  for _ in 0..250 {
    if state
      .snapshot()
      .servers
      .iter()
      .any(|s| s.active && s.name == "backup" && s.status == "connected")
    {
      on_backup = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(on_backup, "client did not fail over to backup");
  assert!(
    primary_attempts.load(Ordering::SeqCst) >= 2,
    "primary attempts={}",
    primary_attempts.load(Ordering::SeqCst)
  );
  assert_eq!(state.snapshot().failover.total, 1);
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_failback_returns_to_primary_when_healthy() {
  let certs = generate_test_certs();
  let primary_tls = server_tls_config(&certs).unwrap();
  let (pc, pd, primary_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), primary_tls)
    .await
    .unwrap();
  let backup_tls = server_tls_config(&certs).unwrap();
  let (bc, bd, backup_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), backup_tls)
    .await
    .unwrap();
  let cfg1 = ServerConfig {
    token: "failback-token".into(),
    ..ServerConfig::default()
  };
  let cfg2 = ServerConfig {
    token: "failback-token".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(cfg1).run(Box::new(pc), Box::new(pd)));
  tokio::spawn(Server::new(cfg2).run(Box::new(bc), Box::new(bd)));

  let primary_up = Arc::new(AtomicBool::new(false));
  let state = Arc::new(ClientState::new());
  let dialer = MultiDialer {
    primary: primary_addr,
    backup: backup_addr,
    primary_up: primary_up.clone(),
    primary_attempts: Arc::new(AtomicUsize::new(0)),
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    client_id: Some("failback-client".into()),
    token: "failback-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    servers: server_endpoints(primary_addr, backup_addr),
    failover_after_failures: 1,
    failback: FailbackMode::Auto,
    tunnels: vec![],
    ..Default::default()
  };
  let task = tokio::spawn(
    Client::new(client_cfg)
      .with_state(state.clone())
      .with_failback_after(Duration::from_millis(100))
      .with_heartbeat(Duration::from_millis(100), Duration::from_secs(2))
      .run(Box::new(dialer)),
  );

  // 先故障转移到 backup
  let mut on_backup = false;
  for _ in 0..200 {
    let snap = state.snapshot();
    if snap
      .servers
      .iter()
      .any(|s| s.active && s.name == "backup" && s.status == "connected")
    {
      on_backup = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(on_backup, "client did not connect to backup");

  // primary 恢复后等待稳定窗口内的后台探测并回切
  primary_up.store(true, Ordering::SeqCst);
  let mut back_on_primary = false;
  for _ in 0..300 {
    let snap = state.snapshot();
    if snap
      .servers
      .iter()
      .any(|s| s.active && s.name == "primary" && s.status == "connected")
      && snap
        .failover
        .last
        .as_ref()
        .is_some_and(|ev| ev.reason == "failback" && ev.to == "primary")
    {
      back_on_primary = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    back_on_primary,
    "client did not fail back to primary: {:?}",
    state.snapshot()
  );
  let snap = state.snapshot();
  assert!(snap.failover.total >= 2, "failover={:?}", snap.failover);
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_config_handle_hot_swaps_server_list_and_mux_on_reconnect() {
  use intrax_control::client::ClientHandle;
  use intrax_core::config::DataMuxMode;

  let certs = generate_test_certs();
  let server_a_tls = server_tls_config(&certs).unwrap();
  let (ac, ad, addr_a) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_a_tls)
    .await
    .unwrap();
  let server_b_tls = server_tls_config(&certs).unwrap();
  let (bc, bd, addr_b) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_b_tls)
    .await
    .unwrap();
  let cfg_a = ServerConfig {
    token: "token-a".into(),
    data_mux: DataMuxMode::Auto,
    ..ServerConfig::default()
  };
  let cfg_b = ServerConfig {
    token: "token-b".into(),
    data_mux: DataMuxMode::Off,
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(cfg_a).run(Box::new(ac), Box::new(ad)));
  tokio::spawn(Server::new(cfg_b).run(Box::new(bc), Box::new(bd)));

  let control_config = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_config = client_tls_config(&certs, ALPN_DATA).unwrap();
  let state = Arc::new(ClientState::new());
  let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
  let handle = ClientHandle::new(cmd_tx);
  let initial = ClientConfig {
    token: String::new(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    servers: vec![ServerEndpoint {
      name: "backup".into(),
      addr: addr_b.ip().to_string(),
      port: addr_b.port(),
      priority: 1,
      transport: Some(Transport::Tcp),
      token: Some("token-b".into()),
    }],
    data_mux: DataMuxMode::Off,
    failback: FailbackMode::Manual,
    tunnels: vec![],
    ..Default::default()
  };
  let shared = Arc::new(std::sync::RwLock::new(initial.clone()));
  let dialer = MultiDialer {
    primary: addr_a,
    backup: addr_b,
    primary_up: Arc::new(AtomicBool::new(true)),
    primary_attempts: Arc::new(AtomicUsize::new(0)),
    control_config,
    data_config,
  };
  let task = tokio::spawn(
    Client::new(initial.clone())
      .with_config_handle(shared.clone())
      .with_state(state.clone())
      .with_commands(cmd_rx)
      .run(Box::new(dialer)),
  );

  let mut on_b = false;
  for _ in 0..200 {
    let snap = state.snapshot();
    if snap
      .servers
      .iter()
      .any(|s| s.active && s.name == "backup" && s.status == "connected")
    {
      on_b = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(on_b, "client did not connect to single configured server-b");
  assert!(!state.snapshot().mux.enabled);

  // 模拟 SIGHUP 更新多服务端列表、每 server token 与 data_mux，并触发重连
  {
    let mut next = initial.clone();
    next.servers = vec![ServerEndpoint {
      name: "primary".into(),
      addr: addr_a.ip().to_string(),
      port: addr_a.port(),
      priority: 1,
      transport: Some(Transport::Tcp),
      token: Some("token-a".into()),
    }];
    next.data_mux = DataMuxMode::Auto;
    *shared.write().unwrap() = next;
  }
  handle.reconnect();
  let mut on_a = false;
  for _ in 0..250 {
    let snap = state.snapshot();
    if snap
      .servers
      .iter()
      .any(|s| s.active && s.name == "primary" && s.status == "connected")
      && snap.mux.enabled
    {
      on_a = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    on_a,
    "client did not apply hot-reloaded server list/mux: {:?}",
    state.snapshot()
  );
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_manual_switch_server_command_switches_immediately() {
  use intrax_control::client::ClientHandle;

  let certs = generate_test_certs();
  let primary_tls = server_tls_config(&certs).unwrap();
  let (pc, pd, primary_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), primary_tls)
    .await
    .unwrap();
  let backup_tls = server_tls_config(&certs).unwrap();
  let (bc, bd, backup_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), backup_tls)
    .await
    .unwrap();
  tokio::spawn(
    Server::new(ServerConfig {
      token: "token-a".into(),
      ..ServerConfig::default()
    })
    .run(Box::new(pc), Box::new(pd)),
  );
  tokio::spawn(
    Server::new(ServerConfig {
      token: "token-b".into(),
      ..ServerConfig::default()
    })
    .run(Box::new(bc), Box::new(bd)),
  );

  let state = Arc::new(ClientState::new());
  let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
  let handle = ClientHandle::new(cmd_tx);
  // priority 上 backup 在前，先连 backup；再通过命令手动切到 primary。
  let mut cfg = ClientConfig {
    token: String::new(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    failback: FailbackMode::Manual,
    tunnels: vec![],
    ..Default::default()
  };
  cfg.servers = vec![
    ServerEndpoint {
      name: "backup".into(),
      addr: backup_addr.ip().to_string(),
      port: backup_addr.port(),
      priority: 1,
      transport: Some(Transport::Tcp),
      token: Some("token-b".into()),
    },
    ServerEndpoint {
      name: "primary".into(),
      addr: primary_addr.ip().to_string(),
      port: primary_addr.port(),
      priority: 2,
      transport: Some(Transport::Tcp),
      token: Some("token-a".into()),
    },
  ];
  let dialer = MultiDialer {
    primary: primary_addr,
    backup: backup_addr,
    primary_up: Arc::new(AtomicBool::new(true)),
    primary_attempts: Arc::new(AtomicUsize::new(0)),
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let task = tokio::spawn(
    Client::new(cfg)
      .with_state(state.clone())
      .with_commands(cmd_rx)
      .run(Box::new(dialer)),
  );
  let mut on_backup = false;
  for _ in 0..200 {
    if state
      .snapshot()
      .servers
      .iter()
      .any(|s| s.active && s.name == "backup" && s.status == "connected")
    {
      on_backup = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(on_backup, "client did not connect to backup");
  handle.switch_server("primary").unwrap();
  let mut on_primary = false;
  for _ in 0..250 {
    let snap = state.snapshot();
    if snap
      .servers
      .iter()
      .any(|s| s.active && s.name == "primary" && s.status == "connected")
      && snap
        .failover
        .last
        .as_ref()
        .is_some_and(|ev| ev.reason == "manual" && ev.to == "primary")
    {
      on_primary = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(on_primary, "manual switch failed: {:?}", state.snapshot());
  task.abort();
}

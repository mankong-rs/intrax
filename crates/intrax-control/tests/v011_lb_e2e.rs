use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_core::config::LbConfig;
use intrax_core::{
  ClientConfig, ServerConfig, Transport, TunnelKey, TunnelSelector, TunnelSpec, TunnelType,
};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

struct TagBackend {
  port: u16,
  stop: Arc<AtomicBool>,
  task: tokio::task::AbortHandle,
}

impl Drop for TagBackend {
  fn drop(&mut self) {
    self.stop.store(true, Ordering::Relaxed);
    self.task.abort();
  }
}

async fn spawn_tag_backend(tag: u8) -> TagBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let stop = Arc::new(AtomicBool::new(false));
  let stop2 = stop.clone();
  let handle = tokio::spawn(async move {
    loop {
      if stop2.load(Ordering::Relaxed) {
        break;
      }
      let Ok((mut s, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let _ = s.write_all(&[tag]).await;
        let _ = s.shutdown().await;
      });
    }
  });
  TagBackend {
    port,
    stop,
    task: handle.abort_handle(),
  }
}

async fn connect_request(port: u16) -> Vec<u8> {
  let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let mut buf = Vec::new();
  let _ = tokio::time::timeout(Duration::from_secs(2), sock.read_to_end(&mut buf)).await;
  buf
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_group_round_robin_member_leave_and_active_health() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let public_port = free_port().await;

  let lb = LbConfig {
    health_interval_secs: 1,
    health_timeout_secs: 1,
    failure_threshold: 2,
    cooldown_secs: 30,
    ..Default::default()
  };
  let cfg = ServerConfig {
    token: "lb-token".into(),
    lb,
    ..ServerConfig::default()
  };
  let server = Server::new(cfg);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let backend_a = spawn_tag_backend(b'A').await;
  let backend_b = spawn_tag_backend(b'B').await;

  let make_client = |local_port: u16| {
    let dialer = TcpDialer {
      server_addr: ctrl_addr,
      control_config: control_cfg.clone(),
      data_config: data_cfg.clone(),
    };
    let client_cfg = ClientConfig {
      server_addr: "127.0.0.1".into(),
      server_port: 0,
      token: "lb-token".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port,
        public_port: Some(public_port),
        domain: None,
        tls_terminate: false,
        group: Some("pool".into()),
        extra: vec![],
      }],
      ..Default::default()
    };
    let join = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
    join.abort_handle()
  };
  let client_a = make_client(backend_a.port);
  let client_b = make_client(backend_b.port);

  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(public_port),
  };
  let mut ready = false;
  for _ in 0..400 {
    if core.tunnel_members(&key).await.len() == 2 {
      ready = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ready, "group members did not join");

  // 轮询：连续请求应均匀落到两个成员
  let mut tags = Vec::new();
  for _ in 0..4 {
    let data = connect_request(public_port).await;
    assert_eq!(data.len(), 1, "expected one tag byte, got {data:?}");
    tags.push(data[0]);
  }
  let a_count = tags.iter().filter(|&&t| t == b'A').count();
  let b_count = tags.iter().filter(|&&t| t == b'B').count();
  assert_eq!((a_count, b_count), (2, 2), "tags={tags:?}");
  assert_ne!(tags[0], tags[1], "round robin should alternate: {tags:?}");

  // 主动健康检查：等待至少一次探测记录与指标
  let mut probed = false;
  for _ in 0..80 {
    let views = core.lb_health_views(&key);
    if views.len() == 2 && views.iter().all(|(_, v)| v.last_check_at.is_some()) {
      probed = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(probed, "active health probes did not run");
  let prom = core.lb_prometheus();
  assert!(prom.contains(&format!("intrax_lb_members{{key=\"tcp:{public_port}\"}} 2")));
  assert!(prom.contains("intrax_lb_health_checks_total{key=\"tcp:"));
  assert!(prom.contains("result=\"ok\""));
  assert!(prom.contains("intrax_lb_selections_total{key=\"tcp:"));

  // 停掉 backend A：连续主动探测失败达到阈值后摘除 A，流量全部走 B
  backend_a.stop.store(true, Ordering::Relaxed);
  backend_a.task.abort();
  let mut unhealthy = false;
  for _ in 0..120 {
    let views = core.lb_health_views(&key);
    if views
      .iter()
      .any(|(_, v)| v.status == "unhealthy" || v.status == "half_open")
    {
      unhealthy = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(
    unhealthy,
    "member A should be marked unhealthy by active probes"
  );
  let mut only_b = true;
  for _ in 0..4 {
    let data = connect_request(public_port).await;
    only_b &= data == b"B";
  }
  assert!(only_b, "unhealthy member must not receive traffic");

  // 断开客户端 B 与 A：组成员清空并释放端口
  client_b.abort();
  client_a.abort();
  let mut removed = false;
  for _ in 0..100 {
    if core.tunnel_members(&key).await.is_empty() {
      removed = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
  assert!(removed, "member B should be removed after disconnect");
  // 释放公网端口后应可重新绑定
  let rebound = tokio::time::timeout(
    Duration::from_secs(3),
    TcpListener::bind(("127.0.0.1", public_port)),
  )
  .await
  .unwrap()
  .is_ok();
  assert!(
    rebound,
    "public port should be released after last member leaves"
  );
}

/// v0.11.3 回归夹具：开启主动探测的服务端 + 一个本地目标为 `local_host:local_port` 的 TCP 隧道客户端。
/// 返回服务端核心句柄与公网端口（返回时公网端口已开始监听）。
async fn start_probe_fixture(
  local_host: &str,
  local_port: u16,
) -> (intrax_control::server::ServerCore, u16) {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let public_port = free_port().await;
  let cfg = ServerConfig {
    token: "probe-token".into(),
    lb: LbConfig {
      health_interval_secs: 1,
      health_timeout_secs: 1,
      failure_threshold: 2,
      cooldown_secs: 30,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  let server = Server::new(cfg);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "probe-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: local_host.into(),
      local_port,
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  let mut listening = false;
  for _ in 0..400 {
    if TcpStream::connect(("127.0.0.1", public_port)).await.is_ok() {
      listening = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(listening, "tunnel did not register");
  (core, public_port)
}

/// v0.11.3：本地后端拒绝连接时，访客 flow 必须以 EOF 结束（本地拨号失败 → 数据流打开即关闭）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_dial_failure_closes_visitor_flow() {
  // 先绑定再释放，得到一个当前已关闭的本地端口。
  let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let dead_port = dead.local_addr().unwrap().port();
  drop(dead);
  let (_core, public_port) = start_probe_fixture("127.0.0.1", dead_port).await;

  let mut sock = TcpStream::connect(("127.0.0.1", public_port))
    .await
    .unwrap();
  let mut buf = Vec::new();
  let read = tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut buf)).await;
  assert!(
    read.is_ok(),
    "visitor flow should be closed after local dial failure"
  );
  assert!(buf.is_empty(), "unexpected bytes: {buf:?}");
}

/// v0.11.3：本地后端不可达（拨号挂起/失败）时，TCP 主动探测必须判定不健康。
/// 修复前数据流先于本地拨号打开，探测读到 150ms 静默即判健康，宕机后端永远摘不掉。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_probe_marks_unreachable_backend_unhealthy() {
  // TEST-NET-1（RFC 5737 文档地址）：任何网络下都不会有服务接受连接。
  let (core, public_port) = start_probe_fixture("192.0.2.1", 9).await;
  let key = TunnelKey {
    tunnel_type: TunnelType::Tcp,
    selector: TunnelSelector::Port(public_port),
  };
  let mut unhealthy = false;
  for _ in 0..240 {
    let views = core.lb_health_views(&key);
    if views
      .iter()
      .any(|(_, v)| v.status == "unhealthy" || v.status == "half_open")
    {
      unhealthy = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
  assert!(
    unhealthy,
    "unreachable local backend must be marked unhealthy by active probes"
  );
  assert!(
    core
      .lb_health_views(&key)
      .iter()
      .any(|(_, v)| v.last_error.is_some()),
    "unhealthy member should carry last_error"
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn obfuscated_client_without_v14_capability_cannot_join_group() {
  // 通过底层控制通道构造 v1.3 客户端：Hello 声明 v1.3 且不含 EXT_TUNNEL_GROUP，
  // 服务端必须拒绝带 group 的 OpenTunnel（ERR_TUNNEL_GROUP=15）而非静默降级。
  use intrax_control::handshake::negotiate_hello_no_token;
  use intrax_core::capability::Capabilities;
  use intrax_core::msg::{Hello, Message, OpenTunnel};
  use intrax_core::{ProtocolVersion, TunnelSpec};

  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let public_port = free_port().await;
  let cfg = ServerConfig {
    token: "lb-old".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(cfg).run(Box::new(c_acc), Box::new(d_acc)));

  // 直接使用 TcpDialer 的底层连接能力：通过标准 Client 无法模拟旧客户端 Hello，
  // 这里用 TcpStream + rustls 客户端连接控制面。
  // 简单校验协商函数：v1.3 客户端与 v1.4 服务端协商得到 v1.3 且不含分组能力
  let hello = Hello {
    version: ProtocolVersion { major: 1, minor: 3 },
    token: "lb-old".into(),
    capabilities: Capabilities {
      transports: [intrax_core::Transport::Tcp].into_iter().collect(),
      tunnel_types: [TunnelType::Tcp].into_iter().collect(),
      extensions: Default::default(),
    },
    client_id: None,
    client_version: None,
    client_platform: None,
    client_transport: Some("tcp".into()),
  };
  let res = negotiate_hello_no_token(&hello).unwrap();
  assert_eq!(res.version, ProtocolVersion { major: 1, minor: 3 });
  assert!(
    !res
      .capabilities
      .supports_extension(intrax_core::capability::EXT_TUNNEL_GROUP)
  );
  // 走真实控制通道确认服务端拒绝 group（使用带 group 的 v1.3 Hello）
  let dial = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  use intrax_io::transport::Dialer;
  let mut control = dial.connect_control().await.unwrap();
  let mut old_hello = hello;
  old_hello.token = "lb-old".into();
  control.send(&Message::Hello(old_hello)).await.unwrap();
  let resp = control.recv().await.unwrap();
  assert!(matches!(resp, Message::HelloResponse(_)), "got {resp:?}");
  if let Message::HelloResponse(r) = resp {
    assert!(r.error.is_none(), "handshake error: {:?}", r.error);
    assert_eq!(r.negotiated_version, ProtocolVersion { major: 1, minor: 3 });
  }
  control
    .send(&Message::OpenTunnel(OpenTunnel {
      spec: TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port: 9,
        public_port: Some(public_port),
        domain: None,
        tls_terminate: false,
        group: Some("pool".into()),
        extra: vec![],
      },
    }))
    .await
    .unwrap();
  let opened = loop {
    match control.recv().await.unwrap() {
      Message::TunnelOpened(t) => break t,
      Message::Ping(p) => {
        control
          .send(&Message::Pong(intrax_core::msg::Pong { seq: p.seq }))
          .await
          .unwrap();
      }
      _ => {}
    }
  };
  assert!(opened.tunnel_key.is_none());
  let err = opened.error.expect("group must be rejected");
  assert_eq!(err.code, 15);
  let _ = SocketAddr::from(([127, 0, 0, 1], 0));
}

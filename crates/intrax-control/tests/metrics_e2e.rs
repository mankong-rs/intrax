use std::sync::Arc;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::MetricsRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

#[tokio::test]
async fn tcp_tunnel_records_metrics() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  // 本地 echo 服务
  let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_addr = echo_listener.local_addr().unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo_listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 4096];
        loop {
          let n = s.read(&mut b).await.unwrap();
          if n == 0 {
            break;
          }
          s.write_all(&b[..n]).await.unwrap();
        }
      });
    }
  });

  let registry = Arc::new(MetricsRegistry::new());
  let public_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };

  let server_cfg = ServerConfig {
    token: "t".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_metrics(registry.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let client_cfg = ClientConfig {
    server_addr: ctrl_addr.ip().to_string(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  })));

  // 经隧道打流量
  const PAYLOAD: &[u8] = b"metrics-e2e-payload";
  let mut done = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      s.write_all(PAYLOAD).await.unwrap();
      let mut buf = [0u8; 19];
      if s.read_exact(&mut buf).await.is_ok() && buf == PAYLOAD {
        done = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(done, "tunnel traffic failed");

  // 等待计数落账
  tokio::time::sleep(std::time::Duration::from_millis(100)).await;

  let snap = registry.snapshot();
  assert_eq!(snap.tunnels.len(), 1);
  assert_eq!(snap.clients.len(), 1);
  let t = &snap.tunnels[0];
  assert!(t.id.starts_with("tcp:"), "unexpected tunnel id {}", t.id);
  assert!(t.total_flows >= 1, "total_flows={}", t.total_flows);
  assert!(
    t.bytes_egress >= PAYLOAD.len() as u64,
    "bytes_egress={}",
    t.bytes_egress
  );
  assert!(
    t.bytes_ingress >= PAYLOAD.len() as u64,
    "bytes_ingress={}",
    t.bytes_ingress
  );

  let c = &snap.clients[0];
  assert!(
    c.bytes_egress >= PAYLOAD.len() as u64,
    "client bytes_egress={}",
    c.bytes_egress
  );
  assert!(
    c.bytes_ingress >= PAYLOAD.len() as u64,
    "client bytes_ingress={}",
    c.bytes_ingress
  );
  assert!(c.total_flows >= 1, "client total_flows={}", c.total_flows);

  let text = intrax_metrics::prometheus::render(&registry);
  assert!(text.contains("intrax_tunnel_bytes"));
  assert!(text.contains("intrax_total_active_flows"));
}

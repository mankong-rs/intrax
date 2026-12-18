use std::net::SocketAddr;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, quic_client_config,
  quic_server_config, server_tls_config,
};
use intrax_io::quic::{QuicAcceptor, QuicDialer};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

async fn e2e(
  control_acc: Box<dyn ControlAcceptor>,
  data_acc: Box<dyn DataAcceptor>,
  dialer: Box<dyn Dialer>,
  transport: Transport,
) {
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  tokio::spawn(echo_service(local_addr));

  let public_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "test-token".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(server_cfg).run(control_acc, data_acc));

  let spec = TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port: local_addr.port(),
    public_port: Some(public_port),
    domain: None,
    tls_terminate: false,
    group: None,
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
    ..Default::default()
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
  let (c, d, addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
    .await
    .unwrap();
  let dialer = TcpDialer {
    server_addr: addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Tcp).await;
}

#[tokio::test]
async fn quic_tunnel_e2e() {
  let certs = generate_test_certs();
  let server_cfg = quic_server_config(&certs).unwrap();
  let client_cfg = quic_client_config(&certs).unwrap();
  let (c, d, addr) = QuicAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
    .await
    .unwrap();
  let dialer = QuicDialer {
    server_addr: addr,
    client_config: client_cfg,
  };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Quic).await;
}

use std::net::SocketAddr;

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, quic_client_config,
  quic_server_config, server_tls_config,
};
use intrax_io::quic::{QuicAcceptor, QuicDialer};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_io::transport::{ControlAcceptor, DataAcceptor, Dialer};
use tokio::net::UdpSocket;

use intrax_control::client::Client;
use intrax_control::server::Server;

async fn udp_echo_service(sock: UdpSocket) {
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
  // On Windows, a TCP-selected ephemeral port can lie in a UDP-excluded range.
  let local_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let local_addr: SocketAddr = local_socket.local_addr().unwrap();
  tokio::spawn(udp_echo_service(local_socket));
  let public_reservation = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let public_port = public_reservation.local_addr().unwrap().port();
  drop(public_reservation);

  let server_cfg = ServerConfig {
    token: "t".into(),
    ..ServerConfig::default()
  };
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
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(dialer));

  // 外部 UDP 客户端：发送并期望回显
  let ext = UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let mut ok = false;
  for _ in 0..200 {
    let _ = ext.send_to(b"udp-echo", ("127.0.0.1", public_port)).await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(
      std::time::Duration::from_millis(100),
      ext.recv_from(&mut buf),
    )
    .await
    {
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
  let (c, d, addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let dialer = TcpDialer {
    server_addr: addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  e2e(Box::new(c), Box::new(d), Box::new(dialer), Transport::Tcp).await;
}

#[tokio::test]
async fn udp_tunnel_quic_transport() {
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

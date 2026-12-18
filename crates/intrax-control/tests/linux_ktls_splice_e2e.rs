#![cfg(target_os = "linux")]

use std::net::SocketAddr;

use intrax_core::config::{LinuxConfig, LinuxToggle};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, client_data_tls_config, client_tls_config, generate_test_certs,
  server_data_tls_config, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

#[allow(dead_code)]
async fn require_ktls() -> bool {
  let probe = intrax_io::linux::probe::probe_basic().await;
  if !probe.ktls {
    eprintln!("skipping: kernel kTLS unavailable");
  }
  probe.ktls
}

#[allow(dead_code)]
async fn require_ktls_splice() -> bool {
  let probe = intrax_io::linux::probe::probe_basic().await;
  if !probe.ktls || !probe.splice {
    eprintln!("skipping: kernel kTLS/splice unavailable ({probe:?})");
  }
  probe.ktls && probe.splice
}

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn spawn_echo(addr: SocketAddr) {
  let listener = TcpListener::bind(addr).await.unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
          let n = s.read(&mut buf).await.unwrap();
          if n == 0 {
            break;
          }
          s.write_all(&buf[..n]).await.unwrap();
        }
      });
    }
  });
}

#[tokio::test]
async fn ktls_splice_tunnel_e2e() {
  if !require_ktls_splice().await {
    return;
  }
  let certs = generate_test_certs();
  let linux = LinuxConfig {
    ktls: LinuxToggle::Auto,
    zero_copy: LinuxToggle::Auto,
  };
  let server_control = server_tls_config(&certs).unwrap();
  let server_data = server_data_tls_config(&certs).unwrap();
  let client_control = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let client_data = client_data_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind_with_linux(
    "127.0.0.1:0".parse().unwrap(),
    server_control,
    Some(server_data),
    linux,
  )
  .await
  .unwrap();

  let local_port = free_port().await;
  spawn_echo(format!("127.0.0.1:{local_port}").parse().unwrap()).await;

  let public_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "t".into(),
    linux,
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(server_cfg).run(Box::new(c_acc), Box::new(d_acc)));

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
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
      group: None,
      extra: vec![],
    }],
    linux,
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_control,
    data_config: client_data,
  })));

  let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
  let mut ready = false;
  for _ in 0..200 {
    if let Ok(stream) = TcpStream::connect(("127.0.0.1", public_port)).await {
      let (mut r, mut w) = tokio::io::split(stream);
      let expected = payload.clone();
      let expected_len = expected.len();
      let write_data = expected.clone();
      let write_fut = async move {
        w.write_all(&write_data).await.unwrap();
        w.flush().await.unwrap();
        w.shutdown().await.unwrap();
      };
      let read_fut = async move {
        let mut got = vec![0u8; expected_len];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
      };
      tokio::join!(write_fut, read_fut);
      ready = true;
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ready, "kTLS splice tunnel public port never came up");
}

use std::collections::BTreeMap;
use std::sync::Arc;

use intrax_core::config::LimitSpec;
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::limiter::Limiter;
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::MetricsRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

#[tokio::test]
async fn tcp_quota_rejects_after_exhausted() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_port = echo.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 1024];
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

  const PAYLOAD: &[u8] = b"quota-e2e-payload"; // 17 字节
  let public_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };
  // 配额 = 单次回显字节数 → 第一个流用尽后，第二个流被拒
  let limiter = Arc::new(Limiter::new(
    LimitSpec {
      daily_egress_bytes: PAYLOAD.len() as u64,
      ..Default::default()
    },
    BTreeMap::new(),
  ));

  let server_cfg = ServerConfig {
    token: "t".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_metrics(Arc::new(MetricsRegistry::new()))
      .with_limiter(limiter.clone())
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
      local_port,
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

  // 第一个流应成功
  let mut ok = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      s.write_all(PAYLOAD).await.unwrap();
      let mut buf = [0u8; 17];
      if s.read_exact(&mut buf).await.is_ok() && buf == PAYLOAD {
        ok = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ok, "first flow should pass");

  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第二个流应被拒（连接被立即关闭）
  let mut rejected = false;
  for _ in 0..50 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      let _ = s.write_all(PAYLOAD).await;
      let mut buf = [0u8; 1];
      match s.read(&mut buf).await {
        Ok(0) | Err(_) => {
          rejected = true;
          break;
        }
        Ok(_) => {}
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(rejected, "second flow should be rejected by quota");
}

#[tokio::test]
async fn http_quota_returns_429() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_port = echo.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 1024];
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

  let http_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };
  let limiter = Arc::new(Limiter::new(
    LimitSpec {
      daily_egress_bytes: 1,
      ..Default::default()
    },
    BTreeMap::new(),
  ));

  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: Some(http_port),
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_limiter(limiter.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port,
      public_port: None,
      domain: Some("a.example.com".into()),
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

  // 等隧道注册
  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第一个请求：通过（会消耗 egress，越过后配额）
  let mut saw_ok = false;
  for _ in 0..100 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      let _ = s
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
        .await;
      let mut buf = [0u8; 256];
      if let Ok(n) = s.read(&mut buf).await
        && n > 0
      {
        saw_ok = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(saw_ok, "first http request should reach origin");

  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第二个请求：429
  let mut got_429 = false;
  for _ in 0..100 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      let _ = s
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
        .await;
      let mut buf = [0u8; 64];
      if let Ok(n) = s.read(&mut buf).await
        && String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 429")
      {
        got_429 = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(got_429, "second http request should be 429");
}

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_core::config::{AccessConfig, TunnelAccessRule};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::{MetricsRegistry, RuntimeMetrics};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn http_exchange(port: u16, request: &[u8]) -> String {
  let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await else {
    return String::new();
  };
  if s.write_all(request).await.is_err() {
    return String::new();
  }
  let mut got = Vec::new();
  let mut buf = [0u8; 1024];
  let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
  loop {
    match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
      Ok(Ok(n)) => {
        got.extend_from_slice(&buf[..n]);
        if got.windows(4).any(|w| w == b"\r\n\r\n") && got.ends_with(b"ok") {
          break;
        }
      }
    }
  }
  String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_visitor_basic_auth_gate() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_addr = local_listener.local_addr().unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = local_listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        let _ = s
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          .await;
      });
    }
  });

  let http_port = free_port().await;
  let hash = bcrypt::hash("secret", 4).unwrap();
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      basic_auth_user: Some("guest".into()),
      basic_auth_password_hash: Some(hash),
      ..Default::default()
    },
  );
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "access-token".into(),
    http_port: Some(http_port),
    access: AccessConfig {
      tunnels,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_runtime_metrics(runtime.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "access-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  let plain = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n";
  let mut seen_401 = false;
  for _ in 0..300 {
    let resp = http_exchange(http_port, plain).await;
    if resp.starts_with("HTTP/1.1 401 Unauthorized") && resp.contains("WWW-Authenticate: Basic") {
      seen_401 = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    seen_401,
    "expected 401 + WWW-Authenticate without credentials"
  );

  let wrong = base64::engine::general_purpose::STANDARD.encode("guest:wrong");
  let req = format!(
    "GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Basic {wrong}\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, req.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "resp={resp}");

  let good = base64::engine::general_purpose::STANDARD.encode("guest:secret");
  let req = format!(
    "GET / HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Basic {good}\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, req.as_bytes()).await;
  assert!(
    resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("ok"),
    "resp={resp}"
  );
  assert!(runtime.snapshot().access_denied_total >= 2);
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_visitor_ip_deny_closes_connection_and_counts() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  let echo_listener = TcpListener::bind(local_addr).await.unwrap();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo_listener.accept().await.unwrap();
      tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok(n) = s.read(&mut buf).await {
          if n == 0 || s.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
      });
    }
  });
  let public_port = free_port().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    format!("tcp:{public_port}"),
    TunnelAccessRule {
      deny_cidrs: vec!["127.0.0.1/32".into()],
      ..Default::default()
    },
  );
  let runtime = Arc::new(RuntimeMetrics::new());
  let metrics = Arc::new(MetricsRegistry::new());
  let server_cfg = ServerConfig {
    token: "access-token".into(),
    access: AccessConfig {
      tunnels,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_runtime_metrics(runtime.clone())
      .with_metrics(metrics.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "access-token".into(),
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
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  let mut denied = false;
  for _ in 0..300 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      let mut buf = [0u8; 8];
      let n = s.read(&mut buf).await.unwrap_or(0);
      assert_eq!(n, 0, "denied visitor must not receive tunnel data");
      if runtime.snapshot().access_denied_total >= 1 {
        denied = true;
        break;
      }
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(denied, "visitor IP deny was not enforced");
  let total_flows: u64 = metrics
    .snapshot()
    .tunnels
    .iter()
    .map(|t| t.total_flows)
    .sum();
  assert_eq!(total_flows, 0);
  task.abort();
}

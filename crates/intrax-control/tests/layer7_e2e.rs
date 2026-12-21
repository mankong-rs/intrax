use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, crypto_provider, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use intrax_control::client::Client;
use intrax_control::server::{Server, ServerCore};

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

fn http_service(addr: SocketAddr) -> Arc<Mutex<Vec<String>>> {
  let requests = Arc::new(Mutex::new(Vec::new()));
  let reqs = requests.clone();
  tokio::spawn(async move {
    let listener = TcpListener::bind(addr).await.unwrap();
    loop {
      let (mut s, _) = listener.accept().await.unwrap();
      let reqs = reqs.clone();
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
          let n = s.read(&mut chunk).await.unwrap();
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&chunk[..n]);
          if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        reqs
          .lock()
          .unwrap()
          .push(String::from_utf8_lossy(&buf).into_owned());
        let _ = s
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
          .await;
      });
    }
  });
  requests
}

async fn spawn_tunnel(server_cfg: ServerConfig, client_cfg: ClientConfig) -> ServerCore {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c, d, _addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let dialer = TcpDialer {
    server_addr: _addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };
  let server = Server::new(server_cfg);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c), Box::new(d)));
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  core
}

#[tokio::test]
async fn http_tunnel_routes_by_host() {
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  let backend_requests = http_service(local_addr);
  let http_port = free_port().await;

  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: Some(http_port),
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("a.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  spawn_tunnel(server_cfg, client_cfg).await;

  let mut ok = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      s.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
      let mut got = Vec::new();
      let _ = s.read_to_end(&mut got).await;
      let text = String::from_utf8_lossy(&got);
      let reqs = backend_requests.lock().unwrap();
      if text.starts_with("HTTP/1.1 200 OK")
        && reqs
          .iter()
          .any(|r| r.contains("X-Forwarded-For: 127.0.0.1") && r.contains("Host: a.example.com"))
      {
        ok = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ok, "HTTP host routing + header injection failed");
}

#[tokio::test]
async fn http_unknown_host_returns_404() {
  // Keep the port reserved while the other layer-7 tests start their own listeners.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: None,
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![],
    ..Default::default()
  };
  let core = spawn_tunnel(server_cfg, client_cfg).await;
  tokio::spawn(intrax_control::http::http_router_with_listener(
    listener, core,
  ));

  let mut response = Vec::new();
  tokio::time::timeout(std::time::Duration::from_secs(5), async {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\nConnection: close\r\n\r\n")
      .await
      .unwrap();
    // TCP can split the status line across reads. Bound both response size and wait time.
    s.take(4096).read_to_end(&mut response).await.unwrap();
  })
  .await
  .expect("timed out waiting for the unknown-host response");
  let text = String::from_utf8_lossy(&response);
  assert_eq!(
    text.lines().next(),
    Some("HTTP/1.1 404 Not Found"),
    "response: {text:?}"
  );
}

#[tokio::test]
async fn https_pass_through_tunnel() {
  let certs = generate_test_certs();
  // 本地 TLS echo 服务（用 server 证书，不要求客户端证书）
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  let local_server_cfg = Arc::new(
    rustls::ServerConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(
        vec![certs.server_cert.clone()],
        certs.server_key.clone_key(),
      )
      .unwrap(),
  );
  tokio::spawn({
    let addr = local_addr;
    let cfg = local_server_cfg.clone();
    async move {
      let listener = TcpListener::bind(addr).await.unwrap();
      loop {
        let (sock, _) = listener.accept().await.unwrap();
        let cfg = cfg.clone();
        tokio::spawn(async move {
          let mut tls = TlsAcceptor::from(cfg).accept(sock).await.unwrap();
          let mut buf = [0u8; 4096];
          loop {
            let n = tls.read(&mut buf).await.unwrap();
            if n == 0 {
              break;
            }
            tls.write_all(&buf[..n]).await.unwrap();
          }
        });
      }
    }
  });

  let https_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "t".into(),
    https_port: Some(https_port),
    ..ServerConfig::default()
  };
  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("localhost".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  spawn_tunnel(server_cfg, client_cfg).await;

  // 外部 TLS 客户端：信任 CA，SNI=localhost（与证书 SAN 一致）
  let mut roots = rustls::RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  let ext_cfg = Arc::new(
    rustls::ClientConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots)
      .with_no_client_auth(),
  );

  let mut done = false;
  for _ in 0..200 {
    if let Ok(sock) = TcpStream::connect(("127.0.0.1", https_port)).await {
      let connector = TlsConnector::from(ext_cfg.clone());
      match connector
        .connect(ServerName::try_from("localhost").unwrap(), sock)
        .await
      {
        Ok(mut tls) => {
          tls.write_all(b"tls-passthrough").await.unwrap();
          let mut buf = [0u8; 15];
          tls.read_exact(&mut buf).await.unwrap();
          assert_eq!(&buf, b"tls-passthrough");
          done = true;
          break;
        }
        Err(_) => {
          tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(done, "HTTPS pass-through failed");
}

#[tokio::test]
async fn https_terminate_tunnel() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c, d, _addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let control_cfg = client_tls_config(&certs, ALPN_CONTROL).unwrap();
  let data_cfg = client_tls_config(&certs, ALPN_DATA).unwrap();
  let dialer = TcpDialer {
    server_addr: _addr,
    control_config: control_cfg,
    data_config: data_cfg,
  };

  // 本地明文 HTTP 服务
  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  let backend_requests = http_service(local_addr);

  let https_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "t".into(),
    https_port: Some(https_port),
    ..ServerConfig::default()
  };
  // 服务端持有证书，面向公网访客终止 TLS（不要求客户端证书）
  let visitor_cfg = Arc::new(
    rustls::ServerConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(
        vec![certs.server_cert.clone()],
        certs.server_key.clone_key(),
      )
      .unwrap(),
  );
  let acceptor = tokio_rustls::TlsAcceptor::from(visitor_cfg);
  tokio::spawn(
    Server::new(server_cfg)
      .with_tls_terminator(acceptor)
      .run(Box::new(c), Box::new(d)),
  );

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: 0,
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: local_addr.port(),
      public_port: None,
      domain: Some("localhost".into()),
      tls_terminate: true,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  // 外部 TLS 客户端：信任 CA，SNI=localhost，发送明文 HTTP
  let mut roots = rustls::RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  let ext_cfg = Arc::new(
    rustls::ClientConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots)
      .with_no_client_auth(),
  );

  let mut done = false;
  for _ in 0..200 {
    if let Ok(sock) = TcpStream::connect(("127.0.0.1", https_port)).await {
      let connector = TlsConnector::from(ext_cfg.clone());
      if let Ok(mut tls) = connector
        .connect(ServerName::try_from("localhost").unwrap(), sock)
        .await
      {
        tls
          .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          .await
          .unwrap();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        let text = String::from_utf8_lossy(&got);
        let reqs = backend_requests.lock().unwrap();
        // 终结后注入转发头，明文转发到本地服务
        if text.starts_with("HTTP/1.1 200 OK")
          && reqs.iter().any(|r| {
            r.contains("X-Forwarded-For: 127.0.0.1")
              && r.contains("X-Forwarded-Proto: https")
              && r.contains("Host: localhost")
          })
        {
          done = true;
          break;
        }
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(done, "HTTPS termination + header injection failed");
}

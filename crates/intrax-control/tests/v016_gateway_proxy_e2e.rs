use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use intrax_control::client::Client;
use intrax_control::inspector::{Inspector, InspectorQuery};
use intrax_control::server::Server;
use intrax_control::share::{CreateShareInput, ShareService};
use intrax_core::config::{
  AccessConfig, CookieSecureMode, InspectorConfig, ShareConfig, TunnelAccessRule,
};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::RuntimeMetrics;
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
  let mut buf = [0u8; 4096];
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

struct CapturingBackend {
  addr: SocketAddr,
  requests: Arc<Mutex<Vec<String>>>,
}

async fn spawn_http_backend() -> CapturingBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let requests = Arc::new(Mutex::new(Vec::new()));
  let reqs = requests.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = listener.accept().await else {
        break;
      };
      let reqs = reqs.clone();
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
          let Ok(n) = s.read(&mut chunk).await else {
            return;
          };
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
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          .await;
      });
    }
  });
  CapturingBackend { addr, requests }
}

fn proxy_v2_header(src: Ipv4Addr) -> Vec<u8> {
  let mut out = Vec::with_capacity(28);
  out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
  out.push(0x21);
  out.push(0x11);
  out.extend_from_slice(&12u16.to_be_bytes());
  out.extend_from_slice(&src.octets());
  out.extend_from_slice(&[10, 0, 0, 1]);
  out.extend_from_slice(&12345u16.to_be_bytes());
  out.extend_from_slice(&443u16.to_be_bytes());
  out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxy_sets_forwarded_scheme_request_id_and_inspector() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_http_backend().await;
  let http_port = free_port().await;
  let inspector = Arc::new(Inspector::new(InspectorConfig {
    enabled: true,
    max_events: 20,
    capture_headers: false,
    strip_query: true,
  }));
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      allow_cidrs: vec!["203.0.113.7/32".into()],
      ..Default::default()
    },
  );
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "access-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    access: AccessConfig {
      tunnels,
      trusted_proxies: vec!["127.0.0.1/32".into()],
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_inspector(inspector.clone())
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
      local_port: backend.addr.port(),
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  let request = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Proto: https\r\nX-Request-Id: nginx-req-001\r\nConnection: close\r\n\r\n";
  let mut ready = false;
  for _ in 0..300 {
    let _ = http_exchange(http_port, request).await;
    if !backend.requests.lock().unwrap().is_empty() {
      ready = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ready, "http tunnel did not register in time");
  inspector.clear();
  backend.requests.lock().unwrap().clear();
  let resp = http_exchange(http_port, request).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  assert!(resp.contains("X-Request-Id: nginx-req-001"), "resp={resp}");
  let seen = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(
    seen.contains("X-Forwarded-Proto: https\r\n"),
    "upstream head={seen}"
  );
  assert!(
    seen.contains("X-Forwarded-For: 203.0.113.7\r\n"),
    "upstream head={seen}"
  );
  assert!(
    seen.contains("X-Real-IP: 203.0.113.7\r\n"),
    "upstream head={seen}"
  );
  assert!(
    seen.contains("X-Request-Id: nginx-req-001\r\n"),
    "upstream head={seen}"
  );
  let view = inspector.query(&InspectorQuery {
    limit: 10,
    ..Default::default()
  });
  let event = view.events.last().expect("inspector event");
  assert_eq!(event.scheme, "https");
  assert_eq!(event.request_id, "nginx-req-001");
  assert_eq!(event.client_ip, "203.0.113.7");
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_proxy_headers_are_stripped_and_ignored() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_http_backend().await;
  let http_port = free_port().await;
  let server_cfg = ServerConfig {
    token: "access-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    access: AccessConfig {
      trusted_proxies: vec!["10.0.0.0/8".into()],
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  tokio::spawn(Server::new(server_cfg).run(Box::new(c_acc), Box::new(d_acc)));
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
      local_port: backend.addr.port(),
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  let request = b"GET / HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Proto: https\r\nX-Request-Id: spoofed-id\r\nConnection: close\r\n\r\n";
  let mut ready = false;
  for _ in 0..300 {
    let _ = http_exchange(http_port, request).await;
    if !backend.requests.lock().unwrap().is_empty() {
      ready = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ready, "http tunnel did not register in time");
  backend.requests.lock().unwrap().clear();
  let resp = http_exchange(http_port, request).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  assert!(
    !resp.contains("X-Request-Id"),
    "untrusted request id must not be echoed: {resp}"
  );
  let seen = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(
    seen.contains("X-Forwarded-Proto: http\r\n"),
    "upstream head={seen}"
  );
  assert!(
    seen.contains("X-Forwarded-For: 127.0.0.1\r\n"),
    "upstream head={seen}"
  );
  assert!(
    !seen.contains("spoofed-id") && !seen.contains("203.0.113.7"),
    "untrusted headers leaked upstream: {seen}"
  );
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_proxy_protocol_v2_sets_visitor_ip_and_rejects_invalid() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let backend_addr = backend.local_addr().unwrap();
  let accepted = Arc::new(AtomicU64::new(0));
  let accepted_task = accepted.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = backend.accept().await else {
        break;
      };
      let accepted = accepted_task.clone();
      tokio::spawn(async move {
        accepted.fetch_add(1, Ordering::Relaxed);
        let mut buf = [0u8; 1024];
        while let Ok(n) = s.read(&mut buf).await {
          if n == 0 {
            break;
          }
          if s.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
      });
    }
  });
  let public_port = free_port().await;
  let direct_port = free_port().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    format!("tcp:{public_port}"),
    TunnelAccessRule {
      allow_cidrs: vec!["203.0.113.9/32".into()],
      ..Default::default()
    },
  );
  // 全局 proxy_protocol=true 时，可按隧道关闭（直接暴露的 TCP 隧道）。
  tunnels.insert(
    format!("tcp:{direct_port}"),
    TunnelAccessRule {
      allow_cidrs: vec!["127.0.0.1/32".into()],
      proxy_protocol: Some(false),
      ..Default::default()
    },
  );
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "access-token".into(),
    tunnel_bind: Some("127.0.0.1".into()),
    access: AccessConfig {
      tunnels,
      trusted_proxies: vec!["127.0.0.1/32".into()],
      proxy_protocol: true,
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
    tunnels: vec![
      TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port: backend_addr.port(),
        public_port: Some(public_port),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      },
      TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port: backend_addr.port(),
        public_port: Some(direct_port),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      },
    ],
    ..Default::default()
  };
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));

  let valid_src: Ipv4Addr = [203, 0, 113, 9].into();
  let mut header = proxy_v2_header(valid_src);
  header.extend_from_slice(b"ping");
  let mut got = Vec::new();
  let mut connected = false;
  for _ in 0..300 {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await else {
      tokio::time::sleep(Duration::from_millis(20)).await;
      continue;
    };
    if s.write_all(&header).await.is_err() {
      continue;
    }
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(1), s.read(&mut buf))
      .await
      .ok()
      .and_then(|r| r.ok())
      .unwrap_or(0);
    if n == 4 && &buf[..4] == b"ping" {
      got.extend_from_slice(&buf[..n]);
      connected = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    connected,
    "proxy protocol tunnel did not register/echo in time"
  );
  assert_eq!(got, b"ping");

  // 同一隧道也接受 nginx `proxy_protocol on` 默认发送的 PROXY v1 文本头。
  let mut v1 = TcpStream::connect(("127.0.0.1", public_port))
    .await
    .unwrap();
  let v1_payload = b"PROXY TCP4 203.0.113.9 10.0.0.1 12345 443\r\nv1".to_vec();
  v1.write_all(&v1_payload).await.unwrap();
  let mut v1_buf = [0u8; 8];
  let n = tokio::time::timeout(Duration::from_secs(2), v1.read(&mut v1_buf))
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or(0);
  assert_eq!(&v1_buf[..n], b"v1");
  assert_eq!(accepted.load(Ordering::Relaxed), 2);

  // 全局开启 proxy_protocol 时，per-tunnel proxy_protocol=false 的隧道允许直连。
  let mut direct_ok = false;
  for _ in 0..300 {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", direct_port)).await else {
      tokio::time::sleep(Duration::from_millis(20)).await;
      continue;
    };
    if s.write_all(b"direct").await.is_err() {
      continue;
    }
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(1), s.read(&mut buf))
      .await
      .ok()
      .and_then(|r| r.ok())
      .unwrap_or(0);
    if n == 6 && &buf[..n] == b"direct" {
      direct_ok = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    direct_ok,
    "proxy protocol override=false tunnel did not allow direct connection"
  );
  assert_eq!(accepted.load(Ordering::Relaxed), 3);

  // 非法的 PROXY v2 头：应关闭连接且不触达后端。
  let mut bad = TcpStream::connect(("127.0.0.1", public_port))
    .await
    .unwrap();
  let bad_header = b"NOT-A-PROXY-V2\x00\x00\x00\x00\x00\x00\x00\x00";
  let _ = bad.write_all(bad_header).await;
  let mut buf = [0u8; 8];
  let n = tokio::time::timeout(Duration::from_secs(2), bad.read(&mut buf))
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or(0);
  assert_eq!(n, 0, "invalid proxy protocol header must close connection");

  // 合法 PROXY 头但源 IP 被访问策略拒绝：同样不可达后端。
  let mut denied = TcpStream::connect(("127.0.0.1", public_port))
    .await
    .unwrap();
  let mut denied_payload = proxy_v2_header(Ipv4Addr::new(198, 51, 100, 20));
  denied_payload.extend_from_slice(b"denied");
  let _ = denied.write_all(&denied_payload).await;
  let n = tokio::time::timeout(Duration::from_secs(2), denied.read(&mut buf))
    .await
    .ok()
    .and_then(|r| r.ok())
    .unwrap_or(0);
  assert_eq!(n, 0, "disallowed proxy source IP must be denied");
  tokio::time::sleep(Duration::from_millis(100)).await;
  assert_eq!(
    accepted.load(Ordering::Relaxed),
    3,
    "rejected connections must not reach backend"
  );
  let prom = runtime.render_prometheus();
  assert!(
    prom.contains(&format!(
      "intrax_access_denied_total{{tunnel=\"tcp:{public_port}\",reason=\"proxy_protocol\"}} 1"
    )),
    "metrics={prom}"
  );
  assert!(
    prom.contains(&format!(
      "intrax_access_denied_total{{tunnel=\"tcp:{public_port}\",reason=\"ip\"}} 1"
    )),
    "metrics={prom}"
  );
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxy_https_scheme_marks_share_cookie_secure() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_http_backend().await;
  let http_port = free_port().await;
  let dir = std::env::temp_dir().join(format!(
    "intrax-v016-share-{}-{}",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  let registry = dir.join("shares.json");
  let share_cfg = ShareConfig {
    enabled: true,
    registry_file: registry.to_string_lossy().into_owned(),
    cookie_secure: CookieSecureMode::Auto,
    ..ShareConfig::default()
  };
  let service = Arc::new(ShareService::open(share_cfg.clone()).unwrap());
  let created = service
    .create(
      CreateShareInput {
        tunnel: "http:app.example.com".into(),
        label: Some("proxy".into()),
        path_prefix: None,
        ttl_secs: 600,
        max_uses: Some(1),
        created_by: "admin".into(),
      },
      intrax_control::state::now_unix(),
    )
    .unwrap();
  let token = created.url.rsplit('/').next().unwrap().to_string();
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      require_share: true,
      ..Default::default()
    },
  );
  let server_cfg = ServerConfig {
    token: "share-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    access: AccessConfig {
      tunnels,
      trusted_proxies: vec!["127.0.0.1/32".into()],
      ..Default::default()
    },
    share: share_cfg,
    ..ServerConfig::default()
  };
  let server = Server::new(server_cfg).with_share_service(service.clone());
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "share-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: backend.addr.port(),
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  let mut ready = false;
  for _ in 0..300 {
    if core
      .route_for_host("http", "app.example.com")
      .await
      .is_some()
    {
      ready = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ready, "http tunnel did not register in time");

  let redeem = format!(
    "GET /.well-known/intrax/share/{token} HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, redeem.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 302 Found"), "resp={resp}");
  let cookie_line = resp
    .lines()
    .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
    .expect("Set-Cookie");
  assert!(
    cookie_line.contains("Secure"),
    "trusted X-Forwarded-Proto=https must mark cookie Secure: {cookie_line}"
  );
  task.abort();
  let _ = std::fs::remove_dir_all(&dir);
}

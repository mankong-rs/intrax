use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use intrax_control::client::Client;
use intrax_control::config_file::parse_server_toml;
use intrax_control::inspector::InspectorQuery;
use intrax_control::server::Server;
use intrax_control::share::{CreateShareInput, ShareService};
use intrax_core::config::{AccessConfig, InspectorConfig, ShareConfig, TunnelAccessRule};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, crypto_provider, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::RuntimeMetrics;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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
  let mut expected_body: Option<usize> = None;
  loop {
    match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
      Ok(Ok(n)) => {
        got.extend_from_slice(&buf[..n]);
        if expected_body.is_none()
          && let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n")
        {
          let head = String::from_utf8_lossy(&got[..pos]);
          let cl = head
            .lines()
            .find_map(|l| {
              let (k, v) = l.split_once(':')?;
              if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
              } else {
                None
              }
            })
            .unwrap_or(0);
          expected_body = Some(pos + 4 + cl);
        }
        if let Some(total) = expected_body
          && got.len() >= total
        {
          got.truncate(total);
          break;
        }
      }
    }
  }
  String::from_utf8_lossy(&got).into_owned()
}

struct Backend {
  addr: std::net::SocketAddr,
  requests: Arc<Mutex<Vec<String>>>,
  task: tokio::task::JoinHandle<()>,
}

async fn spawn_backend() -> Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let requests = Arc::new(Mutex::new(Vec::new()));
  let reqs = requests.clone();
  let task = tokio::spawn(async move {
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
          .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
          )
          .await;
      });
    }
  });
  Backend {
    addr,
    requests,
    task,
  }
}

fn client_config(token: &str, local_port: u16) -> ClientConfig {
  ClientConfig {
    token: token.into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port,
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  }
}

async fn wait_route(core: &intrax_control::server::ServerCore, host: &str) {
  for _ in 0..300 {
    if core.route_for(host).await.is_some() {
      return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!("tunnel route {host} was not registered");
}

fn header_line(resp: &str, name: &str) -> Option<String> {
  for line in resp.split("\r\n").skip(1) {
    if line.is_empty() {
      break;
    }
    let (k, v) = line.split_once(':')?;
    if k.trim().eq_ignore_ascii_case(name) {
      return Some(v.trim().to_string());
    }
  }
  None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_access_v2_and_inspector_capture() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_backend().await;
  let http_port = free_port().await;

  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      allow_methods: vec!["GET".into(), "POST".into()],
      rate_limit_rps: 1,
      rate_limit_burst: 2,
      ..Default::default()
    },
  );
  let server_cfg = ServerConfig {
    token: "v09-token".into(),
    http_port: Some(http_port),
    access: AccessConfig {
      tunnels,
      ..Default::default()
    },
    inspector: InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: true,
    },
    ..ServerConfig::default()
  };
  let runtime = Arc::new(RuntimeMetrics::new());
  let server = Server::new(server_cfg).with_runtime_metrics(runtime.clone());
  let core = server.core_handle();
  let inspector = server.inspector_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_task = tokio::spawn(
    Client::new(client_config("v09-token", backend.addr.port())).run(Box::new(dialer)),
  );
  wait_route(&core, "app.example.com").await;

  let first = b"GET /items?q=secret HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: tester\r\nAuthorization: Bearer very-secret\r\nConnection: keep-alive\r\nX-Request-Id: spoofed\r\n\r\n";
  let resp = http_exchange(http_port, first).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  assert!(resp.ends_with("ok"), "resp={resp}");
  let rid = header_line(&resp, "x-request-id").expect("response must include X-Request-Id");
  assert_ne!(rid, "spoofed");
  assert_eq!(rid.len(), 16);
  let backend_req = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(backend_req.contains(&format!("X-Request-Id: {rid}\r\n")));
  assert!(backend_req.contains("Connection: close\r\n"));
  assert!(!backend_req.contains("keep-alive"));
  assert!(!backend_req.contains("spoofed"));

  let resp = http_exchange(
    http_port,
    b"DELETE /items HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(
    resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
    "resp={resp}"
  );
  assert!(resp.contains("Allow: GET, POST\r\n"), "resp={resp}");

  let resp = http_exchange(
    http_port,
    b"GET /second HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  let resp = http_exchange(
    http_port,
    b"GET /third HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(
    resp.starts_with("HTTP/1.1 429 Too Many Requests"),
    "resp={resp}"
  );
  assert!(resp.contains("Retry-After: 1\r\n"), "resp={resp}");

  let view = inspector.query(&InspectorQuery {
    limit: 50,
    ..Default::default()
  });
  assert!(view.enabled);
  let allowed = view
    .events
    .iter()
    .find(|e| e.status == Some(200) && e.path == "/items")
    .expect("allowed event");
  assert_eq!(allowed.method, "GET");
  assert_eq!(allowed.path, "/items");
  assert!(allowed.query_stripped);
  assert_eq!(allowed.request_id, rid);
  assert_eq!(allowed.decision, "allow");
  assert!(allowed.latency_ms.is_some());
  assert!(allowed.response_bytes >= 2);
  assert_eq!(allowed.user_agent.as_deref(), Some("tester"));
  let req_headers = allowed.request_headers.as_ref().unwrap();
  assert_eq!(
    req_headers.get("authorization").map(String::as_str),
    Some("[REDACTED]")
  );
  assert_eq!(
    req_headers.get("user-agent").map(String::as_str),
    Some("tester")
  );
  let resp_headers = allowed.response_headers.as_ref().unwrap();
  assert_eq!(
    resp_headers.get("content-type").map(String::as_str),
    Some("text/plain")
  );
  assert!(
    view
      .events
      .iter()
      .any(|e| e.decision == "deny_method" && e.status == Some(405))
  );
  assert!(
    view
      .events
      .iter()
      .any(|e| e.decision == "deny_rate_limit" && e.status == Some(429))
  );

  client_task.abort();
  backend.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_link_redemption_session_and_revoke_e2e() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_backend().await;
  let http_port = free_port().await;
  let dir = std::env::temp_dir().join(format!(
    "intrax-v09-share-e2e-{}-{}",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos()
  ));
  let registry = dir.join("shares.json");
  let share_cfg = ShareConfig {
    enabled: true,
    registry_file: registry.to_string_lossy().into_owned(),
    max_ttl_secs: 3600,
    session_ttl_secs: 300,
    max_sessions: 100,
    cookie_secure: intrax_core::config::CookieSecureMode::Auto,
    ..ShareConfig::default()
  };
  let service = Arc::new(ShareService::open(share_cfg.clone()).unwrap());
  let created = service
    .create(
      CreateShareInput {
        tunnel: "http:app.example.com".into(),
        label: Some("e2e".into()),
        path_prefix: Some("/hello".into()),
        ttl_secs: 600,
        max_uses: Some(1),
        created_by: "admin".into(),
      },
      intrax_control::state::now_unix(),
    )
    .unwrap();
  let token = created.url.rsplit('/').next().unwrap().to_string();
  let share_id = created.share.id.clone();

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
    access: AccessConfig {
      tunnels,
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
  let client_task = tokio::spawn(
    Client::new(client_config("share-token", backend.addr.port())).run(Box::new(dialer)),
  );
  wait_route(&core, "app.example.com").await;

  let resp = http_exchange(
    http_port,
    b"GET / HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "resp={resp}");

  let redeem_req = format!(
    "GET /.well-known/intrax/share/{token}?next=%2Fhello%3Fx%3D1 HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, redeem_req.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 302 Found"), "resp={resp}");
  assert!(resp.contains("Location: /hello?x=1\r\n"), "resp={resp}");
  let set_cookie = header_line(&resp, "set-cookie").expect("Set-Cookie");
  assert!(set_cookie.contains("HttpOnly"), "cookie={set_cookie}");
  assert!(set_cookie.contains("SameSite=Lax"), "cookie={set_cookie}");
  assert!(
    !set_cookie.contains("Secure"),
    "http tunnel cookie={set_cookie}"
  );
  let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

  let authed = format!(
    "GET /hello HTTP/1.1\r\nHost: app.example.com\r\nCookie: {cookie_pair}\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, authed.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  let outside = format!(
    "GET /other HTTP/1.1\r\nHost: app.example.com\r\nCookie: {cookie_pair}\r\nConnection: close\r\n\r\n"
  );
  let resp = http_exchange(http_port, outside.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "resp={resp}");

  // 达到 max_uses=1 后再次兑换返回 410；会话仍有效直到撤销/过期
  let resp = http_exchange(http_port, redeem_req.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 410 Gone"), "resp={resp}");
  let resp = http_exchange(http_port, authed.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");

  service
    .revoke(&share_id, "admin", intrax_control::state::now_unix())
    .unwrap();
  let resp = http_exchange(http_port, authed.as_bytes()).await;
  assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "resp={resp}");

  client_task.abort();
  backend.task.abort();
  let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_termination_method_policy_and_inspector_capture() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_backend().await;
  let https_port = free_port().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "https:localhost".to_string(),
    TunnelAccessRule {
      allow_methods: vec!["GET".into()],
      ..Default::default()
    },
  );
  let server_cfg = ServerConfig {
    token: "https-v09".into(),
    https_port: Some(https_port),
    access: AccessConfig {
      tunnels,
      ..Default::default()
    },
    inspector: InspectorConfig {
      enabled: true,
      max_events: 20,
      capture_headers: false,
      strip_query: true,
    },
    ..ServerConfig::default()
  };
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
  let acceptor = TlsAcceptor::from(visitor_cfg);
  let server = Server::new(server_cfg).with_tls_terminator(acceptor);
  let core = server.core_handle();
  let inspector = server.inspector_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "https-v09".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: backend.addr.port(),
      public_port: None,
      domain: Some("localhost".into()),
      tls_terminate: true,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let client_task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  wait_route(&core, "localhost").await;

  let mut roots = rustls::RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  let ext_cfg = Arc::new(
    rustls::ClientConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots)
      .with_no_client_auth(),
  );
  let connector = TlsConnector::from(ext_cfg);
  async fn tls_exchange(connector: &TlsConnector, port: u16, req: &[u8]) -> String {
    let sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = connector
      .connect(ServerName::try_from("localhost").unwrap(), sock)
      .await
      .unwrap();
    tls.write_all(req).await.unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
      match tls.read(&mut buf).await {
        Ok(0) | Err(_) => break,
        Ok(n) => got.extend_from_slice(&buf[..n]),
      }
    }
    String::from_utf8_lossy(&got).into_owned()
  }
  let resp = tls_exchange(
    &connector,
    https_port,
    b"POST /denied HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(
    resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
    "resp={resp}"
  );
  let resp = tls_exchange(
    &connector,
    https_port,
    b"GET /ok?token=secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
  )
  .await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  assert!(resp.contains("X-Request-Id: "), "resp={resp}");
  assert!(resp.ends_with("ok"), "resp={resp}");

  let view = inspector.query(&InspectorQuery {
    limit: 20,
    ..Default::default()
  });
  assert!(view.events.iter().any(|e| {
    e.scheme == "https"
      && e.tunnel == "https:localhost"
      && e.status == Some(405)
      && e.decision == "deny_method"
      && e.path == "/denied"
  }));
  assert!(view.events.iter().any(|e| {
    e.scheme == "https"
      && e.status == Some(200)
      && e.decision == "allow"
      && e.path == "/ok"
      && e.query_stripped
  }));

  client_task.abort();
  backend.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxy_uses_forwarded_for_for_acl_and_inspector() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let backend = spawn_backend().await;
  let http_port = free_port().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      deny_cidrs: vec!["203.0.113.9/32".into()],
      ..Default::default()
    },
  );
  let server_cfg = ServerConfig {
    token: "proxy-token".into(),
    http_port: Some(http_port),
    access: AccessConfig {
      tunnels,
      trusted_proxies: vec!["127.0.0.1/32".into()],
      ..AccessConfig::default()
    },
    inspector: InspectorConfig {
      enabled: true,
      max_events: 20,
      capture_headers: false,
      strip_query: true,
    },
    ..ServerConfig::default()
  };
  let server = Server::new(server_cfg);
  let core = server.core_handle();
  let inspector = server.inspector_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_task = tokio::spawn(
    Client::new(client_config("proxy-token", backend.addr.port())).run(Box::new(dialer)),
  );
  wait_route(&core, "app.example.com").await;

  let denied = b"GET /blocked HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.9\r\nConnection: close\r\n\r\n";
  let resp = http_exchange(http_port, denied).await;
  assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp={resp}");

  let allowed = b"GET /proxied HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n";
  let resp = http_exchange(http_port, allowed).await;
  assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
  let backend_req = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(
    backend_req.contains("X-Forwarded-For: 198.51.100.7\r\n"),
    "req={backend_req}"
  );
  assert!(
    backend_req.contains("X-Real-IP: 198.51.100.7\r\n"),
    "req={backend_req}"
  );

  let view = inspector.query(&InspectorQuery {
    limit: 20,
    ..Default::default()
  });
  assert!(view.events.iter().any(|e| {
    e.decision == "deny_ip"
      && e.status == Some(403)
      && e.client_ip == "203.0.113.9"
      && e.path == "/blocked"
  }));
  assert!(view.events.iter().any(|e| {
    e.decision == "allow"
      && e.status == Some(200)
      && e.client_ip == "198.51.100.7"
      && e.path == "/proxied"
  }));

  client_task.abort();
  backend.task.abort();
}

#[test]
fn config_validation_requires_http_termination_for_http_policy() {
  let toml = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "c"
tls_key_path = "k"
ca_cert_path = "ca"
token = "t"
http_port = 8080
[access.tunnels."http:app.example.com"]
allow_methods = ["GET"]
rate_limit_rps = 5
"#;
  let (cfg, _) = parse_server_toml(toml).unwrap();
  assert_eq!(
    cfg.access.tunnels["http:app.example.com"].allow_methods,
    vec!["GET"]
  );
}

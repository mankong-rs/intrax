use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_control::services::{ManagedService, ServiceCatalog};
use intrax_core::config::AccessConfig;
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct TempDir {
  path: std::path::PathBuf,
}

impl TempDir {
  fn new() -> Self {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
      "intrax-v017-services-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    Self { path }
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.path);
  }
}

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

async fn http_exchange(port: u16, host: &str) -> String {
  let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)).await else {
    return String::new();
  };
  let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
  if s.write_all(req.as_bytes()).await.is_err() {
    return String::new();
  }
  let mut got = Vec::new();
  let mut buf = [0u8; 2048];
  let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
  loop {
    match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
      Ok(Ok(n)) => {
        got.extend_from_slice(&buf[..n]);
        if got.windows(4).any(|w| w == b"\r\n\r\n") {
          break;
        }
      }
    }
  }
  String::from_utf8_lossy(&got).into_owned()
}

struct Backend {
  addr: SocketAddr,
  requests: Arc<AtomicU64>,
  status: Arc<AtomicU64>,
}

async fn spawn_backend() -> Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let requests = Arc::new(AtomicU64::new(0));
  let counter = requests.clone();
  let status = Arc::new(AtomicU64::new(200));
  let response_status = status.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut s, _)) = listener.accept().await else {
        break;
      };
      let counter = counter.clone();
      let response_status = response_status.clone();
      tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut head = Vec::new();
        loop {
          let Ok(n) = s.read(&mut buf).await else {
            return;
          };
          if n == 0 {
            return;
          }
          head.extend_from_slice(&buf[..n]);
          if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        counter.fetch_add(1, Ordering::Relaxed);
        let _ = s
          .write_all(
            format!(
              "HTTP/1.1 {} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
              response_status.load(Ordering::Relaxed)
            )
            .as_bytes(),
          )
          .await;
      });
    }
  });
  Backend {
    addr,
    requests,
    status,
  }
}

fn service(id: &str, client_id: &str, domain: &str, port: u16) -> ManagedService {
  ManagedService {
    publication: None,
    health: Some(intrax_control::service_health::ServiceHealthConfig {
      path: Some("/health".into()),
      interval_secs: 0,
      timeout_secs: 3,
    }),
    id: id.into(),
    name: id.into(),
    client_id: client_id.into(),
    tunnel_type: "http".into(),
    local_host: "127.0.0.1".into(),
    local_port: port,
    public_port: None,
    domain: Some(domain.into()),
    tls_terminate: false,
    group: None,
    allow_cidrs: Vec::new(),
    deny_cidrs: Vec::new(),
    upstream_scheme: "http".into(),
    upstream_sni: None,
    upstream_ca_cert_path: None,
    proxy_protocol: None,
    data_transport: "auto".into(),
    traffic_class: "standard".into(),
    upstream_pool: "off".into(),
  }
}

async fn wait_until<F, Fut>(label: &str, mut check: F)
where
  F: FnMut() -> Fut,
  Fut: std::future::Future<Output = bool>,
{
  for _ in 0..300 {
    if check().await {
      return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for {label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn managed_http_service_lifecycle_push_acl_delete_and_reconnect() {
  let tmp = TempDir::new();
  let catalog =
    Arc::new(ServiceCatalog::open(tmp.path.join("services.json"), tmp.path.join("certs")).unwrap());
  let cfg = ClientConfig {
    client_id: Some("gw".into()),
    token: "access-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    ..Default::default()
  };
  let backend1 = spawn_backend().await;
  let backend2 = spawn_backend().await;
  let (_, rev) = catalog
    .create(
      service(
        "web",
        "gw",
        "managed.apps.example.com",
        backend1.addr.port(),
      ),
      &Default::default(),
    )
    .unwrap();
  assert_eq!(rev, 1);

  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let http_port = free_port().await;
  let server = Server::new(ServerConfig {
    token: "access-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    access: AccessConfig::default(),
    ..ServerConfig::default()
  })
  .with_services(catalog.clone());
  let core = server.core_handle();
  let server_task = tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let spawn_client = || {
    let dialer = TcpDialer {
      server_addr: ctrl_addr,
      control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
      data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
    };
    tokio::spawn(Client::new(cfg.clone()).run(Box::new(dialer)))
  };
  let client_task = spawn_client();

  let mut ready = false;
  for _ in 0..300 {
    let resp = http_exchange(http_port, "managed.apps.example.com").await;
    if resp.starts_with("HTTP/1.1 200 OK") && backend1.requests.load(Ordering::Relaxed) > 0 {
      ready = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ready, "remote service did not become reachable");
  wait_until("initial result", || async {
    catalog
      .last_result("gw")
      .is_some_and(|r| r.revision == 1 && r.applied.iter().any(|id| id == "web"))
  })
  .await;
  assert!(
    catalog
      .access_rule_for_key("http:managed.apps.example.com")
      .is_some(),
    "service access rule should be merged into server core"
  );

  backend1.status.store(503, Ordering::Relaxed);
  let health = core.check_service_health("web").await.unwrap();
  assert_eq!(health.state, "unhealthy");
  assert_eq!(health.http_status, Some(503));
  assert_eq!(health.reason, Some("http_status"));
  assert_eq!(
    core.check_service_health("web").await.unwrap_err(),
    "rate_limited"
  );
  backend1.status.store(200, Ordering::Relaxed);

  // Update: switch backend and restrict source; pushed remote config should recreate/update the tunnel.
  let mut updated = catalog.get("web").unwrap();
  updated.local_port = backend2.addr.port();
  updated.allow_cidrs = vec!["203.0.113.0/24".into()];
  let (_, rev) = catalog.update("web", updated, &Default::default()).unwrap();
  assert_eq!(rev, 2);
  core.push_service_config("gw").await;
  let mut denied = false;
  for _ in 0..200 {
    let resp = http_exchange(http_port, "managed.apps.example.com").await;
    if resp.starts_with("HTTP/1.1 403") {
      denied = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(denied, "ACL from managed service was not enforced");
  assert_eq!(backend2.requests.load(Ordering::Relaxed), 0);

  wait_until("updated health result", || async {
    catalog.last_result("gw").is_some_and(|r| r.revision == 2)
  })
  .await;
  let health = core.check_service_health("web").await.unwrap();
  assert_eq!(health.state, "healthy");
  assert_eq!(health.http_status, Some(200));

  let mut updated = catalog.get("web").unwrap();
  updated.allow_cidrs = vec!["127.0.0.1/32".into()];
  let (_, rev) = catalog.update("web", updated, &Default::default()).unwrap();
  assert_eq!(rev, 3);
  core.push_service_config("gw").await;
  let mut switched = false;
  for _ in 0..300 {
    let resp = http_exchange(http_port, "managed.apps.example.com").await;
    if resp.starts_with("HTTP/1.1 200 OK") && backend2.requests.load(Ordering::Relaxed) > 0 {
      switched = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    switched,
    "updated remote service did not switch to backend2"
  );
  wait_until("updated result", || async {
    catalog
      .last_result("gw")
      .is_some_and(|r| r.revision == 3 && r.applied.iter().any(|id| id == "web"))
  })
  .await;

  // Delete: removed from client, server route disappears.
  catalog.delete("web").unwrap();
  core.push_service_config("gw").await;
  wait_until("remote route removed", || async {
    let resp = http_exchange(http_port, "managed.apps.example.com").await;
    !resp.starts_with("HTTP/1.1 200 OK")
  })
  .await;
  wait_until("deleted result", || async {
    catalog
      .last_result("gw")
      .is_some_and(|r| r.revision == 4 && r.applied.is_empty())
  })
  .await;

  client_task.abort();
  let _ = client_task.await;

  // Reconnect: service created while client offline is delivered on handshake.
  let (_, rev) = catalog
    .create(
      service(
        "reconnected",
        "gw",
        "re.apps.example.com",
        backend2.addr.port(),
      ),
      &Default::default(),
    )
    .unwrap();
  assert_eq!(rev, 5);
  let before = backend2.requests.load(Ordering::Relaxed);
  let client_task2 = spawn_client();
  let mut reconnected = false;
  for _ in 0..300 {
    let resp = http_exchange(http_port, "re.apps.example.com").await;
    if resp.starts_with("HTTP/1.1 200 OK") && backend2.requests.load(Ordering::Relaxed) > before {
      reconnected = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(reconnected, "remote service not applied after reconnect");
  wait_until("reconnect result", || async {
    catalog
      .last_result("gw")
      .is_some_and(|r| r.revision == 5 && r.applied.iter().any(|id| id == "reconnected"))
  })
  .await;

  client_task2.abort();
  let _ = client_task2.await;
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_rejects_remote_service_conflicting_with_local_tunnel() {
  let tmp = TempDir::new();
  let catalog =
    Arc::new(ServiceCatalog::open(tmp.path.join("services.json"), tmp.path.join("certs")).unwrap());
  let backend_remote = spawn_backend().await;
  let backend_local = spawn_backend().await;
  catalog
    .create(
      service(
        "conflict",
        "gw",
        "conflict.apps.example.com",
        backend_remote.addr.port(),
      ),
      &Default::default(),
    )
    .unwrap();

  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let http_port = free_port().await;
  let server = Server::new(ServerConfig {
    token: "access-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    ..ServerConfig::default()
  })
  .with_services(catalog.clone());
  let server_task = tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let cfg = ClientConfig {
    client_id: Some("gw".into()),
    token: "access-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: backend_local.addr.port(),
      public_port: None,
      domain: Some("conflict.apps.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    }],
    ..Default::default()
  };
  let client_task = tokio::spawn(Client::new(cfg).run(Box::new(dialer)));

  wait_until("conflict rejection result", || async {
    catalog.last_result("gw").is_some_and(|r| {
      r.revision == 1
        && r
          .rejected
          .iter()
          .any(|x| x.service_id == "conflict" && x.reason.contains("conflicts with local tunnel"))
    })
  })
  .await;
  wait_until("local tunnel still works", || async {
    let resp = http_exchange(http_port, "conflict.apps.example.com").await;
    resp.starts_with("HTTP/1.1 200 OK") && backend_local.requests.load(Ordering::Relaxed) > 0
  })
  .await;
  assert_eq!(backend_remote.requests.load(Ordering::Relaxed), 0);

  client_task.abort();
  let _ = client_task.await;
  server_task.abort();
  let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_publication_checks_a_real_remote_route_and_discards_deleted_state() {
  use base64::Engine;
  use intrax_control::service_publication::ServicePublication;
  use intrax_core::publication::{ExternalPublicationZone, ServicePublicationConfig};
  let tmp = TempDir::new();
  let certs = generate_test_certs();
  let ca = tmp.path.join("public-ca.crt");
  std::fs::write(
    &ca,
    format!(
      "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
      base64::engine::general_purpose::STANDARD.encode(certs.ca_der.as_ref())
    ),
  )
  .unwrap();
  let (c_acc, d_acc, control) = TcpAcceptor::bind(
    "127.0.0.1:0".parse().unwrap(),
    server_tls_config(&certs).unwrap(),
  )
  .await
  .unwrap();
  let http_port = free_port().await;
  let edge = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let edge_port = edge.local_addr().unwrap().port();
  let public_tls = rustls::ServerConfig::builder_with_provider(intrax_io::cert::crypto_provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )
    .unwrap();
  let edge_task = tokio::spawn(async move {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(public_tls));
    loop {
      let Ok((stream, _)) = edge.accept().await else {
        break;
      };
      let acceptor = acceptor.clone();
      tokio::spawn(async move {
        let Ok(mut io) = acceptor.accept(stream).await else {
          return;
        };
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
          let Ok(n) = io.read(&mut buf).await else {
            return;
          };
          if n == 0 {
            return;
          }
          head.extend_from_slice(&buf[..n]);
        }
        let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", http_port)).await else {
          return;
        };
        if upstream.write_all(&head).await.is_err() {
          return;
        }
        let mut response = Vec::new();
        while !response.windows(4).any(|w| w == b"\r\n\r\n") {
          let Ok(n) = upstream.read(&mut buf).await else {
            return;
          };
          if n == 0 {
            return;
          }
          response.extend_from_slice(&buf[..n]);
        }
        let _ = io.write_all(&response).await;
        let _ = io.shutdown().await;
      });
    }
  });
  let publication = ServicePublicationConfig {
    enabled: true,
    check_interval_secs: 60,
    external_zones: vec![ExternalPublicationZone {
      domain: "localhost".into(),
      addresses: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
      include_apex: true,
      https_port: edge_port,
      ca_cert_path: Some(ca.to_string_lossy().into_owned()),
    }],
    ..Default::default()
  };
  let catalog =
    Arc::new(ServiceCatalog::open(tmp.path.join("services.json"), tmp.path.join("certs")).unwrap());
  let server = Server::new(ServerConfig {
    token: "test-token".into(),
    http_port: Some(http_port),
    http_bind: Some("127.0.0.1".into()),
    service_publication: publication,
    ..Default::default()
  })
  .with_services(catalog.clone());
  let core = server.core_handle();
  let server_task = tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let backend = spawn_backend().await;
  let mut svc = service("public-web", "gw", "localhost", backend.addr.port());
  svc.health = None;
  svc.publication = Some(ServicePublication::External {
    zone: "localhost".into(),
  });
  catalog.create(svc, &Default::default()).unwrap();
  let dialer = TcpDialer {
    server_addr: control,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_task = tokio::spawn(
    Client::new(ClientConfig {
      client_id: Some("gw".into()),
      token: "test-token".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      ..Default::default()
    })
    .run(Box::new(dialer)),
  );
  wait_until("publication ready", || async {
    core.service_publication_view("public-web").await.state == "ready"
  })
  .await;
  let view = core.service_publication_view("public-web").await;
  assert_eq!(view.http_status, Some(200));
  assert_eq!(view.tls_state, "valid");
  assert!(view.certificate_not_after.is_some());
  assert!(tmp.path.join("service-publication.json").is_file());
  backend.status.store(503, Ordering::Relaxed);
  let mut updated = catalog.get("public-web").unwrap();
  updated.name = "new observation generation".into();
  catalog
    .update("public-web", updated, &Default::default())
    .unwrap();
  core.push_all_service_configs().await;
  wait_until("public HTTP failure", || async {
    core
      .service_publication_view("public-web")
      .await
      .http_status
      == Some(503)
  })
  .await;
  let view = core.service_publication_view("public-web").await;
  assert_eq!(view.state, "degraded");
  assert_eq!(view.reason.as_deref(), Some("http_status"));
  assert_eq!(view.tls_state, "valid");
  let exported = catalog.export_json().unwrap();
  assert!(exported.contains("publication"));
  assert!(!exported.contains("checked_at"));
  catalog.delete("public-web").unwrap();
  core.push_all_service_configs().await;
  assert_eq!(
    core.service_publication_view("public-web").await.state,
    "disabled"
  );
  client_task.abort();
  server_task.abort();
  edge_task.abort();
}

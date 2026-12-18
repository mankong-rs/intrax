use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use intrax_control::audit::AuditLog;
use intrax_control::client::Client;
use intrax_control::client_auth::{self, TunnelAclRule};
use intrax_control::server::Server;
use intrax_control::state::ClientState;
use intrax_core::config::{AuthConfig, AuthMode};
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

fn temp_path(tag: &str) -> std::path::PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "intrax-registry-{tag}-{}-{}",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  dir.join("clients.json")
}

async fn echo_service(addr: SocketAddr) {
  let listener = TcpListener::bind(addr).await.unwrap();
  loop {
    let (mut s, _) = listener.accept().await.unwrap();
    tokio::spawn(async move {
      let mut b = [0u8; 4096];
      loop {
        let n = match s.read(&mut b).await {
          Ok(0) | Err(_) => break,
          Ok(n) => n,
        };
        if s.write_all(&b[..n]).await.is_err() {
          break;
        }
      }
    });
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registry_auth_tofu_tunnel_acl_and_revoke() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let local_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await).parse().unwrap();
  tokio::spawn(echo_service(local_addr));
  let allowed_port = free_port().await;
  let denied_port = free_port().await;

  let registry_path = temp_path("flow");
  let rule = TunnelAclRule::parse(&format!("tcp:{allowed_port}")).unwrap();
  let (_, token) = client_auth::add_client(
    &registry_path,
    "office-nas",
    None,
    None,
    vec![rule],
    intrax_control::state::now_unix(),
  )
  .unwrap();

  let audit_path = temp_path("audit");
  let audit = AuditLog::open(&audit_path, None).unwrap();
  let runtime = Arc::new(RuntimeMetrics::new());
  let server_cfg = ServerConfig {
    token: "unused-legacy-token".into(),
    auth: AuthConfig {
      mode: AuthMode::Registry,
      registry_file: Some(registry_path.to_string_lossy().into_owned()),
    },
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::try_new(server_cfg)
      .unwrap()
      .with_runtime_metrics(runtime.clone())
      .with_audit(audit.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let state = Arc::new(ClientState::new());
  let client_cfg = ClientConfig {
    client_id: Some("office-nas".into()),
    token: token.clone(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![
      TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port: local_addr.port(),
        public_port: Some(allowed_port),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      },
      TunnelSpec {
        tunnel_type: TunnelType::Tcp,
        local_host: "127.0.0.1".into(),
        local_port: local_addr.port(),
        public_port: Some(denied_port),
        domain: None,
        tls_terminate: false,
        group: None,
        extra: vec![],
      },
    ],
    ..Default::default()
  };
  let client_task = tokio::spawn(
    Client::new(client_cfg)
      .with_state(state.clone())
      .run(Box::new(dialer)),
  );

  // 允许的隧道可用，TOFU 指纹已绑定
  let mut ok = false;
  for _ in 0..300 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", allowed_port)).await
      && s.write_all(b"hello-registry").await.is_ok()
    {
      let mut got = [0u8; 14];
      if s.read_exact(&mut got).await.is_ok() && &got == b"hello-registry" {
        ok = true;
        break;
      }
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(ok, "allowed tunnel did not work under registry auth");
  let rec = client_auth::list_clients(&registry_path)
    .unwrap()
    .into_iter()
    .find(|c| c.client_id == "office-nas")
    .unwrap();
  let bound_fp = rec
    .fingerprint_sha256
    .expect("TOFU fingerprint should be bound");
  assert_eq!(bound_fp.len(), 64);
  assert!(
    !audit.query(Some("client.cert_bound"), None, 10).is_empty(),
    "expected client.cert_bound audit"
  );

  // 被 ACL 拒绝的隧道注册失败并产生审计/指标
  let mut acl_ok = false;
  for _ in 0..200 {
    if runtime.snapshot().tunnel_rejects_acl_total >= 1 {
      acl_ok = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(acl_ok, "expected tunnel ACL rejection");
  assert!(
    audit
      .query(Some("tunnel.reject"), None, 20)
      .iter()
      .any(|e| e.detail.as_ref().is_some_and(|d| d["reason"] == "acl")),
    "expected tunnel.reject acl audit"
  );

  // 未知客户端/错误凭据统一认证失败
  let bad_dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let bad_state = Arc::new(ClientState::new());
  let bad_task = tokio::spawn(
    Client::new(ClientConfig {
      client_id: Some("intruder".into()),
      token: "bad-token".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![],
      ..Default::default()
    })
    .with_state(bad_state)
    .run(Box::new(bad_dialer)),
  );
  let mut auth_failed = false;
  for _ in 0..200 {
    if runtime.snapshot().handshake_failures_total >= 1
      && !audit
        .query(Some("session.auth_failed"), None, 10)
        .is_empty()
    {
      auth_failed = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(auth_failed, "expected registry auth failure");
  assert!(
    audit
      .query(Some("session.auth_failed"), None, 10)
      .iter()
      .any(|e| e.detail.as_ref().is_some_and(|d| d["reason"] == "unknown")),
    "expected session.auth_failed reason=unknown"
  );

  // 吊销后热加载并踢在线会话
  client_auth::revoke_client(
    &registry_path,
    "office-nas",
    intrax_control::state::now_unix(),
  )
  .unwrap();
  let mut kicked = false;
  for _ in 0..250 {
    if runtime.snapshot().sessions_online == 0 {
      kicked = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(kicked, "revoked client session was not kicked");
  assert!(
    !audit.query(Some("session.kick"), None, 10).is_empty(),
    "expected session.kick audit"
  );
  client_task.abort();
  bad_task.abort();
  let _ = std::fs::remove_dir_all(registry_path.parent().unwrap());
  let _ = std::fs::remove_dir_all(audit_path.parent().unwrap());
}

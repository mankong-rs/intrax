use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use intrax_control::audit::AuditLog;
use intrax_control::client::Client;
use intrax_control::inspector::InspectorQuery;
use intrax_control::oidc::{
  OIDC_CALLBACK_PATH, OIDC_LOGIN_PATH, OIDC_LOGOUT_PATH, OidcService, parse_query_map,
};
use intrax_control::server::Server;
use intrax_control::share::{CreateShareInput, ShareService};
use intrax_core::config::{
  AccessConfig, InspectorConfig, OidcConfig, ShareConfig, TunnelAccessRule,
};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

fn sha256_b64(input: &[u8]) -> String {
  let d = digest::digest(&digest::SHA256, input);
  URL_SAFE_NO_PAD.encode(d.as_ref())
}

fn sign_eddsa(
  header: &serde_json::Value,
  claims: &serde_json::Value,
  kp: &Ed25519KeyPair,
) -> String {
  let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
  let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
  let input = format!("{h}.{p}");
  let sig = kp.sign(input.as_bytes());
  format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

#[derive(Default)]
struct IdpState {
  challenge: Option<String>,
  nonce: String,
  email: String,
  groups: Vec<String>,
  token_requests: u32,
  last_auth_header: Option<String>,
  last_verifier: Option<String>,
}

async fn read_head_and_body(
  stream: &mut TcpStream,
  buf: &mut VecDeque<u8>,
) -> Option<(String, String)> {
  loop {
    let slice: Vec<u8> = buf.iter().copied().collect();
    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
      let head_bytes: Vec<u8> = buf.drain(..pos + 4).collect();
      let head = String::from_utf8_lossy(&head_bytes).into_owned();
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
      while buf.len() < cl {
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
          break;
        }
        buf.extend(&tmp[..n]);
      }
      let body: Vec<u8> = buf.drain(..cl.min(buf.len())).collect();
      return Some((head, String::from_utf8_lossy(&body).into_owned()));
    }
    let mut tmp = [0u8; 4096];
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend(&tmp[..n]);
  }
}

async fn spawn_mock_idp() -> (String, Arc<Mutex<IdpState>>, tokio::task::JoinHandle<()>) {
  let rng = SystemRandom::new();
  let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
  let kp = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
  let pub_b64 = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let issuer = format!("http://{addr}");
  let state = Arc::new(Mutex::new(IdpState::default()));
  let st = state.clone();
  let issuer_task = issuer.clone();
  let task = tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let st = st.clone();
      let issuer = issuer_task.clone();
      let kp = kp.clone();
      let pub_b64 = pub_b64.clone();
      tokio::spawn(async move {
        let mut buf = VecDeque::new();
        let Some((head, body)) = read_head_and_body(&mut stream, &mut buf).await else {
          return;
        };
        let path = head
          .lines()
          .next()
          .and_then(|l| l.split_whitespace().nth(1))
          .unwrap_or("/")
          .to_string();
        let (status, payload) = if path == "/.well-known/openid-configuration" {
          (
            "200 OK",
            serde_json::json!({
              "issuer": issuer,
              "authorization_endpoint": format!("{issuer}/authorize"),
              "token_endpoint": format!("{issuer}/token"),
              "jwks_uri": format!("{issuer}/jwks"),
            })
            .to_string(),
          )
        } else if path == "/jwks" {
          (
            "200 OK",
            serde_json::json!({"keys": [{
              "kty": "OKP", "crv": "Ed25519", "kid": "k1", "alg": "EdDSA", "use": "sig", "x": pub_b64
            }]})
            .to_string(),
          )
        } else if path == "/token" {
          let form = parse_query_map(Some(body.as_str()));
          let code = form.get("code").cloned().unwrap_or_default();
          let verifier = form.get("code_verifier").cloned().unwrap_or_default();
          let auth_header = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("authorization") {
              Some(v.trim().to_string())
            } else {
              None
            }
          });
          let mut s = st.lock().unwrap();
          s.token_requests += 1;
          s.last_auth_header = auth_header;
          s.last_verifier = Some(verifier.clone());
          let expected = s.challenge.clone();
          if code != "test-code"
            || expected.as_deref() != Some(sha256_b64(verifier.as_bytes()).as_str())
          {
            drop(s);
            (
              "400 Bad Request",
              "{\"error\":\"invalid_grant\"}".to_string(),
            )
          } else {
            let now = std::time::SystemTime::now()
              .duration_since(std::time::UNIX_EPOCH)
              .map(|d| d.as_secs() as i64)
              .unwrap_or(0);
            let claims = serde_json::json!({
              "iss": issuer,
              "sub": "user-123",
              "aud": "client-1",
              "exp": now + 300,
              "iat": now,
              "nonce": s.nonce,
              "email": s.email,
              "groups": s.groups,
            });
            let token = sign_eddsa(
              &serde_json::json!({"alg": "EdDSA", "kid": "k1"}),
              &claims,
              &kp,
            );
            drop(s);
            (
              "200 OK",
              serde_json::json!({"id_token": token, "access_token": "ignored"}).to_string(),
            )
          }
        } else {
          ("404 Not Found", "{}".to_string())
        };
        let resp = format!(
          "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
          payload.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
      });
    }
  });
  (issuer, state, task)
}

#[derive(Debug)]
struct Resp {
  status: u16,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
}

impl Resp {
  fn header(&self, name: &str) -> Option<String> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.clone())
  }
  fn set_cookie(&self) -> Option<String> {
    self.header("set-cookie")
  }
}

async fn http_call(port: u16, request: &[u8]) -> Resp {
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  stream.write_all(request).await.unwrap();
  let mut got = Vec::new();
  let mut tmp = [0u8; 4096];
  loop {
    match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
      Ok(Ok(n)) => got.extend_from_slice(&tmp[..n]),
    }
  }
  let pos = got
    .windows(4)
    .position(|w| w == b"\r\n\r\n")
    .expect("response head");
  let head = String::from_utf8_lossy(&got[..pos]).into_owned();
  let mut lines = head.split("\r\n");
  let status_line = lines.next().unwrap();
  let status: u16 = status_line
    .split_whitespace()
    .nth(1)
    .unwrap()
    .parse()
    .unwrap();
  let mut headers = Vec::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.push((k.trim().to_string(), v.trim().to_string()));
    }
  }
  Resp {
    status,
    headers,
    body: got[pos + 4..].to_vec(),
  }
}

fn get(
  port: u16,
  path: &str,
  host: &str,
  cookies: &[(&str, &str)],
) -> impl std::future::Future<Output = Resp> {
  let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
  if !cookies.is_empty() {
    let joined = cookies
      .iter()
      .map(|(k, v)| format!("{k}={v}"))
      .collect::<Vec<_>>()
      .join("; ");
    req.push_str(&format!("Cookie: {joined}\r\n"));
  }
  req.push_str("\r\n");
  let p = port;
  async move { http_call(p, req.as_bytes()).await }
}

fn cookie_pair(set_cookie: &str) -> (String, String) {
  let first = set_cookie.split(';').next().unwrap();
  let (k, v) = first.split_once('=').unwrap();
  (k.trim().to_string(), v.trim().to_string())
}

struct Backend {
  addr: std::net::SocketAddr,
  requests: Arc<Mutex<Vec<String>>>,
}

async fn spawn_backend() -> Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let requests = Arc::new(Mutex::new(Vec::new()));
  let reqs = requests.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let reqs = reqs.clone();
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
          let Ok(n) = stream.read(&mut tmp).await else {
            return;
          };
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&tmp[..n]);
          if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
          }
        }
        reqs
          .lock()
          .unwrap()
          .push(String::from_utf8_lossy(&buf).into_owned());
        let _ = stream
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
          .await;
      });
    }
  });
  Backend { addr, requests }
}

fn http_tunnel(domain: &str, local_port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Http,
    local_host: "127.0.0.1".into(),
    local_port,
    public_port: None,
    domain: Some(domain.into()),
    tls_terminate: false,
    group: None,
    extra: vec![],
  }
}

struct OidcEnv {
  port: u16,
  service: OidcService,
  inspector: Arc<intrax_control::inspector::Inspector>,
  audit_path: std::path::PathBuf,
}

async fn spawn_oidc_env(
  issuer: &str,
  cfg: OidcConfig,
  tunnels: Vec<(TunnelSpec, TunnelAccessRule)>,
  inspector_enabled: bool,
  tag: &str,
  share: Option<Arc<ShareService>>,
) -> OidcEnv {
  let audit_path = std::env::temp_dir().join(format!(
    "intrax-oidc-audit-{tag}-{}-{}.jsonl",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos()
  ));
  let _ = std::fs::remove_file(&audit_path);
  let audit = AuditLog::open(audit_path.clone(), None).unwrap();
  let service = OidcService::new(cfg.clone()).with_observability(Some(audit), None);
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let port = free_port().await;
  let mut access_tunnels = BTreeMap::new();
  let mut specs = Vec::new();
  for (spec, rule) in tunnels {
    let domain = spec.domain.clone().unwrap_or_default();
    access_tunnels.insert(format!("http:{domain}"), rule);
    specs.push(spec);
  }
  let expected_tunnels = specs.len();
  let server_cfg = ServerConfig {
    token: "oidc-token".into(),
    http_port: Some(port),
    access: AccessConfig {
      tunnels: access_tunnels,
      ..Default::default()
    },
    inspector: InspectorConfig {
      enabled: inspector_enabled,
      max_events: 50,
      capture_headers: inspector_enabled,
      strip_query: true,
    },
    oidc: cfg,
    share: share
      .as_ref()
      .map(|s| s.config().clone())
      .unwrap_or_default(),
    ..ServerConfig::default()
  };
  let mut server = Server::new(server_cfg).with_oidc_service(service.clone());
  if let Some(sh) = &share {
    server = server.with_share_service(sh.clone());
  }
  let core = server.core_handle();
  let inspector = server.inspector_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "oidc-token".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: specs,
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..300 {
    if core.tunnels().await.len() >= expected_tunnels {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let _ = issuer;
  OidcEnv {
    port,
    service,
    inspector,
    audit_path,
  }
}

async fn begin_login_and_prepare(
  port: u16,
  idp: &Arc<Mutex<IdpState>>,
  email: &str,
  groups: &[&str],
  nonce_override: Option<&str>,
) -> (String, serde_json::Value) {
  let r = get(port, "/private", "app.example.com", &[]).await;
  assert_eq!(r.status, 302);
  let loc = r.header("location").unwrap();
  assert!(
    loc.starts_with(&format!("{OIDC_LOGIN_PATH}?next=")),
    "loc={loc}"
  );
  let login = get(port, &loc, "app.example.com", &[]).await;
  assert_eq!(login.status, 302, "login={login:?}");
  let auth_url = login.header("location").unwrap();
  let query = auth_url.split_once('?').map(|(_, q)| q).unwrap();
  let params = parse_query_map(Some(query));
  let nonce = params.get("nonce").cloned().unwrap();
  let challenge = params.get("code_challenge").cloned().unwrap();
  {
    let mut s = idp.lock().unwrap();
    s.challenge = Some(challenge);
    s.nonce = nonce_override.unwrap_or(&nonce).to_string();
    s.email = email.to_string();
    s.groups = groups.iter().map(|g| g.to_string()).collect();
  }
  (
    params.get("state").cloned().unwrap(),
    serde_json::json!({
      "auth_url": auth_url,
      "nonce": nonce,
    }),
  )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_login_callback_session_logout_e2e() {
  let backend = spawn_backend().await;
  let (issuer, idp, idp_task) = spawn_mock_idp().await;
  let env_name = format!("INTRAX_TEST_OIDC_SECRET_LOGIN_{}", std::process::id());
  unsafe {
    std::env::set_var(&env_name, "s3cret");
  }
  let cfg = OidcConfig {
    enabled: true,
    issuer_url: issuer.clone(),
    client_id: "client-1".into(),
    client_secret_env: Some(env_name.clone()),
    scopes: vec!["openid".into(), "email".into()],
    allowed_domains: vec!["example.com".into()],
    allowed_groups: vec!["devs".into()],
    session_ttl_secs: 600,
    max_sessions: 100,
    ..OidcConfig::default()
  };
  let rule = TunnelAccessRule {
    require_oidc: true,
    ..Default::default()
  };
  let env = spawn_oidc_env(
    &issuer,
    cfg,
    vec![(http_tunnel("app.example.com", backend.addr.port()), rule)],
    true,
    "login",
    None,
  )
  .await;

  let r = get(env.port, "/private", "app.example.com", &[]).await;
  assert_eq!(r.status, 302);
  assert!(
    r.header("location")
      .unwrap()
      .starts_with("/.well-known/intrax/oidc/login?next=%2Fprivate")
  );
  assert!(
    r.header("cache-control")
      .map(|v| v.contains("no-store"))
      .unwrap_or(false)
  );
  assert!(r.set_cookie().is_none());

  let login = get(
    env.port,
    "/.well-known/intrax/oidc/login?next=%2Fprivate",
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(login.status, 302);
  let auth_url = login.header("location").unwrap();
  assert!(auth_url.starts_with(&format!("{issuer}/authorize?")));
  let params = parse_query_map(auth_url.split_once('?').map(|(_, q)| q));
  assert_eq!(
    params.get("response_type").map(String::as_str),
    Some("code")
  );
  assert_eq!(
    params.get("client_id").map(String::as_str),
    Some("client-1")
  );
  assert_eq!(
    params.get("redirect_uri").map(String::as_str),
    Some("http://app.example.com/.well-known/intrax/oidc/callback")
  );
  assert_eq!(
    params.get("code_challenge_method").map(String::as_str),
    Some("S256")
  );
  assert_eq!(
    params.get("scope").map(String::as_str),
    Some("openid email")
  );
  let state = params.get("state").cloned().unwrap();
  let nonce = params.get("nonce").cloned().unwrap();
  assert_eq!(params.get("code_challenge").map(|s| s.len()), Some(43));
  {
    let mut s = idp.lock().unwrap();
    s.challenge = params.get("code_challenge").cloned();
    s.nonce = nonce.clone();
    s.email = "alice@example.com".into();
    s.groups = vec!["devs".into()];
  }

  let callback_path = format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}");
  let cb = get(env.port, &callback_path, "app.example.com", &[]).await;
  assert_eq!(cb.status, 302, "cb={cb:?}");
  assert_eq!(cb.header("location").as_deref(), Some("/private"));
  let sc = cb.set_cookie().unwrap();
  assert!(sc.contains("HttpOnly"));
  assert!(sc.contains("SameSite=Lax"));
  assert!(sc.contains("Path=/"));
  assert!(sc.contains("Max-Age=600"));
  assert!(!sc.contains("Secure"));
  let (cookie_name, sid) = cookie_pair(&sc);
  assert_eq!(cookie_name, "intrax_oidc");
  {
    let s = idp.lock().unwrap();
    assert_eq!(s.token_requests, 1);
    let expected_basic = format!("Basic {}", STANDARD.encode("client-1:s3cret"));
    assert_eq!(s.last_auth_header.as_deref(), Some(expected_basic.as_str()));
    assert_eq!(s.last_verifier.as_ref().map(|v| v.len()), Some(86));
  }

  let page = get(
    env.port,
    "/private",
    "app.example.com",
    &[("intrax_oidc", &sid)],
  )
  .await;
  assert_eq!(page.status, 200);
  assert_eq!(page.body, b"ok");
  let rid = page.header("x-request-id").unwrap();
  assert_eq!(rid.len(), 16);
  let backend_req = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(backend_req.contains("X-Forwarded-For: 127.0.0.1\r\n"));
  assert!(backend_req.contains("X-Forwarded-Proto: http\r\n"));
  assert!(backend_req.contains("X-Intrax-Oidc-Subject: user-123\r\n"));
  assert!(backend_req.contains("X-Intrax-Oidc-Email: alice@example.com\r\n"));
  assert!(backend_req.contains("X-Intrax-Oidc-Groups: devs\r\n"));

  // 访客伪造身份头被剥离并替换为可信身份
  let spoof_req = format!(
    "GET /private HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\nCookie: intrax_oidc={sid}\r\nX-Intrax-Oidc-Email: attacker@evil.com\r\nX-Intrax-Oidc-Groups: admin\r\nX-Intrax-Oidc-Subject: root\r\n\r\n"
  );
  let spoof = http_call(env.port, spoof_req.as_bytes()).await;
  assert_eq!(spoof.status, 200);
  let spoof_backend = backend.requests.lock().unwrap().last().cloned().unwrap();
  assert!(spoof_backend.contains("X-Intrax-Oidc-Subject: user-123\r\n"));
  assert!(spoof_backend.contains("X-Intrax-Oidc-Email: alice@example.com\r\n"));
  assert!(spoof_backend.contains("X-Intrax-Oidc-Groups: devs\r\n"));
  assert!(!spoof_backend.contains("attacker@evil.com"));
  assert!(!spoof_backend.contains("X-Intrax-Oidc-Subject: root"));
  assert!(!spoof_backend.contains("X-Intrax-Oidc-Groups: admin"));

  let snap = env.service.status_snapshot();
  assert!(snap.enabled);
  assert_eq!(snap.active_sessions, 1);
  assert_eq!(snap.max_sessions, 100);
  assert!(snap.client_secret_configured);
  let metrics = env.service.metrics_prometheus();
  assert!(metrics.contains("intrax_oidc_enabled 1\n"));
  assert!(metrics.contains("intrax_oidc_sessions_active 1\n"));
  assert!(metrics.contains("intrax_oidc_logins_total{result=\"ok\"} 1\n"));

  // 重放 state 被拒绝
  let replay = get(env.port, &callback_path, "app.example.com", &[]).await;
  assert_eq!(replay.status, 400);
  let counts = env.service.login_counts();
  assert_eq!(counts.get("ok").copied(), Some(1));
  assert_eq!(counts.get("denied").copied(), Some(1));

  // 登出后旧 cookie 失效，再次访问重定向登录
  let logout = get(
    env.port,
    OIDC_LOGOUT_PATH,
    "app.example.com",
    &[("intrax_oidc", &sid)],
  )
  .await;
  assert_eq!(logout.status, 200);
  let sc = logout.set_cookie().unwrap();
  assert!(sc.starts_with("intrax_oidc=;"));
  assert!(sc.contains("Max-Age=0"));
  assert_eq!(env.service.status_snapshot().active_sessions, 0);
  let after = get(
    env.port,
    "/private",
    "app.example.com",
    &[("intrax_oidc", &sid)],
  )
  .await;
  assert_eq!(after.status, 302);
  assert!(
    after
      .header("location")
      .unwrap()
      .starts_with(OIDC_LOGIN_PATH)
  );

  // 保留路径在 Inspector 中脱敏，且不记录 token/code
  let view = env.inspector.query(&InspectorQuery {
    limit: 50,
    ..Default::default()
  });
  assert!(
    view
      .events
      .iter()
      .any(|e| e.path == "/private" && e.status == Some(200) && e.decision == "allow")
  );
  assert!(
    view
      .events
      .iter()
      .any(|e| e.path == "/.well-known/intrax/oidc/<redacted>")
  );
  for e in &view.events {
    assert!(!e.path.contains("test-code"));
    assert!(!e.path.contains(&state));
  }

  // 审计不含敏感信息
  let audit_text = std::fs::read_to_string(&env.audit_path).unwrap();
  assert!(audit_text.contains("oidc.login"));
  assert!(audit_text.contains("oidc.logout"));
  assert!(!audit_text.contains("s3cret"));
  assert!(!audit_text.contains("test-code"));
  assert!(!audit_text.contains(&sid));

  let _ = std::fs::remove_file(&env.audit_path);
  unsafe {
    std::env::remove_var(&env_name);
  }
  idp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oidc_whitelist_and_invalid_token_are_rejected() {
  let backend = spawn_backend().await;
  let (issuer, idp, idp_task) = spawn_mock_idp().await;
  let cfg = OidcConfig {
    enabled: true,
    issuer_url: issuer.clone(),
    client_id: "client-1".into(),
    scopes: vec!["openid".into(), "email".into()],
    allowed_domains: vec!["corp.example.com".into()],
    allowed_groups: vec!["admins".into()],
    session_ttl_secs: 600,
    max_sessions: 100,
    ..OidcConfig::default()
  };
  let rule = TunnelAccessRule {
    require_oidc: true,
    ..Default::default()
  };
  let env = spawn_oidc_env(
    &issuer,
    cfg,
    vec![(http_tunnel("app.example.com", backend.addr.port()), rule)],
    false,
    "deny",
    None,
  )
  .await;

  // 1) 域名不允许
  let (state, _) =
    begin_login_and_prepare(env.port, &idp, "alice@example.com", &["admins"], None).await;
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(cb.status, 403);
  assert_eq!(env.service.status_snapshot().active_sessions, 0);

  // 2) 组不允许
  let (state, _) =
    begin_login_and_prepare(env.port, &idp, "alice@corp.example.com", &["devs"], None).await;
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(cb.status, 403);

  // 3) ID Token nonce 不匹配 → 401
  let (state, _) = begin_login_and_prepare(
    env.port,
    &idp,
    "alice@corp.example.com",
    &["admins"],
    Some("wrong-nonce"),
  )
  .await;
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(cb.status, 401);

  // 4) 无可用 token 交换（invalid_grant）→ 401
  let (state, _) =
    begin_login_and_prepare(env.port, &idp, "alice@corp.example.com", &["admins"], None).await;
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=bad-code&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(cb.status, 401);

  // 5) 正确的白名单用户成功
  let (state, info) =
    begin_login_and_prepare(env.port, &idp, "alice@corp.example.com", &["admins"], None).await;
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(cb.status, 302, "cb={cb:?}");
  assert_eq!(cb.header("location").as_deref(), Some("/private"));
  assert!(cb.set_cookie().unwrap().contains("intrax_oidc="));
  assert_eq!(env.service.status_snapshot().active_sessions, 1);
  assert!(info["auth_url"].as_str().unwrap().contains("nonce="));
  let counts = env.service.login_counts();
  assert_eq!(counts.get("denied").copied(), Some(4));
  assert_eq!(counts.get("ok").copied(), Some(1));

  // callback error 参数 → 400
  let err_cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?error=access_denied&state={state}"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(err_cb.status, 400);

  let audit_text = std::fs::read_to_string(&env.audit_path).unwrap();
  assert!(audit_text.contains("domain_not_allowed"));
  assert!(audit_text.contains("group_not_allowed"));
  assert!(audit_text.contains("nonce_mismatch"));
  let _ = std::fs::remove_file(&env.audit_path);
  idp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn share_redemption_and_oidc_combine_per_rule() {
  let backend = spawn_backend().await;
  let (issuer, idp, idp_task) = spawn_mock_idp().await;
  let stamp = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_nanos();
  let shares_path = std::env::temp_dir().join(format!(
    "intrax-oidc-share-{}-{}.json",
    std::process::id(),
    stamp
  ));
  let _ = std::fs::remove_file(&shares_path);
  let share_cfg = ShareConfig {
    enabled: true,
    registry_file: shares_path.to_string_lossy().to_string(),
    max_ttl_secs: 2_592_000,
    session_ttl_secs: 86_400,
    max_sessions: 100,
    ..ShareConfig::default()
  };
  let share_svc = Arc::new(
    ShareService::open(share_cfg)
      .unwrap()
      .with_observability(None, None),
  );
  let cfg = OidcConfig {
    enabled: true,
    issuer_url: issuer.clone(),
    client_id: "client-1".into(),
    scopes: vec!["openid".into(), "email".into()],
    session_ttl_secs: 600,
    max_sessions: 100,
    ..OidcConfig::default()
  };
  let rule = TunnelAccessRule {
    require_share: true,
    require_oidc: true,
    ..Default::default()
  };
  let env = spawn_oidc_env(
    &issuer,
    cfg,
    vec![(http_tunnel("app.example.com", backend.addr.port()), rule)],
    false,
    "combo",
    Some(share_svc.clone()),
  )
  .await;
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs();
  let created = share_svc
    .create(
      CreateShareInput {
        tunnel: "http:app.example.com".into(),
        label: Some("combo".into()),
        path_prefix: None,
        ttl_secs: 600,
        max_uses: Some(2),
        created_by: "admin".into(),
      },
      now,
    )
    .unwrap();
  let token = created.url.rsplit('/').next().unwrap().to_string();
  assert!(created.url.contains("/.well-known/intrax/share/"));

  // 1) 无 Cookie：分享兑换先返回 302 + intrax_share Cookie
  let redeem = get(
    env.port,
    &format!("/.well-known/intrax/share/{token}?next=%2Fprivate"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(redeem.status, 302);
  assert_eq!(redeem.header("location").as_deref(), Some("/private"));
  let (share_name, share_sid) = cookie_pair(&redeem.set_cookie().unwrap());
  assert_eq!(share_name, "intrax_share");

  // 2) 只带分享会话：OIDC 未登录 → 302 到 OIDC 登录
  let r = get(
    env.port,
    "/private",
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(r.status, 302, "r={r:?}");
  let login_loc = r.header("location").unwrap();
  assert!(
    login_loc.starts_with(&format!("{OIDC_LOGIN_PATH}?next=")),
    "loc={login_loc}"
  );

  // 3) OIDC 登录/回调拿到 intrax_oidc Cookie（OIDC 保留路径豁免分享要求）
  let login = get(
    env.port,
    &login_loc,
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(login.status, 302);
  let auth_url = login.header("location").unwrap();
  let params = parse_query_map(auth_url.split_once('?').map(|(_, q)| q));
  let state = params.get("state").cloned().unwrap();
  {
    let mut s = idp.lock().unwrap();
    s.challenge = params.get("code_challenge").cloned();
    s.nonce = params.get("nonce").cloned().unwrap();
    s.email = "alice@example.com".into();
    s.groups = vec!["devs".into()];
  }
  let cb = get(
    env.port,
    &format!("{OIDC_CALLBACK_PATH}?code=test-code&state={state}"),
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(cb.status, 302, "cb={cb:?}");
  assert_eq!(cb.header("location").as_deref(), Some("/private"));
  let (oidc_name, oidc_sid) = cookie_pair(&cb.set_cookie().unwrap());
  assert_eq!(oidc_name, "intrax_oidc");

  // 4) 两个 Cookie 都具备才放行
  let ok = get(
    env.port,
    "/private",
    "app.example.com",
    &[
      ("intrax_share", share_sid.as_str()),
      ("intrax_oidc", oidc_sid.as_str()),
    ],
  )
  .await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.body, b"ok");

  // 5) 缺分享会话时即使 OIDC 已登录也被拒绝
  let only_oidc = get(
    env.port,
    "/private",
    "app.example.com",
    &[("intrax_oidc", oidc_sid.as_str())],
  )
  .await;
  assert_eq!(only_oidc.status, 401);

  let _ = std::fs::remove_file(&env.audit_path);
  let _ = std::fs::remove_file(&shares_path);
  idp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_prefix_tunnel_share_and_oidc_reserved_endpoints() {
  let base_backend = spawn_backend().await;
  let docs_backend = spawn_backend().await;
  let (issuer, idp, idp_task) = spawn_mock_idp().await;
  let stamp = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_nanos();
  let shares_path = std::env::temp_dir().join(format!(
    "intrax-path-share-{}-{}.json",
    std::process::id(),
    stamp
  ));
  let _ = std::fs::remove_file(&shares_path);
  let share_cfg = ShareConfig {
    enabled: true,
    registry_file: shares_path.to_string_lossy().to_string(),
    max_ttl_secs: 2_592_000,
    session_ttl_secs: 86_400,
    max_sessions: 100,
    public_http_port: Some(18082),
    ..ShareConfig::default()
  };
  let share_svc = Arc::new(
    ShareService::open(share_cfg)
      .unwrap()
      .with_observability(None, None),
  );
  let oidc_cfg = OidcConfig {
    enabled: true,
    issuer_url: issuer.clone(),
    client_id: "client-1".into(),
    scopes: vec!["openid".into(), "email".into()],
    session_ttl_secs: 600,
    max_sessions: 100,
    ..OidcConfig::default()
  };
  let rule = TunnelAccessRule {
    require_share: true,
    require_oidc: true,
    ..Default::default()
  };
  let env = spawn_oidc_env(
    &issuer,
    oidc_cfg,
    vec![
      (
        http_tunnel("app.example.com", base_backend.addr.port()),
        TunnelAccessRule::default(),
      ),
      (
        http_tunnel("app.example.com/docs", docs_backend.addr.port()),
        rule,
      ),
    ],
    true,
    "pathcombo",
    Some(share_svc.clone()),
  )
  .await;
  let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap()
    .as_secs();
  let created = share_svc
    .create(
      CreateShareInput {
        tunnel: "http:app.example.com/docs".into(),
        label: Some("docs".into()),
        path_prefix: None,
        ttl_secs: 600,
        max_uses: None,
        created_by: "admin".into(),
      },
      now,
    )
    .unwrap();
  assert!(
    created
      .url
      .starts_with("http://app.example.com:18082/docs/.well-known/intrax/share/"),
    "url={}",
    created.url
  );
  let token = created.url.rsplit('/').next().unwrap().to_string();

  // next 越出隧道路径前缀时 400（不消耗次数）
  let bad_next = get(
    env.port,
    &format!("/docs/.well-known/intrax/share/{token}?next=%2Fother"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(bad_next.status, 400);

  let redeem = get(
    env.port,
    &format!("/docs/.well-known/intrax/share/{token}?next=%2Fdocs%2Fprivate"),
    "app.example.com",
    &[],
  )
  .await;
  assert_eq!(redeem.status, 302, "redeem={redeem:?}");
  assert_eq!(redeem.header("location").as_deref(), Some("/docs/private"));
  let (_, share_sid) = cookie_pair(&redeem.set_cookie().unwrap());

  let r = get(
    env.port,
    "/docs/private",
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(r.status, 302, "r={r:?}");
  let login_loc = r.header("location").unwrap();
  assert!(
    login_loc.starts_with("/docs/.well-known/intrax/oidc/login?next="),
    "loc={login_loc}"
  );
  let login = get(
    env.port,
    &login_loc,
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(login.status, 302);
  let auth_url = login.header("location").unwrap();
  let params = parse_query_map(auth_url.split_once('?').map(|(_, q)| q));
  assert_eq!(
    params.get("redirect_uri").map(String::as_str),
    Some("http://app.example.com/docs/.well-known/intrax/oidc/callback")
  );
  let state = params.get("state").cloned().unwrap();
  {
    let mut s = idp.lock().unwrap();
    s.challenge = params.get("code_challenge").cloned();
    s.nonce = params.get("nonce").cloned().unwrap();
    s.email = "alice@example.com".into();
    s.groups = vec!["devs".into()];
  }
  let cb = get(
    env.port,
    &format!("/docs/.well-known/intrax/oidc/callback?code=test-code&state={state}"),
    "app.example.com",
    &[("intrax_share", share_sid.as_str())],
  )
  .await;
  assert_eq!(cb.status, 302, "cb={cb:?}");
  assert_eq!(cb.header("location").as_deref(), Some("/docs/private"));
  let (oidc_name, oidc_sid) = cookie_pair(&cb.set_cookie().unwrap());
  assert_eq!(oidc_name, "intrax_oidc");

  let ok = get(
    env.port,
    "/docs/private",
    "app.example.com",
    &[
      ("intrax_share", share_sid.as_str()),
      ("intrax_oidc", oidc_sid.as_str()),
    ],
  )
  .await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.body, b"ok");
  let docs_req = docs_backend
    .requests
    .lock()
    .unwrap()
    .last()
    .cloned()
    .unwrap();
  assert!(docs_req.contains("X-Intrax-Oidc-Subject: user-123\r\n"));
  assert!(docs_req.contains("X-Intrax-Oidc-Email: alice@example.com\r\n"));
  assert!(docs_req.contains("X-Intrax-Oidc-Groups: devs\r\n"));

  // 仅 OIDC 会话缺分享 → 401
  let only_oidc = get(
    env.port,
    "/docs/private",
    "app.example.com",
    &[("intrax_oidc", oidc_sid.as_str())],
  )
  .await;
  assert_eq!(only_oidc.status, 401);

  // 前缀外的路径仍由基础隧道处理
  let other = get(
    env.port,
    "/other",
    "app.example.com",
    &[
      ("intrax_share", share_sid.as_str()),
      ("intrax_oidc", oidc_sid.as_str()),
    ],
  )
  .await;
  assert_eq!(other.status, 200);
  assert_eq!(base_backend.requests.lock().unwrap().len(), 1);

  // Inspector 对带前缀的保留路径脱敏，不泄露 token/state/code
  let view = env.inspector.query(&InspectorQuery {
    limit: 50,
    ..Default::default()
  });
  assert!(view.events.iter().any(|e| {
    e.path == "/docs/.well-known/intrax/share/<redacted>"
      || e.path == "/docs/.well-known/intrax/oidc/<redacted>"
  }));
  for e in &view.events {
    assert!(!e.path.contains(&token));
    assert!(!e.path.contains("test-code"));
    assert!(!e.path.contains(&state));
  }

  let _ = std::fs::remove_file(&env.audit_path);
  let _ = std::fs::remove_file(&shares_path);
  idp_task.abort();
}

//! v0.13 HTTP/3 端到端测试（QUIC + h3 访客终结、转发与策略）。

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_core::config::{
  AccessConfig, Http3Config, InspectorConfig, ServerConfig, TunnelAccessRule, UpstreamPoolToggle,
  UpstreamScheme,
};
use intrax_core::{ClientConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, TestCerts, client_tls_config, crypto_provider, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[path = "support/mod.rs"]
mod support;

static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "intrax-v013-{tag}-{}-{}",
    std::process::id(),
    NEXT_TMP.fetch_add(1, Ordering::Relaxed)
  ));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

fn pem_block(label: &str, der: &[u8]) -> String {
  use base64::Engine;
  let encoded = base64::engine::general_purpose::STANDARD.encode(der);
  let mut out = format!("-----BEGIN {label}-----\n");
  for chunk in encoded.as_bytes().chunks(64) {
    out.push_str(std::str::from_utf8(chunk).unwrap());
    out.push('\n');
  }
  out.push_str(&format!("-----END {label}-----\n"));
  out
}

fn write_cert_files(dir: &Path, certs: &TestCerts) -> (String, String) {
  let cert = dir.join("server.crt");
  let key = dir.join("server.key");
  std::fs::write(&cert, pem_block("CERTIFICATE", certs.server_cert.as_ref())).unwrap();
  std::fs::write(
    &key,
    pem_block("PRIVATE KEY", certs.server_key.secret_der()),
  )
  .unwrap();
  (
    cert.to_string_lossy().into_owned(),
    key.to_string_lossy().into_owned(),
  )
}

static NEXT_PORT: AtomicU64 = AtomicU64::new(0);

/// 进程内唯一端口分配：避免 Windows 上短时间释放后复用同一临时端口导致并发测试服务器撞端口。
fn alloc_port() -> u16 {
  let seed = 20_000u64 + ((std::process::id() as u64 * 37) % 20_000);
  for _ in 0..2000 {
    let n = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let port = (seed + n) as u16;
    if port < 1024 {
      continue;
    }
    let tcp = std::net::TcpListener::bind(("127.0.0.1", port));
    let Ok(tcp) = tcp else {
      continue;
    };
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port));
    if udp.is_ok() {
      drop(tcp);
      return port;
    }
  }
  let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
  sock.local_addr().unwrap().port()
}

fn https_tunnel(domain: &str, local_port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Https,
    local_host: "127.0.0.1".into(),
    local_port,
    public_port: None,
    domain: Some(domain.into()),
    tls_terminate: true,
    group: None,
    extra: vec![],
  }
}

type H1Records = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct H1Backend {
  port: u16,
  records: H1Records,
}

async fn spawn_h1_backend() -> H1Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let records = Arc::new(Mutex::new(Vec::new()));
  let recs = records.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let recs = recs.clone();
      tokio::spawn(async move {
        let mut buf = VecDeque::new();
        let mut head_bytes = Vec::new();
        loop {
          let mut tmp = [0u8; 4096];
          let Ok(n) = stream.read(&mut tmp).await else {
            return;
          };
          if n == 0 {
            return;
          }
          head_bytes.extend_from_slice(&tmp[..n]);
          buf.extend(tmp[..n].iter().copied());
          if let Some(pos) = head_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.clear();
            buf.extend(head_bytes[pos + 4..].iter().copied());
            head_bytes.truncate(pos + 4);
            break;
          }
        }
        let head = String::from_utf8_lossy(&head_bytes).into_owned();
        let body = if head
          .to_ascii_lowercase()
          .contains("transfer-encoding: chunked")
        {
          decode_chunked(&mut stream, &mut buf).await
        } else if let Some(n) = head.lines().find_map(|l| {
          let (k, v) = l.split_once(':')?;
          if k.eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
          } else {
            None
          }
        }) {
          read_n(&mut stream, &mut buf, n).await
        } else {
          Vec::new()
        };
        recs.lock().unwrap().push((head.clone(), body.clone()));
        let method_is_head = head.lines().next().is_some_and(|l| l.starts_with("HEAD "));
        let path = head
          .lines()
          .next()
          .and_then(|l| l.split_whitespace().nth(1))
          .unwrap_or("/");
        let resp = match path {
          "/hello" => {
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Upstream: yes\r\n\r\nhello".to_string()
          }
          "/empty200" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n".to_string(),
          "/no-content" => "HTTP/1.1 204 No Content\r\n\r\n".to_string(),
          "/not-modified" => "HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\n\r\n".to_string(),
          "/trailers" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: x-backend-trailer\r\n\r\n5\r\nhello\r\n0\r\nx-backend-trailer: t1\r\n\r\n".to_string(),
          "/existing-altsvc" => "HTTP/1.1 200 OK\r\nAlt-Svc: h2=\":9443\"\r\nContent-Length: 2\r\n\r\nok".to_string(),
          "/slow" => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow".to_string()
          }
          "/echo" => {
            let len = body.len();
            if method_is_head {
              format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nX-Path: {path}\r\n\r\n")
            } else {
              let mut o = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nX-Path: {path}\r\n\r\n");
              o.push_str(&String::from_utf8_lossy(&body));
              o
            }
          }
          _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
        };
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
      });
    }
  });
  H1Backend { port, records }
}

async fn read_n(stream: &mut TcpStream, buf: &mut VecDeque<u8>, n: usize) -> Vec<u8> {
  while buf.len() < n {
    let mut tmp = [0u8; 4096];
    let got = stream.read(&mut tmp).await.unwrap_or(0);
    if got == 0 {
      break;
    }
    buf.extend(&tmp[..got]);
  }
  let take = n.min(buf.len());
  buf.drain(..take).collect()
}

async fn decode_chunked(stream: &mut TcpStream, buf: &mut VecDeque<u8>) -> Vec<u8> {
  let mut out = Vec::new();
  loop {
    let line = match read_line(stream, buf).await {
      Some(l) => l,
      None => break,
    };
    let text = String::from_utf8_lossy(&line);
    let size = usize::from_str_radix(
      text
        .trim_end_matches("\r\n")
        .split(';')
        .next()
        .unwrap()
        .trim(),
      16,
    )
    .unwrap_or(0);
    if size == 0 {
      loop {
        match read_line(stream, buf).await {
          Some(l) if l == b"\r\n" => break,
          Some(_) => continue,
          None => break,
        }
      }
      break;
    }
    let data = read_n(stream, buf, size).await;
    out.extend_from_slice(&data);
    let _ = read_line(stream, buf).await;
  }
  out
}

async fn read_line(stream: &mut TcpStream, buf: &mut VecDeque<u8>) -> Option<Vec<u8>> {
  loop {
    let v: Vec<u8> = buf.iter().copied().collect();
    if let Some(pos) = v.windows(2).position(|w| w == b"\r\n") {
      return Some(buf.drain(..pos + 2).collect());
    }
    let mut tmp = [0u8; 4096];
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend(&tmp[..n]);
  }
}

struct TestServer {
  core: intrax_control::server::ServerCore,
  https_port: u16,
  certs: TestCerts,
  _dir: PathBuf,
}

async fn spawn_server(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
  http3: Http3Config,
  maybe_https_port: Option<u16>,
  inspector: InspectorConfig,
) -> TestServer {
  spawn_server_with(tunnels, access, http3, maybe_https_port, inspector, |_| {}).await
}

async fn spawn_server_with(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
  http3: Http3Config,
  maybe_https_port: Option<u16>,
  inspector: InspectorConfig,
  patch: impl FnOnce(&mut ServerConfig),
) -> TestServer {
  let certs = generate_test_certs();
  let dir = temp_dir("server");
  let (https_cert, https_key) = write_cert_files(&dir, &certs);
  let https_port = match maybe_https_port {
    Some(p) => p,
    None => alloc_port(),
  };
  let http3 = Http3Config {
    port: https_port,
    ..http3
  };
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let mut cfg = ServerConfig {
    token: "v013".into(),
    https_port: Some(https_port),
    https_cert_path: https_cert,
    https_key_path: https_key,
    http3,
    access,
    inspector,
    ..ServerConfig::default()
  };
  patch(&mut cfg);
  let acceptor = tokio_rustls::TlsAcceptor::from(
    intrax_io::cert::server_tls_config_visitor_from_pem_with_h2(
      Path::new(&cfg.https_cert_path),
      Path::new(&cfg.https_key_path),
      true,
    )
    .unwrap(),
  );
  let share_cfg = cfg.share.clone();
  let oidc_cfg = cfg.oidc.clone();
  let mut server = Server::new(cfg).with_tls_terminator(acceptor);
  if share_cfg.enabled {
    let svc = intrax_control::share::ShareService::open(share_cfg)
      .map_err(|e| panic!("share open failed: {e}"))
      .unwrap();
    server = server.with_share_service(Arc::new(svc));
  }
  if oidc_cfg.enabled {
    server = server.with_oidc_service(intrax_control::oidc::OidcService::new(oidc_cfg));
  }
  let core = server.core_handle();
  let ctrl_core = core.clone();
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let expected = tunnels.len();
  let client_cfg = ClientConfig {
    token: "v013".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels,
    ..Default::default()
  };
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..400 {
    if ctrl_core.tunnels().await.len() >= expected {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  TestServer {
    core,
    https_port,
    certs,
    _dir: dir,
  }
}

struct H3Resp {
  status: u16,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
  trailers: Vec<(String, String)>,
}

impl H3Resp {
  fn header(&self, name: &str) -> Option<String> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.clone())
  }

  fn trailer(&self, name: &str) -> Option<String> {
    self
      .trailers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.clone())
  }
}

fn h3_client_config(ca: &TestCerts) -> quinn::ClientConfig {
  use quinn::crypto::rustls::QuicClientConfig;
  let mut roots = rustls::RootCertStore::empty();
  roots.add(ca.ca_der.clone()).unwrap();
  let mut inner = rustls::ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  inner.alpn_protocols = vec![b"h3".to_vec()];
  let crypto = QuicClientConfig::try_from(inner).unwrap();
  let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
  let mut transport = quinn::TransportConfig::default();
  transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(128));
  cfg.transport_config(Arc::new(transport));
  cfg
}

async fn open_h3_connection(
  port: u16,
  ca: &TestCerts,
) -> (
  h3::client::Connection<h3_quinn::Connection, Bytes>,
  h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
  quinn::Endpoint,
  quinn::Connection,
) {
  let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
  endpoint.set_default_client_config(h3_client_config(ca));
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
  let conn = tokio::time::timeout(
    Duration::from_secs(10),
    endpoint.connect(addr, "localhost").unwrap(),
  )
  .await
  .expect("h3 connect timed out")
  .unwrap();
  let (driver, send_request) = tokio::time::timeout(
    Duration::from_secs(10),
    h3::client::new(h3_quinn::Connection::new(conn.clone())),
  )
  .await
  .expect("h3 client init timed out")
  .unwrap();
  (driver, send_request, endpoint, conn)
}

async fn h3_exchange(
  port: u16,
  ca: &TestCerts,
  method: &str,
  path: &str,
  headers: &[(&str, &str)],
  chunks: &[&[u8]],
  trailers: &[(&str, &str)],
) -> H3Resp {
  let (mut driver, mut send_request, _endpoint, _conn) = open_h3_connection(port, ca).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  let exchange = async {
    let mut req = http::Request::builder()
      .method(method)
      .uri(format!("https://localhost{path}"));
    for (k, v) in headers {
      req = req.header(*k, *v);
    }
    let req = req.body(()).unwrap();
    let mut stream = send_request.send_request(req).await.unwrap();
    for chunk in chunks {
      stream
        .send_data(Bytes::copy_from_slice(chunk))
        .await
        .unwrap();
    }
    if !trailers.is_empty() {
      let mut map = http::HeaderMap::new();
      for (k, v) in trailers {
        map.insert(
          http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
          http::HeaderValue::from_str(v).unwrap(),
        );
      }
      stream.send_trailers(map).await.unwrap();
    }
    if method == "CONNECT" {
      // 让服务端先完成拒绝并可能停止接收请求体，覆盖 Windows 上的时序竞争。
      tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if let Err(err) = stream.finish().await {
      match err {
        // 服务端提前拒绝请求时可能以 NO_ERROR 停止接收请求体；
        // 这只关闭发送方向，响应方向仍可读取并断言状态。
        h3::error::StreamError::RemoteTerminate { code, .. } if code.value() == 0 => {}
        other => panic!("h3 request finish failed: {other:?}"),
      }
    }
    let response = stream.recv_response().await.unwrap();
    let status = response.status().as_u16();
    let headers = response
      .headers()
      .iter()
      .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
      .collect();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
      let len = chunk.remaining();
      let bytes = chunk.copy_to_bytes(len);
      body.extend_from_slice(&bytes);
    }
    let trailers = match stream.recv_trailers().await {
      Ok(Some(map)) => map
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect(),
      _ => Vec::new(),
    };
    H3Resp {
      status,
      headers,
      body,
      trailers,
    }
  };
  let out = tokio::time::timeout(Duration::from_secs(15), exchange)
    .await
    .expect("h3_exchange timed out");
  drive.abort();
  out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_basic_get_post_and_alt_svc_headers() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Http3Config::default()
    },
    None,
    InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: true,
    },
  )
  .await;
  assert!(ts.core.http3_state().is_listening());
  let resp = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[("x-test", "h3")],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200, "headers={:?}", resp.headers);
  assert_eq!(resp.body, b"hello");
  assert!(
    resp.header("alt-svc").is_none(),
    "h3 response must not add Alt-Svc"
  );
  assert_eq!(resp.header("x-request-id").map(|v| v.len()), Some(16));

  let resp = h3_exchange(
    ts.https_port,
    &ts.certs,
    "POST",
    "/echo",
    &[("content-type", "text/plain")],
    &[b"hello ", b"h3"],
    &[("x-req-trailer", "t1")],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello h3");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.0.starts_with("POST /echo HTTP/1.1\r\n"));
  assert!(
    rec
      .0
      .to_ascii_lowercase()
      .contains("content-type: text/plain\r\n")
  );
  assert_eq!(rec.1, b"hello h3");

  // 流式大 body（无 Content-Length 由上游 chunked，服务端分块读取）
  let payload: Vec<u8> = (0..1024 * 1024).map(|i| b'a' + (i % 26) as u8).collect();
  let chunks: Vec<&[u8]> = payload.chunks(32 * 1024).collect();
  let resp = h3_exchange(
    ts.https_port,
    &ts.certs,
    "POST",
    "/echo",
    &[("content-type", "application/octet-stream")],
    &chunks,
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body.len(), payload.len());
  assert!(resp.body == payload, "streamed body mismatch");

  // 响应 trailers / HEAD / 204 / 304
  let resp = h3_exchange(ts.https_port, &ts.certs, "GET", "/trailers", &[], &[], &[]).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello");
  assert_eq!(
    resp.trailer("x-backend-trailer").as_deref(),
    Some("t1"),
    "trailers={:?}",
    resp.trailers
  );
  let resp = h3_exchange(ts.https_port, &ts.certs, "HEAD", "/echo", &[], &[], &[]).await;
  assert_eq!(resp.status, 200);
  assert!(resp.body.is_empty());
  let resp = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/no-content",
    &[],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 204);
  assert!(resp.body.is_empty());
  let resp = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/not-modified",
    &[],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 304);
  assert!(resp.body.is_empty());

  // Inspector 记录 protocol=h3 与响应头
  let events = ts
    .core
    .inspector_handle()
    .query(&intrax_control::inspector::InspectorQuery::default());
  assert!(!events.events.is_empty());
  assert!(
    events
      .events
      .iter()
      .all(|e| e.protocol.as_deref() == Some("h3"))
  );
  let prom = ts.core.http_upstream_prometheus();
  assert!(prom.contains("intrax_http3_enabled 1"));
  assert!(prom.contains("intrax_http3_connections_total{result=\"accepted\"} "));
  assert!(!prom.contains("intrax_http3_connections_total{result=\"accepted\"} 0\n"));
}

// ---------- 上游测试后端 ----------

struct KeepAliveBackend {
  port: u16,
  connections: Arc<AtomicU64>,
  requests: Arc<AtomicU64>,
}

async fn keepalive_read_head(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<String> {
  loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      let head = String::from_utf8_lossy(&buf[..pos]).to_string();
      buf.drain(..pos + 4);
      return Some(head);
    }
    let mut tmp = [0u8; 2048];
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
    if buf.len() > 65536 {
      return None;
    }
  }
}

async fn keepalive_drain_body(stream: &mut TcpStream, buf: &mut Vec<u8>, head: &str) {
  let lower = head.to_ascii_lowercase();
  if lower.contains("transfer-encoding: chunked") {
    let mut dq: VecDeque<u8> = buf.drain(..).collect();
    let _ = decode_chunked(stream, &mut dq).await;
    buf.extend(dq);
  } else if let Some(n) = head.lines().find_map(|l| {
    let (k, v) = l.split_once(':')?;
    if k.eq_ignore_ascii_case("content-length") {
      v.trim().parse::<usize>().ok()
    } else {
      None
    }
  }) {
    let mut dq: VecDeque<u8> = buf.drain(..).collect();
    let _ = read_n(stream, &mut dq, n).await;
    buf.extend(dq);
  }
}

async fn spawn_keepalive_h1_backend() -> KeepAliveBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let connections = Arc::new(AtomicU64::new(0));
  let requests = Arc::new(AtomicU64::new(0));
  let conns = connections.clone();
  let reqs = requests.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let conns = conns.clone();
      let reqs = reqs.clone();
      tokio::spawn(async move {
        conns.fetch_add(1, Ordering::SeqCst);
        let mut buf: Vec<u8> = Vec::new();
        loop {
          let Some(head) = keepalive_read_head(&mut stream, &mut buf).await else {
            return;
          };
          reqs.fetch_add(1, Ordering::SeqCst);
          keepalive_drain_body(&mut stream, &mut buf, &head).await;
          let want_close = head.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
              k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("close")
            })
          });
          let resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\npool!";
          if stream.write_all(resp.as_bytes()).await.is_err() || want_close {
            return;
          }
        }
      });
    }
  });
  KeepAliveBackend {
    port,
    connections,
    requests,
  }
}

async fn spawn_h2c_backend() -> u16 {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
          return;
        };
        while let Some(item) = conn.accept().await {
          let Ok((req, mut respond)) = item else {
            break;
          };
          tokio::spawn(async move {
            let is_grpc = req
              .headers()
              .get("content-type")
              .and_then(|v| v.to_str().ok())
              .is_some_and(|v| v.starts_with("application/grpc"));
            let path = req.uri().path().to_string();
            let mut recv = req.into_body();
            let mut body = Vec::new();
            while let Some(chunk) = recv.data().await {
              match chunk {
                Ok(bytes) => {
                  let len = bytes.len();
                  let _ = recv.flow_control().release_capacity(len);
                  body.extend_from_slice(&bytes);
                }
                Err(_) => break,
              }
            }
            if is_grpc {
              let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
              let Ok(mut send) = respond.send_response(resp, false) else {
                return;
              };
              if !body.is_empty() {
                let _ = send.send_data(Bytes::from(body), false);
              }
              let mut trailers = http::HeaderMap::new();
              trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
              trailers.insert("x-backend-trailer", http::HeaderValue::from_static("ok"));
              let _ = send.send_trailers(trailers);
            } else {
              let payload = if path == "/h2" {
                b"h2-ok".to_vec()
              } else {
                b"h2-body".to_vec()
              };
              let resp = http::Response::builder()
                .status(200)
                .header("content-length", payload.len().to_string())
                .body(())
                .unwrap();
              let Ok(mut send) = respond.send_response(resp, false) else {
                return;
              };
              let _ = send.send_data(Bytes::from(payload), true);
            }
          });
        }
      });
    }
  });
  port
}

async fn spawn_tls_h1_backend(certs: &TestCerts) -> u16 {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let mut tls = rustls::ServerConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )
    .unwrap();
  tls.alpn_protocols = vec![b"http/1.1".to_vec()];
  let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let acceptor = acceptor.clone();
      tokio::spawn(async move {
        let Ok(mut tls) = acceptor.accept(stream).await else {
          return;
        };
        let mut buf = [0u8; 4096];
        let mut total = Vec::new();
        loop {
          if let Some(pos) = total.windows(4).position(|w| w == b"\r\n\r\n") {
            let _ = pos;
            break;
          }
          let n = match tls.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
          };
          total.extend_from_slice(&buf[..n]);
        }
        let _ = tls
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ntls-ok")
          .await;
        let _ = tls.shutdown().await;
      });
    }
  });
  port
}

fn rule(value: TunnelAccessRule) -> AccessConfig {
  let mut tunnels = BTreeMap::new();
  tunnels.insert("https:localhost".to_string(), value);
  AccessConfig {
    tunnels,
    ..Default::default()
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_upstream_pool_h2c_grpc_tls_and_502() {
  // h1 keep-alive 池复用与 Inspector upstream_reused
  let ka = spawn_keepalive_h1_backend().await;
  let inspector = InspectorConfig {
    enabled: true,
    max_events: 50,
    capture_headers: true,
    strip_query: true,
  };
  let ts = spawn_server(
    vec![https_tunnel("localhost", ka.port)],
    rule(TunnelAccessRule {
      upstream_pool: UpstreamPoolToggle::On,
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    inspector.clone(),
  )
  .await;
  for _ in 0..2 {
    let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"pool!");
  }
  let events = ts
    .core
    .inspector_handle()
    .query(&intrax_control::inspector::InspectorQuery::default());
  assert!(
    events.events.iter().any(|e| e.upstream_reused),
    "expected upstream_reused in events"
  );
  assert_eq!(ka.requests.load(Ordering::SeqCst), 2);
  assert_eq!(ka.connections.load(Ordering::SeqCst), 1);

  // h2c 上游：普通 GET + gRPC 流与 trailers
  let h2_port = spawn_h2c_backend().await;
  let ts2 = spawn_server(
    vec![https_tunnel("localhost", h2_port)],
    rule(TunnelAccessRule {
      upstream_http2: true,
      upstream_pool: UpstreamPoolToggle::On,
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    inspector,
  )
  .await;
  let r = h3_exchange(ts2.https_port, &ts2.certs, "GET", "/h2", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"h2-ok");
  let r = h3_exchange(
    ts2.https_port,
    &ts2.certs,
    "POST",
    "/grpc",
    &[("content-type", "application/grpc"), ("te", "trailers")],
    &[b"grpc-", b"h3"],
    &[("x-req-trailer", "req1")],
  )
  .await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"grpc-h3");
  assert_eq!(r.trailer("grpc-status").as_deref(), Some("0"));
  assert_eq!(r.trailer("x-backend-trailer").as_deref(), Some("ok"));

  // 上游 TLS（SNI + CA）
  let backend_certs = generate_test_certs();
  let backend_port = spawn_tls_h1_backend(&backend_certs).await;
  let ca_dir = temp_dir("upstream-ca");
  let ca_path = ca_dir.join("ca.crt");
  std::fs::write(
    &ca_path,
    pem_block("CERTIFICATE", backend_certs.ca_der.as_ref()),
  )
  .unwrap();
  let ts3 = spawn_server(
    vec![https_tunnel("localhost", backend_port)],
    rule(TunnelAccessRule {
      upstream_scheme: UpstreamScheme::Https,
      upstream_sni: Some("localhost".into()),
      upstream_ca_cert_path: Some(ca_path.to_string_lossy().into_owned()),
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  let r = h3_exchange(ts3.https_port, &ts3.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"tls-ok");

  // 上游拒绝连接 -> 502
  let dead_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
  };
  let ts4 = spawn_server(
    vec![https_tunnel("localhost", dead_port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  let r = h3_exchange(ts4.https_port, &ts4.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 502);
  let _ = ca_dir;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_policy_cidr_method_rate_basic_and_header_policy() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    rule(TunnelAccessRule {
      deny_cidrs: vec!["127.0.0.1/32".into()],
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig {
      enabled: true,
      max_events: 100,
      capture_headers: true,
      strip_query: true,
    },
  )
  .await;
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 403);

  // allow_methods
  ts.core.set_access_config(rule(TunnelAccessRule {
    allow_methods: vec!["GET".into(), "POST".into()],
    ..Default::default()
  }));
  let r = h3_exchange(ts.https_port, &ts.certs, "DELETE", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 405);
  assert_eq!(r.header("allow").as_deref(), Some("GET, POST"));

  // 每访客限速 429 + Retry-After
  ts.core.set_access_config(rule(TunnelAccessRule {
    rate_limit_rps: 1,
    rate_limit_burst: 1,
    ..Default::default()
  }));
  let r1 = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  let r2 = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r2.status, 429);
  assert_eq!(r2.header("retry-after").as_deref(), Some("1"));

  // Basic Auth
  let hash = bcrypt::hash("secret", 4).unwrap();
  ts.core.set_access_config(rule(TunnelAccessRule {
    basic_auth_user: Some("guest".into()),
    basic_auth_password_hash: Some(hash),
    ..Default::default()
  }));
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 401);
  assert!(r.header("www-authenticate").is_some());
  let auth = format!("Basic {}", {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode("guest:secret")
  });
  let r = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[("authorization", auth.as_str())],
    &[],
    &[],
  )
  .await;
  assert_eq!(r.status, 200);

  // Header 策略 + X-Request-Id
  ts.core.set_access_config(rule(TunnelAccessRule {
    set_request_headers: [("X-Env".to_string(), "prod".to_string())]
      .into_iter()
      .collect(),
    remove_request_headers: vec!["x-remove".into()],
    set_response_headers: [("X-Frame-Options".to_string(), "DENY".to_string())]
      .into_iter()
      .collect(),
    remove_response_headers: vec!["X-Upstream".into()],
    ..Default::default()
  }));
  let r = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[("x-remove", "1"), ("x-keep", "2")],
    &[],
    &[],
  )
  .await;
  assert_eq!(r.status, 200);
  assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
  assert!(r.header("x-upstream").is_none());
  assert_eq!(r.header("x-request-id").map(|v| v.len()), Some(16));
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.0.contains("X-Env: prod\r\n"), "head={}", rec.0);
  assert!(rec.0.to_ascii_lowercase().contains("x-keep: 2\r\n"));
  assert!(!rec.0.to_ascii_lowercase().contains("x-remove:"));
}

// ---------- HTTPS h1/h2 访客辅助与 Alt-Svc ----------

fn tls_client_config(ca: &TestCerts, alpn: &[u8]) -> Arc<rustls::ClientConfig> {
  let mut roots = rustls::RootCertStore::empty();
  roots.add(ca.ca_der.clone()).unwrap();
  let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
  cfg.alpn_protocols = vec![alpn.to_vec()];
  Arc::new(cfg)
}

async fn https_h1_raw(port: u16, ca: &TestCerts, host: &str, path: &str) -> String {
  let work = async {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(tls_client_config(ca, b"http/1.1"))
      .connect(name, tcp)
      .await
      .unwrap();
    tls
      .write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
      )
      .await
      .unwrap();
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
  };
  tokio::time::timeout(Duration::from_secs(10), work)
    .await
    .expect("https_h1_raw timed out")
}

async fn https_h2_headers(port: u16, ca: &TestCerts, path: &str) -> (u16, Vec<(String, String)>) {
  let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
  let tls = tokio_rustls::TlsConnector::from(tls_client_config(ca, b"h2"))
    .connect(name, tcp)
    .await
    .unwrap();
  let (send_req, conn) = h2::client::handshake(tls).await.unwrap();
  let conn_task = tokio::spawn(async move {
    let _ = conn.await;
  });
  let work = async {
    let mut ready = send_req.ready().await.unwrap();
    let req = http::Request::builder()
      .method("GET")
      .uri(format!("https://localhost{path}"))
      .body(())
      .unwrap();
    let (fut, _send) = ready.send_request(req, true).unwrap();
    let resp = fut.await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp
      .headers()
      .iter()
      .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
      .collect();
    (status, headers)
  };
  let result = tokio::time::timeout(Duration::from_secs(10), work)
    .await
    .expect("https_h2_headers timed out");
  conn_task.abort();
  result
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
  headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case(name))
    .map(|(_, v)| v.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_alt_svc_injection_conditions_and_preservation() {
  let backend = spawn_h1_backend().await;
  let http_port = alloc_port();
  let plain_tunnel = TunnelSpec {
    tunnel_type: TunnelType::Http,
    local_host: "127.0.0.1".into(),
    local_port: backend.port,
    public_port: None,
    domain: Some("plain.example.com".into()),
    tls_terminate: false,
    group: None,
    extra: vec![],
  };
  let ts = spawn_server_with(
    vec![https_tunnel("localhost", backend.port), plain_tunnel],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
    |cfg| cfg.http_port = Some(http_port),
  )
  .await;
  let expected = format!("h3=\":{}\"; ma=86400", ts.https_port);

  // HTTPS h1
  let raw = https_h1_raw(ts.https_port, &ts.certs, "localhost", "/hello").await;
  assert!(raw.contains("HTTP/1.1 200"), "raw={raw}");
  assert!(
    raw
      .to_ascii_lowercase()
      .contains(&format!("alt-svc: {}", expected.to_ascii_lowercase())),
    "missing Alt-Svc in h1 response: {raw}"
  );
  // HTTPS h2
  let (status, headers) = https_h2_headers(ts.https_port, &ts.certs, "/hello").await;
  assert_eq!(status, 200);
  assert_eq!(
    header_value(&headers, "alt-svc").as_deref(),
    Some(expected.as_str())
  );
  // 已有 Alt-Svc 不覆盖
  let raw = https_h1_raw(ts.https_port, &ts.certs, "localhost", "/existing-altsvc").await;
  assert!(raw.contains("Alt-Svc: h2=\":9443\""), "raw={raw}");
  assert!(!raw.contains(&format!("Alt-Svc: {expected}")), "raw={raw}");
  let (status, headers) = https_h2_headers(ts.https_port, &ts.certs, "/existing-altsvc").await;
  assert_eq!(status, 200);
  assert_eq!(
    header_value(&headers, "alt-svc").as_deref(),
    Some("h2=\":9443\"")
  );
  // h3 响应自身不追加 Alt-Svc
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  assert!(r.header("alt-svc").is_none());

  // plain HTTP 不追加
  {
    let work = async {
      let mut tcp = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
      tcp
        .write_all(b"GET /hello HTTP/1.1\r\nHost: plain.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
      let mut out = Vec::new();
      tcp.read_to_end(&mut out).await.unwrap();
      String::from_utf8_lossy(&out).to_ascii_lowercase()
    };
    let text = tokio::time::timeout(Duration::from_secs(10), work)
      .await
      .expect("plain http read timed out");
    assert!(text.contains("http/1.1 200"), "{text}");
    assert!(!text.contains("alt-svc"), "{text}");
  }

  // remove_response_headers 抑制
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "https:localhost".to_string(),
    TunnelAccessRule {
      remove_response_headers: vec!["Alt-Svc".into()],
      ..Default::default()
    },
  );
  ts.core.set_access_config(AccessConfig {
    tunnels,
    ..Default::default()
  });
  let raw = https_h1_raw(ts.https_port, &ts.certs, "localhost", "/hello").await;
  assert!(!raw.to_ascii_lowercase().contains("alt-svc"), "raw={raw}");
  let (_, headers) = https_h2_headers(ts.https_port, &ts.certs, "/hello").await;
  assert!(header_value(&headers, "alt-svc").is_none());

  // advertise_alt_svc=false
  let ts_off = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      advertise_alt_svc: false,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  let raw = https_h1_raw(ts_off.https_port, &ts_off.certs, "localhost", "/hello").await;
  assert!(!raw.to_ascii_lowercase().contains("alt-svc"), "raw={raw}");

  // enabled=false 不绑定 UDP，也不追加
  let disabled_port = alloc_port();
  let ts_disabled = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: false,
      ..Default::default()
    },
    Some(disabled_port),
    InspectorConfig::default(),
  )
  .await;
  assert!(!ts_disabled.core.http3_state().is_listening());
  let raw = https_h1_raw(
    ts_disabled.https_port,
    &ts_disabled.certs,
    "localhost",
    "/hello",
  )
  .await;
  assert!(!raw.to_ascii_lowercase().contains("alt-svc"), "raw={raw}");
  // 端口仍可被其他进程绑定，证明未监听 UDP
  let _probe = tokio::net::UdpSocket::bind(("127.0.0.1", disabled_port))
    .await
    .expect("disabled http3 must not bind UDP port");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_max_connections_idle_timeout_and_shutdown() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      max_connections: 1,
      idle_timeout_secs: 5,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  let state = ts.core.http3_state();
  let (mut driver, _send_request, _endpoint, first_conn) =
    open_h3_connection(ts.https_port, &ts.certs).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  // 等待连接计数可见
  let mut ok = false;
  for _ in 0..200 {
    if state.status().active_connections == 1 {
      ok = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(ok, "active connections did not become 1");

  // 第二个连接应被 refuse
  let mut endpoint2 = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
  endpoint2.set_default_client_config(h3_client_config(&ts.certs));
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ts.https_port);
  let second = tokio::time::timeout(
    Duration::from_secs(2),
    endpoint2.connect(addr, "localhost").unwrap(),
  )
  .await;
  assert!(
    matches!(second, Ok(Err(_)) | Err(_)),
    "second connection should be refused"
  );
  let mut rejected = false;
  for _ in 0..200 {
    if state.status().rejected_connections >= 1 {
      rejected = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(rejected, "rejected_connections not incremented");

  // 第一个连接关闭后释放 permit
  first_conn.close(quinn::VarInt::from_u32(0), b"test-close");
  let mut released = false;
  for _ in 0..300 {
    if state.status().active_connections == 0 {
      released = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(released, "active_connections did not return to 0");
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  for _ in 0..300 {
    if state.status().active_connections == 0 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }

  // 空闲超时：新连接静默等待 >= idle_timeout_secs 后服务端关闭
  let (_d2, _s2, _e2, conn2) = open_h3_connection(ts.https_port, &ts.certs).await;
  conn2.closed().await;
  for _ in 0..100 {
    if state.status().active_connections == 0 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let status = state.status();
  assert_eq!(status.active_connections, 0);
  drive.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_bind_failure_and_graceful_shutdown_signal() {
  let backend = spawn_h1_backend().await;
  let certs = generate_test_certs();
  let dir = temp_dir("lifecycle");
  let (https_cert, https_key) = write_cert_files(&dir, &certs);

  // 1) UDP 端口被占用 -> 启动失败
  let occupied = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
  let occupied_port = occupied.local_addr().unwrap().port();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, _ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  // Windows 上 UDP 端口共享/通配绑定语义与 Unix 不同，改用不可绑定的本机地址触发同样的启动失败路径。
  let bind_addr = if cfg!(windows) {
    "192.0.2.1"
  } else {
    "127.0.0.1"
  };
  let cfg = ServerConfig {
    bind: bind_addr.into(),
    token: "v013".into(),
    https_port: Some(occupied_port),
    https_cert_path: https_cert.clone(),
    https_key_path: https_key.clone(),
    http3: Http3Config {
      enabled: true,
      port: occupied_port,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  let err = tokio::time::timeout(
    Duration::from_secs(3),
    Server::new(cfg).run(Box::new(c_acc), Box::new(d_acc)),
  )
  .await
  .expect("run should fail immediately")
  .unwrap_err();
  let msg = err.to_string();
  assert!(msg.contains("bind http3 udp"), "err={msg}");
  drop(occupied);

  // 2) 优雅关闭：停止监听并关闭 QUIC/HTTP3 连接
  let port = alloc_port();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let cfg = ServerConfig {
    token: "v013".into(),
    https_port: Some(port),
    https_cert_path: https_cert,
    https_key_path: https_key,
    http3: Http3Config {
      enabled: true,
      port,
      ..Default::default()
    },
    access: rule(TunnelAccessRule::default()),
    ..ServerConfig::default()
  };
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "v013".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![https_tunnel("localhost", backend.port)],
    ..Default::default()
  };
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let server = Server::new(cfg);
  let core = server.core_handle();
  let state = core.http3_state();
  let server_task = tokio::spawn(async move {
    server
      .run_with_shutdown(Box::new(c_acc), Box::new(d_acc), shutdown_rx)
      .await
  });
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..300 {
    if !core.tunnels().await.is_empty() && state.is_listening() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let r = h3_exchange(port, &certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  shutdown_tx.send(true).unwrap();
  let res = tokio::time::timeout(Duration::from_secs(8), server_task)
    .await
    .expect("server shutdown timed out")
    .unwrap();
  assert!(res.is_ok(), "server run err: {res:?}");
  for _ in 0..200 {
    if !state.is_listening() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(!state.is_listening());
  // 关闭后新连接失败
  let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
  endpoint.set_default_client_config(h3_client_config(&certs));
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
  let attempt = tokio::time::timeout(
    Duration::from_millis(800),
    endpoint.connect(addr, "localhost").unwrap(),
  )
  .await;
  assert!(matches!(attempt, Ok(Err(_)) | Err(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_certificate_reload_and_failure_keeps_old_config() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  let state = ts.core.http3_state();
  let reload = state.reload_handle().unwrap();
  let transport = intrax_io::cert::http3_transport_config(128, 30);

  // 旧连接保持可用
  let (mut driver, mut send_request, _endpoint, old_conn) =
    open_h3_connection(ts.https_port, &ts.certs).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  async fn old_req(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
  ) -> u16 {
    let req = http::Request::builder()
      .method("GET")
      .uri("https://localhost/hello")
      .body(())
      .unwrap();
    let mut stream = send_request.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    let status = resp.status().as_u16();
    while stream.recv_data().await.unwrap().is_some() {}
    status
  }
  assert_eq!(old_req(&mut send_request).await, 200);

  // 写入新证书 B（不同 CA）并重建配置 -> 新连接看到 B
  let certs_b = generate_test_certs();
  let (cert_b, key_b) = write_cert_files(&ts._dir, &certs_b);
  let cfg_b = intrax_io::cert::http3_server_config_from_pem_with_transport(
    Path::new(&cert_b),
    Path::new(&key_b),
    transport.clone(),
  )
  .unwrap();
  reload.set_server_config(cfg_b);
  // 旧连接仍可继续请求
  assert_eq!(old_req(&mut send_request).await, 200);
  // 旧 CA 的新握手失败
  let mut endpoint_old = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
  endpoint_old.set_default_client_config(h3_client_config(&ts.certs));
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), ts.https_port);
  let old_attempt = tokio::time::timeout(
    Duration::from_millis(1200),
    endpoint_old.connect(addr, "localhost").unwrap(),
  )
  .await;
  assert!(
    matches!(old_attempt, Ok(Err(_)) | Err(_)),
    "old CA handshake should fail after reload"
  );
  // 新 CA 成功
  let r = h3_exchange(ts.https_port, &certs_b, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);

  // 破坏证书文件：构建失败保留旧配置，新 CA 仍成功
  std::fs::write(&key_b, b"not a pem").unwrap();
  assert!(
    intrax_io::cert::http3_server_config_from_pem_with_transport(
      Path::new(&cert_b),
      Path::new(&key_b),
      transport,
    )
    .is_err()
  );
  let r = h3_exchange(ts.https_port, &certs_b, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 200);
  old_conn.close(quinn::VarInt::from_u32(0), b"done");
  drive.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_connect_and_extended_connect_rejected() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
  )
  .await;
  // 标准 CONNECT -> 405
  let r = h3_exchange(ts.https_port, &ts.certs, "CONNECT", "/", &[], &[], &[]).await;
  assert_eq!(r.status, 405, "headers={:?}", r.headers);
  // Extended CONNECT (:protocol=websocket) -> 501
  let (mut driver, mut send_request, _endpoint, _conn) =
    open_h3_connection(ts.https_port, &ts.certs).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  let mut req = http::Request::builder()
    .method("CONNECT")
    .uri("https://localhost/ws")
    .body(())
    .unwrap();
  req.extensions_mut().insert(h3::ext::Protocol::WEBSOCKET);
  let mut stream = send_request.send_request(req).await.unwrap();
  tokio::time::sleep(Duration::from_millis(25)).await;
  if let Err(err) = stream.finish().await {
    match err {
      h3::error::StreamError::RemoteTerminate { code, .. } if code.value() == 0 => {}
      other => panic!("extended CONNECT request finish failed: {other:?}"),
    }
  }
  let resp = stream.recv_response().await.unwrap();
  assert_eq!(resp.status().as_u16(), 501);
  drive.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_share_link_redeem_and_session_cookie() {
  let backend = spawn_h1_backend().await;
  let share_dir = temp_dir("share");
  let registry = share_dir.join("shares.json");
  let ts = spawn_server_with(
    vec![https_tunnel("localhost", backend.port)],
    rule(TunnelAccessRule {
      require_share: true,
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
    |cfg| {
      cfg.share.enabled = true;
      cfg.share.registry_file = registry.to_string_lossy().into_owned();
    },
  )
  .await;
  let shares = ts.core.share_service_handle().unwrap();
  let created = shares
    .create(
      intrax_control::share::CreateShareInput {
        tunnel: "https:localhost".into(),
        label: Some("h3".into()),
        path_prefix: None,
        ttl_secs: 300,
        max_uses: None,
        created_by: "test".into(),
      },
      intrax_control::state::now_unix(),
    )
    .unwrap();
  let share_path = created
    .url
    .split("localhost")
    .nth(1)
    .unwrap_or(created.url.as_str());
  // 没有会话 cookie -> 401
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 401);
  // 兑换分享链接 -> 302 + Set-Cookie
  let r = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    share_path,
    &[("host", "localhost")],
    &[],
    &[],
  )
  .await;
  assert_eq!(r.status, 302, "headers={:?}", r.headers);
  let cookie = r
    .header("set-cookie")
    .expect("set-cookie missing")
    .split(';')
    .next()
    .unwrap()
    .to_string();
  assert!(cookie.starts_with("intrax_share="), "cookie={cookie}");
  // 携带会话 cookie 访问目标路径
  let r = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[("cookie", cookie.as_str())],
    &[],
    &[],
  )
  .await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"hello");
  let _ = share_dir;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_oidc_redirect_and_reserved_login_endpoint() {
  let backend = spawn_h1_backend().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let idp_addr = listener.local_addr().unwrap();
  let issuer = format!("http://{idp_addr}");
  let issuer_c = issuer.clone();
  let idp_task = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let issuer = issuer_c.clone();
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let body = serde_json::json!({
          "issuer": issuer,
          "authorization_endpoint": format!("{issuer}/authorize"),
          "token_endpoint": format!("{issuer}/token"),
          "jwks_uri": format!("{issuer}/jwks"),
        })
        .to_string();
        let resp = format!(
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });
  let ts = spawn_server_with(
    vec![https_tunnel("localhost", backend.port)],
    rule(TunnelAccessRule {
      require_oidc: true,
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig::default(),
    |cfg| {
      cfg.oidc.enabled = true;
      cfg.oidc.issuer_url = issuer.clone();
      cfg.oidc.client_id = "intrax-h3".into();
      cfg.oidc.scopes = vec!["openid".into()];
    },
  )
  .await;
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 302);
  assert_eq!(
    r.header("location").as_deref(),
    Some("/.well-known/intrax/oidc/login?next=%2Fhello")
  );
  let r = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/.well-known/intrax/oidc/login?next=%2Fhello",
    &[],
    &[],
    &[],
  )
  .await;
  assert_eq!(r.status, 302, "headers={:?}", r.headers);
  let loc = r.header("location").unwrap();
  assert!(
    loc.starts_with(&format!("{issuer}/authorize?")),
    "loc={loc}"
  );
  assert!(loc.contains("client_id=intrax-h3"), "loc={loc}");
  assert!(
    loc.contains("redirect_uri=https%3A%2F%2Flocalhost%2F.well-known%2Fintrax%2Foidc%2Fcallback"),
    "loc={loc}"
  );
  idp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_client_reset_cancels_inflight_request_and_connection_stays_usable() {
  let backend = spawn_h1_backend().await;
  let ts = spawn_server(
    vec![https_tunnel("localhost", backend.port)],
    AccessConfig::default(),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: true,
    },
  )
  .await;
  let state = ts.core.http3_state();
  let (mut driver, mut send_request, _endpoint, conn) =
    open_h3_connection(ts.https_port, &ts.certs).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  let req = http::Request::builder()
    .method("POST")
    .uri("https://localhost/echo")
    .header("content-length", "1000000")
    .body(())
    .unwrap();
  let mut stream = send_request.send_request(req).await.unwrap();
  stream
    .send_data(Bytes::from_static(b"partial-body"))
    .await
    .unwrap();
  let mut saw_stream = false;
  for _ in 0..200 {
    if state.status().active_streams >= 1 {
      saw_stream = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(saw_stream, "server did not observe in-flight h3 stream");
  // 访客流 reset（取消请求体）；服务端应中止上游转发并释放活跃流。
  stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
  stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
  drop(stream);
  let mut released = false;
  for _ in 0..300 {
    if state.status().active_streams == 0 {
      released = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(released, "active h3 stream was not released after reset");
  assert_eq!(state.status().active_connections, 1);

  // 同一 QUIC/h3 连接上后续普通请求仍成功（取消仅影响该流）。
  let req2 = http::Request::builder()
    .method("GET")
    .uri("https://localhost/hello")
    .body(())
    .unwrap();
  let mut stream2 = send_request.send_request(req2).await.unwrap();
  stream2.finish().await.unwrap();
  let resp = stream2.recv_response().await.unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let mut body = Vec::new();
  while let Some(mut chunk) = stream2.recv_data().await.unwrap() {
    let len = chunk.remaining();
    body.extend_from_slice(&chunk.copy_to_bytes(len));
  }
  assert_eq!(body, b"hello");
  let events = ts
    .core
    .inspector_handle()
    .query(&intrax_control::inspector::InspectorQuery::default());
  assert!(
    events
      .events
      .iter()
      .any(|e| e.protocol.as_deref() == Some("h3"))
  );

  conn.close(quinn::VarInt::from_u32(0), b"done");
  drive.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_graceful_shutdown_completes_inflight_request() {
  let backend = spawn_h1_backend().await;
  let certs = generate_test_certs();
  let dir = temp_dir("h3-drain");
  let (https_cert, https_key) = write_cert_files(&dir, &certs);
  let port = alloc_port();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let cfg = ServerConfig {
    token: "v0132".into(),
    https_port: Some(port),
    https_cert_path: https_cert,
    https_key_path: https_key,
    http3: Http3Config {
      enabled: true,
      port,
      ..Default::default()
    },
    access: rule(TunnelAccessRule::default()),
    ..ServerConfig::default()
  };
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "v0132".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![https_tunnel("localhost", backend.port)],
    ..Default::default()
  };
  let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
  let server = Server::new(cfg);
  let core = server.core_handle();
  let state = core.http3_state();
  let server_task = tokio::spawn(async move {
    server
      .run_with_shutdown(Box::new(c_acc), Box::new(d_acc), shutdown_rx)
      .await
  });
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..400 {
    if !core.tunnels().await.is_empty() && state.is_listening() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(state.is_listening());
  let (mut driver, mut send_request, _endpoint, _conn) = open_h3_connection(port, &certs).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  let req = http::Request::builder()
    .method("GET")
    .uri("https://localhost/slow")
    .body(())
    .unwrap();
  let mut stream = send_request.send_request(req).await.unwrap();
  stream.finish().await.unwrap();
  // 等请求真正转发到上游后端（后端已记录请求并进入 400ms 延迟），再触发优雅关闭。
  let mut inflight = false;
  for _ in 0..200 {
    let forwarded = backend
      .records
      .lock()
      .unwrap()
      .iter()
      .any(|(head, _)| head.starts_with("GET /slow "));
    if forwarded && state.status().active_streams >= 1 {
      inflight = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(
    inflight,
    "expected in-flight h3 request forwarded to backend"
  );
  shutdown_tx.send(true).unwrap();
  let resp = tokio::time::timeout(Duration::from_secs(3), stream.recv_response())
    .await
    .expect("graceful drain did not deliver response in time")
    .unwrap();
  assert_eq!(resp.status().as_u16(), 200);
  let mut body = Vec::new();
  while let Some(mut chunk) = stream.recv_data().await.unwrap() {
    let len = chunk.remaining();
    body.extend_from_slice(&chunk.copy_to_bytes(len));
  }
  assert_eq!(body, b"slow");
  let res = tokio::time::timeout(Duration::from_secs(8), server_task)
    .await
    .expect("server shutdown timed out")
    .unwrap();
  assert!(res.is_ok(), "server run error: {res:?}");
  for _ in 0..300 {
    if !state.is_listening() && state.status().active_streams == 0 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(!state.is_listening());
  assert_eq!(state.status().active_streams, 0);
  drive.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_oidc_full_login_callback_session_spoof_and_logout() {
  let backend = spawn_h1_backend().await;
  let idp = support::mock_idp::MockIdp::start().await;
  let env_name = format!("INTRAX_TEST_H3_OIDC_SECRET_{}", std::process::id());
  unsafe {
    std::env::set_var(&env_name, "s3cret");
  }
  let ts = spawn_server_with(
    vec![https_tunnel("localhost", backend.port)],
    rule(TunnelAccessRule {
      require_oidc: true,
      ..Default::default()
    }),
    Http3Config {
      enabled: true,
      ..Default::default()
    },
    None,
    InspectorConfig {
      enabled: true,
      max_events: 100,
      capture_headers: true,
      strip_query: true,
    },
    |cfg| {
      cfg.oidc.enabled = true;
      cfg.oidc.issuer_url = idp.issuer().to_string();
      cfg.oidc.client_id = "client-1".into();
      cfg.oidc.client_secret_env = Some(env_name.clone());
      cfg.oidc.scopes = vec!["openid".into(), "email".into()];
      cfg.oidc.allowed_domains = vec!["example.com".into()];
      cfg.oidc.allowed_groups = vec!["devs".into()];
      cfg.oidc.session_ttl_secs = 600;
      cfg.oidc.max_sessions = 100;
    },
  )
  .await;
  let r = h3_exchange(ts.https_port, &ts.certs, "GET", "/hello", &[], &[], &[]).await;
  assert_eq!(r.status, 302);
  let login_loc = r.header("location").unwrap();
  assert_eq!(login_loc, "/.well-known/intrax/oidc/login?next=%2Fhello");
  assert!(
    r.header("cache-control")
      .is_some_and(|v| v.contains("no-store"))
  );
  let login = h3_exchange(ts.https_port, &ts.certs, "GET", &login_loc, &[], &[], &[]).await;
  assert_eq!(login.status, 302, "headers={:?}", login.headers);
  let auth_url = login.header("location").unwrap();
  assert!(
    auth_url.starts_with(&format!("{}/authorize?", idp.issuer())),
    "auth_url={auth_url}"
  );
  let query = auth_url.split_once('?').map(|(_, q)| q).unwrap();
  let params = intrax_control::oidc::parse_query_map(Some(query));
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
    Some("https://localhost/.well-known/intrax/oidc/callback")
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
  let challenge = params.get("code_challenge").cloned().unwrap();
  assert_eq!(challenge.len(), 43);
  idp.set_login(challenge, nonce, "alice@example.com", &["devs"]);

  let callback_path = format!("/.well-known/intrax/oidc/callback?code=test-code&state={state}");
  let cb = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    &callback_path,
    &[],
    &[],
    &[],
  )
  .await;
  assert_eq!(cb.status, 302, "headers={:?}", cb.headers);
  assert_eq!(cb.header("location").as_deref(), Some("/hello"));
  let set_cookie = cb.header("set-cookie").unwrap();
  assert!(set_cookie.contains("HttpOnly"));
  assert!(set_cookie.contains("SameSite=Lax"));
  assert!(set_cookie.contains("Path=/"));
  assert!(set_cookie.contains("Max-Age=600"));
  assert!(set_cookie.contains("Secure"));
  let pair = set_cookie.split(';').next().unwrap();
  let (cookie_name, sid) = pair.split_once('=').unwrap();
  assert_eq!(cookie_name, "intrax_oidc");
  assert_eq!(idp.token_requests(), 1);
  let expected_basic = {
    use base64::Engine as _;
    format!(
      "Basic {}",
      base64::engine::general_purpose::STANDARD.encode("client-1:s3cret")
    )
  };
  assert_eq!(
    idp.last_auth_header().as_deref(),
    Some(expected_basic.as_str())
  );
  assert_eq!(idp.last_verifier().map(|v| v.len()), Some(86));

  // 携带会话 cookie 访问目标路径，伪造身份头应被剥离并替换为可信身份。
  let cookie_header = format!("intrax_oidc={sid}");
  let page = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[
      ("cookie", cookie_header.as_str()),
      ("x-intrax-oidc-subject", "root"),
      ("x-intrax-oidc-email", "attacker@evil.com"),
      ("x-intrax-oidc-groups", "admin"),
    ],
    &[],
    &[],
  )
  .await;
  assert_eq!(page.status, 200, "headers={:?}", page.headers);
  assert_eq!(page.body, b"hello");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(
    rec.0.contains("X-Forwarded-For: 127.0.0.1\r\n"),
    "{}",
    rec.0
  );
  assert!(rec.0.contains("X-Forwarded-Proto: https\r\n"), "{}", rec.0);
  assert!(
    rec.0.contains("X-Intrax-Oidc-Subject: user-123\r\n"),
    "{}",
    rec.0
  );
  assert!(
    rec.0.contains("X-Intrax-Oidc-Email: alice@example.com\r\n"),
    "{}",
    rec.0
  );
  assert!(
    rec.0.contains("X-Intrax-Oidc-Groups: devs\r\n"),
    "{}",
    rec.0
  );
  assert!(!rec.0.contains("attacker@evil.com"));
  assert!(!rec.0.contains("X-Intrax-Oidc-Subject: root"));
  assert!(!rec.0.contains("X-Intrax-Oidc-Groups: admin"));
  let oidc = ts.core.oidc_service_handle().unwrap();
  let snap = oidc.status_snapshot();
  assert!(snap.enabled);
  assert_eq!(snap.active_sessions, 1);

  // 重放 state 被拒绝（400）。
  let replay = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    &callback_path,
    &[],
    &[],
    &[],
  )
  .await;
  assert_eq!(replay.status, 400);

  // 登出清理会话并清除 cookie；旧 cookie 再次访问触发重新登录。
  let logout = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/.well-known/intrax/oidc/logout",
    &[("cookie", cookie_header.as_str())],
    &[],
    &[],
  )
  .await;
  assert_eq!(logout.status, 200);
  let clear = logout.header("set-cookie").unwrap();
  assert!(clear.starts_with("intrax_oidc=;") && clear.contains("Max-Age=0"));
  assert_eq!(oidc.status_snapshot().active_sessions, 0);
  let after = h3_exchange(
    ts.https_port,
    &ts.certs,
    "GET",
    "/hello",
    &[("cookie", cookie_header.as_str())],
    &[],
    &[],
  )
  .await;
  assert_eq!(after.status, 302);
  assert!(
    after
      .header("location")
      .unwrap()
      .starts_with("/.well-known/intrax/oidc/login?next=")
  );

  // Inspector 脱敏：保留路径不含 code/state，记录 oidc 保留路径为 <redacted>。
  let events = ts
    .core
    .inspector_handle()
    .query(&intrax_control::inspector::InspectorQuery::default());
  assert!(
    events
      .events
      .iter()
      .any(|e| e.path == "/hello" && e.status == Some(200) && e.decision == "allow")
  );
  assert!(
    events
      .events
      .iter()
      .any(|e| e.path == "/.well-known/intrax/oidc/<redacted>")
  );
  for e in &events.events {
    assert!(!e.path.contains("test-code"));
    assert!(!e.path.contains(&state));
  }
  unsafe {
    std::env::remove_var(&env_name);
  }
}

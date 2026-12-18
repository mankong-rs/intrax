//! v0.13 HTTP/3 端到端测试（QUIC + h3 访客终结、转发与策略）。

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_core::config::{AccessConfig, Http3Config, InspectorConfig, ServerConfig};
use intrax_core::{ClientConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, TestCerts, client_tls_config, crypto_provider, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

async fn free_udp_port() -> u16 {
  let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
  let certs = generate_test_certs();
  let dir = temp_dir("server");
  let (https_cert, https_key) = write_cert_files(&dir, &certs);
  let https_port = match maybe_https_port {
    Some(p) => p,
    None => free_udp_port().await,
  };
  let http3 = Http3Config {
    port: https_port,
    ..http3
  };
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let cfg = ServerConfig {
    token: "v013".into(),
    https_port: Some(https_port),
    https_cert_path: https_cert,
    https_key_path: https_key,
    http3,
    access,
    inspector,
    ..ServerConfig::default()
  };
  let acceptor = tokio_rustls::TlsAcceptor::from(
    intrax_io::cert::server_tls_config_visitor_from_pem_with_h2(
      Path::new(&cfg.https_cert_path),
      Path::new(&cfg.https_key_path),
      true,
    )
    .unwrap(),
  );
  let server = Server::new(cfg).with_tls_terminator(acceptor);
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
) {
  let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
  endpoint.set_default_client_config(h3_client_config(ca));
  let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
  let conn = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
  let (driver, send_request) = h3::client::new(h3_quinn::Connection::new(conn))
    .await
    .unwrap();
  (driver, send_request, endpoint)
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
  let (mut driver, mut send_request, _endpoint) = open_h3_connection(port, ca).await;
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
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
  stream.finish().await.unwrap();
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
  drive.abort();
  H3Resp {
    status,
    headers,
    body,
    trailers,
  }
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

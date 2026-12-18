use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use intrax_control::client::Client;
use intrax_control::inspector::InspectorQuery;
use intrax_control::server::Server;
use intrax_core::config::{
  AccessConfig, Http2Config, InspectorConfig, TelemetryConfig, TraceContextMode, TunnelAccessRule,
};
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

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

#[derive(Debug, Clone)]
struct H1Record {
  head: String,
  body: Vec<u8>,
}

struct H1Backend {
  addr: SocketAddr,
  records: Arc<Mutex<Vec<H1Record>>>,
}

async fn read_line_buf(stream: &mut TcpStream, buf: &mut VecDeque<u8>) -> Option<Vec<u8>> {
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

async fn read_exact_buf(
  stream: &mut TcpStream,
  buf: &mut VecDeque<u8>,
  n: usize,
) -> Option<Vec<u8>> {
  while buf.len() < n {
    let mut tmp = [0u8; 4096];
    let got = stream.read(&mut tmp).await.ok()?;
    if got == 0 {
      return None;
    }
    buf.extend(&tmp[..got]);
  }
  Some(buf.drain(..n).collect())
}

async fn decode_chunked_buf(stream: &mut TcpStream, buf: &mut VecDeque<u8>) -> Option<Vec<u8>> {
  let mut out = Vec::new();
  loop {
    let line = read_line_buf(stream, buf).await?;
    let text = String::from_utf8_lossy(&line);
    let size =
      usize::from_str_radix(text.trim_end_matches("\r\n").split(';').next()?.trim(), 16).ok()?;
    if size == 0 {
      loop {
        let trailer = read_line_buf(stream, buf).await?;
        if trailer == b"\r\n" {
          return Some(out);
        }
      }
    }
    let data = read_exact_buf(stream, buf, size).await?;
    out.extend_from_slice(&data);
    let crlf = read_line_buf(stream, buf).await?;
    if crlf != b"\r\n" {
      return None;
    }
  }
}

async fn spawn_h1_backend() -> H1Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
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
          decode_chunked_buf(&mut stream, &mut buf)
            .await
            .unwrap_or_default()
        } else if let Some(n) = head.lines().find_map(|l| {
          let (k, v) = l.split_once(':')?;
          if k.eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
          } else {
            None
          }
        }) {
          read_exact_buf(&mut stream, &mut buf, n)
            .await
            .unwrap_or_default()
        } else {
          Vec::new()
        };
        recs.lock().unwrap().push(H1Record {
          head: head.clone(),
          body: body.clone(),
        });
        let path = head
          .lines()
          .next()
          .and_then(|l| l.split_whitespace().nth(1))
          .unwrap_or("/");
        let resp = match path {
          "/chunked" => {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Backend-Trailer\r\nX-Backend: yes\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Backend-Trailer: t1\r\n\r\n".to_vec()
          }
          "/echo" => {
            let mut out = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Backend: yes\r\nConnection: close\r\n\r\n",
              body.len()
            )
            .into_bytes();
            out.extend_from_slice(&body);
            out
          }
          "/no-content" => {
            b"HTTP/1.1 204 No Content\r\nX-Backend: yes\r\nConnection: close\r\n\r\n".to_vec()
          }
          _ => {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Backend: yes\r\nConnection: close\r\n\r\nok".to_vec()
          }
        };
        let _ = stream.write_all(&resp).await;
      });
    }
  });
  H1Backend { addr, records }
}

// ---------- h2c 上游后端（gRPC 风格） ----------

#[derive(Clone)]
struct H2Record {
  method: String,
  uri: String,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
  trailers: Vec<(String, String)>,
}

struct H2Backend {
  addr: SocketAddr,
  records: Arc<Mutex<Vec<H2Record>>>,
}

async fn spawn_h2_backend() -> H2Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let records = Arc::new(Mutex::new(Vec::new()));
  let recs = records.clone();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let recs = recs.clone();
      tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((request, mut respond)) = result else {
            break;
          };
          let recs = recs.clone();
          tokio::spawn(async move {
            let method = request.method().as_str().to_string();
            let uri = request.uri().to_string();
            let mut headers = Vec::new();
            for (k, v) in request.headers() {
              if let Ok(v) = v.to_str() {
                headers.push((k.as_str().to_string(), v.to_string()));
              }
            }
            let mut recv = request.into_body();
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
            let mut trailers = Vec::new();
            if let Ok(Some(t)) = recv.trailers().await {
              for (k, v) in t.iter() {
                if let Ok(v) = v.to_str() {
                  trailers.push((k.as_str().to_string(), v.to_string()));
                }
              }
            }
            let path = uri
              .find("://")
              .and_then(|i| uri[i + 3..].find('/').map(|j| uri[i + 3 + j..].to_string()))
              .unwrap_or_else(|| uri.clone());
            let is_grpc = path.starts_with("/grpc");
            recs.lock().unwrap().push(H2Record {
              method,
              uri: uri.clone(),
              headers,
              body: body.clone(),
              trailers,
            });
            let mut resp = http::Response::builder().status(200);
            if is_grpc {
              resp = resp
                .header("content-type", "application/grpc")
                .header("x-h2-backend", "yes");
            } else {
              resp = resp
                .header("content-type", "text/plain")
                .header("x-h2-backend", "yes");
            }
            let mut stream = match respond.send_response(resp.body(()).unwrap(), false) {
              Ok(s) => s,
              Err(_) => return,
            };
            if is_grpc {
              let echo = body.clone();
              if !echo.is_empty() {
                let _ = stream.send_data(Bytes::from(echo), false);
              }
              let mut tr = http::HeaderMap::new();
              tr.insert("grpc-status", http::HeaderValue::from_static("0"));
              tr.insert("x-backend-trailer", http::HeaderValue::from_static("ok"));
              let _ = stream.send_trailers(tr);
            } else {
              let payload = if path.ends_with("/h2hello") {
                "h2-ok".to_string()
              } else {
                format!("h2:{}", body.len())
              };
              let _ = stream.send_data(Bytes::from(payload), true);
            }
          });
        }
      });
    }
  });
  H2Backend { addr, records }
}

// ---------- 测试服务与 h2 客户端 ----------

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

async fn spawn_http_server(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
  http2: Http2Config,
  inspector: InspectorConfig,
  telemetry: TelemetryConfig,
) -> (
  u16,
  Arc<intrax_control::inspector::Inspector>,
  intrax_control::server::ServerCore,
) {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let port = free_port().await;
  let cfg = ServerConfig {
    token: "v011".into(),
    http_port: Some(port),
    http2,
    access,
    inspector: inspector.clone(),
    telemetry,
    ..ServerConfig::default()
  };
  let server = Server::new(cfg);
  let core = server.core_handle();
  let inspector_handle = server.inspector_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let expected = tunnels.len();
  let client_cfg = ClientConfig {
    token: "v011".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels,
    ..Default::default()
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..300 {
    if core.tunnels().await.len() >= expected {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  (port, inspector_handle, core)
}

#[derive(Debug)]
struct H2Resp {
  status: u16,
  headers: Vec<(String, String)>,
  body: Vec<u8>,
  trailers: Vec<(String, String)>,
}

impl H2Resp {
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

#[allow(clippy::too_many_arguments)]
async fn h2_exchange_io<S>(
  io: S,
  scheme: &str,
  authority: &str,
  method: &str,
  path: &str,
  headers: &[(&str, &str)],
  body_chunks: &[&[u8]],
  trailers: &[(&str, &str)],
) -> H2Resp
where
  S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
  let (send, conn) = h2::client::handshake(io).await.unwrap();
  let conn_task = tokio::spawn(async move {
    let _ = conn.await;
  });
  let mut send = send.ready().await.unwrap();
  let uri = format!("{scheme}://{authority}{path}");
  let mut builder = http::Request::builder()
    .method(method)
    .uri(uri)
    .version(http::Version::HTTP_2);
  for (k, v) in headers {
    builder = builder.header(*k, *v);
  }
  let req = builder.body(()).unwrap();
  let has_body = !body_chunks.is_empty() || !trailers.is_empty();
  let (resp_fut, mut body_stream) = send.send_request(req, !has_body).unwrap();
  if has_body {
    for (idx, chunk) in body_chunks.iter().enumerate() {
      let last = idx + 1 == body_chunks.len();
      let end = last && trailers.is_empty();
      body_stream
        .send_data(Bytes::copy_from_slice(chunk), end)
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
      body_stream.send_trailers(map).unwrap();
    } else if body_chunks.is_empty() {
      body_stream.send_data(Bytes::new(), true).unwrap();
    }
  }
  let response = tokio::time::timeout(Duration::from_secs(5), resp_fut)
    .await
    .unwrap()
    .unwrap();
  let status = response.status().as_u16();
  let mut resp_headers = Vec::new();
  for (k, v) in response.headers() {
    if let Ok(v) = v.to_str() {
      resp_headers.push((k.as_str().to_string(), v.to_string()));
    }
  }
  let mut recv = response.into_body();
  let mut body = Vec::new();
  while let Some(chunk) = recv.data().await {
    let chunk = chunk.unwrap();
    let len = chunk.len();
    let _ = recv.flow_control().release_capacity(len);
    body.extend_from_slice(&chunk);
  }
  let mut resp_trailers = Vec::new();
  if let Ok(Some(t)) = recv.trailers().await {
    for (k, v) in t.iter() {
      if let Ok(v) = v.to_str() {
        resp_trailers.push((k.as_str().to_string(), v.to_string()));
      }
    }
  }
  conn_task.abort();
  H2Resp {
    status,
    headers: resp_headers,
    body,
    trailers: resp_trailers,
  }
}

async fn h2_exchange(
  port: u16,
  authority: &str,
  method: &str,
  path: &str,
  headers: &[(&str, &str)],
  body_chunks: &[&[u8]],
  trailers: &[(&str, &str)],
) -> H2Resp {
  let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  h2_exchange_io(
    stream,
    "http",
    authority,
    method,
    path,
    headers,
    body_chunks,
    trailers,
  )
  .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_basic_policy_chunked_and_inspector() {
  let backend = spawn_h1_backend().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      allow_methods: vec!["GET".into(), "POST".into()],
      set_response_headers: [("X-Frame-Options".to_string(), "DENY".to_string())]
        .into_iter()
        .collect(),
      ..Default::default()
    },
  );
  let (port, inspector, _core) = spawn_http_server(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig {
      tunnels,
      ..Default::default()
    },
    Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
    InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: true,
    },
    TelemetryConfig::default(),
  )
  .await;

  // 基本 h2c GET：逐请求转发到 HTTP/1.1 上游
  let resp = h2_exchange(
    port,
    "app.example.com",
    "GET",
    "/hello?x=1",
    &[
      ("x-test", "yes"),
      ("x-forwarded-for", "9.9.9.9"),
      ("x-request-id", "spoof"),
      ("user-agent", "h2-tester"),
    ],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"ok");
  let rid = resp.header("x-request-id").unwrap();
  assert_eq!(rid.len(), 16);
  assert_ne!(rid, "spoof");
  assert_eq!(resp.header("x-frame-options").as_deref(), Some("DENY"));
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.head.starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
  assert!(rec.head.contains("Host: app.example.com\r\n"));
  assert!(rec.head.to_ascii_lowercase().contains("x-test: yes\r\n"));
  assert!(rec.head.contains("X-Forwarded-For: 127.0.0.1\r\n"));
  assert!(rec.head.contains("X-Forwarded-Proto: http\r\n"));
  assert!(rec.head.contains(&format!("X-Request-Id: {rid}\r\n")));
  assert!(!rec.head.contains("9.9.9.9"));
  assert!(!rec.head.contains("spoof"));

  // h2 POST 无 content-length -> 上游 chunked 翻译
  let resp = h2_exchange(
    port,
    "app.example.com",
    "POST",
    "/echo",
    &[("content-type", "text/plain")],
    &[b"hello ", b"h2"],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello h2");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(
    rec.head.contains("Transfer-Encoding: chunked\r\n"),
    "head={}",
    rec.head
  );
  assert_eq!(rec.body, b"hello h2");

  // h2 POST 显式 content-length -> 固定长度翻译
  let resp = h2_exchange(
    port,
    "app.example.com",
    "POST",
    "/echo",
    &[("content-length", "7")],
    &[b"payload"],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"payload");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(
    rec
      .head
      .to_ascii_lowercase()
      .contains("content-length: 7\r\n"),
    "head={}",
    rec.head
  );
  assert!(!rec.head.contains("Transfer-Encoding"));

  // chunked 响应 + trailers 转 h2 DATA/trailers
  let resp = h2_exchange(port, "app.example.com", "GET", "/chunked", &[], &[], &[]).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"hello world");
  assert_eq!(resp.trailer("x-backend-trailer").as_deref(), Some("t1"));

  // 204 无 body
  let resp = h2_exchange(port, "app.example.com", "GET", "/no-content", &[], &[], &[]).await;
  assert_eq!(resp.status, 204);
  assert!(resp.body.is_empty());

  // 方法策略拒绝（h2 响应）
  let resp = h2_exchange(port, "app.example.com", "DELETE", "/denied", &[], &[], &[]).await;
  assert_eq!(resp.status, 405);
  assert_eq!(resp.header("allow").as_deref(), Some("GET, POST"));

  // gRPC 请求但 upstream_http2=false -> 502
  let resp = h2_exchange(
    port,
    "app.example.com",
    "POST",
    "/grpc/echo",
    &[("content-type", "application/grpc")],
    &[b"\0\0\0\0\0"],
    &[("grpc-status", "0")],
  )
  .await;
  assert_eq!(resp.status, 502);

  let view = inspector.query(&InspectorQuery {
    limit: 50,
    ..Default::default()
  });
  let hello = view
    .events
    .iter()
    .find(|e| e.path == "/hello" && e.status == Some(200))
    .expect("hello event");
  assert_eq!(hello.protocol.as_deref(), Some("h2c"));
  assert_eq!(hello.decision, "allow");
  assert_eq!(hello.status, Some(200));
  assert_eq!(
    hello
      .response_headers
      .as_ref()
      .unwrap()
      .get("x-frame-options")
      .map(String::as_str),
    Some("DENY")
  );
  assert!(view.events.iter().any(|e| e.method == "DELETE"
    && e.status == Some(405)
    && e.decision == "deny_method"
    && e.protocol.as_deref() == Some("h2c")));
  assert!(
    view
      .events
      .iter()
      .any(|e| e.path == "/grpc/echo" && e.status == Some(502))
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_grpc_upstream_bidirectional_trailers() {
  let backend = spawn_h2_backend().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:grpc.example.com".to_string(),
    TunnelAccessRule {
      upstream_http2: true,
      ..Default::default()
    },
  );
  let (port, _inspector, _core) = spawn_http_server(
    vec![http_tunnel("grpc.example.com", backend.addr.port())],
    AccessConfig {
      tunnels,
      ..Default::default()
    },
    Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
    InspectorConfig {
      enabled: true,
      max_events: 20,
      capture_headers: false,
      strip_query: true,
    },
    TelemetryConfig::default(),
  )
  .await;

  // gRPC 风格：请求 body + 请求 trailers + 响应 trailers
  let resp = h2_exchange(
    port,
    "grpc.example.com",
    "POST",
    "/grpc/echo",
    &[("content-type", "application/grpc"), ("te", "trailers")],
    &[b"hello ", b"grpc"],
    &[("x-req-trailer", "req1")],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(
    resp.header("content-type").as_deref(),
    Some("application/grpc")
  );
  assert_eq!(resp.header("x-h2-backend").as_deref(), Some("yes"));
  assert_eq!(resp.body, b"hello grpc");
  assert_eq!(resp.trailer("grpc-status").as_deref(), Some("0"));
  assert_eq!(resp.trailer("x-backend-trailer").as_deref(), Some("ok"));

  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert_eq!(rec.method, "POST");
  assert!(rec.uri.ends_with("/grpc/echo"), "uri={}", rec.uri);
  assert!(
    rec
      .headers
      .iter()
      .any(|(k, v)| k == "x-forwarded-for" && v == "127.0.0.1")
  );
  assert!(
    rec
      .headers
      .iter()
      .any(|(k, v)| k == "content-type" && v == "application/grpc")
  );
  assert!(
    rec
      .headers
      .iter()
      .any(|(k, v)| k == "te" && v == "trailers"),
    "headers={:?}",
    rec.headers
  );
  assert_eq!(rec.body, b"hello grpc");
  assert!(
    rec
      .trailers
      .iter()
      .any(|(k, v)| k == "x-req-trailer" && v == "req1")
  );

  // 普通 HTTP/2 访客到 h2c 上游（GET）
  let resp = h2_exchange(port, "grpc.example.com", "GET", "/h2hello", &[], &[], &[]).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"h2-ok");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert_eq!(rec.method, "GET");
  assert!(rec.uri.ends_with("/h2hello"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_alpn_h2_and_http11_fallback() {
  let backend = spawn_h1_backend().await;
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let https_port = free_port().await;
  let cfg = ServerConfig {
    token: "v011tls".into(),
    https_port: Some(https_port),
    http2: Http2Config::default(),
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
  let mut visitor_cfg = (*visitor_cfg).clone();
  visitor_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
  let acceptor = TlsAcceptor::from(Arc::new(visitor_cfg));
  let server = Server::new(cfg).with_tls_terminator(acceptor);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "v011tls".into(),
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
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..300 {
    if !core.tunnels().await.is_empty() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let mut roots = rustls::RootCertStore::empty();
  roots.add(certs.ca_der.clone()).unwrap();
  let make_tls = |alpn: Vec<Vec<u8>>| {
    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_root_certificates(roots.clone())
      .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
  };

  // h2 over TLS (ALPN h2)
  let sock = TcpStream::connect(("127.0.0.1", https_port)).await.unwrap();
  let tls = make_tls(vec![b"h2".to_vec()])
    .connect(ServerName::try_from("localhost").unwrap(), sock)
    .await
    .unwrap();
  let resp = h2_exchange_io(
    tls,
    "https",
    "localhost",
    "GET",
    "/h2tls",
    &[("x-test", "tls")],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"ok");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.head.starts_with("GET /h2tls HTTP/1.1\r\n"));
  assert!(rec.head.contains("X-Forwarded-Proto: https\r\n"));
  assert!(rec.head.to_ascii_lowercase().contains("x-test: tls\r\n"));

  // HTTP/1.1 fallback via ALPN http/1.1
  let sock = TcpStream::connect(("127.0.0.1", https_port)).await.unwrap();
  let mut tls = make_tls(vec![b"http/1.1".to_vec()])
    .connect(ServerName::try_from("localhost").unwrap(), sock)
    .await
    .unwrap();
  tls
    .write_all(b"GET /h1tls HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  let mut got = Vec::new();
  let _ = tls.read_to_end(&mut got).await;
  let text = String::from_utf8_lossy(&got);
  assert!(text.starts_with("HTTP/1.1 200 OK"), "resp={text}");
  assert!(text.ends_with("ok"));
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.head.starts_with("GET /h1tls HTTP/1.1\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_trace_context_generate_propagate_and_inspector_trace_id() {
  let backend = spawn_h1_backend().await;
  let (port, inspector, _core) = spawn_http_server(
    vec![http_tunnel("trace.example.com", backend.addr.port())],
    AccessConfig::default(),
    Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
    InspectorConfig {
      enabled: true,
      max_events: 20,
      capture_headers: false,
      strip_query: true,
    },
    TelemetryConfig {
      trace_context: TraceContextMode::Generate,
      ..Default::default()
    },
  )
  .await;

  // 合法 traceparent：透传 trace-id 并生成 child span-id；tracestate 安全透传
  let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let resp = h2_exchange(
    port,
    "trace.example.com",
    "GET",
    "/trace-ok",
    &[("traceparent", tp), ("tracestate", "vendor=abc")],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  let upstream_head_lower = rec.head.to_ascii_lowercase();
  let out_tp = upstream_head_lower
    .lines()
    .find_map(|l| l.strip_prefix("traceparent: "))
    .expect("traceparent injected upstream");
  assert!(out_tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
  assert!(out_tp.ends_with("-01"));
  assert_ne!(out_tp, tp);
  assert!(upstream_head_lower.contains("tracestate: vendor=abc\r\n"));
  assert_eq!(rec.head.matches("traceparent").count(), 1);
  let view = inspector.query(&InspectorQuery {
    limit: 10,
    trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
    ..Default::default()
  });
  assert_eq!(view.events.len(), 1);
  assert_eq!(view.events[0].protocol.as_deref(), Some("h2c"));
  assert_eq!(
    view.events[0].trace_id.as_deref(),
    Some("4bf92f3577b34da6a3ce929d0e0e4736")
  );

  // 非法 traceparent：剥离原值并生成新的 trace-id/sampled
  let resp = h2_exchange(
    port,
    "trace.example.com",
    "GET",
    "/trace-gen",
    &[("traceparent", "BAD-VALUE"), ("tracestate", "vendor=abc")],
    &[],
    &[],
  )
  .await;
  assert_eq!(resp.status, 200);
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  let head_lower = rec.head.to_ascii_lowercase();
  assert!(!head_lower.contains("bad-value"));
  assert!(!head_lower.contains("tracestate:"));
  let out_tp = head_lower
    .lines()
    .find_map(|l| l.strip_prefix("traceparent: "))
    .expect("generated traceparent");
  let parts: Vec<&str> = out_tp.split('-').collect();
  assert_eq!(parts.len(), 4);
  assert_eq!(parts[0], "00");
  assert_eq!(parts[1].len(), 32);
  assert_eq!(parts[2].len(), 16);
  assert_eq!(parts[3], "01");
  assert_ne!(parts[1], "00000000000000000000000000000000");
  let view = inspector.query(&InspectorQuery {
    limit: 10,
    trace_id: Some(parts[1].to_string()),
    ..Default::default()
  });
  assert_eq!(view.events.len(), 1);
}

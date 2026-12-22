use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use intrax_control::client::Client;
use intrax_control::inspector::InspectorQuery;
use intrax_control::server::Server;
use intrax_core::config::{AccessConfig, InspectorConfig, TunnelAccessRule};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::MetricsRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
struct BackendRec {
  head: String,
  body: Vec<u8>,
  connection: u64,
}

struct Backend {
  addr: SocketAddr,
  records: Arc<Mutex<Vec<BackendRec>>>,
  connections: Arc<AtomicU64>,
}

async fn read_until_head(
  stream: &mut TcpStream,
  buf: &mut VecDeque<u8>,
  max: usize,
) -> Option<Vec<u8>> {
  loop {
    let slice: Vec<u8> = buf.iter().copied().collect();
    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
      let head: Vec<u8> = buf.drain(..pos + 4).collect();
      return Some(head);
    }
    if buf.len() > max {
      return None;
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
    let mut tmp = [0u8; 8192];
    let got = stream.read(&mut tmp).await.ok()?;
    if got == 0 {
      return None;
    }
    buf.extend(&tmp[..got]);
  }
  Some(buf.drain(..n).collect())
}

async fn read_line_buf(
  stream: &mut TcpStream,
  buf: &mut VecDeque<u8>,
  max: usize,
) -> Option<Vec<u8>> {
  loop {
    let slice: Vec<u8> = buf.iter().copied().collect();
    if let Some(pos) = slice.windows(2).position(|w| w == b"\r\n") {
      let line: Vec<u8> = buf.drain(..pos + 2).collect();
      return Some(line);
    }
    if buf.len() > max {
      return None;
    }
    let mut tmp = [0u8; 4096];
    let n = stream.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend(&tmp[..n]);
  }
}

async fn decode_chunked(stream: &mut TcpStream, buf: &mut VecDeque<u8>) -> Option<Vec<u8>> {
  let mut out = Vec::new();
  loop {
    let line = read_line_buf(stream, buf, 1024).await?;
    let text = String::from_utf8_lossy(&line);
    let size =
      usize::from_str_radix(text.trim_end_matches("\r\n").split(';').next()?.trim(), 16).ok()?;
    if size == 0 {
      loop {
        let trailer = read_line_buf(stream, buf, 8192).await?;
        if trailer == b"\r\n" {
          return Some(out);
        }
      }
    }
    let data = read_exact_buf(stream, buf, size).await?;
    out.extend_from_slice(&data);
    let crlf = read_line_buf(stream, buf, 2).await?;
    if crlf != b"\r\n" {
      return None;
    }
  }
}

fn header_value(head: &str, name: &str) -> Option<String> {
  for line in head.split("\r\n").skip(1) {
    if let Some((k, v)) = line.split_once(':')
      && k.eq_ignore_ascii_case(name)
    {
      return Some(v.trim().to_string());
    }
  }
  None
}

async fn spawn_backend() -> Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let records = Arc::new(Mutex::new(Vec::new()));
  let connections = Arc::new(AtomicU64::new(0));
  let recs = records.clone();
  let conns = connections.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let recs = recs.clone();
      let conn_id = conns.fetch_add(1, Ordering::Relaxed) + 1;
      tokio::spawn(async move {
        let mut buf = VecDeque::new();
        let Some(head_bytes) = read_until_head(&mut stream, &mut buf, 64 * 1024).await else {
          return;
        };
        let head = String::from_utf8_lossy(&head_bytes).into_owned();
        let first = head.lines().next().unwrap_or("");
        let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
        let body = if header_value(&head, "transfer-encoding")
          .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
          decode_chunked(&mut stream, &mut buf)
            .await
            .unwrap_or_default()
        } else if let Some(n) =
          header_value(&head, "content-length").and_then(|v| v.parse::<usize>().ok())
        {
          read_exact_buf(&mut stream, &mut buf, n)
            .await
            .unwrap_or_default()
        } else {
          Vec::new()
        };
        recs.lock().unwrap().push(BackendRec {
          head: head.clone(),
          body: body.clone(),
          connection: conn_id,
        });
        if path == "/ws" && header_value(&head, "upgrade").is_some() {
          let _ = stream
            .write_all(
              b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await;
          let early: Vec<u8> = buf.drain(..).collect();
          if !early.is_empty() {
            let _ = stream.write_all(&early).await;
          }
          let mut tmp = [0u8; 4096];
          loop {
            match stream.read(&mut tmp).await {
              Ok(0) | Err(_) => break,
              Ok(n) => {
                if stream.write_all(&tmp[..n]).await.is_err() {
                  break;
                }
              }
            }
          }
          return;
        }
        let resp = match path.as_str() {
          "/echo" => {
            let mut out = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Backend: yes\r\nConnection: close\r\n\r\n",
              body.len()
            )
            .into_bytes();
            out.extend_from_slice(&body);
            out
          }
          "/chunked" => {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Backend: yes\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"
              .to_vec()
          }
          "/big" => {
            let mut body: Vec<u8> = Vec::with_capacity(200_000);
            for i in 0..200_000u32 {
              body.push((i % 251) as u8);
            }
            let mut out = format!(
              "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Backend: yes\r\nConnection: close\r\n\r\n",
              body.len()
            )
            .into_bytes();
            out.extend_from_slice(&body);
            out
          }
          "/huge" => {
            const BODY_LEN: usize = 16 * 1024 * 1024;
            let mut out = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {BODY_LEN}\r\nX-Backend: yes\r\nConnection: close\r\n\r\n"
            )
            .into_bytes();
            out.extend(std::iter::repeat_n(b'x', BODY_LEN));
            out
          }
          "/204" => b"HTTP/1.1 204 No Content\r\nX-Backend: yes\r\nConnection: close\r\n\r\n".to_vec(),
          _ => {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nX-Backend: yes\r\nConnection: close\r\n\r\nok"
              .to_vec()
          }
        };
        let _ = stream.write_all(&resp).await;
      });
    }
  });
  Backend {
    addr,
    records,
    connections,
  }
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

struct TestEnv {
  http_port: u16,
  core: intrax_control::server::ServerCore,
  inspector: Arc<intrax_control::inspector::Inspector>,
  metrics: Arc<MetricsRegistry>,
}

async fn spawn_env(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
  inspector: InspectorConfig,
) -> TestEnv {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  // Keep ownership of the port through startup, even when tests run in parallel.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let http_port = listener.local_addr().unwrap().port();
  let server_cfg = ServerConfig {
    token: "v010".into(),
    http_port: None,
    access,
    inspector: inspector.clone(),
    ..ServerConfig::default()
  };
  let server = Server::new(server_cfg).with_inspector(Arc::new(
    intrax_control::inspector::Inspector::new(inspector),
  ));
  let metrics = Arc::new(MetricsRegistry::new());
  let server = server.with_metrics(metrics.clone());
  let core = server.core_handle();
  let inspector_handle = server.inspector_handle();
  tokio::spawn(intrax_control::http::http_router_with_listener(
    listener,
    core.clone(),
  ));
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "v010".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels,
    ..Default::default()
  };
  let expected = client_cfg.tunnels.len();
  let _client = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  tokio::time::timeout(Duration::from_secs(5), async {
    while core.tunnels().await.len() < expected {
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .expect("timed out waiting for HTTP tunnel registration");
  TestEnv {
    http_port,
    core,
    inspector: inspector_handle,
    metrics,
  }
}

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
}

struct Visitor {
  stream: TcpStream,
  buf: VecDeque<u8>,
  eof: bool,
}

impl Visitor {
  async fn connect(port: u16) -> Self {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = stream.set_nodelay(true);
    Self {
      stream,
      buf: VecDeque::new(),
      eof: false,
    }
  }

  async fn send(&mut self, data: &[u8]) {
    self.stream.write_all(data).await.unwrap();
  }

  async fn read_more(&mut self) -> bool {
    if self.eof {
      return false;
    }
    let mut tmp = [0u8; 8192];
    match tokio::time::timeout(Duration::from_secs(5), self.stream.read(&mut tmp)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
        self.eof = true;
        false
      }
      Ok(Ok(n)) => {
        self.buf.extend(&tmp[..n]);
        true
      }
    }
  }

  async fn read_head(&mut self) -> Option<Vec<u8>> {
    loop {
      let slice: Vec<u8> = self.buf.iter().copied().collect();
      if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(self.buf.drain(..pos + 4).collect());
      }
      if !self.read_more().await {
        return None;
      }
    }
  }

  async fn read_exact(&mut self, n: usize) -> Vec<u8> {
    while self.buf.len() < n {
      if !self.read_more().await {
        break;
      }
    }
    let take = n.min(self.buf.len());
    self.buf.drain(..take).collect()
  }

  async fn read_line(&mut self) -> Option<Vec<u8>> {
    loop {
      let slice: Vec<u8> = self.buf.iter().copied().collect();
      if let Some(pos) = slice.windows(2).position(|w| w == b"\r\n") {
        return Some(self.buf.drain(..pos + 2).collect());
      }
      if !self.read_more().await {
        return None;
      }
    }
  }

  async fn read_response(&mut self, is_head: bool) -> Resp {
    let head = self.read_head().await.expect("response head");
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap();
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next();
    let status: u16 = parts.next().unwrap().parse().unwrap();
    let mut headers = Vec::new();
    for line in lines {
      if line.is_empty() {
        break;
      }
      if let Some((k, v)) = line.split_once(':') {
        headers.push((k.trim().to_string(), v.trim().to_string()));
      }
    }
    let mut resp = Resp {
      status,
      headers,
      body: Vec::new(),
    };
    if status == 101 || is_head || (100..200).contains(&status) || status == 204 || status == 304 {
      return resp;
    }
    let te = resp.header("transfer-encoding").unwrap_or_default();
    if te.to_ascii_lowercase().contains("chunked") {
      loop {
        let line = self.read_line().await.expect("chunk line");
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
        .unwrap();
        if size == 0 {
          loop {
            let tr = self.read_line().await.expect("trailer line");
            if tr == b"\r\n" {
              break;
            }
          }
          break;
        }
        resp.body.extend(self.read_exact(size).await);
        let crlf = self.read_line().await.unwrap();
        assert_eq!(crlf, b"\r\n");
      }
    } else if let Some(len) = resp
      .header("content-length")
      .and_then(|v| v.parse::<usize>().ok())
    {
      resp.body = self.read_exact(len).await;
    } else {
      while self.read_more().await {}
      let rest: Vec<u8> = self.buf.drain(..).collect();
      resp.body.extend_from_slice(&rest);
    }
    resp
  }

  async fn expect_closed(&mut self) {
    // 读到 EOF（或超时则失败）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
      if self.eof {
        return;
      }
      let mut tmp = [0u8; 256];
      match tokio::time::timeout_at(deadline, self.stream.read(&mut tmp)).await {
        Ok(Ok(0)) | Ok(Err(_)) => return,
        Ok(Ok(n)) => self.buf.extend(&tmp[..n]),
        Err(_) => panic!("connection was not closed"),
      }
    }
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_alive_reuses_visitor_connection_and_isolates_upstream() {
  let backend = spawn_backend().await;
  let access = AccessConfig::default();
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    access,
    InspectorConfig {
      enabled: true,
      max_events: 50,
      capture_headers: true,
      strip_query: true,
    },
  )
  .await;
  let mut v = Visitor::connect(env.http_port).await;
  v.send(b"GET /a?x=1 HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r1 = v.read_response(false).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.body, b"ok");
  assert_eq!(r1.header("connection").as_deref(), Some("keep-alive"));
  let rid1 = r1.header("x-request-id").unwrap();
  assert_eq!(rid1.len(), 16);

  v.send(b"GET /b HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r2 = v.read_response(false).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.body, b"ok");
  assert_eq!(r2.header("connection").as_deref(), Some("keep-alive"));
  let rid2 = r2.header("x-request-id").unwrap();
  assert_ne!(rid1, rid2);

  v.send(b"GET /c HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
    .await;
  let r3 = v.read_response(false).await;
  assert_eq!(r3.status, 200);
  assert_eq!(r3.header("connection").as_deref(), Some("close"));
  v.expect_closed().await;

  let records = backend.records.lock().unwrap().clone();
  assert_eq!(records.len(), 3);
  assert_eq!(backend.connections.load(Ordering::Relaxed), 3);
  assert!(
    records
      .iter()
      .all(|r| r.connection == 1 || r.connection > 0)
  );
  let unique: std::collections::BTreeSet<u64> = records.iter().map(|r| r.connection).collect();
  assert_eq!(
    unique.len(),
    3,
    "each request must use a fresh upstream flow"
  );
  for r in &records {
    assert!(r.head.contains("Connection: close\r\n"));
    assert!(!r.head.contains("keep-alive"));
    assert!(r.head.contains("X-Forwarded-For: 127.0.0.1\r\n"));
    assert!(r.head.contains("X-Real-IP: 127.0.0.1\r\n"));
    assert!(r.head.contains("X-Forwarded-Proto: http\r\n"));
  }
  assert!(
    records[0]
      .head
      .contains(&format!("X-Request-Id: {rid1}\r\n"))
  );
  assert!(
    records[1]
      .head
      .contains(&format!("X-Request-Id: {rid2}\r\n"))
  );

  let view = env.inspector.query(&InspectorQuery {
    limit: 10,
    ..Default::default()
  });
  assert_eq!(view.events.len(), 3);
  let paths: Vec<&str> = view.events.iter().map(|e| e.path.as_str()).collect();
  assert_eq!(paths, vec!["/c", "/b", "/a"]);
  assert!(
    view
      .events
      .iter()
      .all(|e| e.status == Some(200) && e.decision == "allow")
  );
  assert!(view.events.iter().all(|e| e.request_id.len() == 16));
  assert!(
    view
      .events
      .iter()
      .all(|e| e.request_bytes > 0 && e.response_bytes > 0)
  );
  assert!(view.events.iter().all(|e| e.latency_ms.is_some()));
  assert_eq!(
    view.events[0].request_id,
    r3.header("x-request-id").unwrap()
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_and_response_bodies_content_length_and_chunked() {
  let backend = spawn_backend().await;
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig::default(),
    InspectorConfig::default(),
  )
  .await;
  let mut v = Visitor::connect(env.http_port).await;

  // Content-Length 请求体（> 单次读缓冲，验证流式转发）
  let payload: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
  let mut req = format!(
    "POST /echo HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
    payload.len()
  )
  .into_bytes();
  req.extend_from_slice(&payload);
  v.send(&req).await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, payload);

  // chunked 请求体，分段写入
  v.send(
    b"POST /echo HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n",
  )
  .await;
  v.send(b"4\r\nchun\r\n").await;
  v.send(b"3\r\nked\r\n0\r\nX-Trailer: t\r\n\r\n").await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"chunked");

  // chunked 响应
  v.send(b"GET /chunked HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"helloworld");

  // 大响应体 Content-Length
  v.send(b"GET /big HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body.len(), 200_000);
  assert_eq!(resp.body[0], 0);
  assert_eq!(resp.body[199_999], (199_999u32 % 251) as u8);

  // HEAD + 204 不读 body 且连接可复用
  v.send(b"HEAD /ok HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let resp = v.read_response(true).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header("content-length").as_deref(), Some("2"));
  v.send(b"GET /204 HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 204);
  v.send(b"GET /ok HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"ok");
  v.expect_closed().await;

  let records = backend.records.lock().unwrap().clone();
  assert_eq!(records.len(), 7);
  assert!(records[0].body == payload);
  assert_eq!(records[1].body, b"chunked");
  assert!(records[1].head.contains("Transfer-Encoding: chunked\r\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_request_policy_method_and_rate_limit() {
  let backend = spawn_backend().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      allow_methods: vec!["GET".into(), "POST".into()],
      ..Default::default()
    },
  );
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig {
      tunnels,
      ..Default::default()
    },
    InspectorConfig {
      enabled: true,
      max_events: 20,
      ..Default::default()
    },
  )
  .await;
  let mut v = Visitor::connect(env.http_port).await;
  v.send(b"GET /one HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r1 = v.read_response(false).await;
  assert_eq!(r1.status, 200);
  v.send(b"DELETE /two HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r2 = v.read_response(false).await;
  assert_eq!(r2.status, 405);
  assert_eq!(r2.header("allow").as_deref(), Some("GET, POST"));
  v.expect_closed().await;

  // 请求速率按每请求计数：同连接快速两次触发 429
  let backend2 = spawn_backend().await;
  let mut tunnels2 = BTreeMap::new();
  tunnels2.insert(
    "http:rate.example.com".to_string(),
    TunnelAccessRule {
      rate_limit_rps: 1,
      rate_limit_burst: 1,
      ..Default::default()
    },
  );
  let env2 = spawn_env(
    vec![http_tunnel("rate.example.com", backend2.addr.port())],
    AccessConfig {
      tunnels: tunnels2,
      ..Default::default()
    },
    InspectorConfig::default(),
  )
  .await;
  let mut v2 = Visitor::connect(env2.http_port).await;
  v2.send(b"GET /a HTTP/1.1\r\nHost: rate.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r1 = v2.read_response(false).await;
  assert_eq!(r1.status, 200);
  v2.send(b"GET /b HTTP/1.1\r\nHost: rate.example.com\r\nConnection: keep-alive\r\n\r\n")
    .await;
  let r2 = v2.read_response(false).await;
  assert_eq!(r2.status, 429);
  assert_eq!(r2.header("retry-after").as_deref(), Some("1"));
  v2.expect_closed().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_and_response_policies_apply_and_strip_spoofing() {
  let backend = spawn_backend().await;
  let mut tunnels = BTreeMap::new();
  tunnels.insert(
    "http:app.example.com".to_string(),
    TunnelAccessRule {
      set_request_headers: [("X-Env".to_string(), "prod".to_string())]
        .into_iter()
        .collect(),
      remove_request_headers: vec!["X-Remove".into()],
      set_response_headers: [("X-Frame-Options".to_string(), "DENY".to_string())]
        .into_iter()
        .collect(),
      remove_response_headers: vec!["X-Backend".into()],
      ..Default::default()
    },
  );
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig {
      tunnels,
      ..Default::default()
    },
    InspectorConfig {
      enabled: true,
      max_events: 10,
      capture_headers: true,
      strip_query: true,
    },
  )
  .await;
  let mut v = Visitor::connect(env.http_port).await;
  v.send(
    b"GET /h HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\nX-Env: evil\r\nX-Remove: secret\r\nX-Forwarded-For: 9.9.9.9\r\nX-Request-Id: spoof\r\nAuthorization: Bearer tok\r\n\r\n",
  )
  .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header("x-frame-options").as_deref(), Some("DENY"));
  assert_eq!(resp.header("x-backend"), None);
  let rid = resp.header("x-request-id").unwrap();
  assert_eq!(rid.len(), 16);
  assert_ne!(rid, "spoof");
  v.expect_closed().await;

  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(rec.head.contains("X-Env: prod\r\n"));
  assert_eq!(rec.head.matches("X-Env:").count(), 1);
  assert!(!rec.head.contains("evil"));
  assert!(!rec.head.contains("X-Remove"));
  assert!(!rec.head.contains("9.9.9.9"));
  assert!(!rec.head.contains("spoof"));
  assert!(rec.head.contains("X-Forwarded-For: 127.0.0.1\r\n"));
  assert!(rec.head.contains(&format!("X-Request-Id: {rid}\r\n")));

  let view = env.inspector.query(&InspectorQuery {
    limit: 5,
    ..Default::default()
  });
  let ev = &view.events[0];
  assert_eq!(ev.path, "/h");
  assert_eq!(ev.decision, "allow");
  assert_eq!(ev.status, Some(200));
  let rh = ev
    .response_headers
    .as_ref()
    .expect("response headers captured");
  assert_eq!(rh.get("x-frame-options").map(String::as_str), Some("DENY"));
  assert!(!rh.contains_key("x-backend"));
  let qh = ev.request_headers.as_ref().unwrap();
  assert_eq!(
    qh.get("authorization").map(String::as_str),
    Some("[REDACTED]")
  );
  assert_eq!(qh.get("x-env").map(String::as_str), Some("evil"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_prefix_and_wildcard_routing() {
  let base = spawn_backend().await;
  let api = spawn_backend().await;
  let wild = spawn_backend().await;
  let env = spawn_env(
    vec![
      http_tunnel("app.example.com", base.addr.port()),
      http_tunnel("app.example.com/api", api.addr.port()),
      http_tunnel("*.wild.example.com", wild.addr.port()),
    ],
    AccessConfig::default(),
    InspectorConfig::default(),
  )
  .await;
  // 等待全部路由注册
  for _ in 0..200 {
    if env
      .core
      .route_for_request("http", "app.example.com", "/api")
      .await
      .is_some()
      && env
        .core
        .route_for_request("http", "foo.wild.example.com", "/")
        .await
        .is_some()
    {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let cases: Vec<(&str, &Backend)> = vec![
    ("/x", &base),
    ("/api", &api),
    ("/api/v1", &api),
    ("/api2", &base),
  ];
  for (path, backend) in cases {
    let mut v = Visitor::connect(env.http_port).await;
    v.send(
      format!("GET {path} HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .as_bytes(),
    )
    .await;
    let resp = v.read_response(false).await;
    assert_eq!(resp.status, 200, "path={path}");
    let rec = backend.records.lock().unwrap().last().cloned().unwrap();
    assert!(rec.head.starts_with(&format!("GET {path} HTTP/1.1")));
  }
  // 通配符匹配子域
  let mut v = Visitor::connect(env.http_port).await;
  v.send(b"GET /w HTTP/1.1\r\nHost: foo.wild.example.com\r\nConnection: close\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(wild.records.lock().unwrap().len(), 1);
  // 裸域不匹配通配符
  let mut v = Visitor::connect(env.http_port).await;
  v.send(b"GET / HTTP/1.1\r\nHost: wild.example.com\r\nConnection: close\r\n\r\n")
    .await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_and_smuggling_rejected() {
  let backend = spawn_backend().await;
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig::default(),
    InspectorConfig::default(),
  )
  .await;
  let mut v = Visitor::connect(env.http_port).await;
  v.send(
    b"POST /echo HTTP/1.1\r\nHost: app.example.com\r\nConnection: keep-alive\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
  )
  .await;
  let interim = v.read_head().await.unwrap();
  assert!(String::from_utf8_lossy(&interim).starts_with("HTTP/1.1 100 Continue"));
  v.send(b"data").await;
  let resp = v.read_response(false).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.body, b"data");
  let rec = backend.records.lock().unwrap().last().cloned().unwrap();
  assert!(!rec.head.contains("Expect:"));

  // CL + TE 走私组合直接 400 并关闭
  let mut bad = Visitor::connect(env.http_port).await;
  bad.send(
    b"POST / HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
  )
  .await;
  let resp = bad.read_response(false).await;
  assert_eq!(resp.status, 400);
  bad.expect_closed().await;

  // 多 Host 拒绝
  let mut bad = Visitor::connect(env.http_port).await;
  bad
    .send(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")
    .await;
  let resp = bad.read_response(false).await;
  assert_eq!(resp.status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_upgrade_roundtrip() {
  let backend = spawn_backend().await;
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig::default(),
    InspectorConfig {
      enabled: true,
      max_events: 10,
      ..Default::default()
    },
  )
  .await;
  let mut stream = TcpStream::connect(("127.0.0.1", env.http_port))
    .await
    .unwrap();
  stream
    .write_all(
      b"GET /ws HTTP/1.1\r\nHost: app.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
  let mut buf = Vec::new();
  let mut tmp = [0u8; 1024];
  loop {
    let n = stream.read(&mut tmp).await.unwrap();
    buf.extend_from_slice(&tmp[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      break;
    }
  }
  let head = String::from_utf8_lossy(&buf);
  assert!(
    head.starts_with("HTTP/1.1 101 Switching Protocols"),
    "head={head}"
  );
  assert!(head.contains("Upgrade: websocket\r\n"));
  assert!(head.contains("Connection: Upgrade\r\n"));
  stream.write_all(b"ping").await.unwrap();
  let mut got = [0u8; 4];
  stream.read_exact(&mut got).await.unwrap();
  assert_eq!(&got, b"ping");
  stream.write_all(b"pong").await.unwrap();
  stream.read_exact(&mut got).await.unwrap();
  assert_eq!(&got, b"pong");
  // 关闭后 Inspector 应记录 101
  drop(stream);
  let mut found = false;
  for _ in 0..100 {
    let view = env.inspector.query(&InspectorQuery {
      limit: 10,
      ..Default::default()
    });
    if view
      .events
      .iter()
      .any(|e| e.status == Some(101) && e.path == "/ws")
    {
      found = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(found, "inspector should record upgrade status 101");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(deprecated)] // SO_LINGER=0 forces a deterministic TCP reset after the visitor aborts.
async fn visitor_abort_does_not_mark_http_tunnel_failure() {
  let backend = spawn_backend().await;
  let env = spawn_env(
    vec![http_tunnel("app.example.com", backend.addr.port())],
    AccessConfig::default(),
    InspectorConfig {
      enabled: true,
      max_events: 10,
      ..Default::default()
    },
  )
  .await;

  let mut visitor = Visitor::connect(env.http_port).await;
  visitor
    .send(b"GET /huge HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
    .await;
  let head = visitor.read_head().await.unwrap();
  assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200 OK"));
  assert!(!visitor.read_exact(4096).await.is_empty());
  tokio::time::sleep(Duration::from_millis(30)).await;
  visitor
    .stream
    .set_linger(Some(std::time::Duration::ZERO))
    .unwrap();
  drop(visitor);

  let mut counters = None;
  for _ in 0..300 {
    let snapshot = env.metrics.snapshot();
    if let Some(tunnel) = snapshot
      .tunnels
      .iter()
      .find(|tunnel| tunnel.id == "http:app.example.com")
      && tunnel.total_flows >= 1
      && tunnel.active_flows == 0
    {
      counters = Some((tunnel.total_flows, tunnel.errors));
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  let (total_flows, errors) = counters.expect("flow did not finish after visitor abort");
  assert!(total_flows >= 1);
  assert_eq!(errors, 0);

  let view = env.inspector.query(&InspectorQuery {
    limit: 10,
    ..Default::default()
  });
  assert!(
    view
      .events
      .iter()
      .any(|event| event.path == "/huge" && event.status == Some(200) && event.error.is_none()),
    "visitor abort should be recorded as a normal completed response"
  );
}

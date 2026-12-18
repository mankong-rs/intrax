//! v0.12 M4.3 HTTP/2 WebSocket（RFC 8441 Extended CONNECT）端到端测试：
//! - h2 访客 Extended CONNECT → HTTP/1.1 Upgrade 上游（含子协议、Sec-WebSocket-Accept 规范要求、背压、指标/Inspector）；
//! - HTTP/1.1 访客 Upgrade → h2 上游 Extended CONNECT（101 + 按访客 key 计算 Accept）；
//! - 校验/策略/未开启/不支持的 `:protocol`/上游未广告 SETTINGS_ENABLE_CONNECT_PROTOCOL → 405/501/400/502。

use std::future::poll_fn;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use intrax_control::client::Client;
use intrax_control::inspector::InspectorQuery;
use intrax_control::server::{Server, ServerCore};
use intrax_core::TunnelType;
use intrax_core::config::{
  AccessConfig, Http2Config, InspectorConfig, ServerConfig, TunnelAccessRule,
};
use intrax_core::{ClientConfig, Transport, TunnelSpec};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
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

struct H1EchoBackend {
  port: u16,
  heads: Arc<Mutex<Vec<String>>>,
}

/// HTTP/1.1 WebSocket 后端：完成 Upgrade 握手（回显上游选定的 `chat` 子协议）后回显原始字节。
async fn spawn_h1_ws_echo_backend() -> H1EchoBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let heads = Arc::new(Mutex::new(Vec::new()));
  let heads_clone = heads.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let heads = heads_clone.clone();
      tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let head_end = loop {
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
          }
          match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
          }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        heads.lock().unwrap().push(head.clone());
        let key = head
          .lines()
          .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-key")
              .then(|| v.trim().to_string())
          })
          .unwrap_or_default();
        let offer = head
          .lines()
          .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-protocol")
              .then(|| v.trim().to_string())
          })
          .unwrap_or_default();
        let selected = offer
          .split(',')
          .map(str::trim)
          .find(|p| !p.is_empty())
          .unwrap_or("chat")
          .to_string();
        let accept = ws_accept(&key);
        let resp = format!(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {selected}\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
          return;
        }
        let leftover = buf[head_end + 4..].to_vec();
        if !leftover.is_empty() {
          let _ = stream.write_all(&leftover).await;
        }
        let mut tmp = [0u8; 8192];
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
        let _ = stream.shutdown().await;
      });
    }
  });
  H1EchoBackend { port, heads }
}

fn ws_accept(key: &str) -> String {
  use base64::Engine as _;
  let mut data = key.as_bytes().to_vec();
  data.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
  let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &data);
  base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

struct H2WsBackend {
  port: u16,
  streams: Arc<AtomicUsize>,
  requests: Arc<Mutex<Vec<String>>>,
}

/// h2c 上游 WebSocket 后端：广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`，接受 Extended CONNECT 并回显字节。
fn h2_ws_server_config(enable: bool) -> h2::server::Builder {
  let mut builder = h2::server::Builder::new();
  if enable {
    builder.enable_connect_protocol();
  }
  builder
}

async fn spawn_h2_ws_echo_backend(enable_connect_protocol: bool) -> H2WsBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let streams = Arc::new(AtomicUsize::new(0));
  let requests = Arc::new(Mutex::new(Vec::new()));
  let streams_c = streams.clone();
  let requests_c = requests.clone();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let streams = streams_c.clone();
      let requests = requests_c.clone();
      tokio::spawn(async move {
        let Ok(mut conn) = h2_ws_server_config(enable_connect_protocol)
          .handshake(stream)
          .await
        else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((request, mut respond)) = result else {
            break;
          };
          streams.fetch_add(1, Ordering::SeqCst);
          let proto = request
            .extensions()
            .get::<h2::ext::Protocol>()
            .map(|p| p.as_str().to_string());
          let has_key = request.headers().contains_key("sec-websocket-key");
          let offer = request
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase());
          requests.lock().unwrap().push(format!(
            "{} {} proto={:?} key={} offer={:?}",
            request.method(),
            request.uri().path(),
            proto,
            has_key,
            offer
          ));
          if request.method() != http::Method::CONNECT || proto.as_deref() != Some("websocket") {
            let _ = respond.send_response(
              http::Response::builder().status(405).body(()).unwrap(),
              true,
            );
            continue;
          }
          let selected = offer
            .as_deref()
            .and_then(|v| v.split(',').next())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| "chat".into());
          let resp = http::Response::builder()
            .status(200)
            .header("sec-websocket-protocol", selected)
            .body(())
            .unwrap();
          let Ok(mut send) = respond.send_response(resp, false) else {
            continue;
          };
          let mut recv = request.into_body();
          tokio::spawn(async move {
            while let Some(item) = recv.data().await {
              match item {
                Ok(chunk) => {
                  let len = chunk.len();
                  let _ = recv.flow_control().release_capacity(len);
                  if len == 0 {
                    continue;
                  }
                  if send_data_all(&mut send, chunk).await.is_err() {
                    break;
                  }
                }
                Err(_) => break,
              }
            }
            let _ = send.send_data(Bytes::new(), true);
          });
        }
      });
    }
  });
  H2WsBackend {
    port,
    streams,
    requests,
  }
}

async fn spawn_server(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
  http2: Http2Config,
) -> (
  u16,
  ServerCore,
  tokio::task::JoinHandle<Result<(), intrax_io::error::IoError>>,
) {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let port = free_port().await;
  let cfg = ServerConfig {
    token: "v012".into(),
    http_port: Some(port),
    http2,
    access,
    inspector: InspectorConfig {
      enabled: true,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  let server = Server::new(cfg);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let expected = tunnels.len();
  let client_cfg = ClientConfig {
    token: "v012".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels,
    ..Default::default()
  };
  let client_task = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  for _ in 0..300 {
    if core.tunnels().await.len() >= expected {
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(
    core.tunnels().await.len() >= expected,
    "tunnels not registered"
  );
  (port, core, client_task)
}

fn access_with(id: &str, rule: TunnelAccessRule) -> AccessConfig {
  let mut cfg = AccessConfig::default();
  cfg.tunnels.insert(id.to_string(), rule);
  cfg
}

async fn send_data_all(send: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), String> {
  while !data.is_empty() {
    let len = data.len();
    send.reserve_capacity(len);
    let cap = poll_fn(|cx| match send.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e.to_string())),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err("h2 send stream closed".into());
    }
    let take = cap.min(len);
    send
      .send_data(data.slice(..take), false)
      .map_err(|e| e.to_string())?;
    data = data.slice(take..);
  }
  Ok(())
}

async fn read_exact_ws(recv: &mut RecvStream, want: usize) -> Result<Vec<u8>, String> {
  let mut out = Vec::with_capacity(want);
  while out.len() < want {
    match tokio::time::timeout(Duration::from_secs(5), recv.data()).await {
      Ok(Some(Ok(chunk))) => {
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        out.extend_from_slice(&chunk);
      }
      Ok(Some(Err(e))) => return Err(format!("recv error: {e}")),
      Ok(None) => return Err(format!("eof after {} of {want} bytes", out.len())),
      Err(_) => return Err(format!("timeout after {} of {want} bytes", out.len())),
    }
  }
  Ok(out)
}

struct WsConn {
  status: u16,
  headers: Vec<(String, String)>,
  send: SendStream<Bytes>,
  recv: RecvStream,
  conn_task: tokio::task::JoinHandle<()>,
}

impl WsConn {
  fn header(&self, name: &str) -> Option<&str> {
    self
      .headers
      .iter()
      .find(|(k, _)| k.eq_ignore_ascii_case(name))
      .map(|(_, v)| v.as_str())
  }
}

async fn h2_extended_connect(
  port: u16,
  authority: &str,
  path: &str,
  protocol: &str,
  headers: &[(&str, &str)],
) -> Result<WsConn, String> {
  let tcp = TcpStream::connect(("127.0.0.1", port))
    .await
    .map_err(|e| e.to_string())?;
  let (send, conn) = h2::client::handshake(tcp)
    .await
    .map_err(|e| e.to_string())?;
  let conn_task = tokio::spawn(async move {
    let _ = conn.await;
  });
  let mut send = send.ready().await.map_err(|e| e.to_string())?;
  let mut builder = http::Request::builder()
    .method(http::Method::CONNECT)
    .version(http::Version::HTTP_2)
    .uri(format!("http://{authority}{path}"));
  for (k, v) in headers {
    builder = builder.header(*k, *v);
  }
  let mut req = builder.body(()).map_err(|e| e.to_string())?;
  req
    .extensions_mut()
    .insert(h2::ext::Protocol::from(protocol));
  let (resp_fut, body_send) = send.send_request(req, false).map_err(|e| e.to_string())?;
  let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
    .await
    .map_err(|_| "response timeout".to_string())?
    .map_err(|e| e.to_string())?;
  let status = resp.status().as_u16();
  let mut resp_headers = Vec::new();
  for (k, v) in resp.headers() {
    if let Ok(v) = v.to_str() {
      resp_headers.push((k.as_str().to_string(), v.to_string()));
    }
  }
  Ok(WsConn {
    status,
    headers: resp_headers,
    send: body_send,
    recv: resp.into_body(),
    conn_task,
  })
}

async fn wait_events(core: &ServerCore, n: usize) {
  let deadline = Instant::now() + Duration::from_secs(5);
  while Instant::now() < deadline {
    let events = core
      .inspector_handle()
      .query(&InspectorQuery {
        limit: 100,
        ..Default::default()
      })
      .events;
    if events.len() >= n && events.iter().filter(|e| e.status.is_some()).count() >= n {
      return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!("inspector did not finish recording {n} events");
}

async fn wait_ws_idle(core: &ServerCore) {
  let deadline = Instant::now() + Duration::from_secs(5);
  while Instant::now() < deadline {
    if core
      .http_upstream_prometheus()
      .contains("intrax_websocket_streams_active 0")
    {
      return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!(
    "websocket stream remained active: {}",
    core.http_upstream_prometheus()
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_extended_connect_bridges_to_http1_upstream() {
  let backend = spawn_h1_ws_echo_backend().await;
  let (port, core, _client_task) = spawn_server(
    vec![http_tunnel("h2ws.example.com", backend.port)],
    access_with(
      "http:h2ws.example.com",
      TunnelAccessRule {
        allow_methods: vec!["GET".into()],
        ..Default::default()
      },
    ),
    Http2Config {
      enable_h2c: true,
      enable_connect_protocol: true,
      ..Default::default()
    },
  )
  .await;

  let mut ws = h2_extended_connect(
    port,
    "h2ws.example.com",
    "/chat",
    "websocket",
    &[
      ("sec-websocket-key", WS_KEY),
      ("sec-websocket-version", "13"),
      ("sec-websocket-protocol", "chat, superchat"),
    ],
  )
  .await
  .unwrap();
  assert_eq!(ws.status, 200, "headers={:?}", ws.headers);
  // RFC 8441：h2 Extended CONNECT 不使用 Sec-WebSocket-Key/Accept 处理 → 200 响应不得包含 Accept。
  assert!(
    ws.header("sec-websocket-accept").is_none(),
    "h2 websocket response must not include Sec-WebSocket-Accept: {:?}",
    ws.headers
  );
  assert_eq!(ws.header("sec-websocket-protocol"), Some("chat"));
  let heads = backend.heads.lock().unwrap().clone();
  assert_eq!(heads.len(), 1);
  assert!(
    heads[0]
      .lines()
      .any(|l| l.eq_ignore_ascii_case(&format!("Sec-WebSocket-Key: {WS_KEY}"))),
    "visitor key must be forwarded to HTTP/1.1 upstream: {}",
    heads[0]
  );

  // 双向数据 + 64 KiB 大块回显（流控/背压）
  send_data_all(&mut ws.send, Bytes::from_static(b"hello-h2-ws"))
    .await
    .unwrap();
  let got = read_exact_ws(&mut ws.recv, 11).await.unwrap();
  assert_eq!(got, b"hello-h2-ws");
  let big: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
  let big_send = big.clone();
  let mut send = ws.send;
  let writer = tokio::spawn(async move {
    send_data_all(&mut send, Bytes::from(big_send))
      .await
      .unwrap();
    send.send_data(Bytes::new(), true).unwrap();
    send
  });
  let echoed = read_exact_ws(&mut ws.recv, big.len()).await.unwrap();
  assert_eq!(echoed, big);
  let _send = writer.await.unwrap();
  let deadline = Instant::now() + Duration::from_secs(3);
  loop {
    match tokio::time::timeout(Duration::from_millis(200), ws.recv.data()).await {
      Ok(Some(Ok(chunk))) => {
        let _ = ws.recv.flow_control().release_capacity(chunk.len());
      }
      Ok(None) | Ok(Some(Err(_))) => break,
      Err(_) if Instant::now() > deadline => break,
      Err(_) => {}
    }
  }
  ws.conn_task.abort();

  wait_events(&core, 1).await;
  wait_ws_idle(&core).await;
  let events = core
    .inspector_handle()
    .query(&InspectorQuery {
      limit: 10,
      ..Default::default()
    })
    .events;
  let ev = &events[0];
  assert_eq!(ev.method, "CONNECT");
  assert_eq!(ev.protocol.as_deref(), Some("h2c"));
  assert_eq!(ev.upgrade.as_deref(), Some("websocket"));
  assert_eq!(ev.status, Some(200));

  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains(
      "intrax_websocket_streams_total{tunnel=\"http:h2ws.example.com\",visitor=\"h2\",h2_upstream=\"false\",result=\"ok\"} 1"
    ),
    "{prom}"
  );
  assert!(prom.contains("intrax_websocket_streams_active 0"), "{prom}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_upgrade_translates_to_h2_extended_connect_upstream() {
  let backend = spawn_h2_ws_echo_backend(true).await;
  let (port, core, _client_task) = spawn_server(
    vec![http_tunnel("h1ws.example.com", backend.port)],
    access_with(
      "http:h1ws.example.com",
      TunnelAccessRule {
        upstream_http2: true,
        ..Default::default()
      },
    ),
    Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
  )
  .await;

  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let req = format!(
    "GET /chat HTTP/1.1\r\nHost: h1ws.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {WS_KEY}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: chat, superchat\r\n\r\n"
  );
  stream.write_all(req.as_bytes()).await.unwrap();
  let mut buf = Vec::new();
  let mut tmp = [0u8; 1024];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
      .await
      .unwrap()
      .unwrap();
    assert!(n > 0, "eof before 101");
    buf.extend_from_slice(&tmp[..n]);
  };
  let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
  if !head.starts_with("HTTP/1.1 101 ") {
    let events = core
      .inspector_handle()
      .query(&InspectorQuery {
        limit: 10,
        ..Default::default()
      })
      .events;
    panic!(
      "{head} events={events:?} prom={}",
      core.http_upstream_prometheus()
    );
  }
  assert!(
    head
      .lines()
      .any(|l| l.eq_ignore_ascii_case(&format!("Sec-WebSocket-Accept: {WS_ACCEPT}"))),
    "{head}"
  );
  assert!(
    head
      .lines()
      .any(|l| l.eq_ignore_ascii_case("Sec-WebSocket-Protocol: chat")),
    "{head}"
  );
  let leftover = buf[head_end + 4..].to_vec();
  assert!(leftover.is_empty());
  stream.write_all(b"hello-h1-ws").await.unwrap();
  let mut echoed = Vec::new();
  while echoed.len() < 11 {
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
      .await
      .unwrap()
      .unwrap();
    assert!(n > 0);
    echoed.extend_from_slice(&tmp[..n]);
  }
  assert_eq!(&echoed[..11], b"hello-h1-ws");
  stream.shutdown().await.unwrap();
  let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await;

  assert_eq!(backend.streams.load(Ordering::SeqCst), 1);
  let reqs = backend.requests.lock().unwrap().clone();
  assert_eq!(reqs.len(), 1);
  assert!(
    reqs[0].starts_with("CONNECT /chat proto=Some(\"websocket\") key=true"),
    "{reqs:?}"
  );
  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains(
      "intrax_websocket_streams_total{tunnel=\"http:h1ws.example.com\",visitor=\"http1.1\",h2_upstream=\"true\",result=\"ok\"} 1"
    ),
    "{prom}"
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_validation_policy_and_unsupported_cases() {
  let backend = spawn_h1_ws_echo_backend().await;
  let (port, _core, _client_task) = spawn_server(
    vec![http_tunnel("val.example.com", backend.port)],
    access_with(
      "http:val.example.com",
      TunnelAccessRule {
        allow_methods: vec!["GET".into()],
        ..Default::default()
      },
    ),
    Http2Config {
      enable_h2c: true,
      enable_connect_protocol: true,
      ..Default::default()
    },
  )
  .await;
  let base_headers = [
    ("sec-websocket-key", WS_KEY),
    ("sec-websocket-version", "13"),
  ];

  // 其他 :protocol → 501
  let other = h2_extended_connect(port, "val.example.com", "/chat", "chat", &base_headers)
    .await
    .unwrap();
  assert_eq!(other.status, 501);
  other.conn_task.abort();

  // 缺少 key → 400
  let missing_key = h2_extended_connect(
    port,
    "val.example.com",
    "/chat",
    "websocket",
    &[("sec-websocket-version", "13")],
  )
  .await
  .unwrap();
  assert_eq!(missing_key.status, 400);
  missing_key.conn_task.abort();

  // 非法 key（非 16 字节）→ 400
  let bad_key = h2_extended_connect(
    port,
    "val.example.com",
    "/chat",
    "websocket",
    &[
      ("sec-websocket-key", "c2hvcnQ="),
      ("sec-websocket-version", "13"),
    ],
  )
  .await
  .unwrap();
  assert_eq!(bad_key.status, 400);
  bad_key.conn_task.abort();

  // 缺少 version → 400
  let missing_ver = h2_extended_connect(
    port,
    "val.example.com",
    "/chat",
    "websocket",
    &[("sec-websocket-key", WS_KEY)],
  )
  .await
  .unwrap();
  assert_eq!(missing_ver.status, 400);
  missing_ver.conn_task.abort();

  // content-length 头禁止 → 400
  let content_len = h2_extended_connect(
    port,
    "val.example.com",
    "/chat",
    "websocket",
    &[
      ("sec-websocket-key", WS_KEY),
      ("sec-websocket-version", "13"),
      ("content-length", "0"),
    ],
  )
  .await
  .unwrap();
  assert_eq!(content_len.status, 400);
  content_len.conn_task.abort();

  // 私有队列用于确认有序请求；上述失败请求不建立上游连接
  assert!(backend.heads.lock().unwrap().is_empty());

  // allow_methods 按 GET 比对：仅允许 POST 时 h2 WebSocket 握手拒绝 405
  let (port2, _core2, _client2) = spawn_server(
    vec![http_tunnel("deny.example.com", backend.port)],
    access_with(
      "http:deny.example.com",
      TunnelAccessRule {
        allow_methods: vec!["POST".into()],
        ..Default::default()
      },
    ),
    Http2Config {
      enable_h2c: true,
      enable_connect_protocol: true,
      ..Default::default()
    },
  )
  .await;
  let denied = h2_extended_connect(
    port2,
    "deny.example.com",
    "/chat",
    "websocket",
    &base_headers,
  )
  .await
  .unwrap();
  assert_eq!(denied.status, 405);
  denied.conn_task.abort();

  // 服务端未开启 enable_connect_protocol → 405
  let (port3, _core3, _client3) = spawn_server(
    vec![http_tunnel("off.example.com", backend.port)],
    access_with("http:off.example.com", TunnelAccessRule::default()),
    Http2Config {
      enable_h2c: true,
      enable_connect_protocol: false,
      ..Default::default()
    },
  )
  .await;
  let off = h2_extended_connect(
    port3,
    "off.example.com",
    "/chat",
    "websocket",
    &base_headers,
  )
  .await;
  match off {
    Ok(ws) => {
      assert_eq!(ws.status, 405);
      ws.conn_task.abort();
    }
    Err(e) => {
      // 未广告 SETTINGS_ENABLE_CONNECT_PROTOCOL 时客户端库可能直接拒绝构造扩展 CONNECT。
      assert!(!e.is_empty());
    }
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_websocket_requires_upstream_extended_connect_setting() {
  let backend = spawn_h2_ws_echo_backend(false).await;
  let (port, _core, _client_task) = spawn_server(
    vec![http_tunnel("noh2ws.example.com", backend.port)],
    access_with(
      "http:noh2ws.example.com",
      TunnelAccessRule {
        upstream_http2: true,
        ..Default::default()
      },
    ),
    Http2Config {
      enable_h2c: true,
      enable_connect_protocol: true,
      upstream_handshake_timeout_secs: 1,
      ..Default::default()
    },
  )
  .await;
  let ws = h2_extended_connect(
    port,
    "noh2ws.example.com",
    "/chat",
    "websocket",
    &[
      ("sec-websocket-key", WS_KEY),
      ("sec-websocket-version", "13"),
    ],
  )
  .await
  .unwrap();
  assert_eq!(ws.status, 502);
  ws.conn_task.abort();
}

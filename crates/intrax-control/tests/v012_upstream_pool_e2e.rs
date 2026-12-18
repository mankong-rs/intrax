//! v0.12 M4.2 上游连接复用池端到端测试：
//! - HTTP/1.1 上游 keep-alive 池复用（连接数、复用指标/Inspector `upstream_reused`）；
//! - h2 上游多路复用（多个并发访客请求复用同一上游 TCP 连接）；
//! - 成员移除/会话断开排空池（连接关闭）。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use intrax_control::client::Client;
use intrax_control::inspector::InspectorQuery;
use intrax_control::server::Server;
use intrax_core::config::{
  AccessConfig, Http2Config, InspectorConfig, ServerConfig, TunnelAccessRule, UpstreamPoolToggle,
};
use intrax_core::{ClientConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

struct H1Backend {
  port: u16,
  connections: Arc<AtomicUsize>,
  requests: Arc<AtomicUsize>,
}

/// 支持 keep-alive 的 HTTP/1.1 后端：同一连接上处理多个请求，返回 `h1-ok:<path>`。
async fn spawn_h1_keepalive_backend() -> H1Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let connections = Arc::new(AtomicUsize::new(0));
  let requests = Arc::new(AtomicUsize::new(0));
  let conns = connections.clone();
  let reqs = requests.clone();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      conns.fetch_add(1, Ordering::SeqCst);
      let reqs = reqs.clone();
      tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
          let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break Some(pos);
            }
            if buf.len() > 64 * 1024 {
              break None;
            }
            match stream.read(&mut tmp).await {
              Ok(0) | Err(_) => break None,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          };
          let Some(pos) = head_end else {
            break;
          };
          let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
          buf.drain(..pos + 4);
          let path = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/")
            .to_string();
          reqs.fetch_add(1, Ordering::SeqCst);
          let body = format!("h1-ok:{path}");
          let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
          );
          if stream.write_all(resp.as_bytes()).await.is_err() {
            break;
          }
        }
      });
    }
  });
  H1Backend {
    port,
    connections,
    requests,
  }
}

struct H2Backend {
  port: u16,
  connections: Arc<AtomicUsize>,
  streams: Arc<AtomicUsize>,
}

/// h2c prior-knowledge 后端：统计 TCP 连接与流数，返回 `h2-ok:<path>`。
async fn spawn_counting_h2c_backend() -> H2Backend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let connections = Arc::new(AtomicUsize::new(0));
  let streams = Arc::new(AtomicUsize::new(0));
  let conns = connections.clone();
  let strs = streams.clone();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      conns.fetch_add(1, Ordering::SeqCst);
      let strs = strs.clone();
      tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((request, mut respond)) = result else {
            break;
          };
          strs.fetch_add(1, Ordering::SeqCst);
          let path = request.uri().path().to_string();
          tokio::spawn(async move {
            let mut recv = request.into_body();
            while let Some(Ok(chunk)) = recv.data().await {
              let len = chunk.len();
              let _ = recv.flow_control().release_capacity(len);
            }
            let body = format!("h2-ok:{path}");
            let resp = http::Response::builder()
              .status(200)
              .header("content-type", "text/plain")
              .header("content-length", body.len())
              .body(())
              .unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
              let _ = send.send_data(Bytes::from(body), true);
            }
          });
        }
      });
    }
  });
  H2Backend {
    port,
    connections,
    streams,
  }
}

async fn spawn_server(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
) -> (
  u16,
  intrax_control::server::ServerCore,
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
    http2: Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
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

fn pool_access(id: &str, rule: TunnelAccessRule) -> AccessConfig {
  let mut cfg = AccessConfig::default();
  cfg.tunnels.insert(id.to_string(), rule);
  cfg
}

async fn http1_get(port: u16, host: &str, path: &str) -> (u16, String) {
  let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let req = format!(
    "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: pool-test\r\n\r\n"
  );
  s.write_all(req.as_bytes()).await.unwrap();
  let mut out = Vec::new();
  s.read_to_end(&mut out).await.unwrap();
  let text = String::from_utf8_lossy(&out).into_owned();
  let status = text
    .lines()
    .next()
    .and_then(|l| l.split_whitespace().nth(1))
    .and_then(|s| s.parse().ok())
    .unwrap_or(0);
  let body = text
    .split_once("\r\n\r\n")
    .map(|(_, b)| b.to_string())
    .unwrap_or_default();
  (status, body)
}

async fn h2_get(port: u16, authority: &str, path: &str) -> (u16, String) {
  let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let (send, conn) = h2::client::handshake(stream).await.unwrap();
  let conn_task = tokio::spawn(async move {
    let _ = conn.await;
  });
  let mut send = send.ready().await.unwrap();
  let req = http::Request::builder()
    .method("GET")
    .uri(format!("http://{authority}{path}"))
    .version(http::Version::HTTP_2)
    .body(())
    .unwrap();
  let (resp_fut, _body) = send.send_request(req, true).unwrap();
  let resp = tokio::time::timeout(Duration::from_secs(8), resp_fut)
    .await
    .unwrap()
    .unwrap();
  let status = resp.status().as_u16();
  let mut recv = resp.into_body();
  let mut body = Vec::new();
  while let Some(chunk) = recv.data().await {
    let chunk = chunk.unwrap();
    let len = chunk.len();
    let _ = recv.flow_control().release_capacity(len);
    body.extend_from_slice(&chunk);
  }
  conn_task.abort();
  (status, String::from_utf8_lossy(&body).into_owned())
}

async fn wait_for_events(core: &intrax_control::server::ServerCore, n: usize, timeout: Duration) {
  let deadline = Instant::now() + timeout;
  while Instant::now() < deadline {
    let events = core
      .inspector_handle()
      .query(&InspectorQuery {
        limit: 100,
        ..Default::default()
      })
      .events;
    if events.len() >= n {
      return;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!("inspector did not record {n} events");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_upstream_pool_reuses_keepalive_connection() {
  let backend = spawn_h1_keepalive_backend().await;
  let (port, core, client_task) = spawn_server(
    vec![http_tunnel("h1pool.example.com", backend.port)],
    pool_access(
      "http:h1pool.example.com",
      TunnelAccessRule {
        upstream_pool: UpstreamPoolToggle::On,
        ..Default::default()
      },
    ),
  )
  .await;

  for i in 0..3 {
    let (status, body) = http1_get(port, "h1pool.example.com", &format!("/p{i}")).await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body, format!("h1-ok:/p{i}"));
  }
  assert_eq!(
    backend.connections.load(Ordering::SeqCst),
    1,
    "keep-alive upstream connection must be reused across requests"
  );
  assert_eq!(backend.requests.load(Ordering::SeqCst), 3);

  wait_for_events(&core, 3, Duration::from_secs(3)).await;
  let events = core
    .inspector_handle()
    .query(&InspectorQuery {
      limit: 10,
      ..Default::default()
    })
    .events;
  let mut by_id: Vec<_> = events.into_iter().collect();
  by_id.sort_by_key(|e| e.id);
  let reused: Vec<bool> = by_id.iter().map(|e| e.upstream_reused).collect();
  assert_eq!(reused, vec![false, true, true], "events={by_id:?}");

  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains(
      "intrax_http_upstream_reuse_total{tunnel=\"http:h1pool.example.com\",reused=\"false\"} 1"
    ),
    "{prom}"
  );
  assert!(
    prom.contains(
      "intrax_http_upstream_reuse_total{tunnel=\"http:h1pool.example.com\",reused=\"true\"} 2"
    ),
    "{prom}"
  );
  assert!(
    prom.contains(
      "intrax_http_upstream_pool_connections{tunnel=\"http:h1pool.example.com\",state=\"idle\"} 1"
    ),
    "{prom}"
  );

  // 客户端会话断开/成员移除：排空池连接（idle 计数消失）
  client_task.abort();
  let deadline = Instant::now() + Duration::from_secs(5);
  while Instant::now() < deadline {
    if !core.http_upstream_prometheus().contains("state=\"idle\"") {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    !core.http_upstream_prometheus().contains("state=\"idle\""),
    "pool was not drained on session disconnect: {}",
    core.http_upstream_prometheus()
  );
  let _ = backend.requests.load(Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_upstream_pool_multiplexes_streams_over_single_connection() {
  let backend = spawn_counting_h2c_backend().await;
  let (port, core, _client_task) = spawn_server(
    vec![http_tunnel("h2pool.example.com", backend.port)],
    pool_access(
      "http:h2pool.example.com",
      TunnelAccessRule {
        upstream_http2: true,
        upstream_pool: UpstreamPoolToggle::On,
        ..Default::default()
      },
    ),
  )
  .await;

  let (status, body) = h2_get(port, "h2pool.example.com", "/one").await;
  assert_eq!(status, 200, "{body}");
  assert_eq!(body, "h2-ok:/one");
  // 首个连接建立并归还池后并发发起 3 个请求，全部复用同一 h2 连接上的 3 个流。
  let mut tasks = Vec::new();
  for i in 0..3 {
    tasks.push(tokio::spawn(async move {
      h2_get(port, "h2pool.example.com", &format!("/c{i}")).await
    }));
  }
  for (i, t) in tasks.into_iter().enumerate() {
    let (status, body) = t.await.unwrap();
    assert_eq!(status, 200, "i={i} body={body}");
    assert!(body.starts_with("h2-ok:/c"), "i={i} body={body}");
  }
  assert_eq!(
    backend.connections.load(Ordering::SeqCst),
    1,
    "h2 upstream connection must be multiplexed"
  );
  assert_eq!(backend.streams.load(Ordering::SeqCst), 4);

  // 等待服务器完成 4 条 h2 请求的流归还与指标更新（客户端收到 END_STREAM 可能早于服务端 release）。
  let deadline = Instant::now() + Duration::from_secs(5);
  while Instant::now() < deadline {
    let prom = core.http_upstream_prometheus();
    if prom.contains("state=\"idle\"} 1")
      && prom.contains("reused=\"true\"} 3")
      && core
        .inspector_handle()
        .query(&InspectorQuery {
          limit: 100,
          ..Default::default()
        })
        .events
        .len()
        >= 4
    {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  wait_for_events(&core, 4, Duration::from_secs(3)).await;
  let mut by_id: Vec<_> = core
    .inspector_handle()
    .query(&InspectorQuery {
      limit: 10,
      ..Default::default()
    })
    .events;
  by_id.sort_by_key(|e| e.id);
  let reused: Vec<bool> = by_id.iter().map(|e| e.upstream_reused).collect();
  assert_eq!(reused, vec![false, true, true, true], "events={by_id:?}");
  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains(
      "intrax_http_upstream_reuse_total{tunnel=\"http:h2pool.example.com\",reused=\"false\"} 1"
    ),
    "{prom}"
  );
  assert!(
    prom.contains(
      "intrax_http_upstream_reuse_total{tunnel=\"http:h2pool.example.com\",reused=\"true\"} 3"
    ),
    "{prom}"
  );
  assert!(
    prom.contains(
      "intrax_http_upstream_pool_connections{tunnel=\"http:h2pool.example.com\",state=\"idle\"} 1"
    ),
    "{prom}"
  );
}

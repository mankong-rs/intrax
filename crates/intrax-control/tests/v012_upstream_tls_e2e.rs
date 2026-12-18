//! v0.12 M4.1 上游 TLS 端到端测试。
//!
//! 服务端经隧道 flow 对本地服务做 TLS 握手（客户端只转发字节，协议不变）：
//! - h2c 访客 → TLS h2 上游（gRPC 双向流回显 + 普通 h2 请求）；
//! - HTTP/1.1 访客与 h2 访客翻译 → TLS HTTP/1.1 上游；
//! - ALPN 不匹配（upstream_http2=true 但对端未协商到 h2）→ 502 + 指标；
//! - 未知 CA（未配置 upstream_ca_cert_path）与无效 CA 路径 → 502。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use intrax_control::client::Client;
use intrax_control::server::Server;
use intrax_core::TunnelType;
use intrax_core::config::{
  AccessConfig, HealthHttpVersion, HealthScheme, Http2Config, InspectorConfig, LbConfig,
  LbTunnelHealthConfig, TelemetryConfig, TunnelAccessRule, UpstreamScheme,
};
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, TestCerts, client_tls_config, crypto_provider, generate_test_certs,
  server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

/// 证书 DER 编码为 PEM（写临时 CA 文件供 `upstream_ca_cert_path` 使用）。
fn der_to_pem(der: &[u8]) -> String {
  use base64::Engine;
  let encoded = base64::engine::general_purpose::STANDARD.encode(der);
  let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
  for chunk in encoded.as_bytes().chunks(64) {
    out.push_str(std::str::from_utf8(chunk).unwrap());
    out.push('\n');
  }
  out.push_str("-----END CERTIFICATE-----\n");
  out
}

/// 写临时 CA 文件（测试独立文件名；返回路径，调用方负责清理）。
fn write_ca_file(certs: &TestCerts, tag: &str) -> std::path::PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "intrax-v012-upstream-tls-{}-{tag}",
    std::process::id()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join("upstream-ca.pem");
  std::fs::write(&path, der_to_pem(certs.ca_der.as_ref())).unwrap();
  path
}

/// 上游 TLS 测试后端：`alpn` 为空时服务端不协商 ALPN（用于 ALPN 不匹配场景）。
fn upstream_server_config(certs: &TestCerts, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
  let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
      vec![certs.server_cert.clone()],
      certs.server_key.clone_key(),
    )
    .unwrap();
  cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
  Arc::new(cfg)
}

/// TLS h2 后端：gRPC（content-type application/grpc）回显请求体并发送
/// `grpc-status: 0`/`x-backend-trailer: ok`；普通请求返回 `tls-h2-ok`。
async fn spawn_tls_h2_backend(certs: &TestCerts, alpn: &[&[u8]]) -> SocketAddr {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let acceptor = TlsAcceptor::from(upstream_server_config(certs, alpn));
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let acceptor = acceptor.clone();
      tokio::spawn(async move {
        let Ok(tls) = acceptor.accept(stream).await else {
          return;
        };
        let Ok(mut conn) = h2::server::handshake(tls).await else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((request, mut respond)) = result else {
            break;
          };
          tokio::spawn(async move {
            let is_grpc = request
              .headers()
              .get("content-type")
              .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"));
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
              let resp = http::Response::builder()
                .status(200)
                .header("content-type", "text/plain")
                .header("x-h2-backend", "tls")
                .body(())
                .unwrap();
              if let Ok(mut send) = respond.send_response(resp, false) {
                let _ = send.send_data(Bytes::from_static(b"tls-h2-ok"), true);
              }
            }
          });
        }
      });
    }
  });
  addr
}

/// TLS HTTP/1.1 后端：读取请求头，返回 200 + `hello-tls`。
async fn spawn_tls_h1_backend(
  certs: &TestCerts,
  alpn: &[&[u8]],
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let acceptor = TlsAcceptor::from(upstream_server_config(certs, alpn));
  let records = Arc::new(Mutex::new(Vec::new()));
  let recs = records.clone();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let acceptor = acceptor.clone();
      let recs = recs.clone();
      tokio::spawn(async move {
        let Ok(mut tls) = acceptor.accept(stream).await else {
          return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
          if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16 * 1024 {
            break;
          }
          match tls.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
          }
        }
        recs
          .lock()
          .unwrap()
          .push(String::from_utf8_lossy(&buf).into_owned());
        let body = "hello-tls";
        let resp = format!(
          "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
          body.len()
        );
        let _ = tls.write_all(resp.as_bytes()).await;
        let _ = tls.shutdown().await;
      });
    }
  });
  (addr, records)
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

/// 启动测试服务端（h2c 前置）+ 一个注册给定隧道的真实客户端；返回 `(http 端口, ServerCore)`。
async fn spawn_server(
  tunnels: Vec<TunnelSpec>,
  access: AccessConfig,
) -> (
  u16,
  intrax_control::server::ServerCore,
  Vec<tokio::task::JoinHandle<()>>,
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
    telemetry: TelemetryConfig::default(),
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
  tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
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
  (port, core, Vec::new())
}

fn tls_rule(ca: Option<&std::path::Path>, upstream_http2: bool) -> TunnelAccessRule {
  TunnelAccessRule {
    upstream_http2,
    upstream_scheme: UpstreamScheme::Https,
    upstream_sni: Some("localhost".into()),
    upstream_ca_cert_path: ca.map(|p| p.to_string_lossy().into_owned()),
    ..Default::default()
  }
}

fn access_with(id: &str, rule: TunnelAccessRule) -> AccessConfig {
  let mut cfg = AccessConfig::default();
  cfg.tunnels.insert(id.to_string(), rule);
  cfg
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

async fn h2_exchange(
  port: u16,
  authority: &str,
  method: &str,
  path: &str,
  headers: &[(&str, &str)],
  body_chunks: &[&[u8]],
) -> H2Resp {
  let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let (send, conn) = h2::client::handshake(stream).await.unwrap();
  let conn_task = tokio::spawn(async move {
    let _ = conn.await;
  });
  let mut send = send.ready().await.unwrap();
  let uri = format!("http://{authority}{path}");
  let mut builder = http::Request::builder()
    .method(method)
    .uri(uri)
    .version(http::Version::HTTP_2);
  for (k, v) in headers {
    builder = builder.header(*k, *v);
  }
  let req = builder.body(()).unwrap();
  let has_body = !body_chunks.is_empty();
  let (resp_fut, mut body_stream) = send.send_request(req, !has_body).unwrap();
  if has_body {
    for (idx, chunk) in body_chunks.iter().enumerate() {
      let last = idx + 1 == body_chunks.len();
      body_stream
        .send_data(Bytes::copy_from_slice(chunk), last)
        .unwrap();
    }
  }
  let response = tokio::time::timeout(Duration::from_secs(8), resp_fut)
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
  let mut trailers = Vec::new();
  if let Ok(Some(t)) = recv.trailers().await {
    for (k, v) in t.iter() {
      if let Ok(v) = v.to_str() {
        trailers.push((k.as_str().to_string(), v.to_string()));
      }
    }
  }
  conn_task.abort();
  H2Resp {
    status,
    headers: resp_headers,
    body,
    trailers,
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_visitor_spoke_grpc_over_tls_h2_upstream_with_ca_and_sni() {
  let certs = generate_test_certs();
  let ca_file = write_ca_file(&certs, "grpc-h2");
  let backend = spawn_tls_h2_backend(&certs, &[b"h2"]).await;
  let (port, core, _) = spawn_server(
    vec![http_tunnel("grpc-tls.example.com", backend.port())],
    access_with("http:grpc-tls.example.com", tls_rule(Some(&ca_file), true)),
  )
  .await;

  // gRPC 帧格式：1 字节压缩标志 + 4 字节大端长度 + 消息。
  let mut frame = vec![0u8; 5];
  frame.extend_from_slice(b"hello ");
  let mut frame2 = vec![0u8; 5];
  frame2.extend_from_slice(b"tls");
  let resp = h2_exchange(
    port,
    "grpc-tls.example.com",
    "POST",
    "/grpc/echo",
    &[("content-type", "application/grpc"), ("te", "trailers")],
    &[&frame, &frame2],
  )
  .await;
  assert_eq!(resp.status, 200, "resp={resp:?}");
  assert_eq!(
    resp.header("content-type").as_deref(),
    Some("application/grpc")
  );
  // 后端按 gRPC 帧原样回显（含 5 字节帧前缀）：两帧均完整回显。
  let mut expected = frame.clone();
  expected.extend_from_slice(&frame2);
  assert_eq!(resp.body, expected);
  assert_eq!(resp.trailer("grpc-status").as_deref(), Some("0"));
  assert_eq!(resp.trailer("x-backend-trailer").as_deref(), Some("ok"));

  // 普通 h2 请求经 TLS h2 上游（ALPN 协商到 h2）。
  let resp = h2_exchange(port, "grpc-tls.example.com", "GET", "/h2", &[], &[]).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header("x-h2-backend").as_deref(), Some("tls"));
  assert_eq!(resp.body, b"tls-h2-ok");

  // 指标不应出现 ALPN 不匹配
  assert!(
    !core
      .http_upstream_prometheus()
      .contains("grpc-tls.example.com")
  );
  let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_visitor_and_translated_h2_visitor_use_tls_http11_upstream() {
  let certs = generate_test_certs();
  let ca_file = write_ca_file(&certs, "h1");
  let (backend, records) = spawn_tls_h1_backend(&certs, &[b"http/1.1"]).await;
  let (port, _core, _) = spawn_server(
    vec![
      http_tunnel("web-tls.example.com", backend.port()),
      http_tunnel("web-tls-h2.example.com", backend.port()),
    ],
    {
      let mut cfg = access_with("http:web-tls.example.com", tls_rule(Some(&ca_file), false));
      cfg.tunnels.insert(
        "http:web-tls-h2.example.com".into(),
        tls_rule(Some(&ca_file), false),
      );
      cfg
    },
  )
  .await;

  // HTTP/1.1 访客（h1 代理路径 handle_forward）
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  stream
    .write_all(b"GET /hello HTTP/1.1\r\nHost: web-tls.example.com\r\nConnection: close\r\n\r\n")
    .await
    .unwrap();
  let mut resp = Vec::new();
  stream.read_to_end(&mut resp).await.unwrap();
  let text = String::from_utf8_lossy(&resp).into_owned();
  assert!(
    text.starts_with("HTTP/1.1 200"),
    "h1 response head={:?}",
    text.chars().take(120).collect::<String>()
  );
  assert!(text.ends_with("hello-tls"), "h1 response={text:?}");

  // h2 访客（upstream_http2=false → 翻译为 HTTP/1.1，经 TLS 上游）
  let resp = h2_exchange(port, "web-tls-h2.example.com", "GET", "/via-h2", &[], &[]).await;
  assert_eq!(resp.status, 200, "resp={resp:?}");
  assert_eq!(resp.body, b"hello-tls");

  let recs = records.lock().unwrap().clone();
  assert!(
    recs
      .iter()
      .any(|h| h.starts_with("GET /hello HTTP/1.1") && h.contains("Host: web-tls.example.com")),
    "records={recs:?}"
  );
  assert!(
    recs.iter().any(|h| h.starts_with("GET /via-h2 HTTP/1.1")),
    "records={recs:?}"
  );
  let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_required_but_upstream_negotiates_no_alpn_returns_502_and_counts_metric() {
  let certs = generate_test_certs();
  let ca_file = write_ca_file(&certs, "alpn-bad");
  // 上游 TLS 服务端未配置 ALPN：握手成功但 alpn=None，不满足 upstream_http2=true。
  let backend = spawn_tls_h2_backend(&certs, &[]).await;
  let (port, core, _) = spawn_server(
    vec![http_tunnel("alpn-bad.example.com", backend.port())],
    access_with("http:alpn-bad.example.com", tls_rule(Some(&ca_file), true)),
  )
  .await;

  let resp = h2_exchange(port, "alpn-bad.example.com", "GET", "/x", &[], &[]).await;
  assert_eq!(resp.status, 502, "expected ALPN mismatch 502, got {resp:?}");
  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains("intrax_http_upstream_alpn_mismatch_total{tunnel=\"http:alpn-bad.example.com\", protocol=\"h2\"} 1"),
    "prom={prom}"
  );

  // 第二次仍 502 且计数累加
  let resp = h2_exchange(port, "alpn-bad.example.com", "GET", "/x", &[], &[]).await;
  assert_eq!(resp.status, 502);
  let prom = core.http_upstream_prometheus();
  assert!(
    prom.contains("intrax_http_upstream_alpn_mismatch_total{tunnel=\"http:alpn-bad.example.com\", protocol=\"h2\"} 2"),
    "prom={prom}"
  );
  let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_ca_and_invalid_ca_path_return_502_without_alpn_metric() {
  let certs = generate_test_certs();
  let ca_file = write_ca_file(&certs, "unknown-ca");
  let backend = spawn_tls_h2_backend(&certs, &[b"h2"]).await;
  let (port, core, _) = spawn_server(
    vec![
      http_tunnel("unknown-ca.example.com", backend.port()),
      http_tunnel("bad-ca.example.com", backend.port()),
    ],
    {
      let mut cfg = AccessConfig::default();
      // 未配置 upstream_ca_cert_path → 内置根证书不信任测试 CA → 握手失败 502
      cfg.tunnels.insert(
        "http:unknown-ca.example.com".into(),
        TunnelAccessRule {
          upstream_http2: true,
          upstream_scheme: UpstreamScheme::Https,
          upstream_sni: Some("localhost".into()),
          ..Default::default()
        },
      );
      // 指向不存在的 CA 文件 → 解析配置失败 502
      cfg.tunnels.insert(
        "http:bad-ca.example.com".into(),
        TunnelAccessRule {
          upstream_http2: true,
          upstream_scheme: UpstreamScheme::Https,
          upstream_sni: Some("localhost".into()),
          upstream_ca_cert_path: Some(
            ca_file
              .parent()
              .unwrap()
              .join("does-not-exist.pem")
              .to_string_lossy()
              .into_owned(),
          ),
          ..Default::default()
        },
      );
      cfg
    },
  )
  .await;

  let resp = h2_exchange(port, "unknown-ca.example.com", "GET", "/x", &[], &[]).await;
  assert_eq!(resp.status, 502, "unknown CA should 502: {resp:?}");
  let resp = h2_exchange(port, "bad-ca.example.com", "GET", "/x", &[], &[]).await;
  assert_eq!(resp.status, 502, "invalid CA path should 502: {resp:?}");
  let prom = core.http_upstream_prometheus();
  assert!(
    !prom.contains("unknown-ca.example.com") && !prom.contains("bad-ca.example.com"),
    "握手/配置失败不应计入 ALPN 不匹配指标: {prom}"
  );
  let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

// 防止未使用导入警告（VecDeque 供以后扩展）
#[allow(dead_code)]
fn _keep_imports(_: VecDeque<u8>) {}

/// v0.12 M2：`health_scheme = "https"` 主动探测（经上游 TLS + health_host SNI + 规则 CA）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_health_probe_uses_upstream_tls_and_marks_unhealthy_when_tls_fails() {
  let certs = generate_test_certs();
  let ca_file = write_ca_file(&certs, "probe-https");
  let (backend, _recs) = spawn_tls_h1_backend(&certs, &[b"http/1.1"]).await;

  let certs2 = generate_test_certs();
  let server_tls = server_tls_config(&certs2).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let mut tunnels_cfg = std::collections::BTreeMap::new();
  tunnels_cfg.insert(
    "https:probe-tls.example.com".to_string(),
    LbTunnelHealthConfig {
      health_path: Some("/healthz".into()),
      health_scheme: HealthScheme::Https,
      health_http_version: HealthHttpVersion::Http1,
      health_host: Some("localhost".into()),
      ..Default::default()
    },
  );
  let mut access = AccessConfig::default();
  access.tunnels.insert(
    "https:probe-tls.example.com".to_string(),
    TunnelAccessRule {
      upstream_ca_cert_path: Some(ca_file.to_string_lossy().into_owned()),
      ..Default::default()
    },
  );
  let server = Server::new(ServerConfig {
    token: "v012".into(),
    access,
    lb: LbConfig {
      health_interval_secs: 1,
      health_timeout_secs: 2,
      failure_threshold: 2,
      cooldown_secs: 1,
      tunnels: tunnels_cfg,
      ..Default::default()
    },
    ..ServerConfig::default()
  });
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs2, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs2, ALPN_DATA).unwrap(),
  };
  tokio::spawn(
    Client::new(ClientConfig {
      token: "v012".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![TunnelSpec {
        tunnel_type: TunnelType::Https,
        local_host: "127.0.0.1".into(),
        local_port: backend.port(),
        public_port: None,
        domain: Some("probe-tls.example.com".into()),
        tls_terminate: true,
        group: Some("pool".into()),
        extra: vec![],
      }],
      ..Default::default()
    })
    .run(Box::new(dialer)),
  );
  let key = intrax_core::TunnelKey {
    tunnel_type: TunnelType::Https,
    selector: intrax_core::TunnelSelector::Domain("probe-tls.example.com".into()),
  };
  for _ in 0..300 {
    if !core.tunnel_members(&key).await.is_empty() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  let mut ok = false;
  for _ in 0..100 {
    let views = core.lb_health_views(&key);
    if views
      .iter()
      .any(|(_, v)| v.last_check_at.is_some() && v.status == "healthy")
    {
      ok = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(
    ok,
    "https health probe with rule CA + health_host SNI should succeed"
  );

  // 换用无 CA 的规则（内置根证书不信任测试 CA）→ TLS 握手失败 → unhealthy
  let mut bad_access = AccessConfig::default();
  bad_access.tunnels.insert(
    "https:probe-tls.example.com".to_string(),
    TunnelAccessRule::default(),
  );
  core.set_access_config(bad_access);
  let mut unhealthy = false;
  for _ in 0..120 {
    let views = core.lb_health_views(&key);
    if views.iter().any(|(_, v)| v.status == "unhealthy") {
      unhealthy = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(unhealthy, "unknown upstream CA should fail the https probe");
  let _ = std::fs::remove_dir_all(ca_file.parent().unwrap());
}

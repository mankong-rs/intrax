//! v0.12 M4.4 CONNECT 隧道端到端测试：h2 与 HTTP/1.1 CONNECT 到已注册 TCP 隧道（固定目标 +
//! connect_hosts 白名单），半关闭、访问控制（CIDR/Basic/限速/require_*）、错误码、审计与并发流。

use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::Uri;
use intrax_control::audit::AuditLog;
use intrax_control::client::Client;
use intrax_control::server::Server;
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

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = l.local_addr().unwrap().port();
  drop(l);
  port
}

/// TCP 回显后端：回显数据；收到对端 FIN（半关闭）后写出 `eof-marker` 并关闭写侧。
async fn spawn_echo_marker_backend() -> u16 {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
          match stream.read(&mut buf).await {
            Ok(0) => {
              let _ = stream.write_all(b"eof-marker").await;
              let _ = stream.shutdown().await;
              break;
            }
            Ok(n) => {
              if stream.write_all(&buf[..n]).await.is_err() {
                break;
              }
            }
            Err(_) => break,
          }
        }
      });
    }
  });
  port
}

fn tcp_tunnel(public_port: u16, backend_port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port: backend_port,
    public_port: Some(public_port),
    domain: None,
    tls_terminate: false,
    group: None,
    extra: vec![],
  }
}

struct Stack {
  http_port: u16,
  audit: AuditLog,
  client_task: tokio::task::JoinHandle<Result<(), intrax_io::error::IoError>>,
}

async fn spawn_stack(
  rule_ports: Vec<(u16, TunnelAccessRule)>,
  backend_port: u16,
  enable_connect_tunnel: bool,
) -> Stack {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let http_port = free_port().await;
  let mut access = AccessConfig::default();
  for (port, rule) in &rule_ports {
    access.tunnels.insert(format!("tcp:{port}"), rule.clone());
  }
  let audit_dir = std::env::temp_dir().join(format!(
    "intrax-v012-connect-{}-{}",
    std::process::id(),
    http_port
  ));
  let _ = std::fs::create_dir_all(&audit_dir);
  let audit = AuditLog::open(audit_dir.join("audit.jsonl"), None).unwrap();
  let cfg = ServerConfig {
    token: "v012".into(),
    http_port: Some(http_port),
    http2: Http2Config {
      enable_h2c: true,
      enable_connect_tunnel,
      ..Default::default()
    },
    access,
    inspector: InspectorConfig {
      enabled: true,
      ..Default::default()
    },
    ..ServerConfig::default()
  };
  let server = Server::new(cfg).with_audit(audit.clone());
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let tunnels: Vec<TunnelSpec> = rule_ports
    .iter()
    .map(|(port, _)| tcp_tunnel(*port, backend_port))
    .collect();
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
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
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
  Stack {
    http_port,
    audit,
    client_task,
  }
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

async fn h2_read_to_end(recv: &mut RecvStream) -> Result<Vec<u8>, String> {
  let mut out = Vec::new();
  loop {
    match tokio::time::timeout(Duration::from_secs(5), recv.data()).await {
      Ok(Some(Ok(chunk))) => {
        let len = chunk.len();
        let _ = recv.flow_control().release_capacity(len);
        out.extend_from_slice(&chunk);
      }
      Ok(Some(Err(e))) => return Err(format!("recv error: {e}")),
      Ok(None) => return Ok(out),
      Err(_) => return Err(format!("timeout; got {:?}", String::from_utf8_lossy(&out))),
    }
  }
}

fn connect_uri(authority: &str) -> Uri {
  // h2 crate 对无 :protocol 的 CONNECT 仅发送 :authority（忽略 scheme/path），此 URI 便于构造。
  format!("https://{authority}/").parse().unwrap()
}

struct H2ConnectStream {
  status: u16,
  send: SendStream<Bytes>,
  recv: RecvStream,
}

/// 在已有 h2 连接上发起一个 CONNECT 流。
async fn h2_connect_on(
  send: &mut h2::client::SendRequest<Bytes>,
  authority: &str,
  headers: &[(&str, &str)],
) -> Result<H2ConnectStream, String> {
  let ready = send.clone().ready().await.map_err(|e| e.to_string())?;
  let mut ready = ready;
  let mut builder = http::Request::builder()
    .method(http::Method::CONNECT)
    .version(http::Version::HTTP_2)
    .uri(connect_uri(authority));
  for (k, v) in headers {
    builder = builder.header(*k, *v);
  }
  let req = builder.body(()).map_err(|e| e.to_string())?;
  let (resp_fut, body_send) = ready.send_request(req, false).map_err(|e| e.to_string())?;
  let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
    .await
    .map_err(|_| "response timeout".to_string())?
    .map_err(|e| e.to_string())?;
  Ok(H2ConnectStream {
    status: resp.status().as_u16(),
    send: body_send,
    recv: resp.into_body(),
  })
}

/// 建立新的 h2c 连接并返回 (SendRequest, 连接任务)。
async fn h2_connect_client(
  port: u16,
) -> (h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>) {
  let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  let (send, conn) = h2::client::handshake(tcp).await.unwrap();
  let task = tokio::spawn(async move {
    let _ = conn.await;
  });
  (send, task)
}

/// HTTP/1.1 CONNECT：返回 (状态码, 响应头原文)。
async fn h1_connect(
  port: u16,
  authority: &str,
  headers: &[(&str, &str)],
) -> Result<(u16, String, TcpStream), String> {
  let mut stream = TcpStream::connect(("127.0.0.1", port))
    .await
    .map_err(|e| e.to_string())?;
  let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
  for (k, v) in headers {
    req.push_str(&format!("{k}: {v}\r\n"));
  }
  req.push_str("\r\n");
  stream
    .write_all(req.as_bytes())
    .await
    .map_err(|e| e.to_string())?;
  let mut buf = Vec::new();
  let mut tmp = [0u8; 1024];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp))
      .await
      .map_err(|_| "timeout".to_string())?
      .map_err(|e| e.to_string())?;
    if n == 0 {
      return Err(format!("eof; head={:?}", String::from_utf8_lossy(&buf)));
    }
    buf.extend_from_slice(&tmp[..n]);
  };
  let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
  let status = head
    .lines()
    .next()
    .and_then(|l| l.split_whitespace().nth(1))
    .and_then(|s| s.parse::<u16>().ok())
    .unwrap_or(0);
  Ok((status, head, stream))
}

async fn read_some(stream: &mut TcpStream, want: usize) -> Vec<u8> {
  let mut out = Vec::new();
  let mut tmp = [0u8; 1024];
  while out.len() < want {
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
      Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
      Ok(Ok(n)) => n,
    };
    out.extend_from_slice(&tmp[..n]);
  }
  out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_and_h1_connect_tunnel_echo_half_close_and_concurrent_streams() {
  let backend = spawn_echo_marker_backend().await;
  let port = free_port().await;
  let stack = spawn_stack(
    vec![(
      port,
      TunnelAccessRule {
        connect_hosts: vec!["ssh.example.com".into(), "*.svc.example.com".into()],
        ..Default::default()
      },
    )],
    backend,
    true,
  )
  .await;

  // h2 CONNECT + 半关闭双向映射（访客 END_STREAM → 上游 shutdown 写侧；上游 EOF → END_STREAM）
  let (mut send, conn_task) = h2_connect_client(stack.http_port).await;
  let mut ws = h2_connect_on(&mut send, &format!("ssh.example.com:{port}"), &[])
    .await
    .unwrap();
  assert_eq!(ws.status, 200);
  send_data_all(&mut ws.send, Bytes::from_static(b"ping-h2"))
    .await
    .unwrap();
  ws.send.send_data(Bytes::new(), true).unwrap();
  let got = h2_read_to_end(&mut ws.recv).await.unwrap();
  assert_eq!(
    got,
    b"ping-h2eof-marker",
    "got={:?}",
    String::from_utf8_lossy(&got)
  );

  // 同一 h2 连接上的并发 CONNECT 流（多路复用）
  let mut s1 = h2_connect_on(&mut send, &format!("a.svc.example.com:{port}"), &[])
    .await
    .unwrap();
  let mut s2 = h2_connect_on(&mut send, &format!("ssh.example.com:{port}"), &[])
    .await
    .unwrap();
  assert_eq!(s1.status, 200);
  assert_eq!(s2.status, 200);
  let t1 = tokio::spawn(async move {
    send_data_all(&mut s1.send, Bytes::from_static(b"one"))
      .await
      .unwrap();
    s1.send.send_data(Bytes::new(), true).unwrap();
    (s1.recv, s1.send)
  });
  let t2 = tokio::spawn(async move {
    send_data_all(&mut s2.send, Bytes::from_static(b"two"))
      .await
      .unwrap();
    s2.send.send_data(Bytes::new(), true).unwrap();
  });
  let (mut r1, _s1) = t1.await.unwrap();
  t2.await.unwrap();
  let got1 = h2_read_to_end(&mut r1).await.unwrap();
  assert_eq!(got1, b"oneeof-marker");
  conn_task.abort();

  // HTTP/1.1 CONNECT + 半关闭
  let (status, head, mut stream) =
    h1_connect(stack.http_port, &format!("ssh.example.com:{port}"), &[])
      .await
      .unwrap();
  assert_eq!(status, 200, "{head}");
  assert!(head.starts_with("HTTP/1.1 200"), "{head}");
  stream.write_all(b"ping-h1").await.unwrap();
  stream.shutdown().await.unwrap();
  let got = read_some(&mut stream, 17).await;
  assert_eq!(
    got,
    b"ping-h1eof-marker",
    "got={:?}",
    String::from_utf8_lossy(&got)
  );

  // 审计 connect.open 含 tunnel/authority/visitor_ip
  let opens = stack.audit.query(Some("connect.open"), None, 50);
  assert!(opens.len() >= 4, "connect.open audit count={}", opens.len());
  let detail = format!("{:?}", opens[0].detail);
  assert!(detail.contains(&format!("tcp:{port}")), "{detail}");
  assert!(
    detail.contains("ssh.example.com") || detail.contains("a.svc.example.com"),
    "{detail}"
  );
  assert!(detail.contains("visitor_ip"), "{detail}");
  stack.client_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_access_control_errors_and_disabled_switch() {
  let backend = spawn_echo_marker_backend().await;
  let p_main = free_port().await;
  let p_basic = free_port().await;
  let p_rate = free_port().await;
  let p_share = free_port().await;
  let p_cidr = free_port().await;
  let hash = bcrypt::hash("secret", 4).unwrap();
  let stack = spawn_stack(
    vec![
      (
        p_main,
        TunnelAccessRule {
          connect_hosts: vec!["ssh.example.com".into(), "*.svc.example.com".into()],
          ..Default::default()
        },
      ),
      (
        p_basic,
        TunnelAccessRule {
          connect_hosts: vec!["ssh.example.com".into()],
          basic_auth_user: Some("user".into()),
          basic_auth_password_hash: Some(hash),
          ..Default::default()
        },
      ),
      (
        p_rate,
        TunnelAccessRule {
          connect_hosts: vec!["rate.svc.example.com".into()],
          rate_limit_rps: 1,
          rate_limit_burst: 1,
          ..Default::default()
        },
      ),
      (
        p_share,
        TunnelAccessRule {
          connect_hosts: vec!["share.example.com".into()],
          require_share: true,
          ..Default::default()
        },
      ),
      (
        p_cidr,
        TunnelAccessRule {
          connect_hosts: vec!["deny.svc.example.com".into()],
          deny_cidrs: vec!["127.0.0.0/8".into()],
          ..Default::default()
        },
      ),
    ],
    backend,
    true,
  )
  .await;

  // host 不在 connect_hosts → 403；通配符不匹配裸域 → 403；未知隧道 → 404
  let (status, head, _) = h1_connect(stack.http_port, &format!("evil.example.com:{p_main}"), &[])
    .await
    .unwrap();
  assert_eq!(status, 403, "{head}");
  let (status, _, _) = h1_connect(stack.http_port, &format!("svc.example.com:{p_main}"), &[])
    .await
    .unwrap();
  assert_eq!(status, 403);
  let (status, _, _) = h1_connect(
    stack.http_port,
    &format!("ssh.example.com:{}", free_port().await),
    &[],
  )
  .await
  .unwrap();
  assert_eq!(status, 404);
  let (status, _, _) = h1_connect(stack.http_port, "not a host", &[])
    .await
    .unwrap();
  assert_eq!(status, 400);

  // h2 CONNECT 同样执行白名单/未知隧道检查
  let (mut send, conn_task) = h2_connect_client(stack.http_port).await;
  let evil = h2_connect_on(&mut send, &format!("evil.example.com:{p_main}"), &[])
    .await
    .unwrap();
  assert_eq!(evil.status, 403);
  let unknown = h2_connect_on(
    &mut send,
    &format!("ssh.example.com:{}", free_port().await),
    &[],
  )
  .await
  .unwrap();
  assert_eq!(unknown.status, 404);
  conn_task.abort();

  // Basic Auth：缺失 401 + Proxy-Authenticate；Proxy-Authorization 正确 → 200
  let auth = format!("ssh.example.com:{p_basic}");
  let (status, head, _) = h1_connect(stack.http_port, &auth, &[]).await.unwrap();
  assert_eq!(status, 401, "{head}");
  assert!(
    head
      .lines()
      .any(|l| l.eq_ignore_ascii_case("Proxy-Authenticate: Basic realm=\"intrax\"")),
    "{head}"
  );
  let (status, head, _) = h1_connect(
    stack.http_port,
    &auth,
    &[("Proxy-Authorization", "Basic dXNlcjpzZWNyZXQ=")],
  )
  .await
  .unwrap();
  assert_eq!(status, 200, "{head}");

  // 每访客限速：首次 200，下一次 429 + Retry-After: 1
  let rate_auth = format!("rate.svc.example.com:{p_rate}");
  let (status, _, s) = h1_connect(stack.http_port, &rate_auth, &[]).await.unwrap();
  assert_eq!(status, 200);
  drop(s);
  let (status, head, _) = h1_connect(stack.http_port, &rate_auth, &[]).await.unwrap();
  assert_eq!(status, 429, "{head}");
  assert!(
    head
      .lines()
      .any(|l| l.eq_ignore_ascii_case("Retry-After: 1")),
    "{head}"
  );

  // require_share / CIDR deny → 403
  let (status, _, _) = h1_connect(
    stack.http_port,
    &format!("share.example.com:{p_share}"),
    &[],
  )
  .await
  .unwrap();
  assert_eq!(status, 403);
  let (status, _, _) = h1_connect(
    stack.http_port,
    &format!("deny.svc.example.com:{p_cidr}"),
    &[],
  )
  .await
  .unwrap();
  assert_eq!(status, 403);
  stack.client_task.abort();

  // enable_connect_tunnel=false：h1 与 h2 CONNECT 均 405
  let off_port = free_port().await;
  let off = spawn_stack(
    vec![(
      off_port,
      TunnelAccessRule {
        connect_hosts: vec!["ssh.example.com".into()],
        ..Default::default()
      },
    )],
    backend,
    false,
  )
  .await;
  let (status, head, _) = h1_connect(off.http_port, &format!("ssh.example.com:{off_port}"), &[])
    .await
    .unwrap();
  assert_eq!(status, 405, "{head}");
  let (mut send, conn_task) = h2_connect_client(off.http_port).await;
  let denied = h2_connect_on(&mut send, &format!("ssh.example.com:{off_port}"), &[])
    .await
    .unwrap();
  assert_eq!(denied.status, 405);
  conn_task.abort();
  off.client_task.abort();
}

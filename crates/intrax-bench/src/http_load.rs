//! 访客侧 HTTPS 负载（经 intrax HTTPS 终结入口）：
//! `http1`（ALPN http/1.1 keep-alive）、`h2`（ALPN h2）、`grpc-unary` / `grpc-bidi`（gRPC 帧格式）。
//!
//! 每个连接一个 TLS 会话；h2/gRPC 连接上再开 `streams_per_conn` 条并发流。所有负载都统计
//! 单请求延迟（发出请求到读完响应），字节计数只含请求/响应体。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Instant;

use bytes::Bytes;
use h2::client::SendRequest;
use http::{HeaderMap, Request, StatusCode};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::histogram::Histogram;
use crate::load::{CONNECT_TIMEOUT, ConnResult, Phase, measuring, ms, stopped};
use crate::pattern;

const ALPN_H2: &[u8] = b"h2";
const ALPN_HTTP1: &[u8] = b"http/1.1";
const MAX_HEAD: usize = 64 * 1024;
const SEND_CHUNK: usize = 16 * 1024;
const GRPC_PREFIX: usize = 5;

pub const HTTP_WORKLOADS: &[&str] = &["http1", "h2", "grpc-unary", "grpc-bidi"];

/// 负载尺寸：gRPC 每条消息的字节数、每条 h2 连接的并发流数、http1/h2 响应体字节数。
pub struct HttpSizes {
  pub message_size: usize,
  pub streams_per_conn: usize,
  pub body_size: usize,
}

pub struct HttpCfg {
  pub workload: String,
  pub host: String,
  pub port: u16,
  pub sni: String,
  pub message_size: usize,
  pub streams_per_conn: usize,
  pub body_size: usize,
  pub h2_tls: Arc<rustls::ClientConfig>,
  pub h1_tls: Arc<rustls::ClientConfig>,
}

impl HttpCfg {
  pub fn new(
    workload: &str,
    host: &str,
    port: u16,
    sni: &str,
    ca: &PathBuf,
    sizes: HttpSizes,
  ) -> Result<Self, String> {
    if !HTTP_WORKLOADS.contains(&workload) {
      return Err(format!(
        "--workload must be one of {}",
        HTTP_WORKLOADS.join(",")
      ));
    }
    if !ca.is_file() {
      return Err(format!(
        "--ca {} not found (HTTPS 负载必须提供 CA 证书)",
        ca.display()
      ));
    }
    if sizes.message_size < 1 || sizes.streams_per_conn < 1 {
      return Err("--message-size and --streams-per-conn must be >= 1".into());
    }
    let h2_tls = client_config(ca, ALPN_H2)?;
    let h1_tls = client_config(ca, ALPN_HTTP1)?;
    Ok(Self {
      workload: workload.to_string(),
      host: host.to_string(),
      port,
      sni: sni.to_string(),
      message_size: sizes.message_size,
      streams_per_conn: sizes.streams_per_conn,
      body_size: sizes.body_size,
      h2_tls,
      h1_tls,
    })
  }

  fn is_grpc(&self) -> bool {
    self.workload.starts_with("grpc")
  }
}

fn client_config(ca: &PathBuf, alpn: &'static [u8]) -> Result<Arc<rustls::ClientConfig>, String> {
  let pem_text = std::fs::read(ca).map_err(|e| format!("read {}: {e}", ca.display()))?;
  let mut roots = rustls::RootCertStore::empty();
  for block in pem::parse_many(&pem_text).map_err(|e| format!("parse {}: {e}", ca.display()))? {
    roots
      .add(CertificateDer::from(block.contents()))
      .map_err(|e| format!("add CA certificate: {e}"))?;
  }
  if roots.is_empty() {
    return Err(format!("no certificates in {}", ca.display()));
  }
  // 与 intrax 主程序一致：统一使用 ring（避免 aws-lc-rs 的 cmake 构建依赖）；rustls 将其标记为
  // deprecated（缺少后量子算法），基准工具只连接自建的测试服务端。
  #[allow(deprecated)]
  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls protocol versions: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
  cfg.alpn_protocols = vec![alpn.to_vec()];
  Ok(Arc::new(cfg))
}

async fn tls_connect(
  cfg: &HttpCfg,
  tls: &Arc<rustls::ClientConfig>,
) -> Result<TlsStream<TcpStream>, String> {
  let tcp = tokio::time::timeout(
    CONNECT_TIMEOUT,
    TcpStream::connect((cfg.host.as_str(), cfg.port)),
  )
  .await
  .map_err(|_| "connect timed out".to_string())?
  .map_err(|e| e.to_string())?;
  tcp.set_nodelay(true).map_err(|e| e.to_string())?;
  let name = ServerName::try_from(cfg.sni.clone()).map_err(|e| format!("invalid --sni: {e}"))?;
  TlsConnector::from(tls.clone())
    .connect(name, tcp)
    .await
    .map_err(|e| format!("tls handshake: {e}"))
}

/// 按 h2 流控等待发送容量并发送全部数据。
async fn send_h2_data(
  stream: &mut h2::SendStream<Bytes>,
  data: Bytes,
  end: bool,
) -> Result<(), String> {
  let total = data.len();
  let mut offset = 0usize;
  while offset < total {
    let remaining = total - offset;
    stream.reserve_capacity(remaining);
    let cap = std::future::poll_fn(|cx| match stream.poll_capacity(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e.to_string())),
      Poll::Ready(None) => Poll::Ready(Ok(0)),
    })
    .await?;
    if cap == 0 {
      return Err("h2 stream closed".into());
    }
    let take = remaining.min(cap).min(SEND_CHUNK);
    stream
      .send_data(
        data.slice(offset..offset + take),
        end && offset + take == total,
      )
      .map_err(|e| e.to_string())?;
    offset += take;
  }
  Ok(())
}

fn grpc_frame(size: usize) -> Bytes {
  let mut frame = vec![0u8; GRPC_PREFIX + size];
  frame[1..5].copy_from_slice(&(size as u32).to_be_bytes());
  pattern::fill_block(&mut frame[GRPC_PREFIX..], 0);
  Bytes::from(frame)
}

fn build_request(cfg: &HttpCfg, end_with_headers: bool) -> Request<()> {
  let uri = format!("https://{}/bench", cfg.sni);
  let mut builder = Request::builder().method("POST").uri(uri);
  if cfg.is_grpc() {
    builder = builder
      .header("content-type", "application/grpc")
      .header("te", "trailers");
  } else if end_with_headers {
    builder = builder.header("content-type", "application/octet-stream");
  } else {
    builder = builder.header("content-type", "application/grpc");
  }
  builder.body(()).expect("valid benchmark request")
}

#[derive(Default)]
struct StreamStats {
  requests: u64,
  bytes_tx: u64,
  bytes_rx: u64,
  verify_errors: u64,
  /// 非 200 响应（如成员摘除时代理返回的 502），与数据完整性错误分开计数。
  status_errors: u64,
  latency: Histogram,
}

/// 响应检查失败类别：`Status` 是代理/上游返回的非 200 响应（soak 摘除成员期间属预期扰动）；
/// `Data` 是数据完整性不符（正文字节数、grpc-status、状态行无法识别等）。
enum CheckFail {
  Status(String),
  Data(String),
}

/// 记录一次响应检查失败；每条连接/流只打印前 3 条，避免错误刷屏。
fn note_fail(status_errors: &mut u64, verify_errors: &mut u64, fail: CheckFail) {
  let (count, msg) = match &fail {
    CheckFail::Status(m) => (status_errors, m),
    CheckFail::Data(m) => (verify_errors, m),
  };
  *count += 1;
  if *count <= 3 {
    eprintln!("response check failed: {msg}");
  }
}

/// 响应完整性校验：状态 200、正文字节数符合预期；gRPC 还要求 trailers 的 `grpc-status: 0`。
/// 代理返回的 502 等错误响应正文为空，不校验就会被当成成功请求。
fn check_response(
  grpc: bool,
  status: StatusCode,
  rx: u64,
  expected: u64,
  trailers: Option<&HeaderMap>,
) -> Result<(), CheckFail> {
  if status != StatusCode::OK {
    return Err(CheckFail::Status(format!(
      "status {status}, body {rx} bytes"
    )));
  }
  if rx != expected {
    return Err(CheckFail::Data(format!(
      "body {rx} bytes, expected {expected}"
    )));
  }
  if grpc {
    return match trailers
      .and_then(|t| t.get("grpc-status"))
      .and_then(|v| v.to_str().ok())
    {
      Some("0") => Ok(()),
      other => Err(CheckFail::Data(format!("grpc-status {other:?}"))),
    };
  }
  Ok(())
}

/// 把读取到的 DATA 计入接收字节并归还流控容量。
async fn drain_body(body: &mut h2::RecvStream) -> u64 {
  let mut rx = 0u64;
  while let Some(Ok(chunk)) = body.data().await {
    let _ = body.flow_control().release_capacity(chunk.len());
    rx += chunk.len() as u64;
  }
  rx
}

/// 一条 h2 流上的请求循环：h2 / grpc-unary 每请求一条流，grpc-bidi 为一条长流。
async fn stream_loop(
  cfg: Arc<HttpCfg>,
  send_req: SendRequest<Bytes>,
  phase: watch::Receiver<Phase>,
) -> Result<StreamStats, String> {
  let mut stats = StreamStats::default();
  if cfg.workload == "grpc-bidi" {
    let mut ready = send_req.clone().ready().await.map_err(|e| e.to_string())?;
    let (fut, mut send) = ready
      .send_request(build_request(&cfg, false), false)
      .map_err(|e| e.to_string())?;
    let resp = fut.await.map_err(|e| e.to_string())?;
    if resp.status() != StatusCode::OK {
      return Err(format!("gRPC stream status {}", resp.status()));
    }
    let mut body = resp.into_body();
    let frame_len = GRPC_PREFIX + cfg.message_size;
    let mut acc: Vec<u8> = Vec::with_capacity(frame_len * 2);
    loop {
      if stopped(&phase) {
        break;
      }
      let t = Instant::now();
      send_h2_data(&mut send, grpc_frame(cfg.message_size), false).await?;
      // 目标端逐条回显：等到一条完整帧（长度以帧头为准，用于校验回显是否完整）。
      let echoed = loop {
        if acc.len() >= GRPC_PREFIX {
          let n = u32::from_be_bytes([acc[1], acc[2], acc[3], acc[4]]) as usize;
          if acc.len() >= GRPC_PREFIX + n {
            acc.drain(..GRPC_PREFIX + n);
            break GRPC_PREFIX + n;
          }
        }
        match body.data().await {
          Some(Ok(chunk)) => {
            let _ = body.flow_control().release_capacity(chunk.len());
            acc.extend_from_slice(&chunk);
          }
          _ => return Err("gRPC stream ended unexpectedly".into()),
        }
      };
      if measuring(&phase) {
        stats.bytes_tx += frame_len as u64;
        stats.bytes_rx += echoed as u64;
        if echoed == frame_len {
          stats.requests += 1;
          stats.latency.record(ms(t.elapsed()));
        } else {
          note_fail(
            &mut stats.status_errors,
            &mut stats.verify_errors,
            CheckFail::Data(format!("gRPC echoed {echoed} bytes, expected {frame_len}")),
          );
        }
      }
    }
    let _ = send.send_data(Bytes::new(), true);
    match body.trailers().await {
      Ok(t) => {
        if let Err(fail) = check_response(
          true,
          StatusCode::OK,
          frame_len as u64,
          frame_len as u64,
          t.as_ref(),
        ) {
          note_fail(&mut stats.status_errors, &mut stats.verify_errors, fail);
        }
      }
      Err(e) => note_fail(
        &mut stats.status_errors,
        &mut stats.verify_errors,
        CheckFail::Data(format!("gRPC trailers: {e}")),
      ),
    }
    return Ok(stats);
  }

  let grpc = cfg.is_grpc();
  loop {
    if stopped(&phase) {
      break;
    }
    let t = Instant::now();
    let mut ready = match send_req.clone().ready().await {
      Ok(r) => r,
      Err(e) => return Err(e.to_string()),
    };
    let (fut, mut send) = match ready.send_request(build_request(&cfg, !grpc), !grpc) {
      Ok(v) => v,
      Err(e) => return Err(e.to_string()),
    };
    let tx_bytes = if grpc {
      let frame = grpc_frame(cfg.message_size);
      let n = frame.len() as u64;
      send_h2_data(&mut send, frame, true).await?;
      n
    } else {
      0
    };
    let resp = fut.await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let mut body = resp.into_body();
    let rx = drain_body(&mut body).await;
    let trailers = if grpc {
      body.trailers().await.map_err(|e| e.to_string())?
    } else {
      None
    };
    if measuring(&phase) {
      stats.bytes_tx += tx_bytes;
      stats.bytes_rx += rx;
      // gRPC 回显的字节数等于请求字节数；http1/h2 的正文等于 --body-size。
      match check_response(
        grpc,
        status,
        rx,
        if grpc { tx_bytes } else { cfg.body_size as u64 },
        trailers.as_ref(),
      ) {
        Ok(()) => {
          stats.requests += 1;
          stats.latency.record(ms(t.elapsed()));
        }
        Err(fail) => note_fail(&mut stats.status_errors, &mut stats.verify_errors, fail),
      }
    }
  }
  Ok(stats)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
  if buf.len() < 4 {
    return None;
  }
  (0..=buf.len() - 4).find(|&i| &buf[i..i + 4] == b"\r\n\r\n")
}

/// HTTP/1.1 keep-alive 连接：每请求写一行固定请求，读响应头 + Content-Length 正文。
async fn h1_loop(
  cfg: &HttpCfg,
  mut io: TlsStream<TcpStream>,
  phase: &watch::Receiver<Phase>,
  res: &mut ConnResult,
) -> Result<(), String> {
  let req = format!(
    "POST /bench HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: 0\r\n\r\n",
    cfg.sni
  );
  let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
  let mut tmp = [0u8; 16 * 1024];
  loop {
    if stopped(phase) {
      break;
    }
    let t = Instant::now();
    io.write_all(req.as_bytes())
      .await
      .map_err(|e| e.to_string())?;
    loop {
      if find_head_end(&buf).is_some() {
        break;
      }
      if buf.len() > MAX_HEAD {
        return Err("response head too large".into());
      }
      let n = io.read(&mut tmp).await.map_err(|e| e.to_string())?;
      if n == 0 {
        return Err("connection closed before response head".into());
      }
      buf.extend_from_slice(&tmp[..n]);
    }
    let head_end = find_head_end(&buf).unwrap_or(0) + 4;
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let status_line = head.lines().next().unwrap_or_default().to_string();
    let ok_status =
      status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    let content_length = head
      .lines()
      .find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
          .eq_ignore_ascii_case("content-length")
          .then(|| v.trim().parse::<usize>().ok())
          .flatten()
      })
      .unwrap_or(0);
    while buf.len() < head_end + content_length {
      let n = io.read(&mut tmp).await.map_err(|e| e.to_string())?;
      if n == 0 {
        return Err("connection closed before response body".into());
      }
      buf.extend_from_slice(&tmp[..n]);
    }
    buf.drain(..head_end + content_length);
    if measuring(phase) {
      res.bytes_tx += req.len() as u64;
      res.bytes_rx += content_length as u64;
      if !ok_status {
        note_fail(
          &mut res.status_errors,
          &mut res.verify_errors,
          CheckFail::Status(format!("status line {status_line:?}")),
        );
      } else if content_length != cfg.body_size {
        note_fail(
          &mut res.status_errors,
          &mut res.verify_errors,
          CheckFail::Data(format!(
            "body {content_length} bytes, expected {}",
            cfg.body_size
          )),
        );
      } else {
        res.requests += 1;
        res.latency.record(ms(t.elapsed()));
      }
    }
  }
  Ok(())
}

/// 每连接任务：建立 TLS 会话后按负载运行；返回与 TCP 负载相同口径的计数。
pub async fn conn_task(
  cfg: Arc<HttpCfg>,
  phase: watch::Receiver<Phase>,
  ready: Arc<AtomicU64>,
) -> ConnResult {
  let mut res = ConnResult::default();
  let t0 = Instant::now();
  if cfg.workload == "http1" {
    match tls_connect(&cfg, &cfg.h1_tls).await {
      Ok(io) => {
        res.connects += 1;
        res.connect_latency.record(ms(t0.elapsed()));
        ready.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = h1_loop(&cfg, io, &phase, &mut res).await {
          res.io_errors += 1;
          eprintln!("http1 connection error: {e}");
        }
      }
      Err(e) => {
        res.connect_errors += 1;
        eprintln!("http1 connect error: {e}");
        ready.fetch_add(1, Ordering::Relaxed);
      }
    }
    return res;
  }
  // h2 / gRPC：一条 TLS 连接 + 若干并发流。
  let connected = async {
    let io = tls_connect(&cfg, &cfg.h2_tls).await?;
    let (send_req, conn) = h2::client::handshake(io).await.map_err(|e| e.to_string())?;
    tokio::spawn(async move {
      let _ = conn.await;
    });
    Ok::<_, String>(send_req)
  }
  .await;
  let send_req = match connected {
    Ok(s) => s,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("h2 connection error: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  res.connects += 1;
  res.connect_latency.record(ms(t0.elapsed()));
  ready.fetch_add(1, Ordering::Relaxed);
  let mut streams = JoinSet::new();
  for _ in 0..cfg.streams_per_conn.max(1) {
    let send = send_req.clone();
    let cfg = cfg.clone();
    let phase = phase.clone();
    streams.spawn(async move { stream_loop(cfg, send, phase).await });
  }
  while let Some(joined) = streams.join_next().await {
    match joined {
      Ok(Ok(stats)) => {
        res.requests += stats.requests;
        res.bytes_tx += stats.bytes_tx;
        res.bytes_rx += stats.bytes_rx;
        res.verify_errors += stats.verify_errors;
        res.status_errors += stats.status_errors;
        res.latency.merge(&stats.latency);
      }
      Ok(Err(e)) => {
        res.io_errors += 1;
        eprintln!("h2 stream error: {e}");
      }
      Err(e) => {
        res.io_errors += 1;
        eprintln!("h2 stream task panicked: {e}");
      }
    }
  }
  res
}

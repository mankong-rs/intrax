//! 本地服务模拟（位于 intrax 客户端之后）。访客负载经 intrax 隧道到达这里。
//!
//! 每条连接的首字节选择模式：`D` 持续发送、`U` 持续接收并计数、`B` 双向、
//! `E`/`S` 回显。`--stats-port` 提供一个返回 JSON 计数的小 HTTP 端点，
//! 供编排脚本读取目标端实际收到的字节数。

use std::io::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::http_target;
use crate::pattern;

const BLOCK: usize = 64 * 1024;

#[derive(Default)]
pub(crate) struct Stats {
  pub(crate) connections: AtomicU64,
  pub(crate) bytes_in: AtomicU64,
  pub(crate) bytes_out: AtomicU64,
  pub(crate) verify_errors: AtomicU64,
}

fn fail(msg: &str) -> ExitCode {
  eprintln!("intrax-bench target: {msg}");
  ExitCode::from(2)
}

/// `intrax-bench target --port P [--bind 127.0.0.1] [--stats-port P]
/// [--proto tcp|http] [--body-size N]`
pub async fn run(args: &[String]) -> ExitCode {
  let mut port: Option<u16> = None;
  let mut stats_port: Option<u16> = None;
  let mut bind = "127.0.0.1".to_string();
  let mut proto = "tcp".to_string();
  let mut body_size: usize = 16 * 1024;
  let mut cert = "server.crt".to_string();
  let mut key = "server.key".to_string();
  let mut iter = args.iter();
  while let Some(a) = iter.next() {
    match a.as_str() {
      "--proto" => proto = iter.next().cloned().unwrap_or_default(),
      "--body-size" => {
        body_size = iter
          .next()
          .and_then(|v| v.parse().ok())
          .unwrap_or(16 * 1024)
      }
      "--port" => port = iter.next().and_then(|v| v.parse().ok()),
      "--stats-port" => stats_port = iter.next().and_then(|v| v.parse().ok()),
      "--bind" => bind = iter.next().cloned().unwrap_or_default(),
      "--cert" => cert = iter.next().cloned().unwrap_or_default(),
      "--key" => key = iter.next().cloned().unwrap_or_default(),
      _ => {}
    }
  }
  let Some(port) = port else {
    return fail(
      "usage: intrax-bench target --port P [--bind ADDR] [--stats-port P] [--proto tcp|http] [--body-size N]",
    );
  };
  if proto != "tcp" && proto != "http" && proto != "h3" {
    return fail("--proto must be tcp, http or h3");
  }
  let stats = Arc::new(Stats::default());
  if proto == "h3" {
    return crate::h3_target::run(
      &bind,
      port,
      body_size,
      std::path::Path::new(&cert),
      std::path::Path::new(&key),
      stats_port,
      stats,
    )
    .await;
  }
  let listener = match TcpListener::bind((bind.as_str(), port)).await {
    Ok(l) => l,
    Err(e) => return fail(&format!("bind {bind}:{port}: {e}")),
  };
  if let Some(sp) = stats_port {
    let stats = stats.clone();
    tokio::spawn(async move {
      if let Ok(l) = TcpListener::bind(("127.0.0.1", sp)).await {
        loop {
          let Ok((mut sock, _)) = l.accept().await else {
            break;
          };
          let stats = stats.clone();
          tokio::spawn(async move {
            let body = stats_json(&stats);
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
              body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
          });
        }
      }
    });
  }
  let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
  let _ = writeln!(
    std::io::stdout(),
    "{{\"target\":\"{proto}\",\"bind\":\"{bind}\",\"port\":{actual_port}}}"
  );
  loop {
    let (stream, _peer): (TcpStream, SocketAddr) = match listener.accept().await {
      Ok(v) => v,
      Err(e) => {
        eprintln!("target accept error: {e}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        continue;
      }
    };
    // 目标端所有连接都禁用 Nagle：HTTP/2 小帧往返（h2c 握手、gRPC 消息）否则会被延迟 ACK
    // 拖成 ~40ms 一步（基准工具自身的测量伪影，不是被测数据面行为）。
    let _ = stream.set_nodelay(true);
    let stats = stats.clone();
    if proto == "http" {
      tokio::spawn(async move {
        http_target::handle(stream, body_size).await;
      });
      continue;
    }
    tokio::spawn(async move {
      handle(stream, stats).await;
    });
  }
}

pub(crate) fn stats_json(stats: &Stats) -> String {
  format!(
    "{{\"connections\":{},\"bytes_in\":{},\"bytes_out\":{},\"verify_errors\":{}}}",
    stats.connections.load(Ordering::Relaxed),
    stats.bytes_in.load(Ordering::Relaxed),
    stats.bytes_out.load(Ordering::Relaxed),
    stats.verify_errors.load(Ordering::Relaxed)
  )
}

async fn handle(mut stream: TcpStream, stats: Arc<Stats>) {
  stats.connections.fetch_add(1, Ordering::Relaxed);
  let mut mode = [0u8; 1];
  if stream.read_exact(&mut mode).await.is_err() {
    return;
  }
  match mode[0] {
    b'D' => send_forever(&mut stream, &stats).await,
    b'U' => recv_count(&mut stream, &stats).await,
    b'B' => {
      let (mut rd, wr) = stream.into_split();
      let writer_stats = stats.clone();
      let writer = tokio::spawn(async move {
        let mut wr = wr;
        send_forever(&mut wr, &writer_stats).await;
      });
      recv_count(&mut rd, &stats).await;
      writer.abort();
    }
    b'E' => echo(&mut stream).await,
    // 短连接：回显一次后由目标端主动关闭，TIME_WAIT 留在固定端口一侧，不占用负载端临时端口。
    b'S' => echo_once(&mut stream).await,
    _ => {}
  }
}

async fn send_forever<W: AsyncWriteExt + Unpin>(w: &mut W, stats: &Stats) {
  let mut buf = vec![0u8; BLOCK];
  let mut offset = 0u64;
  loop {
    pattern::fill_block(&mut buf, offset);
    if w.write_all(&buf).await.is_err() {
      break;
    }
    stats.bytes_out.fetch_add(BLOCK as u64, Ordering::Relaxed);
    offset += BLOCK as u64;
  }
}

async fn recv_count<R: AsyncReadExt + Unpin>(r: &mut R, stats: &Stats) {
  let mut buf = vec![0u8; BLOCK];
  let mut offset = 0u64;
  loop {
    let n = match r.read(&mut buf).await {
      Ok(0) | Err(_) => break,
      Ok(n) => n,
    };
    stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
    stats
      .verify_errors
      .fetch_add(pattern::verify(&buf[..n], offset), Ordering::Relaxed);
    offset += n as u64;
  }
}

async fn echo_once(stream: &mut TcpStream) {
  let mut buf = vec![0u8; 4096];
  let n = match stream.read(&mut buf).await {
    Ok(0) | Err(_) => return,
    Ok(n) => n,
  };
  if stream.write_all(&buf[..n]).await.is_ok() {
    let _ = stream.shutdown().await;
  }
}

async fn echo(stream: &mut TcpStream) {
  let mut buf = vec![0u8; BLOCK];
  loop {
    let n = match stream.read(&mut buf).await {
      Ok(0) | Err(_) => break,
      Ok(n) => n,
    };
    if stream.write_all(&buf[..n]).await.is_err() {
      break;
    }
  }
}

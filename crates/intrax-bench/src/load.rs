//! 访客侧 TCP 负载：`download` / `upload` / `bidirectional` / `latency` / `shortconn`。
//!
//! 同一进程内完成预热与测量：连接先建立并进入预热阶段，控制器切换到测量阶段后
//! 才开始计数，因此统计窗口内没有建连抖动。结果以 JSON 输出到 stdout。

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::h3_load::{H3Cfg, H3Sizes};
use crate::histogram::Histogram;
use crate::http_load::{self, HTTP_WORKLOADS, HttpCfg, HttpSizes};
use crate::pattern;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase {
  Warmup,
  Measure,
  Stop,
}

const REQ_BYTES: usize = 64;
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);
const EOF_TIMEOUT: Duration = Duration::from_secs(5);
const TICKS_PER_SEC: f64 = 100.0;
/// 短连接负载的绝对运行上限，防止控制信号丢失后无限建连。
const MAX_RUN: Duration = Duration::from_secs(7 * 24 * 3600);

const TCP_WORKLOADS: &[&str] = &[
  "download",
  "upload",
  "bidirectional",
  "latency",
  "shortconn",
];

struct Cfg {
  workload: String,
  host: String,
  port: u16,
  chunk: usize,
}

#[derive(Default)]
pub(crate) struct ConnResult {
  pub(crate) bytes_rx: u64,
  pub(crate) bytes_tx: u64,
  pub(crate) requests: u64,
  pub(crate) connects: u64,
  pub(crate) connect_errors: u64,
  pub(crate) io_errors: u64,
  pub(crate) verify_errors: u64,
  /// 非 200 响应计数（如代理 502），与数据完整性错误分开。
  pub(crate) status_errors: u64,
  pub(crate) latency: Histogram,
  pub(crate) connect_latency: Histogram,
}

fn fail(msg: &str) -> ExitCode {
  eprintln!("intrax-bench load: {msg}");
  ExitCode::from(2)
}

pub(crate) fn ms(d: Duration) -> f64 {
  d.as_secs_f64() * 1000.0
}

/// 本进程的 CPU 时间（utime+stime，秒）；非 Linux 返回 `None`。
fn proc_cpu_sec() -> Option<f64> {
  if !cfg!(target_os = "linux") {
    return None;
  }
  let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
  let after = stat.rsplit_once(')')?.1;
  let fields: Vec<&str> = after.split_whitespace().collect();
  let utime: u64 = fields.get(11)?.parse().ok()?;
  let stime: u64 = fields.get(12)?.parse().ok()?;
  Some((utime + stime) as f64 / TICKS_PER_SEC)
}

/// `intrax-bench load --workload W --host H --port P [--connections N]
/// [--warmup S] [--seconds S] [--chunk B]`
pub async fn run(args: &[String]) -> ExitCode {
  let mut workload = String::new();
  let mut host = "127.0.0.1".to_string();
  let mut port: Option<u16> = None;
  let mut connections: u64 = 1;
  let mut warmup = 0.0f64;
  let mut seconds = 10.0f64;
  let mut chunk: usize = 64 * 1024;
  let mut sni = String::new();
  let mut ca: Option<std::path::PathBuf> = None;
  let mut streams_per_conn: usize = 1;
  let mut body_size: usize = 16 * 1024;
  let mut message_size: usize = 1024;
  let mut iter = args.iter();
  while let Some(a) = iter.next() {
    match a.as_str() {
      "--workload" => workload = iter.next().cloned().unwrap_or_default(),
      "--host" => host = iter.next().cloned().unwrap_or_default(),
      "--port" => port = iter.next().and_then(|v| v.parse().ok()),
      "--connections" => connections = iter.next().and_then(|v| v.parse().ok()).unwrap_or(1),
      "--warmup" => warmup = iter.next().and_then(|v| v.parse().ok()).unwrap_or(0.0),
      "--seconds" => seconds = iter.next().and_then(|v| v.parse().ok()).unwrap_or(10.0),
      "--chunk" => {
        chunk = iter
          .next()
          .and_then(|v| v.parse().ok())
          .unwrap_or(64 * 1024)
      }
      "--sni" => sni = iter.next().cloned().unwrap_or_default(),
      "--ca" => ca = iter.next().map(std::path::PathBuf::from),
      "--streams-per-conn" => {
        streams_per_conn = iter.next().and_then(|v| v.parse().ok()).unwrap_or(1)
      }
      "--body-size" => {
        body_size = iter
          .next()
          .and_then(|v| v.parse().ok())
          .unwrap_or(16 * 1024)
      }
      "--message-size" => message_size = iter.next().and_then(|v| v.parse().ok()).unwrap_or(1024),
      _ => {}
    }
  }
  let is_http = HTTP_WORKLOADS.contains(&workload.as_str());
  let is_h3 = workload == "h3";
  if !is_http && !is_h3 && !TCP_WORKLOADS.contains(&workload.as_str()) {
    return fail(&format!(
      "--workload must be one of {}",
      [TCP_WORKLOADS, HTTP_WORKLOADS, &["h3"][..]]
        .concat()
        .join(",")
    ));
  }
  let sni_eff = if sni.is_empty() { host.clone() } else { sni };
  let ca_path = ca.unwrap_or_else(|| std::path::PathBuf::from("ca.crt"));
  let h3_cfg = if is_h3 {
    match H3Cfg::new(
      &host,
      port.unwrap_or(0),
      &sni_eff,
      &ca_path,
      H3Sizes {
        streams_per_conn,
        body_size,
      },
    ) {
      Ok(c) => Some(Arc::new(c)),
      Err(e) => return fail(&e),
    }
  } else {
    None
  };
  let http_cfg = if is_http {
    match HttpCfg::new(
      &workload,
      &host,
      port.unwrap_or(0),
      &sni_eff,
      &ca_path,
      HttpSizes {
        message_size,
        streams_per_conn,
        body_size,
      },
    ) {
      Ok(c) => Some(Arc::new(c)),
      Err(e) => return fail(&e),
    }
  } else {
    None
  };
  let Some(port) = port else {
    return fail("--port is required");
  };
  if connections < 1 || seconds <= 0.0 || warmup < 0.0 || chunk < 1 {
    return fail("invalid --connections/--seconds/--warmup/--chunk");
  }
  let cfg = Arc::new(Cfg {
    workload,
    host,
    port,
    chunk,
  });

  let cpu0 = proc_cpu_sec();
  let (phase_tx, phase_rx) = watch::channel(Phase::Warmup);
  let ready = Arc::new(AtomicU64::new(0));
  let mut set = tokio::task::JoinSet::new();
  for _ in 0..connections {
    let rx = phase_rx.clone();
    let ready = ready.clone();
    if let Some(h3) = h3_cfg.clone() {
      set.spawn(async move { crate::h3_load::conn_task(h3, rx, ready).await });
    } else if let Some(http) = http_cfg.clone() {
      set.spawn(async move { http_load::conn_task(http, rx, ready).await });
    } else {
      let cfg = cfg.clone();
      set.spawn(async move { conn_task(&cfg, rx, ready).await });
    }
  }
  // 短连接负载每请求新建连接，没有“全部就绪”的概念。
  if cfg.workload != "shortconn" {
    let deadline = Instant::now() + Duration::from_secs(60);
    while ready.load(Ordering::Relaxed) < connections && Instant::now() < deadline {
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  }
  if warmup > 0.0 {
    tokio::time::sleep(Duration::from_secs_f64(warmup)).await;
  }
  let _ = phase_tx.send(Phase::Measure);
  let t0 = Instant::now();
  tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
  let _ = phase_tx.send(Phase::Stop);
  let elapsed = t0.elapsed().as_secs_f64();

  let deadline = tokio::time::Instant::from_std(Instant::now() + DRAIN_TIMEOUT);
  let mut results: Vec<ConnResult> = Vec::new();
  loop {
    match tokio::time::timeout_at(deadline, set.join_next()).await {
      Ok(Some(Ok(r))) => results.push(r),
      Ok(Some(Err(e))) => eprintln!("load task panicked: {e}"),
      Ok(None) => break,
      Err(_) => break,
    }
  }
  let cpu1 = proc_cpu_sec();

  let mut total = ConnResult::default();
  for r in &results {
    total.bytes_rx += r.bytes_rx;
    total.bytes_tx += r.bytes_tx;
    total.requests += r.requests;
    total.connects += r.connects;
    total.connect_errors += r.connect_errors;
    total.io_errors += r.io_errors;
    total.verify_errors += r.verify_errors;
    total.status_errors += r.status_errors;
    total.latency.merge(&r.latency);
    total.connect_latency.merge(&r.connect_latency);
  }
  let has_latency = is_http || is_h3 || matches!(cfg.workload.as_str(), "latency" | "shortconn");
  let bytes = total.bytes_rx + total.bytes_tx;
  let out = serde_json::json!({
    "tool": "intrax-bench",
    "version": env!("CARGO_PKG_VERSION"),
    "workload": cfg.workload,
    "host": cfg.host,
    "port": cfg.port,
    "connections": connections,
    "warmup_sec": warmup,
    "seconds": seconds,
    "elapsed_sec": round4(elapsed),
    "bytes_rx": total.bytes_rx,
    "bytes_tx": total.bytes_tx,
    "bytes": bytes,
    "throughput_mib_s": round4(bytes as f64 / elapsed / 1_048_576.0),
    "requests": total.requests,
    "requests_per_sec": round4(total.requests as f64 / elapsed),
    "connects": total.connects,
    "connect_errors": total.connect_errors,
    "io_errors": total.io_errors,
    "verify_errors": total.verify_errors,
    "status_errors": total.status_errors,
    "latency": if has_latency { total.latency.summary() } else { serde_json::Value::Null },
    "connect_latency": total.connect_latency.summary(),
    "streams_per_conn": if is_http || is_h3 { Some(streams_per_conn) } else { None },
    "body_size": if is_http || is_h3 { Some(body_size) } else { None },
    "message_size": if is_http && cfg.workload.starts_with("grpc") {
      Some(message_size)
    } else {
      None
    },
    "loadgen_cpu_sec": cpu0.zip(cpu1).map(|(a, b)| round4(b - a)),
  });
  // stdout 可能接管道后被提前关闭，写失败不应 panic。
  let _ = writeln!(std::io::stdout(), "{out}");
  if total.connect_errors > 0
    || total.io_errors > 0
    || total.verify_errors > 0
    || total.status_errors > 0
  {
    return ExitCode::from(1);
  }
  ExitCode::SUCCESS
}

fn round4(v: f64) -> f64 {
  (v * 10_000.0).round() / 10_000.0
}

pub(crate) fn measuring(rx: &watch::Receiver<Phase>) -> bool {
  matches!(*rx.borrow(), Phase::Measure)
}

pub(crate) fn stopped(rx: &watch::Receiver<Phase>) -> bool {
  matches!(*rx.borrow(), Phase::Stop)
}

async fn connect_setup(cfg: &Cfg, mode: u8) -> std::io::Result<TcpStream> {
  let stream = tokio::time::timeout(
    CONNECT_TIMEOUT,
    TcpStream::connect((cfg.host.as_str(), cfg.port)),
  )
  .await
  .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))??;
  stream.set_nodelay(true)?;
  let mut stream = stream;
  stream.write_all(&[mode]).await?;
  Ok(stream)
}

async fn conn_task(cfg: &Cfg, phase: watch::Receiver<Phase>, ready: Arc<AtomicU64>) -> ConnResult {
  let mut res = ConnResult::default();
  if cfg.workload == "shortconn" {
    shortconn_loop(cfg, &phase, &mut res).await;
    return res;
  }
  let t0 = Instant::now();
  let mode = match cfg.workload.as_str() {
    "download" => b'D',
    "upload" => b'U',
    "bidirectional" => b'B',
    _ => b'E',
  };
  let mut stream = match connect_setup(cfg, mode).await {
    Ok(s) => s,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("load connection failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  res.connects += 1;
  res.connect_latency.record(ms(t0.elapsed()));
  ready.fetch_add(1, Ordering::Relaxed);
  let r = match cfg.workload.as_str() {
    "download" => download(&mut stream, cfg, &phase, &mut res).await,
    "upload" => upload(&mut stream, cfg, &phase, &mut res).await,
    "bidirectional" => bidirectional(&mut stream, cfg, &phase, &mut res).await,
    _ => latency_loop(&mut stream, &phase, &mut res).await,
  };
  if let Err(e) = r {
    res.io_errors += 1;
    eprintln!("load io error: {e}");
  }
  res
}

async fn download(
  stream: &mut TcpStream,
  cfg: &Cfg,
  phase: &watch::Receiver<Phase>,
  res: &mut ConnResult,
) -> std::io::Result<()> {
  let mut buf = vec![0u8; cfg.chunk];
  let mut offset = 0u64;
  loop {
    if stopped(phase) {
      break;
    }
    let n = stream.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    if measuring(phase) {
      res.bytes_rx += n as u64;
      res.verify_errors += pattern::verify(&buf[..n], offset);
    }
    offset += n as u64;
  }
  Ok(())
}

async fn upload(
  stream: &mut TcpStream,
  cfg: &Cfg,
  phase: &watch::Receiver<Phase>,
  res: &mut ConnResult,
) -> std::io::Result<()> {
  let mut buf = vec![0u8; cfg.chunk];
  let mut offset = 0u64;
  loop {
    if stopped(phase) {
      break;
    }
    pattern::fill_block(&mut buf, offset);
    stream.write_all(&buf).await?;
    if measuring(phase) {
      res.bytes_tx += buf.len() as u64;
    }
    offset += buf.len() as u64;
  }
  Ok(())
}

async fn bidirectional(
  stream: &mut TcpStream,
  cfg: &Cfg,
  phase: &watch::Receiver<Phase>,
  res: &mut ConnResult,
) -> std::io::Result<()> {
  let chunk = cfg.chunk;
  let phase = phase.clone();
  let (mut rd, mut wr) = stream.split();
  let reader = async {
    let mut buf = vec![0u8; chunk];
    let mut offset = 0u64;
    let (mut rx, mut bad, mut errs) = (0u64, 0u64, 0u64);
    loop {
      if stopped(&phase) {
        break;
      }
      let n = match rd.read(&mut buf).await {
        Ok(n) => n,
        Err(_) => {
          errs += 1;
          break;
        }
      };
      if n == 0 {
        break;
      }
      if measuring(&phase) {
        rx += n as u64;
        bad += pattern::verify(&buf[..n], offset);
      }
      offset += n as u64;
    }
    (rx, bad, errs)
  };
  let phase_w = phase.clone();
  let writer = async {
    let mut buf = vec![0u8; chunk];
    let mut offset = 0u64;
    let (mut tx, mut errs) = (0u64, 0u64);
    loop {
      if stopped(&phase_w) {
        break;
      }
      pattern::fill_block(&mut buf, offset);
      if wr.write_all(&buf).await.is_err() {
        errs += 1;
        break;
      }
      if measuring(&phase_w) {
        tx += buf.len() as u64;
      }
      offset += buf.len() as u64;
    }
    (tx, errs)
  };
  let ((rx, bad, err_r), (tx, err_w)) = tokio::join!(reader, writer);
  res.bytes_rx += rx;
  res.bytes_tx += tx;
  res.verify_errors += bad;
  res.io_errors += err_r + err_w;
  Ok(())
}

/// 回显一次请求-应答并返回耗时（毫秒）。
async fn ping(stream: &mut TcpStream) -> std::io::Result<f64> {
  let req = [0u8; REQ_BYTES];
  let mut resp = [0u8; REQ_BYTES];
  let t = Instant::now();
  stream.write_all(&req).await?;
  stream.read_exact(&mut resp).await?;
  Ok(ms(t.elapsed()))
}

async fn latency_loop(
  stream: &mut TcpStream,
  phase: &watch::Receiver<Phase>,
  res: &mut ConnResult,
) -> std::io::Result<()> {
  loop {
    if stopped(phase) {
      break;
    }
    let dt = ping(stream).await?;
    if measuring(phase) {
      res.latency.record(dt);
      res.requests += 1;
      res.bytes_tx += REQ_BYTES as u64;
      res.bytes_rx += REQ_BYTES as u64;
    }
  }
  Ok(())
}

async fn shortconn_loop(cfg: &Cfg, phase: &watch::Receiver<Phase>, res: &mut ConnResult) {
  let t_all = Instant::now();
  loop {
    if stopped(phase) || t_all.elapsed() > MAX_RUN {
      break;
    }
    let t0 = Instant::now();
    let outcome = async {
      let mut stream = connect_setup(cfg, b'S').await?;
      let dt = ping(&mut stream).await?;
      // 等目标端关闭（被动关闭方不进入 TIME_WAIT）。
      let mut extra = [0u8; 64];
      loop {
        match tokio::time::timeout(EOF_TIMEOUT, stream.read(&mut extra)).await {
          Ok(Ok(0)) => break,
          Ok(Ok(_)) => continue,
          Ok(Err(e)) => return Err(e),
          Err(_) => {
            return Err(std::io::Error::new(
              std::io::ErrorKind::TimedOut,
              "target did not close after echo",
            ));
          }
        }
      }
      Ok::<f64, std::io::Error>(dt)
    }
    .await;
    match outcome {
      Ok(dt) => {
        if measuring(phase) {
          res.requests += 1;
          res.connects += 1;
          res.latency.record(ms(t0.elapsed()));
          res.connect_latency.record(dt);
          res.bytes_tx += REQ_BYTES as u64;
          res.bytes_rx += REQ_BYTES as u64;
        }
      }
      Err(e) => {
        if measuring(phase) {
          res.connect_errors += 1;
        }
        eprintln!("shortconn request failed: {e}");
      }
    }
  }
}

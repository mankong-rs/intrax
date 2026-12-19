//! 主动告警：Webhook JSON 与可选 SMTP，带冷却去重、有界队列、重试与 Prometheus 统计。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use intrax_core::config::AlertsConfig;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

const QUEUE_CAPACITY: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
  pub event: String,
  pub severity: String,
  pub message: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub details: Option<serde_json::Value>,
  pub timestamp: u64,
}

impl Alert {
  pub fn new(event: impl Into<String>, severity: &str, message: impl Into<String>) -> Self {
    Self {
      event: event.into(),
      severity: severity.into(),
      message: message.into(),
      details: None,
      timestamp: now_unix(),
    }
  }

  pub fn with_details(mut self, details: serde_json::Value) -> Self {
    self.details = Some(details);
    self
  }
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

#[derive(Default)]
struct Stats {
  queue_depth: AtomicI64,
  sent: Mutex<BTreeMap<(String, String), u64>>,
}

impl Stats {
  fn record(&self, event: &str, result: &str) {
    let mut m = self.sent.lock().unwrap_or_else(|e| e.into_inner());
    *m.entry((event.to_string(), result.to_string()))
      .or_default() += 1;
  }

  fn render(&self) -> String {
    let depth = self.queue_depth.load(Ordering::Relaxed).max(0);
    let mut out = String::from("# TYPE intrax_alerts_queue_depth gauge\n");
    out.push_str(&format!("intrax_alerts_queue_depth {depth}\n"));
    out.push_str("# TYPE intrax_alerts_sent_total counter\n");
    let m = self.sent.lock().unwrap_or_else(|e| e.into_inner());
    for ((event, result), v) in m.iter() {
      let esc = |s: &str| {
        s.replace('\\', "\\\\")
          .replace('"', "\\\"")
          .replace('\n', "\\n")
      };
      out.push_str(&format!(
        "intrax_alerts_sent_total{{event=\"{}\",result=\"{}\"}} {v}\n",
        esc(event),
        esc(result)
      ));
    }
    out
  }
}

/// v0.13：读取 webhook 签名密钥（环境变量缺失/为空返回错误，错误只包含变量名不含值）。
pub fn read_webhook_secret(cfg: &AlertsConfig) -> Result<Option<Vec<u8>>, String> {
  let Some(var) = cfg.webhook_secret_env.as_deref() else {
    return Ok(None);
  };
  let value = std::env::var(var)
    .map_err(|_| format!("alerts.webhook_secret_env: environment variable {var} is not set"))?;
  if value.is_empty() {
    return Err(format!(
      "alerts.webhook_secret_env: environment variable {var} is empty"
    ));
  }
  Ok(Some(value.into_bytes()))
}

#[derive(Clone)]
pub struct AlertDispatcher {
  tx: mpsc::Sender<Alert>,
  config: Arc<RwLock<AlertsConfig>>,
  stats: Arc<Stats>,
  webhook_secret: Arc<RwLock<Option<Vec<u8>>>>,
}

impl AlertDispatcher {
  pub fn new(config: AlertsConfig) -> Self {
    let (tx, mut rx) = mpsc::channel::<Alert>(QUEUE_CAPACITY);
    let initial_secret = read_webhook_secret(&config).ok().flatten();
    let cfg = Arc::new(RwLock::new(config));
    let stats = Arc::new(Stats::default());
    let webhook_secret = Arc::new(RwLock::new(initial_secret));
    let worker_cfg = cfg.clone();
    let worker_stats = stats.clone();
    let worker_secret = webhook_secret.clone();
    tokio::spawn(async move {
      let mut last_sent: HashMap<String, Instant> = HashMap::new();
      while let Some(alert) = rx.recv().await {
        worker_stats.queue_depth.fetch_sub(1, Ordering::Relaxed);
        let c = worker_cfg.read().unwrap_or_else(|e| e.into_inner()).clone();
        if !c.enabled {
          continue;
        }
        let key = format!(
          "{}:{}",
          alert.event,
          alert
            .details
            .as_ref()
            .and_then(|d| d.get("dedupe"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
        );
        let now = Instant::now();
        // v0.12：LB 健康转换告警使用独立的 lb_min_interval_secs 限频窗口。
        let window_secs = if alert.event.starts_with("lb.") {
          c.lb_min_interval_secs
        } else {
          c.min_interval_secs
        };
        if let Some(prev) = last_sent.get(&key)
          && now.duration_since(*prev) < Duration::from_secs(window_secs)
        {
          worker_stats.record(&alert.event, "skipped");
          continue;
        }
        last_sent.insert(key, now);
        let mut ok = false;
        let mut last_err = String::new();
        for attempt in 0..3 {
          let secret = worker_secret
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
          match deliver(&c, &alert, secret.as_deref()).await {
            Ok(()) => {
              ok = true;
              break;
            }
            Err(e) => {
              last_err = e;
              if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(200u64 << attempt)).await;
              }
            }
          }
        }
        if ok {
          worker_stats.record(&alert.event, "ok");
        } else {
          worker_stats.record(&alert.event, "error");
          tracing::warn!("alert delivery failed for {}: {last_err}", alert.event);
        }
      }
    });
    Self {
      tx,
      config: cfg,
      stats,
      webhook_secret,
    }
  }

  pub fn update_config(&self, config: AlertsConfig) {
    match read_webhook_secret(&config) {
      Ok(secret) => {
        *self
          .webhook_secret
          .write()
          .unwrap_or_else(|e| e.into_inner()) = secret;
      }
      Err(e) => {
        tracing::warn!("alerts webhook secret reload failed (keeping old): {e}");
      }
    }
    *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
  }

  /// v0.12：当前告警配置快照（LB 转换告警读 lb_transitions 等开关）。
  pub fn config_snapshot(&self) -> AlertsConfig {
    self
      .config
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn dispatch(&self, alert: Alert) {
    let event = alert.event.clone();
    match self.tx.try_send(alert) {
      Ok(()) => {
        self.stats.queue_depth.fetch_add(1, Ordering::Relaxed);
      }
      Err(_) => self.stats.record(&event, "dropped"),
    }
  }

  pub fn render_prometheus(&self) -> String {
    self.stats.render()
  }
}

async fn deliver(
  cfg: &AlertsConfig,
  alert: &Alert,
  webhook_secret: Option<&[u8]>,
) -> Result<(), String> {
  let mut attempted = false;
  let mut last_err = String::new();
  if let Some(url) = cfg.webhook_url.as_deref() {
    attempted = true;
    match tokio::time::timeout(
      Duration::from_secs(cfg.webhook_timeout_secs),
      send_webhook(url, alert, webhook_secret),
    )
    .await
    {
      Ok(Ok(())) => return Ok(()),
      Ok(Err(e)) => last_err = format!("webhook: {e}"),
      Err(_) => last_err = "webhook timeout".into(),
    }
  }
  if let Some(host) = cfg.smtp_host.as_deref() {
    attempted = true;
    match tokio::time::timeout(
      Duration::from_secs(cfg.webhook_timeout_secs.max(5)),
      send_smtp(cfg, host, alert),
    )
    .await
    {
      Ok(Ok(())) => return Ok(()),
      Ok(Err(e)) => last_err = format!("smtp: {e}"),
      Err(_) => last_err = "smtp timeout".into(),
    }
  }
  if !attempted {
    Err("no alert channel configured".into())
  } else {
    Err(last_err)
  }
}

struct ParsedUrl<'a> {
  tls: bool,
  host: &'a str,
  port: u16,
  path: &'a str,
}

fn parse_url(url: &str) -> Result<ParsedUrl<'_>, String> {
  let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
    (true, r)
  } else if let Some(r) = url.strip_prefix("http://") {
    (false, r)
  } else {
    return Err("unsupported url scheme".into());
  };
  let (authority, path) = match rest.find('/') {
    Some(i) => (&rest[..i], &rest[i..]),
    None => (rest, "/"),
  };
  if authority.is_empty() {
    return Err("empty host".into());
  }
  let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
    let end = stripped.find(']').ok_or("bad ipv6 host")?;
    let host = &stripped[..end];
    let tail = &stripped[end + 1..];
    let port = if let Some(p) = tail.strip_prefix(':') {
      p.parse::<u16>().map_err(|_| "bad port")?
    } else {
      if tls { 443 } else { 80 }
    };
    (host, port)
  } else if let Some((h, p)) = authority.rsplit_once(':') {
    (h, p.parse::<u16>().map_err(|_| "bad port")?)
  } else {
    (authority, if tls { 443 } else { 80 })
  };
  if host.is_empty() {
    return Err("empty host".into());
  }
  Ok(ParsedUrl {
    tls,
    host,
    port,
    path,
  })
}

async fn tls_connect(
  tcp: TcpStream,
  host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
  let mut roots = rustls::RootCertStore::empty();
  let mut added = 0usize;
  for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
    if roots.add(cert.clone()).is_ok() {
      added += 1;
    }
  }
  if added == 0 {
    return Err("no trust anchors".into());
  }
  let provider = intrax_io::cert::crypto_provider();
  let cfg = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  let name = rustls::pki_types::ServerName::try_from(host.to_string())
    .map_err(|e| format!("invalid host: {e}"))?;
  TlsConnector::from(Arc::new(cfg))
    .connect(name, tcp)
    .await
    .map_err(|e| e.to_string())
}

fn hex_lower(bytes: &[u8]) -> String {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
  }
  out
}

/// v0.13：对 `"{timestamp}.{body}"` 做 HMAC-SHA256 签名（返回小写 hex）。
pub fn webhook_signature(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
  let mut signed = Vec::with_capacity(20 + body.len());
  signed.extend_from_slice(timestamp.to_string().as_bytes());
  signed.push(b'.');
  signed.extend_from_slice(body);
  let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
  let tag = ring::hmac::sign(&key, &signed);
  hex_lower(tag.as_ref())
}

async fn send_webhook(
  url: &str,
  alert: &Alert,
  webhook_secret: Option<&[u8]>,
) -> Result<(), String> {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let u = parse_url(url)?;
  let tcp = TcpStream::connect((u.host, u.port))
    .await
    .map_err(|e| e.to_string())?;
  let body = serde_json::to_vec(alert).map_err(|e| e.to_string())?;
  let default_port = if u.tls { 443 } else { 80 };
  let host_header = if u.port == default_port {
    u.host.to_string()
  } else {
    format!("{}:{}", u.host, u.port)
  };
  let signature_headers = if let Some(secret) = webhook_secret {
    let ts = now_unix();
    let sig = webhook_signature(secret, ts, &body);
    format!("X-Intrax-Timestamp: {ts}\r\nX-Intrax-Signature: sha256={sig}\r\n")
  } else {
    String::new()
  };
  let head = format!(
    "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\nUser-Agent: intrax/{}\r\n\r\n",
    u.path,
    host_header,
    signature_headers,
    body.len(),
    env!("CARGO_PKG_VERSION")
  );
  let response = if u.tls {
    let mut tls = tls_connect(tcp, u.host).await?;
    tls
      .write_all(head.as_bytes())
      .await
      .map_err(|e| e.to_string())?;
    tls.write_all(&body).await.map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 256];
    let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf[..n]).into_owned()
  } else {
    let mut tcp = tcp;
    tcp
      .write_all(head.as_bytes())
      .await
      .map_err(|e| e.to_string())?;
    tcp.write_all(&body).await.map_err(|e| e.to_string())?;
    tcp.flush().await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 256];
    let n = tcp.read(&mut buf).await.map_err(|e| e.to_string())?;
    String::from_utf8_lossy(&buf[..n]).into_owned()
  };
  let status = response
    .lines()
    .next()
    .and_then(|l| l.split_whitespace().nth(1))
    .and_then(|s| s.parse::<u16>().ok())
    .ok_or("invalid http response")?;
  if (200..300).contains(&status) {
    Ok(())
  } else {
    Err(format!("http status {status}"))
  }
}

fn base64(data: &[u8]) -> String {
  const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let mut out = String::new();
  for chunk in data.chunks(3) {
    let b = [
      chunk[0],
      chunk.get(1).copied().unwrap_or(0),
      chunk.get(2).copied().unwrap_or(0),
    ];
    let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
    out.push(T[((n >> 18) & 63) as usize] as char);
    out.push(T[((n >> 12) & 63) as usize] as char);
    out.push(if chunk.len() > 1 {
      T[((n >> 6) & 63) as usize] as char
    } else {
      '='
    });
    out.push(if chunk.len() > 2 {
      T[(n & 63) as usize] as char
    } else {
      '='
    });
  }
  out
}

async fn smtp_read_line<S: AsyncRead + Unpin>(s: &mut S) -> Result<String, String> {
  let mut out = Vec::new();
  let mut b = [0u8; 1];
  loop {
    let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
    if n == 0 {
      return Err("smtp eof".into());
    }
    out.push(b[0]);
    if out.ends_with(b"\n") {
      break;
    }
    if out.len() > 8192 {
      return Err("smtp line too long".into());
    }
  }
  String::from_utf8(out).map_err(|e| e.to_string())
}

async fn smtp_read_reply<S: AsyncRead + Unpin>(s: &mut S) -> Result<u16, String> {
  loop {
    let line = smtp_read_line(s).await?;
    if line.len() < 3 {
      return Err(format!("bad smtp reply: {line:?}"));
    }
    let code = line[..3]
      .parse::<u16>()
      .map_err(|_| format!("bad smtp code: {line:?}"))?;
    if line.as_bytes().get(3) != Some(&b'-') {
      return Ok(code);
    }
  }
}

async fn smtp_cmd<S: AsyncRead + AsyncWrite + Unpin>(
  s: &mut S,
  line: &str,
  expect: u16,
) -> Result<(), String> {
  s.write_all(line.as_bytes())
    .await
    .map_err(|e| e.to_string())?;
  s.write_all(b"\r\n").await.map_err(|e| e.to_string())?;
  s.flush().await.map_err(|e| e.to_string())?;
  let code = smtp_read_reply(s).await?;
  if code == expect || (expect == 250 && code == 251) {
    Ok(())
  } else {
    Err(format!("smtp expected {expect}, got {code} on {line}"))
  }
}

async fn smtp_hello<S: AsyncRead + AsyncWrite + Unpin>(
  s: &mut S,
  expect_greeting: bool,
) -> Result<(), String> {
  if expect_greeting {
    let code = smtp_read_reply(s).await?;
    if code != 220 {
      return Err(format!("smtp greeting {code}"));
    }
  }
  smtp_cmd(s, "EHLO intrax.local", 250).await
}

async fn smtp_tail<S: AsyncRead + AsyncWrite + Unpin>(
  s: &mut S,
  cfg: &AlertsConfig,
  alert: &Alert,
) -> Result<(), String> {
  if let Some(user) = cfg.smtp_username.as_deref() {
    let password = if let Some(env) = cfg.smtp_password_env.as_deref() {
      std::env::var(env).unwrap_or_default()
    } else if let Some(file) = cfg.smtp_password_file.as_deref() {
      let text =
        std::fs::read_to_string(file).map_err(|e| format!("read smtp password file: {e}"))?;
      text.trim_end_matches(['\r', '\n']).to_string()
    } else {
      String::new()
    };
    smtp_cmd(s, "AUTH LOGIN", 334).await?;
    smtp_cmd(s, &base64(user.as_bytes()), 334).await?;
    smtp_cmd(s, &base64(password.as_bytes()), 235).await?;
  }
  let from = cfg.smtp_from.as_deref().ok_or("smtp_from missing")?;
  smtp_cmd(s, &format!("MAIL FROM:<{from}>"), 250).await?;
  for to in &cfg.smtp_to {
    smtp_cmd(s, &format!("RCPT TO:<{to}>"), 250).await?;
  }
  smtp_cmd(s, "DATA", 354).await?;
  let subject = format!("[intrax][{}] {}", alert.severity, alert.event);
  let mut message = String::new();
  message.push_str(&format!("From: {from}\r\n"));
  message.push_str(&format!("To: {}\r\n", cfg.smtp_to.join(", ")));
  message.push_str(&format!("Subject: {subject}\r\n"));
  message.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
  message.push_str(&format!("{}\r\n", alert.message));
  if let Some(d) = &alert.details {
    message.push_str(&format!("{}\r\n", d));
  }
  // dot-stuffing
  let stuffed: String = message
    .split("\r\n")
    .map(|l| {
      if l.starts_with('.') {
        format!(".{l}")
      } else {
        l.to_string()
      }
    })
    .collect::<Vec<_>>()
    .join("\r\n");
  s.write_all(stuffed.as_bytes())
    .await
    .map_err(|e| e.to_string())?;
  s.write_all(b"\r\n.\r\n").await.map_err(|e| e.to_string())?;
  s.flush().await.map_err(|e| e.to_string())?;
  let code = smtp_read_reply(s).await?;
  if code != 250 {
    return Err(format!("smtp DATA reply {code}"));
  }
  let _ = smtp_cmd(s, "QUIT", 221).await;
  Ok(())
}

async fn send_smtp(cfg: &AlertsConfig, host: &str, alert: &Alert) -> Result<(), String> {
  let port = cfg.smtp_port;
  let tcp = TcpStream::connect((host, port))
    .await
    .map_err(|e| e.to_string())?;
  match cfg.smtp_tls.as_str() {
    "tls" => {
      let mut s = tls_connect(tcp, host).await?;
      smtp_hello(&mut s, true).await?;
      smtp_tail(&mut s, cfg, alert).await
    }
    "none" => {
      let mut s = tcp;
      smtp_hello(&mut s, true).await?;
      smtp_tail(&mut s, cfg, alert).await
    }
    _ => {
      let mut s = tcp;
      smtp_hello(&mut s, true).await?;
      smtp_cmd(&mut s, "STARTTLS", 220).await?;
      let mut tls = tls_connect(s, host).await?;
      smtp_hello(&mut tls, false).await?;
      smtp_tail(&mut tls, cfg, alert).await
    }
  }
}

/// 根据证书有效期分发告警（过期/临期/解析失败；dedupe 按 kind）。
pub fn dispatch_certificate_alerts(
  dispatcher: Option<&AlertDispatcher>,
  certs: &[intrax_io::cert::CertificateInfo],
  warn_days: u32,
) {
  let Some(d) = dispatcher else { return };
  for c in certs {
    let details = serde_json::json!({
      "kind": c.kind,
      "days_remaining": c.days_remaining,
      "dedupe": format!("cert:{}", c.kind),
    });
    if let Some(err) = &c.error {
      d.dispatch(
        Alert::new(
          "certificate.error",
          "error",
          format!("certificate {} unreadable: {err}", c.kind),
        )
        .with_details(details),
      );
    } else if c.expired {
      d.dispatch(
        Alert::new(
          "certificate.expired",
          "critical",
          format!("certificate {} expired", c.kind),
        )
        .with_details(details),
      );
    } else if c.days_remaining.is_some_and(|d| d <= warn_days as i64) {
      d.dispatch(
        Alert::new(
          "certificate.expiring",
          "warning",
          format!(
            "certificate {} expires in {} days",
            c.kind,
            c.days_remaining.unwrap_or(0)
          ),
        )
        .with_details(details),
      );
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use tokio::net::TcpListener;

  #[tokio::test]
  async fn webhook_delivers_json_and_dedupes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = Vec::new();
      let mut tmp = [0u8; 1024];
      loop {
        let n = sock.read(&mut tmp).await.unwrap();
        if n == 0 {
          break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
          continue;
        };
        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
        let len = head
          .lines()
          .find_map(|l| l.strip_prefix("content-length:"))
          .and_then(|v| v.trim().parse::<usize>().ok())
          .unwrap_or(0);
        if buf.len() >= pos + 4 + len {
          break;
        }
      }
      let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
      sock
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    });
    let cfg = AlertsConfig {
      enabled: true,
      webhook_url: Some(format!("http://{addr}/hook")),
      min_interval_secs: 3600,
      webhook_timeout_secs: 2,
      ..Default::default()
    };
    let dispatcher = AlertDispatcher::new(cfg);
    dispatcher.dispatch(
      Alert::new("cert.expiring", "warn", "certificate expires soon")
        .with_details(serde_json::json!({"dedupe": "tls"})),
    );
    let req = tokio::time::timeout(Duration::from_secs(3), rx)
      .await
      .unwrap()
      .unwrap();
    assert!(req.contains("POST /hook HTTP/1.1"));
    assert!(req.contains("\"event\":\"cert.expiring\""));
    // 冷却期内重复事件不再次发送
    dispatcher.dispatch(
      Alert::new("cert.expiring", "warn", "again")
        .with_details(serde_json::json!({"dedupe": "tls"})),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let rendered = dispatcher.render_prometheus();
    assert!(rendered.contains("intrax_alerts_sent_total{event=\"cert.expiring\",result=\"ok\"} 1"));
  }

  #[test]
  fn base64_and_url_parsing() {
    assert_eq!(base64(b"abc"), "YWJj");
    assert_eq!(base64(b"a"), "YQ==");
    let u = parse_url("https://example.com:8443/hook").unwrap();
    assert!(u.tls && u.host == "example.com" && u.port == 8443 && u.path == "/hook");
    let u = parse_url("http://127.0.0.1/hook").unwrap();
    assert!(!u.tls && u.port == 80);
  }
  #[test]
  fn webhook_signature_matches_independent_hmac_vector() {
    let body =
      br#"{"event":"cert.expiring","severity":"warn","message":"x","timestamp":1700000000}"#;
    assert_eq!(
      webhook_signature(b"test-secret-key", 1_700_000_000, body),
      "462f8d56bb82e38228999522c0d88785669e1dab91f3e79b12aebac87bb18329"
    );
  }

  #[tokio::test]
  async fn webhook_signing_headers_present_only_when_secret_configured() {
    for secret in [Some(&b"test-secret-key"[..]), None] {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let addr = listener.local_addr().unwrap();
      let (tx, rx) = tokio::sync::oneshot::channel();
      tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
          let n = sock.read(&mut tmp).await.unwrap();
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&tmp[..n]);
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            let len = head
              .lines()
              .find_map(|l| l.strip_prefix("content-length:"))
              .and_then(|v| v.trim().parse::<usize>().ok())
              .unwrap_or(0);
            if buf.len() >= pos + 4 + len {
              break;
            }
          }
        }
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
        sock
          .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
          .await
          .unwrap();
      });
      let alert = Alert::new("cert.expiring", "warn", "x");
      let before = now_unix();
      send_webhook(&format!("http://{addr}/hook"), &alert, secret)
        .await
        .unwrap();
      let req = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .unwrap()
        .unwrap();
      if let Some(secret) = secret {
        let pos = req.find("\r\n\r\n").unwrap();
        let head = &req[..pos];
        let body = &req[pos + 4..];
        let header = |name: &str| -> String {
          head
            .lines()
            .find_map(|l| {
              let (k, v) = l.split_once(':')?;
              k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
            })
            .unwrap_or_default()
        };
        let ts: u64 = header("x-intrax-timestamp").parse().unwrap();
        assert!(ts >= before && ts <= now_unix() + 1);
        let expected = {
          let mut signed = format!("{ts}.").into_bytes();
          signed.extend_from_slice(body.as_bytes());
          let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
          hex_lower(ring::hmac::sign(&key, &signed).as_ref())
        };
        assert_eq!(header("x-intrax-signature"), format!("sha256={expected}"));
      } else {
        assert!(!req.to_ascii_lowercase().contains("x-intrax-signature"));
        assert!(!req.to_ascii_lowercase().contains("x-intrax-timestamp"));
      }
    }
  }

  #[test]
  fn webhook_secret_env_read_errors_name_var_without_value() {
    let var = format!("INTRAX_TEST_MISSING_SECRET_{}", std::process::id());
    unsafe {
      std::env::remove_var(&var);
    }
    let cfg = AlertsConfig {
      webhook_secret_env: Some(var.clone()),
      ..Default::default()
    };
    let err = read_webhook_secret(&cfg).unwrap_err();
    assert!(err.contains(&var));
    unsafe {
      std::env::set_var(&var, "c2VjcmV0");
    }
    assert_eq!(
      read_webhook_secret(&cfg).unwrap(),
      Some(b"c2VjcmV0".to_vec())
    );
    unsafe {
      std::env::remove_var(&var);
    }
  }
  #[tokio::test]
  async fn webhook_retries_use_fresh_timestamps_and_valid_signatures() {
    let var = format!("INTRAX_TEST_WEBHOOK_RETRY_SECRET_{}", std::process::id());
    let secret = b"retry-secret-key-0123456789";
    unsafe {
      std::env::set_var(&var, "retry-secret-key-0123456789");
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap = captured.clone();
    let server = tokio::spawn(async move {
      for idx in 0..3 {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        loop {
          let n = sock.read(&mut tmp).await.unwrap();
          if n == 0 {
            break;
          }
          buf.extend_from_slice(&tmp[..n]);
          if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
            let len = head
              .lines()
              .find_map(|l| l.strip_prefix("content-length:"))
              .and_then(|v| v.trim().parse::<usize>().ok())
              .unwrap_or(0);
            if buf.len() >= pos + 4 + len {
              break;
            }
          }
        }
        cap
          .lock()
          .unwrap()
          .push(String::from_utf8_lossy(&buf).into_owned());
        let status = if idx < 2 {
          "500 Internal Server Error"
        } else {
          "200 OK"
        };
        let _ = sock
          .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
          .await;
      }
    });
    let cfg = AlertsConfig {
      enabled: true,
      webhook_url: Some(format!("http://{addr}/hook")),
      webhook_timeout_secs: 2,
      webhook_secret_env: Some(var.clone()),
      min_interval_secs: 0,
      ..Default::default()
    };
    let dispatcher = AlertDispatcher::new(cfg);
    dispatcher.dispatch(
      Alert::new("cert.test_retry", "warn", "retry signing")
        .with_details(serde_json::json!({"dedupe": "retry"})),
    );
    for _ in 0..100 {
      if captured.lock().unwrap().len() >= 3 {
        break;
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 3, "expected 3 delivery attempts");
    let mut bodies = Vec::new();
    for req in &reqs {
      let pos = req.find("\r\n\r\n").unwrap();
      let head = &req[..pos];
      let body = &req[pos + 4..];
      bodies.push(body.to_string());
      let ts: u64 = head
        .lines()
        .find_map(|l| l.strip_prefix("X-Intrax-Timestamp: "))
        .expect("timestamp header")
        .trim()
        .parse()
        .unwrap();
      let sig = head
        .lines()
        .find_map(|l| l.strip_prefix("X-Intrax-Signature: "))
        .expect("signature header")
        .trim()
        .to_string();
      let mut signed = format!("{ts}.").into_bytes();
      signed.extend_from_slice(body.as_bytes());
      let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
      let expected = format!(
        "sha256={}",
        hex_lower(ring::hmac::sign(&key, &signed).as_ref())
      );
      assert_eq!(sig, expected);
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[1], bodies[2]);
    server.abort();
    unsafe {
      std::env::remove_var(&var);
    }
  }
}

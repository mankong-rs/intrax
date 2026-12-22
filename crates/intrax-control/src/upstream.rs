//! v0.12：上游连接抽象（M4.1 上游 TLS）。
//!
//! 上游 TLS 在**服务端**经隧道 flow 完成：客户端仍只做字节转发，协议保持 v1.4。
//! 上游始终经 `tokio::io::duplex` 桥接隧道 flow（与 h2c 上游同一模式），在其上按规则
//! 叠加 rustls 客户端会话；返回的 [`UpstreamConn`] 实现 `AsyncRead + AsyncWrite + Unpin`，
//! 供 HTTP/1.1 转发、h2 上游（`h2::client::handshake`）与后续连接池共用。
//!
//! ALPN 由 `upstream_http2` 决定：`true` → 仅 `h2`；`false` → 仅 `http/1.1`。
//! `upstream_http2 = true` 但对端未协商到 `h2` 时**不静默降级**：返回
//! [`UpstreamError::AlpnMismatch`]，由代理回 502 并计数。

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use intrax_core::TunnelKey;
use intrax_core::config::{TunnelAccessRule, UpstreamScheme};
use intrax_core::tunnel::TunnelSelector;
use intrax_io::transport::DataStream;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::server::{FlowCleanup, FlowExchange};

/// 上游连接建立失败：ALPN 不匹配单独分类（计数 `intrax_http_upstream_alpn_mismatch_total`）。
#[derive(Debug)]
pub(crate) enum UpstreamError {
  AlpnMismatch(String),
  Other(String),
}

impl UpstreamError {
  pub(crate) fn message(&self) -> &str {
    match self {
      UpstreamError::AlpnMismatch(m) | UpstreamError::Other(m) => m,
    }
  }

  pub(crate) fn is_alpn_mismatch(&self) -> bool {
    matches!(self, UpstreamError::AlpnMismatch(_))
  }
}

/// 经隧道 flow 桥接/可叠加 TLS 的上游字节流（供转发辅助函数泛型使用）。
pub(crate) trait UpstreamIo: AsyncRead + AsyncWrite + Unpin + Send {
  fn mark_failed(&self);
}

impl<T: UpstreamIo + ?Sized> UpstreamIo for &mut T {
  fn mark_failed(&self) {
    (**self).mark_failed();
  }
}

/// 已解析并缓存的上游 TLS 参数。
#[derive(Clone)]
pub(crate) struct UpstreamTls {
  pub config: Arc<rustls::ClientConfig>,
  pub server_name: ServerName<'static>,
  pub alpn_h2: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TlsCacheKey {
  sni: String,
  ca_cert_path: Option<String>,
  alpn_h2: bool,
}

/// 进程内上游 TLS 配置缓存（access 配置热加载时清空）。
#[derive(Default)]
pub(crate) struct UpstreamTlsCache {
  inner: Mutex<HashMap<TlsCacheKey, UpstreamTls>>,
}

impl UpstreamTlsCache {
  pub(crate) fn clear(&self) {
    self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear();
  }

  fn get_or_build(&self, key: &TlsCacheKey) -> Result<UpstreamTls, UpstreamError> {
    if let Some(hit) = self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .get(key)
      .cloned()
    {
      return Ok(hit);
    }
    let config = build_client_config(key.alpn_h2, key.ca_cert_path.as_deref())
      .map_err(UpstreamError::Other)?;
    let server_name = ServerName::try_from(key.sni.clone())
      .map_err(|e| UpstreamError::Other(format!("invalid upstream sni {:?}: {e}", key.sni)))?;
    let built = UpstreamTls {
      config,
      server_name,
      alpn_h2: key.alpn_h2,
    };
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(key.clone(), built.clone());
    Ok(built)
  }
}

/// 解析并缓存上游 TLS 参数；`upstream_scheme = http` 返回 `None`（明文，旧行为）。
pub(crate) fn resolve_tls(
  cache: &UpstreamTlsCache,
  rule: &TunnelAccessRule,
  key: &TunnelKey,
  request_host: Option<&str>,
) -> Result<Option<UpstreamTls>, UpstreamError> {
  if rule.upstream_scheme != UpstreamScheme::Https {
    return Ok(None);
  }
  let sni = resolve_upstream_sni(rule, key, request_host);
  cache
    .get_or_build(&TlsCacheKey {
      sni,
      ca_cert_path: rule.upstream_ca_cert_path.clone(),
      alpn_h2: rule.upstream_http2,
    })
    .map(Some)
}

/// v0.12：主动探测的上游 TLS 解析。SNI 优先 `health_host`（显式探测主机），
/// 否则按上游规则解析；CA 复用访问规则的 `upstream_ca_cert_path`。
pub(crate) fn resolve_probe_tls(
  cache: &UpstreamTlsCache,
  rule: &TunnelAccessRule,
  key: &TunnelKey,
  host_override: Option<&str>,
  alpn_h2: bool,
) -> Result<UpstreamTls, UpstreamError> {
  let sni = match host_override {
    Some(h) if valid_sni_name(&h.trim().trim_end_matches('.').to_ascii_lowercase()) => {
      h.trim().trim_end_matches('.').to_ascii_lowercase()
    }
    _ => resolve_upstream_sni(rule, key, host_override),
  };
  cache.get_or_build(&TlsCacheKey {
    sni,
    ca_cert_path: rule.upstream_ca_cert_path.clone(),
    alpn_h2,
  })
}

/// 上游 SNI：显式 `upstream_sni` > 具体隧道 domain > 访客 Host > 通配符基域 > `localhost`。
pub(crate) fn resolve_upstream_sni(
  rule: &TunnelAccessRule,
  key: &TunnelKey,
  request_host: Option<&str>,
) -> String {
  if let Some(s) = rule.upstream_sni.as_deref() {
    let s = s.trim();
    if !s.is_empty() {
      return s.to_string();
    }
  }
  if let TunnelSelector::Domain(d) = &key.selector {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    if !d.starts_with("*.") {
      return d;
    }
  }
  if let Some(host) = request_host.and_then(normalize_host)
    && valid_sni_name(&host)
  {
    return host;
  }
  if let TunnelSelector::Domain(d) = &key.selector {
    let base = d
      .trim()
      .trim_start_matches("*.")
      .trim_end_matches('.')
      .to_ascii_lowercase();
    if valid_sni_name(&base) {
      return base;
    }
  }
  "localhost".to_string()
}

/// 从 Host 头取值规范化为裸主机名（去端口、小写、去尾点）。
fn normalize_host(raw: &str) -> Option<String> {
  let h = raw.trim();
  if h.is_empty() {
    return None;
  }
  let host = if let Some(rest) = h.strip_prefix('[') {
    // IPv6 字面量 [::1]:port
    rest.split(']').next()?
  } else {
    h.split(':').next()?
  };
  let host = host.trim_end_matches('.').to_ascii_lowercase();
  if host.is_empty() { None } else { Some(host) }
}

/// 合法 SNI 主机名（字母数字/连字符标签）或 IP 字面量。
fn valid_sni_name(s: &str) -> bool {
  if s.parse::<std::net::IpAddr>().is_ok() {
    return true;
  }
  if s.is_empty() || s.len() > 253 {
    return false;
  }
  s.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
  })
}

/// 构造上游 TLS 客户端配置：`upstream_ca_cert_path` 提供信任根，缺省使用内置根证书
/// （`webpki_root_certs`）；不提供跳过校验的开关。
fn build_client_config(
  alpn_h2: bool,
  ca_cert_path: Option<&str>,
) -> Result<Arc<rustls::ClientConfig>, String> {
  let mut roots = rustls::RootCertStore::empty();
  let mut added = 0usize;
  if let Some(path) = ca_cert_path {
    let certs = intrax_io::cert::load_cert_chain(std::path::Path::new(path))
      .map_err(|e| format!("upstream_ca_cert_path {path}: {e}"))?;
    for cert in certs {
      roots
        .add(cert)
        .map_err(|e| format!("upstream_ca_cert_path {path}: {e}"))?;
      added += 1;
    }
  } else {
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
      if roots.add(cert.clone()).is_ok() {
        added += 1;
      }
    }
  }
  if added == 0 {
    return Err("no upstream trust anchors".into());
  }
  let provider = intrax_io::cert::crypto_provider();
  let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  cfg.alpn_protocols = if alpn_h2 {
    vec![b"h2".to_vec()]
  } else {
    vec![b"http/1.1".to_vec()]
  };
  Ok(Arc::new(cfg))
}

/// 校验协商到的 ALPN：`want_h2` 必须为 `h2`；HTTP/1.1 上游允许 `http/1.1` 或未协商（None）。
fn check_alpn(negotiated: Option<&[u8]>, want_h2: bool) -> Result<(), UpstreamError> {
  let got = negotiated.map(|p| String::from_utf8_lossy(p).into_owned());
  if want_h2 {
    if negotiated != Some(b"h2") {
      return Err(UpstreamError::AlpnMismatch(format!(
        "upstream did not negotiate h2 (alpn={got:?})"
      )));
    }
  } else if negotiated == Some(b"h2") {
    return Err(UpstreamError::AlpnMismatch(
      "upstream negotiated h2 while upstream_http2=false".into(),
    ));
  }
  Ok(())
}

/// 在既有 IO 上完成上游 TLS 握手并按 `alpn_h2` 校验 ALPN。
pub(crate) async fn tls_wrap<IO>(
  io: IO,
  tls: UpstreamTls,
  handshake_timeout: Duration,
) -> Result<TlsStream<IO>, UpstreamError>
where
  IO: AsyncRead + AsyncWrite + Unpin,
{
  let connector = TlsConnector::from(tls.config.clone());
  let stream = tokio::time::timeout(handshake_timeout, connector.connect(tls.server_name, io))
    .await
    .map_err(|_| UpstreamError::Other("upstream tls handshake timed out".into()))?
    .map_err(|e| UpstreamError::Other(format!("upstream tls handshake failed: {e}")))?;
  check_alpn(stream.get_ref().1.alpn_protocol(), tls.alpn_h2)?;
  Ok(stream)
}

enum UpstreamIoInner {
  Plain(DuplexStream),
  Tls(Box<TlsStream<DuplexStream>>),
}

struct BridgeTasks {
  reader_task: Option<tokio::task::JoinHandle<()>>,
  writer_task: Option<tokio::task::JoinHandle<()>>,
  graceful: bool,
}

impl BridgeTasks {
  fn new(
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
    graceful: bool,
  ) -> Self {
    Self {
      reader_task: Some(reader_task),
      writer_task: Some(writer_task),
      graceful,
    }
  }
}

impl Drop for BridgeTasks {
  fn drop(&mut self) {
    let reader = self.reader_task.take();
    let writer = self.writer_task.take();
    if !self.graceful {
      if let Some(h) = reader {
        h.abort();
      }
      if let Some(h) = writer {
        h.abort();
      }
      return;
    }
    // HTTP 上游连接结束时先关闭 duplex 客户端侧，让 writer_task 读到 EOF 并向隧道
    // 发送 TLS close_notify；短暂等待双向收尾，避免直接 abort 导致对端 unexpected EOF。
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
      if let Some(h) = reader {
        h.abort();
      }
      if let Some(h) = writer {
        h.abort();
      }
      return;
    };
    runtime.spawn(async move {
      let mut reader = reader;
      let mut writer = writer;
      let drain = async {
        tokio::join!(
          async {
            if let Some(h) = reader.as_mut() {
              let _ = h.await;
            }
          },
          async {
            if let Some(h) = writer.as_mut() {
              let _ = h.await;
            }
          }
        );
      };
      if tokio::time::timeout(Duration::from_millis(500), drain)
        .await
        .is_err()
      {
        if let Some(h) = reader.as_ref() {
          h.abort();
        }
        if let Some(h) = writer.as_ref() {
          h.abort();
        }
      }
    });
  }
}

/// 上游连接：经 duplex 桥接到隧道 flow，可按需叠加 TLS。
pub(crate) struct UpstreamConn {
  io: UpstreamIoInner,
  _bridge: BridgeTasks,
  cleanup: Arc<FlowCleanup>,
}

impl UpstreamConn {
  pub(crate) fn cleanup_arc(&self) -> Arc<FlowCleanup> {
    self.cleanup.clone()
  }
}

impl UpstreamIo for UpstreamConn {
  fn mark_failed(&self) {
    self.cleanup.mark_failed();
  }
}

impl AsyncRead for UpstreamConn {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      UpstreamIoInner::Plain(s) => Pin::new(s).poll_read(cx, buf),
      UpstreamIoInner::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
    }
  }
}

impl AsyncWrite for UpstreamConn {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    match &mut self.io {
      UpstreamIoInner::Plain(s) => Pin::new(s).poll_write(cx, buf),
      UpstreamIoInner::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
    }
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      UpstreamIoInner::Plain(s) => Pin::new(s).poll_flush(cx),
      UpstreamIoInner::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
    }
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      UpstreamIoInner::Plain(s) => Pin::new(s).poll_shutdown(cx),
      UpstreamIoInner::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
    }
  }
}

/// 打开上游连接：把隧道 flow 桥接到 duplex，按 `tls` 决定是否做上游 TLS 握手。
pub(crate) async fn open_upstream(
  flow: FlowExchange,
  tls: Option<UpstreamTls>,
  handshake_timeout: Duration,
) -> Result<UpstreamConn, UpstreamError> {
  let (dr, dw, cleanup) = flow.into_halves();
  let cleanup = Arc::new(cleanup);
  let (client_io, server_io) = tokio::io::duplex(64 * 1024);
  let (mut sr, mut sw) = tokio::io::split(server_io);
  let cleanup_up = cleanup.clone();
  let reader_task = tokio::spawn(async move {
    let mut dr = dr;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
      match dr.read(&mut buf).await {
        Ok(0) => break,
        Ok(n) => {
          if sw.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
        Err(_) => {
          cleanup_up.mark_failed();
          break;
        }
      }
    }
    let _ = sw.shutdown().await;
  });
  let cleanup_down = cleanup.clone();
  let writer_task = tokio::spawn(async move {
    let mut dw = dw;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
      match sr.read(&mut buf).await {
        Ok(0) => break,
        Ok(n) => {
          if dw.write(&buf[..n]).await.is_err() {
            cleanup_down.mark_failed();
            break;
          }
        }
        Err(_) => break,
      }
    }
    let _ = dw.shutdown().await;
  });
  let bridge = BridgeTasks::new(reader_task, writer_task, true);
  let io = match tls {
    None => UpstreamIoInner::Plain(client_io),
    Some(t) => match tls_wrap(client_io, t, handshake_timeout).await {
      Ok(stream) => UpstreamIoInner::Tls(Box::new(stream)),
      Err(e) => {
        cleanup.mark_failed();
        drop(bridge);
        return Err(e);
      }
    },
  };
  Ok(UpstreamConn {
    io,
    _bridge: bridge,
    cleanup,
  })
}

enum ProbeIoInner {
  Plain(DuplexStream),
  Tls(Box<TlsStream<DuplexStream>>),
}

/// 探测用上游 IO：把原始成员数据流（`Box<dyn DataStream>`）桥接到 duplex，可按需叠加 TLS。
pub(crate) struct ProbeIo {
  io: ProbeIoInner,
  _bridge: BridgeTasks,
}

impl AsyncRead for ProbeIo {
  fn poll_read(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      ProbeIoInner::Plain(s) => Pin::new(s).poll_read(cx, buf),
      ProbeIoInner::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
    }
  }
}

impl AsyncWrite for ProbeIo {
  fn poll_write(
    mut self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    match &mut self.io {
      ProbeIoInner::Plain(s) => Pin::new(s).poll_write(cx, buf),
      ProbeIoInner::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
    }
  }

  fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      ProbeIoInner::Plain(s) => Pin::new(s).poll_flush(cx),
      ProbeIoInner::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
    }
  }

  fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    match &mut self.io {
      ProbeIoInner::Plain(s) => Pin::new(s).poll_shutdown(cx),
      ProbeIoInner::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
    }
  }
}

/// v0.12：探测用上游连接：原始成员数据流 ↔ duplex，按 `tls` 叠加 TLS。
pub(crate) async fn open_probe_io(
  stream: Box<dyn DataStream>,
  tls: Option<UpstreamTls>,
  handshake_timeout: Duration,
) -> Result<ProbeIo, UpstreamError> {
  let (dr, dw) = stream.split();
  let (client_io, server_io) = tokio::io::duplex(64 * 1024);
  let (mut sr, mut sw) = tokio::io::split(server_io);
  let reader_task = tokio::spawn(async move {
    let mut dr = dr;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
      match dr.read(&mut buf).await {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          if sw.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
      }
    }
    let _ = sw.shutdown().await;
  });
  let writer_task = tokio::spawn(async move {
    let mut dw = dw;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
      match sr.read(&mut buf).await {
        Ok(0) | Err(_) => break,
        Ok(n) => {
          if dw.write(&buf[..n]).await.is_err() {
            break;
          }
        }
      }
    }
    let _ = dw.shutdown().await;
  });
  // 主动探针结束也必须先让 writer_task 向隧道发 FIN/close_notify；直接 abort 会让
  // Connector 侧 TLS 读到 unexpected EOF，并污染隧道错误计数。
  let bridge = BridgeTasks::new(reader_task, writer_task, true);
  let io = match tls {
    None => ProbeIoInner::Plain(client_io),
    Some(t) => match tls_wrap(client_io, t, handshake_timeout).await {
      Ok(stream) => ProbeIoInner::Tls(Box::new(stream)),
      Err(e) => {
        drop(bridge);
        return Err(e);
      }
    },
  };
  Ok(ProbeIo {
    io,
    _bridge: bridge,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use async_trait::async_trait;
  use intrax_io::error::IoError;
  use intrax_io::transport::{DataRead, DataStream, DataWrite};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  fn rule(scheme: UpstreamScheme, sni: Option<&str>) -> TunnelAccessRule {
    TunnelAccessRule {
      upstream_scheme: scheme,
      upstream_sni: sni.map(str::to_string),
      ..Default::default()
    }
  }

  fn domain_key(domain: &str) -> TunnelKey {
    TunnelKey {
      tunnel_type: intrax_core::TunnelType::Https,
      selector: TunnelSelector::Domain(domain.into()),
    }
  }

  #[test]
  fn sni_prefers_explicit_then_domain_then_host_then_wildcard_base() {
    let k = domain_key("api.example.com");
    assert_eq!(
      resolve_upstream_sni(
        &rule(UpstreamScheme::Https, Some("upstream.internal")),
        &k,
        Some("x.y")
      ),
      "upstream.internal"
    );
    assert_eq!(
      resolve_upstream_sni(
        &rule(UpstreamScheme::Https, None),
        &k,
        Some("other.example.net:8443")
      ),
      "api.example.com"
    );
    let wild = domain_key("*.example.com");
    assert_eq!(
      resolve_upstream_sni(
        &rule(UpstreamScheme::Https, None),
        &wild,
        Some("App.Example.com:443")
      ),
      "app.example.com"
    );
    assert_eq!(
      resolve_upstream_sni(&rule(UpstreamScheme::Https, None), &wild, None),
      "example.com"
    );
    let tcp = TunnelKey {
      tunnel_type: intrax_core::TunnelType::Tcp,
      selector: TunnelSelector::Port(443),
    };
    assert_eq!(
      resolve_upstream_sni(&rule(UpstreamScheme::Https, None), &tcp, None),
      "localhost"
    );
  }

  #[test]
  fn alpn_check_rejects_mismatch_and_allows_plain_http11() {
    assert!(matches!(check_alpn(Some(b"h2"), true), Ok(())));
    assert!(matches!(
      check_alpn(None, true),
      Err(UpstreamError::AlpnMismatch(_))
    ));
    assert!(matches!(
      check_alpn(Some(b"http/1.1"), true),
      Err(UpstreamError::AlpnMismatch(_))
    ));
    assert!(matches!(check_alpn(Some(b"http/1.1"), false), Ok(())));
    assert!(matches!(check_alpn(None, false), Ok(())));
    assert!(matches!(
      check_alpn(Some(b"h2"), false),
      Err(UpstreamError::AlpnMismatch(_))
    ));
  }

  #[test]
  fn sni_validator_accepts_hostnames_and_ips_rejects_garbage() {
    assert!(valid_sni_name("api.internal"));
    assert!(valid_sni_name("a-b.c9.example.com"));
    assert!(valid_sni_name("127.0.0.1"));
    assert!(valid_sni_name("::1"));
    assert!(!valid_sni_name(""));
    assert!(!valid_sni_name("-bad.example.com"));
    assert!(!valid_sni_name("bad_underscore.example.com"));
    assert!(!valid_sni_name("has space"));
    assert!(!valid_sni_name("*.example.com"));
  }

  #[tokio::test]
  async fn graceful_bridge_drop_waits_for_writer_shutdown() {
    let (client, server) = tokio::io::duplex(1024);
    let (mut sr, _sw) = tokio::io::split(server);
    let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = shutdown.clone();
    let writer_task = tokio::spawn(async move {
      let mut buf = [0u8; 8];
      let _ = sr.read(&mut buf).await;
      signal.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let reader_task = tokio::spawn(std::future::pending::<()>());
    let bridge = BridgeTasks::new(reader_task, writer_task, true);
    drop(client);
    drop(bridge);
    tokio::time::timeout(Duration::from_millis(400), async {
      while !shutdown.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .expect("graceful bridge should let writer task observe EOF and finish");
  }

  struct PendingRead;

  #[async_trait]
  impl DataRead for PendingRead {
    async fn read(&mut self, _: &mut [u8]) -> Result<usize, IoError> {
      std::future::pending().await
    }
  }

  struct ShutdownWrite(Arc<AtomicBool>);

  #[async_trait]
  impl DataWrite for ShutdownWrite {
    async fn write(&mut self, _: &[u8]) -> Result<(), IoError> {
      Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.0.store(true, Ordering::SeqCst);
      Ok(())
    }
  }

  struct ShutdownStream(Arc<AtomicBool>);

  #[async_trait]
  impl DataStream for ShutdownStream {
    async fn read(&mut self, _: &mut [u8]) -> Result<usize, IoError> {
      std::future::pending().await
    }

    async fn write(&mut self, _: &[u8]) -> Result<(), IoError> {
      Ok(())
    }

    async fn shutdown(&mut self) -> Result<(), IoError> {
      self.0.store(true, Ordering::SeqCst);
      Ok(())
    }

    fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
      (Box::new(PendingRead), Box::new(ShutdownWrite(self.0)))
    }
  }

  #[tokio::test]
  async fn probe_io_drop_shuts_down_tunnel_stream() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let probe = open_probe_io(
      Box::new(ShutdownStream(shutdown.clone())),
      None,
      Duration::from_secs(1),
    )
    .await
    .unwrap();
    drop(probe);
    tokio::time::timeout(Duration::from_millis(400), async {
      while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    })
    .await
    .expect("probe drop must send tunnel FIN/close_notify");
  }
}

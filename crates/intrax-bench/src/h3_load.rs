//! HTTP/3 访客负载：单 QUIC 连接上 `streams_per_conn` 条并发请求流（GET /bench）。

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

use crate::histogram::Histogram;
use crate::load::{CONNECT_TIMEOUT, ConnResult, Phase, measuring, ms, stopped};
use crate::pattern;

const MAX_BODY: usize = 16 * 1024 * 1024;

pub struct H3Sizes {
  pub streams_per_conn: usize,
  pub body_size: usize,
}

pub struct H3Cfg {
  pub host: String,
  pub port: u16,
  pub sni: String,
  pub streams_per_conn: usize,
  pub body_size: usize,
  pub client_config: quinn::ClientConfig,
}

fn client_config(ca: &PathBuf) -> Result<quinn::ClientConfig, String> {
  use quinn::crypto::rustls::QuicClientConfig;
  let pem_text = std::fs::read(ca).map_err(|e| format!("read {}: {e}", ca.display()))?;
  let mut roots = rustls::RootCertStore::empty();
  for block in pem::parse_many(&pem_text).map_err(|e| format!("parse {}: {e}", ca.display()))? {
    roots
      .add(rustls::pki_types::CertificateDer::from(
        block.into_contents(),
      ))
      .map_err(|e| format!("add CA certificate: {e}"))?;
  }
  if roots.is_empty() {
    return Err(format!("no certificates in {}", ca.display()));
  }
  #[allow(deprecated)]
  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let mut inner = rustls::ClientConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
  inner.alpn_protocols = vec![b"h3".to_vec()];
  let crypto = QuicClientConfig::try_from(inner).map_err(|e| e.to_string())?;
  let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
  let mut transport = quinn::TransportConfig::default();
  transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
  transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(32));
  transport.max_idle_timeout(Some(
    Duration::from_secs(30)
      .try_into()
      .map_err(|_| "invalid idle timeout".to_string())?,
  ));
  transport.stream_receive_window(quinn::VarInt::from_u32(1_048_576));
  transport.receive_window(quinn::VarInt::from_u32(8_388_608));
  transport.send_window(1_048_576);
  cfg.transport_config(Arc::new(transport));
  Ok(cfg)
}

impl H3Cfg {
  pub fn new(
    host: &str,
    port: u16,
    sni: &str,
    ca: &PathBuf,
    sizes: H3Sizes,
  ) -> Result<Self, String> {
    if sizes.streams_per_conn < 1 {
      return Err("--streams-per-conn must be >= 1".into());
    }
    if sizes.body_size > MAX_BODY {
      return Err("--body-size too large for h3 load".into());
    }
    Ok(Self {
      host: host.to_string(),
      port,
      sni: sni.to_string(),
      streams_per_conn: sizes.streams_per_conn,
      body_size: sizes.body_size,
      client_config: client_config(ca)?,
    })
  }
}

async fn resolve_target(cfg: &H3Cfg) -> Result<SocketAddr, String> {
  if let Ok(ip) = cfg.host.parse::<IpAddr>() {
    return Ok(SocketAddr::new(ip, cfg.port));
  }
  let resolved = tokio::net::lookup_host((cfg.host.as_str(), cfg.port))
    .await
    .map_err(|e| e.to_string())?;
  resolved
    .into_iter()
    .next()
    .ok_or_else(|| format!("resolve {}:{}: no address", cfg.host, cfg.port))
}

pub async fn conn_task(
  cfg: Arc<H3Cfg>,
  phase: watch::Receiver<Phase>,
  ready: Arc<AtomicU64>,
) -> ConnResult {
  let mut res = ConnResult::default();
  let t0 = Instant::now();
  let target = match resolve_target(&cfg).await {
    Ok(a) => a,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("h3 load resolve failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  let bind = if target.is_ipv4() {
    "0.0.0.0:0"
  } else {
    "[::]:0"
  };
  let mut endpoint = match quinn::Endpoint::client(bind.parse().unwrap()) {
    Ok(e) => e,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("h3 load endpoint failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  endpoint.set_default_client_config(cfg.client_config.clone());
  let connecting = match endpoint.connect(target, &cfg.sni) {
    Ok(c) => c,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("h3 load connect failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  let conn = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
    Ok(Ok(c)) => c,
    Ok(Err(e)) => {
      res.connect_errors += 1;
      eprintln!("h3 load handshake failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
    Err(_) => {
      res.connect_errors += 1;
      eprintln!("h3 load handshake timed out");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  res.connects = 1;
  res.connect_latency.record(ms(t0.elapsed()));
  let (mut driver, send_request) = match h3::client::new(h3_quinn::Connection::new(conn)).await {
    Ok(v) => v,
    Err(e) => {
      res.connect_errors += 1;
      eprintln!("h3 load client init failed: {e}");
      ready.fetch_add(1, Ordering::Relaxed);
      return res;
    }
  };
  ready.fetch_add(1, Ordering::Relaxed);
  let drive = tokio::spawn(async move {
    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
  });
  let send_request = Arc::new(Mutex::new(send_request));
  let mut streams = JoinSet::new();
  for _ in 0..cfg.streams_per_conn {
    streams.spawn(stream_loop(
      cfg.clone(),
      send_request.clone(),
      phase.clone(),
    ));
  }
  while let Some(joined) = streams.join_next().await {
    match joined {
      Ok(part) => merge(&mut res, part),
      Err(e) => {
        res.io_errors += 1;
        eprintln!("h3 load stream task panicked: {e}");
      }
    }
  }
  drive.abort();
  res
}

fn merge(total: &mut ConnResult, part: ConnResult) {
  total.bytes_rx += part.bytes_rx;
  total.bytes_tx += part.bytes_tx;
  total.requests += part.requests;
  total.io_errors += part.io_errors;
  total.verify_errors += part.verify_errors;
  total.status_errors += part.status_errors;
  total.latency.merge(&part.latency);
}

async fn stream_loop(
  cfg: Arc<H3Cfg>,
  send_request: Arc<Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>,
  phase: watch::Receiver<Phase>,
) -> ConnResult {
  let mut stats = ConnResult {
    latency: Histogram::new(),
    ..Default::default()
  };
  let uri = format!("https://{}/bench", cfg.sni);
  loop {
    if stopped(&phase) {
      break;
    }
    let t = Instant::now();
    let req = match http::Request::builder()
      .method("GET")
      .uri(uri.as_str())
      .body(())
    {
      Ok(r) => r,
      Err(e) => {
        stats.io_errors += 1;
        eprintln!("h3 load invalid request: {e}");
        break;
      }
    };
    let mut stream = {
      let mut guard = send_request.lock().await;
      match guard.send_request(req).await {
        Ok(s) => s,
        Err(e) => {
          stats.io_errors += 1;
          eprintln!("h3 load send_request failed: {e}");
          break;
        }
      }
    };
    if let Err(e) = stream.finish().await {
      stats.io_errors += 1;
      eprintln!("h3 load finish failed: {e}");
      break;
    }
    let response = match stream.recv_response().await {
      Ok(r) => r,
      Err(e) => {
        stats.io_errors += 1;
        eprintln!("h3 load recv_response failed: {e}");
        break;
      }
    };
    let status = response.status();
    let mut rx = 0u64;
    let mut verify_bad = 0u64;
    let mut body_err = None;
    loop {
      match stream.recv_data().await {
        Ok(Some(mut buf)) => {
          let len = buf.remaining();
          let bytes = buf.copy_to_bytes(len);
          if measuring(&phase) {
            verify_bad += pattern::verify(&bytes, rx);
          }
          rx += len as u64;
        }
        Ok(None) => break,
        Err(e) => {
          body_err = Some(e.to_string());
          break;
        }
      }
    }
    if let Some(e) = body_err {
      stats.io_errors += 1;
      eprintln!("h3 load recv_data failed: {e}");
      break;
    }
    if measuring(&phase) {
      stats.bytes_rx += rx;
      if status != http::StatusCode::OK {
        stats.status_errors += 1;
        if stats.status_errors <= 3 {
          eprintln!("h3 response check failed: status {status}, body {rx} bytes");
        }
      } else if rx != cfg.body_size as u64 || verify_bad > 0 {
        stats.verify_errors += 1;
        if stats.verify_errors <= 3 {
          eprintln!(
            "h3 response check failed: body {rx} bytes, expected {}, bad samples {verify_bad}",
            cfg.body_size
          );
        }
      } else {
        stats.requests += 1;
        stats.latency.record(ms(t.elapsed()));
      }
    }
  }
  stats
}

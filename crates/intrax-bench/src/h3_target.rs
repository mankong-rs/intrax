//! HTTP/3 目标端（QUIC + h3）：GET 返回 `--body-size` 确定性负载，POST 回显并校验请求体。

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::Response;

use crate::pattern;
use crate::target::{Stats, stats_json};

const SEND_CHUNK: usize = 16 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;

fn fail(msg: &str) -> ExitCode {
  eprintln!("intrax-bench target: {msg}");
  ExitCode::from(2)
}

fn load_pem_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
  let data = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
  let blocks = pem::parse_many(&data).map_err(|e| format!("parse {}: {e}", path.display()))?;
  let certs: Vec<_> = blocks
    .into_iter()
    .filter(|b| b.tag() == "CERTIFICATE")
    .map(|b| rustls::pki_types::CertificateDer::from(b.into_contents()))
    .collect();
  if certs.is_empty() {
    return Err(format!("no certificates in {}", path.display()));
  }
  Ok(certs)
}

fn load_pem_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
  use rustls::pki_types::{
    PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
  };
  let data = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
  let block = pem::parse(&data).map_err(|e| format!("parse {}: {e}", path.display()))?;
  let tag = block.tag().to_string();
  let contents = block.into_contents();
  match tag.as_str() {
    "PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(contents))),
    "RSA PRIVATE KEY" => Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(contents))),
    "EC PRIVATE KEY" => Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(contents))),
    other => Err(format!("unsupported private key type {other}")),
  }
}

fn server_config(cert: &Path, key: &Path) -> Result<quinn::ServerConfig, String> {
  use quinn::crypto::rustls::QuicServerConfig;
  let certs = load_pem_certs(cert)?;
  let key = load_pem_key(key)?;
  #[allow(deprecated)]
  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let mut inner = rustls::ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| e.to_string())?;
  inner.alpn_protocols = vec![b"h3".to_vec()];
  inner.max_early_data_size = 0;
  let quic = QuicServerConfig::try_from(inner).map_err(|e| e.to_string())?;
  let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
  let mut transport = quinn::TransportConfig::default();
  transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(512));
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

/// `--proto h3 --port P --cert FILE --key FILE [--body-size N] [--bind ADDR] [--stats-port P]`
pub async fn run(
  bind: &str,
  port: u16,
  body_size: usize,
  cert: &Path,
  key: &Path,
  stats_port: Option<u16>,
  stats: Arc<Stats>,
) -> ExitCode {
  let cfg = match server_config(cert, key) {
    Ok(c) => c,
    Err(e) => return fail(&e),
  };
  let addr = match format!("{bind}:{port}").parse::<std::net::SocketAddr>() {
    Ok(a) => a,
    Err(e) => return fail(&format!("invalid bind {bind}:{port}: {e}")),
  };
  let endpoint = match quinn::Endpoint::server(cfg, addr) {
    Ok(e) => e,
    Err(e) => return fail(&format!("bind udp {addr}: {e}")),
  };
  let local = endpoint.local_addr().unwrap_or(addr);
  if let Some(sp) = stats_port {
    let stats = stats.clone();
    tokio::spawn(async move {
      if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", sp)).await {
        loop {
          let Ok((mut sock, _)) = l.accept().await else {
            break;
          };
          let stats = stats.clone();
          tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let body = stats_json(&stats);
            let resp = format!(
              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
              body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
          });
        }
      }
    });
  }
  println!(
    "{{\"target\":\"h3\",\"bind\":\"{bind}\",\"port\":{}}}",
    local.port()
  );
  while let Some(incoming) = endpoint.accept().await {
    let stats = stats.clone();
    tokio::spawn(async move {
      let Ok(conn) = incoming.await else {
        return;
      };
      stats.connections.fetch_add(1, Ordering::Relaxed);
      let mut h3_conn = match h3::server::builder()
        .build(h3_quinn::Connection::new(conn))
        .await
      {
        Ok(c) => c,
        Err(_) => return,
      };
      while let Ok(Some(resolver)) = h3_conn.accept().await {
        let stats = stats.clone();
        tokio::spawn(async move {
          if let Ok((req, stream)) = resolver.resolve_request().await {
            let _ = handle_request(req, stream, stats, body_size).await;
          }
        });
      }
    });
  }
  ExitCode::SUCCESS
}

async fn handle_request(
  req: http::Request<()>,
  mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
  stats: Arc<Stats>,
  body_size: usize,
) -> Result<(), String> {
  if req.method() == http::Method::POST {
    let mut body = Vec::new();
    while let Some(mut buf) = stream.recv_data().await.map_err(|e| e.to_string())? {
      let len = buf.remaining();
      if body.len() + len > MAX_BODY {
        stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        return Err("request body too large".into());
      }
      let chunk = buf.copy_to_bytes(len);
      body.extend_from_slice(&chunk);
    }
    stats
      .bytes_in
      .fetch_add(body.len() as u64, Ordering::Relaxed);
    if !body.is_empty() {
      stats
        .verify_errors
        .fetch_add(pattern::verify(&body, 0), Ordering::Relaxed);
    }
    let resp = Response::builder()
      .status(200)
      .header("content-type", "application/octet-stream")
      .header("x-intrax-bench", "1")
      .body(())
      .map_err(|e| e.to_string())?;
    stream
      .send_response(resp)
      .await
      .map_err(|e| e.to_string())?;
    for chunk in body.chunks(SEND_CHUNK) {
      stream
        .send_data(Bytes::copy_from_slice(chunk))
        .await
        .map_err(|e| e.to_string())?;
    }
    stream.finish().await.map_err(|e| e.to_string())?;
    stats
      .bytes_out
      .fetch_add(body.len() as u64, Ordering::Relaxed);
    return Ok(());
  }
  let body = if body_size > 0 {
    let mut b = vec![0u8; body_size];
    pattern::fill_block(&mut b, 0);
    b
  } else {
    Vec::new()
  };
  let resp = Response::builder()
    .status(200)
    .header("content-type", "application/octet-stream")
    .header("content-length", body_size.to_string())
    .header("x-intrax-bench", "1")
    .body(())
    .map_err(|e| e.to_string())?;
  stream
    .send_response(resp)
    .await
    .map_err(|e| e.to_string())?;
  for chunk in body.chunks(SEND_CHUNK) {
    stream
      .send_data(Bytes::copy_from_slice(chunk))
      .await
      .map_err(|e| e.to_string())?;
  }
  stream.finish().await.map_err(|e| e.to_string())?;
  stats
    .bytes_out
    .fetch_add(body.len() as u64, Ordering::Relaxed);
  Ok(())
}

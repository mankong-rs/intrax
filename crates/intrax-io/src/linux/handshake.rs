//! M0 验证用的 rustls unbuffered 握手驱动。
//!
//! 仅用于验证 kTLS 移交边界：握手完成且收发缓冲为空时，消费连接对象提取密钥并返回
//! `KernelConnection`。生产版本会在此基础上实现完整用户态回退与记录层驱动。

use std::sync::Arc;

use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::kernel::KernelConnection;
use rustls::pki_types::ServerName;
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{ConnectionState, EncodeError};
use rustls::{ClientConfig, ExtractedSecrets, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::IoError;

const IN_BUF: usize = 64 * 1024;
const OUT_BUF: usize = 64 * 1024;

async fn fill_one_record(
  stream: &mut TcpStream,
  buf: &mut [u8],
  used: &mut usize,
) -> Result<(), IoError> {
  loop {
    if *used < 5 {
      let n = stream.read(&mut buf[*used..5]).await.map_err(IoError::Io)?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      *used += n;
      continue;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + len {
      return Err(IoError::Tls(
        "TLS record too large for handshake buffer".into(),
      ));
    }
    let total = 5 + len;
    if *used >= total {
      return Ok(());
    }
    let n = stream
      .read(&mut buf[*used..total])
      .await
      .map_err(IoError::Io)?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    *used += n;
  }
}

enum LoopEnd {
  Ready,
  Leftover(usize),
}

async fn pump_client_handshake(
  conn: &mut UnbufferedClientConnection,
  stream: &mut TcpStream,
) -> Result<LoopEnd, IoError> {
  let mut incoming = vec![0u8; IN_BUF];
  let mut incoming_used = 0usize;
  let mut outgoing = vec![0u8; OUT_BUF];
  let mut outgoing_used = 0usize;

  loop {
    let status = conn.process_tls_records(&mut incoming[..incoming_used]);
    let discard = status.discard;
    let state = status.state.map_err(|e| IoError::Tls(e.to_string()))?;
    let mut saw_traffic = false;
    match state {
      ConnectionState::EncodeTlsData(mut s) => {
        if outgoing_used == outgoing.len() {
          outgoing.resize(outgoing.len() * 2, 0);
        }
        match s.encode(&mut outgoing[outgoing_used..]) {
          Ok(n) => outgoing_used += n,
          Err(EncodeError::InsufficientSize(is)) => {
            outgoing.resize(outgoing_used + is.required_size, 0);
            let n = s
              .encode(&mut outgoing[outgoing_used..])
              .map_err(|e| IoError::Tls(e.to_string()))?;
            outgoing_used += n;
          }
          Err(e) => return Err(IoError::Tls(e.to_string())),
        }
      }
      ConnectionState::TransmitTlsData(s) => {
        stream
          .write_all(&outgoing[..outgoing_used])
          .await
          .map_err(IoError::Io)?;
        outgoing_used = 0;
        s.done();
      }
      ConnectionState::BlockedHandshake { .. } => {
        fill_one_record(stream, &mut incoming, &mut incoming_used).await?;
      }
      ConnectionState::ReadTraffic(mut s) => {
        while let Some(rec) = s.next_record() {
          rec.map_err(|e| IoError::Tls(e.to_string()))?;
        }
        return Err(IoError::Tls("unexpected app data before handoff".into()));
      }
      ConnectionState::ReadEarlyData(_) => {
        return Err(IoError::Tls("unexpected early data before handoff".into()));
      }
      ConnectionState::PeerClosed | ConnectionState::Closed => return Err(IoError::Closed),
      ConnectionState::WriteTraffic(_) => {
        saw_traffic = true;
      }
      _ => return Err(IoError::Tls("unexpected unbuffered state".into())),
    }

    if discard != 0 {
      incoming.copy_within(discard..incoming_used, 0);
      incoming_used -= discard;
    }
    if saw_traffic && !conn.is_handshaking() {
      if outgoing_used != 0 {
        return Err(IoError::Tls("pending tls output at handoff".into()));
      }
      if incoming_used != 0 {
        return Ok(LoopEnd::Leftover(incoming_used));
      }
      return Ok(LoopEnd::Ready);
    }
  }
}

async fn pump_server_handshake(
  conn: &mut UnbufferedServerConnection,
  stream: &mut TcpStream,
  initial: Vec<u8>,
) -> Result<LoopEnd, IoError> {
  if initial.len() > IN_BUF {
    return Err(IoError::Tls("initial handshake prefix too large".into()));
  }
  let mut incoming = vec![0u8; IN_BUF];
  incoming[..initial.len()].copy_from_slice(&initial);
  let mut incoming_used = initial.len();
  let mut outgoing = vec![0u8; OUT_BUF];
  let mut outgoing_used = 0usize;

  loop {
    let status = conn.process_tls_records(&mut incoming[..incoming_used]);
    let discard = status.discard;
    let state = status.state.map_err(|e| IoError::Tls(e.to_string()))?;
    let mut saw_traffic = false;
    match state {
      ConnectionState::EncodeTlsData(mut s) => {
        if outgoing_used == outgoing.len() {
          outgoing.resize(outgoing.len() * 2, 0);
        }
        match s.encode(&mut outgoing[outgoing_used..]) {
          Ok(n) => outgoing_used += n,
          Err(EncodeError::InsufficientSize(is)) => {
            outgoing.resize(outgoing_used + is.required_size, 0);
            let n = s
              .encode(&mut outgoing[outgoing_used..])
              .map_err(|e| IoError::Tls(e.to_string()))?;
            outgoing_used += n;
          }
          Err(e) => return Err(IoError::Tls(e.to_string())),
        }
      }
      ConnectionState::TransmitTlsData(s) => {
        stream
          .write_all(&outgoing[..outgoing_used])
          .await
          .map_err(IoError::Io)?;
        outgoing_used = 0;
        s.done();
      }
      ConnectionState::BlockedHandshake { .. } => {
        fill_one_record(stream, &mut incoming, &mut incoming_used).await?;
      }
      ConnectionState::ReadTraffic(mut s) => {
        while let Some(rec) = s.next_record() {
          rec.map_err(|e| IoError::Tls(e.to_string()))?;
        }
        return Err(IoError::Tls("unexpected app data before handoff".into()));
      }
      ConnectionState::ReadEarlyData(_) => {
        return Err(IoError::Tls("unexpected early data before handoff".into()));
      }
      ConnectionState::PeerClosed | ConnectionState::Closed => return Err(IoError::Closed),
      ConnectionState::WriteTraffic(_) => {
        saw_traffic = true;
      }
      _ => return Err(IoError::Tls("unexpected unbuffered state".into())),
    }

    if discard != 0 {
      incoming.copy_within(discard..incoming_used, 0);
      incoming_used -= discard;
    }
    if saw_traffic && !conn.is_handshaking() {
      if outgoing_used != 0 {
        return Err(IoError::Tls("pending tls output at handoff".into()));
      }
      if incoming_used != 0 {
        return Ok(LoopEnd::Leftover(incoming_used));
      }
      return Ok(LoopEnd::Ready);
    }
  }
}

pub struct ClientHandoff {
  pub stream: TcpStream,
  pub secrets: ExtractedSecrets,
  pub kernel: KernelConnection<ClientConnectionData>,
  pub leftover: usize,
}

pub struct ServerHandoff {
  pub stream: TcpStream,
  pub secrets: ExtractedSecrets,
  pub kernel: KernelConnection<ServerConnectionData>,
  pub leftover: usize,
}

pub async fn client_handshake(
  mut stream: TcpStream,
  config: Arc<ClientConfig>,
) -> Result<ClientHandoff, IoError> {
  let name = ServerName::try_from("localhost").map_err(|e| IoError::Tls(e.to_string()))?;
  let mut conn =
    UnbufferedClientConnection::new(config, name).map_err(|e| IoError::Tls(e.to_string()))?;
  match pump_client_handshake(&mut conn, &mut stream).await? {
    LoopEnd::Ready => {}
    LoopEnd::Leftover(n) => {
      return Err(IoError::Tls(format!(
        "cannot hand off: {n} bytes of buffered tls input"
      )));
    }
  }
  #[cfg(debug_assertions)]
  if crate::linux::ktls::take_handoff_fault(crate::linux::ktls::HandoffStage::Extract) {
    return Err(IoError::Tls(
      "injected kTLS secret extraction failure".into(),
    ));
  }
  let (secrets, kernel) = conn
    .dangerous_into_kernel_connection()
    .map_err(|e| IoError::Tls(format!("secret extraction failed: {e}")))?;
  Ok(ClientHandoff {
    stream,
    secrets,
    kernel,
    leftover: 0,
  })
}

pub async fn server_handshake(
  stream: TcpStream,
  config: Arc<ServerConfig>,
) -> Result<ServerHandoff, IoError> {
  server_handshake_prefixed(stream, config, Vec::new()).await
}

pub async fn server_handshake_prefixed(
  mut stream: TcpStream,
  config: Arc<ServerConfig>,
  prefix: Vec<u8>,
) -> Result<ServerHandoff, IoError> {
  let mut conn =
    UnbufferedServerConnection::new(config).map_err(|e| IoError::Tls(e.to_string()))?;
  match pump_server_handshake(&mut conn, &mut stream, prefix).await? {
    LoopEnd::Ready => {}
    LoopEnd::Leftover(n) => {
      return Err(IoError::Tls(format!(
        "cannot hand off: {n} bytes of buffered tls input"
      )));
    }
  }
  #[cfg(debug_assertions)]
  if crate::linux::ktls::take_handoff_fault(crate::linux::ktls::HandoffStage::Extract) {
    return Err(IoError::Tls(
      "injected kTLS secret extraction failure".into(),
    ));
  }
  let (secrets, kernel) = conn
    .dangerous_into_kernel_connection()
    .map_err(|e| IoError::Tls(format!("secret extraction failed: {e}")))?;
  Ok(ServerHandoff {
    stream,
    secrets,
    kernel,
    leftover: 0,
  })
}

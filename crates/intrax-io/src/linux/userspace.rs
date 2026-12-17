//! rustls unbuffered 用户态后端。
//!
//! 用于无法移交 kTLS 的连接（握手缓冲残留、单连接 ULP 不可用）：保留同一个
//! unbuffered 连接对象继续加解密，而不是重新握手或丢弃已接收的 TLS 数据。

use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use async_trait::async_trait;
use rustls::CommonState;
use rustls::client::{ClientConnectionData, UnbufferedClientConnection};
use rustls::server::{ServerConnectionData, UnbufferedServerConnection};
use rustls::unbuffered::{
  ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;

use crate::error::IoError;
use crate::transport::{DataRead, DataStream, DataWrite};

const READ_CHUNK: usize = 16 * 1024;
const WRITE_CHUNK: usize = 16 * 1024;

pub trait UnbufferedTls: Send + 'static {
  type Data: Send + 'static;

  fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data>;

  fn is_handshaking(&self) -> bool;

  fn alpn_protocol(&self) -> Option<&[u8]>;
}

impl UnbufferedTls for UnbufferedClientConnection {
  type Data = ClientConnectionData;

  fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
    self.process_tls_records(incoming)
  }

  fn is_handshaking(&self) -> bool {
    CommonState::is_handshaking(self)
  }

  fn alpn_protocol(&self) -> Option<&[u8]> {
    CommonState::alpn_protocol(self)
  }
}

impl UnbufferedTls for UnbufferedServerConnection {
  type Data = ServerConnectionData;

  fn process<'c, 'i>(&'c mut self, incoming: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
    self.process_tls_records(incoming)
  }

  fn is_handshaking(&self) -> bool {
    CommonState::is_handshaking(self)
  }

  fn alpn_protocol(&self) -> Option<&[u8]> {
    CommonState::alpn_protocol(self)
  }
}

struct State<C: UnbufferedTls> {
  conn: C,
  incoming: Vec<u8>,
  pending_plain: Vec<u8>,
  outgoing: Vec<u8>,
  peer_closed: bool,
  closed: bool,
  eof: bool,
  write_closed: bool,
}

struct Shared<C: UnbufferedTls> {
  stream: TcpStream,
  state: AsyncMutex<State<C>>,
  write_lock: AsyncMutex<()>,
  write_op_lock: AsyncMutex<()>,
}

enum PollResult {
  Progress,
  Plain(Vec<u8>),
  Output(Vec<u8>),
  NeedInput,
  Ready,
  PeerClosed,
  Closed,
}

fn encode_into<Data>(
  s: &mut EncodeTlsData<'_, Data>,
  encoded: &mut Vec<u8>,
) -> Result<(), IoError> {
  let mut buf = vec![0u8; 1024];
  match s.encode(&mut buf) {
    Ok(n) => {
      encoded.extend_from_slice(&buf[..n]);
      Ok(())
    }
    Err(EncodeError::InsufficientSize(is)) => {
      buf.resize(is.required_size, 0);
      let n = s
        .encode(&mut buf)
        .map_err(|e| IoError::Tls(e.to_string()))?;
      encoded.extend_from_slice(&buf[..n]);
      Ok(())
    }
    Err(e) => Err(IoError::Tls(e.to_string())),
  }
}

fn poll_once<C: UnbufferedTls>(
  st: &mut State<C>,
  encoded: &mut Vec<u8>,
) -> Result<PollResult, IoError> {
  let (discard, result) = {
    let status = st.conn.process(&mut st.incoming);
    let discard = status.discard;
    let state = status.state.map_err(|e| IoError::Tls(e.to_string()))?;
    let result = match state {
      ConnectionState::EncodeTlsData(mut s) => {
        encode_into(&mut s, encoded)?;
        PollResult::Progress
      }
      ConnectionState::TransmitTlsData(s) => {
        s.done();
        if encoded.is_empty() {
          PollResult::Progress
        } else {
          PollResult::Output(std::mem::take(encoded))
        }
      }
      ConnectionState::ReadTraffic(mut s) => {
        let mut plain = Vec::new();
        while let Some(rec) = s.next_record() {
          let rec = rec.map_err(|e| IoError::Tls(e.to_string()))?;
          plain.extend_from_slice(rec.payload);
        }
        if plain.is_empty() {
          PollResult::Progress
        } else {
          PollResult::Plain(plain)
        }
      }
      ConnectionState::ReadEarlyData(_) => {
        return Err(IoError::Tls(
          "unexpected early data on fallback stream".into(),
        ));
      }
      ConnectionState::BlockedHandshake => PollResult::NeedInput,
      ConnectionState::WriteTraffic(_) => PollResult::Ready,
      ConnectionState::PeerClosed => PollResult::PeerClosed,
      ConnectionState::Closed => PollResult::Closed,
      _ => return Err(IoError::Tls("unexpected unbuffered state".into())),
    };
    (discard, result)
  };
  if discard > 0 && discard <= st.incoming.len() {
    st.incoming.drain(..discard);
  }
  Ok(result)
}

enum EncryptResult {
  Done,
  Flush,
}

fn encrypt_chunk<C: UnbufferedTls>(
  st: &mut State<C>,
  data: &[u8],
) -> Result<EncryptResult, IoError> {
  let mut encoded = Vec::new();
  let mut out_buf = vec![0u8; data.len().saturating_add(256)];
  loop {
    let (discard, result) = {
      let status = st.conn.process(&mut st.incoming);
      let discard = status.discard;
      let state = status.state.map_err(|e| IoError::Tls(e.to_string()))?;
      let result = match state {
        ConnectionState::EncodeTlsData(mut s) => {
          encode_into(&mut s, &mut encoded)?;
          PollResult::Progress
        }
        ConnectionState::TransmitTlsData(s) => {
          s.done();
          if encoded.is_empty() {
            PollResult::Progress
          } else {
            PollResult::Output(std::mem::take(&mut encoded))
          }
        }
        ConnectionState::ReadTraffic(mut s) => {
          let mut plain = Vec::new();
          while let Some(rec) = s.next_record() {
            let rec = rec.map_err(|e| IoError::Tls(e.to_string()))?;
            plain.extend_from_slice(rec.payload);
          }
          if plain.is_empty() {
            PollResult::Progress
          } else {
            PollResult::Plain(plain)
          }
        }
        ConnectionState::ReadEarlyData(_) => {
          return Err(IoError::Tls(
            "unexpected early data on fallback stream".into(),
          ));
        }
        ConnectionState::BlockedHandshake => PollResult::NeedInput,
        ConnectionState::WriteTraffic(mut s) => {
          if data.is_empty() {
            PollResult::Progress
          } else {
            let n = match s.encrypt(data, &mut out_buf) {
              Ok(n) => n,
              Err(EncryptError::InsufficientSize(is)) => {
                out_buf.resize(is.required_size, 0);
                s.encrypt(data, &mut out_buf)
                  .map_err(|e| IoError::Tls(e.to_string()))?
              }
              Err(e) => return Err(IoError::Tls(e.to_string())),
            };
            st.outgoing.extend_from_slice(&out_buf[..n]);
            return Ok(EncryptResult::Done);
          }
        }
        ConnectionState::PeerClosed => PollResult::PeerClosed,
        ConnectionState::Closed => PollResult::Closed,
        _ => return Err(IoError::Tls("unexpected unbuffered state".into())),
      };
      (discard, result)
    };
    if discard > 0 && discard <= st.incoming.len() {
      st.incoming.drain(..discard);
    }
    match result {
      PollResult::Progress => continue,
      PollResult::Plain(plain) => {
        st.pending_plain.extend_from_slice(&plain);
        continue;
      }
      PollResult::Output(bytes) => {
        st.outgoing.extend_from_slice(&bytes);
        return Ok(EncryptResult::Flush);
      }
      PollResult::NeedInput => {
        return Err(IoError::Tls(
          "write blocked waiting for peer data on fallback stream".into(),
        ));
      }
      PollResult::Ready => continue,
      PollResult::PeerClosed => {
        st.peer_closed = true;
        continue;
      }
      PollResult::Closed => {
        st.closed = true;
        return Err(IoError::Closed);
      }
    }
  }
}

fn queue_close_notify<C: UnbufferedTls>(
  st: &mut State<C>,
  encoded: &mut Vec<u8>,
) -> Result<bool, IoError> {
  loop {
    let (discard, result) = {
      let status = st.conn.process(&mut st.incoming);
      let discard = status.discard;
      let state = status.state.map_err(|e| IoError::Tls(e.to_string()))?;
      let result = match state {
        ConnectionState::EncodeTlsData(mut s) => {
          encode_into(&mut s, encoded)?;
          PollResult::Progress
        }
        ConnectionState::TransmitTlsData(s) => {
          s.done();
          if encoded.is_empty() {
            PollResult::Progress
          } else {
            PollResult::Output(std::mem::take(encoded))
          }
        }
        ConnectionState::ReadTraffic(mut s) => {
          let mut plain = Vec::new();
          while let Some(rec) = s.next_record() {
            let rec = rec.map_err(|e| IoError::Tls(e.to_string()))?;
            plain.extend_from_slice(rec.payload);
          }
          if plain.is_empty() {
            PollResult::Progress
          } else {
            PollResult::Plain(plain)
          }
        }
        ConnectionState::ReadEarlyData(_) => {
          return Err(IoError::Tls(
            "unexpected early data on fallback stream".into(),
          ));
        }
        ConnectionState::BlockedHandshake => PollResult::NeedInput,
        ConnectionState::WriteTraffic(mut s) => {
          let mut buf = vec![0u8; 64];
          let n = loop {
            match s.queue_close_notify(&mut buf) {
              Ok(n) => break n,
              Err(EncryptError::InsufficientSize(is)) => buf.resize(is.required_size, 0),
              Err(e) => return Err(IoError::Tls(e.to_string())),
            }
          };
          st.outgoing.extend_from_slice(&buf[..n]);
          return Ok(true);
        }
        ConnectionState::PeerClosed => PollResult::PeerClosed,
        ConnectionState::Closed => PollResult::Closed,
        _ => return Err(IoError::Tls("unexpected unbuffered state".into())),
      };
      (discard, result)
    };
    if discard > 0 && discard <= st.incoming.len() {
      st.incoming.drain(..discard);
    }
    match result {
      PollResult::Progress => continue,
      PollResult::Plain(plain) => {
        st.pending_plain.extend_from_slice(&plain);
        continue;
      }
      PollResult::Output(bytes) => {
        st.outgoing.extend_from_slice(&bytes);
        // 之前排队的握手/控制记录与 close_notify 一起按顺序发送，无需中途 flush。
        continue;
      }
      PollResult::NeedInput => {
        return Err(IoError::Tls(
          "close_notify blocked waiting for peer data".into(),
        ));
      }
      PollResult::PeerClosed => {
        st.peer_closed = true;
        continue;
      }
      PollResult::Closed => {
        st.closed = true;
        return Ok(true);
      }
      PollResult::Ready => continue,
    }
  }
}

async fn socket_read_some(socket: &TcpStream, buf: &mut [u8]) -> Result<usize, IoError> {
  loop {
    socket.readable().await.map_err(IoError::Io)?;
    match socket.try_read(buf) {
      Ok(n) => return Ok(n),
      Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(IoError::Io(e)),
    }
  }
}

async fn socket_write_all(socket: &TcpStream, data: &[u8]) -> Result<(), IoError> {
  let mut off = 0usize;
  while off < data.len() {
    socket.writable().await.map_err(IoError::Io)?;
    match socket.try_write(&data[off..]) {
      Ok(0) => return Err(IoError::Closed),
      Ok(n) => off += n,
      Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
      Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(IoError::Io(e)),
    }
  }
  Ok(())
}

impl<C: UnbufferedTls> Shared<C> {
  async fn flush_outgoing(&self) -> Result<(), IoError> {
    let _guard = self.write_lock.lock().await;
    loop {
      let bytes = {
        let mut st = self.state.lock().await;
        if st.outgoing.is_empty() {
          return Ok(());
        }
        std::mem::take(&mut st.outgoing)
      };
      socket_write_all(&self.stream, &bytes).await?;
    }
  }

  async fn read_some(&self, out: &mut [u8]) -> Result<usize, IoError> {
    let mut encoded = Vec::new();
    loop {
      let action = {
        let mut st = self.state.lock().await;
        if !st.pending_plain.is_empty() {
          let n = st.pending_plain.len().min(out.len());
          out[..n].copy_from_slice(&st.pending_plain[..n]);
          st.pending_plain.drain(..n);
          return Ok(n);
        }
        if st.peer_closed || st.closed {
          return Ok(0);
        }
        match poll_once(&mut st, &mut encoded)? {
          PollResult::Progress => None,
          PollResult::Plain(plain) => {
            st.pending_plain.extend_from_slice(&plain);
            None
          }
          PollResult::Output(bytes) => {
            st.outgoing.extend_from_slice(&bytes);
            Some(ReadAction::Flush)
          }
          PollResult::NeedInput => {
            if st.eof {
              return Err(IoError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed without TLS close_notify",
              )));
            }
            Some(ReadAction::ReadSocket)
          }
          PollResult::Ready => {
            if st.eof {
              return Err(IoError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed without TLS close_notify",
              )));
            }
            Some(ReadAction::ReadSocket)
          }
          PollResult::PeerClosed => {
            st.peer_closed = true;
            return Ok(0);
          }
          PollResult::Closed => {
            st.closed = true;
            return Ok(0);
          }
        }
      };

      match action {
        None => continue,
        Some(ReadAction::Flush) => self.flush_outgoing().await?,
        Some(ReadAction::ReadSocket) => {
          let mut buf = [0u8; READ_CHUNK];
          let n = socket_read_some(&self.stream, &mut buf).await?;
          let mut st = self.state.lock().await;
          if n == 0 {
            st.eof = true;
          } else {
            st.incoming.extend_from_slice(&buf[..n]);
          }
        }
      }
    }
  }

  async fn write_all(&self, data: &[u8]) -> Result<(), IoError> {
    let _op = self.write_op_lock.lock().await;
    let mut rest = data;
    while !rest.is_empty() {
      let chunk_len = rest.len().min(WRITE_CHUNK);
      let chunk = &rest[..chunk_len];
      let result = {
        let mut st = self.state.lock().await;
        if st.write_closed {
          return Err(IoError::Closed);
        }
        encrypt_chunk(&mut st, chunk)?
      };
      match result {
        EncryptResult::Done => rest = &rest[chunk_len..],
        EncryptResult::Flush => self.flush_outgoing().await?,
      }
    }
    self.flush_outgoing().await
  }

  async fn shutdown(&self) -> Result<(), IoError> {
    let _op = self.write_op_lock.lock().await;
    {
      let mut st = self.state.lock().await;
      if st.write_closed {
        return Ok(());
      }
      let mut encoded = Vec::new();
      queue_close_notify(&mut st, &mut encoded)?;
      st.write_closed = true;
    }
    self.flush_outgoing().await?;
    // SAFETY: fd 由 stream 持有；只关闭写方向。
    let rc = unsafe { libc::shutdown(self.stream.as_raw_fd(), libc::SHUT_WR) };
    if rc != 0 {
      let e = io::Error::last_os_error();
      if e.raw_os_error() != Some(libc::ENOTCONN) {
        return Err(IoError::Io(e));
      }
    }
    Ok(())
  }
}

enum ReadAction {
  Flush,
  ReadSocket,
}

pub struct UnbufferedDataStream<C: UnbufferedTls> {
  shared: Arc<Shared<C>>,
}

impl<C: UnbufferedTls> UnbufferedDataStream<C> {
  pub fn new(conn: C, stream: TcpStream, leftover: Vec<u8>) -> Self {
    Self {
      shared: Arc::new(Shared {
        stream,
        state: AsyncMutex::new(State {
          conn,
          incoming: leftover,
          pending_plain: Vec::new(),
          outgoing: Vec::new(),
          peer_closed: false,
          closed: false,
          eof: false,
          write_closed: false,
        }),
        write_lock: AsyncMutex::new(()),
        write_op_lock: AsyncMutex::new(()),
      }),
    }
  }
}

#[async_trait]
impl<C: UnbufferedTls> DataStream for UnbufferedDataStream<C> {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if buf.is_empty() {
      return Ok(0);
    }
    self.shared.read_some(buf).await
  }

  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.shared.write_all(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.shared.shutdown().await
  }

  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    let shared = self.shared.clone();
    (
      Box::new(UnbufferedRead {
        shared: shared.clone(),
      }),
      Box::new(UnbufferedWrite { shared }),
    )
  }
}

struct UnbufferedRead<C: UnbufferedTls> {
  shared: Arc<Shared<C>>,
}

#[async_trait]
impl<C: UnbufferedTls> DataRead for UnbufferedRead<C> {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if buf.is_empty() {
      return Ok(0);
    }
    self.shared.read_some(buf).await
  }
}

struct UnbufferedWrite<C: UnbufferedTls> {
  shared: Arc<Shared<C>>,
}

#[async_trait]
impl<C: UnbufferedTls> DataWrite for UnbufferedWrite<C> {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.shared.write_all(buf).await
  }

  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.shared.shutdown().await
  }
}

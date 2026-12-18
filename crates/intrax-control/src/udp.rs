use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use intrax_io::error::IoError;
use intrax_io::limiter::{TunnelHandle, now_unix};
use intrax_io::transport::{DataRead, DataWrite};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

pub const SESSION_TTL: Duration = Duration::from_secs(300);
pub const SESSION_SWEEP: Duration = Duration::from_secs(30);
pub const MAX_DATAGRAM: usize = 65507;

/// 数据报帧：u32 session_id BE | u16 len BE | payload
pub fn encode_frame(session_id: u32, payload: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(6 + payload.len());
  out.extend_from_slice(&session_id.to_be_bytes());
  out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
  out.extend_from_slice(payload);
  out
}

async fn read_exact_data(dr: &mut dyn DataRead, buf: &mut [u8]) -> Result<(), IoError> {
  let mut off = 0;
  while off < buf.len() {
    let n = dr.read(&mut buf[off..]).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    off += n;
  }
  Ok(())
}

pub async fn read_frame_data(dr: &mut dyn DataRead) -> Result<(u32, Vec<u8>), IoError> {
  let mut hdr = [0u8; 6];
  read_exact_data(dr, &mut hdr).await?;
  let session_id = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
  let len = u16::from_be_bytes(hdr[4..6].try_into().unwrap()) as usize;
  if len > MAX_DATAGRAM {
    return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
      "datagram too large".into(),
    )));
  }
  let mut payload = vec![0u8; len];
  read_exact_data(dr, &mut payload).await?;
  Ok((session_id, payload))
}

#[derive(Debug, Clone)]
struct ServerSession {
  ext: SocketAddr,
  last_active: Instant,
}

/// 判定一个 egress 数据报是否应丢弃，以及限速需等待的时长（多作用域取最大）。
pub(crate) fn udp_egress_gate(
  handles: &[Arc<TunnelHandle>],
  len: u64,
  now_secs: u64,
) -> (bool, Duration) {
  let mut wait = Duration::ZERO;
  for h in handles {
    if h.over_quota(now_secs) {
      return (true, Duration::ZERO);
    }
    let delay = h.acquire_delay(len);
    if delay > wait {
      wait = delay;
    }
  }
  (false, wait)
}

/// 每隧道 UDP 会话上限（防伪造源地址耗尽内存/任务）。
pub const MAX_UDP_SESSIONS: usize = 4096;

pub(crate) fn udp_accept_new(sessions_len: usize) -> bool {
  sessions_len < MAX_UDP_SESSIONS
}

/// 单一状态，避免 `ext_map`/`sessions` 双锁反序死锁。
struct ServerUdp {
  sessions: HashMap<u32, ServerSession>,
  ext_map: HashMap<SocketAddr, u32>,
  next: u32,
}

/// 服务端 UDP 隧道桥：公网 UDP socket ↔ 持久数据流。
pub async fn udp_tunnel_server(
  udp: UdpSocket,
  mut dr: Box<dyn DataRead>,
  mut dw: Box<dyn DataWrite>,
  handles: Vec<Arc<TunnelHandle>>,
  peer_filter: Option<Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>>,
) -> Result<(), IoError> {
  let state = Arc::new(Mutex::new(ServerUdp {
    sessions: HashMap::new(),
    ext_map: HashMap::new(),
    next: 1,
  }));
  let mut sweep = tokio::time::interval(SESSION_SWEEP);
  sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

  let mut buf = [0u8; MAX_DATAGRAM];
  loop {
    tokio::select! {
      r = udp.recv_from(&mut buf) => {
        let (n, ext) = match r { Ok(v) => v, Err(_) => break };
        if let Some(filter) = &peer_filter && !filter(ext.ip()) {
          continue;
        }
        let sid = {
          let mut st = state.lock().await;
          match st.ext_map.get(&ext) {
            Some(&s) => s,
            None => {
              if !udp_accept_new(st.sessions.len()) {
                continue;
              }
              let s = st.next;
              st.next = st.next.wrapping_add(1).max(1);
              st.ext_map.insert(ext, s);
              st.sessions.insert(s, ServerSession { ext, last_active: Instant::now() });
              s
            }
          }
        };
        if let Some(s) = state.lock().await.sessions.get_mut(&sid) {
          s.last_active = Instant::now();
        }
        let frame = encode_frame(sid, &buf[..n]);
        if dw.write(&frame).await.is_err() {
          break;
        }
      }
      r = read_frame_data(&mut *dr) => {
        let (sid, payload) = match r { Ok(v) => v, Err(_) => break };
        let ext = match state.lock().await.sessions.get(&sid).map(|s| s.ext) {
          Some(e) => e,
          None => continue,
        };
        if let Some(s) = state.lock().await.sessions.get_mut(&sid) {
          s.last_active = Instant::now();
        }
        let now = now_unix();
        let (drop, wait) = udp_egress_gate(&handles, payload.len() as u64, now);
        if drop {
          continue;
        }
        if !wait.is_zero() {
          tokio::time::sleep(wait).await;
        }
        for h in &handles {
          h.record_egress(payload.len() as u64, now);
        }
        if udp.send_to(&payload, ext).await.is_err() {
          break;
        }
      }
      _ = sweep.tick() => {
        let now = Instant::now();
        let mut st = state.lock().await;
        let expired: Vec<u32> = st
          .sessions
          .iter()
          .filter(|(_, v)| now.duration_since(v.last_active) > SESSION_TTL)
          .map(|(k, _)| *k)
          .collect();
        for sid in expired {
          if let Some(v) = st.sessions.remove(&sid) {
            st.ext_map.remove(&v.ext);
          }
        }
      }
    }
  }
  Ok(())
}

/// 克隆一个 tokio UdpSocket（通过 std 往返；tokio 无直接 try_clone）。
fn udp_clone(s: UdpSocket) -> std::io::Result<(UdpSocket, UdpSocket)> {
  let std_sock = s.into_std()?;
  let c = std_sock.try_clone()?;
  let a = UdpSocket::from_std(std_sock)?;
  let b = UdpSocket::from_std(c)?;
  Ok((a, b))
}

type ClientSessions = Arc<Mutex<HashMap<u32, (UdpSocket, Instant, tokio::task::JoinHandle<()>)>>>;

/// 客户端 UDP 隧道桥：持久数据流 ↔ 本地 UDP 服务。
pub async fn udp_client_bridge(
  mut dr: Box<dyn DataRead>,
  mut dw: Box<dyn DataWrite>,
  local: (&str, u16),
) -> Result<(), IoError> {
  let local_addr: SocketAddr = format!("{}:{}", local.0, local.1).parse().map_err(|e| {
    IoError::Protocol(intrax_core::IntraxError::InvalidData(format!(
      "bad local addr: {e}"
    )))
  })?;
  let sessions: ClientSessions = Arc::new(Mutex::new(HashMap::new()));
  let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(u32, Vec<u8>)>(1024);
  let mut sweep = tokio::time::interval(SESSION_SWEEP);
  sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

  loop {
    tokio::select! {
      _ = sweep.tick() => {
        let now = Instant::now();
        let mut m = sessions.lock().await;
        let expired: Vec<u32> = m
          .iter()
          .filter(|(_, (_, last, _))| now.duration_since(*last) > SESSION_TTL)
          .map(|(k, _)| *k)
          .collect();
        for sid in expired {
          if let Some((_, _, h)) = m.remove(&sid) {
            h.abort();
          }
        }
      }
      r = read_frame_data(&mut *dr) => {
        let (sid, payload) = match r { Ok(v) => v, Err(_) => break };
        let mut m = sessions.lock().await;
        match m.get_mut(&sid) {
          Some((s, last, _)) => {
            *last = Instant::now();
            let _ = s.send_to(&payload, local_addr).await;
          }
          None => {
            if !udp_accept_new(m.len()) {
              continue;
            }
            let sock = UdpSocket::bind("0.0.0.0:0").await.map_err(IoError::Io)?;
            let (send_sock, reader_sock) = udp_clone(sock).map_err(IoError::Io)?;
            let tx = reply_tx.clone();
            let sid2 = sid;
            let handle = tokio::spawn(async move {
              let mut buf = [0u8; MAX_DATAGRAM];
              loop {
                let (n, _) = match reader_sock.recv_from(&mut buf).await {
                  Ok(v) => v,
                  Err(_) => break,
                };
                // 有界队列：满则丢包（UDP 语义）
                if tx.try_send((sid2, buf[..n].to_vec())).is_err() {
                  continue;
                }
              }
            });
            let _ = send_sock.send_to(&payload, local_addr).await;
            m.insert(sid, (send_sock, Instant::now(), handle));
          }
        }
      }
      r = reply_rx.recv() => {
        let (sid, payload) = match r { Some(v) => v, None => break };
        if dw.write(&encode_frame(sid, &payload)).await.is_err() {
          break;
        }
      }
    }
  }

  for (_, _, h) in sessions.lock().await.values() {
    h.abort();
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use async_trait::async_trait;
  use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

  struct DuplexRead {
    r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
  }

  #[async_trait]
  impl DataRead for DuplexRead {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
      Ok(self.r.read(buf).await?)
    }
  }

  #[test]
  fn encode_frame_layout() {
    let f = encode_frame(0x01020304, b"hi");
    assert_eq!(&f[..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(&f[4..6], &[0x00, 0x02]);
    assert_eq!(&f[6..], b"hi");
  }

  #[tokio::test]
  async fn read_frame_round_trip() {
    let (a, mut b) = duplex(4096);
    let (ra, _wa) = tokio::io::split(a);
    tokio::spawn(async move {
      let _ = b.write_all(&encode_frame(42, b"payload")).await;
    });
    let mut dr = DuplexRead { r: ra };
    let (sid, payload) = read_frame_data(&mut dr).await.unwrap();
    assert_eq!(sid, 42);
    assert_eq!(payload, b"payload");
  }

  #[tokio::test]
  async fn read_frame_rejects_oversized_len() {
    let (a, mut b) = duplex(4096);
    let (ra, _wa) = tokio::io::split(a);
    tokio::spawn(async move {
      let mut f = vec![0u8; 6];
      f[4] = 0xFF;
      f[5] = 0xFF;
      let _ = b.write_all(&f).await;
    });
    let mut dr = DuplexRead { r: ra };
    assert!(read_frame_data(&mut dr).await.is_err());
  }

  use intrax_core::config::LimitSpec;
  use intrax_io::limiter::Limiter;

  #[test]
  fn udp_session_cap() {
    assert!(udp_accept_new(MAX_UDP_SESSIONS - 1));
    assert!(!udp_accept_new(MAX_UDP_SESSIONS));
  }

  #[test]
  fn udp_egress_gate_drops_over_quota() {
    let lim = Limiter::new(
      LimitSpec {
        daily_egress_bytes: 10,
        ..Default::default()
      },
      std::collections::BTreeMap::new(),
    );
    let now = now_unix();
    let h = lim.handle("udp:1", now);
    h.record_egress(10, now);
    let handles = vec![h];
    let (drop, wait) = udp_egress_gate(&handles, 4, now);
    assert!(drop);
    assert_eq!(wait, Duration::ZERO);
  }

  #[test]
  fn udp_egress_gate_passes_without_limit() {
    let (drop, wait) = udp_egress_gate(&[], 4, now_unix());
    assert!(!drop);
    assert_eq!(wait, Duration::ZERO);
  }
}

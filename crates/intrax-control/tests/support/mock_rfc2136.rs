#![allow(dead_code)]
//! v0.13.1：独立 mock UDP RFC 2136/TSIG 服务器（用于 ACME RFC2136 provider 全流程 e2e）。
//!
//! 与生产实现独立解析 UPDATE / 校验请求 TSIG / 构造签名响应；更新内存区文件
//! （与 mock ACME 的 DNS TXT 查询应答器共享 `name value` 行格式）。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::hmac;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateEvent {
  pub action: String, // "add" | "delete"
  pub name: String,
  pub value: String,
  pub ttl: u32,
  pub tsig_ok: bool,
}

pub struct MockRfc2136 {
  pub addr: SocketAddr,
  pub updates: Arc<Mutex<Vec<UpdateEvent>>>,
  rcode: Arc<AtomicU16>,
  task: tokio::task::JoinHandle<()>,
}

impl Drop for MockRfc2136 {
  fn drop(&mut self) {
    self.task.abort();
  }
}

impl MockRfc2136 {
  pub async fn start(
    zone_path: PathBuf,
    zone: &str,
    key_name: &str,
    algorithm: &str,
    secret_b64: &str,
  ) -> Self {
    let secret = base64::engine::general_purpose::STANDARD
      .decode(secret_b64.trim())
      .unwrap();
    let algo_name = format!("{algorithm}.");
    let key_name = key_name.trim_end_matches('.').to_ascii_lowercase();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let updates: Arc<Mutex<Vec<UpdateEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let rcode = Arc::new(AtomicU16::new(0));
    let updates_c = updates.clone();
    let rcode_c = rcode.clone();
    let key_name_c = key_name.clone();
    let algo_name_c = algo_name.clone();
    let secret_c = secret.clone();
    let zone_c = zone.trim_end_matches('.').to_ascii_lowercase();
    let task = tokio::spawn(async move {
      let mut buf = vec![0u8; 65_535];
      loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
          break;
        };
        let req = &buf[..n];
        let Some(parsed) = parse_request(req) else {
          continue;
        };
        let tsig_ok = verify_request_tsig(req, &parsed, &key_name_c, &algo_name_c, &secret_c);
        let resp_rcode = rcode_c.load(Ordering::SeqCst);
        let mut events = Vec::new();
        if tsig_ok && resp_rcode == 0 && parsed.zone.eq_ignore_ascii_case(&zone_c) {
          let mut text = std::fs::read_to_string(&zone_path).unwrap_or_default();
          for op in &parsed.updates {
            let line = format!("{} {}", op.name, op.value);
            let exists = text.lines().any(|l| l == line);
            if op.delete {
              text = text
                .lines()
                .filter(|l| *l != line)
                .map(|l| format!("{l}\n"))
                .collect();
            } else if !exists {
              text.push_str(&line);
              text.push('\n');
            }
            events.push(UpdateEvent {
              action: if op.delete { "delete" } else { "add" }.into(),
              name: op.name.clone(),
              value: op.value.clone(),
              ttl: op.ttl,
              tsig_ok,
            });
          }
          std::fs::write(&zone_path, text).unwrap();
        }
        updates_c.lock().unwrap().extend(events);
        let effective_rcode = if !tsig_ok {
          9 // NOTAUTH
        } else if resp_rcode != 0 {
          resp_rcode
        } else if !parsed.zone.eq_ignore_ascii_case(&zone_c) {
          10 // NOTZONE
        } else {
          0
        };
        let resp = build_signed_response(
          &parsed,
          &key_name_c,
          &algo_name_c,
          &secret_c,
          effective_rcode,
        );
        let _ = sock.send_to(&resp, peer).await;
      }
    });
    Self {
      addr,
      updates,
      rcode,
      task,
    }
  }

  pub fn set_rcode(&self, rcode: u16) {
    self.rcode.store(rcode, Ordering::SeqCst);
  }

  pub fn update_events(&self) -> Vec<UpdateEvent> {
    self.updates.lock().unwrap().clone()
  }
}

struct TsigInfo {
  owner: String,
  algorithm: String,
  time_signed: u64,
  fudge: u16,
  mac: Vec<u8>,
  original_id: u16,
  error: u16,
  other: Vec<u8>,
  rr_start: usize,
}

struct ParsedReq {
  id: u16,
  zone: String,
  updates: Vec<UpdateOp>,
  tsig: TsigInfo,
  header: [u8; 12],
}

struct UpdateOp {
  name: String,
  value: String,
  ttl: u32,
  delete: bool,
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
  out.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
  out.extend_from_slice(&v.to_be_bytes());
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
  for label in name.trim_end_matches('.').split('.') {
    out.push(label.len() as u8);
    out.extend(label.as_bytes().iter().map(|b| b.to_ascii_lowercase()));
  }
  out.push(0);
}

fn parse_name(msg: &[u8], off: &mut usize) -> Option<String> {
  let mut labels = Vec::new();
  loop {
    let len = *msg.get(*off)? as usize;
    *off += 1;
    if len == 0 {
      break;
    }
    if len & 0xC0 != 0 {
      return None;
    }
    let label = std::str::from_utf8(msg.get(*off..*off + len)?).ok()?;
    labels.push(label.to_ascii_lowercase());
    *off += len;
  }
  Some(labels.join("."))
}

fn parse_request(msg: &[u8]) -> Option<ParsedReq> {
  if msg.len() < 12 {
    return None;
  }
  let mut header = [0u8; 12];
  header.copy_from_slice(&msg[..12]);
  let id = u16::from_be_bytes([header[0], header[1]]);
  let flags = u16::from_be_bytes([header[2], header[3]]);
  if flags != 0x2800 {
    return None;
  }
  let qd = u16::from_be_bytes([header[4], header[5]]) as usize;
  let an = u16::from_be_bytes([header[6], header[7]]) as usize;
  let ns = u16::from_be_bytes([header[8], header[9]]) as usize;
  let ar = u16::from_be_bytes([header[10], header[11]]) as usize;
  if qd != 1 || an != 0 || ns == 0 || ar != 1 {
    return None;
  }
  let mut off = 12;
  let zone = parse_name(msg, &mut off)?;
  if off + 4 > msg.len() {
    return None;
  }
  let qtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
  let qclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
  if qtype != 6 || qclass != 1 {
    return None;
  }
  off += 4;
  let mut updates = Vec::with_capacity(ns);
  for _ in 0..ns {
    let name = parse_name(msg, &mut off)?;
    if off + 10 > msg.len() {
      return None;
    }
    let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
    let class = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
    let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
    let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
    off += 10;
    if rtype != 16 || off + rdlen > msg.len() || rdlen < 2 {
      return None;
    }
    let rdata = &msg[off..off + rdlen];
    let _ = ttl;
    off += rdlen;
    let txt_len = rdata[0] as usize;
    if txt_len == 0 || 1 + txt_len > rdata.len() {
      return None;
    }
    let value = String::from_utf8(rdata[1..1 + txt_len].to_vec()).ok()?;
    let delete = match class {
      1 => false,
      254 => true,
      _ => return None,
    };
    updates.push(UpdateOp {
      name,
      value,
      ttl,
      delete,
    });
  }
  // TSIG 必须是最后一个 additional（这里只有 1 条）。
  let rr_start = off;
  let owner = parse_name(msg, &mut off)?;
  if off + 10 > msg.len() {
    return None;
  }
  let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
  let class = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
  let ttl = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
  let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
  if rtype != 250 || class != 255 || ttl != 0 {
    return None;
  }
  off += 10;
  let rdata_start = off;
  if off + rdlen != msg.len() {
    return None;
  }
  let algorithm = parse_name(msg, &mut off)?;
  if off + 10 > msg.len() {
    return None;
  }
  let mut time_signed = 0u64;
  for &b in &msg[off..off + 6] {
    time_signed = (time_signed << 8) | b as u64;
  }
  off += 6;
  let fudge = u16::from_be_bytes([msg[off], msg[off + 1]]);
  off += 2;
  let mac_size = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
  off += 2;
  if off + mac_size + 6 > rdata_start + rdlen {
    return None;
  }
  let mac = msg[off..off + mac_size].to_vec();
  off += mac_size;
  let original_id = u16::from_be_bytes([msg[off], msg[off + 1]]);
  off += 2;
  let error = u16::from_be_bytes([msg[off], msg[off + 1]]);
  off += 2;
  let other_len = u16::from_be_bytes([msg[off], msg[off + 1]]) as usize;
  off += 2;
  if off + other_len != rdata_start + rdlen {
    return None;
  }
  let other = msg[off..off + other_len].to_vec();
  Some(ParsedReq {
    id,
    zone,
    updates,
    tsig: TsigInfo {
      owner,
      algorithm,
      time_signed,
      fudge,
      mac,
      original_id,
      error,
      other,
      rr_start,
    },
    header,
  })
}

fn hmac_algo(algorithm: &str) -> hmac::Algorithm {
  match algorithm.trim_end_matches('.') {
    "hmac-sha1" => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    "hmac-sha256" => hmac::HMAC_SHA256,
    "hmac-sha512" => hmac::HMAC_SHA512,
    other => panic!("unsupported algorithm {other}"),
  }
}

fn tsig_variables(
  owner: &str,
  algorithm: &str,
  time_signed: u64,
  fudge: u16,
  error: u16,
  other: &[u8],
) -> Vec<u8> {
  let mut out = Vec::new();
  encode_name(owner, &mut out);
  push_u16(&mut out, 255);
  push_u32(&mut out, 0);
  encode_name(algorithm, &mut out);
  out.extend_from_slice(&time_signed.to_be_bytes()[2..]);
  push_u16(&mut out, fudge);
  push_u16(&mut out, error);
  push_u16(&mut out, other.len() as u16);
  out.extend_from_slice(other);
  out
}

fn verify_request_tsig(
  msg: &[u8],
  parsed: &ParsedReq,
  expected_key: &str,
  expected_algo: &str,
  secret: &[u8],
) -> bool {
  let t = &parsed.tsig;
  if t.owner != expected_key
    || t.algorithm != expected_algo.trim_end_matches('.')
    || t.original_id != parsed.id
    || t.error != 0
    || !t.other.is_empty()
  {
    return false;
  }
  let now = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0);
  if now.abs_diff(t.time_signed) > t.fudge as u64 {
    return false;
  }
  let mut digest = Vec::new();
  let mut hdr = parsed.header;
  hdr[11] = 0; // ARCOUNT 减 1（仅 TSIG）
  digest.extend_from_slice(&hdr);
  digest.extend_from_slice(&msg[12..t.rr_start]);
  digest.extend_from_slice(&tsig_variables(
    &t.owner,
    &t.algorithm,
    t.time_signed,
    t.fudge,
    t.error,
    &t.other,
  ));
  // 请求签名不含请求 MAC；直接 HMAC。
  let key = hmac::Key::new(hmac_algo(&t.algorithm), secret);
  hmac::verify(&key, &digest, &t.mac).is_ok()
}

fn build_signed_response(
  req: &ParsedReq,
  key_name: &str,
  algo_name: &str,
  secret: &[u8],
  rcode: u16,
) -> Vec<u8> {
  let now = SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0);
  let mut header = [0u8; 12];
  header[0..2].copy_from_slice(&req.id.to_be_bytes());
  let flags: u16 = 0x8000 | 0x2800 | (rcode & 0x0f);
  header[2..4].copy_from_slice(&flags.to_be_bytes());
  // QD=AN=NS=0, ARCOUNT=0 used for digest then 1 final
  let mut digest = Vec::new();
  digest.extend_from_slice(&header);
  digest.extend_from_slice(&tsig_variables(key_name, algo_name, now, 300, 0, &[]));
  push_u16(&mut digest, req.tsig.mac.len() as u16);
  digest.extend_from_slice(&req.tsig.mac);
  let key = hmac::Key::new(hmac_algo(algo_name), secret);
  let mac = hmac::sign(&key, &digest).as_ref().to_vec();

  let mut out = Vec::new();
  header[10..12].copy_from_slice(&1u16.to_be_bytes());
  out.extend_from_slice(&header);
  encode_name(key_name, &mut out);
  push_u16(&mut out, 250);
  push_u16(&mut out, 255);
  push_u32(&mut out, 0);
  let mut rdata = Vec::new();
  encode_name(algo_name, &mut rdata);
  rdata.extend_from_slice(&now.to_be_bytes()[2..]);
  push_u16(&mut rdata, 300);
  push_u16(&mut rdata, mac.len() as u16);
  rdata.extend_from_slice(&mac);
  push_u16(&mut rdata, req.id);
  push_u16(&mut rdata, 0);
  push_u16(&mut rdata, 0);
  push_u16(&mut out, rdata.len() as u16);
  out.extend_from_slice(&rdata);
  out
}

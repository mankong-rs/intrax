//! v0.13：ACME DNS-01 `rfc2136` provider（RFC 2136 UDP UPDATE + RFC 8945 TSIG）。
//!
//! 仅支持 UDP；收到 TC（截断）视为错误（不做 TCP fallback）。TSIG 支持 hmac-sha1 /
//! hmac-sha256（默认）/ hmac-sha512，密钥仅来自环境变量（base64）。

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use intrax_core::config::Rfc2136TsigAlgorithm;
use ring::hmac;
use tokio::net::UdpSocket;

use crate::dns_provider::{DnsProvider, DnsRecord};

const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const TYPE_TSIG: u16 = 250;
const CLASS_IN: u16 = 1;
const CLASS_NONE: u16 = 254;
const CLASS_ANY: u16 = 255;
const FUDGE_SECS: u16 = 300;
const MAX_RETRIES: u32 = 3;

static NEXT_ID: AtomicU16 = AtomicU16::new(0x4a21);

fn next_id() -> u16 {
  // 使用系统随机 ID 避免并发请求/故障注入响应被错误匹配；随机源失败时退化到递增计数。
  let rng = ring::rand::SystemRandom::new();
  let mut buf = [0u8; 2];
  if ring::rand::SecureRandom::fill(&rng, &mut buf).is_ok() {
    let id = u16::from_be_bytes(buf);
    if id != 0 {
      return id;
    }
  }
  let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
  if id == 0 { 1 } else { id }
}

fn now_unix() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn hmac_algorithm(algo: Rfc2136TsigAlgorithm) -> hmac::Algorithm {
  match algo {
    Rfc2136TsigAlgorithm::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
    Rfc2136TsigAlgorithm::HmacSha256 => hmac::HMAC_SHA256,
    Rfc2136TsigAlgorithm::HmacSha512 => hmac::HMAC_SHA512,
  }
}

fn mac(secret: &[u8], algo: Rfc2136TsigAlgorithm, data: &[u8]) -> Vec<u8> {
  let key = hmac::Key::new(hmac_algorithm(algo), secret);
  hmac::sign(&key, data).as_ref().to_vec()
}

/// DNS 名编码为 canonical wire（小写、无压缩、末尾 root label 0）。
fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
  let trimmed = name.trim();
  if trimmed.is_empty() || trimmed == "." {
    return Err("empty dns name".into());
  }
  let body = trimmed.trim_end_matches('.');
  if body.is_empty() {
    return Err("empty dns name".into());
  }
  for label in body.split('.') {
    if label.is_empty() {
      return Err(format!("invalid dns name {name:?}: empty label"));
    }
    if label.len() > 63 {
      return Err(format!("invalid dns name {name:?}: label too long"));
    }
    out.push(label.len() as u8);
    out.extend(label.as_bytes().iter().map(|b| b.to_ascii_lowercase()));
  }
  out.push(0);
  if out.len() > 255 {
    return Err(format!("dns name {name:?} too long"));
  }
  Ok(())
}

/// 解析 DNS wire 名（支持压缩指针），返回小写不带结尾点的文本。
fn parse_name(msg: &[u8], off: &mut usize) -> Result<String, String> {
  fn inner(
    msg: &[u8],
    off: &mut usize,
    depth: usize,
    jumped: &mut bool,
  ) -> Result<Vec<String>, String> {
    if depth > 16 {
      return Err("dns name compression loop".into());
    }
    let mut labels = Vec::new();
    loop {
      if *off >= msg.len() {
        return Err("truncated dns name".into());
      }
      let len = msg[*off];
      if len == 0 {
        *off += 1;
        break;
      }
      if len & 0xc0 == 0xc0 {
        if *off + 1 >= msg.len() {
          return Err("truncated dns pointer".into());
        }
        let ptr = (((len & 0x3f) as usize) << 8) | msg[*off + 1] as usize;
        if !*jumped {
          *off += 2;
          *jumped = true;
        }
        if ptr >= msg.len() {
          return Err("dns pointer out of range".into());
        }
        let mut p = ptr;
        let tail = inner(msg, &mut p, depth + 1, &mut true)?;
        labels.extend(tail);
        break;
      }
      if len & 0xc0 != 0 {
        return Err("invalid dns label length".into());
      }
      let len = len as usize;
      *off += 1;
      if *off + len > msg.len() {
        return Err("truncated dns label".into());
      }
      let text = std::str::from_utf8(&msg[*off..*off + len])
        .map_err(|_| "non-utf8 dns label".to_string())?
        .to_ascii_lowercase();
      labels.push(text);
      *off += len;
    }
    Ok(labels)
  }
  let mut jumped = false;
  let labels = inner(msg, off, 0, &mut jumped)?;
  if labels.is_empty() {
    return Ok(".".into());
  }
  let name = labels.join(".");
  if name.len() > 253 {
    return Err("dns name too long".into());
  }
  Ok(name)
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
  out.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
  out.extend_from_slice(&v.to_be_bytes());
}

fn push_u48(out: &mut Vec<u8>, v: u64) {
  out.extend_from_slice(&v.to_be_bytes()[2..]);
}

fn write_header(out: &mut [u8], id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) {
  out[0..2].copy_from_slice(&id.to_be_bytes());
  out[2..4].copy_from_slice(&flags.to_be_bytes());
  out[4..6].copy_from_slice(&qd.to_be_bytes());
  out[6..8].copy_from_slice(&an.to_be_bytes());
  out[8..10].copy_from_slice(&ns.to_be_bytes());
  out[10..12].copy_from_slice(&ar.to_be_bytes());
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum UpdateOp<'a> {
  Add {
    name: &'a str,
    value: &'a [u8],
    ttl: u32,
  },
  Delete {
    name: &'a str,
    value: &'a [u8],
  },
}

fn txt_rdata(value: &[u8]) -> Result<Vec<u8>, String> {
  if value.is_empty() || value.len() > 255 {
    return Err("TXT value must be 1..=255 bytes".into());
  }
  let mut rdata = Vec::with_capacity(1 + value.len());
  rdata.push(value.len() as u8);
  rdata.extend_from_slice(value);
  Ok(rdata)
}

fn push_rr(
  out: &mut Vec<u8>,
  name: &str,
  rtype: u16,
  class: u16,
  ttl: u32,
  rdata: &[u8],
) -> Result<(), String> {
  encode_name(name, out)?;
  push_u16(out, rtype);
  push_u16(out, class);
  push_u32(out, ttl);
  push_u16(out, rdata.len() as u16);
  out.extend_from_slice(rdata);
  Ok(())
}

/// RFC 8945 TSIG variables（不含 MAC 长度/MAC/Original ID）。
fn push_tsig_variables(
  out: &mut Vec<u8>,
  key_name: &str,
  algorithm: Rfc2136TsigAlgorithm,
  time_signed: u64,
  fudge: u16,
  error: u16,
  other: &[u8],
) -> Result<(), String> {
  encode_name(key_name, out)?;
  push_u16(out, CLASS_ANY);
  push_u32(out, 0);
  encode_name(algorithm.wire_name(), out)?;
  push_u48(out, time_signed);
  push_u16(out, fudge);
  push_u16(out, error);
  push_u16(out, other.len() as u16);
  out.extend_from_slice(other);
  Ok(())
}

struct BuiltRequest {
  wire: Vec<u8>,
  mac: Vec<u8>,
}

/// 构造带 TSIG 的 RFC 2136 UPDATE 请求（present: Delete exact + Add；cleanup: Delete exact）。
fn build_request(
  id: u16,
  zone: &str,
  ops: &[UpdateOp<'_>],
  key_name: &str,
  algorithm: Rfc2136TsigAlgorithm,
  secret: &[u8],
  time_signed: u64,
) -> Result<BuiltRequest, String> {
  let mut base = vec![0u8; 12];
  write_header(
    &mut base,
    id,
    0x2800, // QR=0, Opcode=UPDATE(5), Z=0, RCODE=0
    1,
    0,
    ops.len() as u16,
    0,
  );
  // Zone section（QDCOUNT=1）：name, TYPE=SOA, CLASS=IN。
  encode_name(zone, &mut base)?;
  push_u16(&mut base, TYPE_SOA);
  push_u16(&mut base, CLASS_IN);
  // Update section（NSCOUNT）。
  for op in ops {
    match op {
      UpdateOp::Add { name, value, ttl } => {
        let rdata = txt_rdata(value)?;
        push_rr(&mut base, name, TYPE_TXT, CLASS_IN, *ttl, &rdata)?;
      }
      UpdateOp::Delete { name, value } => {
        let rdata = txt_rdata(value)?;
        push_rr(&mut base, name, TYPE_TXT, CLASS_NONE, 0, &rdata)?;
      }
    }
  }
  let mut digest_input = base.clone();
  push_tsig_variables(
    &mut digest_input,
    key_name,
    algorithm,
    time_signed,
    FUDGE_SECS,
    0,
    &[],
  )?;
  let mac = mac(secret, algorithm, &digest_input);

  // 最终消息：ARCOUNT=1 + TSIG RR。
  write_header(&mut base, id, 0x2800, 1, 0, ops.len() as u16, 1);
  let mut rdata = Vec::new();
  encode_name(algorithm.wire_name(), &mut rdata)?;
  push_u48(&mut rdata, time_signed);
  push_u16(&mut rdata, FUDGE_SECS);
  push_u16(&mut rdata, mac.len() as u16);
  rdata.extend_from_slice(&mac);
  push_u16(&mut rdata, id);
  push_u16(&mut rdata, 0); // Error
  push_u16(&mut rdata, 0); // Other Len
  push_rr(&mut base, key_name, TYPE_TSIG, CLASS_ANY, 0, &rdata)?;
  let _ = id;
  Ok(BuiltRequest { wire: base, mac })
}

fn rcode_name(rcode: u16) -> &'static str {
  match rcode {
    0 => "NOERROR",
    1 => "FORMERR",
    2 => "SERVFAIL",
    3 => "NXDOMAIN",
    4 => "NOTIMP",
    5 => "REFUSED",
    6 => "YXDOMAIN",
    7 => "YXRRSET",
    8 => "NXRRSET",
    9 => "NOTAUTH",
    10 => "NOTZONE",
    16 => "BADSIG",
    17 => "BADKEY",
    18 => "BADTIME",
    _ => "RCODE",
  }
}

struct ParsedTsigResponse {
  start: usize,
  owner: String,
  time_signed: u64,
  fudge: u16,
  other: Vec<u8>,
  error: u16,
  mac: Vec<u8>,
}

/// 响应 TSIG 校验（RFC 8945：响应消息 + TSIG variables + 请求 MAC 长度/MAC）。
fn verify_response(
  resp: &[u8],
  expected_id: u16,
  request_mac: &[u8],
  expected_key_name: &str,
  algorithm: Rfc2136TsigAlgorithm,
  secret: &[u8],
  now: u64,
) -> Result<(), String> {
  if resp.len() < 12 {
    return Err("dns response too short".into());
  }
  let id = u16::from_be_bytes([resp[0], resp[1]]);
  let flags = u16::from_be_bytes([resp[2], resp[3]]);
  if id != expected_id {
    return Err(format!(
      "dns response id mismatch: got {id}, expected {expected_id}"
    ));
  }
  if flags & 0x8000 == 0 {
    return Err("dns response QR bit not set".into());
  }
  if (flags >> 11) & 0x0f != 5 {
    return Err("dns response opcode is not UPDATE".into());
  }
  if flags & 0x0200 != 0 {
    return Err("dns response truncated (TC); TCP fallback not supported".into());
  }
  let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
  let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
  let ns = u16::from_be_bytes([resp[8], resp[9]]) as usize;
  let ar = u16::from_be_bytes([resp[10], resp[11]]) as usize;
  let mut off = 12usize;
  for _ in 0..qd {
    let _ = parse_name(resp, &mut off)?;
    if off + 4 > resp.len() {
      return Err("truncated dns question".into());
    }
    off += 4;
  }
  let skip_rr = |off: &mut usize| -> Result<(), String> {
    let _ = parse_name(resp, off)?;
    if *off + 10 > resp.len() {
      return Err("truncated dns rr".into());
    }
    let rdlen = u16::from_be_bytes([resp[*off + 8], resp[*off + 9]]) as usize;
    *off += 10;
    if *off + rdlen > resp.len() {
      return Err("truncated dns rr rdata".into());
    }
    *off += rdlen;
    Ok(())
  };
  for _ in 0..(an + ns) {
    skip_rr(&mut off)?;
  }
  let mut tsig: Option<ParsedTsigResponse> = None;
  for idx in 0..ar {
    let start = off;
    let owner = parse_name(resp, &mut off)?;
    if off + 10 > resp.len() {
      return Err("truncated dns additional rr".into());
    }
    let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
    let class = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
    let ttl = u32::from_be_bytes([resp[off + 4], resp[off + 5], resp[off + 6], resp[off + 7]]);
    let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
    off += 10;
    let rdata_start = off;
    if off + rdlen > resp.len() {
      return Err("truncated dns additional rdata".into());
    }
    off += rdlen;
    if rtype == TYPE_TSIG {
      if idx + 1 != ar {
        return Err("DNS TSIG RR is not the last additional record".into());
      }
      if class != CLASS_ANY || ttl != 0 {
        return Err("DNS TSIG RR class/ttl invalid".into());
      }
      let mut p = rdata_start;
      let algo_name = parse_name(resp, &mut p)?;
      if p + 10 > rdata_start + rdlen {
        return Err("truncated TSIG rdata".into());
      }
      let mut time_signed = 0u64;
      for &b in &resp[p..p + 6] {
        time_signed = (time_signed << 8) | b as u64;
      }
      p += 6;
      let fudge = u16::from_be_bytes([resp[p], resp[p + 1]]);
      p += 2;
      let mac_size = u16::from_be_bytes([resp[p], resp[p + 1]]) as usize;
      p += 2;
      if p + mac_size + 6 > rdata_start + rdlen {
        return Err("truncated TSIG MAC/original id".into());
      }
      let response_mac = resp[p..p + mac_size].to_vec();
      p += mac_size;
      let original_id = u16::from_be_bytes([resp[p], resp[p + 1]]);
      p += 2;
      let tsig_error = u16::from_be_bytes([resp[p], resp[p + 1]]);
      p += 2;
      let other_len = u16::from_be_bytes([resp[p], resp[p + 1]]) as usize;
      p += 2;
      if p + other_len != rdata_start + rdlen {
        return Err("invalid TSIG other len".into());
      }
      let other = resp[p..p + other_len].to_vec();
      if original_id != expected_id {
        return Err("TSIG original id mismatch".into());
      }
      if tsig_error != 0 {
        return Err(format!("DNS TSIG error {}", rcode_name(tsig_error)));
      }
      if algo_name != algorithm.wire_name().trim_end_matches('.') {
        return Err(format!(
          "TSIG algorithm mismatch: got {algo_name}, expected {}",
          algorithm.as_str()
        ));
      }
      if owner != expected_key_name.trim_end_matches('.').to_ascii_lowercase() {
        return Err("TSIG key name mismatch".into());
      }
      tsig = Some(ParsedTsigResponse {
        start,
        owner,
        time_signed,
        fudge,
        other,
        error: tsig_error,
        mac: response_mac,
      });
    }
  }
  let Some(ParsedTsigResponse {
    start: tsig_start,
    owner,
    time_signed,
    fudge,
    other,
    error: tsig_error,
    mac: response_mac,
  }) = tsig
  else {
    return Err("dns response missing TSIG".into());
  };
  if off != resp.len() {
    return Err("trailing bytes after TSIG response".into());
  }
  if now.abs_diff(time_signed) > fudge as u64 {
    return Err("TSIG time signed outside fudge window".into());
  }
  let mut digest_input = Vec::with_capacity(resp.len() + 64);
  digest_input.extend_from_slice(&resp[..12]);
  write_header(
    &mut digest_input,
    id,
    flags,
    qd as u16,
    an as u16,
    ns as u16,
    (ar - 1) as u16,
  );
  digest_input.extend_from_slice(&resp[12..tsig_start]);
  push_tsig_variables(
    &mut digest_input,
    &owner,
    algorithm,
    time_signed,
    fudge,
    tsig_error,
    &other,
  )?;
  push_u16(&mut digest_input, request_mac.len() as u16);
  digest_input.extend_from_slice(request_mac);
  let key = hmac::Key::new(hmac_algorithm(algorithm), secret);
  if hmac::verify(&key, &digest_input, &response_mac).is_err() {
    return Err("DNS TSIG MAC verification failed".into());
  }
  let rcode = flags & 0x000f;
  if rcode != 0 {
    return Err(format!(
      "DNS UPDATE failed: RCODE {} ({rcode})",
      rcode_name(rcode)
    ));
  }
  Ok(())
}

fn parse_server(server: &str) -> Result<(String, u16), String> {
  if let Some(rest) = server.strip_prefix('[') {
    let end = rest
      .find(']')
      .ok_or_else(|| "invalid rfc2136.server ipv6".to_string())?;
    let host = rest[..end].to_string();
    let tail = &rest[end + 1..];
    let port = if tail.is_empty() {
      53
    } else {
      tail
        .strip_prefix(':')
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| "invalid rfc2136.server port".to_string())?
    };
    return Ok((host, port));
  }
  if let Some((h, p)) = server.rsplit_once(':') {
    if h.contains(':') {
      return Err("invalid rfc2136.server".into());
    }
    let port = p
      .parse::<u16>()
      .ok()
      .filter(|p| *p != 0)
      .ok_or_else(|| "invalid rfc2136.server port".to_string())?;
    return Ok((h.to_string(), port));
  }
  Ok((server.to_string(), 53))
}

async fn resolve_server(server: &str, timeout_secs: u64) -> Result<std::net::SocketAddr, String> {
  let (host, port) = parse_server(server)?;
  if let Ok(ip) = host.parse::<std::net::IpAddr>() {
    return Ok(std::net::SocketAddr::new(ip, port));
  }
  let resolve = tokio::net::lookup_host((host.as_str(), port));
  let resolved = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), resolve)
    .await
    .map_err(|_| format!("resolve rfc2136.server {server}: timed out"))?
    .map_err(|e| format!("resolve rfc2136.server {server}: {e}"))?;
  resolved
    .into_iter()
    .next()
    .ok_or_else(|| format!("resolve rfc2136.server {server}: no address"))
}

pub(crate) struct Rfc2136Provider {
  pub server: String,
  pub zone: String,
  pub key_name: String,
  pub algorithm: Rfc2136TsigAlgorithm,
  pub secret: Vec<u8>,
  pub ttl: u32,
  pub timeout_secs: u64,
}

fn name_in_zone(name: &str, zone: &str) -> bool {
  let name = name.trim_end_matches('.').to_ascii_lowercase();
  let zone = zone.trim_end_matches('.').to_ascii_lowercase();
  !zone.is_empty() && name.len() > zone.len() + 1 && name.ends_with(&format!(".{zone}"))
}

impl Rfc2136Provider {
  async fn apply(&self, ops: Vec<UpdateOp<'_>>) -> Result<(), String> {
    for op in &ops {
      let name = match op {
        UpdateOp::Add { name, .. } | UpdateOp::Delete { name, .. } => name,
      };
      if !name_in_zone(name, &self.zone) {
        return Err(format!(
          "rfc2136 record {name} is outside configured zone {}",
          self.zone
        ));
      }
    }
    let deadline = Instant::now() + Duration::from_secs(self.timeout_secs.max(1));
    let target = resolve_server(&self.server, self.timeout_secs).await?;
    let bind = if target.is_ipv4() {
      "0.0.0.0:0"
    } else {
      "[::]:0"
    };
    let mut attempt = 0u32;
    loop {
      let now = Instant::now();
      if now >= deadline {
        return Err(format!(
          "dns provider request timed out after {}s",
          self.timeout_secs
        ));
      }
      let id = next_id();
      let built = build_request(
        id,
        &self.zone,
        &ops,
        &self.key_name,
        self.algorithm,
        &self.secret,
        now_unix(),
      )?;
      let socket = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("dns udp bind failed: {e}"))?;
      socket
        .connect(target)
        .await
        .map_err(|e| format!("dns udp connect {target}: {e}"))?;
      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining.is_zero() {
        return Err(format!(
          "dns provider request timed out after {}s",
          self.timeout_secs
        ));
      }
      let per_try = remaining.min(Duration::from_secs(5));
      let recv = async {
        socket
          .send(&built.wire)
          .await
          .map_err(|e| format!("dns udp send: {e}"))?;
        let try_deadline = Instant::now() + per_try;
        let mut buf = vec![0u8; 65_535];
        loop {
          let left = try_deadline.saturating_duration_since(Instant::now());
          if left.is_zero() {
            return Err("timed out waiting for response".to_string());
          }
          let n = match tokio::time::timeout(left, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(format!("dns udp recv: {e}")),
            Err(_) => return Err("timed out waiting for response".to_string()),
          };
          if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == id {
            return Ok(buf[..n].to_vec());
          }
        }
      }
      .await;
      match recv {
        Ok(resp) => {
          verify_response(
            &resp,
            id,
            &built.mac,
            &self.key_name,
            self.algorithm,
            &self.secret,
            now_unix(),
          )?;
          return Ok(());
        }
        Err(e) => {
          attempt += 1;
          if attempt >= MAX_RETRIES {
            return Err(format!("dns provider request failed after retries: {e}"));
          }
          let backoff = Duration::from_millis(200u64 << (attempt - 1));
          let left = deadline.saturating_duration_since(Instant::now());
          if left.is_zero() {
            return Err(format!("dns provider request failed: {e}"));
          }
          tokio::time::sleep(backoff.min(left)).await;
        }
      }
    }
  }
}

#[async_trait::async_trait]
impl DnsProvider for Rfc2136Provider {
  fn name(&self) -> &'static str {
    "rfc2136"
  }

  async fn present(&self, rec: &DnsRecord) -> Result<(), String> {
    let value = rec.value.as_bytes();
    // 先精确删除同名同值旧 TXT（如存在），再添加新 TXT。
    let ops = [
      UpdateOp::Delete {
        name: &rec.record,
        value,
      },
      UpdateOp::Add {
        name: &rec.record,
        value,
        ttl: self.ttl,
      },
    ];
    self.apply(ops.to_vec()).await
  }

  async fn cleanup(&self, rec: &DnsRecord) -> Result<(), String> {
    let ops = [UpdateOp::Delete {
      name: &rec.record,
      value: rec.value.as_bytes(),
    }];
    self.apply(ops.to_vec()).await
  }
}

/// 解析 base64 TSIG 密钥（只返回错误文本，不包含密钥值）。
pub(crate) fn decode_tsig_secret(var: &str, value: &str) -> Result<Vec<u8>, String> {
  use base64::Engine as _;
  let trimmed = value.trim();
  if trimmed.is_empty() {
    return Err(format!(
      "acme dns_provider rfc2136 environment variable {var} is empty"
    ));
  }
  base64::engine::general_purpose::STANDARD
    .decode(trimmed)
    .map_err(|_| {
      format!("acme dns_provider rfc2136 environment variable {var} is not valid base64")
    })
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  type ParsedReq = (u16, Vec<(String, u16, u16, u32, Vec<u8>)>, Vec<u8>);
  type RecordMap = Arc<Mutex<BTreeMap<(String, Vec<u8>), u32>>>;

  fn base64_std(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
  }

  fn test_key() -> Vec<u8> {
    b"0123456789abcdef0123456789abcdef".to_vec()
  }

  /// 独立从请求 wire 解析 TSIG 与 UPDATE 记录并验证请求 MAC。
  fn parse_and_verify_request(
    req: &[u8],
    key_name: &str,
    algorithm: Rfc2136TsigAlgorithm,
    secret: &[u8],
  ) -> Result<ParsedReq, String> {
    if req.len() < 12 {
      return Err("short".into());
    }
    let id = u16::from_be_bytes([req[0], req[1]]);
    let flags = u16::from_be_bytes([req[2], req[3]]);
    assert_eq!(flags, 0x2800);
    let qd = u16::from_be_bytes([req[4], req[5]]) as usize;
    let an = u16::from_be_bytes([req[6], req[7]]) as usize;
    let ns = u16::from_be_bytes([req[8], req[9]]) as usize;
    let ar = u16::from_be_bytes([req[10], req[11]]) as usize;
    assert_eq!(an, 0);
    assert_eq!(ar, 1);
    let mut off = 12;
    for _ in 0..qd {
      let _ = parse_name(req, &mut off)?;
      off += 4;
    }
    let mut updates = Vec::new();
    for _ in 0..ns {
      let _name = parse_name(req, &mut off)?;
      let rtype = u16::from_be_bytes([req[off], req[off + 1]]);
      let class = u16::from_be_bytes([req[off + 2], req[off + 3]]);
      let ttl = u32::from_be_bytes([req[off + 4], req[off + 5], req[off + 6], req[off + 7]]);
      let rdlen = u16::from_be_bytes([req[off + 8], req[off + 9]]) as usize;
      off += 10;
      let rdata = req[off..off + rdlen].to_vec();
      off += rdlen;
      updates.push((_name, rtype, class, ttl, rdata));
    }
    let tsig_start = off;
    let owner = parse_name(req, &mut off)?;
    let rtype = u16::from_be_bytes([req[off], req[off + 1]]);
    let class = u16::from_be_bytes([req[off + 2], req[off + 3]]);
    let ttl = u32::from_be_bytes([req[off + 4], req[off + 5], req[off + 6], req[off + 7]]);
    let rdlen = u16::from_be_bytes([req[off + 8], req[off + 9]]) as usize;
    off += 10;
    let rdata_start = off;
    assert_eq!(rtype, TYPE_TSIG);
    assert_eq!(class, CLASS_ANY);
    assert_eq!(ttl, 0);
    let mut p = rdata_start;
    let algo_name = parse_name(req, &mut p)?;
    assert_eq!(algo_name, algorithm.wire_name().trim_end_matches('.'));
    let mut time_signed = 0u64;
    for &b in &req[p..p + 6] {
      time_signed = (time_signed << 8) | b as u64;
    }
    p += 6;
    let fudge = u16::from_be_bytes([req[p], req[p + 1]]);
    p += 2;
    let mac_size = u16::from_be_bytes([req[p], req[p + 1]]) as usize;
    p += 2;
    let req_mac = req[p..p + mac_size].to_vec();
    p += mac_size;
    let original_id = u16::from_be_bytes([req[p], req[p + 1]]);
    let error = u16::from_be_bytes([req[p + 2], req[p + 3]]);
    let other_len = u16::from_be_bytes([req[p + 4], req[p + 5]]) as usize;
    assert_eq!(original_id, id);
    assert_eq!(error, 0);
    assert_eq!(other_len, 0);
    assert_eq!(p + 6, rdata_start + rdlen);
    assert_eq!(off + rdlen, req.len());
    assert_eq!(owner, key_name.trim_end_matches('.').to_ascii_lowercase());
    let mut digest = Vec::new();
    digest.extend_from_slice(&req[..12]);
    digest[10..12].copy_from_slice(&(ar as u16 - 1).to_be_bytes());
    digest.extend_from_slice(&req[12..tsig_start]);
    push_tsig_variables(
      &mut digest,
      &owner,
      algorithm,
      time_signed,
      fudge,
      error,
      &[],
    )?;
    let expected = mac(secret, algorithm, &digest);
    assert_eq!(expected, req_mac, "request TSIG mismatch");
    Ok((id, updates, req_mac))
  }

  /// 独立构造带 TSIG 的响应（用于 mock DNS server）。
  fn build_response(
    req: &[u8],
    key_name: &str,
    algorithm: Rfc2136TsigAlgorithm,
    secret: &[u8],
    req_mac: &[u8],
    rcode: u16,
    time_signed: u64,
  ) -> Vec<u8> {
    let id = u16::from_be_bytes([req[0], req[1]]);
    let mut resp = vec![0u8; 12];
    write_header(&mut resp, id, 0x8000 | 0x2800 | (rcode & 0xf), 0, 0, 0, 0);
    let mut digest = resp.clone();
    push_tsig_variables(
      &mut digest,
      key_name,
      algorithm,
      time_signed,
      FUDGE_SECS,
      0,
      &[],
    )
    .unwrap();
    push_u16(&mut digest, req_mac.len() as u16);
    digest.extend_from_slice(req_mac);
    let resp_mac = mac(secret, algorithm, &digest);
    write_header(&mut resp, id, 0x8000 | 0x2800 | (rcode & 0xf), 0, 0, 0, 1);
    let mut rdata = Vec::new();
    encode_name(algorithm.wire_name(), &mut rdata).unwrap();
    push_u48(&mut rdata, time_signed);
    push_u16(&mut rdata, FUDGE_SECS);
    push_u16(&mut rdata, resp_mac.len() as u16);
    rdata.extend_from_slice(&resp_mac);
    push_u16(&mut rdata, id);
    push_u16(&mut rdata, 0);
    push_u16(&mut rdata, 0);
    push_rr(&mut resp, key_name, TYPE_TSIG, CLASS_ANY, 0, &rdata).unwrap();
    resp
  }

  async fn spawn_mock_server(
    _zone: &str,
    key_name: &str,
    algorithm: Rfc2136TsigAlgorithm,
    secret: &[u8],
    behavior: impl Fn(u32) -> Option<u16> + Send + 'static,
  ) -> (std::net::SocketAddr, RecordMap, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let key_name = key_name.to_string();
    let secret = secret.to_vec();
    let records: RecordMap = Arc::new(Mutex::new(BTreeMap::new()));
    let records_c = records.clone();
    let task = tokio::spawn(async move {
      let mut buf = vec![0u8; 65535];
      let mut calls = 0u32;
      loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
          break;
        };
        let req = &buf[..n];
        let Ok((_id, updates, req_mac)) =
          parse_and_verify_request(req, &key_name, algorithm, &secret)
        else {
          continue;
        };
        calls += 1;
        let rcode = behavior(calls).unwrap_or(0);
        if rcode == 0 {
          let mut map = records_c.lock().unwrap();
          for (name, rtype, class, ttl, rdata) in &updates {
            assert_eq!(*rtype, TYPE_TXT);
            let txt = rdata[1..].to_vec();
            if *class == CLASS_NONE {
              map.remove(&(name.clone(), txt));
            } else if *class == CLASS_IN {
              map.insert((name.clone(), txt), *ttl);
            }
          }
        }
        let resp = build_response(
          req,
          &key_name,
          algorithm,
          &secret,
          &req_mac,
          rcode,
          now_unix(),
        );
        let _ = sock.send_to(&resp, peer).await;
      }
    });
    (addr, records, task)
  }

  #[test]
  fn golden_tsig_vectors_for_all_algorithms() {
    // 固定报文/密钥/时间戳，向量由独立 Python hmac 实现按 RFC 8945 计算。
    let key = test_key();
    let now = 1_700_000_000u64;
    for (algo, expected_mac) in [
      (
        Rfc2136TsigAlgorithm::HmacSha1,
        "0d5d5b30d5029c0439455954e51cb30f7509ef06",
      ),
      (
        Rfc2136TsigAlgorithm::HmacSha256,
        "b7db6a65e30484592716c495602668bb1476ee494e1ab17788e6939e99ab7416",
      ),
      (
        Rfc2136TsigAlgorithm::HmacSha512,
        "1b3e923b27e24a280f93ab0a613e59bea84f564ba955605fb0ea7609e0fc9317b00ea33538680e1c7d5dbc69f0d94531dcf028f8ee55ccf2b9e9135279adbf65",
      ),
    ] {
      let built = build_request(
        0x1234,
        "example.com",
        &[UpdateOp::Add {
          name: "_acme-challenge.app.example.com",
          value: b"txt-value",
          ttl: 60,
        }],
        "acme-key",
        algo,
        &key,
        now,
      )
      .unwrap();
      assert_eq!(hex(&built.mac), expected_mac, "algorithm {}", algo.as_str());
      let (_, _, parsed_mac) =
        parse_and_verify_request(&built.wire, "acme-key", algo, &key).unwrap();
      assert_eq!(hex(&parsed_mac), expected_mac);
      assert!(validate_response_for_golden_test(&built, algo, &key, now,));
    }
  }

  fn validate_response_for_golden_test(
    built: &BuiltRequest,
    algo: Rfc2136TsigAlgorithm,
    key: &[u8],
    now: u64,
  ) -> bool {
    let resp = build_response(&built.wire, "acme-key", algo, key, &built.mac, 0, now);
    verify_response(
      &resp,
      u16::from_be_bytes([built.wire[0], built.wire[1]]),
      &built.mac,
      "acme-key",
      algo,
      key,
      now,
    )
    .is_ok()
  }

  fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
      s.push_str(&format!("{b:02x}"));
    }
    s
  }

  #[tokio::test]
  async fn present_then_cleanup_updates_records_and_verifies_tsig() {
    let key = test_key();
    let (addr, records, task) = spawn_mock_server(
      "example.com",
      "acme-key",
      Rfc2136TsigAlgorithm::HmacSha256,
      &key,
      |_| None,
    )
    .await;
    let provider = Rfc2136Provider {
      server: addr.to_string(),
      zone: "example.com".into(),
      key_name: "acme-key".into(),
      algorithm: Rfc2136TsigAlgorithm::HmacSha256,
      secret: key,
      ttl: 60,
      timeout_secs: 5,
    };
    let rec = DnsRecord {
      record: "_acme-challenge.app.example.com".into(),
      value: "txt-value-123".into(),
      identifier: "app.example.com".into(),
      token: "tok".into(),
    };
    provider.present(&rec).await.unwrap();
    {
      let map = records.lock().unwrap();
      assert_eq!(
        map.get(&(rec.record.clone(), rec.value.as_bytes().to_vec())),
        Some(&60)
      );
    }
    provider.cleanup(&rec).await.unwrap();
    assert!(records.lock().unwrap().is_empty());
    task.abort();
  }

  #[tokio::test]
  async fn rcode_error_and_bad_tsig_are_reported_without_hanging() {
    let key = test_key();
    let (addr, _records, task) = spawn_mock_server(
      "example.com",
      "acme-key",
      Rfc2136TsigAlgorithm::HmacSha1,
      &key,
      |_| Some(5), // REFUSED
    )
    .await;
    let provider = Rfc2136Provider {
      server: addr.to_string(),
      zone: "example.com".into(),
      key_name: "acme-key".into(),
      algorithm: Rfc2136TsigAlgorithm::HmacSha1,
      secret: key.clone(),
      ttl: 60,
      timeout_secs: 3,
    };
    let rec = DnsRecord {
      record: "_acme-challenge.app.example.com".into(),
      value: "v".into(),
      identifier: "app.example.com".into(),
      token: "tok".into(),
    };
    let err = provider.present(&rec).await.unwrap_err();
    assert!(err.contains("REFUSED"), "err={err}");
    task.abort();

    // 服务器正确验签请求，但用错误密钥签名响应 -> 客户端 TSIG 校验失败。
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr2 = sock.local_addr().unwrap();
    let key_c = key.clone();
    let task2 = tokio::spawn(async move {
      let mut buf = vec![0u8; 65535];
      loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
          break;
        };
        let Ok((_id, _updates, req_mac)) = parse_and_verify_request(
          &buf[..n],
          "acme-key",
          Rfc2136TsigAlgorithm::HmacSha512,
          &key_c,
        ) else {
          continue;
        };
        let resp = build_response(
          &buf[..n],
          "acme-key",
          Rfc2136TsigAlgorithm::HmacSha512,
          b"wrong-secret",
          &req_mac,
          0,
          now_unix(),
        );
        let _ = sock.send_to(&resp, peer).await;
      }
    });
    let provider2 = Rfc2136Provider {
      server: addr2.to_string(),
      zone: "example.com".into(),
      key_name: "acme-key".into(),
      algorithm: Rfc2136TsigAlgorithm::HmacSha512,
      secret: key,
      ttl: 60,
      timeout_secs: 3,
    };
    let err = provider2.present(&rec).await.unwrap_err();
    assert!(err.contains("TSIG"), "err={err}");
    task2.abort();
  }

  #[tokio::test]
  async fn timeout_and_missing_tsig_errors() {
    let key = test_key();
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
      let mut buf = [0u8; 1024];
      loop {
        let Ok((_n, peer)) = sock.recv_from(&mut buf).await else {
          break;
        };
        // 无 TSIG 的最小响应（只回显 ID 与 flags）。
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let mut resp = vec![0u8; 12];
        write_header(&mut resp, id, 0x8000 | 0x2800, 0, 0, 0, 0);
        let _ = sock.send_to(&resp, peer).await;
      }
    });
    let provider = Rfc2136Provider {
      server: addr.to_string(),
      zone: "example.com".into(),
      key_name: "acme-key".into(),
      algorithm: Rfc2136TsigAlgorithm::HmacSha256,
      secret: key,
      ttl: 60,
      timeout_secs: 2,
    };
    let rec = DnsRecord {
      record: "_acme-challenge.app.example.com".into(),
      value: "v".into(),
      identifier: "app.example.com".into(),
      token: "tok".into(),
    };
    let err = provider.present(&rec).await.unwrap_err();
    assert!(err.contains("missing TSIG"), "err={err}");
    task.abort();
  }

  #[test]
  fn decode_secret_validation() {
    assert_eq!(
      decode_tsig_secret("VAR", &base64_std(b"abc")).unwrap(),
      b"abc"
    );
    assert!(decode_tsig_secret("VAR", "").unwrap_err().contains("VAR"));
    assert!(
      decode_tsig_secret("VAR", "!!!")
        .unwrap_err()
        .contains("VAR")
    );
  }
  #[ignore]
  #[tokio::test]
  async fn live_rfc2136_acceptance() {
    // 真实 RFC 2136 DNS 服务器验收（本次未执行）：需显式设置以下环境变量。
    let server = std::env::var("INTRAX_TEST_RFC2136_SERVER").expect("INTRAX_TEST_RFC2136_SERVER");
    let zone = std::env::var("INTRAX_TEST_RFC2136_ZONE").expect("INTRAX_TEST_RFC2136_ZONE");
    let key_name =
      std::env::var("INTRAX_TEST_RFC2136_KEY_NAME").expect("INTRAX_TEST_RFC2136_KEY_NAME");
    let secret_env = std::env::var("INTRAX_TEST_RFC2136_SECRET_ENV")
      .unwrap_or_else(|_| "INTRAX_TEST_RFC2136_SECRET".to_string());
    let secret_b64 = std::env::var(&secret_env).expect("secret env");
    let secret = decode_tsig_secret(&secret_env, &secret_b64).unwrap();
    let provider = Rfc2136Provider {
      server,
      zone,
      key_name,
      algorithm: Rfc2136TsigAlgorithm::HmacSha256,
      secret,
      ttl: 60,
      timeout_secs: 10,
    };
    let rec = DnsRecord {
      record: format!(
        "_acme-challenge.{}",
        std::env::var("INTRAX_TEST_RFC2136_DOMAIN")
          .unwrap_or_else(|_| "intrax-test.example".into())
      ),
      value: "intrax-live-test".into(),
      identifier: "intrax-test.example".into(),
      token: "live".into(),
    };
    provider.present(&rec).await.unwrap();
    provider.cleanup(&rec).await.unwrap();
  }
  #[test]
  fn record_outside_zone_is_rejected_before_network() {
    let provider = Rfc2136Provider {
      server: "127.0.0.1:1".into(),
      zone: "example.com".into(),
      key_name: "acme-key".into(),
      algorithm: Rfc2136TsigAlgorithm::HmacSha256,
      secret: test_key(),
      ttl: 60,
      timeout_secs: 1,
    };
    let rec = DnsRecord {
      record: "_acme-challenge.other.org".into(),
      value: "v".into(),
      identifier: "other.org".into(),
      token: "t".into(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
      .build()
      .unwrap();
    let err = rt.block_on(provider.present(&rec)).unwrap_err();
    assert!(err.contains("outside configured zone"), "err={err}");
    assert!(name_in_zone(
      "_acme-challenge.app.example.com",
      "example.com"
    ));
    assert!(name_in_zone("_acme-challenge.example.com.", "Example.COM."));
    assert!(!name_in_zone(
      "_acme-challenge.badexample.com",
      "example.com"
    ));
    assert!(!name_in_zone("_acme-challenge.example.com", "other.com"));
  }

  #[test]
  fn truncated_response_is_reported_without_tcp_fallback() {
    let err = verify_response(
      &[0, 1, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0],
      1,
      &[],
      "acme-key",
      Rfc2136TsigAlgorithm::HmacSha256,
      &test_key(),
      100,
    )
    .unwrap_err();
    assert!(err.contains("truncated"), "err={err}");
  }
}

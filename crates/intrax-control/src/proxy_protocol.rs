//! v0.16：HAProxy PROXY protocol v2 读取（仅 TCP 隧道、由可信代理发送）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt};

const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
const VERSION_2: u8 = 0x2;
const CMD_LOCAL: u8 = 0x0;
const CMD_PROXY: u8 = 0x1;
const AF_INET_STREAM: u8 = 0x11;
const AF_INET6_STREAM: u8 = 0x21;
const MAX_ADDR_LEN: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum ProxyProtocolError {
  Io,
  Invalid(&'static str),
}

/// 从连接读取一个 PROXY protocol v2 头并返回真实客户端 IP。
///
/// - `PROXY` 命令：支持 TCP over IPv4 / IPv6，忽略尾部 TLV；返回源地址。
/// - `LOCAL` 命令：消耗声明长度并返回直连对端 `fallback_peer`。
/// - 其他版本/命令/地址族、非法长度或 IO 错误返回 err，由调用方断开连接。
pub async fn read_proxy_v2<R: AsyncRead + Unpin>(
  reader: &mut R,
  fallback_peer: IpAddr,
) -> Result<IpAddr, ProxyProtocolError> {
  let mut header = [0u8; 16];
  reader
    .read_exact(&mut header)
    .await
    .map_err(|_| ProxyProtocolError::Io)?;
  if header[..12] != SIGNATURE {
    return Err(ProxyProtocolError::Invalid("signature"));
  }
  if header[12] >> 4 != VERSION_2 {
    return Err(ProxyProtocolError::Invalid("version"));
  }
  let command = header[12] & 0x0f;
  let family_protocol = header[13];
  let len = u16::from_be_bytes([header[14], header[15]]) as usize;
  if len > MAX_ADDR_LEN {
    return Err(ProxyProtocolError::Invalid("length"));
  }
  match command {
    CMD_LOCAL => {
      let mut payload = vec![0u8; len];
      reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| ProxyProtocolError::Io)?;
      Ok(fallback_peer)
    }
    CMD_PROXY => {
      let address_len = match family_protocol {
        AF_INET_STREAM => 12,
        AF_INET6_STREAM => 36,
        _ => return Err(ProxyProtocolError::Invalid("family")),
      };
      if len < address_len {
        return Err(ProxyProtocolError::Invalid("length"));
      }
      let mut payload = vec![0u8; len];
      reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| ProxyProtocolError::Io)?;
      match family_protocol {
        AF_INET_STREAM => Ok(IpAddr::V4(Ipv4Addr::new(
          payload[0], payload[1], payload[2], payload[3],
        ))),
        AF_INET6_STREAM => {
          let mut octets = [0u8; 16];
          octets.copy_from_slice(&payload[..16]);
          Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(ProxyProtocolError::Invalid("family")),
      }
    }
    _ => Err(ProxyProtocolError::Invalid("command")),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn ipv4_header(src: [u8; 4], dst: [u8; 4], tlv: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SIGNATURE);
    out.push(0x21); // version 2 + PROXY
    out.push(AF_INET_STREAM);
    out.extend_from_slice(&((12 + tlv.len()) as u16).to_be_bytes());
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&12345u16.to_be_bytes());
    out.extend_from_slice(&443u16.to_be_bytes());
    out.extend_from_slice(tlv);
    out
  }

  #[tokio::test]
  async fn parses_ipv4_ipv6_local_and_tlv() {
    let fallback: IpAddr = "127.0.0.1".parse().unwrap();
    let bytes = ipv4_header(
      [203, 0, 113, 9],
      [10, 0, 0, 1],
      &[0x01, 0x00, 0x02, 0xaa, 0xbb],
    );
    let mut r: &[u8] = &bytes;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Ok("203.0.113.9".parse().unwrap())
    );

    let mut v6 = Vec::new();
    v6.extend_from_slice(&SIGNATURE);
    v6.push(0x21);
    v6.push(AF_INET6_STREAM);
    v6.extend_from_slice(&36u16.to_be_bytes());
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
    v6.extend_from_slice(&src.octets());
    v6.extend_from_slice(&dst.octets());
    v6.extend_from_slice(&12345u16.to_be_bytes());
    v6.extend_from_slice(&443u16.to_be_bytes());
    let mut r: &[u8] = &v6;
    assert_eq!(read_proxy_v2(&mut r, fallback).await, Ok(IpAddr::V6(src)));

    let mut local = Vec::new();
    local.extend_from_slice(&SIGNATURE);
    local.push(0x20); // version 2 + LOCAL
    local.push(0x00);
    local.extend_from_slice(&2u16.to_be_bytes());
    local.extend_from_slice(&[0xaa, 0xbb]);
    let mut r: &[u8] = &local;
    assert_eq!(read_proxy_v2(&mut r, fallback).await, Ok(fallback));
  }

  #[tokio::test]
  async fn rejects_invalid_headers_and_truncation() {
    let fallback: IpAddr = "127.0.0.1".parse().unwrap();

    let mut bad_sig = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    bad_sig[0] = b'X';
    let mut r: &[u8] = &bad_sig;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("signature"))
    );

    let mut bad_ver = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    bad_ver[12] = 0x11;
    let mut r: &[u8] = &bad_ver;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("version"))
    );

    let mut bad_family = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    bad_family[13] = 0x31; // AF_UNIX
    let mut r: &[u8] = &bad_family;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("family"))
    );

    let mut bad_cmd = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    bad_cmd[12] = 0x22;
    let mut r: &[u8] = &bad_cmd;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("command"))
    );

    let mut too_long = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    too_long[14] = 0xff;
    too_long[15] = 0xff;
    let mut r: &[u8] = &too_long;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("length"))
    );

    let mut too_short = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    too_short[14] = 0;
    too_short[15] = 11;
    let mut r: &[u8] = &too_short;
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Invalid("length"))
    );

    let truncated = ipv4_header([203, 0, 113, 9], [10, 0, 0, 1], &[]);
    let mut r: &[u8] = &truncated[..20];
    assert_eq!(
      read_proxy_v2(&mut r, fallback).await,
      Err(ProxyProtocolError::Io)
    );
  }
}

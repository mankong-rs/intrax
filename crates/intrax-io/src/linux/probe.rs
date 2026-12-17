//! Linux kTLS / splice 启动能力探针。

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::cert::{client_data_tls_config, generate_test_certs, server_data_tls_config};
use crate::error::IoError;
use crate::linux::handshake::{client_handshake, server_handshake};
use crate::linux::splice_relay::{SpliceMeters, relay_splice};
use crate::linux::stream::KtlsTcpStream;

#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxProbe {
  pub ktls: bool,
  pub splice: bool,
}

fn timeout() -> IoError {
  IoError::Io(std::io::Error::new(
    std::io::ErrorKind::TimedOut,
    "linux probe timeout",
  ))
}

async fn probe_pair() -> Result<(KtlsTcpStream, KtlsTcpStream), IoError> {
  let certs = generate_test_certs();
  let server_cfg = server_data_tls_config(&certs)?;
  let client_cfg = client_data_tls_config(&certs)?;
  let listener = TcpListener::bind("127.0.0.1:0").await?;
  let addr = listener.local_addr()?;
  let server_fut = async {
    let (tcp, _) = listener.accept().await?;
    let handoff = server_handshake(tcp, server_cfg).await?;
    KtlsTcpStream::from_server(handoff)
  };
  let client_fut = async {
    let tcp = TcpStream::connect(addr).await?;
    let handoff = client_handshake(tcp, client_cfg).await?;
    KtlsTcpStream::from_client(handoff)
  };
  let (server, client) = tokio::time::timeout(Duration::from_secs(1), async {
    tokio::try_join!(server_fut, client_fut)
  })
  .await
  .map_err(|_| timeout())??;
  Ok((server, client))
}

/// 返回 (basic_ok, rekey_supported)；basic_ok 为 false 时直接返回错误。
async fn probe_ktls() -> Result<bool, IoError> {
  let (server, client) = probe_pair().await?;
  let data = vec![0x5au8; 1024];
  let expected = data.clone();
  let read_fut = async move {
    let mut got = vec![0u8; expected.len()];
    let mut off = 0usize;
    while off < got.len() {
      let n = client.read(&mut got[off..]).await?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      off += n;
    }
    if got != expected {
      return Err(IoError::Tls("probe payload mismatch".into()));
    }
    Ok(())
  };
  tokio::time::timeout(Duration::from_secs(1), async {
    tokio::try_join!(server.write_all(&data), read_fut).map(|_| ())
  })
  .await
  .map_err(|_| timeout())??;
  Ok(server.probe_key_update_support())
}

async fn probe_splice() -> Result<(), IoError> {
  let (server, client) = probe_pair().await?;
  let ext_listener = TcpListener::bind("127.0.0.1:0").await?;
  let ext_addr = ext_listener.local_addr()?;
  let (peer_res, accept_res) = tokio::join!(TcpStream::connect(ext_addr), ext_listener.accept());
  let mut ext_peer = peer_res?;
  let (ext_local, _) = accept_res?;

  let ext_fut = async move {
    ext_peer.write_all(b"abc").await?;
    ext_peer.shutdown().await?;
    let mut got = [0u8; 3];
    ext_peer.read_exact(&mut got).await?;
    if &got != b"xyz" {
      return Err(IoError::Tls("probe ext reply mismatch".into()));
    }
    Ok::<(), IoError>(())
  };
  let tunnel_fut = async move {
    let mut got = [0u8; 3];
    let mut off = 0usize;
    while off < got.len() {
      let n = client.read(&mut got[off..]).await?;
      if n == 0 {
        return Err(IoError::Closed);
      }
      off += n;
    }
    if &got != b"abc" {
      return Err(IoError::Tls("probe tunnel payload mismatch".into()));
    }
    client.write_all(b"xyz").await?;
    client.shutdown().await?;
    Ok::<(), IoError>(())
  };
  let relay_fut = relay_splice(
    &server,
    ext_local,
    Vec::new(),
    SpliceMeters {
      tunnel_to_socket: vec![Arc::new(AtomicU64::new(0))],
      socket_to_tunnel: vec![Arc::new(AtomicU64::new(0))],
      egress_handles: Vec::new(),
    },
  );
  tokio::time::timeout(Duration::from_secs(1), async {
    tokio::try_join!(relay_fut, ext_fut, tunnel_fut).map(|_| ())
  })
  .await
  .map_err(|_| timeout())?
}

/// 结构化探针结果：区分基础 kTLS、在线换钥与 splice，供启动门禁与面板展示共同使用。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxProbeReport {
  /// 基础 kTLS 握手/密钥移交/回环传输是否可用。
  pub basic_ktls: bool,
  /// 内核是否支持对已安装连接更新 TX/RX 流量密钥（KeyUpdate）。
  pub online_rekey: bool,
  /// 双向 splice 是否可用（仅在 basic_ktls 可用时探测）。
  pub splice: bool,
}

impl LinuxProbeReport {
  /// 基础能力（包含基础可用但旧内核不支持在线换钥的情况）。
  pub fn basic_probe(&self) -> LinuxProbe {
    LinuxProbe {
      ktls: self.basic_ktls,
      splice: self.splice,
    }
  }

  /// 启动快路径门禁：kTLS 需基础与在线换钥都可用；splice 需 kTLS 已启用。
  pub fn startup_probe(&self) -> LinuxProbe {
    let ktls = self.basic_ktls && self.online_rekey;
    LinuxProbe {
      ktls,
      splice: ktls && self.splice,
    }
  }
}

/// 完整探测一次，返回结构化能力报告。
pub async fn probe_report() -> LinuxProbeReport {
  let rekey = match probe_ktls().await {
    Ok(rekey) => rekey,
    Err(_) => return LinuxProbeReport::default(),
  };
  let splice = probe_splice().await.is_ok();
  LinuxProbeReport {
    basic_ktls: true,
    online_rekey: rekey,
    splice,
  }
}

/// 测试/基础能力探针：只验证 kTLS 握手/移交与双向 splice，不要求内核支持在线换钥。
pub async fn probe_basic() -> LinuxProbe {
  probe_report().await.basic_probe()
}

/// 启动探针：kTLS 需同时通过握手/移交与在线 TX/RX 换钥能力验证（旧内核重复
/// setsockopt 返回 EBUSY 时视为不支持，回退用户态 TLS），再验证双向 splice。
pub async fn probe() -> LinuxProbe {
  probe_report().await.startup_probe()
}

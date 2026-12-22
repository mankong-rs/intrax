use crate::capability::{Capabilities, TunnelType};
use crate::codec::FrameEnvelope;
use crate::error::IntraxError;
use crate::routing::FlowTransportHint;
use crate::tags::{
  DO_KEY, DO_STREAM_ID, DO_TUNNEL_TYPE, ERR_CODE, ERR_MSG, FC_STREAM_ID, HB_SEQ,
  HELLO_CAPABILITIES, HELLO_CLIENT_ID, HELLO_CLIENT_PLATFORM, HELLO_CLIENT_TRANSPORT,
  HELLO_CLIENT_VERSION, HELLO_TOKEN, HELLO_VERSION, HR_ERR_CODE, HR_ERR_MSG, HR_MUX_TOKEN,
  HR_NEGOTIATED_VERSION, HR_SERVER_PLATFORM, HR_SERVER_VERSION, HR_SESSION_ID, MTYPE_DATA_OPEN,
  MTYPE_ERROR, MTYPE_FLOW_CLOSED, MTYPE_HEARTBEAT, MTYPE_HELLO, MTYPE_HELLO_RESPONSE,
  MTYPE_OPEN_FLOW, MTYPE_OPEN_TUNNEL, MTYPE_PING, MTYPE_PONG, MTYPE_REMOTE_CONFIG,
  MTYPE_REMOTE_CONFIG_RESULT, MTYPE_TUNNEL_CLOSED, MTYPE_TUNNEL_OPENED, OF_KEY, OF_STREAM_ID,
  OF_TRANSPORT_HINT, OT_SPEC, PING_SEQ, PONG_SEQ, RC_ENTRY, RC_REVISION, RCE_SERVICE_ID, RCE_SPEC,
  RR_APPLIED, RR_REJECTED, RR_REVISION, RRE_REASON, RRE_SERVICE_ID, TC_KEY, TO_ERR_CODE,
  TO_ERR_MSG, TO_KEY,
};
use crate::tlv::{Tlv, decode_tlvs, encode_tlvs, find_tlv};
use crate::tunnel::{TunnelKey, TunnelSpec};
use crate::version::ProtocolVersion;
use crate::wire::{Reader, vec_str, vec_u8, vec_u64};

pub trait ToTlvs {
  fn to_tlvs(&self) -> Vec<Tlv>;
}

pub trait FromTlvs: Sized {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError {
  pub code: u16,
  pub message: String,
}

impl ToTlvs for OpError {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![
      Tlv::new(ERR_CODE, crate::wire::vec_u16(self.code)),
      Tlv::new(ERR_MSG, vec_str(&self.message)),
    ]
  }
}

impl FromTlvs for OpError {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let code = match find_tlv(tlvs, ERR_CODE)? {
      Some(t) => Reader::new(&t.value).read_u16()?,
      None => return Err(IntraxError::InvalidData("error missing code".into())),
    };
    let message = match find_tlv(tlvs, ERR_MSG)? {
      Some(t) => Reader::new(&t.value).read_str()?.to_string(),
      None => String::new(),
    };
    Ok(OpError { code, message })
  }
}

const MAX_META_VERSION: usize = 32;
const MAX_META_PLATFORM: usize = 64;

fn valid_version_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+')
}

fn valid_platform_char(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b'+')
}

fn optional_meta_str(
  tlvs: &[Tlv],
  tag: u16,
  max_len: usize,
  pred: fn(u8) -> bool,
) -> Result<Option<String>, IntraxError> {
  match find_tlv(tlvs, tag)? {
    Some(t) => {
      let mut r = Reader::new(&t.value);
      let Ok(s) = r.read_str() else {
        return Ok(None);
      };
      if r.remaining() != 0 || s.is_empty() || s.len() > max_len || !s.bytes().all(pred) {
        Ok(None)
      } else {
        Ok(Some(s.to_string()))
      }
    }
    None => Ok(None),
  }
}

fn push_meta_tlv(
  out: &mut Vec<Tlv>,
  tag: u16,
  value: &Option<String>,
  max_len: usize,
  pred: fn(u8) -> bool,
) {
  let Some(v) = value.as_deref() else { return };
  if v.is_empty() || v.len() > max_len || !v.bytes().all(pred) {
    return;
  }
  out.push(Tlv::new(tag, vec_str(v)));
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
  pub version: ProtocolVersion,
  pub token: String,
  pub capabilities: Capabilities,
  /// 可选稳定客户端身份（协议 v1.1）；`None` 表示遗留会话。
  pub client_id: Option<String>,
  /// 可选客户端版本（协议 v1.2）。
  pub client_version: Option<String>,
  /// 可选客户端平台 `<os>/<arch>`（协议 v1.2）。
  pub client_platform: Option<String>,
  /// 可选客户端传输方式 `tcp`/`quic`（协议 v1.2）。
  pub client_transport: Option<String>,
}

impl ToTlvs for Hello {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = vec![
      Tlv::new(HELLO_VERSION, vec_u8(self.version.to_byte())),
      Tlv::new(HELLO_TOKEN, vec_str(&self.token)),
      Tlv::new(HELLO_CAPABILITIES, self.capabilities.to_bytes()),
    ];
    if let Some(client_id) = &self.client_id {
      // 非 critical：旧服务端可忽略未知 tag 保持兼容。
      out.push(Tlv::new(HELLO_CLIENT_ID, vec_str(client_id)));
    }
    push_meta_tlv(
      &mut out,
      HELLO_CLIENT_VERSION,
      &self.client_version,
      MAX_META_VERSION,
      valid_version_char,
    );
    push_meta_tlv(
      &mut out,
      HELLO_CLIENT_PLATFORM,
      &self.client_platform,
      MAX_META_PLATFORM,
      valid_platform_char,
    );
    if let Some(transport) = self.client_transport.as_deref()
      && matches!(transport, "tcp" | "quic")
    {
      out.push(Tlv::new(HELLO_CLIENT_TRANSPORT, vec_str(transport)));
    }
    out
  }
}

impl FromTlvs for Hello {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let version = match find_tlv(tlvs, HELLO_VERSION)? {
      Some(t) => ProtocolVersion::from_byte(Reader::new(&t.value).read_u8()?),
      None => return Err(IntraxError::InvalidData("hello missing version".into())),
    };
    let token = match find_tlv(tlvs, HELLO_TOKEN)? {
      Some(t) => Reader::new(&t.value).read_str()?.to_string(),
      None => return Err(IntraxError::InvalidData("hello missing token".into())),
    };
    let capabilities = match find_tlv(tlvs, HELLO_CAPABILITIES)? {
      Some(t) => Capabilities::from_bytes(&t.value)?,
      None => Capabilities::default(),
    };
    let client_id = match find_tlv(tlvs, HELLO_CLIENT_ID)? {
      Some(t) => {
        let id = Reader::new(&t.value).read_str()?.to_string();
        crate::config::validate_client_id(&id)?;
        Some(id)
      }
      None => None,
    };
    let client_version = optional_meta_str(
      tlvs,
      HELLO_CLIENT_VERSION,
      MAX_META_VERSION,
      valid_version_char,
    )?;
    let client_platform = optional_meta_str(
      tlvs,
      HELLO_CLIENT_PLATFORM,
      MAX_META_PLATFORM,
      valid_platform_char,
    )?;
    let client_transport = optional_meta_str(tlvs, HELLO_CLIENT_TRANSPORT, 16, |b| {
      b.is_ascii_alphabetic()
    })?
    .filter(|t| matches!(t.as_str(), "tcp" | "quic"));
    Ok(Hello {
      version,
      token,
      capabilities,
      client_id,
      client_version,
      client_platform,
      client_transport,
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloResponse {
  pub negotiated_version: ProtocolVersion,
  pub session_id: u64,
  pub error: Option<OpError>,
  /// 可选服务端版本（协议 v1.2）。
  pub server_version: Option<String>,
  /// 可选服务端平台 `<os>/<arch>`（协议 v1.2）。
  pub server_platform: Option<String>,
  /// 可选 mux 会话绑定 token（协议 v1.3，16 字节随机值）。
  pub mux_token: Option<[u8; 16]>,
}

impl ToTlvs for HelloResponse {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = vec![
      Tlv::new(
        HR_NEGOTIATED_VERSION,
        vec_u8(self.negotiated_version.to_byte()),
      ),
      Tlv::new(HR_SESSION_ID, vec_u64(self.session_id)),
    ];
    if let Some(e) = &self.error {
      out.push(Tlv::new(HR_ERR_CODE, crate::wire::vec_u16(e.code)));
      out.push(Tlv::new(HR_ERR_MSG, vec_str(&e.message)));
    }
    push_meta_tlv(
      &mut out,
      HR_SERVER_VERSION,
      &self.server_version,
      MAX_META_VERSION,
      valid_version_char,
    );
    push_meta_tlv(
      &mut out,
      HR_SERVER_PLATFORM,
      &self.server_platform,
      MAX_META_PLATFORM,
      valid_platform_char,
    );
    if let Some(token) = &self.mux_token {
      out.push(Tlv::new(HR_MUX_TOKEN, token.to_vec()));
    }
    out
  }
}

impl FromTlvs for HelloResponse {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let negotiated_version = match find_tlv(tlvs, HR_NEGOTIATED_VERSION)? {
      Some(t) => ProtocolVersion::from_byte(Reader::new(&t.value).read_u8()?),
      None => {
        return Err(IntraxError::InvalidData(
          "hello response missing version".into(),
        ));
      }
    };
    let session_id = match find_tlv(tlvs, HR_SESSION_ID)? {
      Some(t) => Reader::new(&t.value).read_u64()?,
      None => {
        return Err(IntraxError::InvalidData(
          "hello response missing session id".into(),
        ));
      }
    };
    let error = match (find_tlv(tlvs, HR_ERR_CODE)?, find_tlv(tlvs, HR_ERR_MSG)?) {
      (Some(c), Some(m)) => Some(OpError {
        code: Reader::new(&c.value).read_u16()?,
        message: Reader::new(&m.value).read_str()?.to_string(),
      }),
      (None, None) => None,
      _ => return Err(IntraxError::InvalidData("partial error fields".into())),
    };
    let server_version = optional_meta_str(
      tlvs,
      HR_SERVER_VERSION,
      MAX_META_VERSION,
      valid_version_char,
    )?;
    let server_platform = optional_meta_str(
      tlvs,
      HR_SERVER_PLATFORM,
      MAX_META_PLATFORM,
      valid_platform_char,
    )?;
    let mux_token = match find_tlv(tlvs, HR_MUX_TOKEN)? {
      Some(t) if t.value.len() == 16 => {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&t.value);
        Some(arr)
      }
      _ => None,
    };
    Ok(HelloResponse {
      negotiated_version,
      session_id,
      error,
      server_version,
      server_platform,
      mux_token,
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTunnel {
  pub spec: TunnelSpec,
}

impl ToTlvs for OpenTunnel {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![self.spec.to_tlv(OT_SPEC)]
  }
}

impl FromTlvs for OpenTunnel {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let spec = match find_tlv(tlvs, OT_SPEC)? {
      Some(t) => TunnelSpec::from_tlv(t)?,
      None => return Err(IntraxError::InvalidData("open tunnel missing spec".into())),
    };
    Ok(OpenTunnel { spec })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelOpened {
  pub tunnel_key: Option<TunnelKey>,
  pub error: Option<OpError>,
}

impl ToTlvs for TunnelOpened {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = Vec::new();
    if let Some(k) = &self.tunnel_key {
      out.push(k.to_tlv(TO_KEY));
    }
    if let Some(e) = &self.error {
      out.push(Tlv::new(TO_ERR_CODE, crate::wire::vec_u16(e.code)));
      out.push(Tlv::new(TO_ERR_MSG, vec_str(&e.message)));
    }
    out
  }
}

impl FromTlvs for TunnelOpened {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let tunnel_key = match find_tlv(tlvs, TO_KEY)? {
      Some(t) => Some(TunnelKey::from_tlv(t)?),
      None => None,
    };
    let error = match (find_tlv(tlvs, TO_ERR_CODE)?, find_tlv(tlvs, TO_ERR_MSG)?) {
      (Some(c), Some(m)) => Some(OpError {
        code: Reader::new(&c.value).read_u16()?,
        message: Reader::new(&m.value).read_str()?.to_string(),
      }),
      (None, None) => None,
      _ => return Err(IntraxError::InvalidData("partial error fields".into())),
    };
    Ok(TunnelOpened { tunnel_key, error })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelClosed {
  pub tunnel_key: TunnelKey,
}

impl ToTlvs for TunnelClosed {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![self.tunnel_key.to_tlv(TC_KEY)]
  }
}

impl FromTlvs for TunnelClosed {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let tunnel_key = match find_tlv(tlvs, TC_KEY)? {
      Some(t) => TunnelKey::from_tlv(t)?,
      None => return Err(IntraxError::InvalidData("tunnel closed missing key".into())),
    };
    Ok(TunnelClosed { tunnel_key })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFlow {
  pub stream_id: u32,
  pub tunnel_key: TunnelKey,
  /// v0.19：服务端仅在协商到 `EXT_FLOW_ROUTING` 后填写的传输提示。
  pub transport_hint: Option<FlowTransportHint>,
}

impl ToTlvs for OpenFlow {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = vec![
      Tlv::new(OF_STREAM_ID, crate::wire::vec_u32(self.stream_id)),
      self.tunnel_key.to_tlv(OF_KEY),
    ];
    if let Some(hint) = self.transport_hint {
      out.push(Tlv::new(
        OF_TRANSPORT_HINT,
        crate::wire::vec_u8(hint.to_u8()),
      ));
    }
    out
  }
}

impl FromTlvs for OpenFlow {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let stream_id = match find_tlv(tlvs, OF_STREAM_ID)? {
      Some(t) => Reader::new(&t.value).read_u32()?,
      None => {
        return Err(IntraxError::InvalidData(
          "open flow missing stream id".into(),
        ));
      }
    };
    let tunnel_key = match find_tlv(tlvs, OF_KEY)? {
      Some(t) => TunnelKey::from_tlv(t)?,
      None => {
        return Err(IntraxError::InvalidData(
          "open flow missing tunnel key".into(),
        ));
      }
    };
    let transport_hint = find_tlv(tlvs, OF_TRANSPORT_HINT)?
      .and_then(|t| (t.value.len() == 1).then_some(t.value[0]))
      .and_then(FlowTransportHint::from_u8);
    Ok(OpenFlow {
      stream_id,
      tunnel_key,
      transport_hint,
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowClosed {
  pub stream_id: u32,
}

impl ToTlvs for FlowClosed {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![Tlv::new(FC_STREAM_ID, crate::wire::vec_u32(self.stream_id))]
  }
}

impl FromTlvs for FlowClosed {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let stream_id = match find_tlv(tlvs, FC_STREAM_ID)? {
      Some(t) => Reader::new(&t.value).read_u32()?,
      None => {
        return Err(IntraxError::InvalidData(
          "flow closed missing stream id".into(),
        ));
      }
    };
    Ok(FlowClosed { stream_id })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataOpen {
  pub stream_id: u32,
  pub tunnel_key: TunnelKey,
  pub tunnel_type: TunnelType,
}

impl ToTlvs for DataOpen {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![
      Tlv::new(DO_STREAM_ID, crate::wire::vec_u32(self.stream_id)),
      self.tunnel_key.to_tlv(DO_KEY),
      Tlv::new(
        DO_TUNNEL_TYPE,
        crate::wire::vec_u16(self.tunnel_type.to_u16()),
      ),
    ]
  }
}

impl FromTlvs for DataOpen {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let stream_id = match find_tlv(tlvs, DO_STREAM_ID)? {
      Some(t) => Reader::new(&t.value).read_u32()?,
      None => {
        return Err(IntraxError::InvalidData(
          "data open missing stream id".into(),
        ));
      }
    };
    let tunnel_key = match find_tlv(tlvs, DO_KEY)? {
      Some(t) => TunnelKey::from_tlv(t)?,
      None => {
        return Err(IntraxError::InvalidData(
          "data open missing tunnel key".into(),
        ));
      }
    };
    let tunnel_type = match find_tlv(tlvs, DO_TUNNEL_TYPE)? {
      Some(t) => TunnelType::from_u16(Reader::new(&t.value).read_u16()?),
      None => TunnelType::Tcp,
    };
    Ok(DataOpen {
      stream_id,
      tunnel_key,
      tunnel_type,
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
  pub seq: u64,
}

impl ToTlvs for Heartbeat {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![Tlv::new(HB_SEQ, vec_u64(self.seq))]
  }
}

impl FromTlvs for Heartbeat {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let seq = match find_tlv(tlvs, HB_SEQ)? {
      Some(t) => Reader::new(&t.value).read_u64()?,
      None => return Err(IntraxError::InvalidData("heartbeat missing seq".into())),
    };
    Ok(Heartbeat { seq })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ping {
  pub seq: u64,
}

impl ToTlvs for Ping {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![Tlv::new(PING_SEQ, vec_u64(self.seq))]
  }
}

impl FromTlvs for Ping {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let seq = match find_tlv(tlvs, PING_SEQ)? {
      Some(t) => Reader::new(&t.value).read_u64()?,
      None => return Err(IntraxError::InvalidData("ping missing seq".into())),
    };
    Ok(Ping { seq })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
  pub seq: u64,
}

impl ToTlvs for Pong {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![Tlv::new(PONG_SEQ, vec_u64(self.seq))]
  }
}

impl FromTlvs for Pong {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let seq = match find_tlv(tlvs, PONG_SEQ)? {
      Some(t) => Reader::new(&t.value).read_u64()?,
      None => return Err(IntraxError::InvalidData("pong missing seq".into())),
    };
    Ok(Pong { seq })
  }
}

pub const MAX_REMOTE_SERVICES: usize = 128;
pub const MAX_REMOTE_SERVICE_ID_LEN: usize = 64;
pub const MAX_REMOTE_REASON_LEN: usize = 256;

/// 服务目录/远程配置中的稳定服务 id：1..=64 ASCII `[A-Za-z0-9._-]`。
pub fn valid_remote_service_id(id: &str) -> bool {
  !id.is_empty()
    && id.len() <= MAX_REMOTE_SERVICE_ID_LEN
    && id
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteTunnel {
  pub service_id: String,
  pub spec: TunnelSpec,
}

/// 服务端 → 客户端：某客户端的完整期望服务列表（revision 单调递增）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfig {
  pub revision: u64,
  pub services: Vec<RemoteTunnel>,
}

impl ToTlvs for RemoteConfig {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = vec![Tlv::new(RC_REVISION, vec_u64(self.revision))];
    for svc in self.services.iter().take(MAX_REMOTE_SERVICES) {
      if !valid_remote_service_id(&svc.service_id) {
        continue;
      }
      let inner = [
        Tlv::new(RCE_SERVICE_ID, vec_str(&svc.service_id)),
        svc.spec.to_tlv(RCE_SPEC),
      ];
      let mut bytes = Vec::new();
      encode_tlvs(&inner, &mut bytes);
      out.push(Tlv::new(RC_ENTRY, bytes));
    }
    out
  }
}

impl FromTlvs for RemoteConfig {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let mut revision = None;
    let mut services = Vec::new();
    for tlv in tlvs {
      match tlv.tag {
        RC_REVISION => {
          if revision.is_some() {
            return Err(IntraxError::InvalidData(
              "remote config duplicate revision".into(),
            ));
          }
          revision = Some(Reader::new(&tlv.value).read_u64()?);
        }
        RC_ENTRY => {
          if services.len() >= MAX_REMOTE_SERVICES {
            return Err(IntraxError::InvalidData(
              "remote config too many services".into(),
            ));
          }
          let mut r = Reader::new(&tlv.value);
          let inner = decode_tlvs(&mut r)?;
          let service_id = match find_tlv(&inner, RCE_SERVICE_ID)? {
            Some(t) => Reader::new(&t.value).read_str()?.to_string(),
            None => {
              return Err(IntraxError::InvalidData(
                "remote config entry missing service id".into(),
              ));
            }
          };
          if !valid_remote_service_id(&service_id) {
            return Err(IntraxError::InvalidData(
              "remote config invalid service id".into(),
            ));
          }
          let spec = match find_tlv(&inner, RCE_SPEC)? {
            Some(t) => TunnelSpec::from_tlv(t)?,
            None => {
              return Err(IntraxError::InvalidData(
                "remote config entry missing tunnel spec".into(),
              ));
            }
          };
          services.push(RemoteTunnel { service_id, spec });
        }
        _ if tlv.critical => {
          return Err(IntraxError::UnsupportedField { tag: tlv.tag });
        }
        _ => {}
      }
    }
    let revision =
      revision.ok_or_else(|| IntraxError::InvalidData("remote config missing revision".into()))?;
    Ok(RemoteConfig { revision, services })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfigRejection {
  pub service_id: String,
  pub reason: String,
}

impl ToTlvs for RemoteConfigRejection {
  fn to_tlvs(&self) -> Vec<Tlv> {
    vec![
      Tlv::new(RRE_SERVICE_ID, vec_str(&self.service_id)),
      Tlv::new(RRE_REASON, vec_str(&self.reason)),
    ]
  }
}

impl FromTlvs for RemoteConfigRejection {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let service_id = match find_tlv(tlvs, RRE_SERVICE_ID)? {
      Some(t) => Reader::new(&t.value).read_str()?.to_string(),
      None => {
        return Err(IntraxError::InvalidData(
          "remote config rejection missing service id".into(),
        ));
      }
    };
    if !valid_remote_service_id(&service_id) {
      return Err(IntraxError::InvalidData(
        "remote config rejection invalid service id".into(),
      ));
    }
    let reason = match find_tlv(tlvs, RRE_REASON)? {
      Some(t) => Reader::new(&t.value).read_str()?.to_string(),
      None => String::new(),
    };
    if reason.len() > MAX_REMOTE_REASON_LEN {
      return Err(IntraxError::InvalidData(
        "remote config rejection reason too long".into(),
      ));
    }
    Ok(RemoteConfigRejection { service_id, reason })
  }
}

/// 客户端 → 服务端：某次 RemoteConfig 的应用结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteConfigResult {
  pub revision: u64,
  pub applied: Vec<String>,
  pub rejected: Vec<RemoteConfigRejection>,
}

impl ToTlvs for RemoteConfigResult {
  fn to_tlvs(&self) -> Vec<Tlv> {
    let mut out = vec![Tlv::new(RR_REVISION, vec_u64(self.revision))];
    for id in self.applied.iter().take(MAX_REMOTE_SERVICES) {
      if valid_remote_service_id(id) {
        out.push(Tlv::new(RR_APPLIED, vec_str(id)));
      }
    }
    for r in self.rejected.iter().take(MAX_REMOTE_SERVICES) {
      if !valid_remote_service_id(&r.service_id) {
        continue;
      }
      let reason: String = r.reason.chars().take(MAX_REMOTE_REASON_LEN).collect();
      let inner = [
        Tlv::new(RRE_SERVICE_ID, vec_str(&r.service_id)),
        Tlv::new(RRE_REASON, vec_str(&reason)),
      ];
      let mut bytes = Vec::new();
      encode_tlvs(&inner, &mut bytes);
      out.push(Tlv::new(RR_REJECTED, bytes));
    }
    out
  }
}

impl FromTlvs for RemoteConfigResult {
  fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
    let mut revision = None;
    let mut applied = Vec::new();
    let mut rejected = Vec::new();
    for tlv in tlvs {
      match tlv.tag {
        RR_REVISION => {
          if revision.is_some() {
            return Err(IntraxError::InvalidData(
              "remote config result duplicate revision".into(),
            ));
          }
          revision = Some(Reader::new(&tlv.value).read_u64()?);
        }
        RR_APPLIED => {
          if applied.len() >= MAX_REMOTE_SERVICES {
            return Err(IntraxError::InvalidData(
              "remote config result too many applied entries".into(),
            ));
          }
          let id = Reader::new(&tlv.value).read_str()?.to_string();
          if !valid_remote_service_id(&id) {
            return Err(IntraxError::InvalidData(
              "remote config result invalid service id".into(),
            ));
          }
          applied.push(id);
        }
        RR_REJECTED => {
          if rejected.len() >= MAX_REMOTE_SERVICES {
            return Err(IntraxError::InvalidData(
              "remote config result too many rejected entries".into(),
            ));
          }
          let mut r = Reader::new(&tlv.value);
          let inner = decode_tlvs(&mut r)?;
          rejected.push(RemoteConfigRejection::from_tlvs(&inner)?);
        }
        _ if tlv.critical => {
          return Err(IntraxError::UnsupportedField { tag: tlv.tag });
        }
        _ => {}
      }
    }
    let revision = revision
      .ok_or_else(|| IntraxError::InvalidData("remote config result missing revision".into()))?;
    Ok(RemoteConfigResult {
      revision,
      applied,
      rejected,
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
  Hello(Hello),
  HelloResponse(HelloResponse),
  OpenTunnel(OpenTunnel),
  TunnelOpened(TunnelOpened),
  TunnelClosed(TunnelClosed),
  OpenFlow(OpenFlow),
  FlowClosed(FlowClosed),
  DataOpen(DataOpen),
  Heartbeat(Heartbeat),
  Ping(Ping),
  Pong(Pong),
  Error(OpError),
  RemoteConfig(RemoteConfig),
  RemoteConfigResult(RemoteConfigResult),
}

impl Message {
  pub fn mtype(&self) -> u16 {
    match self {
      Message::Hello(_) => MTYPE_HELLO,
      Message::HelloResponse(_) => MTYPE_HELLO_RESPONSE,
      Message::OpenTunnel(_) => MTYPE_OPEN_TUNNEL,
      Message::TunnelOpened(_) => MTYPE_TUNNEL_OPENED,
      Message::TunnelClosed(_) => MTYPE_TUNNEL_CLOSED,
      Message::OpenFlow(_) => MTYPE_OPEN_FLOW,
      Message::FlowClosed(_) => MTYPE_FLOW_CLOSED,
      Message::DataOpen(_) => MTYPE_DATA_OPEN,
      Message::Heartbeat(_) => MTYPE_HEARTBEAT,
      Message::Ping(_) => MTYPE_PING,
      Message::Pong(_) => MTYPE_PONG,
      Message::Error(_) => MTYPE_ERROR,
      Message::RemoteConfig(_) => MTYPE_REMOTE_CONFIG,
      Message::RemoteConfigResult(_) => MTYPE_REMOTE_CONFIG_RESULT,
    }
  }

  pub fn to_tlvs(&self) -> Vec<Tlv> {
    match self {
      Message::Hello(m) => m.to_tlvs(),
      Message::HelloResponse(m) => m.to_tlvs(),
      Message::OpenTunnel(m) => m.to_tlvs(),
      Message::TunnelOpened(m) => m.to_tlvs(),
      Message::TunnelClosed(m) => m.to_tlvs(),
      Message::OpenFlow(m) => m.to_tlvs(),
      Message::FlowClosed(m) => m.to_tlvs(),
      Message::DataOpen(m) => m.to_tlvs(),
      Message::Heartbeat(m) => m.to_tlvs(),
      Message::Ping(m) => m.to_tlvs(),
      Message::Pong(m) => m.to_tlvs(),
      Message::Error(m) => m.to_tlvs(),
      Message::RemoteConfig(m) => m.to_tlvs(),
      Message::RemoteConfigResult(m) => m.to_tlvs(),
    }
  }

  pub fn from_envelope(env: FrameEnvelope) -> Result<Message, IntraxError> {
    let m = match env.mtype {
      MTYPE_HELLO => Message::Hello(Hello::from_tlvs(&env.tlvs)?),
      MTYPE_HELLO_RESPONSE => Message::HelloResponse(HelloResponse::from_tlvs(&env.tlvs)?),
      MTYPE_OPEN_TUNNEL => Message::OpenTunnel(OpenTunnel::from_tlvs(&env.tlvs)?),
      MTYPE_TUNNEL_OPENED => Message::TunnelOpened(TunnelOpened::from_tlvs(&env.tlvs)?),
      MTYPE_TUNNEL_CLOSED => Message::TunnelClosed(TunnelClosed::from_tlvs(&env.tlvs)?),
      MTYPE_OPEN_FLOW => Message::OpenFlow(OpenFlow::from_tlvs(&env.tlvs)?),
      MTYPE_FLOW_CLOSED => Message::FlowClosed(FlowClosed::from_tlvs(&env.tlvs)?),
      MTYPE_DATA_OPEN => Message::DataOpen(DataOpen::from_tlvs(&env.tlvs)?),
      MTYPE_HEARTBEAT => Message::Heartbeat(Heartbeat::from_tlvs(&env.tlvs)?),
      MTYPE_PING => Message::Ping(Ping::from_tlvs(&env.tlvs)?),
      MTYPE_PONG => Message::Pong(Pong::from_tlvs(&env.tlvs)?),
      MTYPE_ERROR => Message::Error(OpError::from_tlvs(&env.tlvs)?),
      MTYPE_REMOTE_CONFIG => Message::RemoteConfig(RemoteConfig::from_tlvs(&env.tlvs)?),
      MTYPE_REMOTE_CONFIG_RESULT => {
        Message::RemoteConfigResult(RemoteConfigResult::from_tlvs(&env.tlvs)?)
      }
      other => return Err(IntraxError::UnsupportedMessage { mtype: other }),
    };
    Ok(m)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::capability::TunnelType;
  use crate::codec::FrameEnvelope;
  use crate::tunnel::{TunnelSelector, TunnelSpec};
  use std::collections::BTreeSet;

  fn hello() -> Hello {
    let mut caps = Capabilities {
      transports: BTreeSet::new(),
      tunnel_types: BTreeSet::new(),
      extensions: BTreeSet::new(),
    };
    caps.transports.insert(crate::capability::Transport::Tcp);
    caps.tunnel_types.insert(TunnelType::Tcp);
    Hello {
      version: ProtocolVersion::CURRENT,
      token: "tok-123".into(),
      capabilities: caps,
      client_id: None,
      client_version: None,
      client_platform: None,
      client_transport: None,
    }
  }

  fn round_trip(m: Message) {
    let env = FrameEnvelope {
      mtype: m.mtype(),
      flags: 0,
      tlvs: m.to_tlvs(),
    };
    assert_eq!(Message::from_envelope(env).unwrap(), m);
  }

  #[test]
  fn hello_round_trip() {
    round_trip(Message::Hello(hello()));
    let mut with_id = hello();
    with_id.client_id = Some("office-nas".into());
    round_trip(Message::Hello(with_id));
  }

  #[test]
  fn hello_legacy_without_client_id_decodes_none() {
    let h = hello();
    let tlvs: Vec<Tlv> = h
      .to_tlvs()
      .into_iter()
      .filter(|t| t.tag != crate::tags::HELLO_CLIENT_ID)
      .collect();
    let decoded = Hello::from_tlvs(&tlvs).unwrap();
    assert_eq!(decoded.client_id, None);
    assert_eq!(decoded.client_version, None);
    assert_eq!(decoded.client_platform, None);
    assert_eq!(decoded.client_transport, None);
  }

  #[test]
  fn hello_meta_round_trip_and_invalid_ignored() {
    let mut h = hello();
    h.client_version = Some("0.4.0".into());
    h.client_platform = Some("linux/aarch64".into());
    h.client_transport = Some("quic".into());
    round_trip(Message::Hello(h.clone()));

    // 超长/非法/空值在解码时忽略，不影响其余字段
    let mut tlvs = hello().to_tlvs();
    tlvs.push(Tlv::new(
      crate::tags::HELLO_CLIENT_VERSION,
      vec_str(&"1".repeat(33)),
    ));
    tlvs.push(Tlv::new(
      crate::tags::HELLO_CLIENT_PLATFORM,
      vec_str("bad platform!"),
    ));
    tlvs.push(Tlv::new(
      crate::tags::HELLO_CLIENT_TRANSPORT,
      vec_str("udp"),
    ));
    let decoded = Hello::from_tlvs(&tlvs).unwrap();
    assert_eq!(decoded.client_version, None);
    assert_eq!(decoded.client_platform, None);
    assert_eq!(decoded.client_transport, None);

    // 非法编码值不发送
    let mut bad = hello();
    bad.client_version = Some("x".repeat(100));
    bad.client_platform = Some("bad value".into());
    bad.client_transport = Some("udp".into());
    let tlvs = bad.to_tlvs();
    assert!(!tlvs.iter().any(|t| matches!(
      t.tag,
      crate::tags::HELLO_CLIENT_VERSION
        | crate::tags::HELLO_CLIENT_PLATFORM
        | crate::tags::HELLO_CLIENT_TRANSPORT
    )));
  }

  #[test]
  fn hello_rejects_invalid_client_id() {
    for bad in ["", " leading", "a/b", "中文", &"a".repeat(65)] {
      let mut tlvs = hello().to_tlvs();
      tlvs.push(Tlv::new(crate::tags::HELLO_CLIENT_ID, vec_str(bad)));
      assert!(Hello::from_tlvs(&tlvs).is_err(), "bad={bad:?}");
    }
    for good in ["a", "office-nas_1.2", &"A".repeat(64)] {
      let mut tlvs = hello().to_tlvs();
      tlvs.push(Tlv::new(crate::tags::HELLO_CLIENT_ID, vec_str(good)));
      let decoded = Hello::from_tlvs(&tlvs).unwrap();
      assert_eq!(decoded.client_id.as_deref(), Some(good));
    }
  }

  #[test]
  fn hello_ignores_unknown_non_critical_tlv_for_forward_compat() {
    let mut tlvs = hello().to_tlvs();
    tlvs.push(Tlv::new(0x00FF, vec![1, 2, 3]));
    assert!(Hello::from_tlvs(&tlvs).is_ok());
  }

  #[test]
  fn hello_response_mux_token_round_trip_and_invalid_ignored() {
    let msg = HelloResponse {
      negotiated_version: ProtocolVersion { major: 1, minor: 3 },
      session_id: 9,
      error: None,
      server_version: Some("0.7.0".into()),
      server_platform: Some("linux/x86_64".into()),
      mux_token: Some([0xAB; 16]),
    };
    round_trip(Message::HelloResponse(msg.clone()));
    let mut tlvs = msg.to_tlvs();
    // 非法长度 token 按未提供忽略（非 critical 前向兼容）
    tlvs.retain(|t| t.tag != crate::tags::HR_MUX_TOKEN);
    tlvs.push(Tlv::new(crate::tags::HR_MUX_TOKEN, vec![1, 2, 3]));
    let decoded = HelloResponse::from_tlvs(&tlvs).unwrap();
    assert_eq!(decoded.mux_token, None);
    let decoded = HelloResponse::from_tlvs(&msg.to_tlvs()).unwrap();
    assert_eq!(decoded.mux_token, Some([0xAB; 16]));
  }

  #[test]
  fn hello_response_round_trip_ok_and_err() {
    round_trip(Message::HelloResponse(HelloResponse {
      negotiated_version: ProtocolVersion { major: 1, minor: 0 },
      session_id: 42,
      error: None,
      server_version: Some("0.4.0".into()),
      server_platform: Some("linux/x86_64".into()),
      mux_token: None,
    }));
    round_trip(Message::HelloResponse(HelloResponse {
      negotiated_version: ProtocolVersion { major: 1, minor: 0 },
      session_id: 0,
      error: Some(OpError {
        code: 2,
        message: "version mismatch".into(),
      }),
      server_version: None,
      server_platform: None,
      mux_token: None,
    }));
  }

  #[test]
  fn tunnel_messages_round_trip() {
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    let key = TunnelKey {
      tunnel_type: TunnelType::Tcp,
      selector: TunnelSelector::Port(2222),
    };
    round_trip(Message::OpenTunnel(OpenTunnel { spec }));
    round_trip(Message::TunnelOpened(TunnelOpened {
      tunnel_key: Some(key.clone()),
      error: None,
    }));
    round_trip(Message::TunnelOpened(TunnelOpened {
      tunnel_key: None,
      error: Some(OpError {
        code: 4,
        message: "port in use".into(),
      }),
    }));
    round_trip(Message::TunnelClosed(TunnelClosed {
      tunnel_key: key.clone(),
    }));
    round_trip(Message::OpenFlow(OpenFlow {
      stream_id: 7,
      tunnel_key: key,
      transport_hint: Some(FlowTransportHint::MuxBulk),
    }));
    round_trip(Message::FlowClosed(FlowClosed { stream_id: 7 }));
    round_trip(Message::DataOpen(DataOpen {
      stream_id: 7,
      tunnel_key: TunnelKey {
        tunnel_type: TunnelType::Tcp,
        selector: TunnelSelector::Port(2222),
      },
      tunnel_type: TunnelType::Tcp,
    }));
  }

  #[test]
  fn control_messages_round_trip() {
    round_trip(Message::Heartbeat(Heartbeat { seq: 1 }));
    round_trip(Message::Ping(Ping { seq: 2 }));
    round_trip(Message::Pong(Pong { seq: 2 }));
    round_trip(Message::Error(OpError {
      code: 5,
      message: "domain taken".into(),
    }));
  }

  #[test]
  fn unknown_noncritical_tlv_is_ignored() {
    let mut tlvs = hello().to_tlvs();
    tlvs.push(Tlv::new(0x7FFF, vec![1, 2, 3]));
    let h = Hello::from_tlvs(&tlvs).unwrap();
    assert_eq!(h.token, "tok-123");
  }

  #[test]
  fn unknown_critical_tlv_is_error() {
    let mut tlvs = hello().to_tlvs();
    tlvs.push(Tlv::critical(0x7FFF, vec![1, 2, 3]));
    assert_eq!(
      Hello::from_tlvs(&tlvs),
      Err(IntraxError::UnsupportedField { tag: 0x7FFF })
    );
  }

  #[test]
  fn remote_config_messages_round_trip() {
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port: 8006,
      public_port: None,
      domain: Some("pve.apps.example.com".into()),
      tls_terminate: false,
      group: None,
      extra: vec![],
    };
    round_trip(Message::RemoteConfig(RemoteConfig {
      revision: 7,
      services: vec![RemoteTunnel {
        service_id: "pve".into(),
        spec,
      }],
    }));
    round_trip(Message::RemoteConfigResult(RemoteConfigResult {
      revision: 7,
      applied: vec!["pve".into()],
      rejected: vec![RemoteConfigRejection {
        service_id: "bad".into(),
        reason: "conflict".into(),
      }],
    }));
  }

  #[test]
  fn remote_config_decode_rejects_too_many_entries() {
    let mut tlvs = vec![Tlv::new(RC_REVISION, vec_u64(1))];
    for i in 0..(MAX_REMOTE_SERVICES + 1) {
      let inner = [
        Tlv::new(RCE_SERVICE_ID, vec_str(&format!("s{i}"))),
        TunnelSpec {
          tunnel_type: TunnelType::Tcp,
          local_host: "127.0.0.1".into(),
          local_port: 1,
          public_port: Some(2000 + i as u16),
          domain: None,
          tls_terminate: false,
          group: None,
          extra: vec![],
        }
        .to_tlv(RCE_SPEC),
      ];
      let mut bytes = Vec::new();
      encode_tlvs(&inner, &mut bytes);
      tlvs.push(Tlv::new(RC_ENTRY, bytes));
    }
    assert!(matches!(
      RemoteConfig::from_tlvs(&tlvs),
      Err(IntraxError::InvalidData(_))
    ));
  }
}

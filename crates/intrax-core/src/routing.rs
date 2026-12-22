//! 服务级数据面路由策略。
//!
//! 字段只影响传输选择与调度，不参与访问控制；协议层通过可选的能力位和
//! `OpenFlow` TLV 下发提示，旧客户端会继续使用原有 mux/逐流行为。

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DataTransport {
  #[default]
  Auto,
  Mux,
  Direct,
}

impl DataTransport {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "auto" => Some(Self::Auto),
      "mux" => Some(Self::Mux),
      "direct" => Some(Self::Direct),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Mux => "mux",
      Self::Direct => "direct",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficClass {
  #[default]
  Standard,
  Interactive,
  Bulk,
}

impl TrafficClass {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "standard" => Some(Self::Standard),
      "interactive" => Some(Self::Interactive),
      "bulk" => Some(Self::Bulk),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Standard => "standard",
      Self::Interactive => "interactive",
      Self::Bulk => "bulk",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowRoutingPolicy {
  pub data_transport: DataTransport,
  pub traffic_class: TrafficClass,
}

/// `OpenFlow.transport_hint` 的稳定取值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FlowTransportHint {
  Mux = 0,
  Direct = 1,
  /// 显式将 bulk 流量放入 mux 时，客户端应选择独立 bulk 连接池。
  MuxBulk = 2,
}

impl FlowTransportHint {
  pub fn to_u8(self) -> u8 {
    self as u8
  }

  pub fn from_u8(v: u8) -> Option<Self> {
    match v {
      0 => Some(Self::Mux),
      1 => Some(Self::Direct),
      2 => Some(Self::MuxBulk),
      _ => None,
    }
  }
}

impl FlowRoutingPolicy {
  /// 结合单次请求特征计算传输提示。
  ///
  /// 显式 `data_transport` 覆盖自动策略；`auto` 下 Range/Upgrade 或 bulk 类走直连。
  pub fn transport_hint(self, request_prefers_direct: bool) -> FlowTransportHint {
    match self.data_transport {
      DataTransport::Direct => FlowTransportHint::Direct,
      DataTransport::Mux if self.traffic_class == TrafficClass::Bulk => FlowTransportHint::MuxBulk,
      DataTransport::Mux => FlowTransportHint::Mux,
      DataTransport::Auto if request_prefers_direct || self.traffic_class == TrafficClass::Bulk => {
        FlowTransportHint::Direct
      }
      DataTransport::Auto => FlowTransportHint::Mux,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn policy_matrix() {
    let auto = FlowRoutingPolicy::default();
    assert_eq!(auto.transport_hint(false), FlowTransportHint::Mux);
    assert_eq!(auto.transport_hint(true), FlowTransportHint::Direct);

    let bulk = FlowRoutingPolicy {
      data_transport: DataTransport::Auto,
      traffic_class: TrafficClass::Bulk,
    };
    assert_eq!(bulk.transport_hint(false), FlowTransportHint::Direct);

    let forced_mux_bulk = FlowRoutingPolicy {
      data_transport: DataTransport::Mux,
      traffic_class: TrafficClass::Bulk,
    };
    assert_eq!(
      forced_mux_bulk.transport_hint(true),
      FlowTransportHint::MuxBulk
    );

    let direct = FlowRoutingPolicy {
      data_transport: DataTransport::Direct,
      traffic_class: TrafficClass::Interactive,
    };
    assert_eq!(direct.transport_hint(false), FlowTransportHint::Direct);
  }
}

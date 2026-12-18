use std::collections::{BTreeSet, HashMap};

use intrax_core::tunnel::normalize_route_domain;
use intrax_core::{IntraxError, TunnelKey, TunnelSelector, TunnelSpec, TunnelType};

pub const AUTO_PORT_START: u16 = 20000;
pub const AUTO_PORT_END: u16 = 65535;

#[derive(Debug, Clone)]
pub struct TunnelState {
  pub key: TunnelKey,
  pub spec: TunnelSpec,
  pub owner: String,
  /// 稳定计量身份：稳定 client_id 或遗留 session owner。
  pub client_key: String,
  /// 稳定客户端身份（仅配置了 client_id 的会话有值）。
  pub client_id: Option<String>,
  pub active_flows: u64,
}

pub struct TunnelRegistry {
  tunnels: HashMap<TunnelKey, TunnelState>,
  ports: BTreeSet<(TunnelType, u16)>,
  alloc_cursor: u16,
}

impl TunnelRegistry {
  pub fn new() -> Self {
    Self {
      tunnels: HashMap::new(),
      ports: BTreeSet::new(),
      alloc_cursor: AUTO_PORT_START,
    }
  }

  pub fn register(&mut self, spec: &TunnelSpec, owner: &str) -> Result<TunnelKey, IntraxError> {
    self.register_with_client(spec, owner, owner, None)
  }

  /// 注册隧道并记录稳定客户端计量键/身份（与 owner 解耦）。
  pub fn register_with_client(
    &mut self,
    spec: &TunnelSpec,
    owner: &str,
    client_key: &str,
    client_id: Option<&str>,
  ) -> Result<TunnelKey, IntraxError> {
    spec.validate()?;
    match spec.tunnel_type {
      TunnelType::Tcp | TunnelType::Udp => {
        let tt = spec.tunnel_type;
        let port = match spec.public_port {
          Some(p) => {
            if p == 0 {
              return Err(IntraxError::InvalidPort { port: p });
            }
            if self.ports.contains(&(tt, p)) {
              return Err(IntraxError::PortConflict { port: p });
            }
            p
          }
          None => self.alloc_port(tt)?,
        };
        let key = TunnelKey {
          tunnel_type: spec.tunnel_type,
          selector: TunnelSelector::Port(port),
        };
        self.ports.insert((tt, port));
        self.tunnels.insert(
          key.clone(),
          TunnelState {
            key: key.clone(),
            spec: spec.clone(),
            owner: owner.into(),
            client_key: client_key.into(),
            client_id: client_id.map(str::to_string),
            active_flows: 0,
          },
        );
        Ok(key)
      }
      TunnelType::Http | TunnelType::Https => {
        let raw_domain = spec.domain.clone().ok_or(IntraxError::MissingDomain)?;
        let domain = normalize_route_domain(&raw_domain)?;
        let key = TunnelKey {
          tunnel_type: spec.tunnel_type,
          selector: TunnelSelector::Domain(domain.clone()),
        };
        if self.tunnels.contains_key(&key) {
          return Err(IntraxError::DomainConflict { domain });
        }
        self.tunnels.insert(
          key.clone(),
          TunnelState {
            key: key.clone(),
            spec: spec.clone(),
            owner: owner.into(),
            client_key: client_key.into(),
            client_id: client_id.map(str::to_string),
            active_flows: 0,
          },
        );
        Ok(key)
      }
      TunnelType::Ext(_) => Err(IntraxError::InvalidData(
        "extension tunnel types not supported".into(),
      )),
    }
  }

  pub fn unregister(&mut self, key: &TunnelKey) -> Option<TunnelState> {
    if let TunnelSelector::Port(p) = &key.selector {
      self.ports.remove(&(key.tunnel_type, *p));
    }
    self.tunnels.remove(key)
  }

  pub fn get(&self, key: &TunnelKey) -> Option<&TunnelState> {
    self.tunnels.get(key)
  }

  /// 当前所有已注册隧道（按 id 排序，供面板元数据展示）。
  pub fn states(&self) -> Vec<TunnelState> {
    let mut v: Vec<TunnelState> = self.tunnels.values().cloned().collect();
    v.sort_by(|a, b| {
      let ka = format!("{:?}", a.key);
      let kb = format!("{:?}", b.key);
      ka.cmp(&kb)
    });
    v
  }

  /// 某 owner 当前注册的隧道键。
  pub fn tunnels_of(&self, owner: &str) -> Vec<TunnelKey> {
    self
      .tunnels
      .values()
      .filter(|s| s.owner == owner)
      .map(|s| s.key.clone())
      .collect()
  }

  /// 移除某 owner 的全部隧道，返回被移除的键。
  pub fn unregister_owner(&mut self, owner: &str) -> Vec<TunnelKey> {
    let keys: Vec<TunnelKey> = self
      .tunnels
      .values()
      .filter(|s| s.owner == owner)
      .map(|s| s.key.clone())
      .collect();
    let mut removed = Vec::new();
    for key in keys {
      if let Some(s) = self.unregister(&key) {
        removed.push(s.key);
      }
    }
    removed
  }

  fn alloc_port(&mut self, tt: TunnelType) -> Result<u16, IntraxError> {
    let span = (AUTO_PORT_END - AUTO_PORT_START) as usize + 1;
    for _ in 0..span {
      let p = self.alloc_cursor;
      self.alloc_cursor = if self.alloc_cursor == AUTO_PORT_END {
        AUTO_PORT_START
      } else {
        self.alloc_cursor + 1
      };
      if !self.ports.contains(&(tt, p)) {
        return Ok(p);
      }
    }
    Err(IntraxError::InvalidData("no free port".into()))
  }
}

impl Default for TunnelRegistry {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn spec(t: TunnelType, public_port: Option<u16>, domain: Option<&str>) -> TunnelSpec {
    TunnelSpec {
      tunnel_type: t,
      local_host: "127.0.0.1".into(),
      local_port: 80,
      public_port,
      domain: domain.map(|s| s.into()),
      tls_terminate: false,
      extra: vec![],
    }
  }

  #[test]
  fn tcp_and_udp_can_share_port() {
    let mut r = TunnelRegistry::new();
    assert!(
      r.register(&spec(TunnelType::Tcp, Some(53), None), "c")
        .is_ok()
    );
    assert!(
      r.register(&spec(TunnelType::Udp, Some(53), None), "c")
        .is_ok()
    );
    assert!(
      r.register(&spec(TunnelType::Tcp, Some(53), None), "c")
        .is_err()
    );
  }

  #[test]
  fn register_tcp_with_explicit_port() {
    let mut r = TunnelRegistry::new();
    let key = r
      .register(&spec(TunnelType::Tcp, Some(2222), None), "c1")
      .unwrap();
    assert_eq!(
      key,
      TunnelKey {
        tunnel_type: TunnelType::Tcp,
        selector: TunnelSelector::Port(2222)
      }
    );
    assert!(r.get(&key).is_some());
  }

  #[test]
  fn register_tcp_port_conflict() {
    let mut r = TunnelRegistry::new();
    r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1")
      .unwrap();
    assert_eq!(
      r.register(&spec(TunnelType::Tcp, Some(2222), None), "c2"),
      Err(IntraxError::PortConflict { port: 2222 })
    );
  }

  #[test]
  fn register_auto_assign_port() {
    let mut r = TunnelRegistry::new();
    let k1 = r
      .register(&spec(TunnelType::Tcp, None, None), "c1")
      .unwrap();
    let k2 = r
      .register(&spec(TunnelType::Udp, None, None), "c1")
      .unwrap();
    match (&k1.selector, &k2.selector) {
      (TunnelSelector::Port(p1), TunnelSelector::Port(p2)) => {
        assert!(*p1 >= AUTO_PORT_START);
        assert_ne!(p1, p2);
      }
      _ => panic!("expected ports"),
    }
  }

  #[test]
  fn unregister_frees_port() {
    let mut r = TunnelRegistry::new();
    let key = r
      .register(&spec(TunnelType::Tcp, Some(2222), None), "c1")
      .unwrap();
    r.unregister(&key);
    assert!(
      r.register(&spec(TunnelType::Tcp, Some(2222), None), "c2")
        .is_ok()
    );
  }

  #[test]
  fn register_http_domain_conflict_case_insensitive() {
    let mut r = TunnelRegistry::new();
    r.register(&spec(TunnelType::Http, None, Some("A.example.com")), "c1")
      .unwrap();
    assert_eq!(
      r.register(&spec(TunnelType::Http, None, Some("a.example.com")), "c2"),
      Err(IntraxError::DomainConflict {
        domain: "a.example.com".into()
      })
    );
  }

  #[test]
  fn path_and_wildcard_routes_have_normalized_keys() {
    let mut r = TunnelRegistry::new();
    let k = r
      .register(
        &spec(TunnelType::Http, None, Some("App.Example.com/API/")),
        "c1",
      )
      .unwrap();
    match &k.selector {
      TunnelSelector::Domain(d) => assert_eq!(d, "app.example.com/API"),
      _ => panic!("expected domain"),
    }
    let w = r
      .register(&spec(TunnelType::Http, None, Some("*.example.com")), "c1")
      .unwrap();
    match &w.selector {
      TunnelSelector::Domain(d) => assert_eq!(d, "*.example.com"),
      _ => panic!("expected domain"),
    }
    // 同一 host 的不同 path 不冲突；相同规范化路径冲突。
    assert!(
      r.register(
        &spec(TunnelType::Http, None, Some("App.Example.com/API/")),
        "c2"
      )
      .is_err()
    );
  }

  #[test]
  fn unregister_owner_removes_all() {
    let mut r = TunnelRegistry::new();
    r.register(&spec(TunnelType::Tcp, Some(2222), None), "c1")
      .unwrap();
    r.register(&spec(TunnelType::Tcp, Some(2223), None), "c2")
      .unwrap();
    let removed = r.unregister_owner("c1");
    assert_eq!(removed.len(), 1);
    assert!(
      r.register(&spec(TunnelType::Tcp, Some(2222), None), "c3")
        .is_ok()
    );
    assert_eq!(
      r.register(&spec(TunnelType::Tcp, Some(2223), None), "c3"),
      Err(IntraxError::PortConflict { port: 2223 })
    );
  }
}

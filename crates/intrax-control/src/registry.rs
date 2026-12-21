use std::collections::{BTreeSet, HashMap};

use intrax_core::tunnel::normalize_route_domain;
use intrax_core::{IntraxError, TunnelKey, TunnelSelector, TunnelSpec, TunnelType};

pub const AUTO_PORT_START: u16 = 20000;
pub const AUTO_PORT_END: u16 = 65535;
pub const DEFAULT_REGISTRY_MAX_MEMBERS: u32 = 64;

#[derive(Debug, Clone)]
pub struct TunnelState {
  pub instance: std::sync::Arc<()>,
  pub key: TunnelKey,
  pub spec: TunnelSpec,
  pub owner: String,
  /// 稳定计量身份：稳定 client_id 或遗留 session owner。
  pub client_key: String,
  /// 稳定客户端身份（仅配置了 client_id 的会话有值）。
  pub client_id: Option<String>,
  pub active_flows: u64,
}

#[derive(Debug)]
struct TunnelGroup {
  key: TunnelKey,
  spec: TunnelSpec,
  members: Vec<TunnelState>,
}

/// 注册结果：区分新组（需创建监听/路由）与组内新成员。
#[derive(Debug, Clone)]
pub struct RegisterOutcome {
  pub key: TunnelKey,
  pub group_created: bool,
  pub member_count: usize,
}

pub struct TunnelRegistry {
  groups: HashMap<TunnelKey, TunnelGroup>,
  ports: BTreeSet<(TunnelType, u16)>,
  alloc_cursor: u16,
}

impl TunnelRegistry {
  pub fn new() -> Self {
    Self {
      groups: HashMap::new(),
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
    self
      .register_managed(
        spec,
        owner,
        client_key,
        client_id,
        DEFAULT_REGISTRY_MAX_MEMBERS,
      )
      .map(|o| o.key)
  }

  /// v0.11：带成员上限与创建标记的注册入口（服务端使用 `[lb] max_members`）。
  pub fn register_managed(
    &mut self,
    spec: &TunnelSpec,
    owner: &str,
    client_key: &str,
    client_id: Option<&str>,
    max_members: u32,
  ) -> Result<RegisterOutcome, IntraxError> {
    spec.validate()?;
    if max_members == 0 {
      return Err(IntraxError::InvalidData("max_members must be >= 1".into()));
    }
    match spec.tunnel_type {
      TunnelType::Tcp | TunnelType::Udp => {
        let tt = spec.tunnel_type;
        let port = if let Some(p) = spec.public_port {
          if p == 0 {
            return Err(IntraxError::InvalidPort { port: p });
          }
          let candidate = TunnelKey {
            tunnel_type: tt,
            selector: TunnelSelector::Port(p),
          };
          if self.groups.contains_key(&candidate) {
            return self.join_group(
              &candidate,
              spec,
              owner,
              client_key,
              client_id,
              max_members,
              None,
            );
          }
          if spec.group.is_some() && spec.tunnel_type == TunnelType::Udp {
            return Err(IntraxError::InvalidData(
              "udp tunnel does not support group load balancing".into(),
            ));
          }
          if self.ports.contains(&(tt, p)) {
            return Err(IntraxError::PortConflict { port: p });
          }
          p
        } else {
          if spec.group.is_some() {
            return Err(IntraxError::InvalidData(
              "tcp tunnel group requires explicit public_port".into(),
            ));
          }
          self.alloc_port(tt)?
        };
        let key = TunnelKey {
          tunnel_type: tt,
          selector: TunnelSelector::Port(port),
        };
        if let Some(existing) = self.groups.get_mut(&key) {
          // 自动分配端口理论上不会命中已有组；按 join 规则处理以防竞态。
          return Self::join_existing(
            existing,
            spec,
            owner,
            client_key,
            client_id,
            max_members,
            None,
          );
        }
        self.ports.insert((tt, port));
        let state = TunnelState {
          instance: std::sync::Arc::new(()),
          key: key.clone(),
          spec: spec.clone(),
          owner: owner.into(),
          client_key: client_key.into(),
          client_id: client_id.map(str::to_string),
          active_flows: 0,
        };
        self.groups.insert(
          key.clone(),
          TunnelGroup {
            key: key.clone(),
            spec: spec.clone(),
            members: vec![state],
          },
        );
        Ok(RegisterOutcome {
          key,
          group_created: true,
          member_count: 1,
        })
      }
      TunnelType::Http | TunnelType::Https => {
        let raw_domain = spec.domain.clone().ok_or(IntraxError::MissingDomain)?;
        let domain = normalize_route_domain(&raw_domain)?;
        let key = TunnelKey {
          tunnel_type: spec.tunnel_type,
          selector: TunnelSelector::Domain(domain.clone()),
        };
        if self.groups.contains_key(&key) {
          return self.join_group(
            &key,
            spec,
            owner,
            client_key,
            client_id,
            max_members,
            Some(&domain),
          );
        }
        let state = TunnelState {
          instance: std::sync::Arc::new(()),
          key: key.clone(),
          spec: spec.clone(),
          owner: owner.into(),
          client_key: client_key.into(),
          client_id: client_id.map(str::to_string),
          active_flows: 0,
        };
        self.groups.insert(
          key.clone(),
          TunnelGroup {
            key: key.clone(),
            spec: spec.clone(),
            members: vec![state],
          },
        );
        Ok(RegisterOutcome {
          key,
          group_created: true,
          member_count: 1,
        })
      }
      TunnelType::Ext(_) => Err(IntraxError::InvalidData(
        "extension tunnel types not supported".into(),
      )),
    }
  }

  #[allow(clippy::too_many_arguments)]
  fn join_group(
    &mut self,
    key: &TunnelKey,
    spec: &TunnelSpec,
    owner: &str,
    client_key: &str,
    client_id: Option<&str>,
    max_members: u32,
    domain: Option<&str>,
  ) -> Result<RegisterOutcome, IntraxError> {
    let Some(existing) = self.groups.get_mut(key) else {
      return Err(IntraxError::InvalidData("tunnel group missing".into()));
    };
    Self::join_existing(
      existing,
      spec,
      owner,
      client_key,
      client_id,
      max_members,
      domain,
    )
  }

  fn join_existing(
    existing: &mut TunnelGroup,
    spec: &TunnelSpec,
    owner: &str,
    client_key: &str,
    client_id: Option<&str>,
    max_members: u32,
    domain: Option<&str>,
  ) -> Result<RegisterOutcome, IntraxError> {
    let existing_group = existing.spec.group.as_deref();
    match (existing_group, spec.group.as_deref()) {
      (None, _) => {
        // 未开启 group 的既有隧道保持冲突语义（向后兼容）。
        return Err(match domain {
          Some(d) => IntraxError::DomainConflict {
            domain: d.to_string(),
          },
          None => match &existing.key.selector {
            TunnelSelector::Port(port) => IntraxError::PortConflict { port: *port },
            TunnelSelector::Domain(d) => IntraxError::DomainConflict { domain: d.clone() },
          },
        });
      }
      (Some(_), None) => {
        return Err(match domain {
          Some(d) => IntraxError::DomainConflict {
            domain: d.to_string(),
          },
          None => match &existing.key.selector {
            TunnelSelector::Port(port) => IntraxError::PortConflict { port: *port },
            TunnelSelector::Domain(d) => IntraxError::DomainConflict { domain: d.clone() },
          },
        });
      }
      (Some(old), Some(new)) if old != new => {
        return Err(IntraxError::TunnelGroup(format!(
          "tunnel group mismatch: existing group {old:?}, requested {new:?}"
        )));
      }
      _ => {}
    }
    if existing.spec.tls_terminate != spec.tls_terminate {
      return Err(IntraxError::TunnelGroup(
        "tunnel group members must use the same tls_terminate".into(),
      ));
    }
    if existing.members.iter().any(|m| m.owner == owner) {
      return Err(IntraxError::TunnelGroup(
        "session already registered in this tunnel group".into(),
      ));
    }
    if existing.members.len() as u32 >= max_members {
      return Err(IntraxError::TunnelGroup(format!(
        "tunnel group is full (max_members={max_members})"
      )));
    }
    let state = TunnelState {
      instance: std::sync::Arc::new(()),
      key: existing.key.clone(),
      spec: spec.clone(),
      owner: owner.into(),
      client_key: client_key.into(),
      client_id: client_id.map(str::to_string),
      active_flows: 0,
    };
    existing.members.push(state);
    Ok(RegisterOutcome {
      key: existing.key.clone(),
      group_created: false,
      member_count: existing.members.len(),
    })
  }

  pub fn unregister(&mut self, key: &TunnelKey) -> Option<TunnelState> {
    let group = self.groups.remove(key)?;
    if let TunnelSelector::Port(p) = &key.selector {
      self.ports.remove(&(key.tunnel_type, *p));
    }
    group.members.into_iter().next()
  }

  /// v0.11：移除组内单个成员；返回 (被移除成员, 组是否已空)。
  pub fn unregister_member(&mut self, key: &TunnelKey, owner: &str) -> Option<(TunnelState, bool)> {
    let group = self.groups.get_mut(key)?;
    let idx = group.members.iter().position(|m| m.owner == owner)?;
    let member = group.members.remove(idx);
    let empty = group.members.is_empty();
    if empty {
      self.groups.remove(key);
      if let TunnelSelector::Port(p) = &key.selector {
        self.ports.remove(&(key.tunnel_type, *p));
      }
    }
    Some((member, empty))
  }

  /// compat wrapper: first member.
  pub fn get(&self, key: &TunnelKey) -> Option<&TunnelState> {
    self.groups.get(key).and_then(|g| g.members.first())
  }

  pub fn member(&self, key: &TunnelKey, owner: &str) -> Option<TunnelState> {
    self
      .groups
      .get(key)
      .and_then(|g| g.members.iter().find(|m| m.owner == owner).cloned())
  }

  /// 当前所有成员（克隆）。
  pub fn members(&self, key: &TunnelKey) -> Vec<TunnelState> {
    self
      .groups
      .get(key)
      .map(|g| g.members.clone())
      .unwrap_or_default()
  }

  pub fn groups_snapshot(&self) -> Vec<(TunnelKey, Vec<TunnelState>)> {
    let mut out: Vec<(TunnelKey, Vec<TunnelState>)> = self
      .groups
      .iter()
      .map(|(k, g)| (k.clone(), g.members.clone()))
      .collect();
    out.sort_by(|a, b| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)));
    out
  }

  pub fn is_group(&self, key: &TunnelKey) -> bool {
    self.groups.get(key).is_some_and(|g| g.spec.group.is_some())
  }

  /// 当前所有已注册隧道（每组一个代表状态，供面板元数据展示）。
  pub fn states(&self) -> Vec<TunnelState> {
    let mut v: Vec<TunnelState> = self
      .groups
      .values()
      .filter_map(|g| g.members.first().cloned())
      .collect();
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
      .groups
      .values()
      .filter(|g| g.members.iter().any(|m| m.owner == owner))
      .map(|g| g.key.clone())
      .collect()
  }

  /// 移除某 owner 的全部成员，返回组因此变空的隧道键（供服务端清理路由/监听）。
  pub fn unregister_owner(&mut self, owner: &str) -> Vec<TunnelKey> {
    let mut emptied = Vec::new();
    let keys: Vec<TunnelKey> = self.groups.keys().cloned().collect();
    for key in keys {
      while let Some((_, empty)) = self.unregister_member(&key, owner) {
        if empty {
          emptied.push(key.clone());
          break;
        }
      }
    }
    emptied
  }

  /// v0.11：移除 owner 全部成员并返回被移除成员列表（含组是否变空）用于审计/健康清理。
  pub fn unregister_owner_members(&mut self, owner: &str) -> Vec<(TunnelKey, TunnelState, bool)> {
    let mut out = Vec::new();
    let keys: Vec<TunnelKey> = self.groups.keys().cloned().collect();
    for key in keys {
      while let Some((member, empty)) = self.unregister_member(&key, owner) {
        out.push((key.clone(), member, empty));
        if empty {
          break;
        }
      }
    }
    out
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
      group: None,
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

  fn group_spec(t: TunnelType, port: Option<u16>, domain: Option<&str>, group: &str) -> TunnelSpec {
    let mut s = spec(t, port, domain);
    s.group = Some(group.into());
    s
  }

  #[test]
  fn group_join_mismatch_full_and_member_unregister() {
    let mut r = TunnelRegistry::new();
    let s = group_spec(TunnelType::Http, None, Some("app.example.com"), "web");
    let o1 = r.register_managed(&s, "s1", "c1", Some("c1"), 2).unwrap();
    assert!(o1.group_created);
    assert_eq!(o1.member_count, 1);
    let o2 = r.register_managed(&s, "s2", "c2", Some("c2"), 2).unwrap();
    assert!(!o2.group_created);
    assert_eq!(o2.member_count, 2);
    assert_eq!(o2.key, o1.key);
    assert_eq!(r.members(&o1.key).len(), 2);
    // 满员拒绝
    let full = r
      .register_managed(&s, "s3", "c3", Some("c3"), 2)
      .unwrap_err();
    assert_eq!(full.code(), 15);
    // 组名不一致拒绝
    let other = group_spec(TunnelType::Http, None, Some("app.example.com"), "other");
    let mismatch = r
      .register_managed(&other, "s3", "c3", Some("c3"), 4)
      .unwrap_err();
    assert_eq!(mismatch.code(), 15);
    // 同组 tls_terminate 不一致拒绝
    let mut tls = s.clone();
    tls.tls_terminate = true;
    assert!(r.register_managed(&tls, "s3", "c3", Some("c3"), 4).is_err());
    // 逐个移除成员；组空后才释放路由键
    let (m1, empty) = r.unregister_member(&o1.key, "s1").unwrap();
    assert_eq!(m1.owner, "s1");
    assert!(!empty);
    assert_eq!(r.members(&o1.key).len(), 1);
    let (_, empty2) = r.unregister_member(&o1.key, "s2").unwrap();
    assert!(empty2);
    assert!(r.get(&o1.key).is_none());
    assert!(!r.is_group(&o1.key));
  }

  #[test]
  fn non_group_originals_keep_conflict_semantics() {
    let mut r = TunnelRegistry::new();
    let s = spec(TunnelType::Http, None, Some("plain.example.com"));
    r.register(&s, "c1").unwrap();
    assert_eq!(
      r.register(&s, "c2"),
      Err(IntraxError::DomainConflict {
        domain: "plain.example.com".into()
      })
    );
    let g = group_spec(TunnelType::Http, None, Some("plain.example.com"), "web");
    assert_eq!(
      r.register(&g, "c3"),
      Err(IntraxError::DomainConflict {
        domain: "plain.example.com".into()
      })
    );
  }

  #[test]
  fn tcp_group_requires_explicit_port_and_joins_members() {
    let mut r = TunnelRegistry::new();
    let auto = group_spec(TunnelType::Tcp, None, None, "ssh");
    assert!(r.register(&auto, "c1").is_err());
    let s = group_spec(TunnelType::Tcp, Some(2222), None, "ssh");
    let a = r.register_managed(&s, "c1", "c1", Some("c1"), 4).unwrap();
    let b = r.register_managed(&s, "c2", "c2", Some("c2"), 4).unwrap();
    assert_eq!(a.key, b.key);
    assert!(!b.group_created);
    // 组空后端口释放
    r.unregister_member(&a.key, "c1");
    r.unregister_member(&a.key, "c2");
    assert!(
      r.register(&spec(TunnelType::Tcp, Some(2222), None), "c3")
        .is_ok()
    );
  }
}

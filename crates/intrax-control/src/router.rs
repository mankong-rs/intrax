//! v0.10：HTTP/HTTPS 域名路由表（精确 host / 通配符 `*.suffix` / 路径前缀）。

use std::collections::HashMap;

use intrax_core::tunnel::parse_domain_route;
use intrax_core::{TunnelKey, TunnelSelector, TunnelType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMatch {
  pub key: TunnelKey,
  pub terminate: bool,
}

#[derive(Debug, Default)]
struct HostEntry {
  terminate: bool,
  /// 按路径前缀长度降序排列；None（全路径）排在最后。
  routes: Vec<(Option<String>, TunnelKey)>,
}

#[derive(Debug, Default)]
pub struct Router {
  http: HashMap<String, HostEntry>,
  https: HashMap<String, HostEntry>,
}

fn path_prefix_matches(prefix: &str, path: &str) -> bool {
  path == prefix
    || path
      .strip_prefix(prefix)
      .is_some_and(|rest| rest.starts_with('/'))
}

impl Router {
  fn side(&self, ty: TunnelType) -> Option<&HashMap<String, HostEntry>> {
    match ty {
      TunnelType::Http => Some(&self.http),
      TunnelType::Https => Some(&self.https),
      _ => None,
    }
  }

  fn side_mut(&mut self, ty: TunnelType) -> Option<&mut HashMap<String, HostEntry>> {
    match ty {
      TunnelType::Http => Some(&mut self.http),
      TunnelType::Https => Some(&mut self.https),
      _ => None,
    }
  }

  /// 注册路由；同一 host 下 `tls_terminate` 必须一致（SNI 无法区分路径）。
  pub fn insert(&mut self, key: &TunnelKey, terminate: bool) -> Result<(), String> {
    let TunnelSelector::Domain(domain) = &key.selector else {
      return Err("only domain tunnels use the HTTP router".into());
    };
    let route = parse_domain_route(domain).map_err(|e| e.to_string())?;
    let host = route.host.clone();
    let side = self
      .side_mut(key.tunnel_type)
      .ok_or_else(|| "unsupported tunnel type for HTTP router".to_string())?;
    let entry = side.entry(host.clone()).or_insert_with(|| HostEntry {
      terminate,
      routes: Vec::new(),
    });
    if entry.terminate != terminate {
      return Err(format!(
        "domain {host} already registered with conflicting tls_terminate"
      ));
    }
    if entry.routes.iter().any(|(_, existing)| existing == key) {
      return Err(format!(
        "domain route {} already registered",
        route.route_domain()
      ));
    }
    entry.routes.push((route.path_prefix.clone(), key.clone()));
    entry.routes.sort_by(|a, b| {
      let la = a.0.as_deref().map(str::len).unwrap_or(0);
      let lb = b.0.as_deref().map(str::len).unwrap_or(0);
      lb.cmp(&la)
    });
    Ok(())
  }

  pub fn remove(&mut self, key: &TunnelKey) -> bool {
    let TunnelSelector::Domain(domain) = &key.selector else {
      return false;
    };
    let Ok(route) = parse_domain_route(domain) else {
      return false;
    };
    let Some(side) = self.side_mut(key.tunnel_type) else {
      return false;
    };
    let Some(entry) = side.get_mut(&route.host) else {
      return false;
    };
    let before = entry.routes.len();
    entry.routes.retain(|(_, existing)| existing != key);
    let removed = entry.routes.len() != before;
    if entry.routes.is_empty() {
      side.remove(&route.host);
    }
    removed
  }

  fn lookup_entry<'a>(&'a self, ty: TunnelType, host: &str) -> Option<(&'a HostEntry, usize)> {
    let host = host.to_ascii_lowercase();
    let hosts = self.side(ty)?;
    if let Some(entry) = hosts.get(&host) {
      return Some((entry, 1_000_000 + host.len()));
    }
    let mut best: Option<(&HostEntry, usize)> = None;
    for (pattern, entry) in hosts {
      let Some(suffix) = pattern.strip_prefix("*.") else {
        continue;
      };
      let dot_suffix = format!(".{suffix}");
      if host.len() > dot_suffix.len() && host.ends_with(&dot_suffix) {
        let score = suffix.len();
        if best.as_ref().is_none_or(|(_, s)| score > *s) {
          best = Some((entry, score));
        }
      }
    }
    best
  }

  /// 仅按 Host/SNI 选路（用于 HTTPS 是否终结及兼容查询）；返回该 host 的最长路径前缀路由。
  pub fn route_host(&self, ty: TunnelType, host: &str) -> Option<RouteMatch> {
    let (entry, _) = self.lookup_entry(ty, host)?;
    entry.routes.first().map(|(_, key)| RouteMatch {
      key: key.clone(),
      terminate: entry.terminate,
    })
  }

  /// 按 Host + 请求路径选择最具体路由；精确 host 存在但路径不匹配时不回退通配符。
  pub fn route_request(&self, ty: TunnelType, host: &str, path: &str) -> Option<RouteMatch> {
    let (entry, _) = self.lookup_entry(ty, host)?;
    for (prefix, key) in &entry.routes {
      if prefix
        .as_deref()
        .is_none_or(|p| path_prefix_matches(p, path))
      {
        return Some(RouteMatch {
          key: key.clone(),
          terminate: entry.terminate,
        });
      }
    }
    None
  }

  /// 兼容旧 `route_for(host)`：在 http/https 两侧选择最佳精确/通配符路由（精确优先）。
  pub fn route_any(&self, host: &str) -> Option<RouteMatch> {
    let host = host.to_ascii_lowercase();
    let exact_http = self.http.get(&host).map(|e| (e, true));
    let exact_https = self.https.get(&host).map(|e| (e, false));
    if let Some((entry, _)) = exact_http.or(exact_https) {
      return entry.routes.first().map(|(_, key)| RouteMatch {
        key: key.clone(),
        terminate: entry.terminate,
      });
    }
    let mut best: Option<(RouteMatch, usize)> = None;
    for ty in [TunnelType::Http, TunnelType::Https] {
      if let Some(m) = self.route_host(ty, &host) {
        let score = m
          .key
          .selector
          .clone()
          .domain()
          .and_then(|d| parse_domain_route(&d).ok())
          .map(|r| r.host.len())
          .unwrap_or(0);
        if best.as_ref().is_none_or(|(_, s)| score > *s) {
          best = Some((m, score));
        }
      }
    }
    best.map(|(m, _)| m)
  }
}

trait SelectorDomain {
  fn domain(self) -> Option<String>;
}

impl SelectorDomain for TunnelSelector {
  fn domain(self) -> Option<String> {
    match self {
      TunnelSelector::Domain(d) => Some(d),
      TunnelSelector::Port(_) => None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn key(ty: TunnelType, domain: &str) -> TunnelKey {
    TunnelKey {
      tunnel_type: ty,
      selector: TunnelSelector::Domain(domain.to_string()),
    }
  }

  fn router() -> Router {
    let mut r = Router::default();
    r.insert(&key(TunnelType::Http, "app.example.com"), true)
      .unwrap();
    r.insert(&key(TunnelType::Http, "app.example.com/api"), true)
      .unwrap();
    r.insert(&key(TunnelType::Http, "*.example.com"), true)
      .unwrap();
    r.insert(&key(TunnelType::Https, "secure.other.com"), true)
      .unwrap();
    r
  }

  #[test]
  fn exact_longest_prefix_and_wildcard_precedence() {
    let r = router();
    let base = r
      .route_request(TunnelType::Http, "app.example.com", "/")
      .unwrap();
    assert_eq!(base.key, key(TunnelType::Http, "app.example.com"));

    let api = r
      .route_request(TunnelType::Http, "app.example.com", "/api")
      .unwrap();
    assert_eq!(api.key, key(TunnelType::Http, "app.example.com/api"));

    let api_sub = r
      .route_request(TunnelType::Http, "app.example.com", "/api/v1")
      .unwrap();
    assert_eq!(api_sub.key, key(TunnelType::Http, "app.example.com/api"));

    let near = r
      .route_request(TunnelType::Http, "app.example.com", "/api2")
      .unwrap();
    assert_eq!(near.key, key(TunnelType::Http, "app.example.com"));

    let wildcard = r
      .route_request(TunnelType::Http, "foo.example.com", "/x")
      .unwrap();
    assert_eq!(wildcard.key, key(TunnelType::Http, "*.example.com"));
    assert!(
      r.route_request(TunnelType::Http, "example.com", "/")
        .is_none()
    );
    assert!(
      r.route_request(TunnelType::Http, "badexample.com", "/")
        .is_none()
    );

    // 类型隔离：HTTPS 路由不匹配 HTTP 端口，反之亦然。
    assert!(
      r.route_request(TunnelType::Https, "app.example.com", "/")
        .is_none()
    );
    assert!(
      r.route_request(TunnelType::Http, "secure.other.com", "/")
        .is_none()
    );
    assert!(
      r.route_request(TunnelType::Https, "secure.other.com", "/")
        .is_some()
    );
  }

  #[test]
  fn exact_host_without_path_match_does_not_fall_back_to_wildcard() {
    let mut r = Router::default();
    r.insert(&key(TunnelType::Http, "*.example.com"), false)
      .unwrap();
    r.insert(&key(TunnelType::Http, "app.example.com/docs"), false)
      .unwrap();
    assert!(
      r.route_request(TunnelType::Http, "app.example.com", "/other")
        .is_none()
    );
    assert!(
      r.route_request(TunnelType::Http, "other.example.com", "/other")
        .is_some()
    );
  }

  #[test]
  fn termination_conflict_is_rejected_and_remove_cleans_up() {
    let mut r = Router::default();
    let a = key(TunnelType::Https, "h.example.com/a");
    let b = key(TunnelType::Https, "h.example.com/b");
    r.insert(&a, true).unwrap();
    assert!(r.insert(&b, false).is_err());
    assert!(r.remove(&a));
    assert!(r.route_host(TunnelType::Https, "h.example.com").is_none());
    r.insert(&b, false).unwrap();
    assert!(r.insert(&a, true).is_err());
  }

  #[test]
  fn wildcard_longest_suffix_wins() {
    let mut r = Router::default();
    r.insert(&key(TunnelType::Http, "*.example.com"), true)
      .unwrap();
    r.insert(&key(TunnelType::Http, "*.sub.example.com"), true)
      .unwrap();
    let m = r
      .route_request(TunnelType::Http, "a.sub.example.com", "/")
      .unwrap();
    assert_eq!(m.key, key(TunnelType::Http, "*.sub.example.com"));
  }

  #[test]
  fn route_any_prefers_exact_host() {
    let r = router();
    let exact = r.route_any("app.example.com").unwrap();
    assert_eq!(exact.key, key(TunnelType::Http, "app.example.com/api"));
    let wild = r.route_any("foo.example.com").unwrap();
    assert_eq!(wild.key, key(TunnelType::Http, "*.example.com"));
  }
}

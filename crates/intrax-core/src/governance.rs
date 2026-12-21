//! Management permissions shared by config, API authentication and resource handlers.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceScope {
  #[serde(default)]
  pub services: Vec<String>,
  #[serde(default)]
  pub clients: Vec<String>,
  #[serde(default)]
  pub domains: Vec<String>,
  #[serde(default)]
  pub ports: Vec<u16>,
}

impl ServiceScope {
  pub fn validate(&self) -> Result<(), String> {
    if self.services.len() > 128
      || self.clients.len() > 128
      || self.domains.len() > 128
      || self.ports.len() > 128
    {
      return Err("service scope exceeds 128 entries per field".into());
    }
    if self
      .services
      .iter()
      .any(|s| !crate::msg::valid_remote_service_id(s))
    {
      return Err("service scope contains invalid service id".into());
    }
    for id in &self.clients {
      crate::validate_client_id(id).map_err(|e| e.to_string())?;
    }
    for domain in &self.domains {
      if !valid_domain(domain) {
        return Err("service scope domains must be lowercase DNS names".into());
      }
    }
    if self.ports.contains(&0) {
      return Err("service scope ports must be nonzero".into());
    }
    Ok(())
  }

  pub fn contains(&self, id: &str) -> bool {
    self.services.iter().any(|s| s == id)
  }

  pub fn permits_target(&self, client: &str, domain: Option<&str>, port: Option<u16>) -> bool {
    if !self.clients.iter().any(|c| c == client) {
      return false;
    }
    match (domain, port) {
      (Some(domain), None) => {
        let host = domain.split('/').next().unwrap_or("");
        valid_domain(host)
          && self
            .domains
            .iter()
            .any(|zone| host == zone || host.strip_suffix(zone).is_some_and(|p| p.ends_with('.')))
      }
      (None, Some(port)) => self.ports.contains(&port),
      _ => false,
    }
  }
}

fn valid_domain(s: &str) -> bool {
  !s.is_empty()
    && s.len() <= 253
    && s.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
          .bytes()
          .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardBinding {
  pub name: String,
  #[serde(default)]
  pub subject: Option<String>,
  #[serde(default)]
  pub group: Option<String>,
  pub role: crate::config::DashboardRole,
  #[serde(default)]
  pub scope: Option<ServiceScope>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DashboardConfig {
  pub public_url: String,
  pub oidc: crate::config::OidcConfig,
  pub bindings: Vec<DashboardBinding>,
}

impl DashboardConfig {
  pub fn validate(&self) -> Result<(), String> {
    self.oidc.validate().map_err(|e| e.to_string())?;
    if self.oidc.enabled {
      let host = self
        .public_url
        .strip_prefix("https://")
        .or_else(|| self.public_url.strip_prefix("http://"))
        .ok_or("dashboard.public_url must be an explicit http(s) origin")?;
      if host.is_empty()
        || host.bytes().any(|b| {
          b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        })
      {
        return Err("dashboard.public_url must contain only scheme and authority".into());
      }
      if !self.public_url.starts_with("https://")
        && !matches!(host.split(':').next(), Some("127.0.0.1" | "localhost"))
      {
        return Err("dashboard.public_url requires HTTPS outside loopback".into());
      }
      if self.bindings.is_empty() {
        return Err("dashboard OIDC requires explicit identity bindings".into());
      }
    }
    if self.bindings.len() > 128 {
      return Err("dashboard bindings exceed 128".into());
    }
    let mut names = std::collections::BTreeSet::new();
    for b in &self.bindings {
      crate::validate_client_id(&b.name).map_err(|e| e.to_string())?;
      if !names.insert(&b.name)
        || b.subject.is_some() == b.group.is_some()
        || b
          .subject
          .as_ref()
          .or(b.group.as_ref())
          .is_none_or(|s| s.is_empty() || s.len() > 256)
      {
        return Err(
          "dashboard binding requires a unique name and exactly one nonempty subject/group".into(),
        );
      }
      if b.role == crate::config::DashboardRole::Operator && b.scope.is_none() {
        return Err("operator binding requires service scope".into());
      }
      if b.role == crate::config::DashboardRole::Admin && b.scope.is_some() {
        return Err("admin binding cannot have scope".into());
      }
      if let Some(scope) = &b.scope {
        scope.validate()?;
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn scope_requires_explicit_resources_and_target_constraints() {
    let s = ServiceScope {
      services: vec!["web".into()],
      clients: vec!["connector".into()],
      domains: vec!["example.com".into()],
      ports: vec![5432],
    };
    s.validate().unwrap();
    assert!(s.contains("web"));
    assert!(!s.contains("other"));
    assert!(s.permits_target("connector", Some("app.example.com/path"), None));
    assert!(!s.permits_target("connector", Some("badexample.com"), None));
    assert!(!s.permits_target("connector", Some("*.example.com"), None));
    assert!(!s.permits_target("other", Some("app.example.com"), None));
    assert!(s.permits_target("connector", None, Some(5432)));
    assert!(!s.permits_target("connector", None, Some(22)));
    assert!(!ServiceScope::default().contains("web"));
  }
  #[test]
  fn malformed_scopes_are_rejected() {
    for domain in [
      "*.example.com",
      "EXAMPLE.COM",
      ".example.com",
      "example.com/",
      "-example.com",
    ] {
      assert!(
        ServiceScope {
          domains: vec![domain.into()],
          ..Default::default()
        }
        .validate()
        .is_err()
      );
    }
  }
}

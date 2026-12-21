//! Independent management OIDC sessions and explicit role bindings.
use axum::http::{HeaderMap, Method};
use intrax_control::oidc::{OidcService, SessionIdentity};
use intrax_core::config::DashboardRole;
use intrax_core::governance::DashboardConfig;
use intrax_dashboard_web::{AuthRole, AuthState, Principal};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

pub const CALLBACK: &str = "/auth/oidc/callback";
pub const SESSION_COOKIE: &str = "intrax_admin_session";
pub const STATE_COOKIE: &str = "intrax_admin_login";

struct BrowserSession {
  csrf: String,
  epoch: u64,
}
struct Settings {
  cfg: DashboardConfig,
  oidc: OidcService,
}
pub struct ManagementAuth {
  settings: RwLock<Settings>,
  tokens: RwLock<Option<Arc<intrax_control::dashboard_tokens::DashboardTokens>>>,
  sessions: Mutex<HashMap<String, BrowserSession>>,
}

pub fn random_secret() -> Result<String, &'static str> {
  let mut bytes = [0u8; 32];
  SystemRandom::new()
    .fill(&mut bytes)
    .map_err(|_| "random source unavailable")?;
  Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Reject duplicate session cookies instead of accepting ambiguous browser state.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
  let mut found = None;
  for line in headers.get_all(axum::http::header::COOKIE) {
    for part in line.to_str().ok()?.split(';') {
      let Some((key, value)) = part.trim().split_once('=') else {
        continue;
      };
      if key == name {
        if found.is_some() || value.is_empty() {
          return None;
        }
        found = Some(value.to_owned());
      }
    }
  }
  found
}

impl ManagementAuth {
  pub fn new(cfg: DashboardConfig) -> Arc<Self> {
    Arc::new(Self {
      tokens: RwLock::new(None),
      settings: RwLock::new(Settings {
        oidc: OidcService::new(cfg.oidc.clone()),
        cfg,
      }),
      sessions: Mutex::new(HashMap::new()),
    })
  }

  pub fn configure(self: &Arc<Self>, cfg: DashboardConfig, auth: &AuthState) {
    *self.settings.write().unwrap_or_else(|e| e.into_inner()) = Settings {
      oidc: OidcService::new(cfg.oidc.clone()),
      cfg,
    };
    self
      .sessions
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clear();
    self.install(auth);
  }

  pub fn install(self: &Arc<Self>, auth: &AuthState) {
    if !self.snapshot().0.oidc.enabled
      && self.tokens().is_none_or(|tokens| tokens.list().is_empty())
    {
      auth.set_external(None);
      return;
    }
    let manager = self.clone();
    let state = auth.clone();
    // The watch receiver invalidates sessions when credentials or bindings change.
    let epoch = state.subscribe_epoch();
    auth.set_external(Some(Arc::new(move |headers, method| {
      manager.authenticate(headers, method, *epoch.borrow())
    })));
  }

  pub fn set_tokens(&self, tokens: Arc<intrax_control::dashboard_tokens::DashboardTokens>) {
    *self.tokens.write().unwrap_or_else(|e| e.into_inner()) = Some(tokens);
  }

  pub fn tokens(&self) -> Option<Arc<intrax_control::dashboard_tokens::DashboardTokens>> {
    self
      .tokens
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }

  pub fn snapshot(&self) -> (DashboardConfig, OidcService) {
    let s = self.settings.read().unwrap_or_else(|e| e.into_inner());
    (s.cfg.clone(), s.oidc.clone())
  }

  pub fn principal(cfg: &DashboardConfig, identity: &SessionIdentity) -> Option<Principal> {
    let matches: Vec<_> = cfg
      .bindings
      .iter()
      .filter(|b| {
        b.subject.as_ref().is_some_and(|s| s == &identity.subject)
          || b
            .group
            .as_ref()
            .is_some_and(|g| identity.groups.contains(g))
      })
      .collect();
    // Ambiguous assignments fail closed, avoiding implicit role precedence.
    let [binding] = matches.as_slice() else {
      return None;
    };
    Some(Principal {
      name: binding.name.clone(),
      role: match binding.role {
        DashboardRole::Viewer => AuthRole::Viewer,
        DashboardRole::Operator => AuthRole::Operator,
        DashboardRole::Admin => AuthRole::Admin,
      },
      scope: binding.scope.clone(),
      expires_at: None,
      csrf_token: None,
    })
  }

  pub fn create_session(&self, id: &str, now: u64, epoch: u64) -> Result<(), &'static str> {
    let (_, oidc) = self.snapshot();
    let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
    sessions.retain(|id, _| oidc.validate_session(id, now));
    if sessions.len() >= 4096 {
      return Err("session capacity");
    }
    sessions.insert(
      id.to_owned(),
      BrowserSession {
        csrf: random_secret()?,
        epoch,
      },
    );
    Ok(())
  }

  pub fn authenticate(
    &self,
    headers: &HeaderMap,
    method: &Method,
    epoch: u64,
  ) -> Option<Principal> {
    if let Some(header) = headers.get("authorization") {
      let token = header.to_str().ok()?.strip_prefix("Bearer ")?;
      let view = self.tokens()?.authenticate(token, super::now_ts())?;
      return Some(Principal {
        name: view.name,
        role: match view.role {
          DashboardRole::Admin => AuthRole::Admin,
          DashboardRole::Operator => AuthRole::Operator,
          DashboardRole::Viewer => AuthRole::Viewer,
        },
        scope: view.scope,
        expires_at: Some(view.expires_at),
        csrf_token: None,
      });
    }
    let id = cookie(headers, SESSION_COOKIE)?;
    let now = super::now_ts();
    let (cfg, oidc) = self.snapshot();
    let identity = oidc.session_identity(&id, now)?;
    let mut principal = Self::principal(&cfg, &identity)?;
    let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
    let session = sessions.get(&id)?;
    if session.epoch != epoch {
      return None;
    }
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
      let csrf = headers.get("x-csrf-token")?.to_str().ok()?;
      if !intrax_core::constant_time_eq(csrf.as_bytes(), session.csrf.as_bytes())
        || headers.get("origin")?.to_str().ok()? != cfg.public_url
      {
        return None;
      }
    }
    principal.expires_at = oidc.session_expires_at(&id);
    principal.csrf_token = Some(session.csrf.clone());
    Some(principal)
  }

  pub fn logout(&self, id: &str) {
    self
      .sessions
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(id);
    self
      .snapshot()
      .1
      .logout(id, std::net::Ipv4Addr::LOCALHOST.into(), super::now_ts());
  }

  pub fn cookie_header(&self, name: &str, value: &str, max_age: u64) -> String {
    let secure = if self.snapshot().0.public_url.starts_with("https://") {
      "; Secure"
    } else {
      ""
    };
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn bindings_require_an_unambiguous_verified_identity() {
    use intrax_core::governance::DashboardBinding;
    let b = DashboardBinding {
      name: "alice".into(),
      subject: Some("sub-1".into()),
      group: None,
      role: DashboardRole::Admin,
      scope: None,
    };
    let mut cfg = DashboardConfig {
      bindings: vec![b.clone()],
      ..Default::default()
    };
    let identity = SessionIdentity {
      subject: "sub-1".into(),
      email: None,
      groups: vec![],
    };
    assert_eq!(
      ManagementAuth::principal(&cfg, &identity).unwrap().role,
      AuthRole::Admin
    );
    cfg.bindings.push(DashboardBinding {
      name: "other".into(),
      ..b
    });
    assert!(ManagementAuth::principal(&cfg, &identity).is_none());
    cfg.bindings.clear();
    assert!(ManagementAuth::principal(&cfg, &identity).is_none());
  }
  #[test]
  fn duplicate_cookies_and_missing_cookies_are_rejected() {
    let mut headers = HeaderMap::new();
    assert_eq!(cookie(&headers, SESSION_COOKIE), None);
    headers.insert(
      "cookie",
      "intrax_admin_session=one; intrax_admin_session=two"
        .parse()
        .unwrap(),
    );
    assert_eq!(cookie(&headers, SESSION_COOKIE), None);
  }
}

//! Durable management API tokens. Only salted digests are persisted.
use intrax_core::config::DashboardRole;
use intrax_core::governance::ServiceScope;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenView {
  pub id: String,
  pub name: String,
  pub role: DashboardRole,
  pub scope: Option<ServiceScope>,
  pub expires_at: u64,
  pub revoked: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
  view: TokenView,
  salt: String,
  digest: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenFile {
  version: u32,
  tokens: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDashboardToken {
  pub name: String,
  pub role: DashboardRole,
  pub scope: Option<ServiceScope>,
  pub expires_at: u64,
}

pub struct DashboardTokens {
  path: PathBuf,
  file: Mutex<TokenFile>,
}
impl DashboardTokens {
  pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
    let path = path.into();
    let file: TokenFile = if path.exists() {
      serde_json::from_slice(&std::fs::read(&path).map_err(|_| "read dashboard token registry")?)
        .map_err(|_| "invalid dashboard token registry")?
    } else {
      TokenFile {
        version: 1,
        tokens: vec![],
      }
    };
    if file.version != 1 || file.tokens.len() > 1024 {
      return Err("unsupported dashboard token registry".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for record in &file.tokens {
      Self::validate(
        &NewDashboardToken {
          name: record.view.name.clone(),
          role: record.view.role,
          scope: record.view.scope.clone(),
          expires_at: record.view.expires_at,
        },
        0,
      )?;
      if record.view.id.len() != 32
        || !record.view.id.bytes().all(|b| b.is_ascii_hexdigit())
        || !ids.insert(&record.view.id)
        || record.salt.len() != 64
        || !record.salt.bytes().all(|b| b.is_ascii_hexdigit())
        || record.digest.len() != 64
        || !record.digest.bytes().all(|b| b.is_ascii_hexdigit())
      {
        return Err("invalid dashboard token record".into());
      }
    }
    Ok(Self {
      path,
      file: Mutex::new(file),
    })
  }
  fn validate(input: &NewDashboardToken, now: u64) -> Result<(), String> {
    intrax_core::validate_client_id(&input.name).map_err(|e| e.to_string())?;
    if input.expires_at <= now {
      return Err("token expiry must be in the future".into());
    }
    if input.role == DashboardRole::Operator && input.scope.is_none()
      || input.role == DashboardRole::Admin && input.scope.is_some()
    {
      return Err("operator requires scope; admin requires global access".into());
    }
    if let Some(scope) = &input.scope {
      scope.validate()?;
    }
    Ok(())
  }
  fn save(path: &Path, file: &TokenFile) -> Result<(), String> {
    crate::client_auth::write_atomic(
      path,
      &serde_json::to_string_pretty(file).map_err(|e| e.to_string())?,
    )
  }
  pub fn list(&self) -> Vec<TokenView> {
    self
      .file
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .tokens
      .iter()
      .map(|r| r.view.clone())
      .collect()
  }
  pub fn create(&self, input: NewDashboardToken, now: u64) -> Result<(TokenView, String), String> {
    Self::validate(&input, now)?;
    let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
    if file.tokens.len() >= 1024 {
      return Err("dashboard token capacity reached".into());
    }
    let random = crate::client_auth::generate_client_token()?;
    let salt = ring::digest::digest(&ring::digest::SHA256, random.as_bytes())
      .as_ref()
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect::<String>();
    let id = salt[..32].to_owned();
    let secret = crate::client_auth::generate_client_token()?;
    let token = format!("itx_{id}.{secret}");
    let record = Record {
      view: TokenView {
        id,
        name: input.name,
        role: input.role,
        scope: input.scope,
        expires_at: input.expires_at,
        revoked: false,
      },
      digest: crate::client_auth::hash_token(salt.as_bytes(), &token),
      salt,
    };
    let mut next = file.clone();
    next.tokens.push(record.clone());
    Self::save(&self.path, &next)?;
    *file = next;
    Ok((record.view, token))
  }
  pub fn revoke(&self, id: &str) -> Result<(), String> {
    let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
    let mut next = file.clone();
    let record = next
      .tokens
      .iter_mut()
      .find(|r| r.view.id == id)
      .ok_or("token not found")?;
    record.view.revoked = true;
    Self::save(&self.path, &next)?;
    *file = next;
    Ok(())
  }
  pub fn authenticate(&self, token: &str, now: u64) -> Option<TokenView> {
    let id = token.strip_prefix("itx_")?.split_once('.')?.0;
    let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
    let record = file
      .tokens
      .iter()
      .find(|r| r.view.id == id && !r.view.revoked && r.view.expires_at > now)?;
    let digest = crate::client_auth::hash_token(record.salt.as_bytes(), token);
    intrax_core::constant_time_eq(digest.as_bytes(), record.digest.as_bytes())
      .then(|| record.view.clone())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn persistent_digest_expiry_and_revocation() {
    let path = std::env::temp_dir().join(format!(
      "intrax-admin-tokens-{}-{}.json",
      std::process::id(),
      crate::client_auth::generate_client_token().unwrap()
    ));
    let registry = DashboardTokens::open(&path).unwrap();
    let (view, token) = registry
      .create(
        NewDashboardToken {
          name: "ci".into(),
          role: DashboardRole::Viewer,
          scope: Some(ServiceScope::default()),
          expires_at: 100,
        },
        1,
      )
      .unwrap();
    assert!(!std::fs::read_to_string(&path).unwrap().contains(&token));
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }
    let registry = DashboardTokens::open(&path).unwrap();
    assert!(registry.authenticate(&token, 99).is_some());
    assert!(registry.authenticate(&token, 100).is_none());
    assert!(registry.authenticate(&(token.clone() + "x"), 1).is_none());
    registry.revoke(&view.id).unwrap();
    assert!(registry.authenticate(&token, 1).is_none());
    assert!(
      DashboardTokens::open(&path)
        .unwrap()
        .authenticate(&token, 1)
        .is_none()
    );
    std::fs::remove_file(path).unwrap();
  }
}

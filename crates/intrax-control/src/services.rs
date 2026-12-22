//! v0.17 服务目录：统一管理服务端托管的隧道配置、访问策略与远程下发状态。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use intrax_core::config::{TunnelAccessRule, UpstreamPoolToggle, UpstreamScheme};
use intrax_core::msg::{RemoteConfigResult, RemoteTunnel, valid_remote_service_id};
use intrax_core::tunnel::{TunnelKey, TunnelSelector, normalize_route_domain};
use intrax_core::{DataTransport, FlowRoutingPolicy, TrafficClass, TunnelSpec, TunnelType};
use serde::{Deserialize, Serialize};

pub const SERVICES_FILE_VERSION: u32 = 1;
pub const MAX_SERVICES: usize = 128;
const MAX_NAME_LEN: usize = 128;

fn default_upstream_scheme() -> String {
  "http".into()
}

fn default_data_transport() -> String {
  "auto".into()
}

fn default_traffic_class() -> String {
  "standard".into()
}

fn default_upstream_pool() -> String {
  "off".into()
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 服务端托管服务定义。字段与面板/CLI/JSON 文件共用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedService {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub publication: Option<crate::service_publication::ServicePublication>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub health: Option<crate::service_health::ServiceHealthConfig>,
  pub id: String,
  #[serde(default)]
  pub name: String,
  pub client_id: String,
  pub tunnel_type: String,
  pub local_host: String,
  pub local_port: u16,
  #[serde(default)]
  pub public_port: Option<u16>,
  #[serde(default)]
  pub domain: Option<String>,
  #[serde(default)]
  pub tls_terminate: bool,
  #[serde(default)]
  pub group: Option<String>,
  #[serde(default)]
  pub allow_cidrs: Vec<String>,
  #[serde(default)]
  pub deny_cidrs: Vec<String>,
  #[serde(default = "default_upstream_scheme")]
  pub upstream_scheme: String,
  #[serde(default)]
  pub upstream_sni: Option<String>,
  #[serde(default)]
  pub upstream_ca_cert_path: Option<String>,
  #[serde(default)]
  pub proxy_protocol: Option<bool>,
  /// v0.19：`auto|mux|direct`，控制数据面传输选择。
  #[serde(default = "default_data_transport")]
  pub data_transport: String,
  /// v0.19：`standard|interactive|bulk`，用于路由和观测。
  #[serde(default = "default_traffic_class")]
  pub traffic_class: String,
  /// v0.19：HTTP/HTTPS 终止服务的上游连接复用池是否开启。
  #[serde(default = "default_upstream_pool")]
  pub upstream_pool: String,
}

impl ManagedService {
  pub fn tunnel_type(&self) -> Result<TunnelType, String> {
    match self.tunnel_type.as_str() {
      "tcp" => Ok(TunnelType::Tcp),
      "http" => Ok(TunnelType::Http),
      "https" => Ok(TunnelType::Https),
      other => Err(format!(
        "service {}: tunnel_type must be tcp|http|https (got {other:?})",
        self.id
      )),
    }
  }

  pub fn tunnel_spec(&self) -> Result<TunnelSpec, String> {
    let ty = self.tunnel_type()?;
    let domain = match ty {
      TunnelType::Http | TunnelType::Https => {
        let raw = self
          .domain
          .as_deref()
          .ok_or_else(|| format!("service {}: domain is required for http/https", self.id))?;
        Some(normalize_route_domain(raw).map_err(|e| format!("service {}: {e}", self.id))?)
      }
      TunnelType::Tcp => None,
      _ => None,
    };
    let spec = TunnelSpec {
      tunnel_type: ty,
      local_host: self.local_host.trim().to_string(),
      local_port: self.local_port,
      public_port: self.public_port,
      domain,
      tls_terminate: self.tls_terminate,
      group: self.group.clone(),
      extra: Vec::new(),
    }
    .with_flow_policy(self.flow_policy()?);
    spec
      .validate()
      .map_err(|e| format!("service {}: {e}", display_id(&self.id)))?;
    if ty == TunnelType::Tcp && spec.public_port.is_none() {
      return Err(format!(
        "service {}: tcp service requires public_port",
        self.id
      ));
    }
    Ok(spec)
  }

  pub fn tunnel_key(&self) -> Result<TunnelKey, String> {
    let spec = self.tunnel_spec()?;
    let selector = match spec.tunnel_type {
      TunnelType::Tcp => TunnelSelector::Port(
        spec
          .public_port
          .ok_or_else(|| format!("service {}: tcp service requires public_port", self.id))?,
      ),
      TunnelType::Http | TunnelType::Https => TunnelSelector::Domain(
        spec
          .domain
          .clone()
          .ok_or_else(|| format!("service {}: domain is required", self.id))?,
      ),
      _ => return Err(format!("service {}: unsupported tunnel type", self.id)),
    };
    Ok(TunnelKey {
      tunnel_type: spec.tunnel_type,
      selector,
    })
  }

  /// 服务在隧道键命名空间中的 id，例如 `tcp:16443` / `http:pve.apps.example.com`。
  pub fn key_id(&self) -> Result<String, String> {
    Ok(crate::server::metrics_id(&self.tunnel_key()?))
  }

  pub fn access_rule(&self) -> Result<TunnelAccessRule, String> {
    let scheme = match self.upstream_scheme.as_str() {
      "http" => UpstreamScheme::Http,
      "https" => UpstreamScheme::Https,
      other => {
        return Err(format!(
          "service {}: upstream_scheme must be http|https (got {other:?})",
          self.id
        ));
      }
    };
    let upstream_pool = match self.upstream_pool.as_str() {
      "off" => UpstreamPoolToggle::Off,
      "on" => UpstreamPoolToggle::On,
      other => {
        return Err(format!(
          "service {}: upstream_pool must be off|on (got {other:?})",
          self.id
        ));
      }
    };
    Ok(TunnelAccessRule {
      allow_cidrs: self.allow_cidrs.clone(),
      deny_cidrs: self.deny_cidrs.clone(),
      upstream_scheme: scheme,
      upstream_sni: self.upstream_sni.clone(),
      upstream_ca_cert_path: self.upstream_ca_cert_path.clone(),
      upstream_pool,
      proxy_protocol: self.proxy_protocol,
      ..TunnelAccessRule::default()
    })
  }

  pub fn flow_policy(&self) -> Result<FlowRoutingPolicy, String> {
    let data_transport = DataTransport::parse(&self.data_transport).ok_or_else(|| {
      format!(
        "service {}: data_transport must be auto|mux|direct (got {:?})",
        self.id, self.data_transport
      )
    })?;
    let traffic_class = TrafficClass::parse(&self.traffic_class).ok_or_else(|| {
      format!(
        "service {}: traffic_class must be standard|interactive|bulk (got {:?})",
        self.id, self.traffic_class
      )
    })?;
    Ok(FlowRoutingPolicy {
      data_transport,
      traffic_class,
    })
  }

  /// 完整校验（含服务 id/client_id/名称、隧道目标、访问策略、CA 文件路径限制）。
  pub fn validate(&self, cert_dir: &Path) -> Result<(), String> {
    if let Some(publication) = &self.publication {
      publication.validate(self)?;
    }
    if let Some(cfg) = &self.health {
      cfg.validate(self)?;
    }
    if !valid_remote_service_id(&self.id) {
      return Err(format!(
        "service id {:?} invalid (1..=64 ASCII [A-Za-z0-9._-])",
        self.id
      ));
    }
    if self.name.len() > MAX_NAME_LEN
      || self
        .name
        .chars()
        .any(|c| c.is_control() || c == '\n' || c == '\r')
    {
      return Err(format!(
        "service {}: name must be <= {MAX_NAME_LEN} chars without control characters",
        self.id
      ));
    }
    intrax_core::validate_client_id(&self.client_id)
      .map_err(|e| format!("service {}: client_id: {e}", self.id))?;
    let _ = self.tunnel_spec()?;
    if self.upstream_pool == "on" {
      let ty = self.tunnel_type()?;
      if !(ty == TunnelType::Http || (ty == TunnelType::Https && self.tls_terminate)) {
        return Err(format!(
          "service {}: upstream_pool=\"on\" requires an HTTP/HTTPS-terminating service",
          self.id
        ));
      }
    }
    let key_id = self.key_id()?;
    let rule = self.access_rule()?;
    rule
      .validate(&key_id)
      .map_err(|e| format!("service {}: {e}", self.id))?;
    if let Some(ca) = self.upstream_ca_cert_path.as_deref() {
      validate_ca_path(ca, cert_dir, &self.id)?;
    }
    Ok(())
  }
}

fn display_id(id: &str) -> &str {
  if id.is_empty() { "<new>" } else { id }
}

fn validate_ca_path(raw: &str, cert_dir: &Path, id: &str) -> Result<(), String> {
  if raw.trim().is_empty() || raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
    return Err(format!("service {id}: invalid upstream_ca_cert_path"));
  }
  let p = Path::new(raw);
  if !p.is_absolute() {
    return Err(format!(
      "service {id}: upstream_ca_cert_path must be absolute and inside {}",
      cert_dir.display()
    ));
  }
  if p
    .components()
    .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
  {
    return Err(format!(
      "service {id}: upstream_ca_cert_path must not contain . or .. components"
    ));
  }
  let canon_dir = std::fs::canonicalize(cert_dir).map_err(|e| {
    format!(
      "service {id}: certificate directory {} unavailable: {e}",
      cert_dir.display()
    )
  })?;
  let canon = std::fs::canonicalize(p)
    .map_err(|e| format!("service {id}: upstream_ca_cert_path {raw}: {e}"))?;
  if !canon.starts_with(&canon_dir) {
    return Err(format!(
      "service {id}: upstream_ca_cert_path must be inside certificate directory {}",
      cert_dir.display()
    ));
  }
  if !canon.is_file() {
    return Err(format!("service {id}: upstream_ca_cert_path is not a file"));
  }
  intrax_io::cert::load_cert_chain(&canon)
    .map_err(|e| format!("service {id}: invalid upstream CA certificate: {e}"))?;
  Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceFile {
  pub version: u32,
  pub revision: u64,
  pub services: Vec<ManagedService>,
}

impl Default for ServiceFile {
  fn default() -> Self {
    Self {
      version: SERVICES_FILE_VERSION,
      revision: 0,
      services: Vec::new(),
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CatalogState {
  revision: u64,
  services: BTreeMap<String, ManagedService>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRejectionInfo {
  pub service_id: String,
  pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfigResultInfo {
  #[serde(skip)]
  pub owner: Option<String>,
  pub revision: u64,
  pub applied: Vec<String>,
  pub rejected: Vec<RemoteRejectionInfo>,
  pub received_at: u64,
}

/// 服务目录：文件持久化（0600 原子写）+ 进程内查询 + 最近远程应用结果。
pub struct ServiceCatalog {
  pub publication: std::sync::Arc<crate::service_publication::PublicationRuntime>,
  pub health: std::sync::Arc<crate::service_health::ServiceHealthRuntime>,
  path: PathBuf,
  cert_dir: PathBuf,
  state: RwLock<CatalogState>,
  results: RwLock<BTreeMap<String, RemoteConfigResultInfo>>,
}

impl ServiceCatalog {
  pub fn open(path: impl Into<PathBuf>, cert_dir: impl Into<PathBuf>) -> Result<Self, String> {
    let path = path.into();
    let cert_dir = cert_dir.into();
    let state = if path.exists() {
      let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
      let file: ServiceFile =
        serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
      if file.version != SERVICES_FILE_VERSION {
        return Err(format!(
          "unsupported services file version {} (expected {SERVICES_FILE_VERSION})",
          file.version
        ));
      }
      let mut services = BTreeMap::new();
      let mut keys = BTreeSet::new();
      for svc in file.services {
        svc.validate(&cert_dir)?;
        if services.contains_key(&svc.id) {
          return Err(format!("duplicate service id {:?}", svc.id));
        }
        let key = svc.key_id()?;
        if !keys.insert(key.clone()) {
          return Err(format!("duplicate service tunnel key {key}"));
        }
        services.insert(svc.id.clone(), svc);
      }
      CatalogState {
        revision: file.revision,
        services,
      }
    } else {
      CatalogState::default()
    };
    Ok(Self {
      publication: std::sync::Arc::new(crate::service_publication::PublicationRuntime::open(
        path.with_file_name("service-publication.json"),
      )?),
      health: Default::default(),
      path,
      cert_dir,
      state: RwLock::new(state),
      results: RwLock::new(BTreeMap::new()),
    })
  }

  pub fn path(&self) -> &Path {
    &self.path
  }

  fn read(&self) -> RwLockReadGuard<'_, CatalogState> {
    self.state.read().unwrap_or_else(|e| e.into_inner())
  }

  fn write(&self) -> RwLockWriteGuard<'_, CatalogState> {
    self.state.write().unwrap_or_else(|e| e.into_inner())
  }

  pub fn snapshot(&self) -> (u64, Vec<ManagedService>) {
    let state = self.read();
    (state.revision, state.services.values().cloned().collect())
  }

  pub fn revision(&self) -> u64 {
    self.read().revision
  }

  pub fn list(&self) -> Vec<ManagedService> {
    self.read().services.values().cloned().collect()
  }

  pub fn get(&self, id: &str) -> Option<ManagedService> {
    self.read().services.get(id).cloned()
  }

  pub fn access_rule_for_key(&self, key_id: &str) -> Option<TunnelAccessRule> {
    for svc in self.read().services.values() {
      if svc.key_id().ok().as_deref() == Some(key_id) {
        return svc.access_rule().ok();
      }
    }
    None
  }

  /// 某客户端的完整期望服务列表（按 id 排序）。
  pub fn remote_config_for(&self, client_id: &str) -> (u64, Vec<RemoteTunnel>) {
    let state = self.read();
    let mut services: Vec<RemoteTunnel> = Vec::new();
    for svc in state.services.values() {
      if svc.client_id != client_id {
        continue;
      }
      if let Ok(spec) = svc.tunnel_spec() {
        services.push(RemoteTunnel {
          service_id: svc.id.clone(),
          spec,
        });
      }
    }
    (state.revision, services)
  }

  pub fn record_result(&self, client_id: &str, result: &RemoteConfigResult) {
    self.record_session_result(client_id, None, result);
  }

  pub fn record_session_result(
    &self,
    client_id: &str,
    owner: Option<&str>,
    result: &RemoteConfigResult,
  ) {
    if owner.is_some() && result.revision != self.revision() {
      return;
    }
    let mut results = self.results.write().unwrap_or_else(|e| e.into_inner());
    if results.get(client_id).is_some_and(|previous| {
      previous.owner.as_deref() == owner && previous.revision > result.revision
    }) {
      return;
    }
    if results.len() > 1024 && !results.contains_key(client_id) {
      let oldest = results
        .iter()
        .min_by_key(|(_, v)| v.received_at)
        .map(|(k, _)| k.clone());
      if let Some(k) = oldest {
        results.remove(&k);
      }
    }
    results.insert(
      client_id.to_string(),
      RemoteConfigResultInfo {
        owner: owner.map(str::to_owned),
        revision: result.revision,
        applied: result.applied.clone(),
        rejected: result
          .rejected
          .iter()
          .map(|r| RemoteRejectionInfo {
            service_id: r.service_id.clone(),
            reason: r.reason.clone(),
          })
          .collect(),
        received_at: now_unix(),
      },
    );
  }

  pub fn last_result(&self, client_id: &str) -> Option<RemoteConfigResultInfo> {
    self
      .results
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .get(client_id)
      .cloned()
  }

  fn validate_state_entries(
    services: &BTreeMap<String, ManagedService>,
    cert_dir: &Path,
    static_keys: &BTreeSet<String>,
    publication: &intrax_core::publication::ServicePublicationConfig,
  ) -> Result<BTreeSet<String>, String> {
    if services.len() > MAX_SERVICES {
      return Err(format!(
        "service catalog allows at most {MAX_SERVICES} services"
      ));
    }
    let mut keys = BTreeSet::new();
    for svc in services.values() {
      svc.validate(cert_dir)?;
      crate::service_publication::validate_policy(publication, svc)?;
      let key = svc.key_id()?;
      if static_keys.contains(&key) {
        return Err(format!(
          "tunnel {key} already has a static [access.tunnels] rule; remove it before adding service {}",
          svc.id
        ));
      }
      if !keys.insert(key.clone()) {
        return Err(format!("duplicate service tunnel key {key}"));
      }
    }
    Ok(keys)
  }

  fn persist(&self, state: &CatalogState) -> Result<(), String> {
    let file = ServiceFile {
      version: SERVICES_FILE_VERSION,
      revision: state.revision,
      services: state.services.values().cloned().collect(),
    };
    let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    let dir = self
      .path
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
      ".{}.{}.{}.tmp",
      self
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("services"),
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
    ));
    {
      let mut f =
        std::fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
          .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
      }
      f.write_all(json.as_bytes())
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
      f.sync_all()
        .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, &self.path)
      .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), self.path.display()))?;
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
      let _ = d.sync_all();
    }
    Ok(())
  }

  pub fn create(
    &self,
    mut service: ManagedService,
    static_keys: &BTreeSet<String>,
  ) -> Result<(ManagedService, u64), String> {
    service.id = service.id.trim().to_string();
    let mut state = self.write();
    if state.services.contains_key(&service.id) {
      return Err(format!("service {} already exists", service.id));
    }
    if state.services.len() >= MAX_SERVICES {
      return Err(format!(
        "service catalog allows at most {MAX_SERVICES} services"
      ));
    }
    let mut next = state.clone();
    next.services.insert(service.id.clone(), service.clone());
    ServiceCatalog::validate_state_entries(
      &next.services,
      &self.cert_dir,
      static_keys,
      &self.publication.config(),
    )?;
    next.revision = state.revision.saturating_add(1);
    self.persist(&next)?;
    let revision = next.revision;
    *state = next;
    Ok((service, revision))
  }

  pub fn update(
    &self,
    id: &str,
    mut service: ManagedService,
    static_keys: &BTreeSet<String>,
  ) -> Result<(ManagedService, u64), String> {
    let mut state = self.write();
    if !state.services.contains_key(id) {
      return Err(format!("service {id} not found"));
    }
    if !service.id.trim().is_empty() && service.id.trim() != id {
      return Err("service id in body must match path id".into());
    }
    service.id = id.to_string();
    let mut next = state.clone();
    next.services.insert(id.to_string(), service.clone());
    Self::validate_state_entries(
      &next.services,
      &self.cert_dir,
      static_keys,
      &self.publication.config(),
    )?;
    next.revision = state.revision.saturating_add(1);
    self.persist(&next)?;
    let revision = next.revision;
    *state = next;
    Ok((service, revision))
  }

  pub fn delete(&self, id: &str) -> Result<(ManagedService, u64), String> {
    let mut state = self.write();
    let Some(old) = state.services.get(id).cloned() else {
      return Err(format!("service {id} not found"));
    };
    let mut next = state.clone();
    next.services.remove(id);
    next.revision = state.revision.saturating_add(1);
    self.persist(&next)?;
    let revision = next.revision;
    *state = next;
    Ok((old, revision))
  }

  pub fn export_json(&self) -> Result<String, String> {
    let state = self.read();
    let file = ServiceFile {
      version: SERVICES_FILE_VERSION,
      revision: state.revision,
      services: state.services.values().cloned().collect(),
    };
    serde_json::to_string_pretty(&file).map_err(|e| e.to_string())
  }

  pub fn import_json(&self, json: &str, static_keys: &BTreeSet<String>) -> Result<u64, String> {
    let file = validate_service_json(
      json,
      &self.cert_dir,
      static_keys,
      &self.publication.config(),
    )?;
    let mut services = BTreeMap::new();
    for svc in file.services {
      services.insert(svc.id.clone(), svc);
    }
    let mut state = self.write();
    let next = CatalogState {
      revision: state.revision.max(file.revision).saturating_add(1),
      services,
    };
    self.persist(&next)?;
    let revision = next.revision;
    *state = next;
    Ok(revision)
  }

  /// 测试/运行时状态检查辅助：当前目录中是否存在某隧道键。
  pub fn has_key(&self, key_id: &str) -> bool {
    self.access_rule_for_key(key_id).is_some()
  }
}

/// 解析并校验服务目录 JSON，不修改任何持久状态。
pub fn validate_service_json(
  json: &str,
  cert_dir: &Path,
  static_keys: &BTreeSet<String>,
  publication: &intrax_core::publication::ServicePublicationConfig,
) -> Result<ServiceFile, String> {
  let file: ServiceFile =
    serde_json::from_str(json).map_err(|e| format!("parse services JSON: {e}"))?;
  if file.version != SERVICES_FILE_VERSION {
    return Err(format!(
      "unsupported services file version {} (expected {SERVICES_FILE_VERSION})",
      file.version
    ));
  }
  let mut services = BTreeMap::new();
  for svc in &file.services {
    if !valid_remote_service_id(&svc.id) {
      return Err(format!("invalid service id {:?}", svc.id));
    }
    if services.contains_key(&svc.id) {
      return Err(format!("duplicate service id {:?}", svc.id));
    }
    services.insert(svc.id.clone(), svc.clone());
  }
  ServiceCatalog::validate_state_entries(&services, cert_dir, static_keys, publication)?;
  Ok(file)
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::msg::{RemoteConfigRejection, RemoteConfigResult};

  struct TempDir(PathBuf);
  impl TempDir {
    fn new(tag: &str) -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-services-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
      ));
      let _ = std::fs::remove_dir_all(&dir);
      std::fs::create_dir_all(&dir).unwrap();
      Self(dir)
    }
  }
  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn http_service(id: &str, client: &str, domain: &str) -> ManagedService {
    ManagedService {
      publication: None,
      health: None,
      id: id.into(),
      name: format!("svc {id}"),
      client_id: client.into(),
      tunnel_type: "http".into(),
      local_host: "127.0.0.1".into(),
      local_port: 8006,
      public_port: None,
      domain: Some(domain.into()),
      tls_terminate: false,
      group: None,
      allow_cidrs: vec!["127.0.0.1/32".into()],
      deny_cidrs: vec![],
      upstream_scheme: "https".into(),
      upstream_sni: Some("pve.example.com".into()),
      upstream_ca_cert_path: None,
      proxy_protocol: None,
      data_transport: "auto".into(),
      traffic_class: "standard".into(),
      upstream_pool: "off".into(),
    }
  }

  fn tcp_service(id: &str, client: &str, port: u16) -> ManagedService {
    ManagedService {
      publication: None,
      health: None,
      id: id.into(),
      name: String::new(),
      client_id: client.into(),
      tunnel_type: "tcp".into(),
      local_host: "10.0.0.21".into(),
      local_port: 3306,
      public_port: Some(port),
      domain: None,
      tls_terminate: false,
      group: None,
      allow_cidrs: vec!["203.0.113.0/24".into()],
      deny_cidrs: vec![],
      upstream_scheme: "http".into(),
      upstream_sni: None,
      upstream_ca_cert_path: None,
      proxy_protocol: None,
      data_transport: "auto".into(),
      traffic_class: "standard".into(),
      upstream_pool: "off".into(),
    }
  }

  #[test]
  fn crud_persists_and_reloads_with_0600() {
    let tmp = TempDir::new("crud");
    let path = tmp.0.join("services.json");
    let cat = ServiceCatalog::open(&path, &tmp.0).unwrap();
    let (svc, rev) = cat
      .create(
        http_service("pve", "pve-gw", "pve.apps.example.com"),
        &BTreeSet::new(),
      )
      .unwrap();
    assert_eq!(rev, 1);
    assert_eq!(svc.key_id().unwrap(), "http:pve.apps.example.com");
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600);
    }
    let reopened = ServiceCatalog::open(&path, &tmp.0).unwrap();
    assert_eq!(reopened.revision(), 1);
    assert_eq!(reopened.list().len(), 1);
    let (_, rev2) = reopened.delete("pve").unwrap();
    assert_eq!(rev2, 2);
    assert!(reopened.list().is_empty());
    assert!(
      ServiceCatalog::open(&path, &tmp.0)
        .unwrap()
        .list()
        .is_empty()
    );
  }

  #[test]
  fn validation_rejects_bad_types_ids_conflicts_and_bad_ca() {
    let tmp = TempDir::new("valid");
    let path = tmp.0.join("services.json");
    let cat = ServiceCatalog::open(&path, &tmp.0).unwrap();
    let mut bad = http_service("pve", "pve-gw", "pve.apps.example.com");
    bad.tunnel_type = "udp".into();
    assert!(cat.create(bad, &BTreeSet::new()).is_err());

    let mut bad_id = http_service("bad id", "pve-gw", "pve.apps.example.com");
    bad_id.id = "bad id".into();
    assert!(cat.create(bad_id, &BTreeSet::new()).is_err());

    let mut bad_client = http_service("pve", "bad client", "pve.apps.example.com");
    bad_client.client_id = "bad client".into();
    assert!(cat.create(bad_client, &BTreeSet::new()).is_err());

    let mut dup_key = http_service("pve2", "pve-gw", "pve.apps.example.com");
    cat
      .create(
        http_service("pve", "pve-gw", "pve.apps.example.com"),
        &BTreeSet::new(),
      )
      .unwrap();
    dup_key.id = "pve2".into();
    assert!(cat.create(dup_key, &BTreeSet::new()).is_err());

    let mut static_conflict = tcp_service("pg", "pve-gw", 25432);
    let mut keys = BTreeSet::new();
    keys.insert("tcp:25432".to_string());
    assert!(
      cat
        .create(static_conflict.clone(), &keys)
        .unwrap_err()
        .contains("static")
    );
    static_conflict.public_port = Some(25433);
    cat.create(static_conflict, &keys).unwrap();

    let mut bad_ca = http_service("ca", "pve-gw", "ca.apps.example.com");
    bad_ca.upstream_ca_cert_path = Some("/etc/passwd".into());
    assert!(cat.create(bad_ca, &BTreeSet::new()).is_err());
  }

  #[test]
  fn flow_routing_and_upstream_pool_are_applied_to_service_spec_and_rule() {
    let tmp = TempDir::new("routing");
    let mut svc = http_service("media", "media-gw", "media.apps.example.com");
    svc.data_transport = "direct".into();
    svc.traffic_class = "bulk".into();
    svc.upstream_pool = "on".into();
    svc.validate(&tmp.0).unwrap();
    let policy = svc.flow_policy().unwrap();
    assert_eq!(policy.data_transport, DataTransport::Direct);
    assert_eq!(policy.traffic_class, TrafficClass::Bulk);
    assert_eq!(svc.tunnel_spec().unwrap().flow_policy(), policy);
    assert_eq!(
      svc.access_rule().unwrap().upstream_pool,
      UpstreamPoolToggle::On
    );

    let mut tcp = tcp_service("db", "db-gw", 25434);
    tcp.upstream_pool = "on".into();
    assert!(tcp.validate(&tmp.0).unwrap_err().contains("HTTP/HTTPS"));

    let mut bad = http_service("bad-route", "media-gw", "bad.apps.example.com");
    bad.data_transport = "fast".into();
    assert!(bad.validate(&tmp.0).is_err());
  }

  #[test]
  fn update_delete_and_remote_config_per_client() {
    let tmp = TempDir::new("remote");
    let cat = ServiceCatalog::open(tmp.0.join("services.json"), &tmp.0).unwrap();
    cat
      .create(
        http_service("pve", "pve-gw", "pve.apps.example.com"),
        &BTreeSet::new(),
      )
      .unwrap();
    cat
      .create(tcp_service("redis", "pve-gw", 26379), &BTreeSet::new())
      .unwrap();
    cat
      .create(tcp_service("other", "other-gw", 26380), &BTreeSet::new())
      .unwrap();
    let (rev, list) = cat.remote_config_for("pve-gw");
    assert_eq!(rev, 3);
    assert_eq!(list.len(), 2);
    assert!(
      list
        .iter()
        .any(|t| t.service_id == "pve" && t.spec.tunnel_type == TunnelType::Http)
    );
    assert!(
      list
        .iter()
        .any(|t| t.service_id == "redis" && t.spec.public_port == Some(26379))
    );

    let mut updated = cat.get("pve").unwrap();
    updated.local_port = 8443;
    let (_, rev) = cat.update("pve", updated, &BTreeSet::new()).unwrap();
    assert_eq!(rev, 4);
    assert_eq!(cat.get("pve").unwrap().local_port, 8443);
    assert!(
      cat
        .update(
          "missing",
          http_service("missing", "pve-gw", "x.example.com"),
          &BTreeSet::new()
        )
        .is_err()
    );

    cat.record_result(
      "pve-gw",
      &RemoteConfigResult {
        revision: 4,
        applied: vec!["pve".into(), "redis".into()],
        rejected: vec![RemoteConfigRejection {
          service_id: "bad".into(),
          reason: "conflict".into(),
        }],
      },
    );
    let info = cat.last_result("pve-gw").unwrap();
    assert_eq!(info.revision, 4);
    assert_eq!(info.applied.len(), 2);
    assert_eq!(info.rejected[0].service_id, "bad");

    cat.delete("redis").unwrap();
    assert_eq!(cat.remote_config_for("pve-gw").1.len(), 1);
  }

  #[test]
  fn import_export_and_corrupt_file_handling() {
    let tmp = TempDir::new("import");
    let path = tmp.0.join("services.json");
    let cat = ServiceCatalog::open(&path, &tmp.0).unwrap();
    cat
      .create(
        http_service("pve", "pve-gw", "pve.apps.example.com"),
        &BTreeSet::new(),
      )
      .unwrap();
    let json = cat.export_json().unwrap();
    let cat2 = ServiceCatalog::open(tmp.0.join("other.json"), &tmp.0).unwrap();
    let rev = cat2.import_json(&json, &BTreeSet::new()).unwrap();
    assert!(rev >= 2);
    assert_eq!(cat2.list().len(), 1);

    std::fs::write(&path, "{bad json").unwrap();
    assert!(ServiceCatalog::open(&path, &tmp.0).is_err());
  }
}

//! Publication checks for existing ingress and explicitly authorized DNS records.
use intrax_core::publication::{ExternalPublicationZone, ServicePublicationConfig, valid_domain};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServicePublication {
  External { zone: String },
  Managed { zone: String },
}
impl ServicePublication {
  pub fn zone(&self) -> &str {
    match self {
      Self::External { zone } | Self::Managed { zone } => zone,
    }
  }
  pub fn validate(&self, service: &crate::services::ManagedService) -> Result<(), String> {
    let route = intrax_core::tunnel::parse_domain_route(service.domain.as_deref().unwrap_or(""))
      .map_err(|e| e.to_string())?;
    let host = route.host.as_str();
    if route
      .path_prefix
      .as_deref()
      .is_some_and(|path| !valid_probe_path(path))
    {
      return Err("publication requires an ASCII path without query or fragment".into());
    }
    let zone = ExternalPublicationZone {
      domain: self.zone().into(),
      addresses: vec![],
      include_apex: true,
      https_port: 443,
      ca_cert_path: None,
    };
    if !valid_domain(self.zone())
      || !zone.covers(host)
      || service.group.is_some()
      || !(service.tunnel_type == "http" || service.tunnel_type == "https" && service.tls_terminate)
    {
      return Err(
        "publication requires a concrete HTTP route within its zone, without a group".into(),
      );
    }
    Ok(())
  }
}

pub fn validate_policy(
  config: &ServicePublicationConfig,
  service: &crate::services::ManagedService,
) -> Result<(), String> {
  let Some(publication) = &service.publication else {
    return Ok(());
  };
  publication.validate(service)?;
  let route = intrax_core::tunnel::parse_domain_route(service.domain.as_deref().unwrap_or(""))
    .map_err(|e| e.to_string())?;
  let host = route.host.as_str();
  if config.enabled && config.zone(publication.zone(), host).is_none() {
    return Err("external publication is outside configured zone coverage".into());
  }
  if config.enabled
    && matches!(publication, ServicePublication::Managed { .. })
    && config
      .record(&service.id, &service.client_id, publication.zone(), host)
      .is_none_or(|grant| {
        grant.certificate == intrax_core::publication::CertificateMode::Acme
          && !(service.tunnel_type == "https" && service.tls_terminate)
      })
  {
    return Err(
      "managed DNS requires a matching local service, client, zone and host grant".into(),
    );
  }
  Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicationView {
  pub state: String,
  pub checking: bool,
  pub checked_at: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retry_at: Option<u64>,
  pub reason: Option<String>,
  pub dns_state: String,
  pub tls_state: String,
  pub observed_addresses: Vec<IpAddr>,
  pub connected_address: Option<IpAddr>,
  #[serde(skip)]
  pub(crate) leaf_hash: Option<String>,
  pub certificate_not_after: Option<i64>,
  pub http_status: Option<u16>,
}
impl PublicationView {
  pub fn empty(state: &str) -> Self {
    Self {
      state: state.into(),
      checking: false,
      checked_at: None,
      retry_at: None,
      reason: None,
      dns_state: "pending".into(),
      tls_state: "pending".into(),
      observed_addresses: vec![],
      connected_address: None,
      leaf_hash: None,
      certificate_not_after: None,
      http_status: None,
    }
  }
  /// Provider backoff survives restarts. Keep any longer Retry-After deadline.
  pub(crate) fn schedule_retry(&mut self, old: &Self) {
    if !matches!(
      self.reason.as_deref(),
      Some("provider_limit" | "provider_error" | "provider_pending")
    ) {
      return;
    }
    use ring::rand::{SecureRandom, SystemRandom};
    let mut jitter = [0u8; 1];
    let _ = SystemRandom::new().fill(&mut jitter);
    let previous = old
      .retry_at
      .zip(old.checked_at)
      .map_or(0, |(deadline, start)| deadline.saturating_sub(start));
    let base = previous.saturating_mul(2).clamp(15, 900);
    let delay = (base + base * u64::from(jitter[0]) / 1024).min(900);
    let at = self
      .checked_at
      .unwrap_or_else(unix_time)
      .saturating_add(delay);
    self.retry_at = Some(at.max(self.retry_at.unwrap_or_default()));
  }
  fn fail(mut self, reason: &str) -> Self {
    self.state = "degraded".into();
    self.reason = Some(reason.into());
    self
  }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedRecord {
  fingerprint: String,
  view: PublicationView,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationFile {
  version: u32,
  records: BTreeMap<String, SavedRecord>,
}

/// Validate a publication observation snapshot without reading any credential.
pub fn validate_publication_state(bytes: &[u8]) -> Result<(), String> {
  if bytes.len() > 1024 * 1024 {
    return Err("publication state too large".into());
  }
  let saved: ObservationFile =
    serde_json::from_slice(bytes).map_err(|_| "invalid publication state".to_string())?;
  if saved.version != 1 || saved.records.len() > crate::services::MAX_SERVICES {
    return Err("unsupported publication state".into());
  }
  for (id, record) in saved.records {
    if !intrax_core::msg::valid_remote_service_id(&id)
      || record.fingerprint.len() != 64
      || record.view.observed_addresses.len() > 64
    {
      return Err("invalid publication record".into());
    }
  }
  Ok(())
}

struct Observation {
  record: SavedRecord,
  observed: Option<Instant>,
  instance: Weak<()>,
}
struct AttemptState {
  token: u64,
  fingerprint: String,
  instance: Weak<()>,
  started: Instant,
  running: bool,
}
#[derive(Default)]
struct State {
  storage_error: bool,
  records: BTreeMap<String, Observation>,
  attempts: BTreeMap<String, AttemptState>,
  next_token: u64,
}

pub struct PublicationRuntime {
  config: RwLock<ServicePublicationConfig>,
  state: Mutex<State>,
  commit: Mutex<()>,
  permits: RwLock<Arc<tokio::sync::Semaphore>>,
  cleanup_inflight: Mutex<BTreeSet<String>>,
  host_attempts: Mutex<BTreeMap<String, Instant>>,
  path: PathBuf,
}
pub(crate) struct CleanupLease {
  runtime: Arc<PublicationRuntime>,
  host: String,
}
impl Drop for CleanupLease {
  fn drop(&mut self) {
    self
      .runtime
      .cleanup_inflight
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&self.host);
  }
}
pub(crate) struct PublicationAttempt {
  runtime: Arc<PublicationRuntime>,
  id: String,
  token: u64,
  _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Drop for PublicationAttempt {
  fn drop(&mut self) {
    let mut state = self.runtime.state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(attempt) = state.attempts.get_mut(&self.id)
      && attempt.token == self.token
    {
      attempt.running = false;
    }
  }
}
impl PublicationRuntime {
  pub fn open(path: PathBuf) -> Result<Self, String> {
    let mut state = State::default();
    if path.exists() {
      if std::fs::metadata(&path)
        .map_err(|_| "publication state metadata")?
        .len()
        > 1024 * 1024
      {
        return Err("publication state too large".into());
      }
      let saved: ObservationFile =
        serde_json::from_slice(&std::fs::read(&path).map_err(|_| "read publication state")?)
          .map_err(|_| "invalid publication state")?;
      if saved.version != 1 || saved.records.len() > crate::services::MAX_SERVICES {
        return Err("unsupported publication state".into());
      }
      for (id, record) in saved.records {
        if !intrax_core::msg::valid_remote_service_id(&id)
          || record.fingerprint.len() != 64
          || record.view.observed_addresses.len() > 64
        {
          return Err("invalid publication record".into());
        }
        state.records.insert(
          id,
          Observation {
            record,
            observed: None,
            instance: Weak::new(),
          },
        );
      }
    }
    Ok(Self {
      config: RwLock::new(Default::default()),
      state: Mutex::new(state),
      commit: Mutex::new(()),
      permits: RwLock::new(Arc::new(tokio::sync::Semaphore::new(2))),
      cleanup_inflight: Mutex::new(BTreeSet::new()),
      host_attempts: Mutex::new(BTreeMap::new()),
      path,
    })
  }
  pub fn configure(&self, config: ServicePublicationConfig) -> Result<(), String> {
    config.validate()?;
    *self.permits.write().unwrap_or_else(|e| e.into_inner()) =
      Arc::new(tokio::sync::Semaphore::new(config.max_concurrent));
    *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
    Ok(())
  }
  pub fn config(&self) -> ServicePublicationConfig {
    self
      .config
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
  }
  pub fn fingerprint(&self, service: &crate::services::ManagedService) -> String {
    let data =
      serde_json::to_vec(&(service, self.config())).expect("serializable publication config");
    intrax_io::cert::sha256_hex(&data)
  }
  pub(crate) fn reserve(&self) -> Result<tokio::sync::OwnedSemaphorePermit, &'static str> {
    self
      .permits
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .clone()
      .try_acquire_owned()
      .map_err(|_| "capacity")
  }
  pub(crate) fn try_cleanup(self: &Arc<Self>, host: &str) -> Option<CleanupLease> {
    let mut inflight = self
      .cleanup_inflight
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    if !inflight.insert(host.to_owned()) {
      return None;
    }
    Some(CleanupLease {
      runtime: self.clone(),
      host: host.to_owned(),
    })
  }
  pub(crate) fn throttle_host_attempt(&self, host: &str) -> Result<(), &'static str> {
    let mut attempts = self.host_attempts.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if attempts
      .get(host)
      .is_some_and(|last| now.duration_since(*last) < Duration::from_secs(10))
    {
      return Err("rate_limited");
    }
    if attempts.len() >= 1024 {
      attempts.retain(|_, last| now.duration_since(*last) < Duration::from_secs(60));
    }
    attempts.insert(host.to_owned(), now);
    Ok(())
  }
  pub(crate) fn begin(
    self: &Arc<Self>,
    id: &str,
    fingerprint: String,
    instance: &Arc<()>,
    periodic: bool,
    permit: tokio::sync::OwnedSemaphorePermit,
  ) -> Result<PublicationAttempt, &'static str> {
    let config = self.config();
    if !config.enabled {
      return Err("disabled");
    }
    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let retry_at = state
      .records
      .get(id)
      .filter(|old| old.record.fingerprint == fingerprint)
      .and_then(|old| old.record.view.retry_at);
    if retry_at.is_some_and(|at| at > unix_time()) {
      return Err("rate_limited");
    }
    if let Some(previous) = state.attempts.get(id) {
      if previous.running {
        return Err("checking");
      }
      if previous.fingerprint == fingerprint
        && previous.instance.ptr_eq(&Arc::downgrade(instance))
        && previous.started.elapsed()
          < Duration::from_secs(if periodic && retry_at.is_none() {
            config.check_interval_secs
          } else {
            10
          })
      {
        return Err("rate_limited");
      }
    }
    if state.attempts.len() >= crate::services::MAX_SERVICES && !state.attempts.contains_key(id) {
      return Err("capacity");
    }
    state.next_token = state.next_token.wrapping_add(1);
    let token = state.next_token;
    state.attempts.insert(
      id.into(),
      AttemptState {
        token,
        fingerprint,
        instance: Arc::downgrade(instance),
        started: Instant::now(),
        running: true,
      },
    );
    Ok(PublicationAttempt {
      runtime: self.clone(),
      id: id.into(),
      token,
      _permit: permit,
    })
  }
  pub(crate) async fn finish(
    self: &Arc<Self>,
    attempt: &PublicationAttempt,
    view: PublicationView,
  ) -> Result<(), &'static str> {
    let runtime = self.clone();
    let id = attempt.id.clone();
    let token = attempt.token;
    tokio::task::spawn_blocking(move || {
      let _writer = runtime.commit.lock().unwrap_or_else(|e| e.into_inner());
      let (record, instance, json) = {
        let state = runtime.state.lock().unwrap_or_else(|e| e.into_inner());
        let current = state
          .attempts
          .get(&id)
          .filter(|a| a.running && a.token == token)
          .ok_or("changed")?;
        let record = SavedRecord {
          fingerprint: current.fingerprint.clone(),
          view,
        };
        let instance = current.instance.clone();
        let mut records: BTreeMap<_, _> = state
          .records
          .iter()
          .map(|(id, observation)| (id.clone(), observation.record.clone()))
          .collect();
        records.insert(id.clone(), record.clone());
        if records.len() > crate::services::MAX_SERVICES {
          return Err("capacity");
        }
        let json = serde_json::to_string_pretty(&ObservationFile {
          version: 1,
          records,
        })
        .map_err(|_| "storage")?;
        (record, instance, json)
      };
      if crate::client_auth::write_atomic(&runtime.path, &json).is_err() {
        runtime
          .state
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .storage_error = true;
        return Err("storage");
      }
      let mut state = runtime.state.lock().unwrap_or_else(|e| e.into_inner());
      if !state
        .attempts
        .get(&id)
        .is_some_and(|a| a.running && a.token == token)
      {
        return Err("changed");
      }
      state.storage_error = false;
      state.records.insert(
        id,
        Observation {
          record,
          observed: Some(Instant::now()),
          instance,
        },
      );
      Ok(())
    })
    .await
    .map_err(|_| "storage")?
  }
  pub(crate) fn view(&self, id: &str, fingerprint: &str, instance: &Arc<()>) -> PublicationView {
    let config = self.config();
    if !config.enabled {
      return PublicationView::empty("disabled");
    }
    let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let checking = state.attempts.get(id).is_some_and(|a| {
      a.running && a.fingerprint == fingerprint && a.instance.ptr_eq(&Arc::downgrade(instance))
    });
    let mut view = state
      .records
      .get(id)
      .filter(|o| o.record.fingerprint == fingerprint)
      .map(|o| {
        let mut view = o.record.view.clone();
        if !o.instance.ptr_eq(&Arc::downgrade(instance))
          || o.observed.is_none_or(|at| {
            at.elapsed() > Duration::from_secs(2 * config.check_interval_secs + config.timeout_secs)
          })
        {
          view.state = "stale".into();
        }
        view
      })
      .unwrap_or_else(|| PublicationView::empty("pending"));
    if state.storage_error {
      view.state = "degraded".into();
      view.reason = Some("storage".into());
    }
    view.checking = checking;
    view
  }
  pub(crate) fn prune(&self, ids: &BTreeSet<String>) {
    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
    state.records.retain(|id, _| ids.contains(id));
    state.attempts.retain(|id, _| ids.contains(id));
  }
}

fn unix_time() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

#[path = "managed_dns.rs"]
mod managed_dns;
pub(crate) use managed_dns::{ManagedCheck, resolve};

fn validated_addresses(
  addresses: Vec<SocketAddr>,
  zone: &ExternalPublicationZone,
) -> Result<Vec<SocketAddr>, &'static str> {
  if addresses.is_empty() {
    return Err("dns_empty");
  }
  if addresses.len() > 64 {
    return Err("dns_limit");
  }
  if addresses
    .iter()
    .any(|addr| !zone.addresses.contains(&addr.ip()) || addr.port() != zone.https_port)
  {
    return Err("dns_mismatch");
  }
  Ok(
    addresses
      .into_iter()
      .collect::<BTreeSet<_>>()
      .into_iter()
      .collect(),
  )
}

fn valid_probe_path(path: &str) -> bool {
  path.starts_with('/')
    && !path.starts_with("//")
    && path.len() <= 4096
    && path.bytes().all(|b| {
      b.is_ascii()
        && !b.is_ascii_control()
        && !b.is_ascii_whitespace()
        && !matches!(b, b'?' | b'#' | b'\\')
    })
}

pub async fn inspect_external(
  zone: &ExternalPublicationZone,
  host: &str,
  path: &str,
) -> PublicationView {
  let view = PublicationView::empty("pending");
  if !zone.covers(host) || !valid_probe_path(path) {
    return view.fail("configuration");
  }
  let addresses = match tokio::net::lookup_host((host, zone.https_port)).await {
    Ok(addresses) => addresses.take(65).collect(),
    Err(_) => return view.fail("dns_lookup"),
  };
  inspect_addresses(zone, host, path, addresses).await
}

async fn inspect_addresses(
  zone: &ExternalPublicationZone,
  host: &str,
  path: &str,
  addresses: Vec<SocketAddr>,
) -> PublicationView {
  let mut view = PublicationView::empty("pending");
  view.observed_addresses = addresses
    .iter()
    .map(SocketAddr::ip)
    .collect::<BTreeSet<_>>()
    .into_iter()
    .take(64)
    .collect();
  let addresses = match validated_addresses(addresses, zone) {
    Ok(addresses) => addresses,
    Err(reason) => {
      view.dns_state = "mismatch".into();
      return view.fail(reason);
    }
  };
  view.dns_state = "match".into();
  let mut tcp = None;
  for address in addresses {
    if let Ok(Ok(stream)) = tokio::time::timeout(
      Duration::from_secs(2),
      tokio::net::TcpStream::connect(address),
    )
    .await
    {
      tcp = Some(stream);
      view.connected_address = Some(address.ip());
      break;
    }
  }
  let Some(tcp) = tcp else {
    return view.fail("connect");
  };
  let mut roots = rustls::RootCertStore::empty();
  let certs = match &zone.ca_cert_path {
    Some(path) => match intrax_io::cert::load_cert_chain(std::path::Path::new(path)) {
      Ok(certs) => certs,
      Err(_) => return view.fail("tls_config"),
    },
    None => webpki_root_certs::TLS_SERVER_ROOT_CERTS.to_vec(),
  };
  if certs.is_empty() {
    return view.fail("tls_config");
  }
  for cert in certs {
    if roots.add(cert).is_err() {
      return view.fail("tls_config");
    }
  }
  let config = match rustls::ClientConfig::builder_with_provider(intrax_io::cert::crypto_provider())
    .with_safe_default_protocol_versions()
  {
    Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
    Err(_) => return view.fail("tls_config"),
  };
  let server_name = match rustls::pki_types::ServerName::try_from(host.to_owned()) {
    Ok(name) => name,
    Err(_) => return view.fail("tls_config"),
  };
  let mut tls = match tokio_rustls::TlsConnector::from(Arc::new(config))
    .connect(server_name, tcp)
    .await
  {
    Ok(tls) => tls,
    Err(_) => {
      view.tls_state = "failed".into();
      return view.fail("tls_verify");
    }
  };
  let Some(cert) = tls
    .get_ref()
    .1
    .peer_certificates()
    .and_then(|certs| certs.first())
  else {
    return view.fail("tls_verify");
  };
  let info = intrax_io::cert::inspect_certificate_der("external", cert.as_ref());
  view.leaf_hash = Some(intrax_io::cert::fingerprint_sha256_der(cert.as_ref()));
  view.certificate_not_after = info.not_after;
  view.tls_state = "valid".into();
  let authority = if zone.https_port == 443 {
    host.to_owned()
  } else {
    format!("{host}:{}", zone.https_port)
  };
  let request = format!(
    "HEAD {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: intrax-publication\r\nConnection: close\r\n\r\n"
  );
  if tls.write_all(request.as_bytes()).await.is_err() {
    return view.fail("http_io");
  }
  let status = match read_status(&mut tls).await {
    Ok(status) => status,
    Err(reason) => return view.fail(reason),
  };
  view.http_status = Some(status);
  let _ = tls.shutdown().await;
  if !((200..400).contains(&status) || matches!(status, 401 | 403 | 405)) {
    return view.fail("http_status");
  }
  if info.days_remaining.is_none_or(|days| days < 14) {
    return view.fail("certificate_expiring");
  }
  view.state = "ready".into();
  view
}

async fn read_status(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<u16, &'static str> {
  let mut head = Vec::new();
  let mut buf = [0u8; 512];
  let mut interim = 0;
  loop {
    if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
      if end + 4 > 16 * 1024 {
        return Err("http_head_limit");
      }
      let (status, _) =
        crate::outbound_http::parse_head(&head[..end]).map_err(|_| "http_response")?;
      if (100..200).contains(&status) {
        interim += 1;
        if interim > 8 || status == 101 {
          return Err("http_response");
        }
        head.drain(..end + 4);
        continue;
      }
      if status > 599 {
        return Err("http_response");
      }
      return Ok(status);
    }
    if head.len() >= 16 * 1024 {
      return Err("http_head_limit");
    }
    let n = io.read(&mut buf).await.map_err(|_| "http_io")?;
    if n == 0 {
      return Err("http_closed");
    }
    head.extend_from_slice(&buf[..n]);
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use base64::Engine;
  use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
  struct TempDir(PathBuf);
  impl TempDir {
    fn new() -> Self {
      static NEXT: AtomicU64 = AtomicU64::new(0);
      let path = std::env::temp_dir().join(format!(
        "intrax-publication-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
      ));
      std::fs::create_dir_all(&path).unwrap();
      Self(path)
    }
  }
  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }
  fn ca_file(path: &std::path::Path, der: &[u8]) {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    std::fs::write(
      path,
      format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
  }
  fn zone(address: SocketAddr, path: Option<String>) -> ExternalPublicationZone {
    ExternalPublicationZone {
      domain: "localhost".into(),
      addresses: vec![address.ip()],
      include_apex: true,
      https_port: address.port(),
      ca_cert_path: path,
    }
  }
  #[tokio::test]
  async fn external_ingress_verifies_ca_name_http_and_dns_allowlist() {
    let tmp = TempDir::new();
    let certs = intrax_io::cert::generate_test_certs();
    let ca = tmp.0.join("ca.crt");
    ca_file(&ca, certs.ca_der.as_ref());
    let tls = rustls::ServerConfig::builder_with_provider(intrax_io::cert::crypto_provider())
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(vec![certs.server_cert], certs.server_key)
      .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let status = Arc::new(AtomicU16::new(200));
    let requests = Arc::new(AtomicU64::new(0));
    let status_bg = status.clone();
    let count_bg = requests.clone();
    let task = tokio::spawn(async move {
      loop {
        let Ok((stream, _)) = listener.accept().await else {
          break;
        };
        let acceptor = acceptor.clone();
        let status = status_bg.clone();
        let count = count_bg.clone();
        tokio::spawn(async move {
          let Ok(Ok(mut io)) =
            tokio::time::timeout(Duration::from_secs(2), acceptor.accept(stream)).await
          else {
            return;
          };
          let mut head = Vec::new();
          let mut buf = [0u8; 512];
          while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let Ok(n) = io.read(&mut buf).await else {
              return;
            };
            if n == 0 {
              return;
            }
            head.extend_from_slice(&buf[..n]);
          }
          assert!(head.starts_with(b"HEAD /docs HTTP/1.1\r\nHost: localhost:"));
          count.fetch_add(1, Ordering::Relaxed);
          let response = format!(
            "HTTP/1.1 {} Test\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n",
            status.load(Ordering::Relaxed)
          );
          let _ = io.write_all(response.as_bytes()).await;
          let _ = io.shutdown().await;
        });
      }
    });
    let cfg = zone(address, Some(ca.to_string_lossy().into_owned()));
    let ready = inspect_addresses(&cfg, "localhost", "/docs", vec![address]).await;
    assert_eq!(ready.state, "ready");
    assert_eq!(ready.dns_state, "match");
    assert_eq!(ready.tls_state, "valid");
    assert!(ready.certificate_not_after.is_some());
    assert_eq!(ready.http_status, Some(200));
    for (code, state) in [(403, "ready"), (404, "degraded"), (503, "degraded")] {
      status.store(code, Ordering::Relaxed);
      let view = inspect_addresses(&cfg, "localhost", "/docs", vec![address]).await;
      assert_eq!(view.state, state, "{code}");
      assert_eq!(view.http_status, Some(code));
    }
    let before = requests.load(Ordering::Relaxed);
    let mixed = inspect_addresses(
      &cfg,
      "localhost",
      "/docs",
      vec![
        address,
        SocketAddr::new("192.0.2.1".parse().unwrap(), address.port()),
      ],
    )
    .await;
    assert_eq!(mixed.reason.as_deref(), Some("dns_mismatch"));
    assert_eq!(requests.load(Ordering::Relaxed), before);
    let wrong_name = inspect_addresses(&cfg, "wrong.localhost", "/docs", vec![address]).await;
    assert_eq!(wrong_name.reason.as_deref(), Some("tls_verify"));
    assert_eq!(requests.load(Ordering::Relaxed), before);
    let wrong_ca = tmp.0.join("wrong-ca.crt");
    ca_file(
      &wrong_ca,
      intrax_io::cert::generate_test_certs().ca_der.as_ref(),
    );
    let untrusted = inspect_addresses(
      &zone(address, Some(wrong_ca.to_string_lossy().into_owned())),
      "localhost",
      "/docs",
      vec![address],
    )
    .await;
    assert_eq!(untrusted.reason.as_deref(), Some("tls_verify"));
    assert_eq!(requests.load(Ordering::Relaxed), before);
    task.abort();
  }

  #[tokio::test]
  async fn observations_persist_but_restart_and_registration_change_require_a_new_check() {
    let tmp = TempDir::new();
    let path = tmp.0.join("state.json");
    let runtime = Arc::new(PublicationRuntime::open(path.clone()).unwrap());
    let config = ServicePublicationConfig {
      enabled: true,
      max_concurrent: 1,
      external_zones: vec![zone("127.0.0.1:443".parse().unwrap(), None)],
      ..Default::default()
    };
    runtime.configure(config.clone()).unwrap();
    let instance = Arc::new(());
    let fingerprint = "a".repeat(64);
    let attempt = runtime
      .begin(
        "web",
        fingerprint.clone(),
        &instance,
        false,
        runtime.reserve().unwrap(),
      )
      .unwrap();
    assert!(matches!(runtime.reserve(), Err("capacity")));
    let mut view = PublicationView::empty("ready");
    view.checked_at = Some(1);
    view.http_status = Some(200);
    runtime.finish(&attempt, view).await.unwrap();
    drop(attempt);
    assert_eq!(runtime.view("web", &fingerprint, &instance).state, "ready");
    assert_eq!(
      runtime.view("web", &fingerprint, &Arc::new(())).state,
      "stale"
    );
    assert_eq!(
      runtime.view("web", &"b".repeat(64), &instance).state,
      "pending"
    );
    assert!(matches!(
      runtime.begin(
        "web",
        fingerprint.clone(),
        &instance,
        false,
        runtime.reserve().unwrap()
      ),
      Err("rate_limited")
    ));
    let loaded = PublicationRuntime::open(path.clone()).unwrap();
    loaded.configure(config).unwrap();
    assert_eq!(loaded.view("web", &fingerprint, &instance).state, "stale");
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
      );
    }
    let changed = runtime
      .begin(
        "other",
        fingerprint,
        &instance,
        false,
        runtime.reserve().unwrap(),
      )
      .unwrap();
    runtime.prune(&BTreeSet::new());
    assert_eq!(
      runtime
        .finish(&changed, PublicationView::empty("ready"))
        .await,
      Err("changed")
    );
  }

  #[tokio::test]
  async fn managed_retry_deadlines_persist_and_do_not_follow_changed_policy() {
    let tmp = TempDir::new();
    let path = tmp.0.join("state.json");
    let config = ServicePublicationConfig {
      enabled: true,
      external_zones: vec![zone("127.0.0.1:443".parse().unwrap(), None)],
      ..Default::default()
    };
    let runtime = Arc::new(PublicationRuntime::open(path.clone()).unwrap());
    runtime.configure(config.clone()).unwrap();
    let instance = Arc::new(());
    let fp = "a".repeat(64);
    let attempt = runtime
      .begin(
        "web",
        fp.clone(),
        &instance,
        false,
        runtime.reserve().unwrap(),
      )
      .unwrap();
    let mut view = PublicationView::empty("pending");
    let now = unix_time();
    view.checked_at = Some(now);
    view.reason = Some("provider_pending".into());
    for _ in 0..10 {
      let old = view.clone();
      view.retry_at = None;
      view.schedule_retry(&old);
    }
    assert_eq!(view.retry_at, Some(now + 900));
    view.reason = Some("provider_limit".into());
    view.retry_at = Some(now + 1800);
    view.schedule_retry(&PublicationView::empty("pending"));
    assert_eq!(view.retry_at, Some(now + 1800));
    runtime.finish(&attempt, view).await.unwrap();
    drop(attempt);
    let restored = Arc::new(PublicationRuntime::open(path).unwrap());
    restored.configure(config).unwrap();
    for periodic in [true, false] {
      assert!(matches!(
        restored.begin(
          "web",
          fp.clone(),
          &instance,
          periodic,
          restored.reserve().unwrap()
        ),
        Err("rate_limited")
      ));
    }
    assert!(
      restored
        .begin(
          "web",
          "b".repeat(64),
          &instance,
          true,
          restored.reserve().unwrap()
        )
        .is_ok()
    );
  }

  #[tokio::test]
  async fn storage_failure_is_visible_and_recovery_releases_the_error() {
    let tmp = TempDir::new();
    let blocker = tmp.0.join("blocked");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let runtime = Arc::new(PublicationRuntime::open(blocker.join("state.json")).unwrap());
    runtime
      .configure(ServicePublicationConfig {
        enabled: true,
        external_zones: vec![zone("127.0.0.1:443".parse().unwrap(), None)],
        ..Default::default()
      })
      .unwrap();
    let instance = Arc::new(());
    let fingerprint = "a".repeat(64);
    let attempt = runtime
      .begin(
        "web",
        fingerprint.clone(),
        &instance,
        false,
        runtime.reserve().unwrap(),
      )
      .unwrap();
    assert_eq!(
      runtime
        .finish(&attempt, PublicationView::empty("ready"))
        .await,
      Err("storage")
    );
    let failed = runtime.view("web", &fingerprint, &instance);
    assert_eq!(failed.state, "degraded");
    assert_eq!(failed.reason.as_deref(), Some("storage"));
    drop(attempt);
    std::fs::remove_file(&blocker).unwrap();
    std::fs::create_dir(&blocker).unwrap();
    let next = "b".repeat(64);
    let attempt = runtime
      .begin(
        "web",
        next.clone(),
        &instance,
        false,
        runtime.reserve().unwrap(),
      )
      .unwrap();
    runtime
      .finish(&attempt, PublicationView::empty("ready"))
      .await
      .unwrap();
    drop(attempt);
    assert_eq!(runtime.view("web", &next, &instance).state, "ready");
  }

  #[tokio::test]
  async fn response_headers_are_bounded_and_informational_responses_are_handled() {
    let (mut writer, mut reader) = tokio::io::duplex(32768);
    tokio::spawn(async move {
      writer.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    });
    assert_eq!(read_status(&mut reader).await, Ok(200));
    let (mut writer, mut reader) = tokio::io::duplex(32768);
    tokio::spawn(async move {
      let mut data = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
      data.extend(vec![b'a'; 17000]);
      data.extend_from_slice(b"\r\n\r\n");
      let _ = writer.write_all(&data).await;
    });
    assert_eq!(read_status(&mut reader).await, Err("http_head_limit"));
  }

  #[tokio::test]
  async fn preprovision_attempts_are_throttled_per_hostname() {
    let tmp = TempDir::new();
    let runtime = PublicationRuntime::open(tmp.0.join("publication.json")).unwrap();
    assert_eq!(
      runtime.throttle_host_attempt("new.apps.example.com"),
      Ok(())
    );
    assert_eq!(
      runtime.throttle_host_attempt("new.apps.example.com"),
      Err("rate_limited")
    );
    assert_eq!(
      runtime.throttle_host_attempt("other.apps.example.com"),
      Ok(())
    );
  }
}

#[cfg(test)]
mod live_tests {
  use super::*;
  /// Read-only check. Uses no provider credentials and performs no DNS writes.
  #[tokio::test]
  #[ignore = "requires INTRAX_TEST_PUBLICATION_HOST/ZONE/ADDRESSES for an existing HTTPS ingress"]
  async fn live_external_ingress() {
    let host = std::env::var("INTRAX_TEST_PUBLICATION_HOST").expect("host");
    let zone = std::env::var("INTRAX_TEST_PUBLICATION_ZONE").expect("zone");
    let addresses = std::env::var("INTRAX_TEST_PUBLICATION_ADDRESSES")
      .expect("addresses")
      .split(',')
      .map(|s| s.trim().parse::<IpAddr>().expect("address"))
      .collect();
    let config = ExternalPublicationZone {
      domain: zone,
      addresses,
      include_apex: true,
      https_port: 443,
      ca_cert_path: None,
    };
    let view = tokio::time::timeout(
      Duration::from_secs(10),
      inspect_external(&config, &host, "/"),
    )
    .await
    .expect("deadline");
    assert_eq!(view.state, "ready", "reason {:?}", view.reason);
    assert_eq!(view.dns_state, "match");
    assert_eq!(view.tls_state, "valid");
    assert!(view.certificate_not_after.is_some());
    assert!(view.http_status.is_some());
  }
}

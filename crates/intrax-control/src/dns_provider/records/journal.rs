use super::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Action {
  Ensure,
  #[default]
  Retain,
  Cleanup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
  Verified,
  Pending,
  Retained,
  Absent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum State {
  Planned,
  Creating,
  Owned(String),
  Deleting(String),
  Removed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
  service: String,
  generation: u64,
  policy: Policy,
  action: Action,
  state: State,
  #[serde(default)]
  retry_at: u64,
  #[serde(default)]
  failures: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
  version: u8,
  entries: BTreeMap<String, Entry>,
}

impl File {
  fn parse(bytes: &[u8]) -> Result<Self, Error> {
    let file: Self = serde_json::from_slice(bytes).map_err(|_| Error::Storage)?;
    if file.version != 1 || file.entries.len() > 1024 {
      return Err(Error::Storage);
    }
    for (host, e) in &file.entries {
      if !intrax_core::msg::valid_remote_service_id(&e.service)
        || e.generation == 0
        || e.failures > 32
        || e.policy.validate().is_err()
        || e.policy.relative(host).is_err()
        || matches!(&e.state, State::Owned(id) | State::Deleting(id) if !valid_id(id))
        || matches!(e.state, State::Deleting(_)) && e.action != Action::Cleanup
        || e.state == State::Removed && e.action == Action::Ensure
      {
        return Err(Error::Storage);
      }
    }
    Ok(file)
  }

  fn load(path: &Path) -> Result<Self, Error> {
    let bytes = match std::fs::read(path) {
      Ok(data) => data,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
        return Ok(Self {
          version: 1,
          entries: BTreeMap::new(),
        });
      }
      Err(_) => return Err(Error::Storage),
    };
    Self::parse(&bytes)
  }

  async fn save(&mut self, path: &Path, host: &str, entry: &Entry) -> Result<(), Error> {
    self.entries.insert(host.to_owned(), entry.clone());
    let text = serde_json::to_string(self).map_err(|_| Error::Storage)?;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || crate::client_auth::write_atomic(&path, &text))
      .await
      .map_err(|_| Error::Storage)?
      .map_err(|_| Error::Storage)
  }
}

/// Validate an ownership snapshot before backup. No credentials are part of the file.
pub fn validate_restore_journal(bytes: &[u8]) -> Result<(), String> {
  File::parse(bytes)
    .map(|_| ())
    .map_err(|_| "invalid service DNS ownership journal".into())
}

/// Restore ownership facts without reactivating a previously confirmed deletion.
/// A restored service or record must receive a fresh administrator confirmation.
pub fn prepare_restore_journal(bytes: &[u8]) -> Result<Vec<u8>, String> {
  let mut file =
    File::parse(bytes).map_err(|_| "invalid service DNS ownership journal".to_string())?;
  for entry in file.entries.values_mut() {
    if let State::Deleting(record_id) = entry.state.clone() {
      entry.state = State::Owned(record_id);
      entry.action = Action::Retain;
      entry.retry_at = 0;
      entry.failures = 0;
    } else if matches!(entry.state, State::Owned(_)) && entry.action == Action::Cleanup {
      entry.action = Action::Retain;
      entry.retry_at = 0;
      entry.failures = 0;
    }
  }
  serde_json::to_vec(&file).map_err(|_| "serialize service DNS ownership journal".into())
}

// Multiple handles in the same process must not race the read-modify-write sequence.
// Deployments must still have only one server process per configuration directory.
static WRITER: Mutex<()> = Mutex::const_new(());

/// A durable record of ownership, not part of the service catalog export.
/// A generation is a monotonically increasing catalog revision, including removals.
#[derive(Clone)]
pub struct Journal {
  path: PathBuf,
}

/// A persisted ownership record. Provider credentials are never stored here.
#[derive(Clone)]
pub struct StoredCleanup {
  pub host: String,
  pub service_id: String,
  pub generation: u64,
  pub policy: Policy,
  pub record_id: Option<String>,
  pub deleting: bool,
  pub retry_at: u64,
  pub failures: u32,
}

impl Journal {
  pub fn new(directory: &Path) -> Self {
    Self {
      path: directory.join("service-dns.json"),
    }
  }

  /// Read the exact matching provider record before an administrator confirms
  /// adoption. This never creates or changes ownership state.
  pub async fn preview_adoption(&self, client: &BusinessDns, host: &str) -> Result<String, Error> {
    client.policy.validate().map_err(|_| Error::Invalid)?;
    client.policy.relative(host).map_err(|_| Error::Invalid)?;
    client.lookup(host).await?.ok_or(Error::Conflict)
  }

  /// Record explicit ownership of a pre-existing record that exactly matches
  /// the local policy. The confirmed provider ID is part of the snapshot.
  pub(crate) async fn adopt_guarded(
    &self,
    client: Arc<BusinessDns>,
    service: &str,
    generation: u64,
    host: &str,
    expected_record_id: &str,
    still_current: impl Future<Output = bool> + Send + 'static,
  ) -> Result<Outcome, Error> {
    if !intrax_core::msg::valid_remote_service_id(service)
      || generation == 0
      || !valid_id(expected_record_id)
    {
      return Err(Error::Invalid);
    }
    client.policy.validate().map_err(|_| Error::Invalid)?;
    client.policy.relative(host).map_err(|_| Error::Invalid)?;
    let guard = WRITER.lock().await;
    let path = self.path.clone();
    let host = host.to_owned();
    let service = service.to_owned();
    let expected_record_id = expected_record_id.to_owned();
    tokio::spawn(async move {
      let _guard = guard;
      adopt_locked(
        client.as_ref(),
        path,
        &host,
        service,
        generation,
        expected_record_id,
        still_current,
      )
      .await
    })
    .await
    .map_err(|_| Error::Storage)?
  }

  pub async fn records(&self) -> Result<Vec<StoredCleanup>, Error> {
    let guard = WRITER.lock().await;
    let path = self.path.clone();
    tokio::task::spawn_blocking(move || {
      let _guard = guard;
      let file = File::load(&path)?;
      Ok(
        file
          .entries
          .into_iter()
          .filter_map(|(host, entry)| {
            let (record_id, deleting) = match entry.state {
              State::Owned(id) => (Some(id), false),
              State::Deleting(id) => (Some(id), true),
              _ => (None, false),
            };
            record_id.map(|record_id| StoredCleanup {
              host,
              service_id: entry.service,
              generation: entry.generation,
              policy: entry.policy,
              record_id: Some(record_id),
              deleting,
              retry_at: entry.retry_at,
              failures: entry.failures,
            })
          })
          .collect(),
      )
    })
    .await
    .map_err(|_| Error::Storage)?
  }

  /// Persist provider backoff for one confirmed cleanup without changing ownership.
  pub async fn defer_cleanup(
    &self,
    host: &str,
    generation: u64,
    record_id: &str,
    delay_secs: u64,
  ) -> Result<(), Error> {
    let guard = WRITER.lock().await;
    let path = self.path.clone();
    let host = host.to_owned();
    let record_id = record_id.to_owned();
    let now = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .unwrap_or(0);
    tokio::spawn(async move {
      let _guard = guard;
      let load_path = path.clone();
      let mut file = tokio::task::spawn_blocking(move || File::load(&load_path))
        .await
        .map_err(|_| Error::Storage)??;
      let entry = file.entries.get_mut(&host).ok_or(Error::Stale)?;
      if entry.generation != generation
        || entry.action != Action::Cleanup
        || entry.state != State::Deleting(record_id)
      {
        return Err(Error::Stale);
      }
      entry.failures = entry.failures.saturating_add(1).min(32);
      entry.retry_at = now.saturating_add(delay_secs.clamp(1, 86_400));
      let saved = Entry {
        service: entry.service.clone(),
        generation: entry.generation,
        policy: entry.policy.clone(),
        action: entry.action,
        state: entry.state.clone(),
        retry_at: entry.retry_at,
        failures: entry.failures,
      };
      file.save(&path, &host, &saved).await
    })
    .await
    .map_err(|_| Error::Storage)?
  }

  /// Withdraw an automatic cleanup when its service or catalog revision changed.
  pub async fn cancel_cleanup(
    &self,
    host: &str,
    generation: u64,
    record_id: &str,
  ) -> Result<(), Error> {
    let guard = WRITER.lock().await;
    let path = self.path.clone();
    let host = host.to_owned();
    let record_id = record_id.to_owned();
    tokio::spawn(async move {
      let _guard = guard;
      let load_path = path.clone();
      let mut file = tokio::task::spawn_blocking(move || File::load(&load_path))
        .await
        .map_err(|_| Error::Storage)??;
      let Some(entry) = file.entries.get_mut(&host) else {
        return Ok(());
      };
      if entry.generation != generation
        || entry.action != Action::Cleanup
        || entry.state != State::Deleting(record_id.clone())
      {
        return Ok(());
      }
      entry.generation = generation;
      entry.action = Action::Retain;
      entry.state = State::Owned(record_id);
      entry.retry_at = 0;
      entry.failures = 0;
      let saved = entry.clone();
      file.save(&path, &host, &saved).await
    })
    .await
    .map_err(|_| Error::Storage)?
  }

  /// Persist intent before a remote mutation. Once begun the transaction keeps the
  /// writer lock even if the original HTTP request or scheduler task is cancelled.
  pub async fn reconcile(
    &self,
    client: Arc<BusinessDns>,
    service: &str,
    generation: u64,
    host: &str,
    action: Action,
  ) -> Result<Outcome, Error> {
    self
      .reconcile_guarded(client, service, generation, host, action, async { true })
      .await
  }

  /// Revalidate the live service after queueing, provider lookup and journaling,
  /// immediately before issuing a potentially irreversible create or delete.
  pub(crate) async fn reconcile_guarded(
    &self,
    client: Arc<BusinessDns>,
    service: &str,
    generation: u64,
    host: &str,
    action: Action,
    still_current: impl Future<Output = bool> + Send + 'static,
  ) -> Result<Outcome, Error> {
    if !intrax_core::msg::valid_remote_service_id(service) || generation == 0 {
      return Err(Error::Invalid);
    }
    client.policy.validate().map_err(|_| Error::Invalid)?;
    client.policy.relative(host).map_err(|_| Error::Invalid)?;
    let guard = WRITER.lock().await;
    let path = self.path.clone();
    let host = host.to_owned();
    let entry = Entry {
      service: service.into(),
      generation,
      policy: client.policy.clone(),
      action,
      state: State::Planned,
      retry_at: 0,
      failures: 0,
    };
    tokio::spawn(async move {
      let _guard = guard;
      reconcile_locked(client.as_ref(), path, &host, entry, still_current).await
    })
    .await
    .map_err(|_| Error::Storage)?
  }
}

async fn adopt_locked(
  client: &BusinessDns,
  path: PathBuf,
  host: &str,
  service: String,
  generation: u64,
  expected_record_id: String,
  still_current: impl Future<Output = bool>,
) -> Result<Outcome, Error> {
  let path_for_load = path.clone();
  let mut file = tokio::task::spawn_blocking(move || File::load(&path_for_load))
    .await
    .map_err(|_| Error::Storage)??;
  if let Some(old) = file.entries.get(host) {
    if generation < old.generation {
      return Err(Error::Stale);
    }
    if old.state == State::Removed {
      if generation == old.generation {
        return Err(Error::Stale);
      }
    } else {
      if old.policy != client.policy || old.service != service {
        return Err(Error::Conflict);
      }
      match &old.state {
        State::Owned(id) if id == &expected_record_id && old.action != Action::Cleanup => {
          return Ok(Outcome::Verified);
        }
        State::Owned(_) | State::Deleting(_) | State::Creating => return Err(Error::Conflict),
        State::Planned => {}
        State::Removed => unreachable!(),
      }
    }
  } else if file.entries.len() >= 1024 {
    return Err(Error::Storage);
  }
  let Some(record_id) = client.lookup(host).await? else {
    return Err(Error::Conflict);
  };
  if record_id != expected_record_id {
    return Err(Error::Conflict);
  }
  if !still_current.await {
    return Err(Error::Stale);
  }
  let entry = Entry {
    service,
    generation,
    policy: client.policy.clone(),
    action: Action::Retain,
    state: State::Owned(record_id),
    retry_at: 0,
    failures: 0,
  };
  file.save(&path, host, &entry).await?;
  Ok(Outcome::Verified)
}

async fn reconcile_locked(
  client: &BusinessDns,
  path: PathBuf,
  host: &str,
  mut entry: Entry,
  still_current: impl Future<Output = bool>,
) -> Result<Outcome, Error> {
  let src = path.clone();
  let mut file = tokio::task::spawn_blocking(move || File::load(&src))
    .await
    .map_err(|_| Error::Storage)??;
  if let Some(old) = file.entries.get(host) {
    let same_generation_confirm = entry.generation == old.generation
      && entry.action == Action::Cleanup
      && old.action == Action::Retain
      && matches!(old.state, State::Owned(_));
    if entry.generation < old.generation
      || (entry.generation == old.generation
        && entry.action != old.action
        && !same_generation_confirm)
    {
      return Err(Error::Stale);
    }
    // Reuse a released name only after a new generation checks for foreign records.
    let reuse = old.state == State::Removed
      && entry.generation > old.generation
      && entry.action == Action::Ensure;
    if !reuse {
      if old.policy != entry.policy || old.service != entry.service {
        return Err(Error::Conflict);
      }
      if matches!(old.state, State::Deleting(_)) && entry.action != Action::Cleanup {
        return Err(Error::Conflict);
      }
      entry.state = old.state.clone();
      entry.retry_at = old.retry_at;
      entry.failures = old.failures;
    }
  } else if file.entries.len() >= 1024 {
    return Err(Error::Storage);
  }
  if entry.action == Action::Cleanup && matches!(entry.state, State::Planned | State::Creating) {
    return Err(if entry.state == State::Creating {
      Error::Uncertain
    } else {
      Error::Conflict
    });
  }
  if entry.action == Action::Retain {
    if !file.entries.get(host).is_some_and(|old| {
      old.generation == entry.generation && old.action == entry.action && old.state == entry.state
    }) {
      file.save(&path, host, &entry).await?;
    }
    return Ok(Outcome::Retained);
  }
  match entry.state.clone() {
    State::Removed => return Ok(Outcome::Absent),
    // The write may have reached the provider. Even identical content cannot
    // establish ownership after a lost acknowledgement.
    State::Creating => return Err(Error::Uncertain),
    State::Planned => {
      if client.lookup(host).await?.is_some() {
        return Err(Error::Conflict);
      }
      entry.state = State::Creating;
      file.save(&path, host, &entry).await?;
      if !still_current.await {
        entry.state = State::Planned;
        file.save(&path, host, &entry).await?;
        return Err(Error::Stale);
      }
      let id = match client.create(host).await {
        Ok(id) => id,
        Err(e @ (Error::Rejected | Error::RateLimited(_))) => {
          entry.state = State::Planned;
          file.save(&path, host, &entry).await?;
          return Err(e);
        }
        Err(_) => return Err(Error::Uncertain),
      };
      entry.state = State::Owned(id);
      file.save(&path, host, &entry).await?;
    }
    State::Owned(id) if entry.action == Action::Cleanup => {
      let current = client.lookup(host).await?;
      if current.as_deref().is_some_and(|current| current != id) {
        return Err(Error::Conflict);
      }
      if !still_current.await {
        return Err(Error::Stale);
      }
      if current.is_none() {
        entry.state = State::Removed;
        file.save(&path, host, &entry).await?;
        return Ok(Outcome::Absent);
      }
      entry.state = State::Deleting(id.clone());
      entry.retry_at = 0;
      entry.failures = 0;
      file.save(&path, host, &entry).await?;
      client.delete(&id).await?;
      if client.lookup(host).await?.is_some() {
        return Ok(Outcome::Pending);
      }
      entry.state = State::Removed;
      file.save(&path, host, &entry).await?;
      return Ok(Outcome::Absent);
    }
    State::Deleting(id) => {
      let Some(current) = client.lookup(host).await? else {
        entry.state = State::Removed;
        entry.retry_at = 0;
        entry.failures = 0;
        file.save(&path, host, &entry).await?;
        return Ok(Outcome::Absent);
      };
      if current != id {
        return Err(Error::Conflict);
      }
      if !still_current.await {
        // A newer service or directory revision invalidates this confirmation.
        entry.state = State::Owned(id);
        entry.action = Action::Retain;
        entry.retry_at = 0;
        entry.failures = 0;
        file.save(&path, host, &entry).await?;
        return Err(Error::Stale);
      }
      file.save(&path, host, &entry).await?;
      client.delete(&id).await?;
      if client.lookup(host).await?.is_some() {
        return Ok(Outcome::Pending);
      }
      entry.state = State::Removed;
      entry.retry_at = 0;
      entry.failures = 0;
      file.save(&path, host, &entry).await?;
      return Ok(Outcome::Absent);
    }
    State::Owned(_) => {}
  }
  let State::Owned(id) = &entry.state else {
    return Err(Error::Storage);
  };
  match client.lookup(host).await? {
    Some(current) if &current == id => Ok(Outcome::Verified),
    Some(_) => Err(Error::Conflict),
    None => Ok(Outcome::Pending),
  }
}

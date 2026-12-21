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
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
  version: u8,
  entries: BTreeMap<String, Entry>,
}

impl File {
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
    let file: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
    if file.version != 1 || file.entries.len() > 1024 {
      return Err(Error::Storage);
    }
    for (host, e) in &file.entries {
      if !intrax_core::msg::valid_remote_service_id(&e.service)
        || e.generation == 0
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

// Multiple handles in the same process must not race the read-modify-write sequence.
// Deployments must still have only one server process per configuration directory.
static WRITER: Mutex<()> = Mutex::const_new(());

/// A durable record of ownership, not part of the service catalog export.
/// A generation is a monotonically increasing catalog revision, including removals.
#[derive(Clone)]
pub struct Journal {
  path: PathBuf,
}

impl Journal {
  pub fn new(directory: &Path) -> Self {
    Self {
      path: directory.join("service-dns.json"),
    }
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
  /// immediately before issuing a potentially irreversible create.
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
    };
    tokio::spawn(async move {
      let _guard = guard;
      reconcile_locked(client.as_ref(), path, &host, entry, still_current).await
    })
    .await
    .map_err(|_| Error::Storage)?
  }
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
    if entry.generation < old.generation
      || (entry.generation == old.generation && entry.action != old.action)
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
    }
  } else if file.entries.len() >= 1024 {
    return Err(Error::Storage);
  }
  if entry.action == Action::Cleanup
    && let State::Owned(id) = &entry.state
  {
    entry.state = State::Deleting(id.clone());
  }
  if !file.entries.get(host).is_some_and(|old| {
    old.generation == entry.generation && old.action == entry.action && old.state == entry.state
  }) {
    file.save(&path, host, &entry).await?;
  }
  if entry.action == Action::Retain {
    return Ok(Outcome::Retained);
  }
  match &entry.state {
    State::Removed => return Ok(Outcome::Absent),
    // The write may have reached the provider. Even identical content cannot
    // establish ownership after a lost acknowledgement.
    State::Creating => return Err(Error::Uncertain),
    State::Planned if entry.action == Action::Cleanup => {
      entry.state = State::Removed;
      file.save(&path, host, &entry).await?;
      return Ok(Outcome::Absent);
    }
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
    State::Deleting(id) => {
      if let Some(current) = client.lookup(host).await? {
        if &current != id {
          return Err(Error::Conflict);
        }
        client.delete(id).await?;
        if client.lookup(host).await?.is_some() {
          return Ok(Outcome::Pending);
        }
      }
      entry.state = State::Removed;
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

//! 客户端隧道管理：校验 + 写回 client.toml + 下发热应用命令。

use std::path::PathBuf;
use std::sync::Mutex;

use intrax_control::client::{ClientHandle, spec_id};
use intrax_control::server::metrics_id;
use intrax_core::TunnelSpec;

pub struct ClientManager {
  config_path: PathBuf,
  tunnels: Mutex<Vec<TunnelSpec>>,
  handle: ClientHandle,
}

impl ClientManager {
  pub fn new(config_path: PathBuf, tunnels: Vec<TunnelSpec>, handle: ClientHandle) -> Self {
    Self {
      config_path,
      tunnels: Mutex::new(tunnels),
      handle,
    }
  }

  /// (id, spec) 列表。
  pub fn list(&self) -> Vec<(String, TunnelSpec)> {
    self
      .tunnels
      .lock()
      .unwrap()
      .iter()
      .filter_map(|s| spec_id(s).map(|k| (metrics_id(&k), s.clone())))
      .collect()
  }

  fn persist(&self, tunnels: &[TunnelSpec]) -> Result<(), String> {
    intrax_control::config_file::write_client_tunnels(&self.config_path, tunnels)
  }

  fn commit(
    &self,
    current: &mut Vec<TunnelSpec>,
    next: Vec<TunnelSpec>,
    command: intrax_control::client::ClientCommand,
  ) -> Result<(), String> {
    self.handle.ensure_running()?;
    self.persist(&next)?;
    if let Err(error) = self.handle.send(command) {
      return match self.persist(current) {
        Ok(()) => Err(error),
        Err(rollback) => Err(format!(
          "{error}; restoring configuration failed: {rollback}"
        )),
      };
    }
    *current = next;
    Ok(())
  }

  pub fn add(&self, spec: TunnelSpec) -> Result<(), String> {
    spec.validate().map_err(|e| e.to_string())?;
    let key = spec_id(&spec).ok_or("invalid tunnel (missing public_port/domain)")?;
    let mut current = self.tunnels.lock().unwrap();
    if current.iter().any(|s| spec_id(s).is_some_and(|k| k == key)) {
      return Err("tunnel already exists".into());
    }
    let mut next = current.clone();
    next.push(spec.clone());
    self.commit(
      &mut current,
      next,
      intrax_control::client::ClientCommand::AddTunnel(spec),
    )
  }

  pub fn remove(&self, id: &str) -> Result<(), String> {
    let mut current = self.tunnels.lock().unwrap();
    let index = current
      .iter()
      .position(|s| spec_id(s).is_some_and(|k| metrics_id(&k) == id))
      .ok_or("tunnel not found")?;
    let mut next = current.clone();
    let key = spec_id(&next.remove(index)).ok_or("invalid tunnel")?;
    self.commit(
      &mut current,
      next,
      intrax_control::client::ClientCommand::RemoveTunnel(key),
    )
  }

  pub fn update(&self, id: &str, spec: TunnelSpec) -> Result<(), String> {
    spec.validate().map_err(|e| e.to_string())?;
    let key = spec_id(&spec).ok_or("invalid tunnel (missing public_port/domain)")?;
    let mut current = self.tunnels.lock().unwrap();
    let index = current
      .iter()
      .position(|s| spec_id(s).is_some_and(|k| metrics_id(&k) == id))
      .ok_or("tunnel not found")?;
    if current
      .iter()
      .enumerate()
      .any(|(i, s)| i != index && spec_id(s).is_some_and(|k| k == key))
    {
      return Err("tunnel already exists".into());
    }
    let old_key = spec_id(&current[index]).ok_or("invalid tunnel")?;
    let mut next = current.clone();
    next[index] = spec.clone();
    self.commit(
      &mut current,
      next,
      intrax_control::client::ClientCommand::UpdateTunnel(old_key, spec),
    )
  }

  pub fn reconnect(&self) {
    self.handle.reconnect();
  }

  pub fn switch_server(&self, name: &str) -> Result<(), String> {
    self.handle.ensure_running()?;
    self.handle.switch_server(name)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use intrax_core::TunnelType;

  fn tcp(port: u16) -> TunnelSpec {
    TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: port,
      public_port: Some(port),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
  }

  struct Fixture {
    dir: PathBuf,
    manager: ClientManager,
    rx: tokio::sync::mpsc::UnboundedReceiver<intrax_control::client::ClientCommand>,
  }

  impl Fixture {
    fn new() -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-manager-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
      ));
      std::fs::create_dir_all(&dir).unwrap();
      let path = dir.join("client.toml");
      std::fs::write(&path, "server_addr = \"s\"\ntunnels = []\n").unwrap();
      let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
      Self {
        dir,
        manager: ClientManager::new(path, vec![], ClientHandle::new(tx)),
        rx,
      }
    }
    fn text(&self) -> String {
      std::fs::read_to_string(self.dir.join("client.toml")).unwrap()
    }
  }
  impl Drop for Fixture {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.dir);
    }
  }

  #[test]
  fn invalid_or_conflicting_update_preserves_old_configuration() {
    let mut f = Fixture::new();
    f.manager.add(tcp(2222)).unwrap();
    f.manager.add(tcp(3333)).unwrap();
    while f.rx.try_recv().is_ok() {}
    let before = f.text();
    let mut invalid = tcp(4444);
    invalid.local_port = 0;
    assert!(f.manager.update("tcp:2222", invalid).is_err());
    assert!(f.manager.update("tcp:2222", tcp(3333)).is_err());
    assert_eq!(f.text(), before);
    assert_eq!(f.manager.list().len(), 2);
    assert!(f.rx.try_recv().is_err());
  }

  #[test]
  fn update_persists_once_and_queues_one_command() {
    let mut f = Fixture::new();
    f.manager.add(tcp(2222)).unwrap();
    f.rx.try_recv().unwrap();
    f.manager.update("tcp:2222", tcp(3333)).unwrap();
    assert_eq!(f.manager.list()[0].0, "tcp:3333");
    assert!(!f.text().contains("public_port = 2222"));
    assert!(matches!(
      f.rx.try_recv().unwrap(),
      intrax_control::client::ClientCommand::UpdateTunnel(_, _)
    ));
    assert!(f.rx.try_recv().is_err());
  }

  #[test]
  fn stopped_runtime_and_failed_write_preserve_configuration() {
    let mut f = Fixture::new();
    f.manager.add(tcp(2222)).unwrap();
    f.rx.try_recv().unwrap();
    let before = f.text();
    std::fs::rename(f.dir.join("client.toml"), f.dir.join("saved.toml")).unwrap();
    assert!(f.manager.update("tcp:2222", tcp(3333)).is_err());
    assert_eq!(f.manager.list()[0].0, "tcp:2222");
    assert!(f.rx.try_recv().is_err());
    std::fs::rename(f.dir.join("saved.toml"), f.dir.join("client.toml")).unwrap();
    f.rx.close();
    assert!(f.manager.update("tcp:2222", tcp(3333)).is_err());
    assert_eq!(f.text(), before);
  }

  #[test]
  fn concurrent_adds_preserve_all_changes() {
    let f = Fixture::new();
    std::thread::scope(|scope| {
      for port in 2200..2216 {
        let manager = &f.manager;
        scope.spawn(move || manager.add(tcp(port)).unwrap());
      }
    });
    assert_eq!(f.manager.list().len(), 16);
    assert_eq!(f.text().matches("[[tunnels]]").count(), 16);
  }

  #[test]
  fn add_remove_persists_and_sends() {
    let dir = std::env::temp_dir().join(format!("intrax-mgr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(&path, "server_addr = \"s\"\ntunnels = []\n").unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let h = ClientHandle::new(tx);
    let mgr = ClientManager::new(path.clone(), vec![], h);

    mgr.add(tcp(2222)).unwrap();
    assert!(matches!(
      rx.try_recv().unwrap(),
      intrax_control::client::ClientCommand::AddTunnel(_)
    ));
    assert_eq!(mgr.list().len(), 1);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("public_port = 2222"));

    mgr.remove("tcp:2222").unwrap();
    assert!(matches!(
      rx.try_recv().unwrap(),
      intrax_control::client::ClientCommand::RemoveTunnel(_)
    ));
    assert_eq!(mgr.list().len(), 0);
  }
}

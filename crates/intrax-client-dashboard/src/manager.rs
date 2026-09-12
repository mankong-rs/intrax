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

  pub fn add(&self, spec: TunnelSpec) -> Result<(), String> {
    spec.validate().map_err(|e| e.to_string())?;
    let key = spec_id(&spec).ok_or("invalid tunnel (missing public_port/domain)")?;
    let mut next = self.tunnels.lock().unwrap().clone();
    if next.iter().any(|s| spec_id(s).is_some_and(|k| k == key)) {
      return Err("tunnel already exists".into());
    }
    next.push(spec.clone());
    self.persist(&next)?;
    *self.tunnels.lock().unwrap() = next;
    self
      .handle
      .add_tunnel(spec)
      .map_err(|_| "client not running".to_string())
  }

  pub fn remove(&self, id: &str) -> Result<(), String> {
    let mut next = self.tunnels.lock().unwrap().clone();
    let before = next.len();
    let mut removed_key = None;
    next.retain(|s| match spec_id(s) {
      Some(k) if metrics_id(&k) == id => {
        removed_key = Some(k);
        false
      }
      _ => true,
    });
    if next.len() == before {
      return Err("tunnel not found".into());
    }
    self.persist(&next)?;
    *self.tunnels.lock().unwrap() = next;
    if let Some(k) = removed_key {
      self
        .handle
        .remove_tunnel(k)
        .map_err(|_| "client not running".to_string())?;
    }
    Ok(())
  }

  pub fn update(&self, id: &str, spec: TunnelSpec) -> Result<(), String> {
    self.remove(id)?;
    self.add(spec)
  }

  pub fn reconnect(&self) {
    self.handle.reconnect();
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
      extra: vec![],
    }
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

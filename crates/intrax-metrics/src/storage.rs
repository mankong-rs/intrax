//! 账本/审计磁盘占用快照（只读统计，不修改业务文件）。

use std::path::Path;

use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct StorageEntry {
  pub enabled: bool,
  pub ready: bool,
  pub files: u64,
  pub bytes: u64,
  pub backups: u64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct StorageSnapshot {
  pub ledger: StorageEntry,
  pub audit: StorageEntry,
}

fn dir_stats(dir: &Path) -> (u64, u64) {
  let Ok(entries) = std::fs::read_dir(dir) else {
    return (0, 0);
  };
  let mut files = 0u64;
  let mut bytes = 0u64;
  for entry in entries.flatten() {
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if meta.is_file() {
      files += 1;
      bytes = bytes.saturating_add(meta.len());
    }
  }
  (files, bytes)
}

fn audit_stats(path: &Path) -> (u64, u64, u64) {
  let parent = match path.parent() {
    Some(p) if !p.as_os_str().is_empty() => p,
    _ => Path::new("."),
  };
  let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
    return (0, 0, 0);
  };
  let prefix = format!("{name}.");
  let Ok(entries) = std::fs::read_dir(parent) else {
    return (0, 0, 0);
  };
  let mut files = 0u64;
  let mut bytes = 0u64;
  let mut backups = 0u64;
  for entry in entries.flatten() {
    let fname = entry.file_name();
    let Some(fname) = fname.to_str() else {
      continue;
    };
    let is_active = fname == name;
    let is_backup = fname
      .strip_prefix(&prefix)
      .is_some_and(|idx| idx.parse::<u32>().is_ok_and(|n| n >= 1));
    if !is_active && !is_backup {
      continue;
    }
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if !meta.is_file() {
      continue;
    }
    files += 1;
    bytes = bytes.saturating_add(meta.len());
    if is_backup {
      backups += 1;
    }
  }
  (files, bytes, backups)
}

pub fn ledger_storage(dir: Option<&str>) -> StorageEntry {
  let Some(dir) = dir else {
    return StorageEntry::default();
  };
  let path = Path::new(dir);
  let ready = path.is_dir();
  let (files, bytes) = if ready { dir_stats(path) } else { (0, 0) };
  StorageEntry {
    enabled: true,
    ready,
    files,
    bytes,
    backups: 0,
  }
}

pub fn audit_storage(path: Option<&str>) -> StorageEntry {
  let Some(path) = path else {
    return StorageEntry::default();
  };
  let path = Path::new(path);
  let parent = match path.parent() {
    Some(p) if !p.as_os_str().is_empty() => p,
    _ => Path::new("."),
  };
  let ready = path.is_file() || parent.is_dir();
  let (files, bytes, backups) = if ready { audit_stats(path) } else { (0, 0, 0) };
  StorageEntry {
    enabled: true,
    ready,
    files,
    bytes,
    backups,
  }
}

pub fn storage_snapshot(ledger_dir: Option<&str>, audit_log: Option<&str>) -> StorageSnapshot {
  StorageSnapshot {
    ledger: ledger_storage(ledger_dir),
    audit: audit_storage(audit_log),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn snapshots_ledger_and_rotated_audit_files() {
    let dir = std::env::temp_dir().join(format!(
      "intrax-storage-{}-{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
    ));
    let audit_dir = dir.join("audit");
    let ledger_dir = dir.join("ledger");
    std::fs::create_dir_all(&audit_dir).unwrap();
    std::fs::create_dir_all(&ledger_dir).unwrap();
    std::fs::write(audit_dir.join("audit.jsonl"), b"abc").unwrap();
    std::fs::write(audit_dir.join("audit.jsonl.1"), b"12345").unwrap();
    std::fs::write(audit_dir.join("audit.jsonl.2"), b"1234567").unwrap();
    std::fs::write(audit_dir.join("unrelated"), b"ignored").unwrap();
    std::fs::write(ledger_dir.join("totals.json"), b"{}").unwrap();
    let storage = storage_snapshot(
      Some(ledger_dir.to_str().unwrap()),
      Some(audit_dir.join("audit.jsonl").to_str().unwrap()),
    );
    assert!(storage.ledger.enabled && storage.ledger.ready);
    assert_eq!(storage.ledger.files, 1);
    assert_eq!(storage.ledger.bytes, 2);
    assert!(storage.audit.enabled && storage.audit.ready);
    assert_eq!(storage.audit.files, 3);
    assert_eq!(storage.audit.backups, 2);
    assert_eq!(storage.audit.bytes, 3 + 5 + 7);
    let _ = std::fs::remove_dir_all(&dir);
  }
}

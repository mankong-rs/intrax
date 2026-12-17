//! 账本/审计备份与恢复（只包含账本与审计文件，不含证书/私钥/token/配置）。
//!
//! 备份格式为目录：`manifest.json` + `ledger/*` + `audit/*`；可自行打包/传输。
//! 恢复前完整校验 manifest 与 SHA-256，拒绝路径穿越与未确认的非空目标。

use std::path::{Component, Path, PathBuf};

use intrax_core::ServerConfig;
use serde::{Deserialize, Serialize};

const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
  pub format_version: u32,
  pub created_at: u64,
  pub app_version: String,
  pub files: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
  /// 相对备份根目录，例如 `ledger/totals.json` 或 `audit/audit.jsonl.1`。
  pub path: String,
  pub size: u64,
  pub sha256: String,
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn audit_backup_names(audit_path: &Path) -> Vec<PathBuf> {
  let parent = audit_path.parent().unwrap_or_else(|| Path::new("."));
  let name = audit_path
    .file_name()
    .and_then(|s| s.to_str())
    .unwrap_or("");
  if name.is_empty() {
    return Vec::new();
  }
  let mut out = Vec::new();
  if audit_path.is_file() {
    out.push(audit_path.to_path_buf());
  }
  let prefix = format!("{name}.");
  if let Ok(entries) = std::fs::read_dir(parent) {
    let mut backups: Vec<(u32, PathBuf)> = entries
      .flatten()
      .filter_map(|e| {
        let fname = e.file_name();
        let s = fname.to_str()?;
        let idx = s.strip_prefix(&prefix)?.parse::<u32>().ok()?;
        if idx >= 1 && e.path().is_file() {
          Some((idx, e.path()))
        } else {
          None
        }
      })
      .collect();
    backups.sort_by_key(|(idx, _)| *idx);
    out.extend(backups.into_iter().map(|(_, p)| p));
  }
  out
}

pub fn backup(config: &ServerConfig, out_dir: &Path, force: bool) -> Result<(), String> {
  if config.ledger_dir.is_none() && config.audit_log.is_none() {
    return Err("server config has neither ledger_dir nor audit_log".into());
  }
  if out_dir.exists() {
    let non_empty = std::fs::read_dir(out_dir)
      .map(|mut it| it.next().is_some())
      .unwrap_or(true);
    if non_empty && !force {
      return Err(format!(
        "backup directory {} is not empty (use --force to overwrite)",
        out_dir.display()
      ));
    }
    if force {
      std::fs::remove_dir_all(out_dir)
        .map_err(|e| format!("clear backup dir {}: {e}", out_dir.display()))?;
    }
  }
  std::fs::create_dir_all(out_dir).map_err(|e| format!("create backup dir: {e}"))?;

  let mut files = Vec::new();
  let add_file = |src: &Path, rel: String, files: &mut Vec<FileEntry>| -> Result<(), String> {
    let bytes = std::fs::read(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    let dst = out_dir.join(&rel);
    if let Some(parent) = dst.parent() {
      std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(&dst, &bytes).map_err(|e| format!("write {}: {e}", dst.display()))?;
    files.push(FileEntry {
      path: rel,
      size: bytes.len() as u64,
      sha256: intrax_io::cert::sha256_hex(&bytes),
    });
    Ok(())
  };

  if let Some(dir) = &config.ledger_dir {
    let dir = Path::new(dir);
    if !dir.is_dir() {
      return Err(format!("ledger_dir not ready: {}", dir.display()));
    }
    let mut names: Vec<String> = std::fs::read_dir(dir)
      .map_err(|e| format!("read ledger_dir: {e}"))?
      .flatten()
      .filter(|e| e.path().is_file())
      .filter_map(|e| e.file_name().into_string().ok())
      .collect();
    names.sort();
    for name in names {
      add_file(&dir.join(&name), format!("ledger/{name}"), &mut files)?;
    }
  }
  if let Some(log) = &config.audit_log {
    let log = Path::new(log);
    let paths = audit_backup_names(log);
    if paths.is_empty() && !log.exists() {
      // 审计文件尚未创建（尚未有事件）：允许空备份或提示；这里允许。
    }
    for p in paths {
      let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid audit file name")?;
      add_file(&p, format!("audit/{name}"), &mut files)?;
    }
  }
  files.sort_by(|a, b| a.path.cmp(&b.path));
  let manifest = Manifest {
    format_version: FORMAT_VERSION,
    created_at: now_unix(),
    app_version: env!("CARGO_PKG_VERSION").into(),
    files,
  };
  let json = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
  std::fs::write(out_dir.join("manifest.json"), json).map_err(|e| e.to_string())?;
  Ok(())
}

fn safe_relative(path: &str) -> Result<PathBuf, String> {
  let p = Path::new(path);
  if p.is_absolute() || path.contains('\\') {
    return Err(format!("unsafe backup path {path:?}"));
  }
  for comp in p.components() {
    match comp {
      Component::Normal(c) => {
        if c == "." || c == ".." {
          return Err(format!("unsafe backup path {path:?}"));
        }
      }
      _ => return Err(format!("unsafe backup path {path:?}")),
    }
  }
  let first = p.components().next().and_then(|c| match c {
    Component::Normal(s) => s.to_str(),
    _ => None,
  });
  if !matches!(first, Some("ledger" | "audit")) {
    return Err(format!("unsupported backup path {path:?}"));
  }
  Ok(p.to_path_buf())
}

fn audit_basename(audit_path: &Path) -> Option<String> {
  audit_path
    .file_name()
    .and_then(|s| s.to_str())
    .map(str::to_string)
}

fn target_for(config: &ServerConfig, rel: &str) -> Result<PathBuf, String> {
  let parts: Vec<&str> = rel.split('/').collect();
  match parts.as_slice() {
    ["ledger", name] => {
      let dir = config
        .ledger_dir
        .as_deref()
        .ok_or("backup contains ledger but config has no ledger_dir")?;
      if name.is_empty() || *name == "." || *name == ".." {
        return Err(format!("unsafe ledger file {rel:?}"));
      }
      Ok(Path::new(dir).join(name))
    }
    ["audit", name] => {
      let log = config
        .audit_log
        .as_deref()
        .ok_or("backup contains audit but config has no audit_log")?;
      let log_path = Path::new(log);
      let base = audit_basename(log_path).ok_or("invalid audit_log path")?;
      if name.is_empty() || *name == "." || *name == ".." {
        return Err(format!("unsafe audit file {rel:?}"));
      }
      let valid = *name == base
        || name
          .strip_prefix(&format!("{base}."))
          .is_some_and(|idx| idx.parse::<u32>().is_ok_and(|n| n >= 1));
      if !valid {
        return Err(format!(
          "unexpected audit file {name:?} (expected {base} or backups)"
        ));
      }
      let parent = log_path.parent().unwrap_or_else(|| Path::new("."));
      Ok(parent.join(name))
    }
    _ => Err(format!("unexpected backup path {rel:?}")),
  }
}

pub fn restore(backup_dir: &Path, config: &ServerConfig, force: bool) -> Result<(), String> {
  let manifest_path = backup_dir.join("manifest.json");
  let text =
    std::fs::read(&manifest_path).map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
  let manifest: Manifest =
    serde_json::from_slice(&text).map_err(|e| format!("parse manifest: {e}"))?;
  if manifest.format_version != FORMAT_VERSION {
    return Err(format!(
      "unsupported backup format_version {}",
      manifest.format_version
    ));
  }
  // 先完整校验所有内容与目标，再写入，避免半写状态。
  let mut planned = Vec::new();
  for f in &manifest.files {
    let rel = safe_relative(&f.path)?;
    let src = backup_dir.join(&rel);
    let bytes = std::fs::read(&src).map_err(|e| format!("read {}: {e}", src.display()))?;
    if bytes.len() as u64 != f.size {
      return Err(format!("size mismatch for {}", f.path));
    }
    let actual = intrax_io::cert::sha256_hex(&bytes);
    if actual != f.sha256 {
      return Err(format!("sha256 mismatch for {}", f.path));
    }
    let target = target_for(config, &f.path)?;
    planned.push((target, bytes));
  }
  if !force {
    for (target, _) in &planned {
      if target.exists() {
        return Err(format!(
          "target {} exists (use --force to overwrite)",
          target.display()
        ));
      }
    }
    if let Some(dir) = &config.ledger_dir {
      let p = Path::new(dir);
      if p.is_dir()
        && p
          .read_dir()
          .map(|mut it| it.next().is_some())
          .unwrap_or(false)
      {
        return Err(format!("ledger_dir {} is not empty (use --force)", dir));
      }
    }
  }
  for (target, bytes) in planned {
    if let Some(parent) = target.parent()
      && !parent.as_os_str().is_empty()
    {
      std::fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let tmp = target.with_extension(format!("restore-tmp-{}", std::process::id()));
    std::fs::write(&tmp, &bytes).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &target).map_err(|e| format!("rename {}: {e}", target.display()))?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn config_for(dir: &Path) -> ServerConfig {
    ServerConfig {
      ledger_dir: Some(dir.join("ledger").to_string_lossy().to_string()),
      audit_log: Some(dir.join("audit/audit.jsonl").to_string_lossy().to_string()),
      ..Default::default()
    }
  }

  #[test]
  fn backup_and_restore_roundtrip_without_secrets() {
    let root = std::env::temp_dir().join(format!(
      "intrax-backup-{}-{}",
      std::process::id(),
      now_unix()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src");
    let cfg = config_for(&src);
    std::fs::create_dir_all(src.join("ledger")).unwrap();
    std::fs::create_dir_all(src.join("audit")).unwrap();
    std::fs::write(src.join("ledger/totals.json"), b"{\"egress\":1}").unwrap();
    std::fs::write(src.join("audit/audit.jsonl"), b"{\"action\":\"a\"}\n").unwrap();
    std::fs::write(src.join("audit/audit.jsonl.1"), b"old\n").unwrap();
    let backup_dir = root.join("backup");
    backup(&cfg, &backup_dir, false).unwrap();
    let manifest: Manifest =
      serde_json::from_slice(&std::fs::read(backup_dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.format_version, 1);
    assert!(
      manifest
        .files
        .iter()
        .any(|f| f.path == "ledger/totals.json")
    );
    assert!(
      manifest
        .files
        .iter()
        .any(|f| f.path == "audit/audit.jsonl.1")
    );
    assert!(!serde_json::to_string(&manifest).unwrap().contains("token"));

    let dst = root.join("dst");
    let dst_cfg = config_for(&dst);
    restore(&backup_dir, &dst_cfg, false).unwrap();
    assert_eq!(
      std::fs::read(dst.join("ledger/totals.json")).unwrap(),
      b"{\"egress\":1}"
    );
    assert_eq!(
      std::fs::read(dst.join("audit/audit.jsonl.1")).unwrap(),
      b"old\n"
    );
    // 非空目标未确认拒绝覆盖
    assert!(restore(&backup_dir, &dst_cfg, false).is_err());
    // 篡改校验失败
    std::fs::write(backup_dir.join("ledger/totals.json"), b"tampered").unwrap();
    assert!(restore(&backup_dir, &dst_cfg, true).is_err());
    let _ = std::fs::remove_dir_all(&root);
  }

  #[test]
  fn restore_rejects_unsafe_paths() {
    assert!(safe_relative("../evil").is_err());
    assert!(safe_relative("/etc/passwd").is_err());
    assert!(safe_relative("ledger/../../x").is_err());
    assert!(safe_relative("certs/server.key").is_err());
    assert!(safe_relative("ledger/totals.json").is_ok());
  }
}

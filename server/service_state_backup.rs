//! Offline backup and restore for v0.18 service governance state.
//! Never includes configuration, tokens, certificate material, or credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use intrax_core::ServerConfig;
use serde::{Deserialize, Serialize};

const FORMAT_VERSION: u32 = 1;
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
const SERVICES: &str = "control/services.json";
const DNS_JOURNAL: &str = "control/service-dns.json";
const PUBLICATION: &str = "control/service-publication.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
  format_version: u32,
  created_at: u64,
  app_version: String,
  files: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
  path: String,
  size: u64,
  sha256: String,
}

fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn read_limited(path: &Path) -> Result<Option<Vec<u8>>, String> {
  let meta = match std::fs::metadata(path) {
    Ok(meta) => meta,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(format!("read {} metadata: {e}", path.display())),
  };
  if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
    return Err(format!(
      "service governance file {} must be a regular file up to {MAX_FILE_BYTES} bytes",
      path.display()
    ));
  }
  std::fs::read(path)
    .map(Some)
    .map_err(|e| format!("read {}: {e}", path.display()))
}

fn collect_sources(config_dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
  let mut files = BTreeMap::new();
  for (rel, name) in [
    (SERVICES, "services.json"),
    (DNS_JOURNAL, "service-dns.json"),
    (PUBLICATION, "service-publication.json"),
  ] {
    if let Some(bytes) = read_limited(&config_dir.join(name))? {
      files.insert(rel.to_string(), bytes);
    }
  }
  Ok(files)
}

fn static_keys(config: &ServerConfig) -> BTreeSet<String> {
  config.access.tunnels.keys().cloned().collect()
}

fn validate_sources(
  config: &ServerConfig,
  cert_dir: &Path,
  sources: &BTreeMap<String, Vec<u8>>,
  for_restore: bool,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
  let services = sources
    .get(SERVICES)
    .ok_or("service state backup requires services.json")?;
  let services = std::str::from_utf8(services).map_err(|_| "services.json is not UTF-8")?;
  intrax_control::services::validate_service_json(
    services,
    cert_dir,
    &static_keys(config),
    &config.service_publication,
  )?;
  let mut restored = sources.clone();
  if let Some(journal) = sources.get(DNS_JOURNAL) {
    intrax_control::dns_provider::records::validate_restore_journal(journal)?;
    if for_restore {
      restored.insert(
        DNS_JOURNAL.into(),
        intrax_control::dns_provider::records::prepare_restore_journal(journal)?,
      );
    }
  }
  if let Some(state) = sources.get(PUBLICATION) {
    intrax_control::service_publication::validate_publication_state(state)?;
  }
  Ok(restored)
}

fn ensure_empty_output(out_dir: &Path, force: bool) -> Result<(), String> {
  if out_dir.exists() {
    let non_empty = std::fs::read_dir(out_dir)
      .map(|mut entries| entries.next().is_some())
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
  Ok(())
}

pub fn backup(
  config: &ServerConfig,
  config_dir: &Path,
  cert_dir: &Path,
  out_dir: &Path,
  force: bool,
) -> Result<(), String> {
  let config_abs = std::fs::canonicalize(config_dir)
    .map_err(|e| format!("resolve config dir {}: {e}", config_dir.display()))?;
  let out_abs = if out_dir.exists() {
    std::fs::canonicalize(out_dir)
      .map_err(|e| format!("resolve backup dir {}: {e}", out_dir.display()))?
  } else {
    let parent = out_dir
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .unwrap_or(Path::new("."));
    std::fs::canonicalize(parent)
      .map_err(|e| format!("resolve backup parent {}: {e}", parent.display()))?
      .join(
        out_dir
          .file_name()
          .ok_or("backup directory has no file name")?,
      )
  };
  if config_abs.starts_with(&out_abs) {
    return Err("backup directory must not contain the service state directory".into());
  }
  // Atomic runtime writers still update files independently. Require two
  // matching reads and document that the server must be stopped for backup.
  let mut sources = None;
  for _ in 0..3 {
    let first = collect_sources(config_dir)?;
    std::thread::sleep(std::time::Duration::from_millis(20));
    let second = collect_sources(config_dir)?;
    if first == second {
      sources = Some(second);
      break;
    }
  }
  let sources =
    sources.ok_or("service governance state changed during backup; stop the server and retry")?;
  validate_sources(config, cert_dir, &sources, false)?;
  ensure_empty_output(out_dir, force)?;
  std::fs::create_dir_all(out_dir).map_err(|e| format!("create backup dir: {e}"))?;
  let mut files = Vec::new();
  for (rel, bytes) in &sources {
    let dst = out_dir.join(rel);
    if let Some(parent) = dst.parent() {
      std::fs::create_dir_all(parent).map_err(|e| format!("create backup dir: {e}"))?;
    }
    std::fs::write(&dst, bytes).map_err(|e| format!("write {}: {e}", dst.display()))?;
    files.push(FileEntry {
      path: rel.clone(),
      size: bytes.len() as u64,
      sha256: intrax_io::cert::sha256_hex(bytes),
    });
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

fn stage_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
  let mut options = std::fs::OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
  }
  let mut file = options
    .open(path)
    .map_err(|e| format!("create {}: {e}", path.display()))?;
  file
    .write_all(bytes)
    .and_then(|()| file.sync_all())
    .map_err(|e| format!("write {}: {e}", path.display()))?;
  Ok(())
}

fn restore_files(
  config_dir: &Path,
  prepared: &BTreeMap<String, Vec<u8>>,
  force: bool,
) -> Result<(), String> {
  std::fs::create_dir_all(config_dir)
    .map_err(|e| format!("create config directory {}: {e}", config_dir.display()))?;
  let suffix = format!("{}-{}", std::process::id(), now_unix());
  let mut archived = Vec::new();
  for (rel, name) in [
    (DNS_JOURNAL, "service-dns.json"),
    (PUBLICATION, "service-publication.json"),
  ] {
    if prepared.contains_key(rel) {
      continue;
    }
    let target = config_dir.join(name);
    if target.exists() {
      if !force {
        return Err(format!(
          "target {} is not present in the backup (use --force to archive it)",
          target.display()
        ));
      }
      archived.push((
        target,
        config_dir.join(format!("{name}.pre-restore-{suffix}")),
      ));
    }
  }
  let mut staged = Vec::new();
  for (index, (rel, bytes)) in prepared.iter().enumerate() {
    let name = Path::new(rel)
      .file_name()
      .and_then(|name| name.to_str())
      .ok_or("invalid service state backup path")?;
    let target = config_dir.join(name);
    if target.exists() && !force {
      return Err(format!(
        "target {} exists (use --force to overwrite)",
        target.display()
      ));
    }
    let tmp = config_dir.join(format!(".{name}.restore-{suffix}-{index}.tmp"));
    let rollback = config_dir.join(format!(".{name}.restore-{suffix}-{index}.old"));
    staged.push((tmp, target, rollback, bytes));
  }
  for (tmp, _, _, bytes) in &staged {
    if let Err(error) = stage_file(tmp, bytes) {
      for (tmp, _, _, _) in &staged {
        let _ = std::fs::remove_file(tmp);
      }
      return Err(error);
    }
  }
  let mut archived_done: Vec<(PathBuf, PathBuf)> = Vec::new();
  for (target, archive) in &archived {
    if let Err(error) = std::fs::rename(target, archive) {
      for (tmp, _, _, _) in &staged {
        let _ = std::fs::remove_file(tmp);
      }
      for (target, archive) in archived_done.iter().rev() {
        let _ = std::fs::rename(archive, target);
      }
      return Err(format!("archive {}: {error}", target.display()));
    }
    archived_done.push((target.clone(), archive.clone()));
  }
  let mut committed: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
  for (tmp, target, rollback, _) in &staged {
    let previous = if target.exists() {
      if let Err(error) = std::fs::rename(target, rollback) {
        for (tmp, _, _, _) in &staged {
          let _ = std::fs::remove_file(tmp);
        }
        for (target, old) in committed.iter().rev() {
          let _ = std::fs::remove_file(target);
          if let Some(old) = old {
            let _ = std::fs::rename(old, target);
          }
        }
        for (target, archive) in archived_done.iter().rev() {
          let _ = std::fs::rename(archive, target);
        }
        return Err(format!("prepare replace {}: {error}", target.display()));
      }
      Some(rollback.clone())
    } else {
      None
    };
    if let Err(error) = std::fs::rename(tmp, target) {
      if let Some(old) = &previous {
        let _ = std::fs::rename(old, target);
      }
      for (tmp, _, _, _) in &staged {
        let _ = std::fs::remove_file(tmp);
      }
      for (target, old) in committed.iter().rev() {
        let _ = std::fs::remove_file(target);
        if let Some(old) = old {
          let _ = std::fs::rename(old, target);
        }
      }
      for (target, archive) in archived_done.iter().rev() {
        let _ = std::fs::rename(archive, target);
      }
      return Err(format!("install {}: {error}", target.display()));
    }
    committed.push((target.clone(), previous));
  }
  for (_, old) in committed {
    if let Some(old) = old {
      let _ = std::fs::remove_file(old);
    }
  }
  Ok(())
}

pub fn restore(
  backup_dir: &Path,
  config: &ServerConfig,
  config_dir: &Path,
  cert_dir: &Path,
  force: bool,
) -> Result<(), String> {
  let manifest_bytes = std::fs::read(backup_dir.join("manifest.json"))
    .map_err(|e| format!("read manifest.json: {e}"))?;
  let manifest: Manifest =
    serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse manifest: {e}"))?;
  if manifest.format_version != FORMAT_VERSION {
    return Err(format!(
      "unsupported service state backup format {}",
      manifest.format_version
    ));
  }
  let mut sources = BTreeMap::new();
  for entry in &manifest.files {
    if !matches!(entry.path.as_str(), SERVICES | DNS_JOURNAL | PUBLICATION)
      || sources.contains_key(&entry.path)
    {
      return Err(format!(
        "unexpected service state backup path {:?}",
        entry.path
      ));
    }
    let bytes = std::fs::read(backup_dir.join(&entry.path))
      .map_err(|e| format!("read {}: {e}", entry.path))?;
    if bytes.len() as u64 != entry.size || intrax_io::cert::sha256_hex(&bytes) != entry.sha256 {
      return Err(format!("checksum mismatch for {}", entry.path));
    }
    sources.insert(entry.path.clone(), bytes);
  }
  // Validate every target and transform before changing any live file.
  let prepared = validate_sources(config, cert_dir, &sources, true)?;
  restore_files(config_dir, &prepared, force)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn temp(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
      "intrax-state-backup-{tag}-{}-{}",
      std::process::id(),
      now_unix()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
  }

  fn seed(root: &Path) {
    std::fs::write(
      root.join("services.json"),
      r#"{"version":1,"revision":2,"services":[]}"#,
    )
    .unwrap();
    std::fs::write(
      root.join("service-dns.json"),
      r#"{"version":1,"entries":{"web.apps.example.com":{"service":"web","generation":2,"policy":{"provider":"alidns","zone":"example.com","target":{"type":"A","value":"192.0.2.1"},"ttl":600},"action":"cleanup","state":{"deleting":"123"},"retry_at":1800000100,"failures":2}}}"#,
    )
    .unwrap();
    std::fs::write(
      root.join("service-publication.json"),
      r#"{"version":1,"records":{}}"#,
    )
    .unwrap();
    std::fs::write(root.join("dashboard-tokens.json"), "private-test-value").unwrap();
  }

  #[test]
  fn state_backup_roundtrip_sanitizes_deletion_and_excludes_secrets() {
    let root = temp("roundtrip");
    let src = root.join("src");
    let dst = root.join("dst");
    let certs = root.join("certs");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    seed(&src);
    let cfg = ServerConfig::default();
    let out = root.join("backup");
    backup(&cfg, &src, &certs, &out, false).unwrap();
    assert!(backup(&cfg, &src, &certs, &root, true).is_err());
    let manifest: Manifest =
      serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.files.len(), 3);
    assert!(
      !manifest
        .files
        .iter()
        .any(|f| f.path.contains("dashboard-tokens"))
    );
    assert!(!out.join("dashboard-tokens.json").exists());
    restore(&out, &cfg, &dst, &certs, false).unwrap();
    assert_eq!(
      std::fs::read(dst.join("services.json")).unwrap(),
      std::fs::read(src.join("services.json")).unwrap()
    );
    let journal: serde_json::Value =
      serde_json::from_slice(&std::fs::read(dst.join("service-dns.json")).unwrap()).unwrap();
    let entry = &journal["entries"]["web.apps.example.com"];
    assert_eq!(entry["state"]["owned"], "123");
    assert_eq!(entry["action"], "retain");
    assert_eq!(entry["retry_at"], 0);
    assert_eq!(entry["failures"], 0);
    assert!(!dst.join("dashboard-tokens.json").exists());
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      assert_eq!(
        std::fs::metadata(dst.join("service-dns.json"))
          .unwrap()
          .permissions()
          .mode()
          & 0o777,
        0o600
      );
    }
    assert!(restore(&out, &cfg, &dst, &certs, false).is_err());
    let _ = std::fs::remove_dir_all(root);
  }

  #[test]
  fn restore_rejects_tampered_or_unknown_files_before_writing() {
    let root = temp("reject");
    let src = root.join("src");
    let dst = root.join("dst");
    let certs = root.join("certs");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(dst.join("services.json"), b"original").unwrap();
    seed(&src);
    let cfg = ServerConfig::default();
    let out = root.join("backup");
    backup(&cfg, &src, &certs, &out, false).unwrap();
    std::fs::write(out.join(DNS_JOURNAL), b"tampered").unwrap();
    assert!(restore(&out, &cfg, &dst, &certs, true).is_err());
    assert_eq!(
      std::fs::read(dst.join("services.json")).unwrap(),
      b"original"
    );
    assert!(!dst.join("service-dns.json").exists());

    let mut manifest: Manifest =
      serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    manifest.files[0].path = "../outside".into();
    std::fs::write(
      out.join("manifest.json"),
      serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(restore(&out, &cfg, &dst, &certs, true).is_err());
    assert_eq!(
      std::fs::read(dst.join("services.json")).unwrap(),
      b"original"
    );
    let _ = std::fs::remove_dir_all(root);
  }

  #[test]
  fn restore_archives_optional_state_files_missing_from_the_snapshot() {
    let root = temp("archive");
    let src = root.join("src");
    let dst = root.join("dst");
    let certs = root.join("certs");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(
      src.join("services.json"),
      r#"{"version":1,"revision":1,"services":[]}"#,
    )
    .unwrap();
    std::fs::write(dst.join("service-dns.json"), b"current ownership").unwrap();
    let cfg = ServerConfig::default();
    let out = root.join("backup");
    backup(&cfg, &src, &certs, &out, false).unwrap();
    assert!(restore(&out, &cfg, &dst, &certs, false).is_err());
    assert_eq!(
      std::fs::read(dst.join("service-dns.json")).unwrap(),
      b"current ownership"
    );
    restore(&out, &cfg, &dst, &certs, true).unwrap();
    assert!(!dst.join("service-dns.json").exists());
    let archived = std::fs::read_dir(&dst)
      .unwrap()
      .flatten()
      .find(|entry| {
        entry
          .file_name()
          .to_str()
          .is_some_and(|name| name.starts_with("service-dns.json.pre-restore-"))
      })
      .unwrap();
    assert_eq!(
      std::fs::read(archived.path()).unwrap(),
      b"current ownership"
    );
    let _ = std::fs::remove_dir_all(root);
  }

  #[test]
  fn restore_rejects_checksum_valid_invalid_journal_without_writing() {
    let root = temp("invalid");
    let src = root.join("src");
    let dst = root.join("dst");
    let certs = root.join("certs");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    seed(&src);
    std::fs::write(
      src.join("service-dns.json"),
      br#"{"version":1,"entries":{}}"#,
    )
    .unwrap();
    let cfg = ServerConfig::default();
    let out = root.join("backup");
    backup(&cfg, &src, &certs, &out, false).unwrap();
    // Replace the journal and manifest entry consistently to isolate schema validation.
    let bad = br#"{"version":1,"entries":{"bad":{"service":"web","generation":1,"policy":{},"action":"ensure","state":"planned"}}}"#;
    std::fs::write(out.join(DNS_JOURNAL), bad).unwrap();
    let mut manifest: Manifest =
      serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    for entry in &mut manifest.files {
      if entry.path == DNS_JOURNAL {
        entry.size = bad.len() as u64;
        entry.sha256 = intrax_io::cert::sha256_hex(bad);
      }
    }
    std::fs::write(
      out.join("manifest.json"),
      serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    assert!(restore(&out, &cfg, &dst, &certs, false).is_err());
    assert!(!dst.join("services.json").exists());
    let _ = std::fs::remove_dir_all(root);
  }
}

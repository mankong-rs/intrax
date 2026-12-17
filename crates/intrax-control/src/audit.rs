//! 审计日志：追加 JSONL + 有界内存环，供管理 API/面板查询。
//!
//! 只记录动作与元信息，不记录 token、私钥、配置全文或业务载荷。

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use intrax_metrics::RuntimeMetrics;
use serde::{Deserialize, Serialize};

pub const RING_MAX: usize = 2000;

/// 一条审计事件（JSONL 单行）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
  pub ts: u64,
  pub action: String,
  pub actor: String,
  pub target: String,
  pub outcome: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<serde_json::Value>,
}

impl AuditEvent {
  pub fn new(
    action: impl Into<String>,
    actor: impl Into<String>,
    target: impl Into<String>,
    outcome: impl Into<String>,
  ) -> Self {
    Self {
      ts: crate::state::now_unix(),
      action: action.into(),
      actor: actor.into(),
      target: target.into(),
      outcome: outcome.into(),
      detail: None,
    }
  }

  pub fn with_detail(mut self, detail: serde_json::Value) -> Self {
    self.detail = Some(detail);
    self
  }
}

struct AuditInner {
  file: Option<File>,
  size: u64,
  ring: VecDeque<AuditEvent>,
}

/// 审计日志句柄（克隆共享同一文件与内存环）。
#[derive(Clone)]
pub struct AuditLog {
  inner: Arc<Inner>,
}

struct Inner {
  inner: Mutex<AuditInner>,
  runtime: Option<Arc<RuntimeMetrics>>,
  path: PathBuf,
  max_bytes: u64,
  max_files: u32,
}

impl AuditLog {
  /// 打开（或创建）审计文件，并回填最近 `RING_MAX` 条有效事件（默认 64 MiB × 5 文件轮转）。
  pub fn open(
    path: impl Into<PathBuf>,
    runtime: Option<Arc<RuntimeMetrics>>,
  ) -> std::io::Result<Self> {
    Self::open_with_rotation(
      path,
      runtime,
      intrax_core::config::DEFAULT_AUDIT_MAX_BYTES,
      intrax_core::config::DEFAULT_AUDIT_MAX_FILES,
    )
  }

  /// 打开（或创建）审计文件并配置按大小轮转。
  ///
  /// `max_bytes=0` 关闭轮转；`max_files` 为保留文件总数（含当前文件，最小 1）。
  pub fn open_with_rotation(
    path: impl Into<PathBuf>,
    runtime: Option<Arc<RuntimeMetrics>>,
    max_bytes: u64,
    max_files: u32,
  ) -> std::io::Result<Self> {
    let path = path.into();
    let max_files = max_files.max(1);
    if let Some(parent) = path.parent()
      && !parent.as_os_str().is_empty()
    {
      std::fs::create_dir_all(parent)?;
    }
    let file = open_append(&path)?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let ring = load_tail_with_rotation(&path, RING_MAX, max_files);
    Ok(Self {
      inner: Arc::new(Inner {
        inner: Mutex::new(AuditInner {
          file: Some(file),
          size,
          ring,
        }),
        runtime,
        path,
        max_bytes,
        max_files,
      }),
    })
  }

  /// 追加一条事件到 JSONL 与内存环；写文件失败仍保留内存可见并计入错误指标。
  pub fn record(&self, event: AuditEvent) -> std::io::Result<()> {
    let mut guard = self.inner.inner.lock().unwrap_or_else(|e| e.into_inner());
    guard.ring.push_back(event.clone());
    while guard.ring.len() > RING_MAX {
      guard.ring.pop_front();
    }
    let result = (|| -> std::io::Result<()> {
      let line = serde_json::to_vec(&event)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
      let line_len = line.len() as u64 + 1;
      if self.inner.max_bytes > 0
        && guard.size > 0
        && guard.size.saturating_add(line_len) > self.inner.max_bytes
        && let Err(e) = rotate_locked(&self.inner.path, &mut guard, self.inner.max_files)
      {
        // 轮转中途失败后尽量恢复活跃句柄，避免后续审计写入全部失效。
        if guard.file.is_none()
          && let Ok(file) = open_append(&self.inner.path)
        {
          guard.size = file.metadata().map(|m| m.len()).unwrap_or(0);
          guard.file = Some(file);
        }
        return Err(e);
      }
      let file = guard
        .file
        .as_mut()
        .ok_or_else(|| std::io::Error::other("audit log file not open"))?;
      file.write_all(&line)?;
      file.write_all(b"\n")?;
      guard.size = guard.size.saturating_add(line_len);
      Ok(())
    })();
    drop(guard);
    if let Err(e) = &result {
      if let Some(rt) = &self.inner.runtime {
        rt.audit_write_error();
      }
      tracing::error!("audit log write failed: {e}");
    }
    result
  }

  /// 倒序查询：可按 action 精确过滤、before_ts 翻页；最多返回 500 条。
  pub fn query(
    &self,
    action: Option<&str>,
    before_ts: Option<u64>,
    limit: usize,
  ) -> Vec<AuditEvent> {
    let limit = limit.min(500);
    if limit == 0 {
      return Vec::new();
    }
    let guard = self.inner.inner.lock().unwrap_or_else(|e| e.into_inner());
    guard
      .ring
      .iter()
      .rev()
      .filter(|e| action.is_none_or(|a| e.action == a))
      .filter(|e| before_ts.is_none_or(|ts| e.ts < ts))
      .take(limit)
      .cloned()
      .collect()
  }

  /// 导出用查询：按时间正序（旧→新），可按 action/outcome 精确过滤；最多返回 `RING_MAX` 条。
  pub fn export(
    &self,
    action: Option<&str>,
    outcome: Option<&str>,
    before_ts: Option<u64>,
    limit: usize,
  ) -> Vec<AuditEvent> {
    let limit = limit.min(RING_MAX);
    if limit == 0 {
      return Vec::new();
    }
    let guard = self.inner.inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<AuditEvent> = guard
      .ring
      .iter()
      .rev()
      .filter(|e| action.is_none_or(|a| e.action == a))
      .filter(|e| outcome.is_none_or(|o| e.outcome == o))
      .filter(|e| before_ts.is_none_or(|ts| e.ts < ts))
      .take(limit)
      .cloned()
      .collect();
    out.reverse();
    out
  }
}

fn backup_path(path: &Path, index: u32) -> PathBuf {
  let mut name = path.file_name().unwrap_or_default().to_os_string();
  name.push(format!(".{index}"));
  path.with_file_name(name)
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
  match std::fs::remove_file(path) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(e),
  }
}

fn rotate_locked(path: &Path, guard: &mut AuditInner, max_files: u32) -> std::io::Result<()> {
  // 先关闭旧活跃文件句柄，Windows 才能重命名。
  guard.file.take();
  if max_files <= 1 {
    remove_if_exists(path)?;
  } else {
    let oldest = backup_path(path, max_files - 1);
    remove_if_exists(&oldest)?;
    for i in (1..max_files - 1).rev() {
      let src = backup_path(path, i);
      if src.exists() {
        let dst = backup_path(path, i + 1);
        remove_if_exists(&dst)?;
        std::fs::rename(&src, &dst)?;
      }
    }
    if path.exists() {
      let dst = backup_path(path, 1);
      remove_if_exists(&dst)?;
      std::fs::rename(path, &dst)?;
    }
  }
  let file = open_append(path)?;
  guard.file = Some(file);
  guard.size = 0;
  Ok(())
}

fn load_events(path: &Path, ring: &mut VecDeque<AuditEvent>, max: usize) {
  let Ok(file) = File::open(path) else {
    return;
  };
  for line in BufReader::new(file).lines() {
    let Ok(line) = line else {
      break;
    };
    if line.trim().is_empty() {
      continue;
    }
    let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) else {
      continue;
    };
    ring.push_back(ev);
    while ring.len() > max {
      ring.pop_front();
    }
  }
}

fn load_tail_with_rotation(path: &Path, max: usize, max_files: u32) -> VecDeque<AuditEvent> {
  let mut ring = VecDeque::new();
  if let (Some(name), Some(parent)) = (path.file_name().and_then(|s| s.to_str()), path.parent()) {
    let prefix = format!("{name}.");
    let mut indices: Vec<u32> = std::fs::read_dir(parent)
      .ok()
      .into_iter()
      .flatten()
      .flatten()
      .filter_map(|entry| {
        let fname = entry.file_name();
        let s = fname.to_str()?;
        let idx = s.strip_prefix(&prefix)?.parse::<u32>().ok()?;
        (idx >= 1 && idx < max_files).then_some(idx)
      })
      .collect();
    indices.sort_unstable_by(|a, b| b.cmp(a));
    for idx in indices {
      load_events(&backup_path(path, idx), &mut ring, max);
    }
  }
  load_events(path, &mut ring, max);
  ring
}

fn open_append(path: &Path) -> std::io::Result<File> {
  let mut opts = OpenOptions::new();
  opts.create(true).append(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
  }
  opts.open(path)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::Ordering;

  struct TempPath(PathBuf);
  impl TempPath {
    fn new(tag: &str) -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-audit-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
      ));
      let _ = std::fs::remove_dir_all(&dir);
      Self(dir.join("audit.jsonl"))
    }
  }
  impl Drop for TempPath {
    fn drop(&mut self) {
      if let Some(parent) = self.0.parent() {
        let _ = std::fs::remove_dir_all(parent);
      }
    }
  }

  #[test]
  fn append_query_filters_pagination_and_ring_bound() {
    let tmp = TempPath::new("basic");
    let log = AuditLog::open(&tmp.0, None).unwrap();
    for i in 0..5 {
      let mut ev = AuditEvent::new(
        if i % 2 == 0 {
          "tunnel.open"
        } else {
          "tunnel.close"
        },
        "client:node-a",
        format!("tunnel:tcp:{i}"),
        "ok",
      );
      ev.ts = 100 + i;
      if i == 0 {
        ev = ev.with_detail(serde_json::json!({"k": "v"}));
      }
      log.record(ev).unwrap();
    }
    let all = log.query(None, None, 100);
    assert_eq!(all.len(), 5);
    assert_eq!(all[0].ts, 104);
    assert_eq!(all[0].detail, None);
    assert_eq!(all[4].detail, Some(serde_json::json!({"k": "v"})));

    let opens = log.query(Some("tunnel.open"), None, 100);
    assert_eq!(opens.len(), 3);
    assert!(opens.iter().all(|e| e.action == "tunnel.open"));

    let before = log.query(None, Some(103), 2);
    assert_eq!(
      before.iter().map(|e| e.ts).collect::<Vec<_>>(),
      vec![102, 101]
    );

    // 落盘为 JSONL
    let text = std::fs::read_to_string(&tmp.0).unwrap();
    assert_eq!(text.lines().count(), 5);
    assert!(!text.contains("secret"));

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(&tmp.0).unwrap().permissions().mode() & 0o777;
      assert_eq!(mode, 0o600);
    }
  }

  #[test]
  fn reopen_backfills_tail_and_skips_bad_lines() {
    let tmp = TempPath::new("reopen");
    {
      let log = AuditLog::open(&tmp.0, None).unwrap();
      for i in 0..3 {
        let mut ev = AuditEvent::new("session.connect", "system", format!("session:{i}"), "ok");
        ev.ts = 10 + i;
        log.record(ev).unwrap();
      }
    }
    {
      let mut f = OpenOptions::new().append(true).open(&tmp.0).unwrap();
      f.write_all(b"{broken json\n").unwrap();
    }
    let log = AuditLog::open(&tmp.0, None).unwrap();
    let events = log.query(None, None, 100);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].ts, 12);
    let log2 = log.clone();
    assert_eq!(log2.query(None, None, 1).len(), 1);
  }

  #[test]
  fn query_limit_is_capped() {
    let tmp = TempPath::new("limit");
    let log = AuditLog::open(&tmp.0, None).unwrap();
    for i in 0..600 {
      let mut ev = AuditEvent::new("x", "system", "t", "ok");
      ev.ts = i;
      log.record(ev).unwrap();
    }
    assert_eq!(log.query(None, None, 999).len(), 500);
    assert_eq!(log.query(None, None, 0).len(), 0);
    // ring 最多保留 RING_MAX
    assert_eq!(log.query(None, None, 500).len(), 500);
  }
  #[test]
  fn audit_log_rotates_and_limits_files() {
    let tmp = TempPath::new("rotate");
    let path = tmp.0.join("audit.jsonl");
    let log = AuditLog::open_with_rotation(&path, None, 180, 3).unwrap();
    for i in 0..30 {
      log
        .record(AuditEvent::new(
          "test.action",
          "actor",
          format!("target-{i}"),
          "ok",
        ))
        .unwrap();
    }
    assert!(path.exists());
    assert!(backup_path(&path, 1).exists());
    assert!(backup_path(&path, 2).exists());
    assert!(
      !backup_path(&path, 3).exists(),
      "max_files=3 keeps active + .1 + .2"
    );
    drop(log);
    let reopened = AuditLog::open_with_rotation(&path, None, 180, 3).unwrap();
    let events = reopened.query(None, None, 500);
    assert!(!events.is_empty());
    assert!(events.iter().any(|e| e.target == "target-29"));
  }

  #[test]
  fn export_is_chronological_and_filters_action_outcome() {
    let tmp = TempPath::new("export");
    let log = AuditLog::open(tmp.0.join("audit.jsonl"), None).unwrap();
    let mut e1 = AuditEvent::new("tunnel.open", "a", "t1", "ok");
    e1.ts = 10;
    let mut e2 = AuditEvent::new("tunnel.close", "a", "t1", "denied");
    e2.ts = 20;
    let mut e3 = AuditEvent::new("tunnel.open", "b", "t2", "ok");
    e3.ts = 30;
    for e in [e1, e2, e3] {
      log.record(e).unwrap();
    }
    let all = log.export(None, None, None, 10);
    assert_eq!(
      all.iter().map(|e| e.ts).collect::<Vec<_>>(),
      vec![10, 20, 30]
    );
    let denied = log.export(None, Some("denied"), None, 10);
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].ts, 20);
    let opens = log.export(Some("tunnel.open"), Some("ok"), None, 10);
    assert_eq!(opens.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![10, 30]);
    let limited = log.export(None, None, None, 1);
    assert_eq!(limited.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![30]);
    let before = log.export(None, None, Some(30), 10);
    assert_eq!(
      before.iter().map(|e| e.ts).collect::<Vec<_>>(),
      vec![10, 20]
    );
  }
}

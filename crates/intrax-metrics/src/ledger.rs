//! 持久化流量账本：累计快照 + append-only JSONL 增量 + 区间聚合。

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::registry::MetricsRegistry;

/// 一个计量单元（隧道或客户端）的累计值。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acc {
  pub egress: u64,
  pub ingress: u64,
  pub flows: u64,
  pub errors: u64,
}

impl Acc {
  pub fn is_zero(&self) -> bool {
    self.egress == 0 && self.ingress == 0 && self.flows == 0 && self.errors == 0
  }
}

fn acc_delta(cur: &Acc, prev: &Acc) -> Acc {
  Acc {
    egress: cur.egress.saturating_sub(prev.egress),
    ingress: cur.ingress.saturating_sub(prev.ingress),
    flows: cur.flows.saturating_sub(prev.flows),
    errors: cur.errors.saturating_sub(prev.errors),
  }
}

/// 当前计数是否仍延续同一累计基线（恢复后的计数器从 persisted 值继续增长）。
fn acc_dominates(cur: &Acc, prev: &Acc) -> bool {
  cur.egress >= prev.egress
    && cur.ingress >= prev.ingress
    && cur.flows >= prev.flows
    && cur.errors >= prev.errors
}

#[derive(Debug, Clone)]
struct Observed {
  generation: u64,
  acc: Acc,
}

fn acc_add(dst: &mut Acc, src: &Acc) {
  dst.egress = dst.egress.saturating_add(src.egress);
  dst.ingress = dst.ingress.saturating_add(src.ingress);
  dst.flows = dst.flows.saturating_add(src.flows);
  dst.errors = dst.errors.saturating_add(src.errors);
}

/// 从天数（自 1970-01-01 UTC）换算公历日期（Howard Hinnant 算法）。
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
  let z = z + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe as i64 + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
  let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
  (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 公历日期换算为自 1970-01-01 UTC 的天数。
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
  let y = if m <= 2 { y - 1 } else { y };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
  let doy = (153 * mp + 2) / 5 + d as i64 - 1;
  let doe = yoe as i64 * 365 + yoe as i64 / 4 - yoe as i64 / 100 + doy;
  era * 146_097 + doe - 719_468
}

/// UTC 日文件名，如 `1970-01-02`。
pub fn day_str(ts: u64) -> String {
  let (y, m, d) = civil_from_days((ts / 86_400) as i64);
  format!("{y:04}-{m:02}-{d:02}")
}

/// 某时间戳所在 UTC 日的起点（秒）。
pub fn day_start_utc(ts: u64) -> u64 {
  ts - ts % 86_400
}

/// 持久化累计快照。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
  #[serde(default)]
  pub updated_at: u64,
  #[serde(default)]
  pub tunnels: BTreeMap<String, Acc>,
  #[serde(default)]
  pub clients: BTreeMap<String, Acc>,
}

/// 一次 flush 的增量记录（JSONL 每行）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
  pub ts: u64,
  pub interval_secs: u64,
  pub tunnels: BTreeMap<String, Acc>,
  pub clients: BTreeMap<String, Acc>,
}

/// 区间聚合结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
  pub from: u64,
  pub to: u64,
  pub tunnels: BTreeMap<String, Acc>,
  pub clients: BTreeMap<String, Acc>,
}

#[derive(Debug)]
pub enum LedgerError {
  Io(std::io::Error),
  Json(serde_json::Error),
}

impl fmt::Display for LedgerError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      LedgerError::Io(e) => write!(f, "ledger io: {e}"),
      LedgerError::Json(e) => write!(f, "ledger json: {e}"),
    }
  }
}

impl std::error::Error for LedgerError {}

impl From<std::io::Error> for LedgerError {
  fn from(e: std::io::Error) -> Self {
    LedgerError::Io(e)
  }
}

impl From<serde_json::Error> for LedgerError {
  fn from(e: serde_json::Error) -> Self {
    LedgerError::Json(e)
  }
}

struct LedgerState {
  last: Totals,
  last_flush_at: u64,
  tunnel_seen: BTreeMap<String, Observed>,
  client_seen: BTreeMap<String, Observed>,
}

/// 文件账本：`totals.json`（累计）+ `YYYY-MM-DD.jsonl`（增量）。
pub struct Ledger {
  dir: PathBuf,
  state: Mutex<LedgerState>,
}

fn totals_path(dir: &Path) -> PathBuf {
  dir.join("totals.json")
}

fn day_path(dir: &Path, ts: u64) -> PathBuf {
  dir.join(format!("{}.jsonl", day_str(ts)))
}

fn read_totals(dir: &Path) -> Result<Option<Totals>, LedgerError> {
  match fs::read(totals_path(dir)) {
    Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(e.into()),
  }
}

fn write_json_atomic<T: Serialize>(dir: &Path, name: &str, value: &T) -> Result<(), LedgerError> {
  fs::create_dir_all(dir)?;
  let tmp = dir.join(format!("{name}.tmp"));
  let data = serde_json::to_vec(value)?;
  {
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&data)?;
    f.sync_all()?;
  }
  fs::rename(&tmp, dir.join(name))?;
  sync_dir(dir)?;
  Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), LedgerError> {
  #[cfg(unix)]
  fs::File::open(dir)?.sync_all()?;
  #[cfg(not(unix))]
  let _ = dir;
  Ok(())
}

fn write_totals_atomic(dir: &Path, totals: &Totals) -> Result<(), LedgerError> {
  write_json_atomic(dir, "totals.json", totals)
}

/// A single-writer transaction. Original lengths make replay idempotent even
/// when a crash or failed write leaves a partially appended JSONL record.
#[derive(Serialize, Deserialize)]
struct PendingCommit {
  totals: Totals,
  records: Vec<Record>,
  lengths: BTreeMap<String, u64>,
}

fn recover_pending(dir: &Path) -> Result<bool, LedgerError> {
  let bytes = match fs::read(dir.join("pending.json")) {
    Ok(bytes) => bytes,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
    Err(e) => return Err(e.into()),
  };
  let pending: PendingCommit = serde_json::from_slice(&bytes)?;
  for (name, length) in &pending.lengths {
    let file = fs::OpenOptions::new()
      .create(true)
      .truncate(false)
      .write(true)
      .open(dir.join(name))?;
    file.set_len(*length)?;
    file.sync_all()?;
  }
  for record in &pending.records {
    append_record(dir, record)?;
  }
  write_totals_atomic(dir, &pending.totals)?;
  fs::remove_file(dir.join("pending.json"))?;
  sync_dir(dir)?;
  Ok(true)
}

impl Ledger {
  /// 打开（或创建）账本目录，并载入已有累计。
  pub fn open(dir: impl Into<PathBuf>) -> Result<Self, LedgerError> {
    let dir = dir.into();
    fs::create_dir_all(&dir)?;
    recover_pending(&dir)?;
    let last = read_totals(&dir)?.unwrap_or_default();
    let now = last.updated_at;
    Ok(Self {
      dir,
      state: Mutex::new(LedgerState {
        last,
        last_flush_at: now,
        tunnel_seen: BTreeMap::new(),
        client_seen: BTreeMap::new(),
      }),
    })
  }

  /// 当前持久化累计（快照）。
  pub fn totals(&self) -> Totals {
    self.state.lock().unwrap().last.clone()
  }

  /// 账本目录。
  pub fn dir(&self) -> &Path {
    &self.dir
  }

  /// 把持久化累计恢复到 registry（active_flows 保持 0）。
  pub fn restore_into(&self, registry: &MetricsRegistry) -> Result<(), LedgerError> {
    let st = self.state.lock().unwrap();
    for (id, a) in &st.last.tunnels {
      registry.restore_tunnel(id, a.egress, a.ingress, a.flows, a.errors);
    }
    for (id, a) in &st.last.clients {
      registry.restore_client(id, a.egress, a.ingress, a.flows, a.errors);
    }
    Ok(())
  }

  fn recover_state(&self, state: &mut LedgerState) -> Result<(), LedgerError> {
    let recovering = self.dir.join("pending.json").exists();
    let result = recover_pending(&self.dir);
    // Publication may succeed even if the final journal cleanup fails.
    if recovering && let Ok(Some(totals)) = read_totals(&self.dir) {
      state.last_flush_at = totals.updated_at;
      state.last = totals;
      // 恢复后的累计已包含暂存增量，清空观测基线避免下次重复计算。
      state.tunnel_seen.clear();
      state.client_seen.clear();
    }
    result.map(|_| ())
  }

  /// 计算自上次 flush 以来的增量，追加到当日 JSONL 并原子更新 totals。
  /// `now` 为 unix 秒（调用方注入，便于测试）。
  pub fn flush(&self, registry: &MetricsRegistry, now: u64) -> Result<(), LedgerError> {
    let mut committed = self.state.lock().unwrap();
    self.recover_state(&mut committed)?;
    let snap = registry.accounting_snapshot();
    let mut st = LedgerState {
      last: committed.last.clone(),
      last_flush_at: committed.last_flush_at,
      tunnel_seen: committed.tunnel_seen.clone(),
      client_seen: committed.client_seen.clone(),
    };
    let interval_secs = now.saturating_sub(st.last_flush_at);
    let mut rec = Record {
      ts: now,
      interval_secs,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };

    for t in &snap.tunnels {
      let cur = Acc {
        egress: t.bytes_egress,
        ingress: t.bytes_ingress,
        flows: t.total_flows,
        errors: t.errors,
      };
      let prev_total = st.last.tunnels.get(&t.id).cloned();
      let delta = match st.tunnel_seen.get(&t.id) {
        Some(obs) if obs.generation == t.generation => acc_delta(&cur, &obs.acc),
        // 同 id 的新计数器实例：当前累计全部是新建后的增量。
        Some(_) => cur.clone(),
        None => match &prev_total {
          // 恢复后的计数器从持久化累计继续增长。
          Some(prev) if acc_dominates(&cur, prev) => acc_delta(&cur, prev),
          // 无观测基线且低于历史累计：视为新计数器重新开始。
          Some(_) => cur.clone(),
          None => cur.clone(),
        },
      };
      if !delta.is_zero() {
        rec.tunnels.insert(t.id.clone(), delta.clone());
      }
      let mut total = prev_total.unwrap_or_default();
      acc_add(&mut total, &delta);
      st.last.tunnels.insert(t.id.clone(), total);
      st.tunnel_seen.insert(
        t.id.clone(),
        Observed {
          generation: t.generation,
          acc: cur,
        },
      );
    }
    for c in &snap.clients {
      let cur = Acc {
        egress: c.bytes_egress,
        ingress: c.bytes_ingress,
        flows: c.total_flows,
        errors: c.errors,
      };
      let prev_total = st.last.clients.get(&c.id).cloned();
      let delta = match st.client_seen.get(&c.id) {
        Some(obs) if obs.generation == c.generation => acc_delta(&cur, &obs.acc),
        Some(_) => cur.clone(),
        None => match &prev_total {
          Some(prev) if acc_dominates(&cur, prev) => acc_delta(&cur, prev),
          Some(_) => cur.clone(),
          None => cur.clone(),
        },
      };
      if !delta.is_zero() {
        rec.clients.insert(c.id.clone(), delta.clone());
      }
      let mut total = prev_total.unwrap_or_default();
      acc_add(&mut total, &delta);
      st.last.clients.insert(c.id.clone(), total);
      st.client_seen.insert(
        c.id.clone(),
        Observed {
          generation: c.generation,
          acc: cur,
        },
      );
    }

    // Build membership sets once instead of scanning the snapshot for every ID.
    let tunnel_ids: std::collections::HashSet<_> =
      snap.tunnels.iter().map(|t| t.id.as_str()).collect();
    let client_ids: std::collections::HashSet<_> =
      snap.clients.iter().map(|c| c.id.as_str()).collect();
    st.last
      .tunnels
      .retain(|id, _| tunnel_ids.contains(id.as_str()));
    st.last
      .clients
      .retain(|id, _| client_ids.contains(id.as_str()));
    st.tunnel_seen
      .retain(|id, _| tunnel_ids.contains(id.as_str()));
    st.client_seen
      .retain(|id, _| client_ids.contains(id.as_str()));

    st.last.updated_at = now;
    let prev_flush = st.last_flush_at;
    st.last_flush_at = now;
    let total_secs = now.saturating_sub(prev_flush);

    let mut records = Vec::new();
    if !rec.tunnels.is_empty() || !rec.clients.is_empty() {
      if total_secs > 0 && day_str(prev_flush) != day_str(now) {
        // 跨 UTC 日：按时间比例把增量拆到前一日与新一日，避免整段记到新日。
        let midnight = (prev_flush / 86_400 + 1) * 86_400;
        let before = midnight.saturating_sub(prev_flush).min(total_secs);
        let ratio = before as f64 / total_secs as f64;
        let (r1, r2) = split_record(&rec, ratio, prev_flush, midnight);
        records.push(r1);
        records.push(r2);
      } else {
        records.push(rec);
      }
    }
    let mut lengths = BTreeMap::new();
    for record in &records {
      let name = format!("{}.jsonl", day_str(record.ts));
      let length = match fs::metadata(self.dir.join(&name)) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => {
          return Err(
            std::io::Error::new(
              std::io::ErrorKind::InvalidInput,
              "ledger journal target is not a regular file",
            )
            .into(),
          );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
      };
      lengths.insert(name, length);
    }
    let pending = PendingCommit {
      totals: st.last.clone(),
      records,
      lengths,
    };
    write_json_atomic(&self.dir, "pending.json", &pending)?;
    self.recover_state(&mut committed)?;
    *committed = st;
    drop(committed);
    registry.sweep_retired(&snap);
    Ok(())
  }

  /// 删除早于 `now - retain_days*86400` 的日文件，返回删除数量。
  pub fn prune(&self, retain_days: u32, now: u64) -> Result<u32, LedgerError> {
    let mut state = self.state.lock().unwrap();
    self.recover_state(&mut state)?;
    let cutoff = day_start_utc(now).saturating_sub(retain_days as u64 * 86_400);
    let mut removed = 0u32;
    for path in self.jsonl_files()? {
      if let Some(name) = path.file_stem().and_then(|s| s.to_str())
        && let Some(day_start) = parse_day(name)
        && day_start < cutoff
      {
        fs::remove_file(&path)?;
        removed += 1;
      }
    }
    Ok(removed)
  }

  fn jsonl_files(&self) -> Result<Vec<PathBuf>, LedgerError> {
    let mut out = Vec::new();
    for entry in fs::read_dir(&self.dir)? {
      let path = entry?.path();
      if path.extension().and_then(|s| s.to_str()) == Some("jsonl") {
        out.push(path);
      }
    }
    out.sort();
    Ok(out)
  }

  /// 仅返回日期范围可能覆盖 `[from, to)` 的文件。
  fn jsonl_files_in(&self, from: u64, to: u64) -> Result<Vec<PathBuf>, LedgerError> {
    let mut out = Vec::new();
    for path in self.jsonl_files()? {
      if let Some(name) = path.file_stem().and_then(|s| s.to_str())
        && let Some(day_start) = parse_day(name)
      {
        let day_end = day_start + 86_400;
        if day_end > from && day_start < to.max(from + 1) {
          out.push(path);
        }
      }
    }
    Ok(out)
  }

  /// 聚合半开区间 `[from, to)` 内的增量总和；跳过损坏行。
  pub fn aggregate(&self, from: u64, to: u64) -> Result<Report, LedgerError> {
    let mut state = self.state.lock().unwrap();
    self.recover_state(&mut state)?;
    let mut report = Report {
      from,
      to,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };
    for path in self.jsonl_files_in(from, to)? {
      let file = fs::File::open(&path)?;
      for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
          continue;
        }
        let Ok(rec) = serde_json::from_str::<Record>(&line) else {
          continue; // 损坏/半写行：跳过
        };
        if rec.ts < from || rec.ts >= to {
          continue;
        }
        for (id, a) in rec.tunnels {
          acc_add(report.tunnels.entry(id).or_default(), &a);
        }
        for (id, a) in rec.clients {
          acc_add(report.clients.entry(id).or_default(), &a);
        }
      }
    }
    Ok(report)
  }
}

fn append_record(dir: &Path, rec: &Record) -> Result<(), LedgerError> {
  let line = serde_json::to_string(rec)?;
  let mut f = fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(day_path(dir, rec.ts))?;
  writeln!(f, "{line}")?;
  f.sync_all()?;
  Ok(())
}

fn scale_acc(a: &Acc, ratio: f64) -> Acc {
  Acc {
    egress: (a.egress as f64 * ratio) as u64,
    ingress: (a.ingress as f64 * ratio) as u64,
    flows: (a.flows as f64 * ratio) as u64,
    errors: (a.errors as f64 * ratio) as u64,
  }
}

fn sub_acc(a: &Acc, b: &Acc) -> Acc {
  Acc {
    egress: a.egress.saturating_sub(b.egress),
    ingress: a.ingress.saturating_sub(b.ingress),
    flows: a.flows.saturating_sub(b.flows),
    errors: a.errors.saturating_sub(b.errors),
  }
}

fn split_record(rec: &Record, ratio: f64, prev_ts: u64, next_ts: u64) -> (Record, Record) {
  let mut r1 = Record {
    ts: prev_ts,
    interval_secs: 0,
    tunnels: BTreeMap::new(),
    clients: BTreeMap::new(),
  };
  let mut r2 = Record {
    ts: next_ts,
    interval_secs: 0,
    tunnels: BTreeMap::new(),
    clients: BTreeMap::new(),
  };
  for (id, a) in &rec.tunnels {
    let first = scale_acc(a, ratio);
    r2.tunnels.insert(id.clone(), sub_acc(a, &first));
    if !first.is_zero() {
      r1.tunnels.insert(id.clone(), first);
    }
  }
  for (id, a) in &rec.clients {
    let first = scale_acc(a, ratio);
    r2.clients.insert(id.clone(), sub_acc(a, &first));
    if !first.is_zero() {
      r1.clients.insert(id.clone(), first);
    }
  }
  (r1, r2)
}

/// 解析 `YYYY-MM-DD` 为当日 UTC 起点。
fn parse_day(name: &str) -> Option<u64> {
  let mut it = name.split('-');
  let y: i64 = it.next()?.parse().ok()?;
  let m: u32 = it.next()?.parse().ok()?;
  let d: u32 = it.next()?.parse().ok()?;
  Some((days_from_civil(y, m, d).max(0) as u64) * 86_400)
}

#[cfg(test)]
mod tests {
  use super::*;

  struct TestDir(PathBuf);
  impl TestDir {
    fn new() -> Self {
      static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
      let dir = std::env::temp_dir().join(format!(
        "intrax-ledger-fault-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
      ));
      fs::create_dir_all(&dir).unwrap();
      Self(dir)
    }
  }
  impl Drop for TestDir {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  #[test]
  fn failed_append_retries_without_losing_or_duplicating_usage() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    let counter = reg.tunnel("tcp:2222").unwrap();
    counter.bytes_egress.store(100, Ordering::Relaxed);
    let ledger = Ledger::open(&dir.0).unwrap();
    // A directory at the target filename deterministically prevents append.
    fs::create_dir(day_path(&dir.0, 1000)).unwrap();
    assert!(ledger.flush(&reg, 1000).is_err());
    assert!(ledger.totals().tunnels.is_empty());
    fs::remove_dir(day_path(&dir.0, 1000)).unwrap();
    counter.bytes_egress.fetch_add(50, Ordering::Relaxed);
    ledger.flush(&reg, 1060).unwrap();
    assert_eq!(ledger.totals().tunnels["tcp:2222"].egress, 150);
    assert_eq!(
      ledger.aggregate(0, 2000).unwrap().tunnels["tcp:2222"].egress,
      150
    );
  }

  #[test]
  fn reopen_replays_partially_written_transaction_once() {
    let dir = TestDir::new();
    let acc = Acc {
      egress: 100,
      ..Acc::default()
    };
    let record = Record {
      ts: 1000,
      interval_secs: 60,
      tunnels: BTreeMap::from([("tcp:2222".into(), acc.clone())]),
      clients: BTreeMap::new(),
    };
    let pending = PendingCommit {
      totals: Totals {
        updated_at: 1000,
        tunnels: BTreeMap::from([("tcp:2222".into(), acc)]),
        clients: BTreeMap::new(),
      },
      records: vec![record.clone()],
      lengths: BTreeMap::from([("1970-01-01.jsonl".into(), 0)]),
    };
    write_json_atomic(&dir.0, "pending.json", &pending).unwrap();
    append_record(&dir.0, &record).unwrap();
    // Simulate a complete append followed by a torn retry, before totals publication.
    let mut torn = fs::OpenOptions::new()
      .append(true)
      .open(day_path(&dir.0, 1000))
      .unwrap();
    torn.write_all(b"{\"ts\":").unwrap();
    torn.sync_all().unwrap();
    let ledger = Ledger::open(&dir.0).unwrap();
    assert_eq!(
      ledger.aggregate(0, 2000).unwrap().tunnels["tcp:2222"].egress,
      100
    );
    assert_eq!(ledger.totals().tunnels["tcp:2222"].egress, 100);
    drop(ledger);
    let ledger = Ledger::open(&dir.0).unwrap();
    assert_eq!(
      ledger.aggregate(0, 2000).unwrap().tunnels["tcp:2222"].egress,
      100
    );
  }

  #[test]
  fn failed_totals_publication_recovers_on_reopen() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg
      .tunnel("tcp:2222")
      .unwrap()
      .bytes_egress
      .store(100, Ordering::Relaxed);
    let ledger = Ledger::open(&dir.0).unwrap();
    fs::create_dir(totals_path(&dir.0)).unwrap();
    assert!(ledger.flush(&reg, 1000).is_err());
    assert!(ledger.totals().tunnels.is_empty());
    fs::remove_dir(totals_path(&dir.0)).unwrap();
    drop(ledger);
    let ledger = Ledger::open(&dir.0).unwrap();
    assert_eq!(ledger.totals().tunnels["tcp:2222"].egress, 100);
    assert_eq!(
      ledger.aggregate(0, 2000).unwrap().tunnels["tcp:2222"].egress,
      100
    );
  }

  #[test]
  fn date_conversion_known_values() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 1, 1), 10957);
    assert_eq!(days_from_civil(2024, 1, 1), 19723);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(10957), (2000, 1, 1));
    assert_eq!(civil_from_days(19723), (2024, 1, 1));
  }

  #[test]
  fn day_helpers() {
    assert_eq!(day_str(0), "1970-01-01");
    assert_eq!(day_str(86_400), "1970-01-02");
    assert_eq!(day_start_utc(86_401), 86_400);
  }

  #[test]
  fn acc_delta_saturates_on_reset() {
    let prev = Acc {
      egress: 100,
      ingress: 50,
      flows: 3,
      errors: 0,
    };
    let cur = Acc {
      egress: 10,
      ingress: 50,
      flows: 1,
      errors: 0,
    };
    let d = acc_delta(&cur, &prev);
    assert_eq!(d.egress, 0); // 重置按 0
    assert_eq!(d.ingress, 0);
    assert_eq!(d.flows, 0);
  }

  fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("intrax-ledger-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
  }

  #[test]
  fn totals_round_trip_and_restore() {
    let dir = temp_dir("totals");
    let mut totals = Totals {
      updated_at: 42,
      ..Default::default()
    };
    totals.tunnels.insert(
      "tcp:2222".into(),
      Acc {
        egress: 100,
        ingress: 20,
        flows: 1,
        errors: 0,
      },
    );
    write_totals_atomic(&dir, &totals).unwrap();

    let loaded = read_totals(&dir).unwrap().unwrap();
    assert_eq!(loaded, totals);

    let reg = MetricsRegistry::new();
    let ledger = Ledger::open(&dir).unwrap();
    ledger.restore_into(&reg).unwrap();
    let snap = reg.snapshot();
    let t = snap.tunnels.iter().find(|t| t.id == "tcp:2222").unwrap();
    assert_eq!(t.bytes_egress, 100);
    assert_eq!(t.active_flows, 0);
  }

  fn acc(egress: u64) -> Acc {
    Acc {
      egress,
      ingress: 0,
      flows: 1,
      errors: 0,
    }
  }

  #[test]
  fn flush_appends_delta_and_updates_totals() {
    use std::sync::atomic::Ordering;

    let dir = temp_dir("flush");
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg.register_client("session-1");
    let c = reg.tunnel("tcp:2222").unwrap();
    c.bytes_egress.fetch_add(100, Ordering::Relaxed);
    c.flow_started();
    let cc = reg.client("session-1").unwrap();
    cc.bytes_egress.fetch_add(100, Ordering::Relaxed);

    let ledger = Ledger::open(&dir).unwrap();
    ledger.flush(&reg, 1_000).unwrap();

    // 当日 JSONL 有一行且 delta 正确
    let text = fs::read_to_string(day_path(&dir, 1_000)).unwrap();
    let rec: Record = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(rec.tunnels["tcp:2222"], acc(100));
    assert_eq!(rec.clients["session-1"].egress, 100);

    // totals.json 已更新
    let totals = read_totals(&dir).unwrap().unwrap();
    assert_eq!(totals.updated_at, 1_000);
    assert_eq!(totals.tunnels["tcp:2222"].egress, 100);

    // 第二次 flush：无新增 → 不再追加行
    ledger.flush(&reg, 1_060).unwrap();
    let text2 = fs::read_to_string(day_path(&dir, 1_000)).unwrap();
    assert_eq!(text2.lines().count(), 1);
  }

  #[test]
  fn flush_splits_at_midnight() {
    use std::sync::atomic::Ordering;
    let dir = temp_dir("midnight");
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:1");
    let ledger = Ledger::open(&dir).unwrap();
    ledger.flush(&reg, 86_000).unwrap();
    reg
      .tunnel("tcp:1")
      .unwrap()
      .bytes_egress
      .fetch_add(1000, Ordering::Relaxed);
    ledger.flush(&reg, 86_800).unwrap();
    let prev = fs::read_to_string(day_path(&dir, 86_000)).unwrap();
    let rec: Record = serde_json::from_str(prev.lines().last().unwrap()).unwrap();
    let e = rec.tunnels.get("tcp:1").map(|a| a.egress).unwrap_or(0);
    assert!(e > 0 && e < 1000, "split egress={e}");
  }

  #[test]
  fn aggregate_skips_bad_lines() {
    let dir = temp_dir("badline");
    fs::create_dir_all(&dir).unwrap();
    let mut good = Record {
      ts: 100,
      interval_secs: 60,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };
    good.tunnels.insert(
      "tcp:1".into(),
      Acc {
        egress: 7,
        ingress: 0,
        flows: 1,
        errors: 0,
      },
    );
    let mut text = String::from("{not valid json\n");
    text.push_str(&serde_json::to_string(&good).unwrap());
    text.push('\n');
    fs::write(day_path(&dir, 100), text).unwrap();
    let ledger = Ledger::open(&dir).unwrap();
    let rep = ledger.aggregate(0, 200).unwrap();
    assert_eq!(rep.tunnels["tcp:1"].egress, 7);
  }

  #[test]
  fn aggregate_half_open_interval() {
    let dir = temp_dir("aggregate");
    let mut r1 = Record {
      ts: 100,
      interval_secs: 60,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };
    r1.tunnels.insert(
      "tcp:2222".into(),
      Acc {
        egress: 10,
        ingress: 1,
        flows: 1,
        errors: 0,
      },
    );
    let mut r2 = Record {
      ts: 90_000,
      interval_secs: 60,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };
    r2.tunnels.insert(
      "tcp:2222".into(),
      Acc {
        egress: 5,
        ingress: 0,
        flows: 1,
        errors: 0,
      },
    );
    fs::create_dir_all(&dir).unwrap();
    {
      let mut f = fs::File::create(day_path(&dir, 100)).unwrap();
      writeln!(f, "{}", serde_json::to_string(&r1).unwrap()).unwrap();
      let mut f2 = fs::File::create(day_path(&dir, 90_000)).unwrap();
      writeln!(f2, "{}", serde_json::to_string(&r2).unwrap()).unwrap();
    }

    let ledger = Ledger::open(&dir).unwrap();
    // [100, 90000)：含 ts=100，不含 ts=90000
    let rep = ledger.aggregate(100, 90_000).unwrap();
    assert_eq!(rep.tunnels["tcp:2222"].egress, 10);
    // [90000, ...) 含第二条
    let rep2 = ledger.aggregate(90_000, 90_001).unwrap();
    assert_eq!(rep2.tunnels["tcp:2222"].egress, 5);
    // 空区间
    assert!(ledger.aggregate(200, 300).unwrap().tunnels.is_empty());
  }

  #[test]
  fn retired_counters_are_flushed_until_idle_and_reclaimed() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("http:disc.test");
    reg.register_client("session-1");
    let t = reg.tunnel("http:disc.test").unwrap();
    let c = reg.client("session-1").unwrap();
    t.flow_started();
    t.bytes_egress.store(120, Ordering::Relaxed);
    t.bytes_ingress.store(30, Ordering::Relaxed);
    c.flow_started();
    c.bytes_egress.store(120, Ordering::Relaxed);
    c.bytes_ingress.store(30, Ordering::Relaxed);
    let ledger = Ledger::open(&dir.0).unwrap();

    reg.retire_tunnel("http:disc.test");
    reg.retire_client("session-1");
    ledger.flush(&reg, 1_000).unwrap();
    assert_eq!(ledger.totals().tunnels["http:disc.test"].egress, 120);
    assert_eq!(ledger.totals().clients["session-1"].egress, 120);
    // 在途流未结束：实时视图已隐藏，但账本视角仍保留计数。
    assert!(reg.snapshot().tunnels.is_empty());
    assert_eq!(reg.accounting_snapshot().tunnels.len(), 1);

    t.bytes_egress.fetch_add(10, Ordering::Relaxed);
    t.flow_ended(false);
    c.flow_ended(false);
    ledger.flush(&reg, 1_060).unwrap();
    assert_eq!(ledger.totals().tunnels["http:disc.test"].egress, 130);
    assert_eq!(
      ledger.aggregate(0, 2_000).unwrap().tunnels["http:disc.test"].egress,
      130
    );
    assert!(reg.accounting_snapshot().tunnels.is_empty());
    assert!(reg.accounting_snapshot().clients.is_empty());
  }

  #[test]
  fn recreated_counter_after_reclaim_keeps_cumulative_totals() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg
      .tunnel("tcp:2222")
      .unwrap()
      .bytes_egress
      .store(100, Ordering::Relaxed);
    let ledger = Ledger::open(&dir.0).unwrap();

    reg.retire_tunnel("tcp:2222");
    ledger.flush(&reg, 1_000).unwrap();
    assert_eq!(ledger.totals().tunnels["tcp:2222"].egress, 100);
    assert!(reg.accounting_snapshot().tunnels.is_empty());

    // 重新注册得到新代次计数器；历史累计与新增量应继续累加而非丢失。
    reg.register_tunnel("tcp:2222");
    let fresh = reg.tunnel("tcp:2222").unwrap();
    assert_eq!(fresh.bytes_egress.load(Ordering::Relaxed), 0);
    fresh.bytes_egress.store(30, Ordering::Relaxed);
    reg.retire_tunnel("tcp:2222");
    ledger.flush(&reg, 1_060).unwrap();

    assert_eq!(ledger.totals().tunnels["tcp:2222"].egress, 130);
    assert_eq!(
      ledger.aggregate(0, 2_000).unwrap().tunnels["tcp:2222"].egress,
      130
    );
  }

  #[test]
  fn failed_flush_keeps_retired_counters_for_retry() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:1");
    reg
      .tunnel("tcp:1")
      .unwrap()
      .bytes_egress
      .store(80, Ordering::Relaxed);
    let ledger = Ledger::open(&dir.0).unwrap();
    reg.retire_tunnel("tcp:1");
    // 用目录占位目标文件名，强制落账失败。
    fs::create_dir(day_path(&dir.0, 1_000)).unwrap();
    assert!(ledger.flush(&reg, 1_000).is_err());
    assert!(ledger.totals().tunnels.is_empty());
    assert_eq!(reg.accounting_snapshot().tunnels.len(), 1);

    fs::remove_dir(day_path(&dir.0, 1_000)).unwrap();
    ledger.flush(&reg, 1_060).unwrap();
    assert_eq!(ledger.totals().tunnels["tcp:1"].egress, 80);
    assert_eq!(
      ledger.aggregate(0, 2_000).unwrap().tunnels["tcp:1"].egress,
      80
    );
    assert!(reg.accounting_snapshot().tunnels.is_empty());
  }

  #[test]
  fn restored_counter_continues_without_double_counting() {
    use std::sync::atomic::Ordering;
    let dir = TestDir::new();
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2");
    reg
      .tunnel("tcp:2")
      .unwrap()
      .bytes_egress
      .store(100, Ordering::Relaxed);
    {
      let ledger = Ledger::open(&dir.0).unwrap();
      ledger.flush(&reg, 1_000).unwrap();
    }

    // 模拟重启：新账本实例 + restore_into 恢复累计，再产生增量。
    let ledger = Ledger::open(&dir.0).unwrap();
    let restored = MetricsRegistry::new();
    ledger.restore_into(&restored).unwrap();
    let c = restored.tunnel("tcp:2").unwrap();
    assert_eq!(c.bytes_egress.load(Ordering::Relaxed), 100);
    c.bytes_egress.fetch_add(50, Ordering::Relaxed);
    ledger.flush(&restored, 1_060).unwrap();

    assert_eq!(ledger.totals().tunnels["tcp:2"].egress, 150);
    assert_eq!(
      ledger.aggregate(0, 2_000).unwrap().tunnels["tcp:2"].egress,
      150
    );
  }
}

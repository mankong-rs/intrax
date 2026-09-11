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

fn write_totals_atomic(dir: &Path, totals: &Totals) -> Result<(), LedgerError> {
  fs::create_dir_all(dir)?;
  let tmp = dir.join("totals.json.tmp");
  let data = serde_json::to_vec(totals)?;
  {
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&data)?;
    f.sync_all()?;
  }
  fs::rename(&tmp, totals_path(dir))?;
  Ok(())
}

impl Ledger {
  /// 打开（或创建）账本目录，并载入已有累计。
  pub fn open(dir: impl Into<PathBuf>) -> Result<Self, LedgerError> {
    let dir = dir.into();
    fs::create_dir_all(&dir)?;
    let last = read_totals(&dir)?.unwrap_or_default();
    let now = last.updated_at;
    Ok(Self {
      dir,
      state: Mutex::new(LedgerState {
        last,
        last_flush_at: now,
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

  /// 计算自上次 flush 以来的增量，追加到当日 JSONL 并原子更新 totals。
  /// `now` 为 unix 秒（调用方注入，便于测试）。
  pub fn flush(&self, registry: &MetricsRegistry, now: u64) -> Result<(), LedgerError> {
    let snap = registry.snapshot();
    let mut st = self.state.lock().unwrap();
    let interval_secs = now.saturating_sub(st.last_flush_at);
    let mut rec = Record {
      ts: now,
      interval_secs,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };

    for t in &snap.tunnels {
      let prev = st.last.tunnels.get(&t.id).cloned().unwrap_or_default();
      let cur = Acc {
        egress: t.bytes_egress,
        ingress: t.bytes_ingress,
        flows: t.total_flows,
        errors: t.errors,
      };
      let delta = acc_delta(&cur, &prev);
      if !delta.is_zero() {
        rec.tunnels.insert(t.id.clone(), delta);
      }
      st.last.tunnels.insert(t.id.clone(), cur);
    }
    for c in &snap.clients {
      let prev = st.last.clients.get(&c.id).cloned().unwrap_or_default();
      let cur = Acc {
        egress: c.bytes_egress,
        ingress: c.bytes_ingress,
        flows: c.total_flows,
        errors: c.errors,
      };
      let delta = acc_delta(&cur, &prev);
      if !delta.is_zero() {
        rec.clients.insert(c.id.clone(), delta);
      }
      st.last.clients.insert(c.id.clone(), cur);
    }

    st.last.updated_at = now;
    st.last_flush_at = now;

    if !rec.tunnels.is_empty() || !rec.clients.is_empty() {
      let line = serde_json::to_string(&rec)?;
      let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(day_path(&self.dir, now))?;
      writeln!(f, "{line}")?;
    }
    write_totals_atomic(&self.dir, &st.last)?;
    Ok(())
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

  /// 聚合半开区间 `[from, to)` 内的增量总和。
  pub fn aggregate(&self, from: u64, to: u64) -> Result<Report, LedgerError> {
    let mut report = Report {
      from,
      to,
      tunnels: BTreeMap::new(),
      clients: BTreeMap::new(),
    };
    for path in self.jsonl_files()? {
      let file = fs::File::open(&path)?;
      for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
          continue;
        }
        let rec: Record = serde_json::from_str(&line)?;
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

#[cfg(test)]
mod tests {
  use super::*;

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
}

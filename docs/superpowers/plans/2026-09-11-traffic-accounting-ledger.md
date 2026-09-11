# 流量计量与持久化账本 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 intrax 服务端的中继流量数据准确、可归因（per-tunnel / per-client / 方向）、跨重启持久化，并可导出区间报表，用于判断带宽成本结构。

**Architecture:** 复用现有 `intrax-metrics` 原子计数器与 relay 埋点，先把方向语义统一为 `egress`（服务端→访客，计费大头）/ `ingress`，补齐 per-client 计数；新增运行时无关的 `ledger` 模块（append-only JSONL + `totals.json` 原子快照），由二进制层定时 flush 并在启动时恢复到 registry；dashboard 增加速率视图与报表端点。

**Tech Stack:** Rust 2024, tokio, axum 0.8, serde/serde_json, 现有 `intrax-{core,io,control,metrics,dashboard}` crate 边界不变。

**Spec:** `docs/superpowers/specs/2026-09-11-traffic-accounting-ledger-design.md`

---

## File Structure

**Modify**
- `crates/intrax-metrics/src/registry.rs` — 字段改名 `bytes_egress/ingress`；新增 `restore_*`；`unregister_*` 保留累计。
- `crates/intrax-metrics/src/prometheus.rs` — `egress/ingress` 标签 + 旧 `in/out` 别名 + client 序列。
- `crates/intrax-metrics/src/lib.rs` — `pub mod ledger;`。
- `crates/intrax-metrics/Cargo.toml` — 加 `serde_json`。
- `crates/intrax-control/src/server.rs` — per-client 计数接入；抽 `count_targets` helper。
- `crates/intrax-control/src/config_file.rs` — `ServerToml` 加 ledger 字段。
- `crates/intrax-control/tests/metrics_e2e.rs` — 改名 + per-client 断言。
- `crates/intrax-core/src/config.rs` — `ServerConfig` 加 ledger 字段。
- `crates/intrax-dashboard/src/lib.rs` — `serve` 签名、速率视图、report 端点。
- `crates/intrax-dashboard/src/page.rs` — 列名/速率列。
- `server/main.rs` — ledger 初始化/恢复/flush 任务；`report` 子命令。
- `server/Cargo.toml` — tokio 加 `time`。
- `README.md` — ledger 配置与报表用法。

**Create**
- `crates/intrax-metrics/src/ledger.rs` — `Ledger`、`Acc`、`Totals`、`Record`、`Report`、日期换算。
- `crates/intrax-metrics/tests/ledger_persistence.rs` — 跨“重启”持久化集成测试。

---

### Task 1: 统一方向字段命名为 egress/ingress

**Files:**
- Modify: `crates/intrax-metrics/src/registry.rs`
- Modify: `crates/intrax-metrics/src/prometheus.rs`
- Modify: `crates/intrax-control/src/server.rs`
- Modify: `crates/intrax-control/tests/metrics_e2e.rs`

- [ ] **Step 1: 全局定位旧字段名**

Run: `rg -n "bytes_in|bytes_out|total_bytes_in|total_bytes_out" crates server`
Expected: 命中 `registry.rs`、`prometheus.rs`、`server.rs`、`metrics_e2e.rs`（记录清单，逐处替换）。

- [ ] **Step 2: 重命名 `Counters` 字段**

`crates/intrax-metrics/src/registry.rs`：

```rust
#[derive(Debug, Default)]
pub struct Counters {
  pub active_flows: Arc<AtomicU64>,
  pub total_flows: Arc<AtomicU64>,
  /// 服务端 → 外部访客（从隧道读到、写向访客 socket）= 计费 egress。
  pub bytes_egress: Arc<AtomicU64>,
  /// 外部访客 → 服务端（从访客 socket 读到、写向隧道）= ingress。
  pub bytes_ingress: Arc<AtomicU64>,
  pub errors: Arc<AtomicU64>,
}
```

同文件 `load()` 与 `TunnelSnap`/`ClientSnap`/`Snapshot` 字段同步改名：

```rust
  fn load(&self) -> (u64, u64, u64, u64, u64) {
    (
      self.active_flows.load(Ordering::Relaxed),
      self.total_flows.load(Ordering::Relaxed),
      self.bytes_egress.load(Ordering::Relaxed),
      self.bytes_ingress.load(Ordering::Relaxed),
      self.errors.load(Ordering::Relaxed),
    )
  }
```

```rust
#[derive(Serialize, Clone)]
pub struct TunnelSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct ClientSnap {
  pub id: String,
  pub active_flows: u64,
  pub total_flows: u64,
  pub bytes_egress: u64,
  pub bytes_ingress: u64,
  pub errors: u64,
}

#[derive(Serialize, Clone)]
pub struct Snapshot {
  pub uptime_secs: u64,
  pub total_active_flows: u64,
  pub total_bytes_egress: u64,
  pub total_bytes_ingress: u64,
  pub tunnels: Vec<TunnelSnap>,
  pub clients: Vec<ClientSnap>,
}
```

`snapshot()` 内局部变量与字段同步（`total_bytes_egress`/`total_bytes_ingress`，循环内 `TunnelSnap{ bytes_egress: bi, bytes_ingress: bo, ..}` 等）。同文件测试 `register_and_snapshot` 中 `bytes_out` 改为 `bytes_egress`：

```rust
    c.bytes_egress.fetch_add(5, Ordering::Relaxed);
    ...
    assert_eq!(snap.total_bytes_egress, 5);
```

- [ ] **Step 3: 更新 Prometheus 渲染（暂仍输出 in/out 标签）**

`crates/intrax-metrics/src/prometheus.rs` 改为引用新字段：

```rust
  out.push_str("# TYPE intrax_total_bytes counter\n");
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"in\"}} {}\n",
    snap.total_bytes_egress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"out\"}} {}\n",
    snap.total_bytes_ingress
  ));
```

per-tunnel 段同理：`t.bytes_egress` / `t.bytes_ingress`（标签暂不动）。测试 `render_contains_series` 中 `c.bytes_in` → `c.bytes_egress`。

- [ ] **Step 4: 更新 server.rs 埋点引用**

`crates/intrax-control/src/server.rs` 两处（`handle_flow` 与 `spawn_udp_listener`）把 `c.bytes_in` → `c.bytes_egress`、`c.bytes_out` → `c.bytes_ingress`。

- [ ] **Step 5: 更新 e2e 断言**

`crates/intrax-control/tests/metrics_e2e.rs`：

```rust
  assert!(
    t.bytes_egress >= PAYLOAD.len() as u64,
    "bytes_egress={}",
    t.bytes_egress
  );
  assert!(
    t.bytes_ingress >= PAYLOAD.len() as u64,
    "bytes_ingress={}",
    t.bytes_ingress
  );
```

- [ ] **Step 6: 编译并跑测试**

Run: `cargo test -p intrax-metrics -p intrax-control`
Expected: PASS（含 `metrics_e2e`）。

- [ ] **Step 7: Commit**

```bash
git add crates/intrax-metrics crates/intrax-control
git commit -m "refactor(metrics): 方向字段统一为 egress/ingress"
```

---

### Task 2: MetricsRegistry 支持恢复累计

**Files:**
- Modify: `crates/intrax-metrics/src/registry.rs`

- [ ] **Step 1: 写失败测试**

在 `registry.rs` 的 `mod tests` 末尾追加：

```rust
  #[test]
  fn restore_sets_cumulative_and_zero_active() {
    let reg = MetricsRegistry::new();
    reg.restore_tunnel("tcp:2222", 1000, 200, 7, 1);
    reg.restore_client("session-1", 900, 100, 7, 0);

    let snap = reg.snapshot();
    let t = snap.tunnels.iter().find(|t| t.id == "tcp:2222").unwrap();
    assert_eq!(t.bytes_egress, 1000);
    assert_eq!(t.bytes_ingress, 200);
    assert_eq!(t.total_flows, 7);
    assert_eq!(t.errors, 1);
    assert_eq!(t.active_flows, 0);
    let c = snap.clients.iter().find(|c| c.id == "session-1").unwrap();
    assert_eq!(c.bytes_egress, 900);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics restore_sets_cumulative_and_zero_active`
Expected: FAIL（`no method named restore_tunnel`）。

- [ ] **Step 3: 实现**

`registry.rs` 中 `register_tunnel` 附近新增：

```rust
  /// 从持久化账本恢复某隧道累计（active_flows 由流生命周期管理，保持 0）。
  pub fn restore_tunnel(&self, id: &str, egress: u64, ingress: u64, flows: u64, errors: u64) {
    let c = self.tunnels.write().unwrap().entry(id.to_string()).or_default();
    c.bytes_egress.store(egress, Ordering::Relaxed);
    c.bytes_ingress.store(ingress, Ordering::Relaxed);
    c.total_flows.store(flows, Ordering::Relaxed);
    c.errors.store(errors, Ordering::Relaxed);
  }

  /// 从持久化账本恢复某客户端累计。
  pub fn restore_client(&self, id: &str, egress: u64, ingress: u64, flows: u64, errors: u64) {
    let c = self.clients.write().unwrap().entry(id.to_string()).or_default();
    c.bytes_egress.store(egress, Ordering::Relaxed);
    c.bytes_ingress.store(ingress, Ordering::Relaxed);
    c.total_flows.store(flows, Ordering::Relaxed);
    c.errors.store(errors, Ordering::Relaxed);
  }
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/registry.rs
git commit -m "feat(metrics): registry 支持从账本恢复累计"
```

---

### Task 3: 断连保留累计计数

**Files:**
- Modify: `crates/intrax-metrics/src/registry.rs`

- [ ] **Step 1: 修改既有测试为“保留”语义**

把 `registry.rs` 测试 `register_and_snapshot` 末尾：

```rust
    reg.unregister_tunnel("tcp:2222");
    let snap = reg.snapshot();
    assert!(snap.tunnels.is_empty());
```

改为：

```rust
    reg.unregister_tunnel("tcp:2222");
    let snap = reg.snapshot();
    // 断连后累计保留（用于成本归因），仅活跃流随流生命周期归零。
    let t = snap.tunnels.iter().find(|t| t.id == "tcp:2222").unwrap();
    assert_eq!(t.total_flows, 1);
    assert_eq!(t.bytes_egress, 5);
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics register_and_snapshot`
Expected: FAIL（`snap.tunnels` 为空）。

- [ ] **Step 3: 改为保留**

`registry.rs`：

```rust
  /// 标记隧道不再活跃。**不删除累计计数**，以保留跨重连的成本归因数据。
  pub fn unregister_tunnel(&self, _id: &str) {}

  /// 标记客户端不再活跃。**不删除累计计数**。
  pub fn unregister_client(&self, _id: &str) {}
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/registry.rs
git commit -m "feat(metrics): 断连保留累计计数以支持成本归因"
```

---

### Task 4: Ledger 基础类型与 UTC 日期换算

**Files:**
- Modify: `crates/intrax-metrics/Cargo.toml`
- Modify: `crates/intrax-metrics/src/lib.rs`
- Create: `crates/intrax-metrics/src/ledger.rs`

- [ ] **Step 1: 加依赖与模块声明**

`crates/intrax-metrics/Cargo.toml` 的 `[dependencies]` 增加：

```toml
serde_json = "1"
```

`crates/intrax-metrics/src/lib.rs` 顶部（`pub mod prometheus;` 上方）加：

```rust
pub mod ledger;
```

- [ ] **Step 2: 写失败测试（日期换算 + Acc 运算）**

创建 `crates/intrax-metrics/src/ledger.rs`：

```rust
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
    let prev = Acc { egress: 100, ingress: 50, flows: 3, errors: 0 };
    let cur = Acc { egress: 10, ingress: 50, flows: 1, errors: 0 };
    let d = acc_delta(&cur, &prev);
    assert_eq!(d.egress, 0); // 重置按 0
    assert_eq!(d.ingress, 0);
    assert_eq!(d.flows, 0);
  }
}
```

- [ ] **Step 3: 运行确认通过**

Run: `cargo test -p intrax-metrics ledger`
Expected: PASS（3 个测试）。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-metrics/Cargo.toml crates/intrax-metrics/src/lib.rs crates/intrax-metrics/src/ledger.rs
git commit -m "feat(metrics): ledger 基础类型与 UTC 日期换算"
```

---

### Task 5: Ledger 打开 / 原子写 totals / 恢复到 registry

**Files:**
- Modify: `crates/intrax-metrics/src/ledger.rs`

- [ ] **Step 1: 写失败测试**

在 `ledger.rs` 的 `mod tests` 末尾追加：

```rust
  use std::sync::Arc;
  use std::sync::atomic::Ordering;

  fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("intrax-ledger-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
  }

  #[test]
  fn totals_round_trip_and_restore() {
    let dir = temp_dir("totals");
    let mut totals = Totals::default();
    totals.updated_at = 42;
    totals
      .tunnels
      .insert("tcp:2222".into(), Acc { egress: 100, ingress: 20, flows: 1, errors: 0 });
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
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics totals_round_trip_and_restore`
Expected: FAIL（缺 `Totals`/`write_totals_atomic`/`Ledger`）。

- [ ] **Step 3: 实现**

在 `ledger.rs` 顶部 `Acc` 之后加入 `Totals`、`Record`、`Report`、`LedgerError`、`Ledger`：

```rust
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

  pub fn dir(&self) -> &Path {
    &self.dir
  }
}
```

> 注：`Arc`/`Ordering` 的 `use` 仅测试用，写在 `mod tests` 内，避免未用导入告警。

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics ledger`
Expected: PASS（含 `totals_round_trip_and_restore`）。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/ledger.rs
git commit -m "feat(metrics): ledger 打开/原子写 totals/恢复 registry"
```

---

### Task 6: Ledger flush（增量落盘）

**Files:**
- Modify: `crates/intrax-metrics/src/ledger.rs`

- [ ] **Step 1: 写失败测试**

在 `mod tests` 末尾追加：

```rust
  fn acc(egress: u64) -> Acc {
    Acc { egress, ingress: 0, flows: 1, errors: 0 }
  }

  #[test]
  fn flush_appends_delta_and_updates_totals() {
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
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics flush_appends_delta_and_updates_totals`
Expected: FAIL（无 `flush`）。

- [ ] **Step 3: 实现**

在 `impl Ledger` 内新增：

```rust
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
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics ledger`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/ledger.rs
git commit -m "feat(metrics): ledger flush 增量落盘与 totals 更新"
```

---

### Task 7: Ledger aggregate（半开区间聚合）

**Files:**
- Modify: `crates/intrax-metrics/src/ledger.rs`

- [ ] **Step 1: 写失败测试**

在 `mod tests` 末尾追加：

```rust
  #[test]
  fn aggregate_half_open_interval() {
    let dir = temp_dir("aggregate");
    // 手写两条记录：ts=100 与 ts=90000（跨日）
    let mut r1 = Record { ts: 100, interval_secs: 60, tunnels: BTreeMap::new(), clients: BTreeMap::new() };
    r1.tunnels.insert("tcp:2222".into(), Acc { egress: 10, ingress: 1, flows: 1, errors: 0 });
    let mut r2 = Record { ts: 90_000, interval_secs: 60, tunnels: BTreeMap::new(), clients: BTreeMap::new() };
    r2.tunnels.insert("tcp:2222".into(), Acc { egress: 5, ingress: 0, flows: 1, errors: 0 });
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
    // [90_000, ...) 含第二条
    let rep2 = ledger.aggregate(90_000, 90_001).unwrap();
    assert_eq!(rep2.tunnels["tcp:2222"].egress, 5);
    // 空区间
    assert!(ledger.aggregate(200, 300).unwrap().tunnels.is_empty());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics aggregate_half_open_interval`
Expected: FAIL（无 `aggregate`）。

- [ ] **Step 3: 实现**

在 `impl Ledger` 内新增：

```rust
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
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/ledger.rs
git commit -m "feat(metrics): ledger 半开区间聚合 aggregate"
```

---

### Task 8: 服务端接入 per-client 计数

**Files:**
- Modify: `crates/intrax-control/src/server.rs`
- Modify: `crates/intrax-control/tests/metrics_e2e.rs`

- [ ] **Step 1: 写失败的 e2e 断言**

`crates/intrax-control/tests/metrics_e2e.rs` 在现有 tunnel 断言后追加：

```rust
  let c = &snap.clients[0];
  assert!(
    c.bytes_egress >= PAYLOAD.len() as u64,
    "client bytes_egress={}",
    c.bytes_egress
  );
  assert!(
    c.bytes_ingress >= PAYLOAD.len() as u64,
    "client bytes_ingress={}",
    c.bytes_ingress
  );
  assert!(c.total_flows >= 1, "client total_flows={}", c.total_flows);
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control --test metrics_e2e`
Expected: FAIL（client `bytes_egress=0`）。

- [ ] **Step 3: 抽出计数目标 helper**

`crates/intrax-control/src/server.rs` 顶部（`metrics_id` 附近）加：

```rust
/// 收集一条流需要累加计数的目标（隧道 + 客户端）。
fn count_targets(
  tunnel: Option<&intrax_metrics::Counters>,
  client: Option<&intrax_metrics::Counters>,
) -> (Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>, Vec<std::sync::Arc<std::sync::atomic::AtomicU64>>) {
  let mut egress = Vec::new();
  let mut ingress = Vec::new();
  for c in [tunnel, client].into_iter().flatten() {
    egress.push(c.bytes_egress.clone());
    ingress.push(c.bytes_ingress.clone());
  }
  (egress, ingress)
}
```

- [ ] **Step 4: `handle_flow` 接入 client 计数**

把 `handle_flow` 中取 `tcounters` 与包装 `dr/dw` 的段落改为：

```rust
    let owner = self
      .registry
      .read()
      .await
      .get(&key)
      .map(|s| s.owner.clone());
    let (tcounters, ccounters) = match self.metrics.as_ref() {
      Some(m) => (
        m.tunnel(&metrics_id(&key)),
        owner.as_deref().and_then(|o| m.client(o)),
      ),
      None => (None, None),
    };
    if let Some(c) = &tcounters {
      c.flow_started();
    }
    if let Some(c) = &ccounters {
      c.flow_started();
    }
    // ...（rx.await 逻辑不变）...
    let (dr, dw) = stream.split();
    let (egress_targets, ingress_targets) = count_targets(tcounters.as_deref(), ccounters.as_deref());
    let (dr, dw) = (
      Box::new(CountingRead::new(dr, egress_targets)) as Box<dyn DataRead>,
      Box::new(CountingWrite::new(dw, ingress_targets)) as Box<dyn DataWrite>,
    );
    let res = relay_halves(dr, dw, socket, prefix).await;
    if let Some(c) = &tcounters {
      c.flow_ended(res.is_err());
    }
    if let Some(c) = &ccounters {
      c.flow_ended(res.is_err());
    }
```

> 保留 `rx.await` 失败分支中原有的 `tcounters.flow_ended(true)`，并在其后补 `if let Some(c) = &ccounters { c.flow_ended(true); }`。

- [ ] **Step 5: `spawn_udp_listener` 接入 client 计数**

把该函数内取 `tcounters` 的段落改为同样模式（查 owner → 取 ccounters），并把 `CountingRead/Write` 改为用 `count_targets(...)` 结果；调用 `udp_tunnel_server` 前后补 `flow_started/flow_ended`（对 tunnel 与 client）。

- [ ] **Step 6: 运行确认通过**

Run: `cargo test -p intrax-control --test metrics_e2e`
Expected: PASS。

- [ ] **Step 7: Commit**

```bash
git add crates/intrax-control/src/server.rs crates/intrax-control/tests/metrics_e2e.rs
git commit -m "feat(control): 服务端接入 per-client 流量计数"
```

---

### Task 9: Prometheus 输出 egress/ingress 与 client 序列

**Files:**
- Modify: `crates/intrax-metrics/src/prometheus.rs`

- [ ] **Step 1: 写失败测试**

在 `prometheus.rs` 的测试追加：

```rust
  #[test]
  fn render_has_egress_ingress_and_legacy_alias() {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg.register_client("session-1");
    let t = reg.tunnel("tcp:2222").unwrap();
    t.bytes_egress.fetch_add(10, Ordering::Relaxed);
    t.bytes_ingress.fetch_add(3, Ordering::Relaxed);
    let c = reg.client("session-1").unwrap();
    c.bytes_egress.fetch_add(7, Ordering::Relaxed);

    let text = render(&reg);
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"egress\"} 10"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"ingress\"} 3"));
    assert!(text.contains("intrax_tunnel_bytes{id=\"tcp:2222\",direction=\"in\"} 10"));
    assert!(text.contains("intrax_client_bytes{id=\"session-1\",direction=\"egress\"} 7"));
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-metrics render_has_egress_ingress_and_legacy_alias`
Expected: FAIL。

- [ ] **Step 3: 实现**

把 `prometheus.rs::render` 中总量与 per-tunnel 的 bytes 段替换为（同时输出新标签与旧别名）：

```rust
  out.push_str("# TYPE intrax_total_bytes counter\n");
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"egress\"}} {}\n",
    snap.total_bytes_egress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"ingress\"}} {}\n",
    snap.total_bytes_ingress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"in\"}} {}\n",
    snap.total_bytes_egress
  ));
  out.push_str(&format!(
    "intrax_total_bytes{{direction=\"out\"}} {}\n",
    snap.total_bytes_ingress
  ));

  out.push_str("# TYPE intrax_tunnel_bytes counter\n");
  for t in &snap.tunnels {
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"egress\"}} {}\n",
      t.id, t.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"ingress\"}} {}\n",
      t.id, t.bytes_ingress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"in\"}} {}\n",
      t.id, t.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_tunnel_bytes{{id=\"{}\",direction=\"out\"}} {}\n",
      t.id, t.bytes_ingress
    ));
  }
```

在 client 段（`intrax_client_active_flows` 之后）追加：

```rust
  out.push_str("# TYPE intrax_client_bytes counter\n");
  for c in &snap.clients {
    out.push_str(&format!(
      "intrax_client_bytes{{id=\"{}\",direction=\"egress\"}} {}\n",
      c.id, c.bytes_egress
    ));
    out.push_str(&format!(
      "intrax_client_bytes{{id=\"{}\",direction=\"ingress\"}} {}\n",
      c.id, c.bytes_ingress
    ));
  }
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-metrics`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/src/prometheus.rs
git commit -m "feat(metrics): 导出 egress/ingress 与 client 字节序列"
```

---

### Task 10: 配置字段 ledger_dir / ledger_flush_secs

**Files:**
- Modify: `crates/intrax-core/src/config.rs`
- Modify: `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

在 `crates/intrax-control/src/config_file.rs` 的 `mod tests` 的 `SERVER_TOML` 常量后追加字段并加断言：

```rust
  const SERVER_TOML_WITH_LEDGER: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
ledger_dir = "/var/lib/intrax/ledger"
ledger_flush_secs = 30
"#;

  #[test]
  fn parse_server_ledger_fields() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_LEDGER).unwrap();
    assert_eq!(cfg.ledger_dir.as_deref(), Some("/var/lib/intrax/ledger"));
    assert_eq!(cfg.ledger_flush_secs, 30);
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(def.ledger_dir.is_none());
    assert_eq!(def.ledger_flush_secs, 60);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control config_file`
Expected: FAIL（`ledger_dir` 字段不存在 / `deny_unknown_fields` 拒绝）。

- [ ] **Step 3: ServerConfig 加字段**

`crates/intrax-core/src/config.rs`：

```rust
pub struct ServerConfig {
  // ...existing...
  pub max_clients: usize,
  pub max_connections_per_client: usize,
  /// 账本目录；`None` 表示仅进程内计量（不持久化）。
  pub ledger_dir: Option<String>,
  /// 账本 flush 周期（秒）。
  pub ledger_flush_secs: u64,
}
```

`Default` 增加：

```rust
      max_clients: 1000,
      max_connections_per_client: 10_000,
      ledger_dir: None,
      ledger_flush_secs: 60,
```

- [ ] **Step 4: ServerToml 与解析**

`crates/intrax-control/src/config_file.rs` 的 `ServerToml` 加：

```rust
  #[serde(default)]
  pub ledger_dir: Option<String>,
  #[serde(default)]
  pub ledger_flush_secs: Option<u64>,
```

`parse_server_toml` 构造 `ServerConfig` 时加：

```rust
    ledger_dir: t.ledger_dir,
    ledger_flush_secs: t.ledger_flush_secs.unwrap_or(60),
```

- [ ] **Step 5: 运行确认通过**

Run: `cargo test -p intrax-control config_file && cargo test -p intrax-core`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-core/src/config.rs crates/intrax-control/src/config_file.rs
git commit -m "feat(config): server.toml 支持 ledger 配置"
```

---

### Task 11: 服务端接线（恢复 + flush 定时任务 + report 子命令）

**Files:**
- Modify: `server/Cargo.toml`
- Modify: `server/main.rs`

- [ ] **Step 1: 打开 tokio time**

`server/Cargo.toml`：

```toml
tokio = { version = "1", features = ["rt", "rt-multi-thread", "net", "macros", "time"] }
```

- [ ] **Step 2: 实现 report 子命令与 ledger 接线**

`server/main.rs`：在 `gencert` 分支之后、`config_path` 之前加 report 分支：

```rust
  if args.len() >= 2 && args[1] == "report" {
    let dir = args.get(2).ok_or("usage: intrax-server report <dir> [from] [to]")?;
    let ledger = intrax_metrics::ledger::Ledger::open(dir)?;
    let now = now_unix();
    let from = match args.get(3) {
      Some(s) => parse_ts(s)?,
      None => intrax_metrics::ledger::day_start_utc(now),
    };
    let to = match args.get(4) {
      Some(s) => parse_ts(s)?,
      None => now,
    };
    let report = ledger.aggregate(from, to)?;
    print_report(&report);
    return Ok(());
  }
```

在文件底部加辅助函数：

```rust
fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

/// 接受 unix 秒或 `YYYY-MM-DD`（UTC 日界线）。
fn parse_ts(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
  if s.contains('-') {
    let mut it = s.split('-');
    let y: i64 = it.next().ok_or("bad date")?.parse()?;
    let m: u32 = it.next().ok_or("bad date")?.parse()?;
    let d: u32 = it.next().ok_or("bad date")?.parse()?;
    let days = intrax_metrics::ledger::days_from_civil(y, m, d);
    Ok((days.max(0) as u64) * 86_400)
  } else {
    Ok(s.parse()?)
  }
}

fn print_report(r: &intrax_metrics::ledger::Report) {
  println!("range [{}, {})", r.from, r.to);
  println!("{:<24} {:>14} {:>14} {:>10} {:>8}", "tunnel", "egress", "ingress", "flows", "errors");
  for (id, a) in &r.tunnels {
    println!("{:<24} {:>14} {:>14} {:>10} {:>8}", id, a.egress, a.ingress, a.flows, a.errors);
  }
  println!("--- clients ---");
  for (id, a) in &r.clients {
    println!("{:<24} {:>14} {:>14} {:>10} {:>8}", id, a.egress, a.ingress, a.flows, a.errors);
  }
}
```

- [ ] **Step 3: run() 中初始化 ledger 并启动 flush**

`server/main.rs::run` 在 `let metrics = Arc::new(...)` 之后加：

```rust
  let ledger = if let Some(dir) = &config.ledger_dir {
    let ledger = Arc::new(intrax_metrics::ledger::Ledger::open(dir)?);
    ledger.restore_into(&metrics)?;
    let l = ledger.clone();
    let m = metrics.clone();
    let flush_secs = config.ledger_flush_secs.max(1);
    tokio::spawn(async move {
      let mut tick = tokio::time::interval(std::time::Duration::from_secs(flush_secs));
      loop {
        tick.tick().await;
        if let Err(e) = l.flush(&m, now_unix()) {
          eprintln!("ledger flush error: {e}");
        }
      }
    });
    println!("intrax ledger at {dir}");
    Some(ledger)
  } else {
    None
  };
```

把 dashboard 启动（若存在）与最终的 ledger 传给 dashboard（见 Task 12）。当前 `run` 内 dashboard 的 spawn 段：

```rust
  if let Some(port) = dashboard_port {
    let m = metrics.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_dashboard::serve(port, m).await {
        eprintln!("dashboard error: {e}");
      }
    });
  }
```

改为：

```rust
  if let Some(port) = dashboard_port {
    let m = metrics.clone();
    let l = ledger.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_dashboard::serve(port, m, l).await {
        eprintln!("dashboard error: {e}");
      }
    });
  }
```

> 需确保 `use std::sync::Arc;`（文件已 import `std::sync::Arc`）。

- [ ] **Step 4: 编译**

Run: `cargo build -p intrax-server`
Expected: 编译错误仅来自 `intrax_dashboard::serve` 的新签名（Task 12 修复），其余通过。

- [ ] **Step 5: Commit**

```bash
git add server/Cargo.toml server/main.rs
git commit -m "feat(server): 接线 ledger 恢复/flush 与 report 子命令"
```

---

### Task 12: Dashboard 速率视图 + 报表端点

**Files:**
- Modify: `crates/intrax-dashboard/src/lib.rs`
- Modify: `crates/intrax-dashboard/src/page.rs`

- [ ] **Step 1: 更新 serve 签名与状态**

`crates/intrax-dashboard/src/lib.rs`：

```rust
use std::sync::Arc;
use intrax_metrics::MetricsRegistry;
use intrax_metrics::ledger::Ledger;
```

```rust
#[derive(Clone)]
struct AppState {
  registry: Arc<MetricsRegistry>,
  history: Arc<Mutex<VecDeque<HistoryPoint>>>,
  ledger: Option<Arc<Ledger>>,
}

pub async fn serve(
  port: u16,
  registry: Arc<MetricsRegistry>,
  ledger: Option<Arc<Ledger>>,
) -> std::io::Result<()> {
  let state = AppState {
    registry,
    history: Arc::new(Mutex::new(VecDeque::new())),
    ledger,
  };
  // ...history sampler 不变...
```

路由新增 report：

```rust
    .route("/api/v1/ledger/report", get(report_handler))
```

- [ ] **Step 2: 速率视图（WS 载荷）**

在 `lib.rs` 加 DTO 与构造函数：

```rust
use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

#[derive(Serialize)]
struct TunnelView {
  id: String,
  active_flows: u64,
  total_flows: u64,
  bytes_egress: u64,
  bytes_ingress: u64,
  errors: u64,
  egress_bps: u64,
  ingress_bps: u64,
}

#[derive(Serialize)]
struct ClientView {
  id: String,
  active_flows: u64,
  total_flows: u64,
  bytes_egress: u64,
  bytes_ingress: u64,
  errors: u64,
  egress_bps: u64,
  ingress_bps: u64,
}

#[derive(Serialize)]
struct LiveView {
  total_active_flows: u64,
  total_bytes_egress: u64,
  total_bytes_ingress: u64,
  tunnels: Vec<TunnelView>,
  clients: Vec<ClientView>,
}

fn live_view(cur: &Snapshot, prev: &Snapshot, dt: f64) -> LiveView {
  use std::collections::HashMap;
  let prev_t: HashMap<&str, (u64, u64)> = prev
    .tunnels
    .iter()
    .map(|t| (t.id.as_str(), (t.bytes_egress, t.bytes_ingress)))
    .collect();
  let tunnels = cur
    .tunnels
    .iter()
    .map(|t| {
      let (pe, pi) = prev_t.get(t.id.as_str()).copied().unwrap_or((t.bytes_egress, t.bytes_ingress));
      TunnelView {
        id: t.id.clone(),
        active_flows: t.active_flows,
        total_flows: t.total_flows,
        bytes_egress: t.bytes_egress,
        bytes_ingress: t.bytes_ingress,
        errors: t.errors,
        egress_bps: ((t.bytes_egress.saturating_sub(pe)) as f64 / dt) as u64,
        ingress_bps: ((t.bytes_ingress.saturating_sub(pi)) as f64 / dt) as u64,
      }
    })
    .collect();
  let prev_c: HashMap<&str, (u64, u64)> = prev
    .clients
    .iter()
    .map(|c| (c.id.as_str(), (c.bytes_egress, c.bytes_ingress)))
    .collect();
  let clients = cur
    .clients
    .iter()
    .map(|c| {
      let (pe, pi) = prev_c.get(c.id.as_str()).copied().unwrap_or((c.bytes_egress, c.bytes_ingress));
      ClientView {
        id: c.id.clone(),
        active_flows: c.active_flows,
        total_flows: c.total_flows,
        bytes_egress: c.bytes_egress,
        bytes_ingress: c.bytes_ingress,
        errors: c.errors,
        egress_bps: ((c.bytes_egress.saturating_sub(pe)) as f64 / dt) as u64,
        ingress_bps: ((c.bytes_ingress.saturating_sub(pi)) as f64 / dt) as u64,
      }
    })
    .collect();
  LiveView {
    total_active_flows: cur.total_active_flows,
    total_bytes_egress: cur.total_bytes_egress,
    total_bytes_ingress: cur.total_bytes_ingress,
    tunnels,
    clients,
  }
}
```

`ws_handler` 改为维护上一次快照与时间：

```rust
async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
  ws.on_upgrade(move |mut socket| async move {
    let mut last = state.registry.snapshot();
    let mut last_at = std::time::Instant::now();
    loop {
      tokio::time::sleep(WS_PUSH_INTERVAL).await;
      let cur = state.registry.snapshot();
      let now = std::time::Instant::now();
      let dt = now.duration_since(last_at).as_secs_f64().max(0.001);
      let view = live_view(&cur, &last, dt);
      last = cur;
      last_at = now;
      let Ok(text) = serde_json::to_string(&view) else { break };
      if socket.send(Message::Text(text.into())).await.is_err() {
        break;
      }
    }
  })
}
```

- [ ] **Step 3: 报表端点**

```rust
#[derive(Deserialize)]
struct ReportQuery {
  from: Option<u64>,
  to: Option<u64>,
}

async fn report_handler(
  State(state): State<AppState>,
  Query(q): Query<ReportQuery>,
) -> Response {
  let Some(ledger) = state.ledger.clone() else {
    return (StatusCode::NOT_IMPLEMENTED, "ledger not enabled").into_response();
  };
  let now = now_ts();
  let from = q.from.unwrap_or_else(|| now - now % 86_400);
  let to = q.to.unwrap_or(now);
  match ledger.aggregate(from, to) {
    Ok(report) => Json(report).into_response(),
    Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")).into_response(),
  }
}
```

- [ ] **Step 4: 更新页面列**

`crates/intrax-dashboard/src/page.rs` 的表头与渲染：把
`<th>bytes in</th><th>bytes out</th>` 改为
`<th>egress</th><th>ingress</th><th>egress/s</th><th>ingress/s</th>`；
渲染键改为 `['id','active_flows','total_flows','bytes_egress','bytes_ingress','errors','egress_bps','ingress_bps']`（clients 表去掉 `errors` 也可保留，保持一致即可）；累计曲线仍读 history 的 `bytes_in/bytes_out`（history 结构未改）。

- [ ] **Step 5: 编译 + 跑测试**

Run: `cargo build -p intrax-server && cargo test -p intrax-dashboard`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-dashboard
git commit -m "feat(dashboard): 速率视图与账本报表端点"
```

---

### Task 13: 持久化集成测试 + 文档 + 全量验证

**Files:**
- Create: `crates/intrax-metrics/tests/ledger_persistence.rs`
- Modify: `README.md`

- [ ] **Step 1: 写集成测试（模拟重启）**

创建 `crates/intrax-metrics/tests/ledger_persistence.rs`：

```rust
use std::sync::atomic::Ordering;

use intrax_metrics::MetricsRegistry;
use intrax_metrics::ledger::Ledger;

#[test]
fn totals_survive_reopen_and_continue() {
  let dir = std::env::temp_dir().join(format!("intrax-ledger-it-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);

  // 第一段进程：产生 100 egress 并落账
  {
    let reg = MetricsRegistry::new();
    reg.register_tunnel("tcp:2222");
    reg.tunnel("tcp:2222")
      .unwrap()
      .bytes_egress
      .fetch_add(100, Ordering::Relaxed);
    let ledger = Ledger::open(&dir).unwrap();
    ledger.flush(&reg, 1_000).unwrap();
  }

  // 第二段进程：重开账本 → 恢复 → 再加 50 → flush
  let reg2 = MetricsRegistry::new();
  let ledger2 = Ledger::open(&dir).unwrap();
  ledger2.restore_into(&reg2).unwrap();
  let t = reg2.tunnel("tcp:2222").unwrap();
  assert_eq!(t.bytes_egress.load(Ordering::Relaxed), 100);
  t.bytes_egress.fetch_add(50, Ordering::Relaxed);
  ledger2.flush(&reg2, 1_060).unwrap();

  // 区间 [0, 2000) 总量 = 150
  let rep = ledger2.aggregate(0, 2_000).unwrap();
  assert_eq!(rep.tunnels["tcp:2222"].egress, 150);

  // 累计快照 = 150
  assert_eq!(ledger2.totals().tunnels["tcp:2222"].egress, 150);
}
```

- [ ] **Step 2: 运行确认通过**

Run: `cargo test -p intrax-metrics --test ledger_persistence`
Expected: PASS。

- [ ] **Step 3: 更新 README**

在 `README.md` 的服务端配置章节，`server.toml` 示例增加：

```toml
# 可选：流量账本（跨重启持久化、可导出报表）
ledger_dir = "/var/lib/intrax/ledger"
ledger_flush_secs = 60
```

并新增小节：

```markdown
### 流量计量与报表

服务端在 relay 点按 `egress`（服务端→访客，计费大头）/ `ingress` 方向统计每隧道、每客户端的字节数：
- 实时：dashboard（`dashboard_port`）的 tunnels/clients 表显示累计与速率；`/metrics` 提供 Prometheus 序列。
- 持久化：配置 `ledger_dir` 后，每 `ledger_flush_secs` 秒将增量写入 `YYYY-MM-DD.jsonl`，累计写入 `totals.json`；重启自动恢复。
- 报表：`intrax-server report <ledger_dir> [from] [to]`（`from`/`to` 为 unix 秒或 `YYYY-MM-DD`，缺省为当日起始至今）。
```

- [ ] **Step 4: 全量验证**

Run:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
Expected: 全部 PASS，clippy 零告警。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-metrics/tests/ledger_persistence.rs README.md
git commit -m "test+docs: 账本持久化集成测试与使用说明"
```

---

## Self-Review Checklist（实施者收尾时执行）

- [ ] **Spec 覆盖**：方向语义（Task 1/9）、per-client（Task 8）、速率（Task 12）、持久化（Task 5/6）、跨重启（Task 13）、报表（Task 7/11/12）、配置（Task 10）全部有对应任务。
- [ ] **占位符**：无 TBD/TODO；每个代码步骤含完整代码或完整替换指令。
- [ ] **类型一致性**：`bytes_egress/bytes_ingress`、`restore_tunnel/restore_client`、`Ledger::{open,flush,aggregate,restore_into}`、`Acc/Totals/Record/Report`、`serve(port, registry, ledger)`、`days_from_civil/day_start_utc` 在定义与调用处一致。
- [ ] **边界**：`aggregate` 为半开区间 `[from, to)`；`acc_delta` 重置按 0。
- [ ] **trait 边界**：`crates/intrax-io/src/transport.rs` 未改动。

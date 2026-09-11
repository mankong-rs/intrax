# 配额与限流 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 intrax 服务端中继增加按隧道的每日 egress 配额与 egress 令牌桶限流（含全局默认），超限拒绝新流/HTTP 429/UDP 丢弃，并接入 dashboard 与 Prometheus。

**Architecture:** 新增运行时无关的 `intrax-io::limiter`（`Limiter` 分发每隧道 `TunnelHandle`，句柄内有独立 `Mutex` 的配额与令牌桶状态）；relay 用 `LimitedRead` 装饰器在 egress 方向做计数 + 限速 + 越线关流；准入在 `server.rs`/`http.rs`/`https.rs` 完成；`server/main.rs` 从账本播种当日用量。

**Tech Stack:** Rust 2024, tokio（time/paused test）, axum 0.8, serde。

**Spec:** `docs/superpowers/specs/2026-09-11-quota-rate-limit-design.md`

---

## File Structure

**Modify**
- `crates/intrax-core/src/config.rs` — `LimitSpec`、`LimitsConfig`、`ServerConfig.limits`。
- `crates/intrax-control/src/config_file.rs` — `[limits]` 解析。
- `crates/intrax-io/src/lib.rs` — `pub mod limiter;`；`Cargo.toml` 加 `serde`，dev-dep 加 `test-util`。
- `crates/intrax-io/src/limiter.rs`（新）— `Limiter`/`TunnelHandle`/`LimitedRead`/`Admission`/`LimitStatus`/`now_unix`。
- `crates/intrax-control/src/server.rs` — `with_limiter`、`admission_denied`、`handle_flow` 接入、UDP 接入。
- `crates/intrax-control/src/http.rs`、`https.rs` — 准入 → 429。
- `crates/intrax-control/src/udp.rs` — egress 配额/限速（丢弃语义）。
- `crates/intrax-dashboard/src/lib.rs`、`page.rs`、`Cargo.toml` — 限额状态、`/api/v1/limits`、`/metrics` 追加 gauge。
- `server/main.rs` — 构建/播种 `Limiter`，挂到 Server 与 Dashboard。
- `README.md` — `[limits]` 文档。

**Create**
- `crates/intrax-control/tests/limits_e2e.rs` — TCP 配额拒绝；HTTP 429。

---

### Task 1: 配置类型与解析

**Files:**
- Modify: `crates/intrax-core/src/config.rs`
- Modify: `crates/intrax-control/src/config_file.rs`

- [ ] **Step 1: 写失败测试**

`crates/intrax-control/src/config_file.rs` 的 `mod tests` 追加：

```rust
  const SERVER_TOML_WITH_LIMITS: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"

[limits.default]
daily_egress_bytes = 1000
egress_bps = 200

[limits.tunnels."tcp:2222"]
daily_egress_bytes = 5000
"#;

  #[test]
  fn parse_server_limits() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_LIMITS).unwrap();
    assert_eq!(cfg.limits.default.daily_egress_bytes, 1000);
    assert_eq!(cfg.limits.default.egress_bps, 200);
    assert_eq!(
      cfg.limits.tunnels["tcp:2222"].daily_egress_bytes,
      5000
    );
    assert_eq!(cfg.limits.tunnels["tcp:2222"].egress_bps, 0);
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(def.limits.default.daily_egress_bytes, 0);
    assert!(def.limits.tunnels.is_empty());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control parse_server_limits`
Expected: FAIL（未知字段 `limits`）。

- [ ] **Step 3: 定义类型（`intrax-core::config`）**

在 `ServerConfig` 定义前加：

```rust
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitSpec {
  /// 每日 egress 配额（字节）；0 = 不限。
  pub daily_egress_bytes: u64,
  /// egress 速率上限（字节/秒）；0 = 不限。
  pub egress_bps: u64,
  /// 令牌桶突发容量（字节）；0 = 取 egress_bps（1 秒量）。
  pub burst_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitsConfig {
  pub default: LimitSpec,
  pub tunnels: BTreeMap<String, LimitSpec>,
}
```

`ServerConfig` 增加字段并在 `Default` 初始化：

```rust
  pub limits: LimitsConfig,
```
```rust
      ledger_dir: None,
      ledger_flush_secs: 60,
      limits: LimitsConfig::default(),
```

- [ ] **Step 4: 解析（`intrax-control::config_file`）**

`ServerToml` 增加：

```rust
  #[serde(default)]
  pub limits: LimitsToml,
```

在 `ServerToml` 之后定义：

```rust
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LimitsToml {
  #[serde(default)]
  pub default: LimitToml,
  #[serde(default)]
  pub tunnels: std::collections::BTreeMap<String, LimitToml>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LimitToml {
  #[serde(default)]
  pub daily_egress_bytes: u64,
  #[serde(default)]
  pub egress_bps: u64,
  #[serde(default)]
  pub burst_bytes: u64,
}

impl From<LimitToml> for intrax_core::config::LimitSpec {
  fn from(t: LimitToml) -> Self {
    Self {
      daily_egress_bytes: t.daily_egress_bytes,
      egress_bps: t.egress_bps,
      burst_bytes: t.burst_bytes,
    }
  }
}
```

`parse_server_toml` 构造 `ServerConfig` 时加：

```rust
    limits: intrax_core::config::LimitsConfig {
      default: t.limits.default.into(),
      tunnels: t
        .limits
        .tunnels
        .into_iter()
        .map(|(k, v)| (k, v.into()))
        .collect(),
    },
```

- [ ] **Step 5: 运行确认通过**

Run: `cargo test -p intrax-control config_file && cargo test -p intrax-core`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-core/src/config.rs crates/intrax-control/src/config_file.rs
git commit -m "feat(config): server.toml 支持 [limits] 配额与限速"
```

---

### Task 2: Limiter 配额与准入

**Files:**
- Modify: `crates/intrax-io/Cargo.toml`
- Modify: `crates/intrax-io/src/lib.rs`
- Create: `crates/intrax-io/src/limiter.rs`

- [ ] **Step 1: 加依赖与模块**

`crates/intrax-io/Cargo.toml` 的 `[dependencies]` 增加 `serde = { version = "1", features = ["derive"] }`；`[dev-dependencies]` 的 tokio 改为：

```toml
tokio = { version = "1", features = ["full", "macros", "test-util"] }
```

`crates/intrax-io/src/lib.rs` 增加（`pub mod ktls;` 附近）：

```rust
pub mod limiter;
```

- [ ] **Step 2: 写失败测试**

创建 `crates/intrax-io/src/limiter.rs`：

```rust
//! 配额与限流：按隧道维护每日 egress 用量与令牌桶。

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

use intrax_core::config::LimitSpec;

/// 当前 unix 秒。
pub fn now_unix() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
  Allow,
  DenyQuota,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct LimitStatus {
  pub daily_quota: u64,
  pub used_today: u64,
  pub remaining: u64,
  pub egress_bps: u64,
  pub limited: bool,
}

struct TunnelState {
  day: u64,
  used_egress: u64,
  tokens: f64,
  last_refill: tokio::time::Instant,
}

/// 单隧道限额句柄：独立锁，避免热路径争用全局表。
pub struct TunnelHandle {
  id: String,
  spec: LimitSpec,
  burst: f64,
  state: Mutex<TunnelState>,
}

impl TunnelHandle {
  fn new(id: String, spec: LimitSpec, now_secs: u64) -> Self {
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    Self {
      id,
      spec,
      burst,
      state: Mutex::new(TunnelState {
        day: now_secs / 86_400,
        used_egress: 0,
        tokens: burst,
        last_refill: tokio::time::Instant::now(),
      }),
    }
  }

  pub fn id(&self) -> &str {
    &self.id
  }

  fn roll_day(&self, st: &mut TunnelState, now_secs: u64) {
    let day = now_secs / 86_400;
    if st.day != day {
      st.day = day;
      st.used_egress = 0;
    }
  }

  /// 是否已超当日配额（无限额恒 false，免加锁）。
  pub fn over_quota(&self, now_secs: u64) -> bool {
    if self.spec.daily_egress_bytes == 0 {
      return false;
    }
    let mut st = self.state.lock().unwrap();
    self.roll_day(&mut st, now_secs);
    st.used_egress >= self.spec.daily_egress_bytes
  }

  /// 记录 egress 字节（无限额时免加锁）。
  pub fn record_egress(&self, n: u64, now_secs: u64) {
    if self.spec.daily_egress_bytes == 0 {
      return;
    }
    let mut st = self.state.lock().unwrap();
    self.roll_day(&mut st, now_secs);
    st.used_egress = st.used_egress.saturating_add(n);
  }

  /// 用账本当日累计做种子。
  pub fn seed_today(&self, used: u64, now_secs: u64) {
    if self.spec.daily_egress_bytes == 0 {
      return;
    }
    let mut st = self.state.lock().unwrap();
    st.day = now_secs / 86_400;
    st.used_egress = used;
  }

  pub fn status(&self, now_secs: u64) -> LimitStatus {
    let mut st = self.state.lock().unwrap();
    self.roll_day(&mut st, now_secs);
    let quota = self.spec.daily_egress_bytes;
    LimitStatus {
      daily_quota: quota,
      used_today: st.used_egress,
      remaining: if quota == 0 {
        0
      } else {
        quota.saturating_sub(st.used_egress)
      },
      egress_bps: self.spec.egress_bps,
      limited: quota > 0 && st.used_egress >= quota,
    }
  }
}

/// 限额器：解析规格、按 id 分发 `TunnelHandle`。
pub struct Limiter {
  default: LimitSpec,
  tunnels: BTreeMap<String, LimitSpec>,
  handles: Mutex<HashMap<String, Arc<TunnelHandle>>>,
}

impl Limiter {
  pub fn new(default: LimitSpec, tunnels: BTreeMap<String, LimitSpec>) -> Self {
    Self {
      default,
      tunnels,
      handles: Mutex::new(HashMap::new()),
    }
  }

  pub fn handle(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    let mut m = self.handles.lock().unwrap();
    m.entry(id.to_string())
      .or_insert_with(|| {
        let spec = self.tunnels.get(id).cloned().unwrap_or_else(|| self.default.clone());
        Arc::new(TunnelHandle::new(id.to_string(), spec, now_secs))
      })
      .clone()
  }

  pub fn check_admission(&self, id: &str, now_secs: u64) -> Admission {
    if self.handle(id, now_secs).over_quota(now_secs) {
      Admission::DenyQuota
    } else {
      Admission::Allow
    }
  }

  pub fn seed_today(&self, id: &str, used: u64, now_secs: u64) {
    self.handle(id, now_secs).seed_today(used, now_secs);
  }

  pub fn status_for(&self, id: &str, now_secs: u64) -> LimitStatus {
    self.handle(id, now_secs).status(now_secs)
  }

  pub fn all_status(&self, now_secs: u64) -> Vec<(String, LimitStatus)> {
    let m = self.handles.lock().unwrap();
    m.values()
      .map(|h| (h.id().to_string(), h.status(now_secs)))
      .collect()
  }

  /// 输出 Prometheus gauge（仅限有配额的隧道）。
  pub fn render_prometheus(&self, now_secs: u64) -> String {
    let mut out = String::new();
    let items = self.all_status(now_secs);
    let has_any = items.iter().any(|(_, s)| s.daily_quota > 0);
    if !has_any {
      return out;
    }
    out.push_str("# TYPE intrax_tunnel_quota_used_bytes gauge\n");
    for (id, s) in &items {
      if s.daily_quota > 0 {
        out.push_str(&format!(
          "intrax_tunnel_quota_used_bytes{{id=\"{id}\"}} {}\n",
          s.used_today
        ));
      }
    }
    out.push_str("# TYPE intrax_tunnel_quota_limit_bytes gauge\n");
    for (id, s) in &items {
      if s.daily_quota > 0 {
        out.push_str(&format!(
          "intrax_tunnel_quota_limit_bytes{{id=\"{id}\"}} {}\n",
          s.daily_quota
        ));
      }
    }
    out
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn spec(quota: u64) -> LimitSpec {
    LimitSpec {
      daily_egress_bytes: quota,
      ..Default::default()
    }
  }

  #[test]
  fn admission_and_quota() {
    let lim = Limiter::new(spec(100), BTreeMap::new());
    let now = 1_000_000;
    assert_eq!(lim.check_admission("tcp:1", now), Admission::Allow);
    let h = lim.handle("tcp:1", now);
    h.record_egress(60, now);
    assert_eq!(lim.check_admission("tcp:1", now), Admission::Allow);
    h.record_egress(40, now);
    assert_eq!(lim.check_admission("tcp:1", now), Admission::DenyQuota);
  }

  #[test]
  fn day_reset() {
    let lim = Limiter::new(spec(100), BTreeMap::new());
    let day1 = 86_400 * 10;
    let h = lim.handle("tcp:1", day1);
    h.record_egress(100, day1);
    assert!(h.over_quota(day1));
    assert!(!h.over_quota(day1 + 86_400));
    assert_eq!(lim.check_admission("tcp:1", day1 + 86_400), Admission::Allow);
  }

  #[test]
  fn per_tunnel_override() {
    let mut m = BTreeMap::new();
    m.insert("tcp:9".to_string(), spec(1));
    let lim = Limiter::new(spec(1000), m);
    let now = 5;
    lim.handle("tcp:9", now).record_egress(1, now);
    assert_eq!(lim.check_admission("tcp:9", now), Admission::DenyQuota);
    assert_eq!(lim.check_admission("tcp:1", now), Admission::Allow);
  }

  #[test]
  fn unlimited_never_denies() {
    let lim = Limiter::new(LimitSpec::default(), BTreeMap::new());
    let now = 5;
    lim.handle("tcp:1", now).record_egress(u64::MAX / 2, now);
    assert_eq!(lim.check_admission("tcp:1", now), Admission::Allow);
  }
}
```

- [ ] **Step 3: 运行确认通过**

Run: `cargo test -p intrax-io limiter`
Expected: PASS（4 个测试）。

- [ ] **Step 4: Commit**

```bash
git add crates/intrax-io/Cargo.toml crates/intrax-io/src/lib.rs crates/intrax-io/src/limiter.rs
git commit -m "feat(io): limiter 配额与准入"
```

---

### Task 3: 令牌桶限速

**Files:**
- Modify: `crates/intrax-io/src/limiter.rs`

- [ ] **Step 1: 写失败测试**

在 `mod tests` 追加：

```rust
  #[tokio::test(start_paused = true)]
  async fn token_bucket_throttles() {
    let lim = Limiter::new(
      LimitSpec {
        egress_bps: 1000,
        ..Default::default()
      },
      BTreeMap::new(),
    );
    let h = lim.handle("tcp:1", 0);
    // 初始桶容量 = egress_bps（burst 缺省），1000 字节免费
    assert_eq!(h.acquire_delay(1000), Duration::ZERO);
    // 用尽后取 500 需约 0.5s
    let wait = h.acquire_delay(500);
    assert!(
      (490..=510).contains(&wait.as_millis()),
      "wait={wait:?}"
    );
  }

  #[test]
  fn rate_zero_is_free() {
    let lim = Limiter::new(LimitSpec::default(), BTreeMap::new());
    let h = lim.handle("tcp:1", 0);
    assert_eq!(h.acquire_delay(1_000_000), Duration::ZERO);
  }

  #[tokio::test(start_paused = true)]
  async fn burst_override() {
    let lim = Limiter::new(
      LimitSpec {
        egress_bps: 1000,
        burst_bytes: 2000,
        ..Default::default()
      },
      BTreeMap::new(),
    );
    let h = lim.handle("tcp:1", 0);
    assert_eq!(h.acquire_delay(2000), Duration::ZERO);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-io limiter`
Expected: FAIL（无 `acquire_delay`）。

- [ ] **Step 3: 实现**

在 `impl TunnelHandle` 内新增：

```rust
  /// 令牌桶取 `n` 字节应等待的时长；`egress_bps==0` 恒为 0。
  pub fn acquire_delay(&self, n: u64) -> Duration {
    let rate = self.spec.egress_bps as f64;
    if rate == 0.0 {
      return Duration::ZERO;
    }
    let now = tokio::time::Instant::now();
    let mut st = self.state.lock().unwrap();
    let elapsed = now.duration_since(st.last_refill).as_secs_f64();
    st.tokens = (st.tokens + elapsed * rate).min(self.burst);
    st.last_refill = now;

    let need = n as f64;
    if st.tokens >= need {
      st.tokens -= need;
      Duration::ZERO
    } else {
      let deficit = need - st.tokens;
      let wait = Duration::from_secs_f64(deficit / rate);
      st.tokens = 0.0;
      st.last_refill = now + wait;
      wait
    }
  }
```

> 说明：`n > burst` 时进入 else 分支自然等待 `deficit/rate`，不会死锁；`last_refill = now + wait` 避免等待期被重复补充。

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-io limiter`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-io/src/limiter.rs
git commit -m "feat(io): limiter 令牌桶限速"
```

---

### Task 4: LimitedRead 装饰器

**Files:**
- Modify: `crates/intrax-io/src/limiter.rs`

- [ ] **Step 1: 写失败测试**

在 `mod tests` 追加：

```rust
  use std::sync::atomic::{AtomicU64, Ordering as AtomOrd};

  use crate::transport::DataRead;

  struct FixedRead {
    data: Vec<u8>,
    pos: usize,
  }

  #[async_trait::async_trait]
  impl DataRead for FixedRead {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::error::IoError> {
      if self.pos >= self.data.len() {
        return Ok(0);
      }
      let n = (self.data.len() - self.pos).min(buf.len());
      buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
      self.pos += n;
      Ok(n)
    }
  }

  #[tokio::test]
  async fn limited_read_counts_and_closes_on_quota() {
    let counter = Arc::new(AtomicU64::new(0));
    let lim = Limiter::new(spec(8), BTreeMap::new());
    let h = lim.handle("tcp:1", now_unix());
    let mut r = LimitedRead::new(
      Box::new(FixedRead {
        data: vec![7u8; 8],
        pos: 0,
      }),
      h,
      vec![counter.clone()],
    );
    let mut buf = [0u8; 8];
    assert_eq!(r.read(&mut buf).await.unwrap(), 8);
    assert_eq!(counter.load(AtomOrd::Relaxed), 8);
    // used=8 >= quota=8 → 越线关流
    assert!(r.read(&mut buf).await.is_err());
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-io limiter`
Expected: FAIL（无 `LimitedRead`）。

- [ ] **Step 3: 实现**

在 `limiter.rs` 顶部加 `use std::sync::atomic::{AtomicU64, Ordering};` 与 `use async_trait::async_trait; use crate::error::IoError; use crate::transport::DataRead;`，然后新增：

```rust
/// egress 方向装饰器：计数 + 配额越线关流 + 令牌桶背压。
pub struct LimitedRead {
  inner: Box<dyn DataRead>,
  handle: Arc<TunnelHandle>,
  targets: Vec<Arc<AtomicU64>>,
}

impl LimitedRead {
  pub fn new(
    inner: Box<dyn DataRead>,
    handle: Arc<TunnelHandle>,
    targets: Vec<Arc<AtomicU64>>,
  ) -> Self {
    Self {
      inner,
      handle,
      targets,
    }
  }
}

#[async_trait]
impl DataRead for LimitedRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    let now = now_unix();
    if self.handle.over_quota(now) {
      return Err(IoError::Closed);
    }
    let n = self.inner.read(buf).await?;
    if n == 0 {
      return Ok(0);
    }
    for t in &self.targets {
      t.fetch_add(n as u64, Ordering::Relaxed);
    }
    let wait = self.handle.acquire_delay(n as u64);
    if !wait.is_zero() {
      tokio::time::sleep(wait).await;
    }
    self.handle.record_egress(n as u64, now);
    Ok(n)
  }
}
```

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-io limiter`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-io/src/limiter.rs
git commit -m "feat(io): LimitedRead 计数+配额+限速装饰器"
```

---

### Task 5: 服务端准入与 LimitedRead 接线

**Files:**
- Modify: `crates/intrax-control/src/server.rs`
- Create: `crates/intrax-control/tests/limits_e2e.rs`

- [ ] **Step 1: 写失败的 e2e**

创建 `crates/intrax-control/tests/limits_e2e.rs`：

```rust
use std::collections::BTreeMap;
use std::sync::Arc;

use intrax_core::config::LimitSpec;
use intrax_core::{ClientConfig, ServerConfig, Transport, TunnelSpec, TunnelType};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::limiter::Limiter;
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use intrax_metrics::MetricsRegistry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use intrax_control::client::Client;
use intrax_control::server::Server;

#[tokio::test]
async fn tcp_quota_rejects_after_exhausted() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_port = echo.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 1024];
        loop {
          let n = s.read(&mut b).await.unwrap();
          if n == 0 {
            break;
          }
          s.write_all(&b[..n]).await.unwrap();
        }
      });
    }
  });

  const PAYLOAD: &[u8] = b"quota-e2e-payload"; // 17 字节
  let public_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };
  // 配额 = 单次回显字节数 → 第一个流用尽后，第二个流被拒
  let limiter = Arc::new(Limiter::new(
    LimitSpec {
      daily_egress_bytes: PAYLOAD.len() as u64,
      ..Default::default()
    },
    BTreeMap::new(),
  ));

  let server_cfg = ServerConfig {
    token: "t".into(),
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_metrics(Arc::new(MetricsRegistry::new()))
      .with_limiter(limiter.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let client_cfg = ClientConfig {
    server_addr: ctrl_addr.ip().to_string(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port,
      public_port: Some(public_port),
      domain: None,
      tls_terminate: false,
      extra: vec![],
    }],
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  })));

  // 第一个流应成功
  let mut ok = false;
  for _ in 0..200 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      s.write_all(PAYLOAD).await.unwrap();
      let mut buf = [0u8; 17];
      if s.read_exact(&mut buf).await.is_ok() && buf == PAYLOAD {
        ok = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(ok, "first flow should pass");

  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第二个流应被拒（连接被立即关闭）
  let mut rejected = false;
  for _ in 0..50 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", public_port)).await {
      let _ = s.write_all(PAYLOAD).await;
      let mut buf = [0u8; 1];
      match s.read(&mut buf).await {
        Ok(0) | Err(_) => {
          rejected = true;
          break;
        }
        Ok(_) => {}
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(rejected, "second flow should be rejected by quota");
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control --test limits_e2e`
Expected: FAIL（`no method with_limiter`）。

- [ ] **Step 3: 接线**

`crates/intrax-control/src/server.rs`：
1) 顶部 import 增加：

```rust
use intrax_io::limiter::{Admission, Limiter, LimitedRead, now_unix};
```
（`use intrax_metrics::{CountingRead, CountingWrite, MetricsRegistry};` 保留 `CountingRead` 与 `CountingWrite`——`CountingRead` 仍用于未配置 limiter 的回退分支。）

2) `ServerCore` 增加字段：

```rust
  limiter: Option<Arc<Limiter>>,
```
`Server::new` 初始化 `limiter: None`。

3) `Server` 增加：

```rust
  pub fn with_limiter(mut self, limiter: Arc<Limiter>) -> Self {
    self.core.limiter = Some(limiter);
    self
  }
```

4) `ServerCore` 增加准入方法：

```rust
  /// 该隧道是否因配额被拒。
  pub fn admission_denied(&self, key: &TunnelKey) -> bool {
    match &self.limiter {
      Some(l) => matches!(
        l.check_admission(&metrics_id(key), now_unix()),
        Admission::DenyQuota
      ),
      None => false,
    }
  }
```

5) `handle_flow` 改为（在 `begin_flow` 之前加准入；egress 用 `LimitedRead`）：

```rust
  pub async fn handle_flow<S>(&self, key: TunnelKey, socket: S, prefix: Vec<u8>)
  where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
  {
    let id = metrics_id(&key);
    if self.admission_denied(&key) {
      tracing::warn!("admission denied (quota) for {id}");
      return;
    }
    let (sid, outbound, rx) = match self.begin_flow(&key).await { /* 不变 */ };
    let owner = self.registry.read().await.get(&key).map(|s| s.owner.clone());
    let (tcounters, ccounters) = match self.metrics.as_ref() {
      Some(m) => (
        m.tunnel(&id),
        owner.as_deref().and_then(|o| m.client(o)),
      ),
      None => (None, None),
    };
    if let Some(c) = &tcounters { c.flow_started(); }
    if let Some(c) = &ccounters { c.flow_started(); }
    let stream = match rx.await { /* 不变，失败时 tcounters/ccounters.flow_ended(true) */ };
    let (dr, dw) = stream.split();
    let (egress_targets, ingress_targets) = count_targets(tcounters.as_deref(), ccounters.as_deref());
    let dr: Box<dyn DataRead> = match &self.limiter {
      Some(l) => Box::new(LimitedRead::new(dr, l.handle(&id, now_unix()), egress_targets)),
      None => Box::new(CountingRead::new(dr, egress_targets)),
    };
    let dw: Box<dyn DataWrite> = Box::new(CountingWrite::new(dw, ingress_targets));
    let res = relay_halves(dr, dw, socket, prefix).await;
    if let Some(c) = &tcounters { c.flow_ended(res.is_err()); }
    if let Some(c) = &ccounters { c.flow_ended(res.is_err()); }
    let _ = outbound.send(Message::FlowClosed(FlowClosed { stream_id: sid }));
  }
```
（保留原 `begin_flow` 与 `rx.await` 失败分支实现细节；只需替换计数包装与加准入。）

- [ ] **Step 4: 运行确认通过**

Run: `cargo test -p intrax-control --test limits_e2e`
Expected: PASS。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-control/src/server.rs crates/intrax-control/tests/limits_e2e.rs
git commit -m "feat(control): 服务端准入与 LimitedRead 接线"
```

---

### Task 6: HTTP / HTTPS 准入 → 429

**Files:**
- Modify: `crates/intrax-control/src/http.rs`
- Modify: `crates/intrax-control/src/https.rs`
- Modify: `crates/intrax-control/tests/limits_e2e.rs`

- [ ] **Step 1: 写失败的 e2e（HTTP 429）**

在 `limits_e2e.rs` 追加（复用同文件 imports；新增所需 import：`TunnelType::Http` 已有）：

```rust
#[tokio::test]
async fn http_quota_returns_429() {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();

  let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_port = echo.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let (mut s, _) = echo.accept().await.unwrap();
      tokio::spawn(async move {
        let mut b = [0u8; 1024];
        loop {
          let n = s.read(&mut b).await.unwrap();
          if n == 0 {
            break;
          }
          s.write_all(&b[..n]).await.unwrap();
        }
      });
    }
  });

  let http_port = {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
  };
  let limiter = Arc::new(Limiter::new(
    LimitSpec {
      daily_egress_bytes: 1,
      ..Default::default()
    },
    BTreeMap::new(),
  ));

  let server_cfg = ServerConfig {
    token: "t".into(),
    http_port: Some(http_port),
    ..ServerConfig::default()
  };
  tokio::spawn(
    Server::new(server_cfg)
      .with_limiter(limiter.clone())
      .run(Box::new(c_acc), Box::new(d_acc)),
  );

  let client_cfg = ClientConfig {
    server_addr: "127.0.0.1".into(),
    server_port: ctrl_addr.port(),
    token: "t".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Http,
      local_host: "127.0.0.1".into(),
      local_port,
      public_port: None,
      domain: Some("a.example.com".into()),
      tls_terminate: false,
      extra: vec![],
    }],
  };
  tokio::spawn(Client::new(client_cfg).run(Box::new(TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  })));

  // 等隧道注册
  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第一个请求：通过（会消耗 egress，越过后配额）
  let mut saw_ok = false;
  for _ in 0..100 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      let _ = s
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
        .await;
      let mut buf = [0u8; 256];
      if let Ok(n) = s.read(&mut buf).await
        && n > 0
      {
        saw_ok = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(saw_ok, "first http request should reach origin");

  tokio::time::sleep(std::time::Duration::from_millis(150)).await;

  // 第二个请求：429
  let mut got_429 = false;
  for _ in 0..100 {
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", http_port)).await {
      let _ = s
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
        .await;
      let mut buf = [0u8; 64];
      if let Ok(n) = s.read(&mut buf).await
        && String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 429")
      {
        got_429 = true;
        break;
      }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert!(got_429, "second http request should be 429");
}
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control --test limits_e2e http_quota_returns_429`
Expected: FAIL（未返回 429）。

- [ ] **Step 3: http.rs 接入**

`http_router` 中 `route_for` 成功之后、`inject_forwarded` 之前插入：

```rust
      if core.admission_denied(&key) {
        let _ = socket
          .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
          .await;
        return;
      }
```

- [ ] **Step 4: https.rs 接入**

- 终结分支：在 `read_head(&mut tls)` 成功后（`inject_forwarded` 前）插入：

```rust
        if core.admission_denied(&key) {
          let _ = tls
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n")
            .await;
          return;
        }
```
（`https.rs` 已 `use tokio::io::AsyncWrite;`。）

- 透传分支：`route_for` 成功、`terminate==false` 时，在 `handle_flow` 前插入：

```rust
        if core.admission_denied(&key) {
          return;
        }
```

- [ ] **Step 5: 运行确认通过**

Run: `cargo test -p intrax-control --test limits_e2e`
Expected: PASS（TCP 与 HTTP 两个测试）。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control/src/http.rs crates/intrax-control/src/https.rs crates/intrax-control/tests/limits_e2e.rs
git commit -m "feat(control): HTTP/HTTPS 配额拒绝返回 429"
```

---

### Task 7: UDP 配额丢弃与限速

**Files:**
- Modify: `crates/intrax-control/src/udp.rs`
- Modify: `crates/intrax-control/src/server.rs`

- [ ] **Step 1: 写失败测试**

在 `udp.rs` 的 `mod tests` 追加：

```rust
  use intrax_core::config::LimitSpec;
  use intrax_io::limiter::{now_unix, Limiter};

  #[test]
  fn udp_egress_gate_drops_over_quota() {
    let lim = Limiter::new(
      LimitSpec {
        daily_egress_bytes: 10,
        ..Default::default()
      },
      std::collections::BTreeMap::new(),
    );
    let now = now_unix();
    let h = lim.handle("udp:1", now);
    h.record_egress(10, now);
    let (drop, wait) = udp_egress_gate(Some(&h), 4, now);
    assert!(drop);
    assert_eq!(wait, Duration::ZERO);
  }

  #[test]
  fn udp_egress_gate_passes_without_limit() {
    let (drop, wait) = udp_egress_gate(None, 4, now_unix());
    assert!(!drop);
    assert_eq!(wait, Duration::ZERO);
  }
```

- [ ] **Step 2: 运行确认失败**

Run: `cargo test -p intrax-control udp_egress_gate`
Expected: FAIL（无 `udp_egress_gate`）。

- [ ] **Step 3: 实现 gate 与接入 `udp_tunnel_server`**

`udp.rs` 顶部增加：

```rust
use intrax_io::limiter::TunnelHandle;
```

新增函数：

```rust
/// 判定一个 egress 数据报是否应丢弃，以及限速需等待的时长。
pub(crate) fn udp_egress_gate(
  handle: Option<&TunnelHandle>,
  len: u64,
  now_secs: u64,
) -> (bool, Duration) {
  match handle {
    None => (false, Duration::ZERO),
    Some(h) => {
      if h.over_quota(now_secs) {
        (true, Duration::ZERO)
      } else {
        (false, h.acquire_delay(len))
      }
    }
  }
}
```

`udp_tunnel_server` 增加参数 `handle: Option<Arc<TunnelHandle>>`；在 egress 分支（`read_frame_data(&mut *dr)` 成功后、`udp.send_to` 前）插入：

```rust
        let (drop, wait) = udp_egress_gate(handle.as_deref(), payload.len() as u64, now_unix());
        if drop {
          continue;
        }
        if !wait.is_zero() {
          tokio::time::sleep(wait).await;
        }
        if let Some(h) = handle.as_deref() {
          h.record_egress(payload.len() as u64, now_unix());
        }
```
（`use intrax_io::limiter::now_unix;`）

- [ ] **Step 4: 更新调用点（`server.rs`）**

`spawn_udp_listener` 中，在已有 `tcounters/ccounters` 附近取句柄：

```rust
      let handle = core
        .limiter
        .as_ref()
        .map(|l| l.handle(&metrics_id(&key), now_unix()));
```
并把 `udp_tunnel_server(udp, dr, dw)` 改为 `udp_tunnel_server(udp, dr, dw, handle)`。

- [ ] **Step 5: 运行确认通过**

Run: `cargo test -p intrax-control udp && cargo test -p intrax-control --test udp_e2e`
Expected: PASS。

- [ ] **Step 6: Commit**

```bash
git add crates/intrax-control/src/udp.rs crates/intrax-control/src/server.rs
git commit -m "feat(control): UDP egress 配额丢弃与限速"
```

---

### Task 8: Dashboard 限额视图与端点

**Files:**
- Modify: `crates/intrax-dashboard/Cargo.toml`
- Modify: `crates/intrax-dashboard/src/lib.rs`
- Modify: `crates/intrax-dashboard/src/page.rs`

- [ ] **Step 1: 加依赖**

`crates/intrax-dashboard/Cargo.toml` 的 `[dependencies]` 增加：

```toml
intrax-io = { path = "../intrax-io" }
```

- [ ] **Step 2: 状态与端点**

`crates/intrax-dashboard/src/lib.rs`：
- import：`use intrax_io::limiter::{now_unix, Limiter};`
- `AppState` 增加 `limiter: Option<Arc<Limiter>>`。
- `serve` 签名增加 `limiter: Option<Arc<Limiter>>` 并写入 state。
- 路由增加 `.route("/api/v1/limits", get(limits_handler))`。
- `TunnelView` 增加字段：

```rust
  daily_quota: u64,
  used_today: u64,
  remaining: u64,
  limited: bool,
```
- `live_view` 签名增加 `limiter: Option<&Limiter>, now: u64`，在构造每个 `TunnelView` 时填入：

```rust
      let ls = limiter.map(|l| l.status_for(&t.id, now));
      TunnelView {
        // ...既有字段...
        daily_quota: ls.map(|s| s.daily_quota).unwrap_or(0),
        used_today: ls.map(|s| s.used_today).unwrap_or(0),
        remaining: ls.map(|s| s.remaining).unwrap_or(0),
        limited: ls.map(|s| s.limited).unwrap_or(false),
      }
```
- `ws_handler` 调用改为 `live_view(&cur, &last, dt, state.limiter.as_deref(), now_unix())`。
- `/metrics` handler 追加限额 gauge：

```rust
async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
  let mut text = intrax_metrics::prometheus::render(&state.registry);
  if let Some(l) = &state.limiter {
    text.push_str(&l.render_prometheus(now_unix()));
  }
  ([("content-type", "text/plain; version=0.0.4")], text)
}
```
- 新增 handler：

```rust
async fn limits_handler(State(state): State<AppState>) -> Response {
  match &state.limiter {
    Some(l) => Json(l.all_status(now_unix())).into_response(),
    None => (StatusCode::NOT_IMPLEMENTED, "limits not enabled").into_response(),
  }
}
```

- [ ] **Step 3: 页面列**

`page.rs` 表头 tunnels 改为增加 `quota / used / remaining / limited` 四列；`fill('tunnels', s.tunnels, [...])` 的键追加 `'daily_quota','used_today','remaining','limited'`。

- [ ] **Step 4: 编译**

Run: `cargo build -p intrax-dashboard`
Expected: 因 `serve` 多参尚未在 server 更新而失败——Task 9 修复；其余编译通过。

- [ ] **Step 5: Commit**

```bash
git add crates/intrax-dashboard
git commit -m "feat(dashboard): 限额列、/api/v1/limits 与配额 gauge"
```

---

### Task 9: 服务端构建与播种 Limiter

**Files:**
- Modify: `server/main.rs`

- [ ] **Step 1: 构建 Limiter 并挂载**

`server/main.rs::run` 在 `metrics` 与 `ledger` 之后加：

```rust
  let limiter = Arc::new(intrax_io::limiter::Limiter::new(
    config.limits.default.clone(),
    config.limits.tunnels.clone(),
  ));
  if let Some(ledger) = &ledger {
    let now = now_unix();
    if let Ok(rep) = ledger.aggregate(intrax_metrics::ledger::day_start_utc(now), now) {
      for (id, acc) in rep.tunnels {
        limiter.seed_today(&id, acc.egress, now);
      }
    }
  }
```

- [ ] **Step 2: 传到 Server 与 Dashboard**

- `Server::new(config)` 会消费 `config`，所以 limiter 必须在它之前构建（Step 1 已在 `config` 可用时读取 `config.limits`）。
- `Server` 链式改为 `.with_metrics(metrics).with_limiter(limiter.clone())`。
- dashboard spawn 前 clone 好再 move 进闭包：

```rust
  if let Some(port) = dashboard_port {
    let m = metrics.clone();
    let l = ledger.clone();
    let lim = limiter.clone();
    tokio::spawn(async move {
      if let Err(e) = intrax_dashboard::serve(port, m, l, Some(lim)).await {
        eprintln!("dashboard error: {e}");
      }
    });
  }
```

- [ ] **Step 3: 编译并跑全套**

Run: `cargo build -p intrax-server && cargo test -p intrax-control`
Expected: PASS。

- [ ] **Step 4: Commit**

```bash
git add server/main.rs
git commit -m "feat(server): 构建并从账本播种 Limiter"
```

---

### Task 10: 文档与全量验证

**Files:**
- Modify: `README.md`

- [ ] **Step 1: 更新 README**

在服务端配置示例追加：

```toml
# 可选：配额与限速（per-tunnel + 全局默认）
# [limits.default]
# daily_egress_bytes = 0   # 字节/日；0 = 不限
# egress_bps = 0           # 字节/秒；0 = 不限
#
# [limits.tunnels."tcp:2222"]
# daily_egress_bytes = 1073741824
# egress_bps = 10485760
```

并新增小节：

```markdown
### 配额与限速

- 每隧道每日 **egress 字节配额**：用尽后拒绝新流（HTTP/HTTPS 返回 429，TCP 直接关闭，UDP 丢弃数据报），UTC 次日自动恢复。
- 每隧道 **egress 速率上限**（令牌桶）：超限对 TCP 背压延迟（不丢数据），UDP 丢弃。
- 未单独配置的隧道套用 `[limits.default]`；启用 `ledger_dir` 时当日已用量跨重启继承。
- dashboard 的 tunnels 表显示 `quota / used / remaining / limited`；`/api/v1/limits` 提供 JSON；`/metrics` 输出 `intrax_tunnel_quota_used_bytes` / `intrax_tunnel_quota_limit_bytes`。
```

- [ ] **Step 2: 全量验证**

Run:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
Expected: 全部 PASS，clippy 零告警。

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: 记录 [limits] 配额与限速"
```

---

## Self-Review Checklist

- [ ] **Spec 覆盖**：配置（T1）、Limiter 配额/准入（T2）、令牌桶（T3）、LimitedRead（T4）、服务器准入与关流（T5）、HTTP 429（T6）、UDP 丢弃/限速（T7）、Dashboard/指标（T8）、账本播种（T9）、文档（T10）。
- [ ] **占位符**：无 TBD/TODO；每个代码步骤含完整代码。
- [ ] **类型一致性**：`LimitSpec`/`LimitsConfig`、`Limiter::{new,handle,check_admission,seed_today,status_for,all_status,render_prometheus}`、`TunnelHandle::{over_quota,record_egress,seed_today,status,acquire_delay}`、`LimitedRead::new`、`udp_egress_gate`、`Server::with_limiter`、`ServerCore::admission_denied`、`serve(port, registry, ledger, limiter)` 在定义与调用处一致。
- [ ] **边界**：`over_quota` 在 `daily_egress_bytes==0` 恒 false；`acquire_delay` 在 `egress_bps==0` 恒 ZERO；跨 UTC 日重置；`n>burst` 不死锁。
- [ ] **trait 边界**：`crates/intrax-io/src/transport.rs` 未改动。

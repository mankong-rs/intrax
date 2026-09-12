//! 配额与限流：按隧道维护每日 egress 用量与令牌桶。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;

use intrax_core::config::LimitSpec;

use crate::error::IoError;
use crate::transport::DataRead;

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
  spec: RwLock<LimitSpec>,
  state: Mutex<TunnelState>,
}

impl TunnelHandle {
  fn new(id: String, spec: LimitSpec, now_secs: u64) -> Self {
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    Self {
      id,
      spec: RwLock::new(spec),
      state: Mutex::new(TunnelState {
        day: now_secs / 86_400,
        used_egress: 0,
        tokens: burst,
        last_refill: tokio::time::Instant::now(),
      }),
    }
  }

  fn spec(&self) -> LimitSpec {
    self.spec.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  /// 运行时更新规格（热应用）。
  pub fn set_spec(&self, spec: LimitSpec) {
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    *self.spec.write().unwrap_or_else(|e| e.into_inner()) = spec;
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.tokens = st.tokens.min(burst);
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
    let spec = self.spec();
    if spec.daily_egress_bytes == 0 {
      return false;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.roll_day(&mut st, now_secs);
    st.used_egress >= spec.daily_egress_bytes
  }

  /// 记录 egress 字节（无限额时免加锁）。
  pub fn record_egress(&self, n: u64, now_secs: u64) {
    if self.spec().daily_egress_bytes == 0 {
      return;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.roll_day(&mut st, now_secs);
    st.used_egress = st.used_egress.saturating_add(n);
  }

  /// 用账本当日累计做种子。
  pub fn seed_today(&self, used: u64, now_secs: u64) {
    if self.spec().daily_egress_bytes == 0 {
      return;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    st.day = now_secs / 86_400;
    st.used_egress = used;
  }

  pub fn status(&self, now_secs: u64) -> LimitStatus {
    let spec = self.spec();
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    self.roll_day(&mut st, now_secs);
    let quota = spec.daily_egress_bytes;
    LimitStatus {
      daily_quota: quota,
      used_today: st.used_egress,
      remaining: if quota == 0 {
        0
      } else {
        quota.saturating_sub(st.used_egress)
      },
      egress_bps: spec.egress_bps,
      limited: quota > 0 && st.used_egress >= quota,
    }
  }

  /// 令牌桶取 `n` 字节应等待的时长；`egress_bps==0` 恒为 0。
  pub fn acquire_delay(&self, n: u64) -> Duration {
    let spec = self.spec();
    let rate = spec.egress_bps as f64;
    if rate == 0.0 {
      return Duration::ZERO;
    }
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    let now = tokio::time::Instant::now();
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    let elapsed = now.duration_since(st.last_refill).as_secs_f64();
    st.tokens = (st.tokens + elapsed * rate).min(burst);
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
}

/// 限额器：解析规格、按 id 分发 `TunnelHandle`。
pub struct Limiter {
  default: RwLock<LimitSpec>,
  tunnels: RwLock<BTreeMap<String, LimitSpec>>,
  handles: Mutex<HashMap<String, Arc<TunnelHandle>>>,
}

impl Limiter {
  pub fn new(default: LimitSpec, tunnels: BTreeMap<String, LimitSpec>) -> Self {
    Self {
      default: RwLock::new(default),
      tunnels: RwLock::new(tunnels),
      handles: Mutex::new(HashMap::new()),
    }
  }

  pub fn handle(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    let mut m = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    m.entry(id.to_string())
      .or_insert_with(|| {
        let spec = self
          .tunnels
          .read()
          .unwrap()
          .get(id)
          .cloned()
          .unwrap_or_else(|| {
            self
              .default
              .read()
              .unwrap_or_else(|e| e.into_inner())
              .clone()
          });
        Arc::new(TunnelHandle::new(id.to_string(), spec, now_secs))
      })
      .clone()
  }

  /// 运行时更新全局默认规格。
  pub fn set_default(&self, spec: LimitSpec) {
    *self.default.write().unwrap_or_else(|e| e.into_inner()) = spec;
  }

  /// 运行时更新某隧道规格并热应用到已存在句柄。
  pub fn set_tunnel(&self, id: &str, spec: LimitSpec) {
    self
      .tunnels
      .write()
      .unwrap()
      .insert(id.to_string(), spec.clone());
    if let Some(h) = self
      .handles
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .get(id)
      .cloned()
    {
      h.set_spec(spec);
    }
  }

  /// 整体热应用限额配置：更新 default/overrides，并同步所有已存在句柄
  /// （被删除的 override 回落到新的 default）。
  pub fn apply_limits(&self, cfg: intrax_core::config::LimitsConfig) {
    let default = cfg.default.clone();
    *self.default.write().unwrap_or_else(|e| e.into_inner()) = default.clone();
    *self.tunnels.write().unwrap_or_else(|e| e.into_inner()) = cfg.tunnels.clone();
    let handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    for (id, h) in handles.iter() {
      let spec = cfg
        .tunnels
        .get(id)
        .cloned()
        .unwrap_or_else(|| default.clone());
      h.set_spec(spec);
    }
  }

  /// 当前限额配置快照。
  pub fn limits_config(&self) -> intrax_core::config::LimitsConfig {
    intrax_core::config::LimitsConfig {
      default: self
        .default
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      tunnels: self
        .tunnels
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
    }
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
    let m = self.handles.lock().unwrap_or_else(|e| e.into_inner());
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
    assert_eq!(
      lim.check_admission("tcp:1", day1 + 86_400),
      Admission::Allow
    );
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
    assert!((490..=510).contains(&wait.as_millis()), "wait={wait:?}");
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

  use crate::transport::DataRead;
  use std::sync::atomic::{AtomicU64, Ordering as AtomOrd};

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

  #[test]
  fn set_tunnel_and_default_hot_apply() {
    let lim = Limiter::new(
      LimitSpec {
        daily_egress_bytes: 100,
        ..Default::default()
      },
      BTreeMap::new(),
    );
    let h = lim.handle("tcp:1", 0);
    h.record_egress(100, 0);
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::DenyQuota);
    lim.set_tunnel(
      "tcp:1",
      LimitSpec {
        daily_egress_bytes: 1000,
        ..Default::default()
      },
    );
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::Allow);
    lim.set_default(LimitSpec {
      daily_egress_bytes: 5,
      ..Default::default()
    });
    let h2 = lim.handle("tcp:2", 0);
    h2.record_egress(5, 0);
    assert_eq!(lim.check_admission("tcp:2", 0), Admission::DenyQuota);
  }

  #[test]
  fn removed_override_resets_to_default() {
    let mut m = BTreeMap::new();
    m.insert(
      "tcp:1".to_string(),
      LimitSpec {
        daily_egress_bytes: 5,
        ..Default::default()
      },
    );
    let lim = Limiter::new(
      LimitSpec {
        daily_egress_bytes: 100,
        ..Default::default()
      },
      m,
    );
    let h = lim.handle("tcp:1", 0);
    h.record_egress(50, 0);
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::DenyQuota);
    lim.apply_limits(intrax_core::config::LimitsConfig {
      default: LimitSpec {
        daily_egress_bytes: 100,
        ..Default::default()
      },
      tunnels: BTreeMap::new(),
    });
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::Allow);
  }
}

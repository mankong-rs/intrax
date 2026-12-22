//! 配额与限流：按隧道/客户端维护每日 egress 用量与令牌桶。

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use tokio::sync::watch;

use intrax_core::config::{LimitSpec, LimitsConfig};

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

/// 配额作用域：隧道（tcp:2222 等）或稳定客户端身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitScope {
  Tunnel,
  Client,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct LimitStatus {
  pub daily_quota: u64,
  pub used_today: u64,
  /// 已在途、尚未提交的 egress 预留字节。
  pub reserved: u64,
  pub remaining: u64,
  pub egress_bps: u64,
  pub limited: bool,
}

struct TunnelState {
  day: u64,
  used_egress: u64,
  /// 已在途、尚未提交的 egress 预留字节（仅当前 day 有效）。
  reserved_egress: u64,
  tokens: f64,
  last_refill: tokio::time::Instant,
}

/// 单作用域限额句柄：独立锁，避免热路径争用全局表。
pub struct TunnelHandle {
  id: String,
  spec: RwLock<LimitSpec>,
  state: Mutex<TunnelState>,
  policy_tx: Arc<watch::Sender<u64>>,
}

impl TunnelHandle {
  fn new(id: String, spec: LimitSpec, now_secs: u64, policy_tx: Arc<watch::Sender<u64>>) -> Self {
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    Self {
      id,
      spec: RwLock::new(spec),
      state: Mutex::new(TunnelState {
        day: now_secs / 86_400,
        used_egress: 0,
        reserved_egress: 0,
        tokens: burst,
        last_refill: tokio::time::Instant::now(),
      }),
      policy_tx,
    }
  }

  fn spec(&self) -> LimitSpec {
    self.spec.read().unwrap_or_else(|e| e.into_inner()).clone()
  }

  /// 运行时更新规格（热应用）。
  pub fn set_spec(&self, spec: LimitSpec) {
    let burst = spec.burst_bytes.max(spec.egress_bps) as f64;
    *self.spec.write().unwrap_or_else(|e| e.into_inner()) = spec;
    {
      let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
      let now = tokio::time::Instant::now();
      if st.last_refill > now {
        st.last_refill = now;
      }
      st.tokens = st.tokens.min(burst);
    }
    // 递增策略版本并唤醒正在按旧策略等待的 pump。
    self.policy_tx.send_modify(|v| *v = v.wrapping_add(1));
  }

  pub fn subscribe_policy(&self) -> watch::Receiver<u64> {
    self.policy_tx.subscribe()
  }

  pub fn id(&self) -> &str {
    &self.id
  }

  /// 当前作用域是否配置了令牌桶速率限制（splice 快速路径对此回退 copy+pacer）。
  pub fn has_rate_limit(&self) -> bool {
    self.spec().egress_bps > 0
  }

  fn roll_day(st: &mut TunnelState, now_secs: u64) {
    let day = now_secs / 86_400;
    if st.day != day {
      st.day = day;
      st.used_egress = 0;
      st.reserved_egress = 0;
    }
  }

  /// 是否已无当日剩余额度（已用 + 在途预留 >= 配额；无限额恒 false）。
  pub fn over_quota(&self, now_secs: u64) -> bool {
    let spec = self.spec();
    if spec.daily_egress_bytes == 0 {
      return false;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    Self::roll_day(&mut st, now_secs);
    st.used_egress.saturating_add(st.reserved_egress) >= spec.daily_egress_bytes
  }

  /// 记录 egress 字节（无限额时免加锁）。
  pub fn record_egress(&self, n: u64, now_secs: u64) {
    if self.spec().daily_egress_bytes == 0 {
      return;
    }
    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
    Self::roll_day(&mut st, now_secs);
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
    Self::roll_day(&mut st, now_secs);
    let quota = spec.daily_egress_bytes;
    let committed = st.used_egress.saturating_add(st.reserved_egress);
    LimitStatus {
      daily_quota: quota,
      used_today: st.used_egress,
      reserved: st.reserved_egress,
      remaining: if quota == 0 {
        0
      } else {
        quota.saturating_sub(committed)
      },
      egress_bps: spec.egress_bps,
      limited: quota > 0 && committed >= quota,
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
    let refill_at = if now > st.last_refill {
      let elapsed = (now - st.last_refill).as_secs_f64();
      st.tokens = (st.tokens + elapsed * rate).min(burst);
      st.last_refill = now;
      now
    } else {
      st.last_refill
    };

    let need = n as f64;
    if st.tokens >= need {
      st.tokens -= need;
      Duration::ZERO
    } else {
      let deficit = need - st.tokens;
      st.tokens = 0.0;
      let available_at = refill_at + Duration::from_secs_f64(deficit / rate);
      st.last_refill = available_at;
      if available_at > now {
        available_at - now
      } else {
        Duration::ZERO
      }
    }
  }
}

/// 多作用域 egress 额度预留守护。
///
/// 取数前按固定顺序锁住所有句柄，计算共同可用额度并写入 reserved；实际读取后
/// `commit(actual)` 将实际字节转为 used 并释放剩余预留；EOF/错误/取消时 Drop 释放预留。
/// 预留按 UTC day 归属：跨日后旧日预留不占用新日额度。
///
/// 热降低配额后：新预留严格不超过新 remaining；已经发出的在途 chunk 允许提交完成，
/// 因此瞬时 used 最多超出新配额一个读取 chunk（约 64 KiB），下一块即被拒绝。
pub struct EgressReservation {
  handles: Vec<Arc<TunnelHandle>>,
  day: u64,
  reserved: u64,
}

impl EgressReservation {
  pub fn acquire(handles: &[Arc<TunnelHandle>], max: usize, now_secs: u64) -> Self {
    let day = now_secs / 86_400;
    let mut ordered: Vec<Arc<TunnelHandle>> = Vec::with_capacity(handles.len());
    for h in handles {
      if !ordered.iter().any(|x| Arc::as_ptr(x) == Arc::as_ptr(h)) {
        ordered.push(h.clone());
      }
    }
    // 全局固定锁序（按句柄地址）避免双作用域并发预留死锁。
    ordered.sort_by_key(|h| Arc::as_ptr(h) as usize);
    let specs: Vec<LimitSpec> = ordered.iter().map(|h| h.spec()).collect();
    let mut limit = max as u64;
    {
      let mut guards = Vec::with_capacity(ordered.len());
      for (h, spec) in ordered.iter().zip(specs.iter()) {
        let mut st = h.state.lock().unwrap_or_else(|e| e.into_inner());
        TunnelHandle::roll_day(&mut st, now_secs);
        if spec.daily_egress_bytes > 0 {
          let committed = st.used_egress.saturating_add(st.reserved_egress);
          limit = limit.min(spec.daily_egress_bytes.saturating_sub(committed));
        }
        guards.push(st);
      }
      for st in &mut guards {
        st.reserved_egress = st.reserved_egress.saturating_add(limit);
      }
    }
    Self {
      handles: ordered,
      day,
      reserved: limit,
    }
  }

  pub fn amount(&self) -> usize {
    self.reserved as usize
  }

  pub fn commit(mut self, actual: usize) {
    let actual = (actual as u64).min(self.reserved);
    let reserved = self.reserved;
    self.reserved = 0;
    for h in &self.handles {
      let mut st = h.state.lock().unwrap_or_else(|e| e.into_inner());
      if st.day == self.day {
        st.reserved_egress = st.reserved_egress.saturating_sub(reserved);
        st.used_egress = st.used_egress.saturating_add(actual);
      }
    }
  }
}

impl Drop for EgressReservation {
  fn drop(&mut self) {
    if self.reserved == 0 {
      return;
    }
    for h in &self.handles {
      let mut st = h.state.lock().unwrap_or_else(|e| e.into_inner());
      if st.day == self.day {
        st.reserved_egress = st.reserved_egress.saturating_sub(self.reserved);
      }
    }
  }
}

/// 单作用域：默认规格 + 覆盖表 + 活跃句柄表。
struct ScopeLimits {
  default: RwLock<LimitSpec>,
  overrides: RwLock<BTreeMap<String, LimitSpec>>,
  handles: Mutex<HashMap<String, Arc<TunnelHandle>>>,
  policy_tx: Arc<watch::Sender<u64>>,
}

impl ScopeLimits {
  fn new(
    default: LimitSpec,
    overrides: BTreeMap<String, LimitSpec>,
    policy_tx: Arc<watch::Sender<u64>>,
  ) -> Self {
    Self {
      default: RwLock::new(default),
      overrides: RwLock::new(overrides),
      handles: Mutex::new(HashMap::new()),
      policy_tx,
    }
  }

  fn handle(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    let mut m = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    m.entry(id.to_string())
      .or_insert_with(|| {
        let spec = self
          .overrides
          .read()
          .unwrap_or_else(|e| e.into_inner())
          .get(id)
          .cloned()
          .unwrap_or_else(|| {
            self
              .default
              .read()
              .unwrap_or_else(|e| e.into_inner())
              .clone()
          });
        Arc::new(TunnelHandle::new(
          id.to_string(),
          spec,
          now_secs,
          self.policy_tx.clone(),
        ))
      })
      .clone()
  }

  fn set_default(&self, spec: LimitSpec) {
    *self.default.write().unwrap_or_else(|e| e.into_inner()) = spec.clone();
    let overrides = self.overrides.read().unwrap_or_else(|e| e.into_inner());
    let handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    for (id, h) in handles.iter() {
      if !overrides.contains_key(id) {
        h.set_spec(spec.clone());
      }
    }
  }

  fn set_override(&self, id: &str, spec: LimitSpec) {
    self
      .overrides
      .write()
      .unwrap_or_else(|e| e.into_inner())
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

  fn apply(&self, default: LimitSpec, overrides: BTreeMap<String, LimitSpec>) {
    *self.default.write().unwrap_or_else(|e| e.into_inner()) = default.clone();
    *self.overrides.write().unwrap_or_else(|e| e.into_inner()) = overrides.clone();
    let handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    for (id, h) in handles.iter() {
      let spec = overrides
        .get(id)
        .cloned()
        .unwrap_or_else(|| default.clone());
      h.set_spec(spec);
    }
  }

  fn snapshot(&self) -> (LimitSpec, BTreeMap<String, LimitSpec>) {
    (
      self
        .default
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
      self
        .overrides
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone(),
    )
  }

  fn all_status(&self, now_secs: u64) -> Vec<(String, LimitStatus)> {
    let m = self.handles.lock().unwrap_or_else(|e| e.into_inner());
    m.values()
      .map(|h| (h.id().to_string(), h.status(now_secs)))
      .collect()
  }
}

/// 限额器：隧道与稳定客户端双作用域。
pub struct Limiter {
  tunnels: ScopeLimits,
  clients: ScopeLimits,
  _policy_keep: watch::Receiver<u64>,
}

impl Limiter {
  /// 兼容构造：客户端作用域默认无限（client_default=0、clients 为空）。
  pub fn new(default: LimitSpec, tunnels: BTreeMap<String, LimitSpec>) -> Self {
    let (policy_tx, policy_keep) = watch::channel(0u64);
    let policy_tx = Arc::new(policy_tx);
    Self {
      tunnels: ScopeLimits::new(default, tunnels, policy_tx.clone()),
      clients: ScopeLimits::new(LimitSpec::default(), BTreeMap::new(), policy_tx),
      _policy_keep: policy_keep,
    }
  }

  /// 按完整配置构造双作用域。
  pub fn from_limits(cfg: LimitsConfig) -> Self {
    let (policy_tx, policy_keep) = watch::channel(0u64);
    let policy_tx = Arc::new(policy_tx);
    Self {
      tunnels: ScopeLimits::new(cfg.default, cfg.tunnels, policy_tx.clone()),
      clients: ScopeLimits::new(cfg.client_default, cfg.clients, policy_tx),
      _policy_keep: policy_keep,
    }
  }

  /// 兼容 API：隧道作用域句柄。
  pub fn handle(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    self.tunnels.handle(id, now_secs)
  }

  pub fn handle_tunnel(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    self.tunnels.handle(id, now_secs)
  }

  pub fn handle_client(&self, id: &str, now_secs: u64) -> Arc<TunnelHandle> {
    self.clients.handle(id, now_secs)
  }

  /// 运行时更新隧道全局默认规格。
  pub fn set_default(&self, spec: LimitSpec) {
    self.tunnels.set_default(spec);
  }

  /// 运行时更新某隧道规格并热应用到已存在句柄。
  pub fn set_tunnel(&self, id: &str, spec: LimitSpec) {
    self.tunnels.set_override(id, spec);
  }

  pub fn set_client_default(&self, spec: LimitSpec) {
    self.clients.set_default(spec);
  }

  pub fn set_client(&self, id: &str, spec: LimitSpec) {
    self.clients.set_override(id, spec);
  }

  /// 整体热应用限额配置：更新双作用域默认/覆盖，并同步所有已存在句柄
  /// （被删除的 override 回落到对应作用域的新默认）。
  pub fn apply_limits(&self, cfg: LimitsConfig) {
    self.tunnels.apply(cfg.default, cfg.tunnels);
    self.clients.apply(cfg.client_default, cfg.clients);
  }

  /// 当前限额配置快照。
  pub fn limits_config(&self) -> LimitsConfig {
    let (default, tunnels) = self.tunnels.snapshot();
    let (client_default, clients) = self.clients.snapshot();
    LimitsConfig {
      default,
      tunnels,
      client_default,
      clients,
    }
  }

  /// 兼容 API：仅检查隧道作用域。
  pub fn check_admission(&self, id: &str, now_secs: u64) -> Admission {
    self.admission(id, None, now_secs)
  }

  /// 检查隧道与（可选稳定）客户端作用域；任一超配额即拒绝。
  pub fn admission(&self, tunnel_id: &str, client_id: Option<&str>, now_secs: u64) -> Admission {
    if self
      .tunnels
      .handle(tunnel_id, now_secs)
      .over_quota(now_secs)
    {
      return Admission::DenyQuota;
    }
    if let Some(cid) = client_id
      && self.clients.handle(cid, now_secs).over_quota(now_secs)
    {
      return Admission::DenyQuota;
    }
    Admission::Allow
  }

  pub fn seed_today(&self, scope: LimitScope, id: &str, used: u64, now_secs: u64) {
    match scope {
      LimitScope::Tunnel => self.tunnels.handle(id, now_secs).seed_today(used, now_secs),
      LimitScope::Client => self.clients.handle(id, now_secs).seed_today(used, now_secs),
    }
  }

  pub fn status_for(&self, id: &str, now_secs: u64) -> LimitStatus {
    self.tunnels.handle(id, now_secs).status(now_secs)
  }

  pub fn status_for_client(&self, id: &str, now_secs: u64) -> LimitStatus {
    self.clients.handle(id, now_secs).status(now_secs)
  }

  pub fn all_status(&self, now_secs: u64) -> Vec<(String, LimitStatus)> {
    self.tunnels.all_status(now_secs)
  }

  pub fn all_client_status(&self, now_secs: u64) -> Vec<(String, LimitStatus)> {
    self.clients.all_status(now_secs)
  }

  /// 输出 Prometheus gauge（仅限有配额的隧道/客户端）。
  pub fn render_prometheus(&self, now_secs: u64) -> String {
    fn escape(v: &str) -> String {
      v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
    }
    let mut out = String::new();
    let tunnel_items = self.all_status(now_secs);
    if tunnel_items.iter().any(|(_, s)| s.daily_quota > 0) {
      out.push_str("# TYPE intrax_tunnel_quota_used_bytes gauge\n");
      for (id, s) in &tunnel_items {
        if s.daily_quota > 0 {
          out.push_str(&format!(
            "intrax_tunnel_quota_used_bytes{{id=\"{}\"}} {}\n",
            escape(id),
            s.used_today
          ));
        }
      }
      out.push_str("# TYPE intrax_tunnel_quota_limit_bytes gauge\n");
      for (id, s) in &tunnel_items {
        if s.daily_quota > 0 {
          out.push_str(&format!(
            "intrax_tunnel_quota_limit_bytes{{id=\"{}\"}} {}\n",
            escape(id),
            s.daily_quota
          ));
        }
      }
    }
    let client_items = self.all_client_status(now_secs);
    if client_items.iter().any(|(_, s)| s.daily_quota > 0) {
      out.push_str("# TYPE intrax_client_quota_used_bytes gauge\n");
      for (id, s) in &client_items {
        if s.daily_quota > 0 {
          out.push_str(&format!(
            "intrax_client_quota_used_bytes{{client_id=\"{}\"}} {}\n",
            escape(id),
            s.used_today
          ));
        }
      }
      out.push_str("# TYPE intrax_client_quota_limit_bytes gauge\n");
      for (id, s) in &client_items {
        if s.daily_quota > 0 {
          out.push_str(&format!(
            "intrax_client_quota_limit_bytes{{client_id=\"{}\"}} {}\n",
            escape(id),
            s.daily_quota
          ));
        }
      }
    }
    out
  }
}

/// 多作用域限速等待：等待期间监听策略版本变化，热更新后立即按新规格重算等待。
///
/// 注意：`acquire_delay` 可能已在旧策略下预扣令牌；唤醒重算时可能短暂偏保守，
/// 但不会绕过新限速，后续 chunk 恢复正常。
pub async fn pace_egress(handles: &[Arc<TunnelHandle>], n: u64) {
  if n == 0 || handles.is_empty() {
    return;
  }
  let mut rx = handles.first().map(|h| h.subscribe_policy());
  loop {
    let mut wait = Duration::ZERO;
    for h in handles {
      let delay = h.acquire_delay(n);
      if delay > wait {
        wait = delay;
      }
    }
    if wait.is_zero() {
      return;
    }
    let Some(rx) = rx.as_mut() else {
      tokio::time::sleep(wait).await;
      return;
    };
    let changed = tokio::select! {
      _ = tokio::time::sleep(wait) => return,
      res = rx.changed() => res,
    };
    if changed.is_err() {
      tokio::time::sleep(wait).await;
      return;
    }
  }
}

/// egress 方向装饰器：计数 + 多作用域配额越线关流 + 令牌桶背压。
pub struct LimitedRead {
  inner: Box<dyn DataRead>,
  handles: Vec<Arc<TunnelHandle>>,
  targets: Vec<Arc<AtomicU64>>,
}

impl LimitedRead {
  pub fn new(
    inner: Box<dyn DataRead>,
    handles: Vec<Arc<TunnelHandle>>,
    targets: Vec<Arc<AtomicU64>>,
  ) -> Self {
    Self {
      inner,
      handles,
      targets,
    }
  }
}

#[async_trait]
impl DataRead for LimitedRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    if buf.is_empty() {
      return Ok(0);
    }
    let now = now_unix();
    let reservation = EgressReservation::acquire(&self.handles, buf.len(), now);
    let cap = reservation.amount();
    if cap == 0 {
      return Err(IoError::Closed);
    }
    let n = self.inner.read(&mut buf[..cap]).await?;
    if n == 0 {
      return Ok(0);
    }
    reservation.commit(n);
    for t in &self.targets {
      t.fetch_add(n as u64, Ordering::Relaxed);
    }
    pace_egress(&self.handles, n as u64).await;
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

  #[tokio::test(start_paused = true)]
  async fn concurrent_token_requests_do_not_overwrite_future_slots() {
    let lim = Limiter::new(
      LimitSpec {
        egress_bps: 1000,
        ..Default::default()
      },
      BTreeMap::new(),
    );
    let h = lim.handle("tcp:1", 0);
    assert_eq!(h.acquire_delay(1000), Duration::ZERO);
    let first = h.acquire_delay(1000);
    let second = h.acquire_delay(1000);
    assert!((990..=1010).contains(&first.as_millis()), "first={first:?}");
    assert!(
      (1990..=2010).contains(&second.as_millis()),
      "second={second:?}"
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
      vec![h],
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
    lim.apply_limits(LimitsConfig {
      default: LimitSpec {
        daily_egress_bytes: 100,
        ..Default::default()
      },
      ..Default::default()
    });
    assert_eq!(lim.check_admission("tcp:1", 0), Admission::Allow);
  }

  #[test]
  fn dual_scope_admission_and_client_override_hot_apply() {
    let mut clients = BTreeMap::new();
    clients.insert("office-nas".to_string(), spec(10));
    let lim = Limiter::from_limits(LimitsConfig {
      default: spec(100),
      tunnels: BTreeMap::new(),
      client_default: LimitSpec::default(),
      clients,
    });
    let now = 10;
    assert_eq!(
      lim.admission("tcp:1", Some("office-nas"), now),
      Admission::Allow
    );
    lim.handle_client("office-nas", now).record_egress(10, now);
    assert_eq!(
      lim.admission("tcp:1", Some("office-nas"), now),
      Admission::DenyQuota
    );
    // 其他客户端/未配置身份不受影响
    assert_eq!(lim.admission("tcp:1", Some("other"), now), Admission::Allow);
    assert_eq!(lim.admission("tcp:1", None, now), Admission::Allow);
    // 热应用移除 override 后回落到 client_default（0 不限）
    lim.apply_limits(LimitsConfig {
      default: spec(100),
      tunnels: BTreeMap::new(),
      client_default: LimitSpec::default(),
      clients: BTreeMap::new(),
    });
    assert_eq!(
      lim.admission("tcp:1", Some("office-nas"), now),
      Admission::Allow
    );
  }

  #[test]
  fn client_default_policy_and_prometheus_metrics() {
    let lim = Limiter::from_limits(LimitsConfig {
      default: LimitSpec::default(),
      tunnels: BTreeMap::new(),
      client_default: spec(50),
      clients: BTreeMap::new(),
    });
    let now = 20;
    lim.handle_client("node-1", now).record_egress(50, now);
    assert_eq!(
      lim.admission("tcp:1", Some("node-1"), now),
      Admission::DenyQuota
    );
    let text = lim.render_prometheus(now);
    assert!(text.contains("intrax_client_quota_used_bytes{client_id=\"node-1\"} 50"));
    assert!(text.contains("intrax_client_quota_limit_bytes{client_id=\"node-1\"} 50"));
  }

  #[tokio::test]
  async fn limited_read_enforces_both_scopes_and_counts_both() {
    let lim = Limiter::from_limits(LimitsConfig {
      default: spec(100),
      tunnels: BTreeMap::new(),
      client_default: spec(5),
      clients: BTreeMap::new(),
    });
    let tunnel_h = lim.handle_tunnel("tcp:1", now_unix());
    let client_h = lim.handle_client("node-1", now_unix());
    let counter = Arc::new(AtomicU64::new(0));
    let mut r = LimitedRead::new(
      Box::new(FixedRead {
        data: vec![1u8; 5],
        pos: 0,
      }),
      vec![tunnel_h.clone(), client_h.clone()],
      vec![counter.clone()],
    );
    let mut buf = [0u8; 5];
    assert_eq!(r.read(&mut buf).await.unwrap(), 5);
    assert_eq!(counter.load(AtomOrd::Relaxed), 5);
    assert_eq!(tunnel_h.status(now_unix()).used_today, 5);
    assert_eq!(client_h.status(now_unix()).used_today, 5);
    // 客户端配额用尽 → 关流（即便隧道仍有额度）
    assert!(r.read(&mut buf).await.is_err());
  }

  #[tokio::test]
  async fn limited_read_truncates_to_remaining_quota() {
    let lim = Limiter::new(spec(5), BTreeMap::new());
    let h = lim.handle("tcp:1", now_unix());
    let mut r = LimitedRead::new(
      Box::new(FixedRead {
        data: vec![9u8; 8],
        pos: 0,
      }),
      vec![h.clone()],
      Vec::new(),
    );
    let mut buf = [0u8; 8];
    assert_eq!(r.read(&mut buf).await.unwrap(), 5);
    assert_eq!(h.status(now_unix()).used_today, 5);
    assert!(r.read(&mut buf).await.is_err());
  }

  #[test]
  fn reservation_shared_by_scopes_releases_on_drop_and_commit() {
    let lim = Limiter::from_limits(LimitsConfig {
      default: spec(100),
      tunnels: BTreeMap::new(),
      client_default: spec(5),
      clients: BTreeMap::new(),
    });
    let now = 10;
    let th = lim.handle_tunnel("tcp:1", now);
    let ch = lim.handle_client("c1", now);
    let handles = vec![th.clone(), ch.clone()];

    let res = EgressReservation::acquire(&handles, 8, now);
    assert_eq!(res.amount(), 5);
    assert_eq!(ch.status(now).remaining, 0);
    assert_eq!(ch.status(now).used_today, 0);
    // 在途预留阻止第二次超额预留
    let res2 = EgressReservation::acquire(&handles, 4, now);
    assert_eq!(res2.amount(), 0);
    drop(res2);
    res.commit(3);
    assert_eq!(th.status(now).used_today, 3);
    assert_eq!(ch.status(now).used_today, 3);
    assert_eq!(ch.status(now).remaining, 2);

    // Drop 释放未消费预留，不增加 used
    let res3 = EgressReservation::acquire(&handles, 9, now);
    assert_eq!(res3.amount(), 2);
    drop(res3);
    assert_eq!(ch.status(now).used_today, 3);
    assert_eq!(ch.status(now).remaining, 2);
  }

  #[test]
  fn reservation_day_rollover_and_hot_lower_quota() {
    let lim = Limiter::new(spec(10), BTreeMap::new());
    let day1 = 86_400 * 3 + 10;
    let day2 = 86_400 * 4 + 10;
    let h = lim.handle("tcp:1", day1);
    let handles = vec![h.clone()];
    let res = EgressReservation::acquire(&handles, 10, day1);
    assert_eq!(res.amount(), 10);
    assert_eq!(h.status(day1).remaining, 0);
    // 新的一天不受旧日预留影响
    let res2 = EgressReservation::acquire(&handles, 10, day2);
    assert_eq!(res2.amount(), 10);
    res.commit(4); // 跨日提交不污染新日 used
    assert_eq!(h.status(day2).used_today, 0);
    res2.commit(6);
    assert_eq!(h.status(day2).used_today, 6);

    // 热降低配额到已用量以下，拒绝新预留
    lim.set_tunnel(
      "tcp:1",
      LimitSpec {
        daily_egress_bytes: 3,
        ..Default::default()
      },
    );
    let res3 = EgressReservation::acquire(&handles, 4, day2);
    assert_eq!(res3.amount(), 0);
  }

  #[tokio::test]
  async fn policy_change_wakes_rate_limited_read() {
    let lim = Arc::new(Limiter::new(
      LimitSpec {
        egress_bps: 1,
        burst_bytes: 1,
        ..Default::default()
      },
      BTreeMap::new(),
    ));
    let h = lim.handle("tcp:1", now_unix());
    let mut r = LimitedRead::new(
      Box::new(FixedRead {
        data: vec![1u8; 50],
        pos: 0,
      }),
      vec![h],
      Vec::new(),
    );
    let task = tokio::spawn(async move {
      let mut buf = [0u8; 50];
      r.read(&mut buf).await.unwrap()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    lim.set_tunnel(
      "tcp:1",
      LimitSpec {
        egress_bps: 1_000_000,
        burst_bytes: 1_000_000,
        ..Default::default()
      },
    );
    let n = tokio::time::timeout(Duration::from_secs(2), task)
      .await
      .expect("policy change should wake sleeping read")
      .unwrap();
    assert_eq!(n, 50);
  }

  struct PendingRead;

  #[async_trait::async_trait]
  impl DataRead for PendingRead {
    async fn read(&mut self, _buf: &mut [u8]) -> Result<usize, crate::error::IoError> {
      std::future::pending().await
    }
  }

  #[tokio::test]
  async fn limited_read_cancel_releases_egress_reservation() {
    let lim = Limiter::new(spec(100), BTreeMap::new());
    let h = lim.handle("tcp:1", now_unix());
    let mut r = LimitedRead::new(Box::new(PendingRead), vec![h.clone()], Vec::new());
    let mut buf = [0u8; 64];
    let res = tokio::time::timeout(Duration::from_millis(20), r.read(&mut buf)).await;
    assert!(
      res.is_err(),
      "pending read should time out and be cancelled"
    );
    let st = h.status(now_unix());
    assert_eq!(st.reserved, 0);
    assert_eq!(st.used_today, 0);
    assert_eq!(st.remaining, 100);
  }

  #[test]
  fn quota_lowering_bounds_in_flight_chunk_and_blocks_next_reservation() {
    let lim = Limiter::new(spec(100), BTreeMap::new());
    let now = now_unix();
    let h = lim.handle("tcp:1", now);
    let in_flight = EgressReservation::acquire(std::slice::from_ref(&h), 64, now);
    assert_eq!(in_flight.amount(), 64);
    lim.set_tunnel(
      "tcp:1",
      LimitSpec {
        daily_egress_bytes: 10,
        ..Default::default()
      },
    );
    // 已授予的在途 chunk 可完成；超出新配额部分不超过该 chunk
    in_flight.commit(64);
    let st = h.status(now);
    assert_eq!(st.used_today, 64);
    assert!(st.used_today.saturating_sub(10) <= 64);
    // 新预留严格被拒绝
    let next = EgressReservation::acquire(std::slice::from_ref(&h), 1, now);
    assert_eq!(next.amount(), 0);
    drop(next);
  }

  #[test]
  fn seed_today_scopes_are_independent() {
    let lim = Limiter::from_limits(LimitsConfig {
      default: spec(100),
      tunnels: BTreeMap::new(),
      client_default: spec(100),
      clients: BTreeMap::new(),
    });
    let now = 86_500;
    lim.seed_today(LimitScope::Tunnel, "tcp:1", 90, now);
    lim.seed_today(LimitScope::Client, "node-1", 100, now);
    assert_eq!(lim.status_for("tcp:1", now).used_today, 90);
    assert_eq!(lim.status_for_client("node-1", now).used_today, 100);
    assert_eq!(
      lim.admission("tcp:1", Some("node-1"), now),
      Admission::DenyQuota
    );
    assert_eq!(
      lim.admission("tcp:1", Some("node-2"), now),
      Admission::Allow
    );
  }
}

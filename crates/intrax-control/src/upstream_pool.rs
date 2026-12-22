//! v0.12 M4.2：上游连接复用池（按隧道键 + 成员 owner + 上游地址/协议复用隧道 flow 上的连接）。
//!
//! - HTTP/1.1 上游：keep-alive 连接独占借出；完整读完响应且上游未要求关闭才归还，否则淘汰。
//! - h2 上游：单个 pooled 连接多路复用（并发流上限取 `max_streams_per_conn` 与上游 SETTINGS 较小值）；
//!   h2 连接级失败由驱动任务标记一次 `FlowCleanup::mark_failed`（成员被动失败只计一次）。
//! - 准入/计量：新建 pooled 连接与普通请求同样经 `open_http_flow`（占用客户端 flow 名额与隧道字节计量），
//!   空闲连接在成员移除/隧道注销/会话断开时排空（h2 先释放 SendRequest 句柄停止新流并在 drain_timeout 后强制关闭）。
//! - 溢出：达到 `max_conns_per_tunnel` 且无空闲连接时最多等待 `drain_timeout_secs`，超时后打开不归还的溢出连接。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use intrax_core::TunnelKey;
use intrax_core::config::{
  TunnelAccessRule, UpstreamPoolConfig, UpstreamPoolToggle, UpstreamScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::OwnedMutexGuard;

use crate::server::{FlowCleanup, ServerCore};
use crate::upstream::{
  UpstreamConn, UpstreamError, UpstreamIo, open_upstream, resolve_upstream_sni,
};

const SWEEP_INTERVAL: Duration = Duration::from_millis(200);
const WAIT_POLL: Duration = Duration::from_millis(25);

/// 连接获取失败：隧道 flow 打开失败（选路/配额/无健康成员等）或上游 TLS/握手失败。
pub(crate) enum AcquireError {
  Flow(String),
  Upstream(UpstreamError),
}

impl AcquireError {
  pub(crate) fn message(&self) -> &str {
    match self {
      AcquireError::Flow(m) => m,
      AcquireError::Upstream(e) => e.message(),
    }
  }

  pub(crate) fn is_alpn_mismatch(&self) -> bool {
    match self {
      AcquireError::Upstream(e) => e.is_alpn_mismatch(),
      AcquireError::Flow(_) => false,
    }
  }

  /// flow 打开失败时的错误文本（保持原有 503/429/502 分类）。
  pub(crate) fn flow_error(&self) -> Option<&str> {
    match self {
      AcquireError::Flow(m) => Some(m),
      AcquireError::Upstream(_) => None,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolSig {
  https: bool,
  h2: bool,
  sni: String,
  ca: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BucketKey {
  tunnel: TunnelKey,
  owner: String,
  sig: PoolSig,
}

fn pool_sig(rule: &TunnelAccessRule, key: &TunnelKey, host: Option<&str>) -> PoolSig {
  PoolSig {
    https: rule.upstream_scheme == UpstreamScheme::Https,
    h2: rule.upstream_http2,
    sni: resolve_upstream_sni(rule, key, host),
    ca: rule.upstream_ca_cert_path.clone(),
  }
}

struct H1Slot {
  conn: Arc<tokio::sync::Mutex<Option<UpstreamConn>>>,
  created_at: Instant,
  idle_since: Mutex<Instant>,
  drained: AtomicBool,
}

impl H1Slot {
  fn new(conn: UpstreamConn) -> Self {
    let now = Instant::now();
    Self {
      conn: Arc::new(tokio::sync::Mutex::new(Some(conn))),
      created_at: now,
      idle_since: Mutex::new(now),
      drained: AtomicBool::new(false),
    }
  }
}

struct H2Slot {
  send: Mutex<Option<SendRequest<Bytes>>>,
  cleanup: Arc<FlowCleanup>,
  active: AtomicUsize,
  max_streams: usize,
  created_at: Instant,
  last_used: Mutex<Instant>,
  draining: AtomicBool,
  driver: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl H2Slot {
  fn send_handle(&self) -> Option<SendRequest<Bytes>> {
    self.send.lock().unwrap_or_else(|e| e.into_inner()).clone()
  }

  fn take_send(&self) {
    let _ = self.send.lock().unwrap_or_else(|e| e.into_inner()).take();
  }

  fn abort_driver(&self) {
    if let Some(handle) = self.driver.lock().unwrap_or_else(|e| e.into_inner()).take() {
      handle.abort();
    }
  }

  fn is_idle(&self) -> bool {
    self.active.load(Ordering::Acquire) == 0
  }
}

impl Drop for H2Slot {
  fn drop(&mut self) {
    self.abort_driver();
  }
}

#[derive(Default)]
struct Bucket {
  h1_idle: VecDeque<Arc<H1Slot>>,
  h1_active: usize,
  h2: Vec<Arc<H2Slot>>,
}

#[derive(Default)]
struct PoolInner {
  buckets: HashMap<BucketKey, Bucket>,
  openings: HashMap<TunnelKey, usize>,
  reuse: BTreeMap<(String, bool), u64>,
}

pub(crate) struct UpstreamPool {
  cfg: UpstreamPoolConfig,
  inner: Mutex<PoolInner>,
  notify: tokio::sync::Notify,
}

enum H2EvictAction {
  Immediate(Arc<H2Slot>),
  Graceful(Arc<H2Slot>),
}

impl UpstreamPool {
  pub(crate) fn new(cfg: UpstreamPoolConfig) -> Arc<Self> {
    let pool = Arc::new(Self {
      cfg,
      inner: Mutex::new(PoolInner::default()),
      notify: tokio::sync::Notify::new(),
    });
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
      let weak = Arc::downgrade(&pool);
      handle.spawn(async move {
        loop {
          let notified = async {
            if let Some(p) = weak.upgrade() {
              p.notify.notified().await;
            } else {
              std::future::pending::<()>().await;
            }
          };
          tokio::select! {
            _ = tokio::time::sleep(SWEEP_INTERVAL) => {}
            _ = notified => {}
          }
          let Some(p) = weak.upgrade() else {
            break;
          };
          p.sweep();
        }
      });
    }
    pool
  }

  pub(crate) fn config(&self) -> &UpstreamPoolConfig {
    &self.cfg
  }

  fn lifetime(&self) -> Duration {
    Duration::from_secs(self.cfg.max_lifetime_secs.max(1))
  }

  fn idle_timeout(&self) -> Duration {
    Duration::from_secs(self.cfg.idle_timeout_secs.max(1))
  }

  fn drain_timeout(&self) -> Duration {
    Duration::from_secs(self.cfg.drain_timeout_secs)
  }

  fn tunnel_total_locked(inner: &PoolInner, key: &TunnelKey) -> usize {
    let mut total = inner.openings.get(key).copied().unwrap_or(0);
    for (bk, b) in &inner.buckets {
      if &bk.tunnel == key {
        total += b.h1_idle.len() + b.h1_active + b.h2.len();
      }
    }
    total
  }

  fn tunnel_idle_locked(inner: &PoolInner, key: &TunnelKey) -> usize {
    let mut idle = 0usize;
    for (bk, b) in &inner.buckets {
      if &bk.tunnel == key {
        idle += b.h1_idle.len();
        idle += b.h2.iter().filter(|s| s.is_idle()).count();
      }
    }
    idle
  }

  fn trim_idle_locked(&self, inner: &mut PoolInner, key: &TunnelKey) -> Vec<H2EvictAction> {
    let now = Instant::now();
    let idle_timeout = self.idle_timeout();
    let lifetime = self.lifetime();
    let max_idle = self.cfg.max_idle_per_tunnel;
    let mut actions = Vec::new();
    let mut keys: Vec<BucketKey> = inner
      .buckets
      .keys()
      .filter(|bk| &bk.tunnel == key)
      .cloned()
      .collect();
    keys.sort_by(|a, b| a.owner.cmp(&b.owner));
    // 先处理超时/过期与 draining/failed
    for bk in &keys {
      let Some(bucket) = inner.buckets.get_mut(bk) else {
        continue;
      };
      let mut keep = VecDeque::new();
      while let Some(slot) = bucket.h1_idle.pop_front() {
        let idle = *slot.idle_since.lock().unwrap_or_else(|e| e.into_inner());
        let expired = now.duration_since(idle) >= idle_timeout
          || slot.created_at.elapsed() >= lifetime
          || slot.drained.load(Ordering::Relaxed);
        if expired {
          slot.drained.store(true, Ordering::Relaxed);
          // slot 离开池；由 Drop 关闭连接
          drop(slot);
        } else {
          keep.push_back(slot);
        }
      }
      bucket.h1_idle = keep;
      let mut idx = 0usize;
      while idx < bucket.h2.len() {
        let slot = bucket.h2[idx].clone();
        let failed = slot.cleanup.is_failed();
        let draining = slot.draining.load(Ordering::Relaxed);
        let last = *slot.last_used.lock().unwrap_or_else(|e| e.into_inner());
        let idle = slot.is_idle();
        let expired = slot.created_at.elapsed() >= lifetime
          || (idle && now.duration_since(last) >= idle_timeout)
          || failed
          || draining;
        if expired {
          bucket.h2.remove(idx);
          slot.draining.store(true, Ordering::Relaxed);
          slot.take_send();
          if failed || draining || slot.is_idle() {
            actions.push(H2EvictAction::Immediate(slot));
          } else {
            actions.push(H2EvictAction::Graceful(slot));
          }
        } else {
          idx += 1;
        }
      }
    }
    // 再按每个隧道空闲上限淘汰最旧空闲连接
    loop {
      let idle_count = Self::tunnel_idle_locked(inner, key);
      if idle_count <= max_idle {
        break;
      }
      let mut removed = false;
      for bk in &keys {
        let Some(bucket) = inner.buckets.get_mut(bk) else {
          continue;
        };
        if let Some(slot) = bucket.h1_idle.pop_front() {
          slot.drained.store(true, Ordering::Relaxed);
          drop(slot);
          removed = true;
          break;
        }
        if let Some(pos) = bucket.h2.iter().position(|s| s.is_idle()) {
          let slot = bucket.h2.remove(pos);
          slot.draining.store(true, Ordering::Relaxed);
          slot.take_send();
          actions.push(H2EvictAction::Immediate(slot));
          removed = true;
          break;
        }
      }
      if !removed {
        break;
      }
    }
    // 清理空 bucket（仍有 active 连接时不删除计数桶）
    inner
      .buckets
      .retain(|_, b| !(b.h1_idle.is_empty() && b.h1_active == 0 && b.h2.is_empty()));
    actions
  }

  fn run_evictions(&self, actions: Vec<H2EvictAction>) {
    let drain_timeout = self.drain_timeout();
    for action in actions {
      match action {
        H2EvictAction::Immediate(slot) => {
          slot.abort_driver();
        }
        H2EvictAction::Graceful(slot) => {
          let weak = Arc::downgrade(&slot);
          tokio::spawn(async move {
            tokio::time::sleep(drain_timeout).await;
            if let Some(slot) = weak.upgrade() {
              slot.abort_driver();
            }
          });
        }
      }
    }
  }

  fn sweep(&self) {
    let actions = {
      let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      let keys: Vec<TunnelKey> = inner.buckets.keys().map(|bk| bk.tunnel.clone()).collect();
      let mut unique = Vec::new();
      for k in keys {
        if !unique.contains(&k) {
          unique.push(k);
        }
      }
      let mut actions = Vec::new();
      for k in unique {
        actions.extend(self.trim_idle_locked(&mut inner, &k));
      }
      actions
    };
    let had = !actions.is_empty();
    self.run_evictions(actions);
    if had {
      self.notify.notify_waiters();
    }
  }

  fn record_reuse(&self, key: &TunnelKey, reused: bool) {
    let id = crate::server::metrics_id(key);
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    *inner.reuse.entry((id, reused)).or_insert(0) += 1;
  }

  fn reserve_opening(&self, key: &TunnelKey) -> bool {
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if Self::tunnel_total_locked(&inner, key) >= self.cfg.max_conns_per_tunnel {
      return false;
    }
    *inner.openings.entry(key.clone()).or_insert(0) += 1;
    true
  }

  fn cancel_opening(&self, key: &TunnelKey) {
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = inner.openings.get_mut(key) {
      *n = n.saturating_sub(1);
      if *n == 0 {
        inner.openings.remove(key);
      }
    }
    drop(inner);
    self.notify.notify_waiters();
  }

  fn take_h1_idle_candidate(
    &self,
    key: &TunnelKey,
    sig: &PoolSig,
  ) -> Option<(BucketKey, Arc<H1Slot>)> {
    let now = Instant::now();
    let idle_timeout = self.idle_timeout();
    let lifetime = self.lifetime();
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let keys: Vec<BucketKey> = inner
      .buckets
      .keys()
      .filter(|bk| &bk.tunnel == key && &bk.sig == sig)
      .cloned()
      .collect();
    let mut evicted = Vec::new();
    let mut found = None;
    for bk in keys {
      let Some(bucket) = inner.buckets.get_mut(&bk) else {
        continue;
      };
      while let Some(slot) = bucket.h1_idle.pop_front() {
        let idle = *slot.idle_since.lock().unwrap_or_else(|e| e.into_inner());
        if slot.drained.load(Ordering::Relaxed)
          || now.duration_since(idle) >= idle_timeout
          || slot.created_at.elapsed() >= lifetime
        {
          slot.drained.store(true, Ordering::Relaxed);
          evicted.push(slot);
          continue;
        }
        bucket.h1_active += 1;
        found = Some((bk, slot));
        break;
      }
      if found.is_some() {
        break;
      }
    }
    drop(inner);
    drop(evicted);
    found
  }

  /// 撤消一次 h1 候选占用（未真正借出）。
  fn cancel_h1_candidate(&self, bk: &BucketKey) {
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bucket) = inner.buckets.get_mut(bk) {
      bucket.h1_active = bucket.h1_active.saturating_sub(1);
    }
    self.notify.notify_waiters();
  }

  fn install_h1_active(&self, bk: &BucketKey, slot: Arc<H1Slot>) {
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = inner.openings.get_mut(&bk.tunnel) {
      *n = n.saturating_sub(1);
      if *n == 0 {
        inner.openings.remove(&bk.tunnel);
      }
    }
    let bucket = inner.buckets.entry(bk.clone()).or_default();
    bucket.h1_active += 1;
    slot
      .idle_since
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clone_from(&Instant::now());
    drop(inner);
  }

  fn finish_h1(&self, bk: BucketKey, slot: Arc<H1Slot>, reusable: bool) {
    let actions = {
      let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      let mut idle_ok = false;
      if let Some(bucket) = inner.buckets.get_mut(&bk) {
        bucket.h1_active = bucket.h1_active.saturating_sub(1);
        if reusable && !slot.drained.load(Ordering::Relaxed) {
          *slot.idle_since.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
          bucket.h1_idle.push_back(slot.clone());
          idle_ok = true;
        }
      }
      if !idle_ok {
        slot.drained.store(true, Ordering::Relaxed);
      }
      let actions = self.trim_idle_locked(&mut inner, &bk.tunnel);
      // 若 trim 把刚归还的 slot 淘汰，slot 已不在 idle 列表；其所有者由 Arc 持有
      actions
    };
    self.run_evictions(actions);
    drop(slot);
    self.notify.notify_waiters();
  }

  fn h2_reuse_candidates(&self, key: &TunnelKey, sig: &PoolSig) -> Vec<(BucketKey, Arc<H2Slot>)> {
    let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::new();
    for (bk, bucket) in &inner.buckets {
      if &bk.tunnel != key || &bk.sig != sig {
        continue;
      }
      for slot in &bucket.h2 {
        if !slot.draining.load(Ordering::Relaxed) {
          out.push((bk.clone(), slot.clone()));
        }
      }
    }
    out
  }

  fn try_reserve_h2(&self, bk: &BucketKey, slot: &Arc<H2Slot>) -> bool {
    let now = Instant::now();
    let lifetime = self.lifetime();
    let idle_timeout = self.idle_timeout();
    let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let Some(bucket) = inner.buckets.get(bk) else {
      return false;
    };
    if !bucket.h2.iter().any(|s| Arc::ptr_eq(s, slot)) {
      return false;
    }
    if slot.draining.load(Ordering::Relaxed) || slot.cleanup.is_failed() {
      return false;
    }
    if slot.created_at.elapsed() >= lifetime {
      return false;
    }
    let last = *slot.last_used.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_idle() && now.duration_since(last) >= idle_timeout {
      return false;
    }
    let mut cur = slot.active.load(Ordering::Acquire);
    loop {
      if cur >= slot.max_streams {
        return false;
      }
      match slot
        .active
        .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
      {
        Ok(_) => return true,
        Err(actual) => cur = actual,
      }
    }
  }

  fn install_h2_active(&self, bk: &BucketKey, slot: Arc<H2Slot>) {
    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = inner.openings.get_mut(&bk.tunnel) {
      *n = n.saturating_sub(1);
      if *n == 0 {
        inner.openings.remove(&bk.tunnel);
      }
    }
    slot.active.store(1, Ordering::Release);
    *slot.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    inner.buckets.entry(bk.clone()).or_default().h2.push(slot);
    drop(inner);
  }

  fn release_reserved_h2(&self, _bk: &BucketKey, slot: &Arc<H2Slot>) {
    let mut cur = slot.active.load(Ordering::Acquire);
    while cur > 0 {
      match slot
        .active
        .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
      {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
  }

  fn finish_h2(&self, bk: Option<&BucketKey>, slot: &Arc<H2Slot>, evict: bool) {
    // 饱和递减 active
    let mut cur = slot.active.load(Ordering::Acquire);
    while cur > 0 {
      match slot
        .active
        .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
      {
        Ok(_) => break,
        Err(actual) => cur = actual,
      }
    }
    *slot.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    let actions = {
      let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      let Some(bk) = bk else {
        return;
      };
      let Some(bucket) = inner.buckets.get_mut(bk) else {
        // 已被 drain：连接不再属于池
        slot.draining.store(true, Ordering::Relaxed);
        slot.take_send();
        return;
      };
      let should_evict = evict
        || slot.cleanup.is_failed()
        || slot.draining.load(Ordering::Relaxed)
        || slot.created_at.elapsed() >= self.lifetime();
      if should_evict {
        if let Some(pos) = bucket.h2.iter().position(|s| Arc::ptr_eq(s, slot)) {
          bucket.h2.remove(pos);
        }
        slot.draining.store(true, Ordering::Relaxed);
        slot.take_send();
        if slot.cleanup.is_failed() || slot.is_idle() {
          slot.abort_driver();
        }
      }
      let mut actions = self.trim_idle_locked(&mut inner, &bk.tunnel);
      if should_evict && !slot.is_idle() {
        actions.push(H2EvictAction::Graceful(slot.clone()));
      }
      actions
    };
    self.run_evictions(actions);
    self.notify.notify_waiters();
  }

  /// 排空匹配（隧道键 / 成员 owner）的连接：成员移除、隧道注销、会话断开、访问规则热更新。
  pub(crate) fn drain(&self, key: Option<&TunnelKey>, owner: Option<&str>) {
    let mut drops_h1 = Vec::new();
    let mut h2_slots = Vec::new();
    {
      let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      let keys: Vec<BucketKey> = inner
        .buckets
        .keys()
        .filter(|bk| key.is_none_or(|k| &bk.tunnel == k) && owner.is_none_or(|o| bk.owner == o))
        .cloned()
        .collect();
      for bk in keys {
        if let Some(bucket) = inner.buckets.remove(&bk) {
          for slot in bucket.h1_idle {
            slot.drained.store(true, Ordering::Relaxed);
            drops_h1.push(slot);
          }
          for slot in bucket.h2 {
            slot.draining.store(true, Ordering::Relaxed);
            slot.take_send();
            h2_slots.push(slot);
          }
          // bucket.h1_active 的租约在 finish_h1 时发现 bucket 已移除并关闭连接
        }
      }
    }
    drop(drops_h1);
    let drain_timeout = self.drain_timeout();
    for slot in h2_slots {
      if slot.is_idle() {
        slot.abort_driver();
      } else {
        let weak = Arc::downgrade(&slot);
        tokio::spawn(async move {
          tokio::time::sleep(drain_timeout).await;
          if let Some(slot) = weak.upgrade() {
            slot.abort_driver();
          }
        });
      }
    }
    self.notify.notify_waiters();
  }

  pub(crate) fn render_prometheus(&self) -> String {
    let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let mut per_tunnel: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (bk, b) in &inner.buckets {
      let id = crate::server::metrics_id(&bk.tunnel);
      let entry = per_tunnel.entry(id).or_insert((0, 0));
      entry.0 += b.h1_idle.len() + b.h2.iter().filter(|s| s.is_idle()).count();
      entry.1 += b.h1_active + b.h2.iter().filter(|s| !s.is_idle()).count();
    }
    let mut out = String::new();
    out.push_str("# TYPE intrax_http_upstream_pool_connections gauge\n");
    for (tunnel, (idle, active)) in &per_tunnel {
      let esc = tunnel.replace('\\', "\\\\").replace('"', "\\\"");
      out.push_str(&format!(
        "intrax_http_upstream_pool_connections{{tunnel=\"{esc}\",state=\"idle\"}} {idle}\n"
      ));
      out.push_str(&format!(
        "intrax_http_upstream_pool_connections{{tunnel=\"{esc}\",state=\"active\"}} {active}\n"
      ));
    }
    out.push_str("# TYPE intrax_http_upstream_reuse_total counter\n");
    for ((tunnel, reused), n) in &inner.reuse {
      let esc = tunnel.replace('\\', "\\\\").replace('"', "\\\"");
      out.push_str(&format!(
        "intrax_http_upstream_reuse_total{{tunnel=\"{esc}\",reused=\"{reused}\"}} {n}\n"
      ));
    }
    out
  }
}

// ---------- HTTP/1.1 连接租约 ----------

enum H1Inner {
  Unpooled(UpstreamConn),
  Pooled(OwnedMutexGuard<Option<UpstreamConn>>),
}

pub(crate) struct H1Lease {
  inner: Option<H1Inner>,
  reused: bool,
  failed: AtomicBool,
  pool: Arc<UpstreamPool>,
  bucket: Option<BucketKey>,
  slot: Option<Arc<H1Slot>>,
}

impl H1Lease {
  fn unpooled(pool: Arc<UpstreamPool>, conn: UpstreamConn) -> Self {
    Self {
      inner: Some(H1Inner::Unpooled(conn)),
      reused: false,
      failed: AtomicBool::new(false),
      pool,
      bucket: None,
      slot: None,
    }
  }

  fn pooled(
    pool: Arc<UpstreamPool>,
    bucket: BucketKey,
    slot: Arc<H1Slot>,
    guard: OwnedMutexGuard<Option<UpstreamConn>>,
    reused: bool,
  ) -> Self {
    Self {
      inner: Some(H1Inner::Pooled(guard)),
      reused,
      failed: AtomicBool::new(false),
      pool,
      bucket: Some(bucket),
      slot: Some(slot),
    }
  }

  pub(crate) fn reused(&self) -> bool {
    self.reused
  }

  pub(crate) fn is_pooled(&self) -> bool {
    self.bucket.is_some()
  }

  pub(crate) fn failed_flag(&self) -> bool {
    self.failed.load(Ordering::Relaxed)
  }

  fn conn_mut(&mut self) -> &mut UpstreamConn {
    match self.inner.as_mut().expect("upstream lease active") {
      H1Inner::Unpooled(conn) => conn,
      H1Inner::Pooled(guard) => {
        let opt: &mut Option<UpstreamConn> = &mut *guard;
        opt.as_mut().expect("pooled upstream conn present")
      }
    }
  }

  fn finish(&mut self, reusable: bool) {
    let ok = reusable && !self.failed.load(Ordering::Relaxed);
    if let Some(inner) = self.inner.take() {
      match inner {
        H1Inner::Pooled(mut guard) => {
          if !ok {
            // 取出连接并在锁外关闭
            let conn = guard.take();
            drop(guard);
            drop(conn);
          } else {
            drop(guard);
          }
        }
        H1Inner::Unpooled(conn) => drop(conn),
      }
    }
    if let (Some(bk), Some(slot)) = (self.bucket.take(), self.slot.take()) {
      self.pool.finish_h1(bk, slot, ok);
    }
  }

  pub(crate) fn release(mut self, reusable: bool) {
    self.finish(reusable);
  }
}

impl Drop for H1Lease {
  fn drop(&mut self) {
    self.finish(false);
  }
}

impl UpstreamIo for H1Lease {
  fn mark_failed(&self) {
    self.failed.store(true, Ordering::Relaxed);
    match self.inner.as_ref() {
      Some(H1Inner::Unpooled(conn)) => conn.mark_failed(),
      Some(H1Inner::Pooled(guard)) => {
        if let Some(conn) = guard.as_ref() {
          conn.mark_failed();
        }
      }
      None => {}
    }
  }
}

impl AsyncRead for H1Lease {
  fn poll_read(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    let conn = self.conn_mut();
    std::pin::Pin::new(conn).poll_read(cx, buf)
  }
}

impl AsyncWrite for H1Lease {
  fn poll_write(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
    buf: &[u8],
  ) -> std::task::Poll<std::io::Result<usize>> {
    let conn = self.conn_mut();
    std::pin::Pin::new(conn).poll_write(cx, buf)
  }

  fn poll_flush(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    let conn = self.conn_mut();
    std::pin::Pin::new(conn).poll_flush(cx)
  }

  fn poll_shutdown(
    mut self: std::pin::Pin<&mut Self>,
    cx: &mut std::task::Context<'_>,
  ) -> std::task::Poll<std::io::Result<()>> {
    let conn = self.conn_mut();
    std::pin::Pin::new(conn).poll_shutdown(cx)
  }
}

// ---------- h2 连接租约 ----------

pub(crate) struct H2Lease {
  pool: Arc<UpstreamPool>,
  bucket: Option<BucketKey>,
  slot: Arc<H2Slot>,
  pooled: bool,
  reused: bool,
  finished: bool,
}

impl H2Lease {
  fn pooled(pool: Arc<UpstreamPool>, bucket: BucketKey, slot: Arc<H2Slot>, reused: bool) -> Self {
    Self {
      pool,
      bucket: Some(bucket),
      slot,
      pooled: true,
      reused,
      finished: false,
    }
  }

  fn unpooled(pool: Arc<UpstreamPool>, slot: Arc<H2Slot>) -> Self {
    Self {
      pool,
      bucket: None,
      slot,
      pooled: false,
      reused: false,
      finished: false,
    }
  }

  pub(crate) fn reused(&self) -> bool {
    self.reused
  }

  pub(crate) fn send_handle(&self) -> Option<SendRequest<Bytes>> {
    self.slot.send_handle()
  }

  pub(crate) fn mark_failed(&self) {
    self.slot.cleanup.mark_failed();
  }

  pub(crate) fn cleanup_arc(&self) -> Arc<FlowCleanup> {
    self.slot.cleanup.clone()
  }

  fn finish(&mut self, ok: bool) {
    if self.finished {
      return;
    }
    self.finished = true;
    if self.pooled {
      if let Some(bk) = self.bucket.take() {
        self
          .pool
          .finish_h2(Some(&bk), &self.slot, !ok || self.slot.cleanup.is_failed());
      }
    } else {
      self.slot.take_send();
      self.slot.abort_driver();
    }
  }

  pub(crate) fn release(mut self) {
    self.finish(true);
  }

  pub(crate) fn discard(mut self) {
    self.finish(false);
  }
}

impl Drop for H2Lease {
  fn drop(&mut self) {
    self.finish(false);
  }
}

// ---------- 连接建立 ----------

async fn open_h1_conn(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  request_prefers_direct: bool,
) -> Result<(UpstreamConn, String), AcquireError> {
  let flow = core
    .open_http_flow(key, request_id, trace_id, request_prefers_direct)
    .await
    .map_err(AcquireError::Flow)?;
  let owner = flow.cleanup.owner().to_string();
  let tls = match core.upstream_tls(rule, key, host) {
    Ok(t) => t,
    Err(e) => {
      flow.mark_failed();
      return Err(AcquireError::Upstream(e));
    }
  };
  let conn = open_upstream(flow, tls, core.upstream_handshake_timeout())
    .await
    .map_err(AcquireError::Upstream)?;
  Ok((conn, owner))
}

/// v0.12：直接打开一条不进入池的 HTTP/1.1 上游连接（WebSocket/升级类请求使用）。
pub(crate) async fn open_unpooled_h1(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  request_prefers_direct: bool,
) -> Result<H1Lease, AcquireError> {
  let pool = core.upstream_pool().clone();
  let (conn, _owner) = open_h1_conn(
    core,
    key,
    rule,
    host,
    request_id,
    trace_id,
    request_prefers_direct,
  )
  .await?;
  Ok(H1Lease::unpooled(pool, conn))
}

/// v0.12：直接打开一条不进入池的 h2 上游连接（WebSocket Extended CONNECT 使用）。
pub(crate) async fn open_unpooled_h2(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  request_prefers_direct: bool,
) -> Result<H2Lease, AcquireError> {
  let pool = core.upstream_pool().clone();
  let (slot, _owner) = create_h2_slot(
    core,
    key,
    rule,
    host,
    request_id,
    trace_id,
    request_prefers_direct,
  )
  .await?;
  slot.active.store(1, Ordering::Release);
  Ok(H2Lease::unpooled(pool, slot))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire_h1_upstream(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  allow_reuse: bool,
  request_prefers_direct: bool,
) -> Result<H1Lease, AcquireError> {
  let pool = core.upstream_pool().clone();
  if rule.upstream_pool != UpstreamPoolToggle::On {
    let (conn, _owner) = open_h1_conn(
      core,
      key,
      rule,
      host,
      request_id,
      trace_id,
      request_prefers_direct,
    )
    .await?;
    return Ok(H1Lease::unpooled(pool, conn));
  }
  let sig = pool_sig(rule, key, host);
  let deadline = tokio::time::Instant::now() + pool.drain_timeout();
  loop {
    // Range/Upgrade 等自动直连请求不复用既有可能来自 mux 的上游连接。
    if allow_reuse && !request_prefers_direct {
      while let Some((bk, slot)) = pool.take_h1_idle_candidate(key, &sig) {
        if !core
          .pool_owner_available(key, &bk.owner, crate::state::now_unix())
          .await
        {
          pool.cancel_h1_candidate(&bk);
          drop(slot);
          continue;
        }
        let guard = slot.conn.clone().lock_owned().await;
        if slot.drained.load(Ordering::Relaxed) || guard.is_none() {
          drop(guard);
          pool.cancel_h1_candidate(&bk);
          drop(slot);
          continue;
        }
        pool.record_reuse(key, true);
        return Ok(H1Lease::pooled(pool, bk, slot, guard, true));
      }
    }
    if pool.reserve_opening(key) {
      match open_h1_conn(
        core,
        key,
        rule,
        host,
        request_id,
        trace_id,
        request_prefers_direct,
      )
      .await
      {
        Ok((conn, owner)) => {
          let bk = BucketKey {
            tunnel: key.clone(),
            owner,
            sig: sig.clone(),
          };
          let slot = Arc::new(H1Slot::new(conn));
          let guard = slot.conn.clone().lock_owned().await;
          pool.install_h1_active(&bk, slot.clone());
          pool.record_reuse(key, false);
          return Ok(H1Lease::pooled(pool, bk, slot, guard, false));
        }
        Err(e) => {
          pool.cancel_opening(key);
          return Err(e);
        }
      }
    }
    if tokio::time::Instant::now() >= deadline {
      let (conn, _owner) = open_h1_conn(
        core,
        key,
        rule,
        host,
        request_id,
        trace_id,
        request_prefers_direct,
      )
      .await?;
      pool.record_reuse(key, false);
      return Ok(H1Lease::unpooled(pool, conn));
    }
    let notified = pool.notify.notified();
    tokio::select! {
      _ = notified => {}
      _ = tokio::time::sleep(WAIT_POLL) => {}
    }
  }
}

async fn create_h2_slot(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  request_prefers_direct: bool,
) -> Result<(Arc<H2Slot>, String), AcquireError> {
  let cfg = core.upstream_pool().config().clone();
  let (conn, owner) = open_h1_conn(
    core,
    key,
    rule,
    host,
    request_id,
    trace_id,
    request_prefers_direct,
  )
  .await?;
  let cleanup = conn.cleanup_arc();
  let handshake_timeout = core.upstream_handshake_timeout();
  let (send, h2conn) =
    match tokio::time::timeout(handshake_timeout, h2::client::handshake(conn)).await {
      Ok(Ok(v)) => v,
      Ok(Err(e)) => {
        cleanup.mark_failed();
        return Err(AcquireError::Upstream(UpstreamError::Other(format!(
          "upstream h2 handshake failed: {e}"
        ))));
      }
      Err(_) => {
        cleanup.mark_failed();
        return Err(AcquireError::Upstream(UpstreamError::Other(
          "upstream h2 handshake timed out".into(),
        )));
      }
    };
  let upstream_max = h2conn.max_concurrent_send_streams().max(1);
  let max_streams = cfg.max_streams_per_conn.min(upstream_max).max(1);
  let cleanup_driver = cleanup.clone();
  let driver = tokio::spawn(async move {
    if let Err(e) = h2conn.await {
      tracing::debug!("pooled upstream h2 connection error: {e}");
      cleanup_driver.mark_failed();
    }
  });
  let now = Instant::now();
  let slot = Arc::new(H2Slot {
    send: Mutex::new(Some(send)),
    cleanup,
    active: AtomicUsize::new(0),
    max_streams,
    created_at: now,
    last_used: Mutex::new(now),
    draining: AtomicBool::new(false),
    driver: Mutex::new(Some(driver)),
  });
  Ok((slot, owner))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn acquire_h2_upstream(
  core: &ServerCore,
  key: &TunnelKey,
  rule: &TunnelAccessRule,
  host: Option<&str>,
  request_id: Option<&str>,
  trace_id: Option<&str>,
  allow_reuse: bool,
  request_prefers_direct: bool,
) -> Result<H2Lease, AcquireError> {
  let pool = core.upstream_pool().clone();
  if rule.upstream_pool != UpstreamPoolToggle::On {
    let (slot, _owner) = create_h2_slot(
      core,
      key,
      rule,
      host,
      request_id,
      trace_id,
      request_prefers_direct,
    )
    .await?;
    slot.active.store(1, Ordering::Release);
    return Ok(H2Lease::unpooled(pool, slot));
  }
  let sig = pool_sig(rule, key, host);
  let deadline = tokio::time::Instant::now() + pool.drain_timeout();
  loop {
    if allow_reuse && !request_prefers_direct {
      let candidates = pool.h2_reuse_candidates(key, &sig);
      for (bk, slot) in candidates {
        if !core
          .pool_owner_available(key, &bk.owner, crate::state::now_unix())
          .await
        {
          continue;
        }
        if !pool.try_reserve_h2(&bk, &slot) {
          continue;
        }
        if slot.send_handle().is_none() {
          pool.release_reserved_h2(&bk, &slot);
          continue;
        }
        pool.record_reuse(key, true);
        return Ok(H2Lease::pooled(pool, bk, slot, true));
      }
    }
    if pool.reserve_opening(key) {
      match create_h2_slot(
        core,
        key,
        rule,
        host,
        request_id,
        trace_id,
        request_prefers_direct,
      )
      .await
      {
        Ok((slot, owner)) => {
          let bk = BucketKey {
            tunnel: key.clone(),
            owner,
            sig: sig.clone(),
          };
          pool.install_h2_active(&bk, slot.clone());
          pool.record_reuse(key, false);
          return Ok(H2Lease::pooled(pool, bk, slot, false));
        }
        Err(e) => {
          pool.cancel_opening(key);
          return Err(e);
        }
      }
    }
    if tokio::time::Instant::now() >= deadline {
      let (slot, _owner) = create_h2_slot(
        core,
        key,
        rule,
        host,
        request_id,
        trace_id,
        request_prefers_direct,
      )
      .await?;
      slot.active.store(1, Ordering::Release);
      pool.record_reuse(key, false);
      return Ok(H2Lease::unpooled(pool, slot));
    }
    let notified = pool.notify.notified();
    tokio::select! {
      _ = notified => {}
      _ = tokio::time::sleep(WAIT_POLL) => {}
    }
  }
}

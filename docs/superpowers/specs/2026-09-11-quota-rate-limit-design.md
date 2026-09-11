# intrax P1 收尾：配额与限流 设计

- 状态：设计定稿，待评审后进入实施计划
- 日期：2026-09-11
- 关联：`docs/superpowers/specs/2026-09-11-traffic-accounting-ledger-design.md`（P1 计量）；本设计是“中继优化”路线图 P1 的收尾（补上 P1 中明确 deferred 的“执行”部分）。

## 1. 背景与目标

P1 已落地流量计量与持久化账本：服务端在 relay 点按 `egress`（服务端→访客，计费方向）/ `ingress` 统计 per-tunnel / per-client 字节，并可用 `Ledger::aggregate` 查询区间用量。但**只观测，不控制**。

本设计补上**配额（quota）与限流（rate limit）的执行**，形成“计量 → 配额 → 限流”闭环，用于**控制带宽成本**：
- 每隧道每日 **egress 字节配额**，用尽后拒绝新流（UTC 次日重置）。
- 每隧道 **egress 速率上限**（令牌桶），超限背压延迟（TCP 无损）。
- 未单独配置的隧道套用**全局默认**。

**非目标**：不限 ingress 速率；不做 per-client（无稳定身份）；不做告警通知（仅日志/指标）；不做滑动窗口；不做 per-flow 独立限速。

## 2. 术语与前提

- **隧道 id**：复用现有 `server.rs::metrics_id`，形如 `tcp:2222`、`udp:5353`、`http:a.example.com`、`https:a.example.com`。
- **egress**：服务端→访客（从隧道读到、写向访客 socket）——计费方向。
- **没有稳定客户端身份**：仅有共享 token 与共享客户端证书；会话 id 每次连接变化。故不按 client 限额。

## 3. 配置（`server.toml`）

新增 `[limits]` 段（`ServerToml` 使用 `deny_unknown_fields`，需显式加字段）：

```toml
[limits.default]
daily_egress_bytes = 0   # 字节；0 或省略 = 不限
egress_bps = 0           # 字节/秒；0 或省略 = 不限
burst_bytes = 0          # 令牌桶突发容量（字节）；0 = 取 egress_bps（1 秒量）

[limits.tunnels."tcp:2222"]
daily_egress_bytes = 1073741824   # 1 GiB/日
egress_bps = 10485760             # 10 MiB/s

[limits.tunnels."http:app.example.com"]
daily_egress_bytes = 5368709120
egress_bps = 0
```

解析优先级：`limits.tunnels[id]` 精确匹配 → `limits.default`。全部为 0 即该隧道不限。

## 4. 类型与状态模型

### 4.1 配置类型（`intrax-core::config`）

```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitSpec {
  pub daily_egress_bytes: u64,
  pub egress_bps: u64,
  pub burst_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LimitsConfig {
  pub default: LimitSpec,
  pub tunnels: BTreeMap<String, LimitSpec>,
}
```
`ServerConfig` 新增 `pub limits: LimitsConfig`（默认全 0 = 不限）。

### 4.2 限额器（`intrax-io::limiter`，新模块）

为降低热路径锁竞争，`Limiter` 只负责“按 id 解析规格并分发句柄”，实际状态在**每隧道独立**的句柄里：

```rust
pub enum Admission { Allow, DenyQuota }

pub struct Limiter {
  default: LimitSpec,
  tunnels: BTreeMap<String, LimitSpec>,
  handles: Mutex<HashMap<String, Arc<TunnelHandle>>>,
}

struct TunnelState {
  day: u64,           // unix 日 = now/86400
  used_egress: u64,
  tokens: f64,        // 当前令牌（字节）
  last_refill: tokio::time::Instant,
}

pub struct TunnelHandle {
  spec: LimitSpec,           // 已解析（含 burst 缺省取 egress_bps）
  state: Mutex<TunnelState>,
}

#[derive(Clone, Copy, Serialize)]
pub struct LimitStatus {
  pub daily_quota: u64,
  pub used_today: u64,
  pub remaining: u64,
  pub egress_bps: u64,
  pub limited: bool,   // 是否已超配额
}
```

`Limiter` 方法：
- `new(default: LimitSpec, tunnels: BTreeMap<String, LimitSpec>) -> Self`
- `handle(&self, id: &str) -> Arc<TunnelHandle>` —— 解析规格、按 id 缓存（`Mutex<HashMap>` 仅在首用/取句柄时加锁，转发热路径只持有句柄）。
- `seed_today(&self, id: &str, used_egress: u64, now: u64)` —— 用账本当日累计做种子。
- `check_admission(&self, id: &str, now: u64) -> Admission` —— 取句柄后判断是否已超当日配额。
- `status(&self, id: &str, now: u64) -> LimitStatus` / `all_status(&self, now: u64) -> Vec<(String, LimitStatus)>` —— 供 dashboard/指标。
- `render_prometheus(&self, now: u64) -> String` —— 输出配额 gauge 文本。

`TunnelHandle` 方法（均在自身 `Mutex` 内，含跨日重置）：
- `over_quota(&self, now: u64) -> bool`：若跨日先重置；返回 `quota>0 && used >= quota`。
- `record_egress(&self, n: u64, now: u64)`：跨日重置后 `used += n`。
- `acquire_delay(&self, n: u64) -> Duration`：令牌桶取 `n` 个令牌（字节），不足返回需等待的 `Duration`（调用方 sleep）；`egress_bps==0` 时返回 `Duration::ZERO`。突发上限 `burst = spec.burst_bytes.max(spec.egress_bps)`；按经过时间以 `egress_bps` 速率补充令牌。
- `status(&self, now: u64) -> LimitStatus`。

令牌桶算法（精确定义，`rate = egress_bps` 字节/秒、`burst` 见上）：
1. `refill(now)`：`tokens = min(burst, tokens + now.duration_since(last).as_secs_f64() * rate); last = now;`
2. `n > burst`（极小带宽下单个 16KB 缓冲超过桶容量）时以 `burst_eff = n` 放行本次，避免死锁；否则 `burst_eff = burst`。
3. `rate == 0` → 返回 `Duration::ZERO`（不限速，快速路径）。
4. `refill(now)` 后若 `tokens >= n`：`tokens -= n`，返回 `ZERO`。
5. 否则欠额 `deficit = n - tokens`；返回 `wait = deficit / rate`，并令 `tokens = 0`、`last = now + wait`（等待期不再被重复补充，避免双重计数）。

时间来源：配额跨日判断用**注入的 unix 秒**（便于测试跨日）；令牌桶用 `tokio::time::Instant`（测试可用 `start_paused`）。`egress_bps=0` 且 `daily_egress_bytes=0` 的隧道走快速路径：不做令牌运算，仅原子计数。

### 4.3 egress 装饰器（`intrax-io::limiter::LimitedRead`）

```rust
pub struct LimitedRead {
  inner: Box<dyn DataRead>,
  handle: Arc<TunnelHandle>,
  targets: Vec<Arc<AtomicU64>>, // 计数目标（tunnel + client）
}

#[async_trait]
impl DataRead for LimitedRead {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    let now = now_unix();
    if self.handle.over_quota(now) {
      return Err(IoError::Closed); // 越线：结束该流
    }
    let n = self.inner.read(buf).await?;
    if n == 0 { return Ok(0); }
    for t in &self.targets { t.fetch_add(n as u64, Ordering::Relaxed); }
    let wait = self.handle.acquire_delay(n as u64);
    if !wait.is_zero() { tokio::time::sleep(wait).await; }
    self.handle.record_egress(n as u64, now);
    Ok(n)
  }
}
```
- 合并原 `CountingRead` 的计数职责（egress 方向），避免重复包装；ingress 方向仍用 `CountingWrite`。
- 语义：先判越线（不再读更多），再读、计数、限速、记账。跨过配额时下一轮 `over_quota` 触发关流，最多多转发一个缓冲（≤16KB）。

## 5. 执行点（按隧道类型）

| 隧道类型 | 准入（新流） | 运行中 | 限速 |
|----------|--------------|--------|------|
| `tcp` | `handle_flow` 入口 `check_admission`；拒绝则直接返回（关闭访客 socket） | `LimitedRead` 越线关流 | `LimitedRead` 背压 |
| `http`/`https`（含终结） | `http.rs`/`https.rs` 路由在调用 `handle_flow` 前检查；拒绝回 **429 Too Many Requests** | 同上 | 同上 |
| `udp` | 无准入概念 | 每个数据报 egress 前检查，越线**丢弃** | `acquire_delay`，超限**丢弃**（UDP 天然不可靠） |

- `ServerCore` 新增 `limiter: Option<Arc<Limiter>>` 与 `Server::with_limiter(...)`；`handle_flow` 在 `begin_flow` 前做准入（也作为 HTTP 层的兜底）。
- UDP 路径：在 `spawn_udp_listener` / `udp_tunnel_server` 的 egress 方向接入 `TunnelHandle`（丢弃语义由 UDP 桥实现）。
- 隧道未配置限额（全 0）时 `Admission::Allow`、`acquire_delay=ZERO`、永不过线——行为与现状一致，零额外语义。

## 6. 种子（跨重启）

- `server/main.rs` 构建 `Limiter` 后：若启用了账本，取 `ledger.aggregate(day_start_utc(now), now)`，对每个隧道 `seed_today(id, acc.egress, now)`。
- 未启用账本：当日用量从 0 起（**重启会重置当日配额**），在文档中说明。

## 7. 观测

- **Dashboard**：`AppState` 增加 `limiter: Option<Arc<Limiter>>`，新增 `GET /api/v1/limits` 返回 `Vec<(id, LimitStatus)>`；tunnels 表新增列 `today egress / quota / remaining / limited`。`page.rs` 轮询该端点渲染。
- **Prometheus**：`/metrics` 在 `prometheus::render(&registry)` 之后追加 `limiter.render_prometheus(now)`，输出
  `intrax_tunnel_quota_used_bytes{id=...}`、`intrax_tunnel_quota_limit_bytes{id=...}`（gauge）。
- **日志**：准入拒绝与越线关流打 `tracing::warn!`（含 tunnel id 与用量）。

## 8. 代码落点与边界

| 位置 | 改动 |
|------|------|
| `crates/intrax-core/src/config.rs` | `LimitSpec`、`LimitsConfig`、`ServerConfig.limits` |
| `crates/intrax-control/src/config_file.rs` | `LimitsToml`/`LimitToml` 解析并映射到 `LimitsConfig` |
| `crates/intrax-io/src/limiter.rs`（新） | `Limiter`/`TunnelHandle`/`Admission`/`LimitStatus`/`LimitedRead` + `now_unix` |
| `crates/intrax-io/src/lib.rs` | `pub mod limiter;` |
| `crates/intrax-io/Cargo.toml` | 确认 tokio 含 `time`（令牌桶 sleep）；不足则加 |
| `crates/intrax-control/src/server.rs` | `with_limiter`；`handle_flow` 准入 + 用 `LimitedRead` 替换 egress 计数；UDP 接入 |
| `crates/intrax-control/src/http.rs`、`https.rs` | 路由层准入，拒绝回 429 |
| `crates/intrax-control/src/udp.rs` | egress 方向接入限额（丢弃语义） |
| `crates/intrax-dashboard/src/lib.rs` | limiter 状态、`/api/v1/limits`、`/metrics` 追加 gauge |
| `crates/intrax-dashboard/src/page.rs` | 用量/配额列 |
| `crates/intrax-dashboard/Cargo.toml` | 增加 `intrax-io` 依赖（使用 `Limiter`） |
| `server/main.rs` | 由 `config.limits` 构建 `Limiter`，账本播种，挂到 Server 与 Dashboard |
| `README.md` | 记录 `[limits]` 配置与语义 |

**边界不变**：`crates/intrax-io/src/transport.rs` trait 定义不改；限额以装饰器 + 准入方式叠加。

## 9. 测试与验收

**单元（`intrax-io`）**
- `TunnelHandle`：`over_quota`/`record_egress` 跨 UTC 日重置正确。
- 令牌桶：`egress_bps>0` 时 `acquire_delay` 随用量增长；`egress_bps=0` 恒为 0；突发上限生效。用 `#[tokio::test(start_paused = true)]` 免真实等待。
- `Limiter::check_admission`：未超 Allow、超限 DenyQuota；未配置隧道恒 Allow。
- 跨日：`seed_today` 后用不同 `now` 日触发重置。

**配置解析（`intrax-control`/`intrax-core`）**
- `[limits.default]` 与 `[limits.tunnels."id"]` 解析正确；精确覆盖优先；缺省全 0。

**集成（`intrax-control/tests`）**
- 极小 `daily_egress_bytes`：第一个流可通；用尽后第二个 TCP 流被拒（连接关闭）。
- `http` 隧道超限：返回 429。
- 长流中途越线：流被关闭（读到 EOF/错误）。
- `egress_bps` 很小：测得吞吐被显著压低。
- 账本种子：预置账本后重启，当日已用量被继承（新流按剩余额度放行）。

**验收**
- 配置 `[limits]` 后，超配额隧道拒绝新流/HTTP 429，UTC 次日恢复。
- 限速生效且 TCP 不丢数据。
- dashboard 显示每隧道 `today egress / quota / remaining / limited`。
- `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 全绿。

## 10. 风险

1. **热路径开销**：每 16KB 读一次锁 + 令牌计算。缓解：状态在**每隧道独立 `Mutex`**、句柄在流建立时缓存；`egress_bps=0` 且无配额时走快速路径（只做原子计数）。
2. **配额边界精度**：先判后读，最多多转发一个缓冲（≤16KB）。可接受并文档说明。
3. **UDP 语义**：超限即丢包，非关流；调用方需理解。
4. **重启重置**：未启用账本时当日用量归零；启用账本则可跨重启延续（推荐启用）。
5. **时钟**：跨日以 UTC 为准；令牌桶用单调 `Instant`，不受系统时钟回拨影响。

## 11. 后续

- P2 性能（kTLS + io_uring，Linux）、P3 延迟、P4 规模。
- 若未来补齐稳定客户端身份，可将限额扩展到 per-client。

# intrax P1：流量计量与持久化账本 设计

- 状态：设计定稿，待评审后进入实施计划
- 日期：2026-09-11
- 关联：`docs/superpowers/specs/2026-08-25-intrax-design.md`；本设计为“中继优化”路线图第 1 期（P1）。

## 1. 背景与问题

intrax 定位为“把内网服务暴露给外部访客”的反向隧道（ngrok/frp 类）。数据永远经服务端中继：`访客 → 服务端 → 客户端 → 本地服务`。经评估，本产品**不适合 P2P**（对端是任意公网访客，无法打洞），优化方向应集中在中继自身。

中继优化分 4 期：P1 带宽成本（先计量）、P2 CPU/吞吐（kTLS+io_uring）、P3 延迟、P4 规模。用户已确认 P1 **先计量、用真实数据决定**后续投入。

现状盘点（代码事实）：

- `intrax-metrics::MetricsRegistry` 已有 per-tunnel / per-client 的 `active_flows`、`total_flows`、`bytes_in`、`bytes_out`、`errors`，并已通过 `CountingRead`/`CountingWrite` 装饰器在服务端 relay 埋点。
- **缺陷 1：per-client 字节永远为 0。** `register_client` 建了计数器，但 `server.rs::handle_flow` 与 `spawn_udp_listener` 只把 **tunnel** 计数器传给装饰器；`clients` 表的 bytes 列是摆设。装饰器已支持多目标（`Vec<Arc<AtomicU64>>`），只是没接。
- **缺陷 2：方向命名反直觉。** `bytes_in` 实际含义是“从隧道读到、写向访客 socket”，即**服务端→访客的 egress（计费大头）**；`bytes_out` 才是访客→服务端的 ingress。
- **缺陷 3：只有累计值，无速率。** dashboard 的“cumulative traffic”是全局 1h 累计曲线，非吞吐。
- **缺陷 4：无持久化。** 计数器在内存，重启即清零，无法回答“本月哪条隧道最耗流量”。
- **缺陷 5：断连即清零。** `unregister_tunnel` 会删除累计计数，重连把该隧道的月度累计打回 0。

## 2. 目标 / 非目标

**目标**：让流量数据**准确、可归因、跨重启**，足以判断成本结构。

**非目标（本期待定）**：
- 配额 / 限流的**执行**（仅设计数据模型为其铺路）。
- 压缩。
- 多节点聚合。
- 计费、多租户鉴权。

## 3. 方向语义（统一为服务端视角）

| 规范名 | 含义 | 现状字段 | 成本相关性 |
|--------|------|----------|-----------|
| `egress` | 服务端 → 外部访客（从隧道读到、写向访客 socket） | `bytes_in` | **服务端计费 egress，大头** |
| `ingress` | 外部访客 → 服务端（从访客 socket 读到、写向隧道） | `bytes_out` | 通常免费/廉价 |

实现约定：
- 内部字段重命名为 `bytes_egress` / `bytes_ingress`；`TunnelSnap`/`ClientSnap`/`Snapshot` 序列化字段同步改为 `bytes_egress`/`bytes_ingress`、`total_bytes_egress`/`total_bytes_ingress`。
- Prometheus 新增 `direction="egress"|"ingress"`，**并保留** `direction="in"|"out"` 作为别名一个版本（`in`=egress、`out`=ingress），避免旧看板断裂。
- dashboard 表头与曲线用 `egress`/`ingress`。

## 4. 计量补齐

1. **per-client 计数**：`handle_flow` 与 `spawn_udp_listener` 通过 tunnel key 查出 owner（session id，已有 `registry.get(key).owner`），取该 client 的 `Counters`，把 **tunnel + client** 两组 `Arc<AtomicU64>` 一并传给 `CountingRead`/`CountingWrite`。
2. **客户端存活期归属**：client 计数在 `handle_control` 注册（已有 `register_client`），会话结束时保留累计（见第 5 节保留语义），供报表归因。
3. **全隧道类型覆盖**：TCP（`handle_flow`）、UDP（`spawn_udp_listener`）、HTTP/HTTPS 与 HTTPS 终结（均走 `handle_flow`）统一同一埋点；补测试确保四条路径都产生非零计数。
4. **断连不清零**：`unregister_tunnel` 不再删除累计字节/流/错误，仅停止其活跃计数（本期内保持条目存活；条目数量上界由配置的隧道数决定）。更新现有 `register_and_snapshot` 测试的期望。
5. **新增导出**：`intrax_client_bytes{direction=...}`、`intrax_client_total_flows`、`intrax_client_errors`。

## 5. 持久化账本

**选型：文件账本（append-only JSON Lines）**，零新增重依赖、易审计与导出。
备选 SQLite 查询更强，但引入 C 依赖；在“先计量”阶段不必要。

### 5.1 文件布局

- `{ledger_dir}/totals.json`：各 tunnel/client 累计（`egress`/`ingress`/`flows`/`errors`）与 `updated_at`；临时文件 + rename 原子写。
- `{ledger_dir}/YYYY-MM-DD.jsonl`：每次 flush 追加一行（UTC 分日）。

### 5.2 记录格式（JSONL 每行）

```json
{"ts":1757500000,"interval_secs":60,
 "tunnels":{"tcp:2222":{"egress":123456,"ingress":7890,"flows":3,"errors":0}},
 "clients":{"session-1":{"egress":120000,"ingress":7000,"flows":5,"errors":0}}}
```

字段为该 flush 周期内的**增量**（delta）。

### 5.3 totals.json 格式

```json
{"updated_at":1757500000,
 "tunnels":{"tcp:2222":{"egress":999999,"ingress":88888,"flows":42,"errors":1}},
 "clients":{"session-1":{ "...":"..." }}}
```

### 5.4 生命周期

- **启动恢复**：若 `totals.json` 存在，将其值恢复到 `MetricsRegistry` 对应 `Counters`（`active_flows=0`，其余累计），使 dashboard 展示延续、flush 增量从 0 起算。
- **flush 任务**：默认每 `ledger_flush_secs`（60）秒：对每个 id 计算 `当前累计 − 上次 flush 累计` 得 delta（对负值按“重置”处理，取 0），追加一行到当日文件并原子更新 `totals.json`。
- **任务归属**：`intrax-metrics::ledger::Ledger` 提供**同步** `flush(&MetricsRegistry)` / `load_totals()` / `aggregate(from,to)`；tokio 定时循环放在二进制层（`server/main.rs`），使 metrics crate 保持运行时无关。
- **崩溃语义**：最多丢失一个 flush 周期；append + 原子写保证文件不半写。
- **保留策略**：本期不自动删除历史文件，也不提供保留配置；如需清理由运维手动删除旧 `*.jsonl`。

## 6. 速率

- 速率在 `intrax-dashboard` 计算（其已有 5s 采样器，且 metrics crate 无 tokio time 依赖，边界更干净）。
- dashboard 维护上一采样的 per-id 累计，算 `egress/ingress bytes/s`，在 `/api/v1/snapshot` 的扩展载荷与 WS 推送中返回，并在表格新增速率列。
- Prometheus 侧无需改动：`rate(intrax_tunnel_bytes[...])` 即可。

## 7. 报表导出

- **区间语义**：半开区间 `[from, to)`，`from`/`to` 为 unix 秒。HTTP 缺省 `to=now`、`from=当日 UTC 零点`；CLI 的 `from`/`to` 可用 unix 秒或 `YYYY-MM-DD`（按 UTC 日界线解析），二者都省略时默认“当日起始至今”。
- **HTTP**：`GET /api/v1/ledger/report?from=<unix>&to=<unix>`，聚合区间内 JSONL 的 per-tunnel / per-client 增量总和，返回 JSON（含 `egress`/`ingress`/`flows`/`errors` 与总计）。未挂载账本时返回 501。
- **CLI**：`intrax-server report <ledger_dir> [from] [to]`，打印对齐表格。
- 用途：回答“今天/本月哪条隧道或哪个客户端最耗 egress”。

## 8. 代码落点与边界

| 位置 | 改动 |
|------|------|
| `crates/intrax-metrics/src/registry.rs` | 字段重命名 `bytes_egress`/`bytes_ingress`；`Snapshot` 同步；新增 `restore(totals)`；保留累计语义 |
| `crates/intrax-metrics/src/prometheus.rs` | 新增 `egress/ingress` 与 `intrax_client_bytes` 等，旧 `in/out` 别名保留 |
| `crates/intrax-metrics/src/ledger.rs`（新） | `Ledger`：load/flush/aggregate/report；serde + std::fs，运行时无关 |
| `crates/intrax-control/src/server.rs` | `handle_flow`/`spawn_udp_listener` 接入 client 计数；`unregister_tunnel` 保留累计 |
| `crates/intrax-dashboard/src/lib.rs`、`page.rs` | 速率计算与列；report 端点 |
| `server/main.rs` | 建目录、恢复 totals、启动 flush 定时任务、`report` 子命令 |
| `crates/intrax-core/src/config.rs`、`crates/intrax-control/src/config_file.rs` | `ServerConfig`/`ServerToml` 新增 ledger 配置 |
| `crates/intrax-io/src/transport.rs` | **不动**（trait 边界保持） |

## 9. 配置变更（`server.toml`，`deny_unknown_fields`）

```toml
# 账本目录；缺省则不启用持久化（仅进程内计量）
ledger_dir = "/var/lib/intrax/ledger"
# flush 周期（秒），默认 60
ledger_flush_secs = 60
```

- `ServerConfig` 新增 `ledger_dir: Option<String>`、`ledger_flush_secs: u64`（默认 60）。
- 未配置 `ledger_dir` 时功能降级为 A 路线（进程内计量），不影响现有行为。

## 10. 测试与验收

**单元**
- ledger：给定合成增量，flush 后当日 JSONL 内容正确；跨小时/跨日边界追加到正确文件。
- ledger：`totals.json` 落盘后 `load_totals` 还原一致；`aggregate(from,to)` 半开区间 `[from, to)` 边界正确（`ts==from` 计入、`ts==to` 不计入）。
- ledger：delta 出现负值（重置）时按 0 处理。
- registry：`restore` 后累计延续、`active_flows=0`。
- metrics 装饰器：多目标（tunnel+client）同时累加。

**集成**
- 起真实服务端 + 客户端跑 TCP 与 UDP 隧道流量，断言：per-tunnel 与 **per-client** 计数均非零；账本目录生成当日 JSONL。
- 重启服务端（复用同一 `ledger_dir`），断言累计不丢、继续累加。
- `report` 端点与 CLI 对同一区间结果一致。

**验收标准**
- dashboard 能看到每隧道/每客户端的 `egress` 速率。
- 一条命令导出区间报表，能回答“本周期哪条隧道最耗流量”。
- 现有全部测试与 `clippy -D warnings` 通过。

## 11. 风险

1. **写盘频率**：60s + 原子写，崩溃最多丢一个周期；可接受。
2. **计数器不清零的语义变更**：dashboard 将长期保留历史隧道条目；在文档说明，必要时后续加 `active` 标记。
3. **JSONL 体积**：每次 flush 一行（含所有 id），千级隧道下每天约 1440 行；仅在配置了 `ledger_dir` 时产生，可控。
4. **时区**：账本按 UTC 分日，report 以传入的 unix 时间戳为准。

## 12. 后续（路线图索引）

- **P2** CPU/吞吐：落地 `docs/linux-zero-copy-design.md` 的 kTLS Phase B + io_uring（Linux）。
- **P3** 延迟：QUIC 优先 / 0-RTT、TCP 调优。
- **P4** 规模：多边缘节点 / 就近接入 / per-tunnel 连接池。
- 基于本账本数据模型，后续可实现 per-tunnel 配额与令牌桶限流（执行）。

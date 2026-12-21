# 服务端与 Connector 性能配置审计

2026-12-22 检查生产 `intrax-server` 与 Kubernetes `k8s-connector` 的性能相关配置、内核能力、
实际流模式和资源使用。目标是确认哪些功能应启用、哪些在当前拓扑下不会带来收益。

## 当前生效配置

| 项目 | 服务端 | Connector | 结论 |
|---|---|---|---|
| 控制传输 | TCP | TCP | 保持。TCP 可与 data mux 组合，QUIC 不使用 mux |
| `data_mux` | `auto` | `auto` | 已启用，实测请求延迟约减半 |
| `data_mux_connections` | `4` | `4` | 当前 18 条隧道足够，无需增加 |
| `data_mux_streams` | `512` | `512` | 当前累计流数远低于容量，无需增加 |
| Intrax 协议 / mTLS | 1.4 / registry | 1.4 / 客户端 mTLS | 证书自动续期已启用 |
| Linux kTLS / splice 探针 | 通过 | 通过 | 当前 mux 路径不使用，保持 `off` |
| HTTP/2 | 默认 enabled | 不适用 | nginx 已对公网启用 HTTP/2 |
| HTTP/3 | 关闭 | 不适用 | 公网 TLS 由 nginx 终结，无需启用 |
| h2c | 关闭 | 不适用 | nginx 到 Intrax 为 HTTP/1.1，当前无收益 |
| upstream pool | 关闭 | 不适用 | v0.18 服务目录托管服务的访问规则固定为 off |
| telemetry / inspector / alerts | 关闭 | 关闭 | 不启用可避免额外采集与导出开销 |
| LB / failover | 单 Connector | 单服务端 | 当前无多成员或多服务端可调度 |

## Linux kTLS 与 splice 判定

两端探针结果一致：

```text
basic_ktls=true
online_rekey=true
splice=true
enabled_ktls=false
enabled_splice=false
disable_reason = disabled by config (linux.ktls=off)
```

虽然内核和平台支持 kTLS 与 splice，但开启 `data_mux` 后，`TcpDataShared::open` 会优先在
mux 连接池上打开逻辑流，只有 mux 流打开失败时才回退到逐流 TLS、kTLS 与 splice。v0.18.0
的 mux 数据连接使用用户态 TLS，因此当前正常路径不会使用 kTLS/splice。

如果在 mux 正常时把 `[linux]` 设为 `auto`，CPU 开销不会降低，还会让 mux 流被计入
`ktls_unavailable` 回退统计。当前应保持默认 `off`。若将来关闭 mux，或作为 mux 回退能力，
再在真实 Linux 环境做吞吐/CPU 基准后启用。

## 其他功能判定

- HTTP/2：服务端默认 `enabled=true`，公网浏览器到 nginx 已启用 HTTP/2。h2c 与 HTTP/3
  当前不经过公网入口，启用没有端到端收益。
- upstream pool：服务目录 `ManagedService::access_rule` 将 `upstream_pool` 固定为 `off`，
  不能在当前 v0.18 中为 API、Trove、S3 等托管服务启用。只有少量静态 HTTP 管理面板可能
  受益，优先级低，不修改。
- telemetry、inspector、alerts：关闭时不会产生采集和导出负担，当前延迟优化无需开启。
- `data_mux_connections` 从 4 提升到 8 只在高并发多流时可能减少连接级队头阻塞。当前
  18 条隧道、低并发、4 条连接已有充足余量，暂不修改。
- nginx `worker_processes auto`，支持 HTTP/2、HTTP/3 和 stream，当前负载很低。

## 资源余量

- 云主机 load average `0.28 / 0.15 / 0.10`，可用内存约 `2.8GiB`。
- `intrax-server` 常驻内存约 `23MiB`，CPU 约 `0.1%`。
- Connector Pod 实测约 `1m CPU`、内存远低于 `128MiB` 限制，节点有 16 个 CPU 线程。
- 当前 mux 状态为启用、4 条连接、回退 `0`，18 条隧道全部在线，错误 `0`。

## 结论

当前最佳配置组合已生效：TCP + mTLS + `data_mux=auto`（4 连接、512 流）。它带来了实测约
50% 的请求 TTFB 降低，且所有隧道、HTTP 和 Kubernetes API 访问正常。

本轮不再启用其他功能。后续只有出现高并发吞吐目标、mux 回退，或 v0.18 以后支持托管服务
upstream pool 时，才需要重新评估对应性能开关。

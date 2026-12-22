# 云主机与 K8s 集群隧道延迟基线

2026-12-22 对生产链路做只读延迟采样。拓扑为：当前公网测试端 → 云主机 nginx TLS →
Intrax `intrax-server` → mTLS 隧道 → Kubernetes `k8s-connector`（节点 `k8s-w6`）→
ingress-nginx / 集群 Service → 上游。

测试使用 Intrax 0.18.0，每个场景连续 30 次独立连接。记录 curl 的
`time_connect`、`time_appconnect`、`time_pretransfer`、`time_starttransfer` 与
`time_total`。请求 TTFB 定义为 `time_starttransfer - time_pretransfer`，即排除客户端到
云主机的 TCP/TLS 建连后，从发送 HTTP 请求到收到首字节的时间。所有测试均为 GET
只读请求，未写入业务数据。

## 基础网络 RTT

Connector 控制通道应用层心跳 RTT 连续采样稳定在 `11-12ms`。云主机出方向 ICMP 不可达，
没有可用的 ping 丢包统计。该 RTT 是云主机到集群侧公网接入的一段往返基线，不含
nginx、Intrax 请求流和数据流建连开销。

## K8s 集群内部基线

在 `k8s-w6` 上临时启动探针 Pod，与 Connector 同节点，测量到集群内部 Service 的延迟。
测试 Pod 已清理。

| 内部路径 | 总耗时中位 / P95 | 请求 TTFB 中位 / P95 |
|---|---:|---:|
| Pod → ICU API ClusterIP `/health` | `0.98ms / 17.18ms` | `0.09ms / 0.13ms` |
| Pod → ingress-nginx → ICU API `/health` | `1.29ms / 16.29ms` | `0.29ms / 0.83ms` |
| Pod → LiveKit Service `/` | `1.01ms / 16.45ms` | `0.13ms / 0.19ms` |
| Pod → Kubernetes API `/version` | `4.37ms / 28.36ms` | `3.37ms / 3.84ms` |

内部 HTTP 请求 TTFB 中位数均在亚毫秒级。部分场景的 P95 总耗时受首次 DNS/连接建立
等长尾影响，不是稳定处理延迟。

## 云主机本机经隧道

从云主机回环通过公网域名和 nginx TLS 进入 Intrax，再经隧道到 K8s，用于排除测试端到
云主机的公网 RTT。

| 路径 | 请求 TTFB 中位 / P95 | 总耗时中位 / P95 |
|---|---:|---:|
| 云主机本机静态页，不经隧道 | `0.13ms / 0.17ms` | `12.64ms / 13.17ms` |
| 云主机 → 隧道 → ICU `/health` | `54.81ms / 68.64ms` | `67.39ms / 81.34ms` |
| 云主机 → 隧道 → ICU `/health/ready` | `57.31ms / 68.86ms` | `70.07ms / 81.42ms` |
| 云主机 → 隧道 → LiveKit `/` | `56.08ms / 69.82ms` | `68.77ms / 82.39ms` |

每项总耗时包含一次新的本地 TLS 握手，中位约 `12.3ms`，所以总耗时比请求 TTFB 高约
12ms。`/health/ready` 比无数据库检查的 `/health` 中位高约 `2.5ms`，数据库健康检查本身
影响很小。

## 公网端到端

从当前公网测试端直连云主机，包含测试端到云主机的网络 RTT。

| 路径 | 请求 TTFB 中位 / P95 | 总耗时中位 / P95 | 连接 / TLS 中位 |
|---|---:|---:|---:|
| 公网 → 静态首页，不经隧道 | `17.0ms / 22.4ms` | `66.8ms / 150.1ms` | `21.3ms / 26.4ms` |
| 公网 → 隧道 → ICU `/health` | `74.6ms / 144.6ms` | `131.6ms / 208.3ms` | `21.7ms / 27.2ms` |
| 公网 → 隧道 → LiveKit `/` | `72.5ms / 95.6ms` | `125.6ms / 220.2ms` | `21.3ms / 26.6ms` |
| 公网 → TCP 隧道 → K8s API `/version` | 请求 `30.0ms / 104.4ms` | `135.4ms / 240.7ms` | 连接 `21.7ms`，隧道内 TLS `82.0ms` |

K8s API 是一次 TCP 透传连接，`time_appconnect` 包含在隧道内完成 K8s TLS 握手，
所以 TLS 中位约 `82ms`。浏览器或 kubectl 长连接复用时，不会每次支付完整 TLS 建连成本。

## data_mux A/B 实测

按基线建议，在生产同时启用服务端与 Connector 的：

```toml
data_mux = "auto"
data_mux_connections = 4
data_mux_streams = 512
```

服务端配置变更后重启 `intrax-server`，Connector 更新 Secret 后滚动重启。Connector 日志
确认 `TCP data mux enabled`。随后在同一时间窗口临时将 Connector 切回 `data_mux="off"`
测 30 次，再切回 `auto` 测 30 次；两轮请求均从云主机本机经相同 nginx 和隧道发起。

| 云主机本机请求 | mux off TTFB 中位 / P95 | mux on TTFB 中位 / P95 | 总耗时中位 off → on |
|---|---:|---:|---:|
| ICU API `/health` | `53.75ms / 76.73ms` | `27.86ms / 140.09ms` | `66.35ms → 40.49ms` |
| LiveKit `/` | `58.33ms / 79.45ms` | `28.11ms / 33.69ms` | `70.97ms → 40.77ms` |

- mux 开启后，API 与 LiveKit 的 TTFB 中位数分别下降约 `48%` 与 `52%`。
- API 的 mux-on P95 被单个长尾样本抬高；同配置另一轮干净采样的 API TTFB 为
  `26.20ms / 29.49ms`（中位 / P95），`/health/ready` 为 `26.64ms / 29.88ms`，
  LiveKit 为 `26.24ms / 29.61ms`。
- mux 开启后的公网稳定采样中，ICU API 总耗时中位由 `131.6ms` 降至 `93.9ms`，
  LiveKit 由 `125.6ms` 降至 `92.9ms`；K8s API TCP 短连接总耗时由 `135.4ms`
  降至 `101.2ms`，隧道内 TLS 握手中位由 `82.0ms` 降至 `48.2ms`。
- 本轮窗口内测试端公网抖动明显：心跳 RTT 在 `8-22ms` 间变化，临时 mux-off 时
  不经隧道的静态页也出现 `2/50` 超时。不能把这些公网超时归因于 mux。mux-on
  控制测试仍为 `30/30` 成功。
- 最终 Connector 为 `connected`、18 条隧道、13 条托管服务、0 错误、重连 0；
  mux 持久连接 4 条、回退 0、服务端 mux 鉴权失败 0。K8s API 经 mux 正常列出
  9 个节点，API、Trove、Portal、LiveKit 公网请求均为 200。

A/B 后曾临时保留 mux 开启，但后续大文件压力验证发现 RustFS S3 Range 请求触发
`data stream timeout`，公网返回 502，TTFB 约 10 秒。为恢复视频服务，已将服务端与
Connector 的 `data_mux` 全部回退到默认 `off`，并重启生效。详细证据见
`2026-12-22-rustfs-video-throughput-diagnosis.md`。配置备份在云主机
`/root/intrax-backup/pre-data-mux-20261222/` 和仓库外 `/tmp/intrax-mux-ab-20261222/`。

## 结论

- 控制通道基础 RTT 约 `12ms`，说明云主机与集群公网接入之间的基础网络质量良好。
- K8s 内部服务网络和进 ingress-nginx 的延迟为约 `1ms`，不是当前瓶颈。
- mux 关闭时，云主机经隧道访问一次新 HTTP 请求的 TTFB 中位数约 `55ms`；开启后
  同一受控测试降到约 `28ms`，收益约一半。
- 当前公网测试端到云主机的一次 TCP 建连中位约 `21ms`。排除测试端网络后，隧道请求
  在 mux-off 时多约 `54ms`，主要来自每个 flow 单独建立数据连接的多轮往返。开启 mux
  复用持久 mTLS 数据连接后，这部分开销显著降低。
- LiveKit 信令的 HTTP TTFB 同样随 mux 从约 `56ms` 降到约 `28ms`。RTC 媒体本来就使用
  持久 UDP 会话，不按 HTTP 请求建连；真实浏览器 RTP 媒体往返尚未在本报告中验证。
- mux 的小请求延迟收益已确认，但在当前实现下无法安全承载 RustFS 大文件并发流。生产
  最终状态为 mux 关闭，S3 Range 恢复 206，等待 mux 大响应背压/流打开超时问题修复后
  再重新评估。

## 后续建议

1. 当前保持 `data_mux="off"`。修复 mux 大响应背压导致新流超时后再做同样 A/B 和大文件回归。
2. 保留 HTTPS keep-alive 和 HTTP/2 以减少公网 TLS 建连次数。
3. 如对数据库或 K8s API 的短连接延迟有更高要求，再针对数据库做 mux 前后对比。
4. 如 LiveKit 有音视频质量目标，再使用真实浏览器完成 ICE/DTLS/RTP 端到端采样。

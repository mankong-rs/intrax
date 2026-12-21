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

## 结论

- 控制通道基础 RTT 约 `12ms`，说明云主机与集群公网接入之间的基础网络质量良好。
- K8s 内部服务网络和进 ingress-nginx 的延迟为约 `1ms`，不是当前瓶颈。
- 云主机经隧道访问一次新 HTTP 请求的 TTFB 中位数约 `55ms`，公网端到端约 `73-75ms`。
- 当前公网测试端到云主机的一次 TCP 建连中位约 `21ms`。排除测试端网络后，隧道请求
  相比内部基线多约 `54ms`，约为心跳 RTT 的 4-5 倍。
- Connector `data_mux.enabled=false`。当前每个 HTTP 请求或 TCP 隧道连接都会为内部 flow
  新建数据流连接，带来 OpenFlow、数据 TCP/TLS 建连和请求转发多轮往返。这是当前最明显的
  可优化项。
- LiveKit 信令走 HTTP 请求会承担上述约 `56ms` 的云主机侧 TTFB。RTC 媒体走持久 UDP
  会话，不按 HTTP 请求建连，基础往返预期接近 `12ms` 心跳 RTT；真实浏览器 RTP 媒体往返
  尚未在本次测量中验证。

## 后续优化建议

1. 优先评估服务端与 Connector 同时启用 `data_mux="auto"`。服务端修改需重启，客户端
   `data_mux*` 字段可随重连生效；启用后复测同一组样本，比较 TTFB、连接数与回退计数。
2. 保留 HTTPS keep-alive 和 HTTP/2 以减少公网 TLS 建连次数，但它不能消除 Intrax 内部
   per-flow 建连成本。
3. 如对数据库或 K8s API 的短连接延迟敏感，可测试 mux 前后的建连延迟差异。
4. 如 LiveKit 有音视频质量目标，再使用真实浏览器完成 ICE/DTLS/RTP 端到端采样。

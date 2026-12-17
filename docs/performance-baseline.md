# intrax 性能基线

- 日期：2026-08-25（2026-12-18 增补 Linux 实机复核）
- 环境：Apple M1 Pro / macOS（darwin）/ rustc 1.98.0 / debug 构建 criterion 基准（`cargo bench` 默认以 release 优化编译基准体）
- 说明：relay 基准为 **loopback + 无加密** 路径（duplex 数据流 ↔ 真实 TCP，16KB 分块），度量转发引擎本身；生产路径叠加 TLS/QUIC 加密后吞吐会下降。

## 结果

| 基准 | 数值 |
|------|------|
| `frame_encode_hello` | ~373 ns |
| `frame_decode_hello` | ~255 ns |
| `frame_round_trip_ping` | ~151 ns |
| `udp_encode_frame_1k` | ~46 ns |
| `registry_register_100` | ~15.3 µs（≈153 ns/条） |
| `registry_get_hit` | ~28 ns |
| `relay/echo_1mib_loopback` | ~678 µs → **≈1.44 GiB/s** |

## Linux 实机复核（2026-12-18）

- 环境：PVE LXC（Debian 13）/ kernel `7.0.14-30-pve` / AMD Ryzen 7 255 / 4 vCPU / rustc 1.100.0
- 完整报告：[docs/experiments/2026-12-18-linux-validation.md](experiments/2026-12-18-linux-validation.md)

| 场景 | 结果 |
|------|------|
| `relay/echo_1mib_loopback`（release，已对齐生产 `TCP_NODELAY`） | 585 µs / 1 MiB → **≈1.67 GiB/s** |
| 真实 TCP/TLS 隧道下载 10 MiB（用户态 rustls relay） | 7.7–10.3 ms → **0.97–1.30 GiB/s** |
| kTLS Phase A 探针（`TCP_ULP=tls`，已连接 socket） | `Ok(true)`（能力激活可用；Phase B 未实现） |
| io_uring splice（256 KiB TCP→TCP） | 数据一致、字节计数正确（模块级验证；尚未接入 relay 主路径） |

> 基准踩坑记录：Linux 上若基准 socket 未设置 `TCP_NODELAY`，Nagle/delayed-ACK 会把 `relay/echo_1mib_loopback` 拖到约 27 ms（≈36 MiB/s）；基准现与生产一致调用 `tune_socket`，结果为 585 µs。

## 解读

- 协议编解码为百 ns 级，控制面消息编解码不构成瓶颈。
- 注册表操作 O(log n) 级（BTreeMap），万级隧道注册 <2ms。
- 转发引擎当前 **~1.4–1.6 GiB/s**（单流、loopback、无加密）。已满足"单隧道 ≥1Gbps"目标的无加密口径；叠加用户态 rustls 后预计显著下降。
- 该数字是 Linux 零拷贝优化（kTLS + io_uring splice）的对照基线：优化目标是**加密前提下逼近此数值**。

## 复现

```bash
cargo bench
```

## 已落地调优

- TCP_NODELAY：控制连接、数据连接（拨号与接受两侧）、HTTP/HTTPS 外部监听器统一启用（低延迟优先）。

# Linux 实机验证报告（v0.2.0）

- 日期：2026-12-18
- 测试机：PVE LXC 容器（Debian GNU/Linux 13 trixie），IPv4 `192.168.1.109`
- 内核：`7.0.14-30-pve` x86_64（宿主机 AMD Ryzen 7 255）
- 资源：4 vCPU、4 GiB 内存、cgroup 无 CPU 配额限制
- 工具链：Rust/Cargo `1.100.0`、Node（Vite+ 环境）

## 1. 结果摘要

| 验证项 | 结果 | 说明 |
|--------|------|------|
| Linux release 构建 | 通过 | `cargo build --release --locked --features intrax-io/io-uring -p intrax-server -p intrax-client` |
| 全工作区测试 | 通过 | `cargo test --workspace --locked` |
| Linux io-uring feature 测试 | 通过 | `cargo test -p intrax-io --features io-uring --locked`（27 个单元 + 集成测试） |
| kTLS Phase A（ULP 激活）探针 | 通过（`Ok(true)`） | 已连接 TCP socket 上 `setsockopt(TCP_ULP, "tls")` 成功；监听 socket 返回 `ENOTCONN` 属预期 |
| io_uring splice 模块验证 | 通过 | 256 KiB TCP→TCP 单向搬运（`try_io_uring_splice`）数据逐字节一致，返回字节数正确 |
| v0.2.0 二进制端到端（真实进程） | 通过 | 隧道转发、client_id、dashboard 鉴权、审计、指标、热重载/Token 轮换、断线账本落账均验证 |
| 真实隧道吞吐 | 通过 | 10 MiB HTTP 下载经 TCP/TLS 隧道：`968.9 / 1297.9 / 1080.4 MiB/s` |
| relay 基准（TCP_NODELAY 对齐生产） | 通过 | `585 µs` / 1 MiB，约 **1.67 GiB/s** |

## 2. 发现并修复的问题

1. **kTLS 单元测试在 Linux 上误用监听 socket**：`TCP_ULP` 只能在已连接 socket 上设置，监听 socket 返回 `ENOTCONN`。测试改为真实 TCP 连接后验证 `Ok(true)`，同时保留无 kTLS 模块时的 `Ok(false)` 回退断言。
2. **splice 单元测试未按平台/feature 分流**：启用 `io-uring` 的 Linux 上原测试仍断言返回 `Unsupported`，实际进入真实实现。已加 `cfg` 分流。
3. **io_uring splice 实现修正**：原实现同轮并发提交“读入 pipe”和“从空 pipe 写出”，会重复计数/丢失尾部数据且对 `EAGAIN` 忙等。改为顺序循环（rfd→pipe→wfd）、只统计进入 pipe 的字节、`WouldBlock` 时 `poll` 等待可读/可写；`io_uring` 初始化被拒（ENOSYS/EPERM/EACCES/EINVAL）返回 `Unsupported` 供调用方回退。新增 256 KiB 真实 TCP 双向数据验证测试。
4. **relay 基准未设置 `TCP_NODELAY`**：Linux 上裸基准受 Nagle 影响测得约 27 ms/迭代（~36 MiB/s）；使基准与生产路径一致调用 `tune_socket`（`TCP_NODELAY`）后恢复为 `585 µs` / **1.67 GiB/s**（约 40× 提升，基准伪性能问题已修正）。

## 3. v0.2.0 真实进程端到端结果

在测试机用 release 二进制（启用 `intrax-io/io-uring` 构建）执行临时脚本：

- `intrax-server gencert` 生成证书/Token；
- 服务端配置启用 `dashboard_token`、`ledger_dir`、`audit_log`、`[limits.client_default]` 与 `[limits.clients."office-nas"]`；
- 客户端配置 `client_id = "office-nas"` 与本地 HTTP 隧道。

观测结果：

- 经隧道 `curl http://127.0.0.1:12222/` 返回 `hello-intrax-v02`；
- `/api/v1/sessions`：无 token 返回 401；携带 Bearer 返回会话且 `client_id == "office-nas"`；
- `/api/v1/audit`：包含 `session.connect`、`tunnel.open`；
- `/metrics`：包含 `intrax_sessions_online`、`intrax_client_quota_used_bytes`、`intrax_handshake_failures_total`；
- 客户端面板 `/api/v1/status` 返回 `client_id: "office-nas"`；
- 修改 `dashboard_token` 后调用 `POST /api/v1/config/reload`：返回 `changed: ["dashboard_token"]`；旧 token 立即 401，新 token 200；产生 `config.reload` 审计；
- 终止客户端后 1.5s：账本目录生成 `YYYY-MM-DD.jsonl` 与 `totals.json`，`/api/v1/ledger/report` 同时包含 `tunnels: tcp:12222` 与 `clients: office-nas`；产生 `session.disconnect` 审计。

## 4. 吞吐数据

### 4.1 真实隧道（TCP/TLS，用户态 rustls，未启用 kTLS 密钥卸载）

本地 HTTP 服务提供 10 MiB 文件，通过 intrax TCP 隧道经 TLS 拉取（3 次）：

| 轮次 | 耗时 | 吞吐 |
|------|------|------|
| 1 | 10.3 ms | 968.9 MiB/s |
| 2 | 7.7 ms | 1297.9 MiB/s |
| 3 | 9.3 ms | 1080.4 MiB/s |

> 该路径为当前生产实际路径（用户态 TLS + relay），未使用 kTLS 密钥卸载与 io_uring splice。

### 4.2 relay 基准（`cargo bench -p intrax-io --bench relay`）

| 场景 | 时间 / 1 MiB echo | 吞吐 |
|------|------------------|------|
| Linux LXC（修正 `TCP_NODELAY` 后） | 585 µs | **1.67 GiB/s** |

## 5. 当前限制与后续项

- **kTLS Phase A 仅验证能力激活**：模块 `try_enable_ktls_ulp` 在内核加载 `tls` 模块时可返回 `Ok(true)`；`Phase B`（从 rustls 导出记录层密钥并安装 `TLS_TX/RX crypto_info`）尚未实现，当前 relay 路径**未调用** kTLS 模块，生产流量仍走用户态 rustls（见 `docs/linux-zero-copy-design.md`）。
- **io_uring splice 为模块级验证**：`try_io_uring_splice` 独立测试通过，但尚未接入 `forward` 异步 relay 主路径；接入属 Phase B/P2。
- **测试机为 LXC**：`modprobe tls` 在容器内不可用（`/lib/modules` 不完整），但宿主机已加载 `tls` 模块，`/proc/sys/kernel/io_uring_disabled=0`；真实裸机/VM 内核模块加载路径仍需在后续发布前复核。

## 6. 复现命令

```bash
# 测试机源码目录
cd /root/intrax-src

# 1) 构建 + 测试
cargo build --release --locked --features intrax-io/io-uring -p intrax-server -p intrax-client
cargo test --workspace --locked
cargo test -p intrax-io --features io-uring --locked -- --nocapture  # ktls_ulp_probe=Ok(true)

# 2) relay 基准（需先应用 TCP_NODELAY 基准修正）
cargo bench -p intrax-io --bench relay --locked
```

# intrax Linux 零拷贝数据面实施设计（kTLS + io_uring）

状态：**设计定稿，待 Linux 环境执行**（本仓当前开发/验证环境为 macOS，无法编译或测试 Linux 专属代码）。

关联：`docs/superpowers/specs/2026-08-25-intrax-design.md` 性能工程节；基线见 `docs/performance-baseline.md`。

## 1. 目标与现状差距

- **现状**：数据流经用户态 rustls 加解密，每字节两次穿越用户态（外部 socket → 用户态缓冲 → 加密 → 数据连接），实测无加密 relay ≈1.44 GiB/s（M1 Pro loopback）；叠加 TLS 后吞吐下降、CPU 占用升高。
- **目标**：数据在内核完成加解密与转发（kTLS + splice），用户态仅做控制；单加密隧道 ≥1 Gbps 且 CPU 占用显著低于用户态方案。
- **原则**：`intrax-io::transport` trait 边界不动；零拷贝作为 `TcpTransport` 的 Linux 快速路径实现，能力协商声明扩展 ID 后启用，失败自动回落现有用户态路径。

## 2. kTLS 机制（Phase A）

### 2.1 握手与密钥移交

1. 数据连接先在用户态用 rustls 完成 TLS 1.3 握手（沿用现路径，会话票据复用降低握手成本）。
2. rustls 开启 `secret_extraction` 特性后可取 `ExtractedSecrets`（client/server traffic secrets 等）。
3. **关键核实点（执行时第一步）**：rustls 导出的是 handshake/traffic **secret**，而内核 `tls12_crypto_info_aes_gcm_128/256` 需要的是按 RFC 8446 §7.3 由 secret 经 HKDF 展开的最终 write key/iv（以及显式 nonce 构成）。必须对照：
   - 内核 `net/tls/tls_main.c` / `include/uapi/linux/tls.h`
   - 现有 Rust 先例（如 ktls 相关 crate 的密钥派生实现）
   逐字段核实映射后再写代码——此步错误将导致静默数据损坏。
4. 安装顺序（硬约束）：
   - `setsockopt(IPPROTO_TCP, TCP_ULP, "tls")` —— 必须在该 socket **任何收发之前**；
   - TX 密钥：握手完成后即可 `setsockopt(SOL_TLS, TLS_TX, &crypto_info)`；
   - RX 密钥：仅在收到对端 Finished（握手完全结束）后安装，否则丢早期记录。
5. 移交成功后该 fd 上禁止再使用用户态读写语义的 rustls 连接对象（释放之）。

### 2.2 内核版本矩阵（须实测确认）

| 能力 | 大致引入版本 | 备注 |
|------|-------------|------|
| TLS 1.2 kTLS | 4.13+ | 成熟 |
| TLS 1.3 kTLS **TX**（内核加密发送） | ~5.x 中后期 | 需实测 |
| TLS 1.3 kTLS **RX**（内核解密接收） | 更晚（6.x） | 多数发行版可能未开 |
| `SO_TXTIME`/splice 与 kTLS 组合 | 视内核 | 逐项验证 |

执行时先跑探针程序输出 `/proc/config.gz`（CONFIG_TLS）与 setsockopt 结果矩阵，不满足则整体回落用户态路径。

### 2.3 密码套件约束

kTLS 仅支持有限套件（AES-128/256-GCM、CHACHA20-POLY1305）。服务端/客户端 TLS 配置需将 cipher 列表收敛到 kTLS 支持集，否则握手协商出不受支持套件时放弃 kTLS 回落。

## 3. io_uring 集成（Phase B）

- **运行模型**：tokio-uring 独立线程池（每核一个 URING 实例），与多线程 tokio 控制面通过 channel 交接（fd 所有权、流生命周期事件）；数据流按流 ID 哈希固定实例。
- **TCP 转发链**：两端均为 kTLS socket 时，
  `io_uring_prep_splice(fd_in→pipe, SPLICE_F_MOVE)` + `IOSQE_IO_LINK` + `io_uring_prep_splice(pipe→fd_out)`
  单次 submission 完成一跳双向中的一向；注册 fd（`io_uring_register_files`）消除每次查找。
- **UDP**：`multishot recv`（IORING_RECV_MULTISHOT）+ provided buffer ring，一次提交持续收包；发送用普通 send/sendmsg SQE。
- **回落**：任何 io_uring 初始化失败（旧内核/未授权）→ 整体回落 Phase A（tokio + kTLS）→ 再回落现行用户态路径。三级降级链写进 `Transport` 实现的初始化逻辑。

## 4. 集成点（代码落点）

| 落点 | 改动 |
|------|------|
| `crates/intrax-io/src/tcp/ktls.rs`（新，cfg(linux)） | 握手→导出→setsockopt 封装，返回 `KtlsStream`（裸 tokio TcpStream 包装，读写即明文语义） |
| `crates/intrax-io/src/tcp/mod.rs` | 数据通道建立后尝试 kTLS 升级；失败走原 rustls 流 |
| `crates/intrax-io/src/forward.rs` | `relay_halves` 增加 Linux 分支：两端 KtlsStream → io_uring splice 直通任务；否则现有 pump |
| 能力协商 | 扩展 ID（如 `EXT_KTLS=0x0100`）进 `Capabilities.extensions`，两端交集决定是否升级 |
| 基准 | `relay` 基准增加 ktls 模式参数；Linux 上对比三档（用户态/kTLS/kTLS+splice） |

## 5. 风险清单

1. 密钥字段映射错误 → 静默数据损坏（最高风险，§2.1.3 核实步骤不可跳过）。
2. 内核版本差异 → 功能不可用（有完整回落链兜底）。
3. rustls secret 导出 API 变动（实验特性）→ 锁定 rustls 小版本。
4. 双运行时（tokio + tokio-uring）调度复杂度 → io_uring 侧独立封装，不与 tokio 任务共享句柄。

## 6. 验收

- Linux 主机（内核 ≥ 探针通过的最低版本）运行既有测试全集 + 新增 kTLS 单元/集成测试。
- `cargo bench -p intrax-io --bench relay` 三档对比报告写入 `performance-baseline.md` 附录。
- 目标：加密单流 ≥1 Gbps；CPU（%sys+%usr）较用户态下降 ≥30%（loopback 场景）。
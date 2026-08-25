# intrax 性能基准与调优实施计划（计划 F）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 建立 criterion 性能基准体系（协议编解码 / relay 转发吞吐 / UDP 帧 / 注册表），落地跨平台可用的传输调优（TCP_NODELAY），记录实测基线，并为 Linux 零拷贝路径（kTLS + io_uring）产出可直接执行的实施设计文档。

**Architecture:** 基准覆盖三层——纯逻辑（帧编解码）、转发引擎（loopback 上真实 TCP + relay 泵）、编排数据结构（注册表/会话帧）。调优集中在 socket 层（NODELAY）。Linux 零拷贝以设计文档交付：kTLS 密钥移交机制、setsockopt 时序约束、io_uring splice 链设计、经能力协商接入的集成策略。

**范围决策（重要）**：本机为 macOS，`io_uring`/kTLS 为 Linux 专属且 `tokio-uring` 无法在 macOS 编译——在此环境实现只能获得语法级检查、无任何语义验证，违背可验证交付原则。故本计划交付：**全部可验证的基准与调优 + 零拷贝路径的完整实施设计**；kTLS/io_uring 的实际编码留待 Linux 环境（CI 或目标主机）按设计文档单独执行。

**Tech Stack:** criterion 0.5（features=["async_tokio"]）；复用现有 crate。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`（性能工程节；io_uring/kTLS 条目在本计划转为设计文档交付）

---

## 文件结构

```
crates/intrax-core/Cargo.toml          # 改：criterion + [[bench]]
crates/intrax-core/benches/codec.rs    # 新：帧编解码基准
crates/intrax-io/Cargo.toml            # 改：criterion + [[bench]]
crates/intrax-io/benches/relay.rs      # 新：relay 回显吞吐基准
crates/intrax-control/Cargo.toml       # 改：criterion + [[bench]]
crates/intrax-control/benches/data_plane.rs # 新：UDP 帧 + 注册表基准
crates/intrax-io/src/tcp/mod.rs        # 改：tune_socket(NODELAY) + 测试
crates/intrax-control/src/http.rs      # 改：accept 调优
crates/intrax-control/src/https.rs     # 改：accept 调优
server/main.rs                         # 改：控制连接也调优（可选）
docs/performance-baseline.md           # 新：实测基线
docs/linux-zero-copy-design.md         # 新：kTLS + io_uring 实施设计
```

---

## Task 0: criterion 接入（三 crate）

**Files:** 各 crate `Cargo.toml`

- [ ] **Step 1: dev-deps 与 bench 目标**

intrax-core / intrax-io / intrax-control 的 `[dev-dependencies]` 均加：

```toml
criterion = { version = "0.5", features = ["async_tokio"] }
```

并在各自 `[package]` 段后加对应 `[[bench]]`：

intrax-core：
```toml
[[bench]]
name = "codec"
harness = false
```

intrax-io：
```toml
[[bench]]
name = "relay"
harness = false
```

intrax-control：
```toml
[[bench]]
name = "data_plane"
harness = false
```

- [ ] **Step 2: 验证依赖解析**

Run: `cargo bench --no-run`
Expected: 编译通过（bench 文件尚未创建时该命令可能报缺文件——先创建 Task 1 的最小文件再统一验证）。

- [ ] **Step 3: 提交（与 Task 1-3 合并提交亦可）**

---

## Task 1: intrax-core 帧编解码基准

**Files:**
- Create: `crates/intrax-core/benches/codec.rs`

- [ ] **Step 1: 写基准**

```rust
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use intrax_core::capability::{Capabilities, Transport, TunnelType};
use intrax_core::msg::{Hello, Message, Ping};
use intrax_core::{Codec, ProtocolVersion};

fn hello_msg() -> Message {
  let mut caps = Capabilities::default();
  caps.transports.insert(Transport::Tcp);
  caps.tunnel_types.insert(TunnelType::Tcp);
  Message::Hello(Hello {
    version: ProtocolVersion::CURRENT,
    token: "bench-token".into(),
    capabilities: caps,
  })
}

fn bench_frame_encode_hello(c: &mut Criterion) {
  let msg = hello_msg();
  c.bench_function("frame_encode_hello", |b| {
    b.iter(|| Codec::encode(black_box(&msg)))
  });
}

fn bench_frame_decode_hello(c: &mut Criterion) {
  let bytes = Codec::encode(&hello_msg());
  c.bench_function("frame_decode_hello", |b| {
    b.iter(|| {
      let (env, _) = Codec::decode(black_box(&bytes)).unwrap();
      Message::from_envelope(env).unwrap()
    })
  });
}

fn bench_round_trip_ping(c: &mut Criterion) {
  let ping = Message::Ping(Ping { seq: 1 });
  c.bench_function("frame_round_trip_ping", |b| {
    b.iter(|| {
      let bytes = Codec::encode(black_box(&ping));
      let (env, _) = Codec::decode(&bytes).unwrap();
      Message::from_envelope(env).unwrap()
    })
  });
}

criterion_group!(benches, bench_frame_encode_hello, bench_frame_decode_hello, bench_round_trip_ping);
criterion_main!(benches);
```

- [ ] **Step 2: 运行**

Run: `cargo bench -p intrax-core --bench codec`
Expected: 3 个基准输出 ns/迭代数值，无失败。

---

## Task 2: intrax-io relay 吞吐基准

**Files:**
- Create: `crates/intrax-io/benches/relay.rs`

- [ ] **Step 1: 写基准**

```rust
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::time::Duration;

use async_trait::async_trait;
use intrax_io::error::IoError;
use intrax_io::forward::relay;
use intrax_io::transport::{DataRead, DataStream, DataWrite};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MIB: usize = 1024 * 1024;
const CHUNK: usize = 16 * 1024;

struct DuplexReadStream {
  r: tokio::io::ReadHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataRead for DuplexReadStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.r.read(buf).await?)
  }
}

struct DuplexWriteStream {
  w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataWrite for DuplexWriteStream {
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.w.write_all(buf).await?;
    self.w.flush().await?;
    Ok(())
  }
  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.w.shutdown().await?;
    Ok(())
  }
}

struct BenchDataStream {
  read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
  write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

#[async_trait]
impl DataStream for BenchDataStream {
  async fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
    Ok(self.read.read(buf).await?)
  }
  async fn write(&mut self, buf: &[u8]) -> Result<(), IoError> {
    self.write.write_all(buf).await?;
    self.write.flush().await?;
    Ok(())
  }
  async fn shutdown(&mut self) -> Result<(), IoError> {
    self.write.shutdown().await?;
    Ok(())
  }
  fn split(self: Box<Self>) -> (Box<dyn DataRead>, Box<dyn DataWrite>) {
    (
      Box::new(DuplexReadStream { r: self.read }),
      Box::new(DuplexWriteStream { w: self.write }),
    )
  }
}

fn bench_relay_echo_1mib(c: &mut Criterion) {
  let rt = tokio::runtime::Runtime::new().unwrap();
  let mut group = c.benchmark_group("relay");
  group.throughput(criterion::Throughput::Bytes(MIB as u64));
  group.sample_size(20);
  group.measurement_time(Duration::from_secs(15));
  group.bench_function("echo_1mib_loopback", |b| {
    b.to_async(&rt).iter(|| async {
      let (a, mut remote) = duplex(512 * 1024);
      let (ra, wa) = tokio::io::split(a);
      let ds = BenchDataStream { read: ra, write: wa };

      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let addr = listener.local_addr().unwrap();
      let mut external = TcpStream::connect(addr).await.unwrap();
      let (server_sock, _) = listener.accept().await.unwrap();

      tokio::spawn(relay(Box::new(ds), server_sock));

      // 远端回显
      tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
          let n = match remote.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
          };
          if remote.write_all(&buf[..n]).await.is_err() {
            break;
          }
        }
      });

      let chunk = vec![7u8; CHUNK];
      for _ in 0..(MIB / CHUNK) {
        external.write_all(&chunk).await.unwrap();
      }
      let mut total = 0usize;
      let mut rbuf = vec![0u8; CHUNK];
      while total < MIB {
        let n = external.read(&mut rbuf).await.unwrap();
        black_box(n);
        total += n;
      }
      total
    })
  });
  group.finish();
}

criterion_group!(benches, bench_relay_echo_1mib);
criterion_main!(benches);
```

- [ ] **Step 2: 运行**

Run: `cargo bench -p intrax-io --bench relay`
Expected: 输出 MiB/s 吞吐数值。

---

## Task 3: intrax-control 数据面基准

**Files:**
- Create: `crates/intrax-control/benches/data_plane.rs`

- [ ] **Step 1: 写基准**

```rust
use criterion::{black_box, criterion_group, criterion_main, Criterion};

use intrax_control::registry::TunnelRegistry;
use intrax_control::udp::encode_frame;
use intrax_core::{TunnelKey, TunnelSelector, TunnelSpec, TunnelType};

fn bench_udp_encode_frame_1k(c: &mut Criterion) {
  let payload = vec![0u8; 1024];
  c.bench_function("udp_encode_frame_1k", |b| {
    b.iter(|| encode_frame(black_box(7), black_box(&payload)))
  });
}

fn spec(port: u16) -> TunnelSpec {
  TunnelSpec {
    tunnel_type: TunnelType::Tcp,
    local_host: "127.0.0.1".into(),
    local_port: 80,
    public_port: Some(port),
    domain: None,
    tls_terminate: false,
    extra: vec![],
  }
}

fn bench_registry_register_100(c: &mut Criterion) {
  c.bench_function("registry_register_100", |b| {
    b.iter(|| {
      let mut r = TunnelRegistry::new();
      for i in 0..100u16 {
        r.register(&spec(20000 + i), "c").unwrap();
      }
    })
  });
}

fn bench_registry_lookup(c: &mut Criterion) {
  let mut r = TunnelRegistry::new();
  for i in 0..100u16 {
    r.register(&spec(20000 + i), "c").unwrap();
  }
  let key = TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(20050) };
  c.bench_function("registry_get_hit", |b| {
    b.iter(|| r.get(black_box(&key)).is_some())
  });
}

criterion_group!(benches, bench_udp_encode_frame_1k, bench_registry_register_100, bench_registry_get_hit);
criterion_main!(benches);
```

- [ ] **Step 2: 运行**

Run: `cargo bench -p intrax-control --bench data_plane`
Expected: 数值输出正常。

---

## Task 4: TCP_NODELAY 调优

**Files:**
- Modify: `crates/intrax-io/src/tcp/mod.rs`
- Modify: `crates/intrax-control/src/http.rs`
- Modify: `crates/intrax-control/src/https.rs`
- Test: `tcp/mod.rs` 内测试

- [ ] **Step 1: tcp/mod.rs 加 helper 并全调用点应用**

```rust
/// 数据面/控制面 socket 统一调优：小包低延迟优先（隧道场景默认收益）。
pub fn tune_socket(sock: &TcpStream) {
  let _ = sock.set_nodelay(true);
}
```

调用点（TLS 握手前对裸 TCP 流调用）：
1. `TcpDialer::connect_control`：`let tcp = ...; crate::tcp::tune_socket(&tcp);`
2. `TcpControlChannel::open_data`：同上
3. `TcpAcceptor::bind` accept 循环：accept 后立即 `tune_socket(&tcp);`
4. 测试：

```rust
#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn tune_socket_enables_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (_server, _) = listener.accept().await.unwrap();
    assert!(!client.nodelay().unwrap_or(false));
    tune_socket(&client);
    assert!(client.nodelay().unwrap());
  }
}
```

- [ ] **Step 2: http.rs / https.rs accept 循环**

两处 `listener.accept()` 成功分支加：

```rust
let _ = socket.set_nodelay(true);
```

- [ ] **Step 3: 运行测试 + 提交**

Run: `cargo test --workspace`
Expected: 全部 PASS。

```bash
git add crates
git commit -m "perf: 数据面/监听器统一启用 TCP_NODELAY"
```

---

## Task 5: 运行基准并记录基线

**Files:**
- Create: `docs/performance-baseline.md`

- [ ] **Step 1: 全量运行基准**

Run: `cargo bench`
Expected: 全部输出数值。

- [ ] **Step 2: 记录基线**

`docs/performance-baseline.md` 结构：

```markdown
# intrax 性能基线

日期 / 环境（CPU、内存、OS、Rust 版本、profile=dev debuginfo）

## 结果
| 基准 | 数值 |
|------|------|
（粘贴各 bench 输出的关键行）

## 解读
- relay 吞吐受 loopback + 用户态 TLS 影响……
## 复现
cargo bench
```

- [ ] **Step 3: 提交**

```bash
git add docs/performance-baseline.md
git commit -m "docs: 性能基线记录"
```

---

## Task 6: Linux 零拷贝路径实施设计

**Files:**
- Create: `docs/linux-zero-copy-design.md`

- [ ] **Step 1: 写设计文档（要点齐全、可在 Linux 主机直接照做）**

内容必须覆盖：
1. **目标与现状差距**：当前数据面为用户态 rustls（每字节两次穿越用户态）；目标内核态加密 + splice。
2. **kTLS 机制**：
   - rustls 完成 TLS 1.3 握手 → 开启 `secret_extraction` 特性取 `ExtractedSecrets`
   - 构造 `tls12_crypto_info_aes_gcm_128/256`（version=TLS_1_3_VERSION）：iv/key/salt/rec_seq 字段来源（traffic_secret 经 KDF 展开，注意 rustls 导出的是 secret 而非最终 key，需按 RFC 8446 §7.3 用 exporter/handshake 派生——**此步需对照内核 `net/tls/tls_main.c` 与 rustls ktls 先例逐字段核实**）
   - `setsockopt(TCP_ULP, "tls")` → `setsockopt(SOL_TLS, TLS_TX/TLS_RX, crypto_info)`
   - 时序约束：ULP 必须在任何收发前设置；RX 密钥仅在握手完成后安装
3. **io_uring 集成**：独立 URING 线程池（tokio-uring），注册 fd（`io_uring_register_files`），splice 链 `SPLICE(in→pipe) LINK SPLICE(pipe→out)`，multishot recv 用于 UDP；与 tokio 侧通过 channel 交接描述符与生命周期事件。
4. **集成点**：新增传输变体 `TcpKtlsTransport`（能力协商扩展 ID 声明）；`relay_halves` 增加 Linux 快速路径（检测两端均为 kTLS socket → splice 直通；否则回落现有泵）。
5. **风险清单**：内核版本矩阵（TLS1.3 TX/RX 支持度差异——须在目标内核实测）、cipher 白名单限制、rustls secret 导出稳定性、tokio-uring 与多线程 tokio 的混合运行时复杂度。
6. **验收基准**：同一基准（relay 吞吐）在 Linux 上对比用户态 vs kTLS+splice，目标单流 ≥1Gbps 且 CPU 占用显著下降。
7. **分阶段落地**：Phase A 仅 kTLS（保留 tokio 读写，内核加解密）；Phase B 引入 io_uring splice 替换 pump。

- [ ] **Step 2: 提交**

```bash
git add docs/linux-zero-copy-design.md
git commit -m "docs: Linux kTLS+io_uring 零拷贝路径实施设计"
```

---

## Task 7: 最终验证

- [ ] **Step 1**: `cargo test` 全绿
- [ ] **Step 2**: `cargo clippy --all-targets -- -D warnings` 无告警
- [ ] **Step 3**: `cargo fmt --check` 干净
- [ ] **Step 4**: 最终提交与日志记录

---

## Self-Review 记录

**1. Spec 覆盖度**：性能目标（1Gbps/毫秒建连/万并发）的可度量部分由基准体系承接；io_uring/kTLS 因平台不可验证转设计文档交付——已在计划头声明。TCP_NODELAY 属性能工程的合理补充。
**2. Placeholder 扫描**：无 TBD；Task 6 中"须核实"为对外部事实核实的明确指令而非占位。
**3. 类型一致性**：基准使用公开 API（Codec/encode_frame/TunnelRegistry/relay），签名与本仓一致；`throughput(Bytes)` 用法符合 criterion 0.5。
# intrax-core 协议层实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 `intrax-core` 库：版本化帧头、TLV 编解码、全部核心消息、版本/能力协商、隧道类型注册表、配置校验与错误枚举——纯逻辑、零 I/O 依赖，`cargo test` 全绿。

**Architecture:** 协议分三层：帧头（FrameHeader）承载长度/版本/消息类型/标志；消息体为 TLV 序列，TLV 的 unknown-tag 策略保证向后兼容加字段；消息类型注册表（`< 0x0100` 核心、`>= 0x0100` 扩展）配合版本/能力协商实现新老互操作。所有编解码手工实现、零依赖。

**Tech Stack:** Rust edition 2024，无运行时依赖；dev-dependency `proptest` 用于畸形输入模糊测试。工作区根已有 `rustfmt.toml`（tab_spaces = 2，edition 2024）。

**Spec:** `docs/superpowers/specs/2026-08-25-intrax-design.md`

---

## 文件结构

```
crates/intrax-core/
├── Cargo.toml        # 包定义 + proptest dev-dependency
└── src/
    ├── lib.rs        # 模块声明与再导出（随任务逐步添加）
    ├── error.rs      # IntraxError 枚举 + Display + code()
    ├── version.rs    # ProtocolVersion 帧/协商逻辑
    ├── wire.rs       # 定长读写帮助（put_* / Reader / vec_*）
    ├── tlv.rs        # TLV 编解码 + find_tlv（unknown-tag 策略）
    ├── frame.rs      # FrameHeader 编解码
    ├── capability.rs # Transport / TunnelType / Capabilities + negotiate()
    ├── tags.rs       # 消息类型与字段 tag 常量注册表
    ├── tunnel.rs     # TunnelKey / TunnelSelector / TunnelSpec + validate()
    ├── msg.rs        # ToTlvs/FromTlvs trait + Message 枚举 + 各消息结构体
    ├── codec.rs      # Codec（整帧编解码）+ FrameEnvelope + StreamDecoder
    └── config.rs     # ServerConfig / ClientConfig + validate()
tests/
└── fuzz.rs           # proptest 畸形输入不 panic 属性测试
```

依赖关系：`error ← version/wire/tlv/frame/capability/tunnel/msg/codec/config ← lib`。无循环依赖。

---

## Task 1: Workspace 脚手架与 crate 骨架

**Files:**
- Modify: `Cargo.toml:2`（workspace members）
- Create: `crates/intrax-core/Cargo.toml`
- Create: `crates/intrax-core/src/lib.rs`
- Test: 集成于 crate（`cargo build` + `cargo test` 通过即可）

- [ ] **Step 1: 创建 crate 目录与 Cargo.toml**

```toml
[package]
name = "intrax-core"
version = "0.1.0"
edition = "2024"

[dependencies]

[dev-dependencies]
proptest = "1"
```

写入 `crates/intrax-core/Cargo.toml`。

- [ ] **Step 2: 注册为 workspace 成员**

将根 `Cargo.toml` 改为：

```toml
[workspace]
members = ["crates/intrax-core"]
resolver = "2"

[workspace.dependencies]
```

- [ ] **Step 3: 创建空的 lib.rs**

写入 `crates/intrax-core/src/lib.rs`：

```rust
//! intrax-core：intrax 协议层（帧 / TLV / 消息 / 协商 / 配置），零 I/O 依赖。
```

- [ ] **Step 4: 验证构建**

Run: `cargo build && cargo test`
Expected: 编译通过，0 个测试，退出码 0。

- [ ] **Step 5: 提交**

```bash
git add Cargo.toml crates/intrax-core
git commit -m "chore: 初始化 intrax-core crate"
```

---

## Task 2: error.rs —— IntraxError

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod error;` + 再导出）
- Create: `crates/intrax-core/src/error.rs`
- Test: `crates/intrax-core/src/error.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试**

在 `crates/intrax-core/src/error.rs` 写入（此时类型不存在，先写 stub 使其可编译）：

```rust
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntraxError {
    AuthFailed,
    VersionMismatch { server_version: u8 },
    UnsupportedFramingVersion { version: u8 },
    UnsupportedMessage { mtype: u16 },
    UnsupportedField { tag: u16 },
    TunnelNotFound,
    PortConflict { port: u16 },
    DomainConflict { domain: String },
    StreamClosed { stream_id: u32 },
    MissingDomain,
    InvalidPort { port: u16 },
    InvalidData(String),
    Truncated,
}

impl IntraxError {
    pub fn code(&self) -> u16 {
        match self {
            IntraxError::AuthFailed => 1,
            IntraxError::VersionMismatch { .. } => 2,
            IntraxError::TunnelNotFound => 3,
            IntraxError::PortConflict { .. } => 4,
            IntraxError::DomainConflict { .. } => 5,
            IntraxError::UnsupportedMessage { .. } => 6,
            IntraxError::UnsupportedField { .. } => 7,
            _ => 100,
        }
    }
}

impl fmt::Display for IntraxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            IntraxError::AuthFailed => "authentication failed".to_string(),
            IntraxError::VersionMismatch { server_version } => format!("version mismatch, server={server_version}"),
            IntraxError::UnsupportedFramingVersion { version } => format!("unsupported framing version {version}"),
            IntraxError::UnsupportedMessage { mtype } => format!("unsupported message type {mtype:#06x}"),
            IntraxError::UnsupportedField { tag } => format!("unsupported critical field tag {tag}"),
            IntraxError::TunnelNotFound => "tunnel not found".to_string(),
            IntraxError::PortConflict { port } => format!("port {port} already in use"),
            IntraxError::DomainConflict { domain } => format!("domain {domain} already registered"),
            IntraxError::StreamClosed { stream_id } => format!("stream {stream_id} closed"),
            IntraxError::MissingDomain => "http/https tunnel requires a domain".to_string(),
            IntraxError::InvalidPort { port } => format!("invalid port {port}"),
            IntraxError::InvalidData(msg) => format!("invalid data: {msg}"),
            IntraxError::Truncated => "truncated input".to_string(),
        };
        write!(f, "{s}")
    }
}

impl std::error::Error for IntraxError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(IntraxError::AuthFailed.code(), 1);
        assert_eq!(IntraxError::TunnelNotFound.code(), 3);
        assert_eq!(IntraxError::UnsupportedField { tag: 1 }.code(), 7);
        assert_eq!(IntraxError::Truncated.code(), 100);
    }

    #[test]
    fn display_is_nonempty_and_impls_error() {
        let e = IntraxError::PortConflict { port: 8080 };
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }
}
```

- [ ] **Step 2: 运行测试确认失败（此时尚无测试用例真失败，确认编译过）**

Run: `cargo test -p intrax-core error::tests`
Expected: 2 个测试通过（当前 lib.rs 尚无 `pub mod error;` 会编译失败——先加 `pub mod error;` 与 `pub use error::IntraxError;` 到 lib.rs）。

- [ ] **Step 3: 修改 lib.rs 注册模块**

```rust
//! intrax-core：intrax 协议层（帧 / TLV / 消息 / 协商 / 配置），零 I/O 依赖。

pub mod error;

pub use error::IntraxError;
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p intrax-core error::tests`
Expected: 2 个测试 PASS。

- [ ] **Step 5: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: IntraxError 枚举与稳定错误码"
```

---

## Task 3: version.rs —— ProtocolVersion

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod version;` + 再导出）
- Create: `crates/intrax-core/src/version.rs`
- Test: `crates/intrax-core/src/version.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 最小实现**

写入 `crates/intrax-core/src/version.rs`（含实现与测试，测试先运行确认语义）：

```rust
pub const PROTO_MAJOR: u8 = 1;
pub const PROTO_MINOR: u8 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion {
    pub major: u8,
    pub minor: u8,
}

impl ProtocolVersion {
    pub const CURRENT: Self = Self { major: PROTO_MAJOR, minor: PROTO_MINOR };

    pub fn to_byte(self) -> u8 {
        (self.major << 4) | (self.minor & 0x0F)
    }

    pub fn from_byte(b: u8) -> Self {
        Self { major: b >> 4, minor: b & 0x0F }
    }

    pub fn negotiated(self, other: Self) -> Option<Self> {
        if self.major != other.major {
            return None;
        }
        Some(Self { major: self.major, minor: self.minor.min(other.minor) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_round_trip_all_nibbles() {
        for major in 0..=15 {
            for minor in 0..=15 {
                let v = ProtocolVersion { major, minor };
                assert_eq!(ProtocolVersion::from_byte(v.to_byte()), v);
            }
        }
    }

    #[test]
    fn negotiated_takes_min_minor() {
        let a = ProtocolVersion { major: 1, minor: 2 };
        let b = ProtocolVersion { major: 1, minor: 0 };
        assert_eq!(a.negotiated(b), Some(ProtocolVersion { major: 1, minor: 0 }));
        assert_eq!(b.negotiated(a), Some(ProtocolVersion { major: 1, minor: 0 }));
    }

    #[test]
    fn negotiated_major_mismatch_is_none() {
        let a = ProtocolVersion { major: 1, minor: 0 };
        let b = ProtocolVersion { major: 2, minor: 0 };
        assert_eq!(a.negotiated(b), None);
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod error;
pub mod version;

pub use error::IntraxError;
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core version::tests`
Expected: 3 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: ProtocolVersion 与协商语义"
```

---

## Task 4: wire.rs —— 定长读写帮助

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod wire;`）
- Create: `crates/intrax-core/src/wire.rs`
- Test: `crates/intrax-core/src/wire.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/wire.rs`：

```rust
use crate::error::IntraxError;

pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    put_u16(out, b.len() as u16);
    out.extend_from_slice(b);
}

pub fn vec_u8(v: u8) -> Vec<u8> {
    vec![v]
}

pub fn vec_u16(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_u32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_u64(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

pub fn vec_bool(b: bool) -> Vec<u8> {
    vec![b as u8]
}

pub fn vec_str(s: &str) -> Vec<u8> {
    let mut v = Vec::new();
    put_str(&mut v, s);
    v
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn read_u8(&mut self) -> Result<u8, IntraxError> {
        Ok(self.read_bytes(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, IntraxError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32, IntraxError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64, IntraxError> {
        let b = self.read_bytes(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    pub fn read_bool(&mut self) -> Result<bool, IntraxError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(IntraxError::InvalidData(format!("invalid bool {v}"))),
        }
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], IntraxError> {
        if self.remaining() < len {
            return Err(IntraxError::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    pub fn read_str(&mut self) -> Result<&'a str, IntraxError> {
        let len = self.read_u16()? as usize;
        let b = self.read_bytes(len)?;
        std::str::from_utf8(b).map_err(|e| IntraxError::InvalidData(format!("invalid utf8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_round_trip() {
        let mut v = Vec::new();
        put_u16(&mut v, 0x1234);
        put_u32(&mut v, 0xDEAD_BEEF);
        put_u64(&mut v, 0x0102_0304_0506_0708);
        put_str(&mut v, "hello");
        let mut r = Reader::new(&v);
        assert_eq!(r.read_u16().unwrap(), 0x1234);
        assert_eq!(r.read_u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.read_str().unwrap(), "hello");
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn reader_truncated_returns_error() {
        let mut r = Reader::new(&[0x12]);
        assert_eq!(r.read_u16(), Err(IntraxError::Truncated));
        assert_eq!(r.read_u64(), Err(IntraxError::Truncated));
    }

    #[test]
    fn read_bool_rejects_other_bytes() {
        let mut r = Reader::new(&[2]);
        assert!(r.read_bool().is_err());
    }

    #[test]
    fn vec_helpers_produce_expected_bytes() {
        assert_eq!(vec_u8(7), vec![7]);
        assert_eq!(vec_u16(0x1234), vec![0x12, 0x34]);
        assert_eq!(vec_bool(true), vec![1]);
        assert_eq!(vec_bool(false), vec![0]);
        assert_eq!(vec_str("hi"), vec![0, 2, b'h', b'i']);
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod error;
pub mod version;
pub mod wire;

pub use error::IntraxError;
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core wire::tests`
Expected: 4 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 定长读写 Reader 与 vec_* 编码帮助"
```

---

## Task 5: tlv.rs —— TLV 编解码与 find_tlv

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod tlv;` + 再导出）
- Create: `crates/intrax-core/src/tlv.rs`
- Test: `crates/intrax-core/src/tlv.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/tlv.rs`：

```rust
use crate::error::IntraxError;
use crate::wire::{put_u16, Reader};

pub const TLV_HEADER_LEN: usize = 5;
pub const CRITICAL_FLAG: u8 = 1 << 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u16,
    pub critical: bool,
    pub value: Vec<u8>,
}

impl Tlv {
    pub fn new(tag: u16, value: Vec<u8>) -> Self {
        Self { tag, critical: false, value }
    }

    pub fn critical(tag: u16, value: Vec<u8>) -> Self {
        Self { tag, critical: true, value }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        put_u16(out, self.tag);
        let mut flags = 0u8;
        if self.critical {
            flags |= CRITICAL_FLAG;
        }
        out.push(flags);
        put_u16(out, self.value.len() as u16);
        out.extend_from_slice(&self.value);
    }

    pub fn decode(r: &mut Reader) -> Result<Tlv, IntraxError> {
        let tag = r.read_u16()?;
        let flags = r.read_u8()?;
        let len = r.read_u16()? as usize;
        let value = r.read_bytes(len)?.to_vec();
        Ok(Tlv { tag, critical: flags & CRITICAL_FLAG != 0, value })
    }
}

pub fn encode_tlvs(tlvs: &[Tlv], out: &mut Vec<u8>) {
    for t in tlvs {
        t.encode(out);
    }
}

pub fn decode_tlvs(r: &mut Reader) -> Result<Vec<Tlv>, IntraxError> {
    let mut out = Vec::new();
    while r.remaining() > 0 {
        out.push(Tlv::decode(r)?);
    }
    Ok(out)
}

pub fn find_tlv(tlvs: &[Tlv], tag: u16) -> Result<Option<&Tlv>, IntraxError> {
    let mut found: Option<&Tlv> = None;
    for t in tlvs {
        if t.tag == tag {
            if found.is_some() {
                return Err(IntraxError::InvalidData(format!("duplicate tag {tag}")));
            }
            found = Some(t);
        } else if t.critical {
            return Err(IntraxError::UnsupportedField { tag: t.tag });
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_round_trip() {
        let t = Tlv::critical(0x0100, vec![1, 2, 3, 255]);
        let mut out = Vec::new();
        t.encode(&mut out);
        let mut r = Reader::new(&out);
        let d = Tlv::decode(&mut r).unwrap();
        assert_eq!(d, t);
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn tlv_truncated_header_or_body_is_error() {
        let mut r = Reader::new(&[0, 1, 0x80]);
        assert!(Tlv::decode(&mut r).is_err());
        let mut out = Vec::new();
        Tlv::new(1, vec![1, 2, 3]).encode(&mut out);
        let mut r2 = Reader::new(&out[..out.len() - 1]);
        assert!(Tlv::decode(&mut r2).is_err());
    }

    #[test]
    fn decode_tlvs_multiple_and_empty() {
        let tlvs = vec![Tlv::new(1, vec![1]), Tlv::new(2, vec![2, 2])];
        let mut out = Vec::new();
        encode_tlvs(&tlvs, &mut out);
        let mut r = Reader::new(&out);
        assert_eq!(decode_tlvs(&mut r).unwrap(), tlvs);

        let mut r2 = Reader::new(&[]);
        assert_eq!(decode_tlvs(&mut r2).unwrap(), vec![]);
    }

    #[test]
    fn find_tlv_skips_unknown_and_flags_critical() {
        let tlvs = vec![Tlv::new(1, vec![9]), Tlv::new(2, vec![7])];
        assert_eq!(find_tlv(&tlvs, 1).unwrap(), Some(&tlvs[0]));
        assert_eq!(find_tlv(&tlvs, 99).unwrap(), None);

        let crit = vec![Tlv::critical(99, vec![])];
        assert_eq!(find_tlv(&crit, 1), Err(IntraxError::UnsupportedField { tag: 99 }));
    }

    #[test]
    fn find_tlv_duplicate_tag_is_error() {
        let tlvs = vec![Tlv::new(1, vec![]), Tlv::new(1, vec![])];
        assert!(find_tlv(&tlvs, 1).is_err());
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod error;
pub mod tlv;
pub mod version;
pub mod wire;

pub use error::IntraxError;
pub use tlv::Tlv;
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core tlv::tests`
Expected: 5 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: TLV 编解码与 unknown-tag 策略 find_tlv"
```

---

## Task 6: frame.rs —— FrameHeader

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod frame;` + 再导出）
- Create: `crates/intrax-core/src/frame.rs`
- Test: `crates/intrax-core/src/frame.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/frame.rs`：

```rust
use crate::error::IntraxError;
use crate::wire::{put_u32, put_u16, Reader};

pub const FRAMING_VERSION: u8 = 1;
pub const FRAME_HEADER_LEN: usize = 8;

pub const FLAG_ACK_REQUIRED: u8 = 1 << 0;
pub const FLAG_ERROR: u8 = 1 << 1;
pub const FLAG_EXTENSION: u8 = 1 << 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub len: u32,
    pub version: u8,
    pub mtype: u16,
    pub flags: u8,
}

impl FrameHeader {
    pub fn new(mtype: u16, body_len: usize) -> Self {
        Self { len: body_len as u32, version: FRAMING_VERSION, mtype, flags: 0 }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        put_u32(out, self.len);
        out.push(self.version);
        put_u16(out, self.mtype);
        out.push(self.flags);
    }

    pub fn decode(buf: &[u8]) -> Result<FrameHeader, IntraxError> {
        if buf.len() < FRAME_HEADER_LEN {
            return Err(IntraxError::Truncated);
        }
        let mut r = Reader::new(buf);
        let len = r.read_u32()?;
        let version = r.read_u8()?;
        let mtype = r.read_u16()?;
        let flags = r.read_u8()?;
        if version != FRAMING_VERSION {
            return Err(IntraxError::UnsupportedFramingVersion { version });
        }
        Ok(FrameHeader { len, version, mtype, flags })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let h = FrameHeader { len: 100, version: FRAMING_VERSION, mtype: 0x0001, flags: FLAG_ACK_REQUIRED };
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(FrameHeader::decode(&out).unwrap(), h);
    }

    #[test]
    fn truncated_header_is_error() {
        assert_eq!(FrameHeader::decode(&[0; 7]), Err(IntraxError::Truncated));
    }

    #[test]
    fn wrong_framing_version_is_error() {
        let h = FrameHeader { len: 0, version: 0xFF, mtype: 1, flags: 0 };
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(FrameHeader::decode(&out), Err(IntraxError::UnsupportedFramingVersion { version: 0xFF }));
    }

    #[test]
    fn header_len_is_8() {
        assert_eq!(FRAME_HEADER_LEN, 8);
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod error;
pub mod frame;
pub mod tlv;
pub mod version;
pub mod wire;

pub use error::IntraxError;
pub use frame::FrameHeader;
pub use tlv::Tlv;
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core frame::tests`
Expected: 4 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 版本化帧头 FrameHeader"
```

---

## Task 7: capability.rs —— Transport / TunnelType / Capabilities + negotiate

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod capability;` + 再导出）
- Create: `crates/intrax-core/src/capability.rs`
- Test: `crates/intrax-core/src/capability.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/capability.rs`：

```rust
use std::collections::BTreeSet;

use crate::error::IntraxError;
use crate::tlv::{decode_tlvs, encode_tlvs, find_tlv, Tlv};
use crate::version::ProtocolVersion;
use crate::wire::{put_u16, Reader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TunnelType {
    Tcp = 1,
    Udp = 2,
    Http = 3,
    Https = 4,
    Ext(u16),
}

impl TunnelType {
    pub fn to_u16(self) -> u16 {
        match self {
            TunnelType::Tcp => 1,
            TunnelType::Udp => 2,
            TunnelType::Http => 3,
            TunnelType::Https => 4,
            TunnelType::Ext(v) => v,
        }
    }

    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => TunnelType::Tcp,
            2 => TunnelType::Udp,
            3 => TunnelType::Http,
            4 => TunnelType::Https,
            _ => TunnelType::Ext(v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    Tcp,
    Quic,
}

impl Transport {
    pub fn to_u8(self) -> u8 {
        match self {
            Transport::Tcp => 0,
            Transport::Quic => 1,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, IntraxError> {
        match v {
            0 => Ok(Transport::Tcp),
            1 => Ok(Transport::Quic),
            _ => Err(IntraxError::InvalidData(format!("unknown transport {v}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub transports: BTreeSet<Transport>,
    pub tunnel_types: BTreeSet<TunnelType>,
    pub extensions: BTreeSet<u16>,
}

impl Capabilities {
    pub fn intersect(&self, other: &Capabilities) -> Capabilities {
        Capabilities {
            transports: self.transports.intersection(&other.transports).copied().collect(),
            tunnel_types: self.tunnel_types.intersection(&other.tunnel_types).copied().collect(),
            extensions: self.extensions.intersection(&other.extensions).copied().collect(),
        }
    }

    pub fn supports_transport(&self, t: Transport) -> bool {
        self.transports.contains(&t)
    }

    pub fn supports_tunnel(&self, t: TunnelType) -> bool {
        self.tunnel_types.contains(&t)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mut transports = Vec::new();
        for t in &self.transports {
            transports.push(t.to_u8());
        }
        body.push(Tlv::new(TAG_CAP_TRANSPORTS, transports));
        let mut tunnels = Vec::new();
        for t in &self.tunnel_types {
            put_u16(&mut tunnels, t.to_u16());
        }
        body.push(Tlv::new(TAG_CAP_TUNNEL_TYPES, tunnels));
        let mut exts = Vec::new();
        for e in &self.extensions {
            put_u16(&mut exts, *e);
        }
        body.push(Tlv::new(TAG_CAP_EXTENSIONS, exts));
        let mut out = Vec::new();
        encode_tlvs(&body, &mut out);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, IntraxError> {
        let mut r = Reader::new(buf);
        let tlvs = decode_tlvs(&mut r)?;
        let mut caps = Capabilities::default();
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_TRANSPORTS)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.transports.insert(Transport::from_u8(r.read_u8()?)?);
            }
        }
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_TUNNEL_TYPES)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.tunnel_types.insert(TunnelType::from_u16(r.read_u16()?));
            }
        }
        if let Some(t) = find_tlv(&tlvs, TAG_CAP_EXTENSIONS)? {
            let mut r = Reader::new(&t.value);
            while r.remaining() > 0 {
                caps.extensions.insert(r.read_u16()?);
            }
        }
        Ok(caps)
    }
}

pub struct Negotiation {
    pub version: ProtocolVersion,
    pub capabilities: Capabilities,
}

pub fn negotiate(
    our_version: ProtocolVersion,
    their_version: ProtocolVersion,
    our_caps: &Capabilities,
    their_caps: &Capabilities,
) -> Result<Negotiation, IntraxError> {
    let version = our_version.negotiated(their_version).ok_or(IntraxError::VersionMismatch {
        server_version: our_version.to_byte(),
    })?;
    Ok(Negotiation { version, capabilities: our_caps.intersect(their_caps) })
}

pub const TAG_CAP_TRANSPORTS: u16 = 1;
pub const TAG_CAP_TUNNEL_TYPES: u16 = 2;
pub const TAG_CAP_EXTENSIONS: u16 = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn caps(transports: &[Transport], tunnels: &[TunnelType]) -> Capabilities {
        Capabilities {
            transports: transports.iter().copied().collect(),
            tunnel_types: tunnels.iter().copied().collect(),
            extensions: BTreeSet::new(),
        }
    }

    #[test]
    fn tunnel_type_mapping() {
        let pairs = [
            (TunnelType::Tcp, 1u16),
            (TunnelType::Udp, 2),
            (TunnelType::Http, 3),
            (TunnelType::Https, 4),
        ];
        for (e, v) in pairs {
            assert_eq!(e.to_u16(), v);
            assert_eq!(TunnelType::from_u16(v), e);
        }
        assert_eq!(TunnelType::from_u16(0x8000), TunnelType::Ext(0x8000));
        assert_eq!(TunnelType::Ext(0x8000).to_u16(), 0x8000);
    }

    #[test]
    fn transport_mapping() {
        assert_eq!(Transport::from_u8(0).unwrap(), Transport::Tcp);
        assert_eq!(Transport::from_u8(1).unwrap(), Transport::Quic);
        assert!(Transport::from_u8(9).is_err());
    }

    #[test]
    fn intersect_keeps_only_common() {
        let a = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Tcp, TunnelType::Udp]);
        let b = caps(&[Transport::Tcp], &[TunnelType::Http, TunnelType::Https]);
        let c = a.intersect(&b);
        assert!(c.supports_transport(Transport::Tcp));
        assert!(!c.supports_transport(Transport::Quic));
        assert!(c.tunnel_types.is_empty());
    }

    #[test]
    fn capabilities_bytes_round_trip() {
        let mut c = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Udp, TunnelType::Http]);
        c.extensions.insert(0x0100);
        assert_eq!(Capabilities::from_bytes(&c.to_bytes()).unwrap(), c);
    }

    #[test]
    fn negotiate_intersects_and_takes_min_minor() {
        let v1 = ProtocolVersion { major: 1, minor: 0 };
        let v2 = ProtocolVersion { major: 1, minor: 2 };
        let a = caps(&[Transport::Tcp, Transport::Quic], &[TunnelType::Tcp]);
        let b = caps(&[Transport::Tcp], &[TunnelType::Tcp]);
        let n = negotiate(v1, v2, &a, &b).unwrap();
        assert_eq!(n.version, v1);
        assert!(n.capabilities.supports_transport(Transport::Tcp));
        assert!(!n.capabilities.supports_transport(Transport::Quic));
    }

    #[test]
    fn negotiate_major_mismatch_is_version_error() {
        let v1 = ProtocolVersion { major: 1, minor: 0 };
        let v2 = ProtocolVersion { major: 2, minor: 0 };
        let r = negotiate(v1, v2, &Capabilities::default(), &Capabilities::default());
        assert!(matches!(r, Err(IntraxError::VersionMismatch { .. })));
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod error;
pub mod frame;
pub mod tlv;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use tlv::Tlv;
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core capability::tests`
Expected: 6 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 传输/隧道类型注册表、Capabilities 与协商逻辑"
```

---

## Task 8: tags.rs —— 消息类型与字段 tag 常量

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod tags;`）
- Create: `crates/intrax-core/src/tags.rs`
- Test: 无（纯常量，编译即可）

- [ ] **Step 1: 写入常量注册表**

```rust
// 消息类型（核心 < 0x0100，扩展 >= 0x0100）
pub const MTYPE_HELLO: u16 = 0x0001;
pub const MTYPE_HELLO_RESPONSE: u16 = 0x0002;
pub const MTYPE_OPEN_TUNNEL: u16 = 0x0003;
pub const MTYPE_TUNNEL_OPENED: u16 = 0x0004;
pub const MTYPE_TUNNEL_CLOSED: u16 = 0x0005;
pub const MTYPE_OPEN_FLOW: u16 = 0x0006;
pub const MTYPE_FLOW_CLOSED: u16 = 0x0007;
pub const MTYPE_HEARTBEAT: u16 = 0x0008;
pub const MTYPE_PING: u16 = 0x0009;
pub const MTYPE_PONG: u16 = 0x000A;
pub const MTYPE_ERROR: u16 = 0x000B;
pub const MTYPE_EXT_BASE: u16 = 0x0100;

// Hello
pub const HELLO_VERSION: u16 = 1;
pub const HELLO_TOKEN: u16 = 2;
pub const HELLO_CAPABILITIES: u16 = 3;

// HelloResponse
pub const HR_NEGOTIATED_VERSION: u16 = 1;
pub const HR_SESSION_ID: u16 = 2;
pub const HR_ERR_CODE: u16 = 3;
pub const HR_ERR_MSG: u16 = 4;

// OpenTunnel
pub const OT_SPEC: u16 = 1;

// TunnelOpened
pub const TO_KEY: u16 = 1;
pub const TO_ERR_CODE: u16 = 2;
pub const TO_ERR_MSG: u16 = 3;

// TunnelClosed
pub const TC_KEY: u16 = 1;

// OpenFlow
pub const OF_STREAM_ID: u16 = 1;
pub const OF_KEY: u16 = 2;

// FlowClosed
pub const FC_STREAM_ID: u16 = 1;

// Heartbeat / Ping / Pong
pub const HB_SEQ: u16 = 1;
pub const PING_SEQ: u16 = 1;
pub const PONG_SEQ: u16 = 1;

// Error
pub const ERR_CODE: u16 = 1;
pub const ERR_MSG: u16 = 2;

// Capabilities 嵌套（value 为扁平字节串，非嵌套 TLV）
pub const TAG_CAP_TRANSPORTS: u16 = 1;
pub const TAG_CAP_TUNNEL_TYPES: u16 = 2;
pub const TAG_CAP_EXTENSIONS: u16 = 3;

// TunnelSpec 嵌套
pub const SPEC_TYPE: u16 = 1;
pub const SPEC_LOCAL_HOST: u16 = 2;
pub const SPEC_LOCAL_PORT: u16 = 3;
pub const SPEC_PUBLIC_PORT: u16 = 4;
pub const SPEC_DOMAIN: u16 = 5;
pub const SPEC_TLS_TERMINATE: u16 = 6;

// TunnelKey 嵌套
pub const KEY_TYPE: u16 = 1;
pub const KEY_PORT: u16 = 2;
pub const KEY_DOMAIN: u16 = 3;
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod error;
pub mod frame;
pub mod tags;
pub mod tlv;
pub mod version;
pub mod wire;
```

- [ ] **Step 3: 验证编译**

Run: `cargo build -p intrax-core`
Expected: 编译通过。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 消息类型与字段 tag 常量注册表"
```

---

## Task 9: tunnel.rs —— TunnelKey / TunnelSelector / TunnelSpec

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod tunnel;` + 再导出）
- Create: `crates/intrax-core/src/tunnel.rs`
- Test: `crates/intrax-core/src/tunnel.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/tunnel.rs`：

```rust
use crate::capability::TunnelType;
use crate::error::IntraxError;
use crate::tags::{
    KEY_DOMAIN, KEY_PORT, KEY_TYPE, SPEC_DOMAIN, SPEC_LOCAL_HOST, SPEC_LOCAL_PORT, SPEC_PUBLIC_PORT,
    SPEC_TLS_TERMINATE, SPEC_TYPE,
};
use crate::tlv::{decode_tlvs, encode_tlvs, find_tlv, Tlv};
use crate::wire::{vec_bool, vec_str, vec_u16, Reader};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TunnelSelector {
    Port(u16),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TunnelKey {
    pub tunnel_type: TunnelType,
    pub selector: TunnelSelector,
}

impl TunnelKey {
    pub fn to_tlvs(&self) -> Vec<Tlv> {
        let mut out = vec![Tlv::new(KEY_TYPE, vec_u16(self.tunnel_type.to_u16()))];
        match &self.selector {
            TunnelSelector::Port(p) => out.push(Tlv::new(KEY_PORT, vec_u16(*p))),
            TunnelSelector::Domain(d) => out.push(Tlv::new(KEY_DOMAIN, vec_str(d))),
        }
        out
    }

    pub fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let tunnel_type = match find_tlv(tlvs, KEY_TYPE)? {
            Some(t) => TunnelType::from_u16(Reader::new(&t.value).read_u16()?),
            None => return Err(IntraxError::InvalidData("tunnel key missing type".into())),
        };
        let selector = if let Some(t) = find_tlv(tlvs, KEY_PORT)? {
            TunnelSelector::Port(Reader::new(&t.value).read_u16()?)
        } else if let Some(t) = find_tlv(tlvs, KEY_DOMAIN)? {
            TunnelSelector::Domain(Reader::new(&t.value).read_str()?.to_string())
        } else {
            return Err(IntraxError::InvalidData("tunnel key missing selector".into()));
        };
        Ok(TunnelKey { tunnel_type, selector })
    }

    pub fn to_tlv(&self, tag: u16) -> Tlv {
        let mut v = Vec::new();
        encode_tlvs(&self.to_tlvs(), &mut v);
        Tlv::new(tag, v)
    }

    pub fn from_tlv(t: &Tlv) -> Result<Self, IntraxError> {
        let mut r = Reader::new(&t.value);
        let tlvs = decode_tlvs(&mut r)?;
        Self::from_tlvs(&tlvs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSpec {
    pub tunnel_type: TunnelType,
    pub local_host: String,
    pub local_port: u16,
    pub public_port: Option<u16>,
    pub domain: Option<String>,
    pub tls_terminate: bool,
    pub extra: Vec<Tlv>,
}

impl TunnelSpec {
    pub fn validate(&self) -> Result<(), IntraxError> {
        if self.local_host.is_empty() {
            return Err(IntraxError::InvalidData("local_host required".into()));
        }
        if self.local_port == 0 {
            return Err(IntraxError::InvalidPort { port: self.local_port });
        }
        match self.tunnel_type {
            TunnelType::Http | TunnelType::Https => {
                if self.domain.is_none() {
                    return Err(IntraxError::MissingDomain);
                }
                if self.public_port.is_some() {
                    return Err(IntraxError::InvalidData("http/https tunnel must not set public_port".into()));
                }
            }
            TunnelType::Tcp | TunnelType::Udp => {
                if self.domain.is_some() {
                    return Err(IntraxError::InvalidData("tcp/udp tunnel must not set domain".into()));
                }
            }
            TunnelType::Ext(_) => {}
        }
        Ok(())
    }

    pub fn to_tlv(&self, tag: u16) -> Tlv {
        let mut out = vec![
            Tlv::new(SPEC_TYPE, vec_u16(self.tunnel_type.to_u16())),
            Tlv::new(SPEC_LOCAL_HOST, vec_str(&self.local_host)),
            Tlv::new(SPEC_LOCAL_PORT, vec_u16(self.local_port)),
        ];
        if let Some(p) = self.public_port {
            out.push(Tlv::new(SPEC_PUBLIC_PORT, vec_u16(p)));
        }
        if let Some(d) = &self.domain {
            out.push(Tlv::new(SPEC_DOMAIN, vec_str(d)));
        }
        out.push(Tlv::new(SPEC_TLS_TERMINATE, vec_bool(self.tls_terminate)));
        out.extend(self.extra.iter().cloned());
        let mut v = Vec::new();
        encode_tlvs(&out, &mut v);
        Tlv::new(tag, v)
    }

    pub fn from_tlv(t: &Tlv) -> Result<Self, IntraxError> {
        let mut r = Reader::new(&t.value);
        let tlvs = decode_tlvs(&mut r)?;
        let mut spec = TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: String::new(),
            local_port: 0,
            public_port: None,
            domain: None,
            tls_terminate: false,
            extra: Vec::new(),
        };
        for tlv in &tlvs {
            match tlv.tag {
                SPEC_TYPE => spec.tunnel_type = TunnelType::from_u16(Reader::new(&tlv.value).read_u16()?),
                SPEC_LOCAL_HOST => spec.local_host = Reader::new(&tlv.value).read_str()?.to_string(),
                SPEC_LOCAL_PORT => spec.local_port = Reader::new(&tlv.value).read_u16()?,
                SPEC_PUBLIC_PORT => spec.public_port = Some(Reader::new(&tlv.value).read_u16()?),
                SPEC_DOMAIN => spec.domain = Some(Reader::new(&tlv.value).read_str()?.to_string()),
                SPEC_TLS_TERMINATE => spec.tls_terminate = Reader::new(&tlv.value).read_bool()?,
                _ if tlv.critical => return Err(IntraxError::UnsupportedField { tag: tlv.tag }),
                _ => spec.extra.push(tlv.clone()),
            }
        }
        spec.validate()?;
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_key_port_round_trip() {
        let k = TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(8080) };
        let t = k.to_tlv(1);
        assert_eq!(TunnelKey::from_tlv(&t).unwrap(), k);
    }

    #[test]
    fn tunnel_key_domain_round_trip() {
        let k = TunnelKey { tunnel_type: TunnelType::Http, selector: TunnelSelector::Domain("a.example.com".into()) };
        let t = k.to_tlv(1);
        assert_eq!(TunnelKey::from_tlv(&t).unwrap(), k);
    }

    #[test]
    fn spec_round_trip_with_extra() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Http,
            local_host: "127.0.0.1".into(),
            local_port: 8080,
            public_port: None,
            domain: Some("a.example.com".into()),
            tls_terminate: false,
            extra: vec![Tlv::new(0x0100, vec![1])],
        };
        let t = s.to_tlv(1);
        assert_eq!(TunnelSpec::from_tlv(&t).unwrap(), s);
    }

    #[test]
    fn spec_requires_domain_for_http() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Http,
            local_host: "127.0.0.1".into(),
            local_port: 8080,
            public_port: None,
            domain: None,
            tls_terminate: false,
            extra: vec![],
        };
        assert_eq!(s.validate(), Err(IntraxError::MissingDomain));
    }

    #[test]
    fn spec_forbids_public_port_on_http() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Https,
            local_host: "127.0.0.1".into(),
            local_port: 8443,
            public_port: Some(443),
            domain: Some("a.example.com".into()),
            tls_terminate: false,
            extra: vec![],
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_tcp_valid_with_public_port() {
        let s = TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: "127.0.0.1".into(),
            local_port: 22,
            public_port: Some(2222),
            domain: None,
            tls_terminate: false,
            extra: vec![],
        };
        assert!(s.validate().is_ok());
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod error;
pub mod frame;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core tunnel::tests`
Expected: 6 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 隧道键与隧道规格（嵌套 TLV + 校验）"
```

---

## Task 10: msg.rs —— Message 枚举与全部核心消息

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod msg;` + 再导出）
- Create: `crates/intrax-core/src/msg.rs`
- Test: `crates/intrax-core/src/msg.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/msg.rs`：

```rust
use crate::capability::{Capabilities, TunnelType};
use crate::codec::FrameEnvelope;
use crate::error::IntraxError;
use crate::tags::{
    ERR_CODE, ERR_MSG, FC_STREAM_ID, HB_SEQ, HELLO_CAPABILITIES, HELLO_TOKEN, HELLO_VERSION,
    HR_ERR_CODE, HR_ERR_MSG, HR_NEGOTIATED_VERSION, HR_SESSION_ID, MTYPE_ERROR, MTYPE_FLOW_CLOSED,
    MTYPE_HEARTBEAT, MTYPE_HELLO, MTYPE_HELLO_RESPONSE, MTYPE_OPEN_FLOW, MTYPE_OPEN_TUNNEL,
    MTYPE_PING, MTYPE_PONG, MTYPE_TUNNEL_CLOSED, MTYPE_TUNNEL_OPENED, OF_KEY, OF_STREAM_ID,
    OT_SPEC, PING_SEQ, PONG_SEQ, TC_KEY, TO_ERR_CODE, TO_ERR_MSG, TO_KEY,
};
use crate::tlv::{find_tlv, Tlv};
use crate::tunnel::{TunnelKey, TunnelSpec};
use crate::version::ProtocolVersion;
use crate::wire::{vec_str, vec_u64, vec_u8, Reader};

pub trait ToTlvs {
    fn to_tlvs(&self) -> Vec<Tlv>;
}

pub trait FromTlvs: Sized {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpError {
    pub code: u16,
    pub message: String,
}

impl ToTlvs for OpError {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![
            Tlv::new(ERR_CODE, crate::wire::vec_u16(self.code)),
            Tlv::new(ERR_MSG, vec_str(&self.message)),
        ]
    }
}

impl FromTlvs for OpError {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let code = match find_tlv(tlvs, ERR_CODE)? {
            Some(t) => Reader::new(&t.value).read_u16()?,
            None => return Err(IntraxError::InvalidData("error missing code".into())),
        };
        let message = match find_tlv(tlvs, ERR_MSG)? {
            Some(t) => Reader::new(&t.value).read_str()?.to_string(),
            None => String::new(),
        };
        Ok(OpError { code, message })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: ProtocolVersion,
    pub token: String,
    pub capabilities: Capabilities,
}

impl ToTlvs for Hello {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![
            Tlv::new(HELLO_VERSION, vec_u8(self.version.to_byte())),
            Tlv::new(HELLO_TOKEN, vec_str(&self.token)),
            Tlv::new(HELLO_CAPABILITIES, self.capabilities.to_bytes()),
        ]
    }
}

impl FromTlvs for Hello {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let version = match find_tlv(tlvs, HELLO_VERSION)? {
            Some(t) => ProtocolVersion::from_byte(Reader::new(&t.value).read_u8()?),
            None => return Err(IntraxError::InvalidData("hello missing version".into())),
        };
        let token = match find_tlv(tlvs, HELLO_TOKEN)? {
            Some(t) => Reader::new(&t.value).read_str()?.to_string(),
            None => return Err(IntraxError::InvalidData("hello missing token".into())),
        };
        let capabilities = match find_tlv(tlvs, HELLO_CAPABILITIES)? {
            Some(t) => Capabilities::from_bytes(&t.value)?,
            None => Capabilities::default(),
        };
        Ok(Hello { version, token, capabilities })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloResponse {
    pub negotiated_version: ProtocolVersion,
    pub session_id: u64,
    pub error: Option<OpError>,
}

impl ToTlvs for HelloResponse {
    fn to_tlvs(&self) -> Vec<Tlv> {
        let mut out = vec![
            Tlv::new(HR_NEGOTIATED_VERSION, vec_u8(self.negotiated_version.to_byte())),
            Tlv::new(HR_SESSION_ID, vec_u64(self.session_id)),
        ];
        if let Some(e) = &self.error {
            out.push(Tlv::new(HR_ERR_CODE, crate::wire::vec_u16(e.code)));
            out.push(Tlv::new(HR_ERR_MSG, vec_str(&e.message)));
        }
        out
    }
}

impl FromTlvs for HelloResponse {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let negotiated_version = match find_tlv(tlvs, HR_NEGOTIATED_VERSION)? {
            Some(t) => ProtocolVersion::from_byte(Reader::new(&t.value).read_u8()?),
            None => return Err(IntraxError::InvalidData("hello response missing version".into())),
        };
        let session_id = match find_tlv(tlvs, HR_SESSION_ID)? {
            Some(t) => Reader::new(&t.value).read_u64()?,
            None => return Err(IntraxError::InvalidData("hello response missing session id".into())),
        };
        let error = match (find_tlv(tlvs, HR_ERR_CODE)?, find_tlv(tlvs, HR_ERR_MSG)?) {
            (Some(c), Some(m)) => Some(OpError {
                code: Reader::new(&c.value).read_u16()?,
                message: Reader::new(&m.value).read_str()?.to_string(),
            }),
            (None, None) => None,
            _ => return Err(IntraxError::InvalidData("partial error fields".into())),
        };
        Ok(HelloResponse { negotiated_version, session_id, error })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenTunnel {
    pub spec: TunnelSpec,
}

impl ToTlvs for OpenTunnel {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![self.spec.to_tlv(OT_SPEC)]
    }
}

impl FromTlvs for OpenTunnel {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let spec = match find_tlv(tlvs, OT_SPEC)? {
            Some(t) => TunnelSpec::from_tlv(t)?,
            None => return Err(IntraxError::InvalidData("open tunnel missing spec".into())),
        };
        Ok(OpenTunnel { spec })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelOpened {
    pub tunnel_key: Option<TunnelKey>,
    pub error: Option<OpError>,
}

impl ToTlvs for TunnelOpened {
    fn to_tlvs(&self) -> Vec<Tlv> {
        let mut out = Vec::new();
        if let Some(k) = &self.tunnel_key {
            out.push(k.to_tlv(TO_KEY));
        }
        if let Some(e) = &self.error {
            out.push(Tlv::new(TO_ERR_CODE, crate::wire::vec_u16(e.code)));
            out.push(Tlv::new(TO_ERR_MSG, vec_str(&e.message)));
        }
        out
    }
}

impl FromTlvs for TunnelOpened {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let tunnel_key = match find_tlv(tlvs, TO_KEY)? {
            Some(t) => Some(TunnelKey::from_tlv(t)?),
            None => None,
        };
        let error = match (find_tlv(tlvs, TO_ERR_CODE)?, find_tlv(tlvs, TO_ERR_MSG)?) {
            (Some(c), Some(m)) => Some(OpError {
                code: Reader::new(&c.value).read_u16()?,
                message: Reader::new(&m.value).read_str()?.to_string(),
            }),
            (None, None) => None,
            _ => return Err(IntraxError::InvalidData("partial error fields".into())),
        };
        Ok(TunnelOpened { tunnel_key, error })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelClosed {
    pub tunnel_key: TunnelKey,
}

impl ToTlvs for TunnelClosed {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![self.tunnel_key.to_tlv(TC_KEY)]
    }
}

impl FromTlvs for TunnelClosed {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let tunnel_key = match find_tlv(tlvs, TC_KEY)? {
            Some(t) => TunnelKey::from_tlv(t)?,
            None => return Err(IntraxError::InvalidData("tunnel closed missing key".into())),
        };
        Ok(TunnelClosed { tunnel_key })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFlow {
    pub stream_id: u32,
    pub tunnel_key: TunnelKey,
}

impl ToTlvs for OpenFlow {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![
            Tlv::new(OF_STREAM_ID, crate::wire::vec_u32(self.stream_id)),
            self.tunnel_key.to_tlv(OF_KEY),
        ]
    }
}

impl FromTlvs for OpenFlow {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let stream_id = match find_tlv(tlvs, OF_STREAM_ID)? {
            Some(t) => Reader::new(&t.value).read_u32()?,
            None => return Err(IntraxError::InvalidData("open flow missing stream id".into())),
        };
        let tunnel_key = match find_tlv(tlvs, OF_KEY)? {
            Some(t) => TunnelKey::from_tlv(t)?,
            None => return Err(IntraxError::InvalidData("open flow missing tunnel key".into())),
        };
        Ok(OpenFlow { stream_id, tunnel_key })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowClosed {
    pub stream_id: u32,
}

impl ToTlvs for FlowClosed {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![Tlv::new(FC_STREAM_ID, crate::wire::vec_u32(self.stream_id))]
    }
}

impl FromTlvs for FlowClosed {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let stream_id = match find_tlv(tlvs, FC_STREAM_ID)? {
            Some(t) => Reader::new(&t.value).read_u32()?,
            None => return Err(IntraxError::InvalidData("flow closed missing stream id".into())),
        };
        Ok(FlowClosed { stream_id })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub seq: u64,
}

impl ToTlvs for Heartbeat {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![Tlv::new(HB_SEQ, vec_u64(self.seq))]
    }
}

impl FromTlvs for Heartbeat {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let seq = match find_tlv(tlvs, HB_SEQ)? {
            Some(t) => Reader::new(&t.value).read_u64()?,
            None => return Err(IntraxError::InvalidData("heartbeat missing seq".into())),
        };
        Ok(Heartbeat { seq })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ping {
    pub seq: u64,
}

impl ToTlvs for Ping {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![Tlv::new(PING_SEQ, vec_u64(self.seq))]
    }
}

impl FromTlvs for Ping {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let seq = match find_tlv(tlvs, PING_SEQ)? {
            Some(t) => Reader::new(&t.value).read_u64()?,
            None => return Err(IntraxError::InvalidData("ping missing seq".into())),
        };
        Ok(Ping { seq })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
    pub seq: u64,
}

impl ToTlvs for Pong {
    fn to_tlvs(&self) -> Vec<Tlv> {
        vec![Tlv::new(PONG_SEQ, vec_u64(self.seq))]
    }
}

impl FromTlvs for Pong {
    fn from_tlvs(tlvs: &[Tlv]) -> Result<Self, IntraxError> {
        let seq = match find_tlv(tlvs, PONG_SEQ)? {
            Some(t) => Reader::new(&t.value).read_u64()?,
            None => return Err(IntraxError::InvalidData("pong missing seq".into())),
        };
        Ok(Pong { seq })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    HelloResponse(HelloResponse),
    OpenTunnel(OpenTunnel),
    TunnelOpened(TunnelOpened),
    TunnelClosed(TunnelClosed),
    OpenFlow(OpenFlow),
    FlowClosed(FlowClosed),
    Heartbeat(Heartbeat),
    Ping(Ping),
    Pong(Pong),
    Error(OpError),
}

impl Message {
    pub fn mtype(&self) -> u16 {
        match self {
            Message::Hello(_) => MTYPE_HELLO,
            Message::HelloResponse(_) => MTYPE_HELLO_RESPONSE,
            Message::OpenTunnel(_) => MTYPE_OPEN_TUNNEL,
            Message::TunnelOpened(_) => MTYPE_TUNNEL_OPENED,
            Message::TunnelClosed(_) => MTYPE_TUNNEL_CLOSED,
            Message::OpenFlow(_) => MTYPE_OPEN_FLOW,
            Message::FlowClosed(_) => MTYPE_FLOW_CLOSED,
            Message::Heartbeat(_) => MTYPE_HEARTBEAT,
            Message::Ping(_) => MTYPE_PING,
            Message::Pong(_) => MTYPE_PONG,
            Message::Error(_) => MTYPE_ERROR,
        }
    }

    pub fn to_tlvs(&self) -> Vec<Tlv> {
        match self {
            Message::Hello(m) => m.to_tlvs(),
            Message::HelloResponse(m) => m.to_tlvs(),
            Message::OpenTunnel(m) => m.to_tlvs(),
            Message::TunnelOpened(m) => m.to_tlvs(),
            Message::TunnelClosed(m) => m.to_tlvs(),
            Message::OpenFlow(m) => m.to_tlvs(),
            Message::FlowClosed(m) => m.to_tlvs(),
            Message::Heartbeat(m) => m.to_tlvs(),
            Message::Ping(m) => m.to_tlvs(),
            Message::Pong(m) => m.to_tlvs(),
            Message::Error(m) => m.to_tlvs(),
        }
    }

    pub fn from_envelope(env: FrameEnvelope) -> Result<Message, IntraxError> {
        let m = match env.mtype {
            MTYPE_HELLO => Message::Hello(Hello::from_tlvs(&env.tlvs)?),
            MTYPE_HELLO_RESPONSE => Message::HelloResponse(HelloResponse::from_tlvs(&env.tlvs)?),
            MTYPE_OPEN_TUNNEL => Message::OpenTunnel(OpenTunnel::from_tlvs(&env.tlvs)?),
            MTYPE_TUNNEL_OPENED => Message::TunnelOpened(TunnelOpened::from_tlvs(&env.tlvs)?),
            MTYPE_TUNNEL_CLOSED => Message::TunnelClosed(TunnelClosed::from_tlvs(&env.tlvs)?),
            MTYPE_OPEN_FLOW => Message::OpenFlow(OpenFlow::from_tlvs(&env.tlvs)?),
            MTYPE_FLOW_CLOSED => Message::FlowClosed(FlowClosed::from_tlvs(&env.tlvs)?),
            MTYPE_HEARTBEAT => Message::Heartbeat(Heartbeat::from_tlvs(&env.tlvs)?),
            MTYPE_PING => Message::Ping(Ping::from_tlvs(&env.tlvs)?),
            MTYPE_PONG => Message::Pong(Pong::from_tlvs(&env.tlvs)?),
            MTYPE_ERROR => Message::Error(OpError::from_tlvs(&env.tlvs)?),
            other => return Err(IntraxError::UnsupportedMessage { mtype: other }),
        };
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::FrameEnvelope;
    use crate::tunnel::{TunnelSelector, TunnelSpec};
    use std::collections::BTreeSet;

    fn hello() -> Hello {
        let mut caps = Capabilities {
            transports: BTreeSet::new(),
            tunnel_types: BTreeSet::new(),
            extensions: BTreeSet::new(),
        };
        caps.transports.insert(crate::capability::Transport::Tcp);
        caps.tunnel_types.insert(TunnelType::Tcp);
        Hello { version: ProtocolVersion::CURRENT, token: "tok-123".into(), capabilities: caps }
    }

    fn round_trip(m: Message) {
        let env = FrameEnvelope { mtype: m.mtype(), flags: 0, tlvs: m.to_tlvs() };
        assert_eq!(Message::from_envelope(env).unwrap(), m);
    }

    #[test]
    fn hello_round_trip() {
        round_trip(Message::Hello(hello()));
    }

    #[test]
    fn hello_response_round_trip_ok_and_err() {
        round_trip(Message::HelloResponse(HelloResponse {
            negotiated_version: ProtocolVersion { major: 1, minor: 0 },
            session_id: 42,
            error: None,
        }));
        round_trip(Message::HelloResponse(HelloResponse {
            negotiated_version: ProtocolVersion { major: 1, minor: 0 },
            session_id: 0,
            error: Some(OpError { code: 2, message: "version mismatch".into() }),
        }));
    }

    #[test]
    fn tunnel_messages_round_trip() {
        let spec = TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: "127.0.0.1".into(),
            local_port: 22,
            public_port: Some(2222),
            domain: None,
            tls_terminate: false,
            extra: vec![],
        };
        let key = TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(2222) };
        round_trip(Message::OpenTunnel(OpenTunnel { spec }));
        round_trip(Message::TunnelOpened(TunnelOpened { tunnel_key: Some(key.clone()), error: None }));
        round_trip(Message::TunnelOpened(TunnelOpened { tunnel_key: None, error: Some(OpError { code: 4, message: "port in use".into() }) }));
        round_trip(Message::TunnelClosed(TunnelClosed { tunnel_key: key.clone() }));
        round_trip(Message::OpenFlow(OpenFlow { stream_id: 7, tunnel_key: key }));
        round_trip(Message::FlowClosed(FlowClosed { stream_id: 7 }));
    }

    #[test]
    fn control_messages_round_trip() {
        round_trip(Message::Heartbeat(Heartbeat { seq: 1 }));
        round_trip(Message::Ping(Ping { seq: 2 }));
        round_trip(Message::Pong(Pong { seq: 2 }));
        round_trip(Message::Error(OpError { code: 5, message: "domain taken".into() }));
    }

    #[test]
    fn unknown_noncritical_tlv_is_ignored() {
        let mut tlvs = hello().to_tlvs();
        tlvs.push(Tlv::new(0x7FFF, vec![1, 2, 3]));
        let h = Hello::from_tlvs(&tlvs).unwrap();
        assert_eq!(h.token, "tok-123");
    }

    #[test]
    fn unknown_critical_tlv_is_error() {
        let mut tlvs = hello().to_tlvs();
        tlvs.push(Tlv::critical(0x7FFF, vec![1, 2, 3]));
        assert_eq!(Hello::from_tlvs(&tlvs), Err(IntraxError::UnsupportedField { tag: 0x7FFF }));
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod error;
pub mod frame;
pub mod msg;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use msg::{FromTlvs, Message, ToTlvs};
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core msg::tests`
Expected: 6 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: Message 枚举与全部核心消息的 TLV 编解码"
```

---

## Task 11: codec.rs —— Codec / FrameEnvelope / StreamDecoder

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod codec;` + 再导出）
- Create: `crates/intrax-core/src/codec.rs`
- Test: `crates/intrax-core/src/codec.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/codec.rs`：

```rust
use crate::error::IntraxError;
use crate::frame::{FLAG_ERROR, FRAME_HEADER_LEN, FrameHeader};
use crate::msg::Message;
use crate::tlv::{decode_tlvs, encode_tlvs, Tlv};
use crate::wire::Reader;

pub struct FrameEnvelope {
    pub mtype: u16,
    pub flags: u8,
    pub tlvs: Vec<Tlv>,
}

pub struct Codec;

impl Codec {
    pub fn encode(msg: &Message) -> Vec<u8> {
        let mut body = Vec::new();
        encode_tlvs(&msg.to_tlvs(), &mut body);
        let mut hdr = FrameHeader::new(msg.mtype(), body.len());
        if matches!(msg, Message::Error(_)) {
            hdr.flags |= FLAG_ERROR;
        }
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        hdr.encode(&mut out);
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<(FrameEnvelope, usize), IntraxError> {
        let hdr = FrameHeader::decode(buf)?;
        let total = FRAME_HEADER_LEN + hdr.len as usize;
        if buf.len() < total {
            return Err(IntraxError::Truncated);
        }
        let mut r = Reader::new(&buf[FRAME_HEADER_LEN..total]);
        let tlvs = decode_tlvs(&mut r)?;
        Ok((FrameEnvelope { mtype: hdr.mtype, flags: hdr.flags, tlvs }, total))
    }
}

pub struct StreamDecoder {
    buf: Vec<u8>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    pub fn try_next(&mut self) -> Result<Option<FrameEnvelope>, IntraxError> {
        if self.buf.len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let hdr = FrameHeader::decode(&self.buf)?;
        let total = FRAME_HEADER_LEN + hdr.len as usize;
        if self.buf.len() < total {
            return Ok(None);
        }
        let mut r = Reader::new(&self.buf[FRAME_HEADER_LEN..total]);
        let tlvs = decode_tlvs(&mut r)?;
        let env = FrameEnvelope { mtype: hdr.mtype, flags: hdr.flags, tlvs };
        self.buf.drain(..total);
        Ok(Some(env))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{Capabilities, Transport, TunnelType};
    use crate::msg::{FlowClosed, Hello, OpenFlow, Ping, Pong, TunnelOpened};
    use crate::tunnel::{TunnelKey, TunnelSelector};
    use crate::version::ProtocolVersion;
    use std::collections::BTreeSet;

    fn hello() -> Message {
        let mut caps = Capabilities {
            transports: BTreeSet::new(),
            tunnel_types: BTreeSet::new(),
            extensions: BTreeSet::new(),
        };
        caps.transports.insert(Transport::Tcp);
        caps.tunnel_types.insert(TunnelType::Tcp);
        Message::Hello(Hello { version: ProtocolVersion::CURRENT, token: "t".into(), capabilities: caps })
    }

    #[test]
    fn all_messages_round_trip_through_codec() {
        let key = TunnelKey { tunnel_type: TunnelType::Tcp, selector: TunnelSelector::Port(1) };
        let msgs = vec![
            hello(),
            Message::Ping(Ping { seq: 1 }),
            Message::Pong(Pong { seq: 1 }),
            Message::OpenFlow(OpenFlow { stream_id: 3, tunnel_key: key.clone() }),
            Message::FlowClosed(FlowClosed { stream_id: 3 }),
            Message::TunnelOpened(TunnelOpened { tunnel_key: Some(key), error: None }),
        ];
        for m in msgs {
            let bytes = Codec::encode(&m);
            let (env, n) = Codec::decode(&bytes).unwrap();
            assert_eq!(n, bytes.len());
            assert_eq!(Message::from_envelope(env).unwrap(), m);
        }
    }

    #[test]
    fn error_message_sets_error_flag() {
        let m = Message::Error(crate::msg::OpError { code: 1, message: "x".into() });
        let bytes = Codec::encode(&m);
        let (env, _) = Codec::decode(&bytes).unwrap();
        assert_ne!(env.flags & FLAG_ERROR, 0);
    }

    #[test]
    fn stream_decoder_assembles_byte_by_byte() {
        let bytes = Codec::encode(&hello());
        let mut dec = StreamDecoder::new();
        for b in bytes {
            dec.push(&[b]);
            assert!(dec.try_next().unwrap().is_none());
        }
        let env = dec.try_next().unwrap().expect("message");
        assert_eq!(Message::from_envelope(env).unwrap(), hello());
        assert!(dec.try_next().unwrap().is_none());
    }

    #[test]
    fn stream_decoder_multiple_frames_in_one_chunk() {
        let a = Codec::encode(&hello());
        let b = Codec::encode(&Message::Ping(Ping { seq: 9 }));
        let mut dec = StreamDecoder::new();
        dec.push(&a);
        dec.push(&b);
        let m1 = Message::from_envelope(dec.try_next().unwrap().unwrap()).unwrap();
        let m2 = Message::from_envelope(dec.try_next().unwrap().unwrap()).unwrap();
        assert_eq!(m1, hello());
        assert_eq!(m2, Message::Ping(Ping { seq: 9 }));
        assert!(dec.try_next().unwrap().is_none());
    }

    #[test]
    fn decode_unknown_mtype_yields_unsupported_message() {
        let mut bytes = Codec::encode(&hello());
        bytes[5] = 0x01;
        bytes[6] = 0xFF;
        let (env, _) = Codec::decode(&bytes).unwrap();
        assert_eq!(Message::from_envelope(env), Err(IntraxError::UnsupportedMessage { mtype: 0x01FF }));
    }

    #[test]
    fn decode_truncated_body_is_error() {
        let bytes = Codec::encode(&hello());
        assert_eq!(Codec::decode(&bytes[..bytes.len() - 1]), Err(IntraxError::Truncated));
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod codec;
pub mod error;
pub mod frame;
pub mod msg;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use codec::{Codec, FrameEnvelope, StreamDecoder};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use msg::{FromTlvs, Message, ToTlvs};
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core codec::tests`
Expected: 6 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: 整帧编解码 Codec 与流式 StreamDecoder"
```

---

## Task 12: config.rs —— ServerConfig / ClientConfig 校验

**Files:**
- Modify: `crates/intrax-core/src/lib.rs`（加 `pub mod config;` + 再导出）
- Create: `crates/intrax-core/src/config.rs`
- Test: `crates/intrax-core/src/config.rs` 内 `#[cfg(test)] mod tests`

- [ ] **Step 1: 写失败测试 + 实现**

写入 `crates/intrax-core/src/config.rs`：

```rust
use crate::capability::Transport;
use crate::error::IntraxError;
use crate::tunnel::TunnelSpec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub bind: String,
    pub control_port: u16,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    pub ca_cert_path: String,
    pub token: String,
    pub dashboard_port: Option<u16>,
    pub max_clients: usize,
    pub max_connections_per_client: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0".into(),
            control_port: 7000,
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            ca_cert_path: String::new(),
            token: String::new(),
            dashboard_port: Some(7500),
            max_clients: 1000,
            max_connections_per_client: 10_000,
        }
    }
}

impl ServerConfig {
    pub fn validate(&self) -> Result<(), IntraxError> {
        if self.control_port == 0 {
            return Err(IntraxError::InvalidPort { port: self.control_port });
        }
        if self.tls_cert_path.is_empty() {
            return Err(IntraxError::InvalidData("server: tls_cert_path required".into()));
        }
        if self.tls_key_path.is_empty() {
            return Err(IntraxError::InvalidData("server: tls_key_path required".into()));
        }
        if self.ca_cert_path.is_empty() {
            return Err(IntraxError::InvalidData("server: ca_cert_path required".into()));
        }
        if self.token.is_empty() {
            return Err(IntraxError::InvalidData("server: token required".into()));
        }
        if self.dashboard_port == Some(0) {
            return Err(IntraxError::InvalidPort { port: 0 });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub server_addr: String,
    pub server_port: u16,
    pub token: String,
    pub client_cert_path: String,
    pub client_key_path: String,
    pub ca_cert_path: String,
    pub transport: Transport,
    pub tunnels: Vec<TunnelSpec>,
}

impl ClientConfig {
    pub fn validate(&self) -> Result<(), IntraxError> {
        if self.server_addr.is_empty() {
            return Err(IntraxError::InvalidData("client: server_addr required".into()));
        }
        if self.server_port == 0 {
            return Err(IntraxError::InvalidPort { port: self.server_port });
        }
        if self.token.is_empty() {
            return Err(IntraxError::InvalidData("client: token required".into()));
        }
        if self.client_cert_path.is_empty() {
            return Err(IntraxError::InvalidData("client: client_cert_path required".into()));
        }
        if self.client_key_path.is_empty() {
            return Err(IntraxError::InvalidData("client: client_key_path required".into()));
        }
        if self.ca_cert_path.is_empty() {
            return Err(IntraxError::InvalidData("client: ca_cert_path required".into()));
        }
        let mut domains: Vec<String> = Vec::new();
        for t in &self.tunnels {
            t.validate()?;
            if let Some(d) = &t.domain {
                let lower = d.to_ascii_lowercase();
                if domains.contains(&lower) {
                    return Err(IntraxError::DomainConflict { domain: d.clone() });
                }
                domains.push(lower);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::TunnelType;

    fn server() -> ServerConfig {
        ServerConfig {
            tls_cert_path: "c.pem".into(),
            tls_key_path: "k.pem".into(),
            ca_cert_path: "ca.pem".into(),
            token: "secret".into(),
            ..ServerConfig::default()
        }
    }

    fn tcp_spec() -> TunnelSpec {
        TunnelSpec {
            tunnel_type: TunnelType::Tcp,
            local_host: "127.0.0.1".into(),
            local_port: 22,
            public_port: Some(2222),
            domain: None,
            tls_terminate: false,
            extra: vec![],
        }
    }

    #[test]
    fn server_valid_config_passes() {
        assert!(server().validate().is_ok());
    }

    #[test]
    fn server_missing_cert_fails() {
        let c = ServerConfig::default();
        assert!(c.validate().is_err());
    }

    #[test]
    fn client_valid_config_passes() {
        let c = ClientConfig {
            server_addr: "s.example.com".into(),
            server_port: 7000,
            token: "secret".into(),
            client_cert_path: "c.pem".into(),
            client_key_path: "k.pem".into(),
            ca_cert_path: "ca.pem".into(),
            transport: Transport::Tcp,
            tunnels: vec![tcp_spec()],
        };
        assert!(c.validate().is_ok());
    }

    #[test]
    fn client_missing_server_addr_fails() {
        let c = ClientConfig {
            server_addr: String::new(),
            server_port: 7000,
            token: "secret".into(),
            client_cert_path: "c.pem".into(),
            client_key_path: "k.pem".into(),
            ca_cert_path: "ca.pem".into(),
            transport: Transport::Tcp,
            tunnels: vec![tcp_spec()],
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn client_duplicate_domain_fails() {
        let make = |domain: &str| TunnelSpec {
            tunnel_type: TunnelType::Http,
            local_host: "127.0.0.1".into(),
            local_port: 80,
            public_port: None,
            domain: Some(domain.into()),
            tls_terminate: false,
            extra: vec![],
        };
        let c = ClientConfig {
            server_addr: "s.example.com".into(),
            server_port: 7000,
            token: "secret".into(),
            client_cert_path: "c.pem".into(),
            client_key_path: "k.pem".into(),
            ca_cert_path: "ca.pem".into(),
            transport: Transport::Tcp,
            tunnels: vec![make("A.example.com"), make("a.example.com")],
        };
        assert_eq!(c.validate(), Err(IntraxError::DomainConflict { domain: "a.example.com".into() }));
    }
}
```

- [ ] **Step 2: 注册模块到 lib.rs**

```rust
pub mod capability;
pub mod codec;
pub mod config;
pub mod error;
pub mod frame;
pub mod msg;
pub mod tags;
pub mod tlv;
pub mod tunnel;
pub mod version;
pub mod wire;

pub use capability::{Capabilities, Negotiation, Transport, TunnelType};
pub use codec::{Codec, FrameEnvelope, StreamDecoder};
pub use config::{ClientConfig, ServerConfig};
pub use error::IntraxError;
pub use frame::FrameHeader;
pub use msg::{FromTlvs, Message, ToTlvs};
pub use tlv::Tlv;
pub use tunnel::{TunnelKey, TunnelSelector, TunnelSpec};
pub use version::ProtocolVersion;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p intrax-core config::tests`
Expected: 5 个测试 PASS。

- [ ] **Step 4: 提交**

```bash
git add crates/intrax-core/src
git commit -m "feat: Server/Client 配置模型与 fail-fast 校验"
```

---

## Task 13: tests/fuzz.rs —— proptest 畸形输入模糊测试

**Files:**
- Create: `crates/intrax-core/tests/fuzz.rs`
- Test: 集成测试（`cargo test -p intrax-core --test fuzz`）

- [ ] **Step 1: 写模糊测试**

```rust
use proptest::prelude::*;

use intrax_core::codec::Codec;
use intrax_core::frame::FrameHeader;
use intrax_core::tlv::Tlv;
use intrax_core::wire::Reader;

proptest! {
    #[test]
    fn frame_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Codec::decode(&bytes);
    }

    #[test]
    fn header_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = FrameHeader::decode(&bytes);
    }

    #[test]
    fn tlv_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut r = Reader::new(&bytes);
        let _ = Tlv::decode(&mut r);
    }

    #[test]
    fn tlv_round_trip(value in proptest::collection::vec(any::<u8>(), 0..128)) {
        let t = Tlv::new(0x0023, value);
        let mut out = Vec::new();
        t.encode(&mut out);
        let mut r = Reader::new(&out);
        assert_eq!(Tlv::decode(&mut r).unwrap(), t);
    }
}
```

- [ ] **Step 2: 运行模糊测试**

Run: `cargo test -p intrax-core --test fuzz`
Expected: 4 个 proptest 用例 PASS（每例内部数百次迭代）。

- [ ] **Step 3: 提交**

```bash
git add crates/intrax-core/tests
git commit -m "test: proptest 畸形输入不 panic 模糊测试"
```

---

## Task 14: 最终验证

**Files:**
- Modify: 无（仅验证）

- [ ] **Step 1: 全量测试**

Run: `cargo test`
Expected: 所有单元测试 + 集成测试 PASS，退出码 0。

- [ ] **Step 2: clippy 无告警**

Run: `cargo clippy --all-targets -- -D warnings`
Expected: 无任何 lint 告警。若有，修复后重跑。

- [ ] **Step 3: rustfmt 校验**

Run: `cargo fmt --check`
Expected: 无 diff。若有，运行 `cargo fmt` 后提交。

- [ ] **Step 4: 最终提交**

```bash
git add -A
git commit -m "chore: intrax-core 协议层完成（测试/clippy/fmt 全绿）" || true
git log --oneline -20
```

Expected: 日志显示本计划的全部提交按序存在，工作区干净（`git status` 为空）。

---

## Self-Review 记录

**1. Spec 覆盖度**（对照 `2026-08-25-intrax-design.md`）：
- 帧协议（len/version/mtype/flags/TLV body）→ Task 6, 5
- 消息类型表（Hello/HelloResponse/OpenTunnel/TunnelOpened/TunnelClosed/OpenFlow/FlowClosed/Heartbeat/Ping/Pong/Error）→ Task 10
- TLV 编码与字段演进（unknown non-critical 跳过、critical 报错）→ Task 5, 10
- 版本协商（major 拒绝、minor 取交集）→ Task 3, 7
- 能力协商（传输/隧道类型/扩展交集）→ Task 7
- 扩展性机制（mtype >= 0x0100、TunnelType >= 0x8000、TunnelSpec.extra）→ Task 8, 9, 10
- 隧道注册表结构（TunnelKey 类型+端口/域名）→ Task 9
- 配置 fail-fast 校验（端口冲突、证书缺失、域名重复）→ Task 12
- 错误枚举 IntraxError（语义错误码）→ Task 2
- 模糊测试（帧/TLV 畸形输入）→ Task 13
- **留待后续计划**：transport 选择、流控制（属于 intrax-io/control 计划），非本计划范围。

**2. Placeholder 扫描**：无 TBD/TODO；每个 code 步骤含完整代码与精确命令。

**3. 类型一致性**：
- `ProtocolVersion::to_byte/from_byte/negotiated` 在 Task 3/7/10 用法一致。
- `TunnelType::to_u16/from_u16`、`Transport::to_u8/from_u8` 在 Task 7/9/10 用法一致。
- `TunnelKey::to_tlv(tag)/from_tlv(&Tlv)` 在 Task 9/10 一致。
- `TunnelSpec::to_tlv/from_tlv`（内嵌 OT_SPEC）在 Task 9/10 一致。
- `FrameEnvelope { mtype, flags, tlvs }` 在 Task 10/11 一致。
- `IntraxError` 变体名（`UnsupportedField { tag }`、`UnsupportedMessage { mtype }`、`MissingDomain`、`InvalidPort { port }`、`DomainConflict { domain }`）在全部测试中断言一致。
- **一处需注意**：`TunnelSpec::to_tlv(tag)` 与 `TunnelKey::to_tlv(tag)` 均接受**外层容器 tag** 参数，由父消息决定（OpenTunnel 用 `OT_SPEC`）；`from_tlv` 忽略外层 tag 只解析内层。容器内 tag 是独立嵌套命名空间，与顶层 tag 无冲突，`find_tlv` 只在单层内使用。Task 9/10 已一致。
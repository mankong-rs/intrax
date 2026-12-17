//! 编译期构建元数据（不嵌入构建时间戳，保持可复现构建）。

use crate::version::ProtocolVersion;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
  pub version: &'static str,
  pub protocol_version: ProtocolVersion,
  pub git_sha: Option<&'static str>,
  pub target: &'static str,
  pub os: &'static str,
  pub arch: &'static str,
  pub profile: &'static str,
  pub features: Vec<&'static str>,
}

/// 当前二进制构建信息。
pub fn build_info() -> BuildInfo {
  let mut features = vec!["quic"];
  if cfg!(target_os = "linux") {
    features.push("ktls");
    features.push("splice");
  }
  BuildInfo {
    version: env!("CARGO_PKG_VERSION"),
    protocol_version: ProtocolVersion::CURRENT,
    git_sha: option_env!("INRAX_GIT_SHA"),
    target: option_env!("INRAX_BUILD_TARGET").unwrap_or("unknown"),
    os: std::env::consts::OS,
    arch: std::env::consts::ARCH,
    profile: option_env!("INRAX_BUILD_PROFILE").unwrap_or("unknown"),
    features,
  }
}

impl BuildInfo {
  /// 追加二进制实际编译的特性，避免重复且保持顺序。
  pub fn push_feature(&mut self, feature: &'static str) {
    if !self.features.contains(&feature) {
      self.features.push(feature);
    }
  }

  /// 协议版本展示字符串，如 `1.2`。
  pub fn protocol_text(&self) -> String {
    format!(
      "{}.{}",
      self.protocol_version.major, self.protocol_version.minor
    )
  }

  /// 平台字符串，如 `linux/aarch64`。
  pub fn platform(&self) -> String {
    format!("{}/{}", self.os, self.arch)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn build_info_is_consistent() {
    let info = build_info();
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(info.protocol_version, ProtocolVersion::CURRENT);
    assert!(!info.target.is_empty());
    assert!(info.features.contains(&"quic"));
    #[cfg(target_os = "linux")]
    assert!(info.features.contains(&"ktls"));
    assert_eq!(
      format!(
        "{}.{}",
        info.protocol_version.major, info.protocol_version.minor
      ),
      info.protocol_text()
    );
  }

  #[test]
  fn push_feature_deduplicates() {
    let mut info = build_info();
    let n = info.features.len();
    info.push_feature("io-uring");
    info.push_feature("io-uring");
    assert_eq!(info.features.len(), n + 1);
  }
}

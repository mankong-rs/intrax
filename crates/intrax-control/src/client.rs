//! 客户端编排（Task 6 填充）。

use intrax_core::ClientConfig;

pub struct Client {
  config: ClientConfig,
}

impl Client {
  pub fn new(config: ClientConfig) -> Self {
    Self { config }
  }
}
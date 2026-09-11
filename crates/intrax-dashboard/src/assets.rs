use rust_embed::Embed;

#[derive(Embed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
pub struct Assets;

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn embedded_index_exists() {
    assert!(
      Assets::get("index.html").is_some(),
      "web/dist/index.html 未嵌入"
    );
  }
}

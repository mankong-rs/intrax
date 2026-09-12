//! 共享：前端产物嵌入、SPA 静态资源与 fallback。

use axum::Router;
use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
pub struct Assets;

pub fn serve_asset(path: &str) -> Option<Response> {
  let file = Assets::get(path)?;
  let mime = mime_guess::from_path(path).first_or_octet_stream();
  let cache = if path == "index.html" {
    "no-cache"
  } else {
    "public, max-age=31536000, immutable"
  };
  Response::builder()
    .header(header::CONTENT_TYPE, mime.as_ref())
    .header(header::CACHE_CONTROL, cache)
    .body(Body::from(file.data.into_owned()))
    .ok()
}

pub async fn index_handler() -> Response {
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn asset_handler(AxumPath(path): AxumPath<String>) -> Response {
  serve_asset(&format!("assets/{path}")).unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

pub async fn spa_fallback(uri: Uri) -> Response {
  let p = uri.path();
  if p.starts_with("/api") || p.starts_with("/ws") || p.starts_with("/metrics") {
    return StatusCode::NOT_FOUND.into_response();
  }
  serve_asset("index.html").unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

/// 给任意 Router 叠加 `/`、`/assets/*` 与 SPA fallback。
pub fn with_assets<S>(router: Router<S>) -> Router<S>
where
  S: Clone + Send + Sync + 'static,
{
  router
    .route("/", get(index_handler))
    .route("/assets/{*path}", get(asset_handler))
    .fallback(spa_fallback)
}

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

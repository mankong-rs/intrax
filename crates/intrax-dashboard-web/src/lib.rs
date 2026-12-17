//! 共享：前端产物嵌入、SPA 静态资源与 fallback。

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, Request};
use axum::http::{StatusCode, Uri, header};
use axum::middleware::Next;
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

/// 常量时间比较。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  let mut diff = 0u8;
  for (x, y) in a.iter().zip(b.iter()) {
    diff |= x ^ y;
  }
  diff == 0
}

/// 校验 header/query 提供的 token。
pub fn token_ok(auth_header: Option<&str>, query: Option<&str>, expected: &str) -> bool {
  if let Some(h) = auth_header
    && let Some(t) = h.strip_prefix("Bearer ")
    && constant_time_eq(t.as_bytes(), expected.as_bytes())
  {
    return true;
  }
  if let Some(q) = query
    && constant_time_eq(q.as_bytes(), expected.as_bytes())
  {
    return true;
  }
  false
}

/// 需要鉴权的路径前缀。
pub fn is_protected(path: &str) -> bool {
  path.starts_with("/api") || path.starts_with("/ws") || path.starts_with("/metrics")
}

#[derive(serde::Deserialize)]
struct AuthQuery {
  token: Option<String>,
}

/// 给 Router 叠加 Bearer 鉴权（保护 `/api`、`/ws`、`/metrics`；`token=None` 放行）。
pub fn with_auth<S>(router: Router<S>, token: Option<String>) -> Router<S>
where
  S: Clone + Send + Sync + 'static,
{
  let Some(token) = token else {
    return router;
  };
  router.layer(axum::middleware::from_fn(
    move |req: Request, next: Next| {
      let token = token.clone();
      async move {
        let path = req.uri().path();
        if !is_protected(path) {
          return next.run(req).await;
        }
        let header = req
          .headers()
          .get(header::AUTHORIZATION)
          .and_then(|v| v.to_str().ok());
        let query = Query::<AuthQuery>::try_from_uri(req.uri())
          .ok()
          .and_then(|q| q.0.token);
        if token_ok(header, query.as_deref(), &token) {
          next.run(req).await
        } else {
          StatusCode::UNAUTHORIZED.into_response()
        }
      }
    },
  ))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn auth_decodes_query_tokens_and_rejects_duplicate_tokens() {
    use tower::ServiceExt;
    let app = with_auth(
      Router::new().route("/ws", get(|| async { "ok" })),
      Some("a+b&c=d %中文".into()),
    );
    for (uri, expected) in [
      (
        "/ws?token=a%2Bb%26c%3Dd%20%25%E4%B8%AD%E6%96%87",
        StatusCode::OK,
      ),
      ("/ws?token=wrong", StatusCode::UNAUTHORIZED),
      (
        "/ws?token=wrong&token=a%2Bb%26c%3Dd%20%25%E4%B8%AD%E6%96%87",
        StatusCode::UNAUTHORIZED,
      ),
    ] {
      let request = axum::http::Request::builder()
        .uri(uri)
        .body(Body::empty())
        .unwrap();
      assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        expected
      );
    }
  }

  #[test]
  fn embedded_index_exists() {
    assert!(
      Assets::get("index.html").is_some(),
      "web/dist/index.html 未嵌入"
    );
  }

  #[test]
  fn constant_time_eq_basic() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
  }

  #[test]
  fn token_ok_accepts_header_and_query() {
    assert!(token_ok(Some("Bearer s3cr3t"), None, "s3cr3t"));
    assert!(token_ok(None, Some("s3cr3t"), "s3cr3t"));
    assert!(!token_ok(Some("Bearer nope"), None, "s3cr3t"));
    assert!(!token_ok(None, None, "s3cr3t"));
  }

  #[tokio::test]
  async fn auth_gates_metrics_route() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    let app = with_auth(
      Router::new().route("/metrics", get(|| async { "ok" })),
      Some("t".into()),
    );

    let resp = app
      .clone()
      .oneshot(
        Request::builder()
          .uri("/metrics")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
      .oneshot(
        Request::builder()
          .uri("/metrics")
          .header("authorization", "Bearer t")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
  }

  #[test]
  fn metrics_is_protected() {
    assert!(is_protected("/metrics"));
    assert!(is_protected("/api/v1/status"));
    assert!(is_protected("/ws"));
    assert!(!is_protected("/assets/x.js"));
    assert!(!is_protected("/"));
  }
}

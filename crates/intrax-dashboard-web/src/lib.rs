//! 共享：前端产物嵌入、SPA 静态资源、Bearer 鉴权与热轮换鉴权状态。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path as AxumPath, Query, Request};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::Embed;

/// 鉴权失败回调（用于审计/指标埋点，收到请求 path）。
pub type ExternalAuthHook = Arc<dyn Fn(&HeaderMap, &Method) -> Option<Principal> + Send + Sync>;

pub type AuthFailureHook = Arc<dyn Fn(&str) + Send + Sync>;

/// 面板鉴权失败限速：窗口内连续失败达到阈值后临时封禁来源 IP。
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAILURE_LIMIT: u32 = 10;
const AUTH_BLOCK_DURATION: Duration = Duration::from_secs(60);

#[derive(Default)]
struct FailureState {
  window_start: Option<Instant>,
  failures: u32,
  blocked_until: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthRole {
  Viewer,
  Operator,
  Admin,
}

impl AuthRole {
  pub fn parse(s: &str) -> Option<Self> {
    match s {
      "viewer" => Some(Self::Viewer),
      "operator" => Some(Self::Operator),
      "admin" => Some(Self::Admin),
      _ => None,
    }
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Viewer => "viewer",
      Self::Operator => "operator",
      Self::Admin => "admin",
    }
  }

  pub fn can_write(self) -> bool {
    self == Self::Admin
  }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Principal {
  pub scope: Option<intrax_core::governance::ServiceScope>,
  pub expires_at: Option<u64>,
  pub csrf_token: Option<String>,
  pub name: String,
  pub role: AuthRole,
}

fn unix_time() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .unwrap_or_default()
    .as_secs()
}

impl Principal {
  pub fn expired(&self) -> bool {
    self.expires_at.is_some_and(|at| at <= unix_time())
  }

  pub fn can_read_service(&self, id: &str) -> bool {
    self.scope.as_ref().is_none_or(|s| s.contains(id))
  }

  pub fn can_publish_service(&self, id: &str) -> bool {
    self.can_write_service(id)
  }

  pub fn can_write_service(&self, id: &str) -> bool {
    matches!(self.role, AuthRole::Admin | AuthRole::Operator) && self.can_read_service(id)
  }

  /// Scoped identities have no access to global or streaming resources.
  pub fn permits_request(&self, method: &Method, path: &str) -> bool {
    if self.role == AuthRole::Operator && self.scope.is_none() {
      return false;
    }
    let read = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if self.scope.is_some() {
      let service_route = path == "/api/v1/services"
        || path == "/api/v1/services/export"
        || path.strip_prefix("/api/v1/services/").is_some_and(|tail| {
          let mut parts = tail.split('/');
          let id = parts.next().unwrap_or("");
          let action = parts.next();
          intrax_core::msg::valid_remote_service_id(id)
            && parts.next().is_none()
            && (action.is_none() || matches!(action, Some("check" | "retry" | "publish")))
        });
      let identity_route = matches!(path, "/api/v1/meta" | "/api/v1/auth" | "/api/v1/auth/me");
      if !service_route && !(identity_route && read) {
        return false;
      }
      // Full replacement could delete out-of-scope objects. Use individual CRUD.
      if path == "/api/v1/services/import" {
        return false;
      }
    }
    read
      || self.role.can_write()
      || (self.role == AuthRole::Operator
        && (path == "/api/v1/services" || path.starts_with("/api/v1/services/")))
  }

  pub fn anonymous_admin() -> Self {
    Self {
      scope: None,
      expires_at: None,
      csrf_token: None,
      name: "anonymous".into(),
      role: AuthRole::Admin,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenSpec {
  pub scope: Option<intrax_core::governance::ServiceScope>,
  pub expires_at: Option<u64>,
  pub name: String,
  pub role: AuthRole,
  pub token: String,
}

/// 共享鉴权状态：面板 tokens 可热更新，epoch 用于通知 WS 断开旧连接。
#[derive(Clone)]
pub struct AuthState {
  tokens: Arc<RwLock<Vec<TokenSpec>>>,
  external: Arc<RwLock<Option<ExternalAuthHook>>>,
  epoch: Arc<tokio::sync::watch::Sender<u64>>,
  on_failure: Option<AuthFailureHook>,
  throttle: Arc<Mutex<HashMap<IpAddr, FailureState>>>,
}

impl AuthState {
  pub fn new(token: Option<String>) -> Self {
    let (epoch, _) = tokio::sync::watch::channel(0u64);
    let tokens = token
      .filter(|t| !t.is_empty())
      .map(|t| {
        vec![TokenSpec {
          scope: None,
          expires_at: None,
          name: "admin".into(),
          role: AuthRole::Admin,
          token: t,
        }]
      })
      .unwrap_or_default();
    Self {
      tokens: Arc::new(RwLock::new(tokens)),
      external: Arc::new(RwLock::new(None)),
      epoch: Arc::new(epoch),
      on_failure: None,
      throttle: Arc::new(Mutex::new(HashMap::new())),
    }
  }

  pub fn with_tokens(tokens: Vec<TokenSpec>) -> Self {
    let (epoch, _) = tokio::sync::watch::channel(0u64);
    Self {
      tokens: Arc::new(RwLock::new(tokens)),
      external: Arc::new(RwLock::new(None)),
      epoch: Arc::new(epoch),
      on_failure: None,
      throttle: Arc::new(Mutex::new(HashMap::new())),
    }
  }

  pub fn with_failure_hook(mut self, hook: impl Fn(&str) + Send + Sync + 'static) -> Self {
    self.on_failure = Some(Arc::new(hook));
    self
  }

  pub fn token(&self) -> Option<String> {
    self
      .tokens
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .first()
      .map(|t| t.token.clone())
  }

  pub fn has_external(&self) -> bool {
    self
      .external
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .is_some()
  }

  pub fn is_required(&self) -> bool {
    self
      .external
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .is_some()
      || !self
        .tokens
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty()
  }

  pub fn invalidate_connections(&self) {
    self
      .epoch
      .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
  }

  pub fn set_external(&self, hook: Option<ExternalAuthHook>) {
    *self.external.write().unwrap_or_else(|e| e.into_inner()) = hook;
    self
      .epoch
      .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
  }

  pub fn set_tokens(&self, tokens: Vec<TokenSpec>) {
    *self.tokens.write().unwrap_or_else(|e| e.into_inner()) = tokens;
    self
      .throttle
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .clear();
    self
      .epoch
      .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
  }

  pub fn set_token(&self, token: Option<String>) {
    let tokens = token
      .filter(|t| !t.is_empty())
      .map(|t| {
        vec![TokenSpec {
          scope: None,
          expires_at: None,
          name: "admin".into(),
          role: AuthRole::Admin,
          token: t,
        }]
      })
      .unwrap_or_default();
    self.set_tokens(tokens);
  }

  fn authenticate(&self, header: Option<&str>, query: Option<&str>) -> Option<Principal> {
    let tokens = self.tokens.read().unwrap_or_else(|e| e.into_inner());
    let mut found = None;
    for t in tokens.iter() {
      if t.expires_at.is_some_and(|at| at <= unix_time()) {
        continue;
      }
      if token_ok(header, query, &t.token) && found.is_none() {
        found = Some(Principal {
          name: t.name.clone(),
          role: t.role,
          csrf_token: None,
          scope: t.scope.clone(),
          expires_at: t.expires_at,
        });
      }
    }
    found
  }

  pub fn principal_roles(&self) -> Vec<(String, AuthRole)> {
    self
      .tokens
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .iter()
      .map(|t| (t.name.clone(), t.role))
      .collect()
  }

  pub fn principal_list(&self) -> Vec<Principal> {
    self
      .tokens
      .read()
      .unwrap_or_else(|e| e.into_inner())
      .iter()
      .map(|t| Principal {
        name: t.name.clone(),
        role: t.role,
        csrf_token: None,
        scope: t.scope.clone(),
        expires_at: t.expires_at,
      })
      .collect()
  }

  pub fn epoch(&self) -> u64 {
    *self.epoch.borrow()
  }

  pub fn subscribe_epoch(&self) -> tokio::sync::watch::Receiver<u64> {
    self.epoch.subscribe()
  }

  fn report_failure(&self, path: &str) {
    if let Some(hook) = &self.on_failure {
      hook(path);
    }
  }

  fn blocked_for(&self, ip: IpAddr) -> Option<Duration> {
    let now = Instant::now();
    let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
    let st = map.get_mut(&ip)?;
    if let Some(until) = st.blocked_until {
      if until > now {
        return Some(until - now);
      }
      st.blocked_until = None;
      st.failures = 0;
      st.window_start = None;
    }
    if let Some(start) = st.window_start
      && now.duration_since(start) > AUTH_FAILURE_WINDOW
    {
      *st = FailureState::default();
    }
    None
  }

  fn record_failure(&self, ip: IpAddr) {
    let now = Instant::now();
    let mut map = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 4096 {
      map.retain(|_, st| {
        st.blocked_until.is_some_and(|until| until > now)
          || st
            .window_start
            .is_some_and(|start| now.duration_since(start) <= AUTH_FAILURE_WINDOW)
      });
    }
    let st = map.entry(ip).or_default();
    let within_window = st
      .window_start
      .is_some_and(|start| now.duration_since(start) <= AUTH_FAILURE_WINDOW);
    if !within_window {
      st.window_start = Some(now);
      st.failures = 0;
    }
    st.failures = st.failures.saturating_add(1);
    if st.failures >= AUTH_FAILURE_LIMIT {
      st.blocked_until = Some(now + AUTH_BLOCK_DURATION);
      st.failures = 0;
      st.window_start = None;
    }
  }

  fn record_success(&self, ip: IpAddr) {
    self
      .throttle
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .remove(&ip);
  }
}

fn peer_ip(req: &Request) -> IpAddr {
  req
    .extensions()
    .get::<ConnectInfo<SocketAddr>>()
    .map(|c| c.0.ip())
    .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn too_many_failures(remaining: Duration) -> Response {
  let secs = remaining.as_secs().max(1).to_string();
  (
    StatusCode::TOO_MANY_REQUESTS,
    [(header::RETRY_AFTER, secs)],
    "too many authentication failures",
  )
    .into_response()
}

impl From<Option<String>> for AuthState {
  fn from(token: Option<String>) -> Self {
    Self::new(token)
  }
}

#[derive(Embed)]
#[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
pub struct Assets;

pub fn serve_asset(path: &str) -> Option<Response> {
  let file = Assets::get(path)?;
  let mime = mime_guess::from_path(path).first_or_octet_stream();
  let cache = if path.starts_with("assets/") {
    "public, max-age=31536000, immutable"
  } else {
    "no-cache"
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
  // 根目录静态资源（manifest.webmanifest、icons/* 等）：存在则直接返回，否则回落 SPA。
  if let Some(path) = p.strip_prefix('/')
    && !path.is_empty()
    && let Some(resp) = serve_asset(path)
  {
    return resp;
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

/// 给 Router 叠加鉴权（保护 `/api`、`/ws`、`/metrics`；token=None 放行）。
/// 鉴权状态可热更新；中间件每次请求读取当前 token，并把 `AuthState` 注入请求扩展。
pub fn with_auth<S, A>(router: Router<S>, auth: A) -> Router<S>
where
  S: Clone + Send + Sync + 'static,
  A: Into<AuthState>,
{
  let auth: AuthState = auth.into();
  router.layer(axum::middleware::from_fn(
    move |mut req: Request, next: Next| {
      let auth = auth.clone();
      async move {
        req.extensions_mut().insert(auth.clone());
        let path = req.uri().path().to_string();
        if !is_protected(&path) {
          return next.run(req).await;
        }
        if !auth.is_required() {
          req.extensions_mut().insert(Principal::anonymous_admin());
          return next.run(req).await;
        }
        let ip = peer_ip(&req);
        if let Some(remaining) = auth.blocked_for(ip) {
          return too_many_failures(remaining);
        }
        let header = req
          .headers()
          .get(header::AUTHORIZATION)
          .and_then(|v| v.to_str().ok());
        let query = Query::<AuthQuery>::try_from_uri(req.uri())
          .ok()
          .and_then(|q| q.0.token);
        let principal = auth.authenticate(header, query.as_deref()).or_else(|| {
          let mut headers = req.headers().clone();
          if header.is_none()
            && let Some(token) = &query
          {
            let value = format!("Bearer {token}").parse().ok()?;
            headers.insert(header::AUTHORIZATION, value);
          }
          auth
            .external
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|hook| hook(&headers, req.method()))
        });
        if let Some(principal) = principal {
          auth.record_success(ip);
          req.extensions_mut().insert(principal.clone());
          if !principal.permits_request(req.method(), &path) {
            return (StatusCode::FORBIDDEN, "forbidden: insufficient permissions").into_response();
          }
          let expected_epoch = auth.epoch();
          let mut response = next.run(req).await;
          response
            .headers_mut()
            .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
          if path == "/api/v1/inspector/stream" {
            use futures_util::StreamExt;
            let mut epoch = auth.subscribe_epoch();
            let expires_at = principal.expires_at;
            let stop = async move {
              if *epoch.borrow() != expected_epoch {
                return;
              }
              let delay = expires_at.map(|at| Duration::from_secs(at.saturating_sub(unix_time())));
              if let Some(delay) = delay {
                tokio::select! { _ = epoch.changed() => {}, _ = tokio::time::sleep(delay) => {} }
              } else {
                let _ = epoch.changed().await;
              }
            };
            let (parts, body) = response.into_parts();
            response = Response::from_parts(
              parts,
              Body::from_stream(body.into_data_stream().take_until(stop)),
            );
          }
          response
        } else {
          auth.record_failure(ip);
          auth.report_failure(&path);
          if let Some(remaining) = auth.blocked_for(ip) {
            return too_many_failures(remaining);
          }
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

  #[tokio::test]
  async fn scoped_operator_and_expiration_guard_every_route() {
    use tower::ServiceExt;
    let scope = intrax_core::governance::ServiceScope {
      services: vec!["web".into()],
      ..Default::default()
    };
    let app = with_auth(
      Router::new()
        .route(
          "/api/v1/services",
          get(|| async { "ok" }).post(|| async { "ok" }),
        )
        .route(
          "/api/v1/services/import",
          axum::routing::post(|| async { "ok" }),
        )
        .route(
          "/api/v1/services/web/publish",
          axum::routing::post(|| async { "ok" }),
        )
        .route("/metrics", get(|| async { "secret" }))
        .route("/ws", get(|| async { "secret" })),
      AuthState::with_tokens(vec![
        TokenSpec {
          name: "operator".into(),
          role: AuthRole::Operator,
          token: "valid".into(),
          scope: Some(scope.clone()),
          expires_at: None,
        },
        TokenSpec {
          name: "expired".into(),
          role: AuthRole::Admin,
          token: "expired".into(),
          scope: None,
          expires_at: Some(1),
        },
        TokenSpec {
          name: "viewer".into(),
          role: AuthRole::Viewer,
          token: "viewer".into(),
          scope: Some(scope),
          expires_at: None,
        },
      ]),
    );
    for (method, path, token, expected) in [
      ("GET", "/api/v1/services", "valid", 200),
      ("POST", "/api/v1/services", "valid", 200),
      ("POST", "/api/v1/services/web/publish", "valid", 200),
      ("POST", "/api/v1/services/web/publish", "viewer", 403),
      ("POST", "/api/v1/services/import", "valid", 403),
      ("GET", "/metrics", "valid", 403),
      ("GET", "/ws", "valid", 403),
      ("GET", "/api/v1/services", "expired", 401),
      ("POST", "/api/v1/services", "viewer", 403),
    ] {
      let response = app
        .clone()
        .oneshot(
          axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
      assert_eq!(response.status().as_u16(), expected, "{method} {path}");
    }
  }

  #[tokio::test]
  async fn credential_rotation_closes_an_existing_inspector_stream() {
    use tower::ServiceExt;
    let auth = AuthState::new(Some("old".into()));
    let app = with_auth(
      Router::new().route(
        "/api/v1/inspector/stream",
        get(|| async {
          Body::from_stream(futures_util::stream::pending::<
            Result<axum::body::Bytes, std::io::Error>,
          >())
        }),
      ),
      auth.clone(),
    );
    let response = app
      .oneshot(
        axum::http::Request::builder()
          .uri("/api/v1/inspector/stream")
          .header(header::AUTHORIZATION, "Bearer old")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    auth.set_token(Some("new".into()));
    let body = tokio::time::timeout(
      Duration::from_secs(1),
      axum::body::to_bytes(response.into_body(), 1024),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(body.is_empty());
  }

  #[test]
  fn embedded_index_exists() {
    assert!(
      Assets::get("index.html").is_some(),
      "web/dist/index.html 未嵌入"
    );
  }

  #[tokio::test]
  async fn manifest_and_icons_are_embedded_and_served_before_spa_fallback() {
    use tower::ServiceExt;

    assert!(
      Assets::get("manifest.webmanifest").is_some(),
      "web/dist/manifest.webmanifest 未嵌入"
    );
    let app = with_assets(Router::new());
    let get = |uri: &str| {
      let app = app.clone();
      let uri = uri.to_string();
      async move {
        app
          .oneshot(
            axum::http::Request::builder()
              .uri(uri)
              .body(Body::empty())
              .unwrap(),
          )
          .await
          .unwrap()
      }
    };

    let resp = get("/manifest.webmanifest").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "application/manifest+json"
    );
    assert_eq!(
      resp.headers().get(header::CACHE_CONTROL).unwrap(),
      "no-cache"
    );
    let body = axum::body::to_bytes(resp.into_body(), 10_000)
      .await
      .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("/icons/icon-192.png"), "text={text}");

    let resp = get("/icons/icon-192.png").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp.headers().get(header::CONTENT_TYPE).unwrap(),
      "image/png"
    );

    // 未知前端路由仍回落 index.html
    let resp = get("/tunnels/overview").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
      resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/html")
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
    assert!(!is_protected("/observability"));
    assert!(is_protected("/api/v1/status"));
    assert!(is_protected("/ws"));
    assert!(!is_protected("/assets/x.js"));
    assert!(!is_protected("/"));
  }

  #[tokio::test]
  async fn auth_state_rotation_invalidates_old_token_and_bumps_epoch() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    let auth = AuthState::new(Some("old".into()));
    let epoch0 = auth.epoch();
    let app = with_auth(
      Router::new().route("/api/v1/x", get(|| async { "ok" })),
      auth.clone(),
    );
    let status = |app: axum::Router, header: Option<&str>| {
      let header = header.map(str::to_string);
      async move {
        let mut req = Request::builder().uri("/api/v1/x");
        if let Some(h) = header {
          req = req.header("authorization", h);
        }
        app
          .oneshot(req.body(Body::empty()).unwrap())
          .await
          .unwrap()
          .status()
      }
    };
    assert_eq!(
      status(app.clone(), Some("Bearer old")).await,
      StatusCode::OK
    );
    auth.set_token(Some("new".into()));
    assert_eq!(auth.epoch(), epoch0 + 1);
    assert_eq!(
      status(app.clone(), Some("Bearer old")).await,
      StatusCode::UNAUTHORIZED
    );
    assert_eq!(
      status(app.clone(), Some("Bearer new")).await,
      StatusCode::OK
    );
    // 轮换到 None 后放行（仅限 loopback 开发场景）
    auth.set_token(None);
    assert_eq!(status(app, None).await, StatusCode::OK);
  }

  #[tokio::test]
  async fn auth_failure_hook_receives_path() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use std::sync::Mutex;
    use tower::ServiceExt;

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let auth = AuthState::new(Some("t".into())).with_failure_hook(move |p| {
      seen2.lock().unwrap().push(p.to_string());
    });
    let app = with_auth(
      Router::new().route("/metrics", get(|| async { "ok" })),
      auth,
    );
    let resp = app
      .oneshot(
        Request::builder()
          .uri("/metrics")
          .body(Body::empty())
          .unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(seen.lock().unwrap().as_slice(), ["/metrics"]);
  }

  #[tokio::test]
  async fn auth_failure_rate_limits_per_ip_and_clears_on_rotation() {
    use axum::http::Request;
    use axum::routing::get;
    use tower::ServiceExt;

    let auth = AuthState::new(Some("t".into()));
    let app = with_auth(
      Router::new().route("/api/v1/x", get(|| async { "ok" })),
      auth.clone(),
    );
    let attempt = |ip: IpAddr, token: Option<&str>| {
      let app = app.clone();
      let token = token.map(str::to_string);
      async move {
        let mut req = Request::builder().uri("/api/v1/x");
        if let Some(t) = token {
          req = req.header("authorization", format!("Bearer {t}"));
        }
        let mut req = req.body(Body::empty()).unwrap();
        req
          .extensions_mut()
          .insert(ConnectInfo(SocketAddr::new(ip, 12345)));
        app.oneshot(req).await.unwrap()
      }
    };
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    for _ in 0..AUTH_FAILURE_LIMIT - 1 {
      assert_eq!(
        attempt(ip1, Some("bad")).await.status(),
        StatusCode::UNAUTHORIZED
      );
    }
    let blocked = attempt(ip1, Some("bad")).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(header::RETRY_AFTER));
    // 封禁期间即使 token 正确也返回 429
    assert_eq!(
      attempt(ip1, Some("t")).await.status(),
      StatusCode::TOO_MANY_REQUESTS
    );
    // 其他来源 IP 不受影响
    assert_eq!(attempt(ip2, Some("t")).await.status(), StatusCode::OK);
    assert_eq!(
      attempt(ip2, Some("bad")).await.status(),
      StatusCode::UNAUTHORIZED
    );
    // 轮换 token 清除限速状态
    auth.set_token(Some("new".into()));
    assert_eq!(attempt(ip1, Some("new")).await.status(), StatusCode::OK);
  }

  #[tokio::test]
  async fn auth_roles_enforce_admin_for_writes_and_expose_principal() {
    use axum::Extension;
    use axum::http::Request;
    use axum::routing::{get, post};
    use tower::ServiceExt;

    let auth = AuthState::with_tokens(vec![
      TokenSpec {
        scope: None,
        expires_at: None,
        name: "viewer1".into(),
        role: AuthRole::Viewer,
        token: "v".into(),
      },
      TokenSpec {
        scope: None,
        expires_at: None,
        name: "admin1".into(),
        role: AuthRole::Admin,
        token: "a".into(),
      },
    ]);
    let app = with_auth(
      Router::new()
        .route(
          "/api/v1/whoami",
          get(|Extension(p): Extension<Principal>| async move { axum::Json(p) }),
        )
        .route("/api/v1/mutate", post(|| async { "ok" })),
      auth,
    );
    let call = |method: &str, uri: &str, token: Option<&str>| {
      let app = app.clone();
      let method = method.to_string();
      let uri = uri.to_string();
      let token = token.map(str::to_string);
      async move {
        let mut req = Request::builder().method(method.as_str()).uri(uri);
        if let Some(t) = token {
          req = req.header("authorization", format!("Bearer {t}"));
        }
        app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
      }
    };
    assert_eq!(
      call("GET", "/api/v1/whoami", Some("v")).await.status(),
      StatusCode::OK
    );
    let body = call("GET", "/api/v1/whoami", Some("v")).await.into_body();
    let bytes = axum::body::to_bytes(body, 1024).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("\"name\":\"viewer1\""), "text={text}");
    assert!(text.contains("\"role\":\"viewer\""), "text={text}");
    assert_eq!(
      call("POST", "/api/v1/mutate", Some("v")).await.status(),
      StatusCode::FORBIDDEN
    );
    assert_eq!(
      call("POST", "/api/v1/mutate", Some("a")).await.status(),
      StatusCode::OK
    );
    assert_eq!(
      call("GET", "/api/v1/whoami", Some("bad")).await.status(),
      StatusCode::UNAUTHORIZED
    );
  }
}

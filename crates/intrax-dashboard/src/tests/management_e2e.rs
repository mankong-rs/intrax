use super::*;
use crate::mock_idp::MockIdp;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt;

async fn request(
  app: &Router,
  method: &str,
  path: &str,
  cookie: &str,
  origin: &str,
  csrf: &str,
) -> Response {
  app
    .clone()
    .oneshot(
      Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, origin)
        .header("x-csrf-token", csrf)
        .header(header::HOST, "internal.example.com")
        .header("x-forwarded-host", "untrusted.example.com")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap()
}
async fn get(app: &Router, path: &str, cookie: &str) -> Response {
  request(app, "GET", path, cookie, "", "").await
}
fn secure_cookie(response: &Response) -> String {
  let value = response.headers()[header::SET_COOKIE].to_str().unwrap();
  for attr in ["; HttpOnly", "; Secure", "; SameSite=Lax", "; Path=/"] {
    assert!(value.contains(attr));
  }
  value.split(';').next().unwrap().into()
}
async fn login(app: &Router, idp: &MockIdp, group: &str) -> Response {
  let redirect = get(app, "/auth/oidc/login", "").await;
  assert_eq!(redirect.status(), StatusCode::SEE_OTHER);
  let location = redirect.headers()[header::LOCATION].to_str().unwrap();
  let q = intrax_control::oidc::parse_query_map(location.split_once('?').map(|(_, q)| q));
  assert_eq!(
    q["redirect_uri"],
    "https://console.example.com/auth/oidc/callback"
  );
  idp.set_login(
    q["code_challenge"].clone(),
    q["nonce"].clone(),
    "user@example.com",
    &[group],
  );
  let callback = format!("/auth/oidc/callback?state={}&code=test-code", q["state"]);
  let count = idp.token_requests();
  assert_eq!(
    get(app, &callback, "intrax_admin_login=wrong")
      .await
      .status(),
    StatusCode::BAD_REQUEST
  );
  assert_eq!(count, idp.token_requests());
  get(app, &callback, &secure_cookie(&redirect)).await
}

#[tokio::test]
async fn management_oidc_login_csrf_logout_and_role_changes() {
  let idp = MockIdp::start().await;
  let cfg = DashboardConfig {
    public_url: "https://console.example.com".into(),
    oidc: intrax_core::config::OidcConfig {
      enabled: true,
      issuer_url: idp.issuer().into(),
      client_id: "client-1".into(),
      ..Default::default()
    },
    bindings: vec![DashboardBinding {
      name: "ops".into(),
      subject: None,
      group: Some("devs".into()),
      role: intrax_core::config::DashboardRole::Admin,
      scope: None,
    }],
  };
  cfg.validate().unwrap();
  let auth = AuthState::new(Some("recovery".into()));
  let mut s = state(None, None);
  let manager = management_auth::ManagementAuth::new(cfg.clone());
  manager.install(&auth);
  s.management = manager.clone();
  let app = dashboard_router(s, auth.clone());
  assert_eq!(
    login(&app, &idp, "guests").await.status(),
    StatusCode::FORBIDDEN
  );
  let session = login(&app, &idp, "devs").await;
  assert_eq!(session.status(), StatusCode::SEE_OTHER);
  let cookie = secure_cookie(&session);
  let me = "/api/v1/auth/me";
  let response = get(&app, me, &cookie).await;
  assert_eq!(response.status(), StatusCode::OK);
  let user: serde_json::Value = serde_json::from_slice(
    &axum::body::to_bytes(response.into_body(), 4096)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(user["name"], "ops");
  assert_eq!(user["role"], "admin");
  let csrf = user["csrf_token"].as_str().unwrap();
  let logout = "/auth/oidc/logout";
  for (origin, token) in [
    ("https://other.example.com", csrf),
    (cfg.public_url.as_str(), "wrong"),
  ] {
    assert_eq!(
      request(&app, "POST", logout, &cookie, origin, token)
        .await
        .status(),
      StatusCode::FORBIDDEN
    );
  }
  assert_eq!(
    request(&app, "POST", logout, &cookie, &cfg.public_url, csrf)
      .await
      .status(),
    StatusCode::NO_CONTENT
  );
  assert_eq!(
    get(&app, me, &cookie).await.status(),
    StatusCode::UNAUTHORIZED
  );
  let cookie = secure_cookie(&login(&app, &idp, "devs").await);
  assert_eq!(get(&app, me, &cookie).await.status(), StatusCode::OK);
  let mut next = cfg;
  next.bindings[0].role = intrax_core::config::DashboardRole::Viewer;
  manager.configure(next, &auth);
  assert_eq!(
    get(&app, me, &cookie).await.status(),
    StatusCode::UNAUTHORIZED
  );
  let cookie = secure_cookie(&login(&app, &idp, "devs").await);
  assert_eq!(
    get(&app, "/api/v1/auth/bindings", &cookie).await.status(),
    StatusCode::FORBIDDEN
  );
}

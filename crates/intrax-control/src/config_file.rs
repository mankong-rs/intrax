use intrax_core::config::{
  AccessConfig, AcmeChallengeType, AcmeConfig, AlertsConfig, AuthConfig, AuthMode, CapacityConfig,
  CookieSecureMode, DEFAULT_AUDIT_MAX_BYTES, DEFAULT_AUDIT_MAX_FILES, DEFAULT_DATA_MUX_CONNECTIONS,
  DEFAULT_DATA_MUX_STREAMS, DEFAULT_ENROLLMENT_CERT_VALIDITY_DAYS,
  DEFAULT_ENROLLMENT_HANDSHAKE_TIMEOUT_SECS, DEFAULT_ENROLLMENT_MAX_CONNECTIONS,
  DEFAULT_ENROLLMENT_MAX_TOKENS, DEFAULT_ENROLLMENT_TOKEN_TTL_SECS,
  DEFAULT_FAILOVER_AFTER_FAILURES, DEFAULT_FAILOVER_BACKOFF_MAX_SECS,
  DEFAULT_LOCAL_DIAL_TIMEOUT_SECS, DEFAULT_ROTATION_CHECK_INTERVAL_SECS,
  DEFAULT_ROTATION_RENEW_BEFORE_DAYS, DashboardRole, DashboardTokenConfig, DataMuxMode,
  DnsProviderKind, EnrollmentConfig, FailbackMode, HealthHttpVersion, HealthMethod, HealthScheme,
  Http2Config, Http3Config, IdentityBind, IdentityConfig, InspectorConfig, LbConfig, LbStrategy,
  LbTunnelHealthConfig, LimitsConfig, LinuxConfig, LinuxToggle, OidcConfig, Rfc2136Config,
  Rfc2136TsigAlgorithm, RotationConfig, ServerEndpoint, ShareConfig, TelemetryConfig,
  TraceContextMode, TunnelAccessRule, UpstreamPoolConfig, UpstreamPoolToggle, UpstreamScheme,
};
use intrax_core::{
  ClientConfig, DataTransport, FlowRoutingPolicy, IntraxError, ServerConfig, TrafficClass,
  Transport, TunnelSpec, TunnelType,
};
use serde::Deserialize;

fn default_transport() -> String {
  "tcp".into()
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LinuxToml {
  #[serde(default)]
  pub ktls: Option<String>,
  #[serde(default)]
  pub zero_copy: Option<String>,
}

fn parse_linux_toggle(field: &str, value: Option<String>) -> Result<LinuxToggle, String> {
  match value {
    None => Ok(LinuxToggle::default()),
    Some(v) => {
      LinuxToggle::parse(&v).ok_or_else(|| format!("unknown linux.{field} {v} (expected auto|off)"))
    }
  }
}

fn parse_linux(t: LinuxToml) -> Result<LinuxConfig, String> {
  Ok(LinuxConfig {
    ktls: parse_linux_toggle("ktls", t.ktls)?,
    zero_copy: parse_linux_toggle("zero_copy", t.zero_copy)?,
  })
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AlertsToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub webhook_url: Option<String>,
  #[serde(default)]
  pub webhook_timeout_secs: Option<u64>,
  #[serde(default)]
  pub webhook_secret_env: Option<String>,
  #[serde(default)]
  pub min_interval_secs: Option<u64>,
  #[serde(default)]
  pub cert_warn_days: Option<u32>,
  #[serde(default)]
  pub lb_transitions: Option<bool>,
  #[serde(default)]
  pub lb_min_interval_secs: Option<u64>,
  #[serde(default)]
  pub smtp_host: Option<String>,
  #[serde(default)]
  pub smtp_port: Option<u16>,
  #[serde(default)]
  pub smtp_from: Option<String>,
  #[serde(default)]
  pub smtp_to: Vec<String>,
  #[serde(default)]
  pub smtp_username: Option<String>,
  #[serde(default)]
  pub smtp_password_env: Option<String>,
  #[serde(default)]
  pub smtp_password_file: Option<String>,
  #[serde(default)]
  pub smtp_tls: Option<String>,
}

fn parse_alerts(t: AlertsToml) -> AlertsConfig {
  let d = AlertsConfig::default();
  AlertsConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    webhook_url: t.webhook_url,
    webhook_timeout_secs: t.webhook_timeout_secs.unwrap_or(d.webhook_timeout_secs),
    webhook_secret_env: t.webhook_secret_env,
    min_interval_secs: t.min_interval_secs.unwrap_or(d.min_interval_secs),
    cert_warn_days: t.cert_warn_days.unwrap_or(d.cert_warn_days),
    smtp_host: t.smtp_host,
    smtp_port: t.smtp_port.unwrap_or(d.smtp_port),
    smtp_from: t.smtp_from,
    smtp_to: t.smtp_to,
    smtp_username: t.smtp_username,
    smtp_password_env: t.smtp_password_env,
    smtp_password_file: t.smtp_password_file,
    smtp_tls: t.smtp_tls.unwrap_or(d.smtp_tls),
    lb_transitions: t.lb_transitions.unwrap_or(d.lb_transitions),
    lb_min_interval_secs: t.lb_min_interval_secs.unwrap_or(d.lb_min_interval_secs),
  }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IdentityToml {
  #[serde(default)]
  pub bind: Option<String>,
  #[serde(default)]
  pub clients: std::collections::BTreeMap<String, IdentityClientToml>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityClientToml {
  pub fingerprint_sha256: String,
}

fn parse_identity(t: IdentityToml) -> Result<IdentityConfig, String> {
  let bind = match t.bind {
    None => IdentityBind::default(),
    Some(v) => IdentityBind::parse(&v)
      .ok_or_else(|| format!("unknown identity.bind {v} (expected off|warn|enforce)"))?,
  };
  let clients = t
    .clients
    .into_iter()
    .map(|(id, c)| (id, c.fingerprint_sha256))
    .collect();
  let config = IdentityConfig { bind, clients };
  config.validate().map_err(|e| e.to_string())?;
  Ok(config)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DashboardToml {
  #[serde(default)]
  pub public_url: String,
  #[serde(default)]
  pub oidc: OidcToml,
  #[serde(default)]
  pub bindings: Vec<intrax_core::governance::DashboardBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardTokenToml {
  #[serde(default)]
  pub scope: Option<intrax_core::governance::ServiceScope>,
  #[serde(default)]
  pub expires_at: Option<u64>,
  pub name: String,
  pub role: String,
  pub token: String,
}

fn parse_dashboard_tokens(
  tokens: Vec<DashboardTokenToml>,
) -> Result<Vec<DashboardTokenConfig>, String> {
  let mut out = Vec::with_capacity(tokens.len());
  for t in tokens {
    let role = DashboardRole::parse(&t.role).ok_or_else(|| {
      format!(
        "unknown dashboard_tokens role {} (expected viewer|operator|admin)",
        t.role
      )
    })?;
    out.push(DashboardTokenConfig {
      name: t.name,
      scope: t.scope,
      expires_at: t.expires_at,
      role,
      token: t.token,
    });
  }
  Ok(out)
}

fn parse_data_mux(mode: Option<String>) -> Result<DataMuxMode, String> {
  match mode {
    None => Ok(DataMuxMode::default()),
    Some(v) => {
      DataMuxMode::parse(&v).ok_or_else(|| format!("unknown data_mux {v} (expected off|auto)"))
    }
  }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthToml {
  #[serde(default)]
  pub mode: Option<String>,
  #[serde(default)]
  pub registry_file: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AcmeToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub domains: Vec<String>,
  #[serde(default)]
  pub email: Option<String>,
  #[serde(default)]
  pub directory_url: Option<String>,
  #[serde(default)]
  pub storage_dir: Option<String>,
  #[serde(default)]
  pub renew_before_days: Option<u32>,
  #[serde(default)]
  pub check_interval_secs: Option<u64>,
  #[serde(default)]
  pub timeout_secs: Option<u64>,
  #[serde(default)]
  pub eab_kid: Option<String>,
  #[serde(default)]
  pub eab_hmac_env: Option<String>,
  #[serde(default)]
  pub challenge: Option<String>,
  #[serde(default)]
  pub dns_hook: Option<String>,
  #[serde(default)]
  pub dns_propagation_secs: Option<u64>,
  #[serde(default)]
  pub dns_hook_timeout_secs: Option<u64>,
  #[serde(default)]
  pub dns_provider: Option<String>,
  #[serde(default)]
  pub dns_timeout_secs: Option<u64>,
  #[serde(default)]
  pub dns: Option<AcmeDnsToml>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AcmeDnsToml {
  #[serde(default)]
  pub zone: Option<String>,
  #[serde(default)]
  pub rfc2136: Option<AcmeRfc2136Toml>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AcmeRfc2136Toml {
  #[serde(default)]
  pub server: Option<String>,
  #[serde(default)]
  pub tsig_key_name: Option<String>,
  #[serde(default)]
  pub tsig_algorithm: Option<String>,
  #[serde(default)]
  pub tsig_secret_env: Option<String>,
  #[serde(default)]
  pub ttl: Option<u32>,
}

fn parse_acme(t: AcmeToml) -> Result<AcmeConfig, String> {
  let d = AcmeConfig::default();
  let challenge = match t.challenge.as_deref() {
    None => d.challenge,
    Some(v) => AcmeChallengeType::parse(v)
      .ok_or_else(|| format!("unknown acme.challenge {v} (expected http-01|dns-01)"))?,
  };
  let dns_provider = match t.dns_provider.as_deref() {
    None => d.dns_provider,
    Some(v) => DnsProviderKind::parse(v).ok_or_else(|| {
      format!("unknown acme.dns_provider {v} (expected hook|cloudflare|alidns|dnspod|rfc2136)")
    })?,
  };
  let (dns_zone, rfc2136) = match t.dns {
    Some(dn) => {
      let rfc = match dn.rfc2136 {
        Some(r) => {
          let algorithm = match r.tsig_algorithm.as_deref() {
            None => Rfc2136TsigAlgorithm::default(),
            Some(v) => Rfc2136TsigAlgorithm::parse(v).ok_or_else(|| {
              format!("unknown acme.dns.rfc2136.tsig_algorithm {v} (expected hmac-sha1|hmac-sha256|hmac-sha512)")
            })?,
          };
          Some(Rfc2136Config {
            server: r.server.unwrap_or_default(),
            tsig_key_name: r.tsig_key_name.unwrap_or_default(),
            tsig_algorithm: algorithm,
            tsig_secret_env: r.tsig_secret_env.unwrap_or_default(),
            ttl: r.ttl.unwrap_or(60),
          })
        }
        None => None,
      };
      (dn.zone.filter(|z| !z.is_empty()), rfc)
    }
    None => (None, None),
  };
  let cfg = AcmeConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    domains: t.domains,
    email: t.email,
    directory_url: t.directory_url.unwrap_or(d.directory_url),
    storage_dir: t.storage_dir.unwrap_or(d.storage_dir),
    renew_before_days: t.renew_before_days.unwrap_or(d.renew_before_days),
    check_interval_secs: t.check_interval_secs.unwrap_or(d.check_interval_secs),
    timeout_secs: t.timeout_secs.unwrap_or(d.timeout_secs),
    eab_kid: t.eab_kid,
    eab_hmac_env: t.eab_hmac_env,
    challenge,
    dns_hook: t.dns_hook,
    dns_propagation_secs: t.dns_propagation_secs.unwrap_or(d.dns_propagation_secs),
    dns_hook_timeout_secs: t.dns_hook_timeout_secs.unwrap_or(d.dns_hook_timeout_secs),
    dns_provider,
    dns_timeout_secs: t.dns_timeout_secs.unwrap_or(d.dns_timeout_secs),
    dns_zone,
    rfc2136,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TelemetryToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub otlp_endpoint: Option<String>,
  #[serde(default)]
  pub service_name: Option<String>,
  #[serde(default)]
  pub headers_env: Option<String>,
  #[serde(default)]
  pub interval_secs: Option<u64>,
  #[serde(default)]
  pub timeout_secs: Option<u64>,
  #[serde(default)]
  pub trace_context: Option<String>,
}

fn parse_telemetry(t: TelemetryToml) -> Result<TelemetryConfig, String> {
  let d = TelemetryConfig::default();
  let trace_context = match t.trace_context.as_deref() {
    None => d.trace_context,
    Some(v) => TraceContextMode::parse(v).ok_or_else(|| {
      format!("unknown telemetry.trace_context {v} (expected off|propagate|generate)")
    })?,
  };
  let cfg = TelemetryConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    otlp_endpoint: t.otlp_endpoint,
    service_name: t.service_name,
    headers_env: t.headers_env,
    interval_secs: t.interval_secs.unwrap_or(d.interval_secs),
    timeout_secs: t.timeout_secs.unwrap_or(d.timeout_secs),
    trace_context,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Http2Toml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub enable_h2c: Option<bool>,
  #[serde(default)]
  pub max_concurrent_streams: Option<u32>,
  #[serde(default)]
  pub max_header_list_size: Option<u32>,
  #[serde(default)]
  pub upstream_handshake_timeout_secs: Option<u64>,
  #[serde(default)]
  pub enable_connect_protocol: Option<bool>,
  #[serde(default)]
  pub websocket_idle_timeout_secs: Option<u64>,
  #[serde(default)]
  pub enable_connect_tunnel: Option<bool>,
}

fn parse_http2(t: Http2Toml) -> Result<Http2Config, String> {
  let d = Http2Config::default();
  let cfg = Http2Config {
    enabled: t.enabled.unwrap_or(d.enabled),
    enable_h2c: t.enable_h2c.unwrap_or(d.enable_h2c),
    max_concurrent_streams: t.max_concurrent_streams.unwrap_or(d.max_concurrent_streams),
    max_header_list_size: t.max_header_list_size.unwrap_or(d.max_header_list_size),
    upstream_handshake_timeout_secs: t
      .upstream_handshake_timeout_secs
      .unwrap_or(d.upstream_handshake_timeout_secs),
    enable_connect_protocol: t
      .enable_connect_protocol
      .unwrap_or(d.enable_connect_protocol),
    websocket_idle_timeout_secs: t
      .websocket_idle_timeout_secs
      .unwrap_or(d.websocket_idle_timeout_secs),
    enable_connect_tunnel: t.enable_connect_tunnel.unwrap_or(d.enable_connect_tunnel),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Http3Toml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub port: Option<u16>,
  #[serde(default)]
  pub max_concurrent_streams: Option<u32>,
  #[serde(default)]
  pub max_connections: Option<u32>,
  #[serde(default)]
  pub idle_timeout_secs: Option<u64>,
  #[serde(default)]
  pub advertise_alt_svc: Option<bool>,
}

fn parse_http3(t: Http3Toml) -> Result<Http3Config, String> {
  let d = Http3Config::default();
  let cfg = Http3Config {
    enabled: t.enabled.unwrap_or(d.enabled),
    port: t.port.unwrap_or(d.port),
    max_concurrent_streams: t.max_concurrent_streams.unwrap_or(d.max_concurrent_streams),
    max_connections: t.max_connections.unwrap_or(d.max_connections),
    idle_timeout_secs: t.idle_timeout_secs.unwrap_or(d.idle_timeout_secs),
    advertise_alt_svc: t.advertise_alt_svc.unwrap_or(d.advertise_alt_svc),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LbTunnelHealthToml {
  #[serde(default)]
  pub health_path: Option<String>,
  #[serde(default)]
  pub health_expected_status_min: Option<u16>,
  #[serde(default)]
  pub health_expected_status_max: Option<u16>,
  #[serde(default)]
  pub health_http_version: Option<String>,
  #[serde(default)]
  pub health_scheme: Option<String>,
  #[serde(default)]
  pub health_host: Option<String>,
  #[serde(default)]
  pub health_method: Option<String>,
  #[serde(default)]
  pub health_grpc_service: Option<String>,
}

fn parse_health_http_version(value: Option<String>) -> Result<HealthHttpVersion, String> {
  match value.as_deref() {
    None | Some("auto") => Ok(HealthHttpVersion::Auto),
    Some("http1") => Ok(HealthHttpVersion::Http1),
    Some("h2") => Ok(HealthHttpVersion::H2),
    Some(other) => Err(format!(
      "health_http_version must be auto|http1|h2 (got {other:?})"
    )),
  }
}

fn parse_health_scheme(value: Option<String>) -> Result<HealthScheme, String> {
  match value.as_deref() {
    None | Some("http") => Ok(HealthScheme::Http),
    Some("https") => Ok(HealthScheme::Https),
    Some(other) => Err(format!("health_scheme must be http|https (got {other:?})")),
  }
}

fn parse_health_method(value: Option<String>) -> Result<HealthMethod, String> {
  match value.as_deref() {
    None | Some("GET") => Ok(HealthMethod::Get),
    Some("HEAD") => Ok(HealthMethod::Head),
    Some(other) => Err(format!("health_method must be GET|HEAD (got {other:?})")),
  }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LbToml {
  #[serde(default)]
  pub strategy: Option<String>,
  #[serde(default)]
  pub max_members: Option<u32>,
  #[serde(default)]
  pub failure_threshold: Option<u32>,
  #[serde(default)]
  pub cooldown_secs: Option<u64>,
  #[serde(default)]
  pub health_interval_secs: Option<u64>,
  #[serde(default)]
  pub health_timeout_secs: Option<u64>,
  #[serde(default)]
  pub health_success_threshold: Option<u32>,
  #[serde(default)]
  pub tunnels: std::collections::BTreeMap<String, LbTunnelHealthToml>,
}

fn parse_lb(t: LbToml) -> Result<LbConfig, String> {
  let d = LbConfig::default();
  let strategy = match t.strategy.as_deref() {
    None => d.strategy,
    Some(v) => LbStrategy::parse(v)
      .ok_or_else(|| format!("unknown lb.strategy {v} (expected round_robin|least_connections)"))?,
  };
  let tunnels = t
    .tunnels
    .into_iter()
    .map(|(id, h)| {
      let hd = LbTunnelHealthConfig::default();
      let health_http_version = parse_health_http_version(h.health_http_version)
        .map_err(|e| format!("lb.tunnels.{id}: {e}"))?;
      let health_scheme =
        parse_health_scheme(h.health_scheme).map_err(|e| format!("lb.tunnels.{id}: {e}"))?;
      let health_method =
        parse_health_method(h.health_method).map_err(|e| format!("lb.tunnels.{id}: {e}"))?;
      let health_grpc_service = h.health_grpc_service.filter(|s| !s.is_empty());
      Ok((
        id,
        LbTunnelHealthConfig {
          health_path: h.health_path,
          health_expected_status_min: h
            .health_expected_status_min
            .unwrap_or(hd.health_expected_status_min),
          health_expected_status_max: h
            .health_expected_status_max
            .unwrap_or(hd.health_expected_status_max),
          health_http_version,
          health_scheme,
          health_host: h.health_host,
          health_method,
          health_grpc_service,
        },
      ))
    })
    .collect::<Result<std::collections::BTreeMap<_, _>, String>>()?;
  let cfg = LbConfig {
    strategy,
    max_members: t.max_members.unwrap_or(d.max_members),
    failure_threshold: t.failure_threshold.unwrap_or(d.failure_threshold),
    cooldown_secs: t.cooldown_secs.unwrap_or(d.cooldown_secs),
    health_interval_secs: t.health_interval_secs.unwrap_or(d.health_interval_secs),
    health_timeout_secs: t.health_timeout_secs.unwrap_or(d.health_timeout_secs),
    health_success_threshold: t
      .health_success_threshold
      .unwrap_or(d.health_success_threshold),
    tunnels,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ShareToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub registry_file: Option<String>,
  #[serde(default)]
  pub max_ttl_secs: Option<u64>,
  #[serde(default)]
  pub session_ttl_secs: Option<u64>,
  #[serde(default)]
  pub max_sessions: Option<usize>,
  #[serde(default)]
  pub cookie_secure: Option<String>,
  #[serde(default)]
  pub public_http_port: Option<u16>,
  #[serde(default)]
  pub public_https_port: Option<u16>,
}

fn parse_share(t: ShareToml) -> Result<ShareConfig, String> {
  let d = ShareConfig::default();
  let cookie_secure = match t.cookie_secure.as_deref() {
    None => d.cookie_secure,
    Some(v) => CookieSecureMode::parse(v)
      .ok_or_else(|| format!("unknown share.cookie_secure {v} (expected auto|always|never)"))?,
  };
  let cfg = ShareConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    registry_file: t.registry_file.unwrap_or(d.registry_file),
    max_ttl_secs: t.max_ttl_secs.unwrap_or(d.max_ttl_secs),
    session_ttl_secs: t.session_ttl_secs.unwrap_or(d.session_ttl_secs),
    max_sessions: t.max_sessions.unwrap_or(d.max_sessions),
    cookie_secure,
    public_http_port: t.public_http_port.or(d.public_http_port),
    public_https_port: t.public_https_port.or(d.public_https_port),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct InspectorToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub max_events: Option<usize>,
  #[serde(default)]
  pub capture_headers: Option<bool>,
  #[serde(default)]
  pub strip_query: Option<bool>,
}

fn parse_inspector(t: InspectorToml) -> Result<InspectorConfig, String> {
  let d = InspectorConfig::default();
  let cfg = InspectorConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    max_events: t.max_events.unwrap_or(d.max_events),
    capture_headers: t.capture_headers.unwrap_or(d.capture_headers),
    strip_query: t.strip_query.unwrap_or(d.strip_query),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OidcToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub issuer_url: Option<String>,
  #[serde(default)]
  pub client_id: Option<String>,
  #[serde(default)]
  pub client_secret_env: Option<String>,
  #[serde(default)]
  pub scopes: Option<Vec<String>>,
  #[serde(default)]
  pub allowed_emails: Option<Vec<String>>,
  #[serde(default)]
  pub allowed_domains: Option<Vec<String>>,
  #[serde(default)]
  pub allowed_groups: Option<Vec<String>>,
  #[serde(default)]
  pub groups_claim: Option<String>,
  #[serde(default)]
  pub session_ttl_secs: Option<u64>,
  #[serde(default)]
  pub max_sessions: Option<usize>,
  #[serde(default)]
  pub cookie_secure: Option<String>,
}

fn parse_oidc(t: OidcToml) -> Result<OidcConfig, String> {
  let d = OidcConfig::default();
  let cookie_secure = match t.cookie_secure.as_deref() {
    None => d.cookie_secure,
    Some(v) => CookieSecureMode::parse(v)
      .ok_or_else(|| format!("unknown oidc.cookie_secure {v} (expected auto|always|never)"))?,
  };
  let cfg = OidcConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    issuer_url: t.issuer_url.unwrap_or(d.issuer_url),
    client_id: t.client_id.unwrap_or(d.client_id),
    client_secret_env: t.client_secret_env.or(d.client_secret_env),
    scopes: t.scopes.unwrap_or(d.scopes),
    allowed_emails: t.allowed_emails.unwrap_or(d.allowed_emails),
    allowed_domains: t.allowed_domains.unwrap_or(d.allowed_domains),
    allowed_groups: t.allowed_groups.unwrap_or(d.allowed_groups),
    groups_claim: t.groups_claim.unwrap_or(d.groups_claim),
    session_ttl_secs: t.session_ttl_secs.unwrap_or(d.session_ttl_secs),
    max_sessions: t.max_sessions.unwrap_or(d.max_sessions),
    cookie_secure,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

fn parse_auth(t: AuthToml) -> Result<AuthConfig, String> {
  let mode = match t.mode.as_deref() {
    None => AuthMode::default(),
    Some(v) => AuthMode::parse(v)
      .ok_or_else(|| format!("unknown auth.mode {v} (expected legacy|registry)"))?,
  };
  let cfg = AuthConfig {
    mode,
    registry_file: t.registry_file,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AccessToml {
  #[serde(default)]
  pub tunnels: std::collections::BTreeMap<String, TunnelAccessToml>,
  #[serde(default)]
  pub trusted_proxies: Vec<String>,
  #[serde(default)]
  pub proxy_protocol: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TunnelAccessToml {
  #[serde(default)]
  pub allow_cidrs: Vec<String>,
  #[serde(default)]
  pub deny_cidrs: Vec<String>,
  #[serde(default)]
  pub basic_auth_user: Option<String>,
  #[serde(default)]
  pub basic_auth_password_hash: Option<String>,
  #[serde(default)]
  pub allow_methods: Vec<String>,
  #[serde(default)]
  pub rate_limit_rps: u32,
  #[serde(default)]
  pub rate_limit_burst: u32,
  #[serde(default)]
  pub require_share: bool,
  #[serde(default)]
  pub require_oidc: bool,
  #[serde(default)]
  pub set_request_headers: std::collections::BTreeMap<String, String>,
  #[serde(default)]
  pub remove_request_headers: Vec<String>,
  #[serde(default)]
  pub set_response_headers: std::collections::BTreeMap<String, String>,
  #[serde(default)]
  pub remove_response_headers: Vec<String>,
  #[serde(default)]
  pub upstream_http2: bool,
  #[serde(default)]
  pub upstream_scheme: Option<String>,
  #[serde(default)]
  pub upstream_sni: Option<String>,
  #[serde(default)]
  pub upstream_ca_cert_path: Option<String>,
  #[serde(default)]
  pub upstream_pool: Option<String>,
  #[serde(default)]
  pub connect_hosts: Vec<String>,
  #[serde(default)]
  pub proxy_protocol: Option<bool>,
}

fn parse_upstream_pool_toggle(value: Option<String>) -> Result<UpstreamPoolToggle, String> {
  match value.as_deref() {
    None | Some("off") => Ok(UpstreamPoolToggle::Off),
    Some("on") => Ok(UpstreamPoolToggle::On),
    Some(other) => Err(format!(
      "upstream_pool must be \"off\" or \"on\" (got {other:?})"
    )),
  }
}

/// `upstream_scheme` 取值：`http`（默认）/ `https`。
fn parse_upstream_scheme(value: Option<String>) -> Result<UpstreamScheme, String> {
  match value.as_deref() {
    None | Some("http") => Ok(UpstreamScheme::Http),
    Some("https") => Ok(UpstreamScheme::Https),
    Some(other) => Err(format!(
      "upstream_scheme must be \"http\" or \"https\" (got {other:?})"
    )),
  }
}

fn parse_access(t: AccessToml) -> Result<AccessConfig, String> {
  let tunnels = t
    .tunnels
    .into_iter()
    .map(|(id, r)| {
      let upstream_scheme = parse_upstream_scheme(r.upstream_scheme)
        .map_err(|e| format!("access.tunnels.{id}: {e}"))?;
      let upstream_pool = parse_upstream_pool_toggle(r.upstream_pool)
        .map_err(|e| format!("access.tunnels.{id}: {e}"))?;
      Ok((
        id,
        TunnelAccessRule {
          allow_cidrs: r.allow_cidrs,
          deny_cidrs: r.deny_cidrs,
          basic_auth_user: r.basic_auth_user,
          basic_auth_password_hash: r.basic_auth_password_hash,
          allow_methods: r.allow_methods,
          rate_limit_rps: r.rate_limit_rps,
          rate_limit_burst: r.rate_limit_burst,
          require_share: r.require_share,
          require_oidc: r.require_oidc,
          set_request_headers: r.set_request_headers,
          remove_request_headers: r.remove_request_headers,
          set_response_headers: r.set_response_headers,
          remove_response_headers: r.remove_response_headers,
          upstream_http2: r.upstream_http2,
          upstream_scheme,
          upstream_sni: r.upstream_sni,
          upstream_ca_cert_path: r.upstream_ca_cert_path,
          upstream_pool,
          connect_hosts: r.connect_hosts,
          proxy_protocol: r.proxy_protocol,
        },
      ))
    })
    .collect::<Result<std::collections::BTreeMap<_, _>, String>>()?;
  let cfg = AccessConfig {
    tunnels,
    trusted_proxies: t.trusted_proxies,
    proxy_protocol: t.proxy_protocol,
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerToml {
  #[serde(default)]
  pub service_publication: intrax_core::publication::ServicePublicationConfig,
  #[serde(default)]
  pub dashboard: DashboardToml,
  pub bind: String,
  #[serde(default)]
  pub control_bind: Option<String>,
  #[serde(default)]
  pub http_bind: Option<String>,
  #[serde(default)]
  pub https_bind: Option<String>,
  #[serde(default)]
  pub tunnel_bind: Option<String>,
  pub control_port: u16,
  pub tls_cert_path: String,
  pub tls_key_path: String,
  pub ca_cert_path: String,
  pub token: String,
  #[serde(default = "default_transport")]
  pub transport: String,
  #[serde(default)]
  pub http_port: Option<u16>,
  #[serde(default)]
  pub https_port: Option<u16>,
  /// HTTPS 终结模式证书（面向公网访客，不要求客户端证书）；缺省则与 tls_cert/tls_key 相同。
  #[serde(default)]
  pub https_cert_path: Option<String>,
  #[serde(default)]
  pub https_key_path: Option<String>,
  #[serde(default)]
  pub dashboard_port: Option<u16>,
  #[serde(default)]
  pub ledger_dir: Option<String>,
  #[serde(default)]
  pub ledger_flush_secs: Option<u64>,
  #[serde(default)]
  pub ledger_retain_days: Option<u32>,
  #[serde(default)]
  pub limits: LimitsToml,
  #[serde(default)]
  pub dashboard_bind: Option<String>,
  #[serde(default)]
  pub dashboard_token: Option<String>,
  #[serde(default)]
  pub dashboard_tokens: Vec<DashboardTokenToml>,
  #[serde(default)]
  pub identity: IdentityToml,
  #[serde(default)]
  pub alerts: AlertsToml,
  #[serde(default)]
  pub auth: AuthToml,
  #[serde(default)]
  pub access: AccessToml,
  #[serde(default)]
  pub data_mux: Option<String>,
  #[serde(default)]
  pub data_mux_connections: Option<u32>,
  #[serde(default)]
  pub data_mux_streams: Option<u32>,
  #[serde(default)]
  pub audit_log: Option<String>,
  #[serde(default)]
  pub audit_max_bytes: Option<u64>,
  #[serde(default)]
  pub audit_max_files: Option<u32>,
  #[serde(default)]
  pub linux: LinuxToml,
  #[serde(default)]
  pub acme: AcmeToml,
  #[serde(default)]
  pub telemetry: TelemetryToml,
  #[serde(default)]
  pub share: ShareToml,
  #[serde(default)]
  pub inspector: InspectorToml,
  #[serde(default)]
  pub oidc: OidcToml,
  #[serde(default)]
  pub http2: Http2Toml,
  #[serde(default)]
  pub http3: Http3Toml,
  #[serde(default)]
  pub lb: LbToml,
  #[serde(default)]
  pub upstream_pool: UpstreamPoolToml,
  #[serde(default)]
  pub enrollment: EnrollmentToml,
  #[serde(default)]
  pub capacity: CapacityToml,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPoolToml {
  #[serde(default)]
  pub max_idle_per_tunnel: Option<usize>,
  #[serde(default)]
  pub max_conns_per_tunnel: Option<usize>,
  #[serde(default)]
  pub max_streams_per_conn: Option<usize>,
  #[serde(default)]
  pub idle_timeout_secs: Option<u64>,
  #[serde(default)]
  pub max_lifetime_secs: Option<u64>,
  #[serde(default)]
  pub drain_timeout_secs: Option<u64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub bind: Option<String>,
  #[serde(default)]
  pub port: Option<u16>,
  #[serde(default)]
  pub token_file: Option<String>,
  #[serde(default)]
  pub ca_key_path: Option<String>,
  #[serde(default)]
  pub cert_validity_days: Option<u32>,
  #[serde(default)]
  pub token_default_ttl_secs: Option<u64>,
  #[serde(default)]
  pub max_tokens: Option<usize>,
  #[serde(default)]
  pub max_connections: Option<usize>,
  #[serde(default)]
  pub handshake_timeout_secs: Option<u64>,
}

fn parse_enrollment(t: EnrollmentToml) -> Result<EnrollmentConfig, String> {
  let d = EnrollmentConfig::default();
  let cfg = EnrollmentConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    bind: t.bind.or(d.bind),
    port: t.port.or(d.port),
    token_file: t.token_file.or(d.token_file),
    ca_key_path: t.ca_key_path.or(d.ca_key_path),
    cert_validity_days: t
      .cert_validity_days
      .unwrap_or(DEFAULT_ENROLLMENT_CERT_VALIDITY_DAYS),
    token_default_ttl_secs: t
      .token_default_ttl_secs
      .unwrap_or(DEFAULT_ENROLLMENT_TOKEN_TTL_SECS),
    max_tokens: t.max_tokens.unwrap_or(DEFAULT_ENROLLMENT_MAX_TOKENS),
    max_connections: t
      .max_connections
      .unwrap_or(DEFAULT_ENROLLMENT_MAX_CONNECTIONS),
    handshake_timeout_secs: t
      .handshake_timeout_secs
      .unwrap_or(DEFAULT_ENROLLMENT_HANDSHAKE_TIMEOUT_SECS),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RotationToml {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub port: Option<u16>,
  #[serde(default)]
  pub server_name: Option<String>,
  #[serde(default)]
  pub renew_before_days: Option<u64>,
  #[serde(default)]
  pub check_interval_secs: Option<u64>,
}

fn parse_rotation(t: RotationToml) -> Result<RotationConfig, String> {
  let d = RotationConfig::default();
  let cfg = RotationConfig {
    enabled: t.enabled.unwrap_or(d.enabled),
    port: t.port.or(d.port),
    server_name: t.server_name.or(d.server_name),
    renew_before_days: t
      .renew_before_days
      .unwrap_or(DEFAULT_ROTATION_RENEW_BEFORE_DAYS),
    check_interval_secs: t
      .check_interval_secs
      .unwrap_or(DEFAULT_ROTATION_CHECK_INTERVAL_SECS),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

fn parse_upstream_pool(t: UpstreamPoolToml) -> Result<UpstreamPoolConfig, String> {
  let d = UpstreamPoolConfig::default();
  let cfg = UpstreamPoolConfig {
    max_idle_per_tunnel: t.max_idle_per_tunnel.unwrap_or(d.max_idle_per_tunnel),
    max_conns_per_tunnel: t.max_conns_per_tunnel.unwrap_or(d.max_conns_per_tunnel),
    max_streams_per_conn: t.max_streams_per_conn.unwrap_or(d.max_streams_per_conn),
    idle_timeout_secs: t.idle_timeout_secs.unwrap_or(d.idle_timeout_secs),
    max_lifetime_secs: t.max_lifetime_secs.unwrap_or(d.max_lifetime_secs),
    drain_timeout_secs: t.drain_timeout_secs.unwrap_or(d.drain_timeout_secs),
  };
  cfg.validate().map_err(|e| e.to_string())?;
  Ok(cfg)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LimitsToml {
  #[serde(default)]
  pub default: LimitToml,
  #[serde(default)]
  pub tunnels: std::collections::BTreeMap<String, LimitToml>,
  #[serde(default)]
  pub client_default: LimitToml,
  #[serde(default)]
  pub clients: std::collections::BTreeMap<String, LimitToml>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LimitToml {
  #[serde(default)]
  pub daily_egress_bytes: u64,
  #[serde(default)]
  pub egress_bps: u64,
  #[serde(default)]
  pub burst_bytes: u64,
}

impl From<LimitToml> for intrax_core::config::LimitSpec {
  fn from(t: LimitToml) -> Self {
    Self {
      daily_egress_bytes: t.daily_egress_bytes,
      egress_bps: t.egress_bps,
      burst_bytes: t.burst_bytes,
    }
  }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientToml {
  #[serde(default)]
  pub client_id: Option<String>,
  #[serde(default)]
  pub server_addr: Option<String>,
  #[serde(default)]
  pub server_port: Option<u16>,
  #[serde(default)]
  pub servers: Vec<ServerEntryToml>,
  #[serde(default)]
  pub failover_after_failures: Option<u32>,
  #[serde(default)]
  pub failover_backoff_max_secs: Option<u64>,
  #[serde(default)]
  pub failback: Option<String>,
  #[serde(default)]
  pub token: String,
  pub client_cert_path: String,
  pub client_key_path: String,
  pub ca_cert_path: String,
  #[serde(default = "default_transport")]
  pub transport: String,
  /// v0.17.1：远程托管客户端可以没有本地静态隧道（省略或 `tunnels = []`）。
  #[serde(default)]
  pub tunnels: Vec<TunnelToml>,
  #[serde(default)]
  pub dashboard_port: Option<u16>,
  #[serde(default)]
  pub dashboard_bind: Option<String>,
  #[serde(default)]
  pub dashboard_token: Option<String>,
  #[serde(default)]
  pub dashboard_tokens: Vec<DashboardTokenToml>,
  #[serde(default)]
  pub alerts: AlertsToml,
  #[serde(default)]
  pub data_mux: Option<String>,
  #[serde(default)]
  pub data_mux_connections: Option<u32>,
  #[serde(default)]
  pub data_mux_streams: Option<u32>,
  #[serde(default)]
  pub linux: LinuxToml,
  #[serde(default)]
  pub telemetry: TelemetryToml,
  #[serde(default)]
  pub local_dial_timeout_secs: Option<u64>,
  #[serde(default)]
  pub rotation: RotationToml,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CapacityToml {
  #[serde(default)]
  pub public_egress_bps: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntryToml {
  pub name: String,
  pub addr: String,
  pub port: u16,
  #[serde(default)]
  pub priority: Option<u32>,
  #[serde(default)]
  pub transport: Option<String>,
  #[serde(default)]
  pub token: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelToml {
  pub r#type: String,
  pub local_host: String,
  pub local_port: u16,
  pub public_port: Option<u16>,
  pub domain: Option<String>,
  #[serde(default)]
  pub tls_terminate: bool,
  #[serde(default)]
  pub group: Option<String>,
  #[serde(default)]
  pub data_transport: Option<String>,
  #[serde(default)]
  pub traffic_class: Option<String>,
}

impl TunnelToml {
  pub fn to_spec(&self) -> Result<TunnelSpec, IntraxError> {
    let tunnel_type = match self.r#type.as_str() {
      "tcp" => TunnelType::Tcp,
      "udp" => TunnelType::Udp,
      "http" => TunnelType::Http,
      "https" => TunnelType::Https,
      other => {
        return Err(IntraxError::InvalidData(format!(
          "unknown tunnel type {other}"
        )));
      }
    };
    let data_transport = match self.data_transport.as_deref() {
      None => DataTransport::default(),
      Some(v) => DataTransport::parse(v).ok_or_else(|| {
        IntraxError::InvalidData(format!(
          "data_transport must be auto|mux|direct (got {v:?})"
        ))
      })?,
    };
    let traffic_class = match self.traffic_class.as_deref() {
      None => TrafficClass::default(),
      Some(v) => TrafficClass::parse(v).ok_or_else(|| {
        IntraxError::InvalidData(format!(
          "traffic_class must be standard|interactive|bulk (got {v:?})"
        ))
      })?,
    };
    let spec = TunnelSpec {
      tunnel_type,
      local_host: self.local_host.clone(),
      local_port: self.local_port,
      public_port: self.public_port,
      domain: self.domain.clone(),
      tls_terminate: self.tls_terminate,
      group: self.group.clone(),
      extra: vec![],
    }
    .with_flow_policy(FlowRoutingPolicy {
      data_transport,
      traffic_class,
    });
    spec.validate()?;
    Ok(spec)
  }
}

fn parse_transport(s: &str) -> Result<Transport, String> {
  match s {
    "tcp" => Ok(Transport::Tcp),
    "quic" => Ok(Transport::Quic),
    other => Err(format!("unknown transport {other} (expected tcp|quic)")),
  }
}

/// 将任意字符串转义为可安全嵌入 TOML 基本字符串（双引号）的内容（不包含两侧引号）。
///
/// 测试/配置生成中禁止把 `Path::display()`/`to_string_lossy()` 直接插入 TOML 双引号字符串：
/// Windows 路径反斜杠会被 TOML 当作转义序列导致解析失败或路径变化。请使用本函数或
/// `toml_path_value`。
pub fn toml_basic_string_escape(value: &str) -> String {
  let mut out = String::with_capacity(value.len() + 8);
  for ch in value.chars() {
    match ch {
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\t' => out.push_str("\\t"),
      '\u{08}' => out.push_str("\\b"),
      '\u{0c}' => out.push_str("\\f"),
      c if (c as u32) < 0x20 || c as u32 == 0x7f => {
        out.push_str(&format!("\\u{:04X}", c as u32));
      }
      c => out.push(c),
    }
  }
  out
}

/// 将文件系统路径转义为 TOML 基本字符串的值（不含两侧引号，跨平台安全）。
pub fn toml_path_value(path: &std::path::Path) -> String {
  toml_basic_string_escape(&path.to_string_lossy())
}

pub fn parse_server_toml(input: &str) -> Result<(ServerConfig, Transport), String> {
  let t: ServerToml = toml::from_str(input).map_err(|e| e.to_string())?;
  let transport = parse_transport(&t.transport)?;
  let https_cert = t.https_cert_path.unwrap_or_else(|| t.tls_cert_path.clone());
  let https_key = t.https_key_path.unwrap_or_else(|| t.tls_key_path.clone());
  let dashboard_token = t.dashboard_token.clone();
  let dashboard_tokens = parse_dashboard_tokens(t.dashboard_tokens)?;
  let identity = parse_identity(t.identity)?;
  let config = ServerConfig {
    bind: t.bind,
    control_bind: t.control_bind,
    http_bind: t.http_bind,
    https_bind: t.https_bind,
    tunnel_bind: t.tunnel_bind,
    control_port: t.control_port,
    tls_cert_path: t.tls_cert_path,
    tls_key_path: t.tls_key_path,
    ca_cert_path: t.ca_cert_path,
    token: t.token,
    http_port: t.http_port,
    https_port: t.https_port,
    https_cert_path: https_cert,
    https_key_path: https_key,
    dashboard_port: t.dashboard_port,
    ledger_dir: t.ledger_dir,
    ledger_flush_secs: t.ledger_flush_secs.unwrap_or(60),
    ledger_retain_days: t.ledger_retain_days,
    dashboard_bind: t.dashboard_bind,
    dashboard_token,
    dashboard_tokens,
    service_publication: t.service_publication,
    dashboard: intrax_core::governance::DashboardConfig {
      public_url: t.dashboard.public_url,
      oidc: parse_oidc(t.dashboard.oidc)?,
      bindings: t.dashboard.bindings,
    },
    identity,
    alerts: parse_alerts(t.alerts),
    auth: parse_auth(t.auth)?,
    access: parse_access(t.access)?,
    data_mux: parse_data_mux(t.data_mux)?,
    data_mux_connections: t
      .data_mux_connections
      .unwrap_or(DEFAULT_DATA_MUX_CONNECTIONS),
    data_mux_streams: t.data_mux_streams.unwrap_or(DEFAULT_DATA_MUX_STREAMS),
    audit_log: t.audit_log,
    audit_max_bytes: t.audit_max_bytes.unwrap_or(DEFAULT_AUDIT_MAX_BYTES),
    audit_max_files: t.audit_max_files.unwrap_or(DEFAULT_AUDIT_MAX_FILES),
    linux: parse_linux(t.linux)?,
    acme: parse_acme(t.acme)?,
    telemetry: parse_telemetry(t.telemetry)?,
    share: parse_share(t.share)?,
    inspector: parse_inspector(t.inspector)?,
    oidc: parse_oidc(t.oidc)?,
    http2: parse_http2(t.http2)?,
    http3: parse_http3(t.http3)?,
    lb: parse_lb(t.lb)?,
    upstream_pool: parse_upstream_pool(t.upstream_pool)?,
    enrollment: parse_enrollment(t.enrollment)?,
    capacity: CapacityConfig {
      public_egress_bps: t.capacity.public_egress_bps,
    },
    limits: intrax_core::config::LimitsConfig {
      default: t.limits.default.into(),
      tunnels: t
        .limits
        .tunnels
        .into_iter()
        .map(|(k, v)| (k, v.into()))
        .collect(),
      client_default: t.limits.client_default.into(),
      clients: t
        .limits
        .clients
        .into_iter()
        .map(|(k, v)| (k, v.into()))
        .collect(),
    },
    ..ServerConfig::default()
  };
  config.validate().map_err(|e| e.to_string())?;
  Ok((config, transport))
}

fn parse_failback(value: Option<String>) -> Result<FailbackMode, String> {
  match value {
    None => Ok(FailbackMode::default()),
    Some(v) => {
      FailbackMode::parse(&v).ok_or_else(|| format!("unknown failback {v} (expected auto|manual)"))
    }
  }
}

fn parse_client_servers(t: &ClientToml) -> Result<(String, u16, Vec<ServerEndpoint>), String> {
  let mut servers = Vec::with_capacity(t.servers.len());
  for (idx, entry) in t.servers.iter().enumerate() {
    let transport = match &entry.transport {
      Some(v) => Some(parse_transport(v)?),
      None => None,
    };
    let token = match &entry.token {
      Some(v) if v.is_empty() => {
        return Err(format!("client: servers[{idx}] token must not be empty"));
      }
      other => other.clone(),
    };
    servers.push(ServerEndpoint {
      name: entry.name.clone(),
      addr: entry.addr.clone(),
      port: entry.port,
      priority: entry.priority.unwrap_or(1),
      transport,
      token,
    });
  }
  let legacy_addr = t.server_addr.clone();
  let legacy_port = t.server_port;
  let (server_addr, server_port) = match (legacy_addr, legacy_port) {
    (Some(addr), Some(port)) => (addr, port),
    (None, None) => (String::new(), 0),
    _ => {
      return Err("client: server_addr and server_port must be set together".into());
    }
  };
  Ok((server_addr, server_port, servers))
}

pub fn parse_client_toml(input: &str) -> Result<(ClientConfig, Transport), String> {
  let t: ClientToml = toml::from_str(input).map_err(|e| e.to_string())?;
  let transport = parse_transport(&t.transport)?;
  let tunnels = t
    .tunnels
    .iter()
    .map(|tt| tt.to_spec())
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())?;
  let (server_addr, server_port, servers) = parse_client_servers(&t)?;
  let failover_after_failures = t
    .failover_after_failures
    .unwrap_or(DEFAULT_FAILOVER_AFTER_FAILURES);
  let failover_backoff_max_secs = t
    .failover_backoff_max_secs
    .unwrap_or(DEFAULT_FAILOVER_BACKOFF_MAX_SECS);
  let failback = parse_failback(t.failback)?;
  let config = ClientConfig {
    client_id: t.client_id,
    server_addr,
    server_port,
    servers,
    failover_after_failures,
    failover_backoff_max_secs,
    failback,
    token: t.token,
    client_cert_path: t.client_cert_path,
    client_key_path: t.client_key_path,
    ca_cert_path: t.ca_cert_path,
    transport,
    tunnels,
    dashboard_port: t.dashboard_port,
    dashboard_bind: t.dashboard_bind,
    dashboard_token: t.dashboard_token,
    dashboard_tokens: parse_dashboard_tokens(t.dashboard_tokens)?,
    alerts: parse_alerts(t.alerts),
    data_mux: parse_data_mux(t.data_mux)?,
    data_mux_connections: t
      .data_mux_connections
      .unwrap_or(DEFAULT_DATA_MUX_CONNECTIONS),
    data_mux_streams: t.data_mux_streams.unwrap_or(DEFAULT_DATA_MUX_STREAMS),
    linux: parse_linux(t.linux)?,
    telemetry: parse_telemetry(t.telemetry)?,
    local_dial_timeout_secs: t
      .local_dial_timeout_secs
      .unwrap_or(DEFAULT_LOCAL_DIAL_TIMEOUT_SECS),
    rotation: parse_rotation(t.rotation)?,
  };
  config.validate().map_err(|e| e.to_string())?;
  Ok((config, transport))
}

use intrax_core::config::LimitSpec;

/// 原子写：唯一临时名、继承原文件权限（缺省 0600）、fsync 文件与父目录。
fn write_atomic(path: &std::path::Path, contents: &str) -> Result<(), String> {
  use std::io::Write;
  let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
  let tmp = dir.join(format!(
    ".{}.{}.{}.tmp",
    path.file_name().and_then(|s| s.to_str()).unwrap_or("cfg"),
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0)
  ));
  {
    let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o600);
      std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
        .map_err(|e| e.to_string())?;
    }
    f.write_all(contents.as_bytes())
      .map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
  }
  std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
  #[cfg(unix)]
  if let Ok(d) = std::fs::File::open(dir) {
    let _ = d.sync_all();
  }
  Ok(())
}

/// Replace only the management bindings. Never apply unrelated pending file edits.
pub fn write_dashboard_bindings(
  path: &std::path::Path,
  current: &ServerConfig,
  next: &intrax_core::governance::DashboardConfig,
) -> Result<(), String> {
  #[derive(serde::Serialize)]
  struct Section<'a> {
    bindings: &'a [intrax_core::governance::DashboardBinding],
  }
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let (disk, _) = parse_server_toml(&text)?;
  if disk.dashboard != current.dashboard
    || disk.dashboard_token != current.dashboard_token
    || disk.dashboard_tokens != current.dashboard_tokens
  {
    return Err("dashboard configuration changed".into());
  }
  let mut doc = text
    .parse::<toml_edit::DocumentMut>()
    .map_err(|e| e.to_string())?;
  let mut section = toml::to_string(&Section {
    bindings: &next.bindings,
  })
  .map_err(|e| e.to_string())?
  .parse::<toml_edit::DocumentMut>()
  .map_err(|e| e.to_string())?;
  let table = doc
    .get_mut("dashboard")
    .and_then(toml_edit::Item::as_table_mut)
    .ok_or("expected dashboard table")?;
  table.insert(
    "bindings",
    section.remove("bindings").ok_or("missing bindings")?,
  );
  let output = doc.to_string();
  if parse_server_toml(&output)?.0.dashboard != *next
    || std::fs::read_to_string(path).map_err(|e| e.to_string())? != text
  {
    return Err("dashboard write conflict".into());
  }
  write_atomic(path, &output)
}

/// 仅更新 server.toml 的 `[limits]` 段，保留其它内容与注释；原子写。
pub fn write_server_limits(path: &std::path::Path, limits: &LimitsConfig) -> Result<(), String> {
  limits.validate().map_err(|e| e.to_string())?;
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let mut doc = text
    .parse::<toml_edit::DocumentMut>()
    .map_err(|e| e.to_string())?;
  let mut limits_tbl = toml_edit::Table::new();
  limits_tbl.insert("default", limit_to_inline(&limits.default));
  limits_tbl.insert("client_default", limit_to_inline(&limits.client_default));
  let mut tunnels = toml_edit::Table::new();
  for (id, spec) in &limits.tunnels {
    tunnels.insert(id, limit_to_inline(spec));
  }
  limits_tbl.insert("tunnels", toml_edit::Item::Table(tunnels));
  let mut clients = toml_edit::Table::new();
  for (id, spec) in &limits.clients {
    clients.insert(id, limit_to_inline(spec));
  }
  limits_tbl.insert("clients", toml_edit::Item::Table(clients));
  doc["limits"] = toml_edit::Item::Table(limits_tbl);
  write_atomic(path, &doc.to_string())
}

/// v0.20：仅更新 `[share]` 与 `[inspector]` 的可热更新字段。
/// 保留其它配置段、未暴露字段及注释；磁盘上的可热更新字段必须与运行时快照一致。
pub fn write_server_runtime_features(
  path: &std::path::Path,
  current: &ServerConfig,
  next_share: &ShareConfig,
  next_inspector: &InspectorConfig,
) -> Result<(), String> {
  next_share.validate().map_err(|e| e.to_string())?;
  next_inspector.validate().map_err(|e| e.to_string())?;
  if next_share.registry_file != current.share.registry_file
    || next_share.cookie_secure != current.share.cookie_secure
    || next_share.public_http_port != current.share.public_http_port
    || next_share.public_https_port != current.share.public_https_port
  {
    return Err("non-editable share fields changed".into());
  }
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let (disk, _) = parse_server_toml(&text)?;
  if !runtime_feature_share_matches(&disk.share, &current.share)
    || disk.inspector != current.inspector
  {
    return Err("share or inspector configuration changed on disk; reload first".into());
  }
  let mut doc = text
    .parse::<toml_edit::DocumentMut>()
    .map_err(|e| e.to_string())?;

  let share_tbl = doc
    .entry("share")
    .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
    .as_table_mut()
    .ok_or("share must be a table")?;
  share_tbl["enabled"] = toml_edit::value(next_share.enabled);
  share_tbl["max_ttl_secs"] = toml_edit::value(next_share.max_ttl_secs as i64);
  share_tbl["session_ttl_secs"] = toml_edit::value(next_share.session_ttl_secs as i64);
  share_tbl["max_sessions"] = toml_edit::value(next_share.max_sessions as i64);

  let inspector_tbl = doc
    .entry("inspector")
    .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
    .as_table_mut()
    .ok_or("inspector must be a table")?;
  inspector_tbl["enabled"] = toml_edit::value(next_inspector.enabled);
  inspector_tbl["max_events"] = toml_edit::value(next_inspector.max_events as i64);
  inspector_tbl["capture_headers"] = toml_edit::value(next_inspector.capture_headers);
  inspector_tbl["strip_query"] = toml_edit::value(next_inspector.strip_query);

  let output = doc.to_string();
  let (parsed, _) = parse_server_toml(&output)?;
  if !runtime_feature_share_matches(&parsed.share, next_share)
    || parsed.inspector != *next_inspector
  {
    return Err("runtime feature writeback verification failed".into());
  }
  write_atomic(path, &output)
}

fn runtime_feature_share_matches(left: &ShareConfig, right: &ShareConfig) -> bool {
  left.enabled == right.enabled
    && left.max_ttl_secs == right.max_ttl_secs
    && left.session_ttl_secs == right.session_ttl_secs
    && left.max_sessions == right.max_sessions
}

fn limit_inline(spec: &LimitSpec) -> toml_edit::InlineTable {
  let mut t = toml_edit::InlineTable::new();
  t.insert(
    "daily_egress_bytes",
    (spec.daily_egress_bytes as i64).into(),
  );
  t.insert("egress_bps", (spec.egress_bps as i64).into());
  t.insert("burst_bytes", (spec.burst_bytes as i64).into());
  t
}

fn limit_to_inline(spec: &LimitSpec) -> toml_edit::Item {
  toml_edit::Item::Value(toml_edit::Value::InlineTable(limit_inline(spec)))
}

/// 仅重写 client.toml 的 `[[tunnels]]`，保留其它内容与注释；原子写。
pub fn write_client_tunnels(path: &std::path::Path, tunnels: &[TunnelSpec]) -> Result<(), String> {
  let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
  let mut doc = text
    .parse::<toml_edit::DocumentMut>()
    .map_err(|e| e.to_string())?;
  let mut aot = toml_edit::ArrayOfTables::new();
  for spec in tunnels {
    let mut t = toml_edit::Table::new();
    let ty = match spec.tunnel_type {
      TunnelType::Tcp => "tcp",
      TunnelType::Udp => "udp",
      TunnelType::Http => "http",
      TunnelType::Https => "https",
      TunnelType::Ext(_) => "tcp",
    };
    t.insert("type", toml_edit::value(ty));
    t.insert("local_host", toml_edit::value(spec.local_host.as_str()));
    t.insert("local_port", toml_edit::value(spec.local_port as i64));
    if let Some(p) = spec.public_port {
      t.insert("public_port", toml_edit::value(p as i64));
    }
    if let Some(d) = &spec.domain {
      t.insert("domain", toml_edit::value(d.as_str()));
    }
    t.insert("tls_terminate", toml_edit::value(spec.tls_terminate));
    if let Some(group) = &spec.group {
      t.insert("group", toml_edit::value(group.as_str()));
    }
    let policy = spec.flow_policy();
    if policy.data_transport != DataTransport::Auto {
      t.insert(
        "data_transport",
        toml_edit::value(policy.data_transport.as_str()),
      );
    }
    if policy.traffic_class != TrafficClass::Standard {
      t.insert(
        "traffic_class",
        toml_edit::value(policy.traffic_class.as_str()),
      );
    }
    aot.push(t);
  }
  doc.remove("tunnels");
  doc.insert("tunnels", toml_edit::Item::ArrayOfTables(aot));
  write_atomic(path, &doc.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  const SERVER_TOML: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
http_port = 8080
https_port = 8443
"#;

  const CLIENT_TOML: &str = r#"
server_addr = "127.0.0.1"
server_port = 7000
token = "secret"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
"#;

  const SERVER_TOML_WITH_LEDGER: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
ledger_dir = "/var/lib/intrax/ledger"
ledger_flush_secs = 30
"#;

  const SERVER_TOML_WITH_LIMITS: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"

[limits.default]
daily_egress_bytes = 1000
egress_bps = 200

[limits.tunnels."tcp:2222"]
daily_egress_bytes = 5000
"#;

  const SERVER_TOML_WITH_AUTH: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
dashboard_port = 7500
dashboard_bind = "0.0.0.0"
dashboard_token = "panel-secret"
"#;
  const SERVER_TOML_NO_TOKEN: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"
dashboard_port = 7500
dashboard_bind = "0.0.0.0"
"#;

  #[test]
  fn limits_round_trip_at_integer_boundary_and_reject_overflow_before_writing() {
    let dir = std::env::temp_dir().join(format!("intrax-limit-boundary-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(&path, SERVER_TOML).unwrap();
    let mut limits = LimitsConfig {
      default: LimitSpec {
        daily_egress_bytes: i64::MAX as u64,
        egress_bps: i64::MAX as u64,
        burst_bytes: i64::MAX as u64,
      },
      ..Default::default()
    };
    write_server_limits(&path, &limits).unwrap();
    let before = std::fs::read_to_string(&path).unwrap();
    assert_eq!(parse_server_toml(&before).unwrap().0.limits, limits);
    limits.default.egress_bps = u64::MAX;
    assert!(write_server_limits(&path, &limits).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
  }

  #[test]
  fn parse_data_mux_config_and_validation() {
    let text = format!(
      "{SERVER_TOML}\ndata_mux = \"auto\"\ndata_mux_connections = 8\ndata_mux_streams = 1024\n"
    );
    let (cfg, _) = parse_server_toml(&text).unwrap();
    assert_eq!(cfg.data_mux, intrax_core::config::DataMuxMode::Auto);
    assert_eq!(cfg.data_mux_connections, 8);
    assert_eq!(cfg.data_mux_streams, 1024);
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(def.data_mux, intrax_core::config::DataMuxMode::Off);
    assert_eq!(def.data_mux_connections, 4);
    assert_eq!(def.data_mux_streams, 512);
    assert!(parse_server_toml(&format!("{SERVER_TOML}\ndata_mux = \"maybe\"\n")).is_err());
    assert!(parse_server_toml(&format!("{SERVER_TOML}\ndata_mux_connections = 0\n")).is_err());
    assert!(parse_server_toml(&format!("{SERVER_TOML}\ndata_mux_streams = 4097\n")).is_err());
    let client = CLIENT_TOML.replace("[[tunnels]]", "data_mux = \"auto\"\n[[tunnels]]");
    let (ccfg, _) = parse_client_toml(&client).unwrap();
    assert_eq!(ccfg.data_mux, intrax_core::config::DataMuxMode::Auto);
  }

  #[test]
  fn parse_server_alerts_config_and_validation() {
    let toml = format!(
      "{SERVER_TOML}\n[alerts]\nenabled = true\nwebhook_url = \"https://hooks.example.com/intrax\"\nwebhook_timeout_secs = 3\nmin_interval_secs = 60\ncert_warn_days = 10\nsmtp_host = \"smtp.example.com\"\nsmtp_port = 587\nsmtp_from = \"intrax@example.com\"\nsmtp_to = [\"ops@example.com\"]\nsmtp_username = \"u\"\nsmtp_password_env = \"INTRAX_SMTP_PASSWORD\"\nsmtp_tls = \"starttls\"\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.alerts.enabled);
    assert_eq!(cfg.alerts.cert_warn_days, 10);
    assert_eq!(cfg.alerts.smtp_to, vec!["ops@example.com"]);
    assert!(parse_server_toml(&format!("{SERVER_TOML}\n[alerts]\nenabled = true\n")).is_err());
    assert!(
      parse_server_toml(&format!(
        "{SERVER_TOML}\n[alerts]\nwebhook_url = \"ftp://x\"\n"
      ))
      .is_err()
    );
    assert!(
      parse_server_toml(&format!("{SERVER_TOML}\n[alerts]\nsmtp_tls = \"weird\"\n")).is_err()
    );
  }

  #[test]
  fn parse_server_identity_and_dashboard_tokens() {
    let toml = format!(
      "{SERVER_TOML}\n[identity]\nbind = \"enforce\"\n[identity.clients.\"office-nas\"]\nfingerprint_sha256 = \"{}\"\n[[dashboard_tokens]]\nname = \"alice\"\nrole = \"admin\"\ntoken = \"a\"\n[[dashboard_tokens]]\nname = \"viewer\"\nrole = \"viewer\"\ntoken = \"v\"\n",
      "a".repeat(64)
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert_eq!(
      cfg.identity.bind,
      intrax_core::config::IdentityBind::Enforce
    );
    assert_eq!(cfg.identity.clients["office-nas"], "a".repeat(64));
    assert_eq!(cfg.dashboard_tokens.len(), 2);
    assert_eq!(
      cfg.dashboard_tokens[0].role,
      intrax_core::config::DashboardRole::Admin
    );
    assert_eq!(
      cfg.dashboard_tokens[1].role,
      intrax_core::config::DashboardRole::Viewer
    );
    assert!(parse_server_toml(&toml.replace(&"a".repeat(64), "not-hex")).is_err());
    assert!(parse_server_toml(&toml.replace("role = \"viewer\"", "role = \"root\"")).is_err());
    let dup = format!(
      "{SERVER_TOML}\n[[dashboard_tokens]]\nname = \"x\"\nrole = \"admin\"\ntoken = \"t\"\n[[dashboard_tokens]]\nname = \"y\"\nrole = \"viewer\"\ntoken = \"t\"\n"
    );
    assert!(parse_server_toml(&dup).is_err());
  }

  #[test]
  fn parse_server_bind_overrides_and_access_proxy_protocol() {
    let toml = format!(
      "{SERVER_TOML}\ncontrol_bind = \"192.0.2.1\"\nhttp_bind = \"127.0.0.1\"\nhttps_bind = \"127.0.0.1\"\ntunnel_bind = \"127.0.0.1\"\n[access]\ntrusted_proxies = [\"127.0.0.1/32\"]\nproxy_protocol = true\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert_eq!(cfg.effective_control_bind(), "192.0.2.1");
    assert_eq!(cfg.effective_http_bind(), "127.0.0.1");
    assert_eq!(cfg.effective_tunnel_bind(), "127.0.0.1");
    assert!(cfg.access.proxy_protocol);
    assert_eq!(cfg.access.trusted_proxies, vec!["127.0.0.1/32"]);

    let no_trusted = format!("{SERVER_TOML}\n[access]\nproxy_protocol = true\n");
    assert!(parse_server_toml(&no_trusted).is_err());
    let empty_bind = format!("{SERVER_TOML}\nhttp_bind = \" \"\n");
    assert!(parse_server_toml(&empty_bind).is_err());
    let disabled = format!("{SERVER_TOML}\n[access]\nproxy_protocol = false\n");
    let (cfg, _) = parse_server_toml(&disabled).unwrap();
    assert!(!cfg.access.proxy_protocol);

    let per_tunnel = format!(
      "{SERVER_TOML}\n[access]\ntrusted_proxies = [\"127.0.0.1/32\"]\n[access.tunnels.\"tcp:2222\"]\nproxy_protocol = true\n[access.tunnels.\"tcp:3333\"]\nproxy_protocol = false\n"
    );
    let (cfg, _) = parse_server_toml(&per_tunnel).unwrap();
    assert_eq!(cfg.access.tunnels["tcp:2222"].proxy_protocol, Some(true));
    assert_eq!(cfg.access.tunnels["tcp:3333"].proxy_protocol, Some(false));
    let bad_http = format!(
      "{SERVER_TOML}\n[access]\ntrusted_proxies = [\"127.0.0.1/32\"]\n[access.tunnels.\"http:app.example.com\"]\nproxy_protocol = true\n"
    );
    assert!(parse_server_toml(&bad_http).is_err());
    let no_trusted_override =
      format!("{SERVER_TOML}\n[access.tunnels.\"tcp:2222\"]\nproxy_protocol = true\n");
    assert!(parse_server_toml(&no_trusted_override).is_err());
  }

  #[test]
  fn parse_server_dashboard_auth() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_AUTH).unwrap();
    assert_eq!(cfg.dashboard_bind.as_deref(), Some("0.0.0.0"));
    assert_eq!(cfg.dashboard_token.as_deref(), Some("panel-secret"));
    assert!(parse_server_toml(SERVER_TOML_NO_TOKEN).is_err());
  }

  #[test]
  fn parse_server_limits() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_LIMITS).unwrap();
    assert_eq!(cfg.limits.default.daily_egress_bytes, 1000);
    assert_eq!(cfg.limits.default.egress_bps, 200);
    assert_eq!(cfg.limits.tunnels["tcp:2222"].daily_egress_bytes, 5000);
    assert_eq!(cfg.limits.tunnels["tcp:2222"].egress_bps, 0);
    assert_eq!(cfg.limits.client_default.daily_egress_bytes, 0);
    assert!(cfg.limits.clients.is_empty());
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(def.limits.default.daily_egress_bytes, 0);
    assert!(def.limits.tunnels.is_empty());
  }

  const SERVER_TOML_WITH_CLIENT_LIMITS: &str = r#"
bind = "0.0.0.0"
control_port = 7000
tls_cert_path = "certs/server.crt"
tls_key_path = "certs/server.key"
ca_cert_path = "certs/ca.crt"
token = "secret"

[limits.client_default]
daily_egress_bytes = 2000
egress_bps = 300

[limits.clients."office-nas"]
daily_egress_bytes = 9000
egress_bps = 500
burst_bytes = 1000
"#;

  #[test]
  fn parse_and_write_client_limits_preserves_other_sections() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_CLIENT_LIMITS).unwrap();
    assert_eq!(cfg.limits.client_default.daily_egress_bytes, 2000);
    assert_eq!(cfg.limits.clients["office-nas"].burst_bytes, 1000);

    let dir = std::env::temp_dir().join(format!("intrax-climits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(
      &path,
      "# top\nbind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"x\"\n",
    )
    .unwrap();
    write_server_limits(&path, &cfg.limits).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# top"));
    assert!(text.contains("client_default"));
    assert!(text.contains("office-nas"));
    let reparsed = parse_server_toml(&text).unwrap().0;
    assert_eq!(reparsed.limits, cfg.limits);

    let mut bad = cfg.limits.clone();
    bad.clients.insert("bad id".into(), Default::default());
    assert!(bad.validate().is_err());
    assert!(write_server_limits(&path, &bad).is_err());
    std::fs::remove_dir_all(dir).unwrap();
  }

  #[test]
  fn parse_server_audit_rotation_fields() {
    let cfg_text = format!(
      "{SERVER_TOML}\naudit_log = \"/tmp/audit.jsonl\"\naudit_max_bytes = 1024\naudit_max_files = 3\n"
    );
    let (cfg, _) = parse_server_toml(&cfg_text).unwrap();
    assert_eq!(cfg.audit_log.as_deref(), Some("/tmp/audit.jsonl"));
    assert_eq!(cfg.audit_max_bytes, 1024);
    assert_eq!(cfg.audit_max_files, 3);
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(def.audit_max_bytes, DEFAULT_AUDIT_MAX_BYTES);
    assert_eq!(def.audit_max_files, DEFAULT_AUDIT_MAX_FILES);
    let bad = format!("{SERVER_TOML}\naudit_max_files = 0\n");
    assert!(parse_server_toml(&bad).is_err());
    let bad = format!("{SERVER_TOML}\naudit_max_files = 101\n");
    assert!(parse_server_toml(&bad).is_err());
  }

  #[test]
  fn parse_server_ledger_fields() {
    let (cfg, _) = parse_server_toml(SERVER_TOML_WITH_LEDGER).unwrap();
    assert_eq!(cfg.ledger_dir.as_deref(), Some("/var/lib/intrax/ledger"));
    assert_eq!(cfg.ledger_flush_secs, 30);
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(def.ledger_dir.is_none());
    assert_eq!(def.ledger_flush_secs, 60);
  }

  #[test]
  fn parse_server_toml_ok() {
    let (cfg, transport) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(cfg.control_port, 7000);
    assert_eq!(cfg.token, "secret");
    assert_eq!(cfg.http_port, Some(8080));
    assert_eq!(cfg.https_port, Some(8443));
  }

  #[test]
  fn parse_linux_config() {
    let server = format!("{SERVER_TOML}\n[linux]\nktls = \"auto\"\nzero_copy = \"off\"\n");
    let (cfg, _) = parse_server_toml(&server).unwrap();
    assert_eq!(
      cfg.linux,
      LinuxConfig {
        ktls: LinuxToggle::Auto,
        zero_copy: LinuxToggle::Off
      }
    );
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert_eq!(def.linux, LinuxConfig::default());

    let bad = format!("{SERVER_TOML}\n[linux]\nktls = \"yes\"\n");
    assert!(parse_server_toml(&bad).is_err());
    let unknown = format!("{SERVER_TOML}\n[linux]\nfoo = \"auto\"\n");
    assert!(parse_server_toml(&unknown).is_err());

    let client = format!("{CLIENT_TOML}\n[linux]\nktls = \"auto\"\nzero_copy = \"auto\"\n");
    let (ccfg, _) = parse_client_toml(&client).unwrap();
    assert_eq!(
      ccfg.linux,
      LinuxConfig {
        ktls: LinuxToggle::Auto,
        zero_copy: LinuxToggle::Auto
      }
    );
  }

  #[test]
  fn parse_client_toml_ok() {
    let (cfg, transport) = parse_client_toml(CLIENT_TOML).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(cfg.tunnels.len(), 1);
    assert_eq!(cfg.tunnels[0].public_port, Some(2222));
  }

  #[test]
  fn parse_client_toml_allows_no_local_tunnels() {
    let minimal = "client_id = \"k8s-connector\"\nserver_addr = \"s\"\nserver_port = 7000\ntoken = \"t\"\nca_cert_path = \"ca.crt\"\nclient_cert_path = \"client.crt\"\nclient_key_path = \"client.key\"\ntransport = \"tcp\"\ndashboard_port = 7600\ndashboard_bind = \"0.0.0.0\"\ndashboard_token = \"panel\"\n";
    let (cfg, transport) = parse_client_toml(minimal).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert!(cfg.tunnels.is_empty());
    assert_eq!(cfg.client_id.as_deref(), Some("k8s-connector"));

    let explicit = format!("{minimal}\ntunnels = []\n");
    let (cfg, _) = parse_client_toml(&explicit).unwrap();
    assert!(cfg.tunnels.is_empty());
  }

  #[test]
  fn write_server_limits_preserves_comments() {
    let dir = std::env::temp_dir().join(format!("intrax-limits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(
      &path,
      "# top comment\nbind = \"0.0.0.0\"\ncontrol_port = 7000\n# keep me\ntoken = \"x\"\n",
    )
    .unwrap();
    let limits = intrax_core::config::LimitsConfig {
      default: intrax_core::config::LimitSpec {
        daily_egress_bytes: 1234,
        ..Default::default()
      },
      tunnels: [(
        "tcp:2222".to_string(),
        intrax_core::config::LimitSpec {
          egress_bps: 999,
          ..Default::default()
        },
      )]
      .into_iter()
      .collect(),
      ..Default::default()
    };
    write_server_limits(&path, &limits).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# top comment"));
    assert!(text.contains("# keep me"));
    assert!(text.contains("daily_egress_bytes = 1234"));
    assert!(text.contains("egress_bps = 999"));
  }

  #[test]
  fn write_server_runtime_features_preserves_comments_and_detects_conflict() {
    let dir = std::env::temp_dir().join(format!("intrax-features-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    let original = "# top comment\nbind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"c\"\ntls_key_path = \"k\"\nca_cert_path = \"ca\"\ntoken = \"x\"\ndashboard_token = \"d\"\n# share comment\n[share]\nenabled = false\nregistry_file = \"/var/lib/intrax/shares.json\"\nmax_ttl_secs = 3600\n# session comment\nsession_ttl_secs = 300\nmax_sessions = 100\n[inspector]\nenabled = false\nmax_events = 500\ncapture_headers = false\nstrip_query = true\n";
    std::fs::write(&path, original).unwrap();
    let (current, _) = parse_server_toml(original).unwrap();
    let mut next_share = current.share.clone();
    next_share.enabled = true;
    next_share.max_ttl_secs = 7200;
    next_share.session_ttl_secs = 600;
    next_share.max_sessions = 200;
    let next_inspector = InspectorConfig {
      enabled: true,
      max_events: 120,
      capture_headers: true,
      strip_query: false,
    };
    write_server_runtime_features(&path, &current, &next_share, &next_inspector).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# top comment"));
    assert!(text.contains("# share comment"));
    assert!(text.contains("# session comment"));
    let (parsed, _) = parse_server_toml(&text).unwrap();
    assert_eq!(parsed.share, next_share);
    assert_eq!(parsed.inspector, next_inspector);

    // 启动期字段变化不应被运行时开关写回覆盖，也不应阻断可热更新字段的写回。
    let disk_restart_change = text.replace(
      "enabled = true\nregistry_file",
      "enabled = true\ncookie_secure = \"always\"\nregistry_file",
    );
    std::fs::write(&path, disk_restart_change).unwrap();
    let (disk_current, _) = parse_server_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut next_again = next_share.clone();
    next_again.max_sessions = 300;
    let mut current_after_reload = current.clone();
    current_after_reload.share = next_share.clone();
    current_after_reload.inspector = next_inspector.clone();
    write_server_runtime_features(&path, &current_after_reload, &next_again, &next_inspector)
      .unwrap();
    let persisted = std::fs::read_to_string(&path).unwrap();
    assert!(persisted.contains("cookie_secure = \"always\""));
    let (persisted_config, _) = parse_server_toml(&persisted).unwrap();
    assert_eq!(persisted_config.share.max_sessions, 300);
    assert_eq!(
      persisted_config.share.cookie_secure,
      disk_current.share.cookie_secure
    );

    // 可热更新字段与运行态不一致时仍必须拒绝覆盖。
    let mut stale_runtime = persisted_config.clone();
    stale_runtime.share.max_sessions = 200;
    let mut stale = persisted_config.share.clone();
    stale.enabled = false;
    assert!(write_server_runtime_features(&path, &stale_runtime, &stale, &next_inspector).is_err());

    let mut invalid = next_inspector.clone();
    invalid.max_events = 9;
    assert!(
      write_server_runtime_features(&path, &persisted_config, &next_again, &invalid).is_err()
    );
  }

  #[test]
  fn write_client_tunnels_preserves_comments() {
    let dir = std::env::temp_dir().join(format!("intrax-ctun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(
      &path,
      "# client\nserver_addr = \"s\"\nclient_id = \"office-nas\"\ntunnels = []\n# tail\n",
    )
    .unwrap();
    let spec = TunnelSpec {
      tunnel_type: TunnelType::Tcp,
      local_host: "127.0.0.1".into(),
      local_port: 22,
      public_port: Some(2222),
      domain: None,
      tls_terminate: false,
      group: None,
      extra: vec![],
    }
    .with_flow_policy(intrax_core::FlowRoutingPolicy {
      data_transport: DataTransport::Direct,
      traffic_class: TrafficClass::Bulk,
    });
    write_client_tunnels(&path, &[spec]).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# client"));
    assert!(text.contains("# tail"));
    assert!(text.contains("client_id = \"office-nas\""), "text={text}");
    assert!(text.contains("[[tunnels]]"), "text={text}");
    assert!(text.contains("public_port = 2222"), "text={text}");
    assert!(text.contains("data_transport = \"direct\""), "text={text}");
    assert!(text.contains("traffic_class = \"bulk\""), "text={text}");
  }

  #[test]
  fn client_tunnel_flow_routing_and_capacity_reference_parse() {
    let text = CLIENT_TOML.replace(
      "public_port = 2222\n",
      "public_port = 2222\ndata_transport = \"mux\"\ntraffic_class = \"bulk\"\n",
    );
    let (cfg, _) = parse_client_toml(&text).unwrap();
    let policy = cfg.tunnels[0].flow_policy();
    assert_eq!(policy.data_transport, DataTransport::Mux);
    assert_eq!(policy.traffic_class, TrafficClass::Bulk);
    assert!(
      parse_client_toml(&text.replace("data_transport = \"mux\"", "data_transport = \"fast\""))
        .is_err()
    );

    let (server, _) = parse_server_toml(&format!(
      "{SERVER_TOML}\n[capacity]\npublic_egress_bps = 800000\n"
    ))
    .unwrap();
    assert_eq!(server.capacity.public_egress_bps, 800_000);
  }

  #[cfg(unix)]
  #[test]
  fn write_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("intrax-perm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client.toml");
    std::fs::write(&path, "tunnels = []\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    write_client_tunnels(&path, &[]).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
  }

  #[test]
  fn parse_bad_transport_fails() {
    let bad = CLIENT_TOML.replace("transport = \"tcp\"", "transport = \"weird\"");
    assert!(parse_client_toml(&bad).is_err());
  }

  const CLIENT_TOML_WITH_DASH: &str = r#"
server_addr = "127.0.0.1"
server_port = 7000
token = "secret"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
tunnels = []
dashboard_port = 7600
dashboard_bind = "0.0.0.0"
dashboard_token = "panel-secret"
"#;

  #[test]
  fn parse_client_dashboard_fields() {
    let (cfg, _) = parse_client_toml(CLIENT_TOML_WITH_DASH).unwrap();
    assert_eq!(cfg.dashboard_port, Some(7600));
    assert_eq!(cfg.dashboard_bind.as_deref(), Some("0.0.0.0"));
    assert_eq!(cfg.dashboard_token.as_deref(), Some("panel-secret"));
    let (def, _) = parse_client_toml(CLIENT_TOML).unwrap();
    assert!(def.dashboard_port.is_none());
    assert!(def.client_id.is_none());
  }

  #[test]
  fn parse_client_id_optional_and_validated() {
    let with_id = format!("client_id = \"office-nas\"\n{CLIENT_TOML}");
    let (cfg, _) = parse_client_toml(&with_id).unwrap();
    assert_eq!(cfg.client_id.as_deref(), Some("office-nas"));
    let bad = format!("client_id = \"bad id\"\n{CLIENT_TOML}");
    assert!(parse_client_toml(&bad).is_err());
  }

  const CLIENT_TOML_WITH_SERVERS: &str = r#"
token = "default-token"
client_cert_path = "certs/client.crt"
client_key_path = "certs/client.key"
ca_cert_path = "certs/ca.crt"
transport = "tcp"
failover_after_failures = 2
failover_backoff_max_secs = 15
failback = "manual"

[[servers]]
name = "primary"
addr = "p.example.com"
port = 7000
priority = 1

[[servers]]
name = "backup"
addr = "b.example.com"
port = 7000
priority = 2
transport = "quic"
token = "backup-token"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
"#;

  #[test]
  fn parse_client_multi_server_and_failover_fields() {
    let (cfg, transport) = parse_client_toml(CLIENT_TOML_WITH_SERVERS).unwrap();
    assert_eq!(transport, Transport::Tcp);
    assert!(cfg.server_addr.is_empty());
    assert_eq!(cfg.server_port, 0);
    assert_eq!(cfg.servers.len(), 2);
    assert_eq!(cfg.failover_after_failures, 2);
    assert_eq!(cfg.failover_backoff_max_secs, 15);
    assert_eq!(cfg.failback, FailbackMode::Manual);
    assert_eq!(cfg.servers[0].name, "primary");
    assert_eq!(cfg.servers[0].priority, 1);
    assert!(cfg.servers[0].transport.is_none());
    assert_eq!(cfg.servers[1].transport, Some(Transport::Quic));
    assert_eq!(cfg.servers[1].token.as_deref(), Some("backup-token"));
    let sorted = cfg.effective_servers();
    assert_eq!(sorted[0].name, "primary");
  }

  #[test]
  fn parse_client_rejects_bad_multi_server_configs() {
    let mixed = format!("server_addr = \"legacy\"\nserver_port = 7000\n{CLIENT_TOML_WITH_SERVERS}");
    assert!(parse_client_toml(&mixed).is_err());
    let legacy_only = CLIENT_TOML_WITH_SERVERS.replace("[[servers]]", "[[xservers]]");
    assert!(parse_client_toml(&legacy_only).is_err());
    let dup = CLIENT_TOML_WITH_SERVERS.replace("name = \"backup\"", "name = \"primary\"");
    assert!(parse_client_toml(&dup).is_err());
    let zero_priority = CLIENT_TOML_WITH_SERVERS.replace("priority = 2", "priority = 0");
    assert!(parse_client_toml(&zero_priority).is_err());
    let bad_failback =
      CLIENT_TOML_WITH_SERVERS.replace("failback = \"manual\"", "failback = \"always\"");
    assert!(parse_client_toml(&bad_failback).is_err());
    let bad_threshold = CLIENT_TOML_WITH_SERVERS
      .replace("failover_after_failures = 2", "failover_after_failures = 0");
    assert!(parse_client_toml(&bad_threshold).is_err());
    let missing_port = CLIENT_TOML.replace("server_port = 7000\n", "");
    assert!(parse_client_toml(&missing_port).is_err());
  }

  #[test]
  fn parse_server_auth_registry_and_access_policy() {
    let toml = format!(
      "{SERVER_TOML}\n[auth]\nmode = \"registry\"\nregistry_file = \"/var/lib/intrax/clients.json\"\n\n[access.tunnels.\"tcp:2222\"]\nallow_cidrs = [\"10.0.0.0/8\", \"fd00::/8\"]\ndeny_cidrs = [\"10.1.0.0/16\"]\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert_eq!(cfg.auth.mode, AuthMode::Registry);
    assert_eq!(
      cfg.auth.registry_file.as_deref(),
      Some("/var/lib/intrax/clients.json")
    );
    let rule = cfg.access.tunnels.get("tcp:2222").unwrap();
    assert_eq!(rule.allow_cidrs.len(), 2);
    assert_eq!(rule.deny_cidrs, vec!["10.1.0.0/16"]);
    assert!(rule.basic_auth_user.is_none());
  }

  #[test]
  fn parse_server_rejects_bad_auth_and_access_config() {
    let missing_file = format!("{SERVER_TOML}\n[auth]\nmode = \"registry\"\n");
    assert!(parse_server_toml(&missing_file).is_err());
    let bad_mode = format!("{SERVER_TOML}\n[auth]\nmode = \"weird\"\n");
    assert!(parse_server_toml(&bad_mode).is_err());
    let bad_cidr =
      format!("{SERVER_TOML}\n[access.tunnels.\"tcp:1\"]\nallow_cidrs = [\"10.0.0.0/99\"]\n");
    assert!(parse_server_toml(&bad_cidr).is_err());
    let plaintext = format!(
      "{SERVER_TOML}\n[access.tunnels.\"http:a.example.com\"]\nbasic_auth_user = \"guest\"\nbasic_auth_password_hash = \"secret\"\n"
    );
    assert!(parse_server_toml(&plaintext).is_err());
    let partial_auth = format!(
      "{SERVER_TOML}\n[access.tunnels.\"http:a.example.com\"]\nbasic_auth_user = \"guest\"\n"
    );
    assert!(parse_server_toml(&partial_auth).is_err());
  }

  #[test]
  fn parse_server_acme_config_and_effective_paths() {
    let toml = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"app.example.com\", \"api.example.com\"]\nemail = \"ops@example.com\"\ndirectory_url = \"https://acme-staging-v02.api.letsencrypt.org/directory\"\nstorage_dir = \"/var/lib/intrax/acme\"\nrenew_before_days = 20\ncheck_interval_secs = 600\ntimeout_secs = 90\neab_kid = \"eab-key-id\"\neab_hmac_env = \"INTRAX_EAB_HMAC\"\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.acme.enabled);
    assert_eq!(cfg.acme.domains.len(), 2);
    assert_eq!(cfg.acme.renew_before_days, 20);
    assert_eq!(cfg.acme.check_interval_secs, 600);
    assert_eq!(cfg.acme.timeout_secs, 90);
    assert_eq!(cfg.acme.eab_kid.as_deref(), Some("eab-key-id"));
    assert_eq!(cfg.acme.eab_hmac_env.as_deref(), Some("INTRAX_EAB_HMAC"));
    assert_eq!(
      cfg.effective_https_cert_path().replace('\\', "/"),
      "/var/lib/intrax/acme/cert.pem"
    );
    assert_eq!(
      cfg.effective_https_key_path().replace('\\', "/"),
      "/var/lib/intrax/acme/key.pem"
    );
    assert_eq!(
      cfg.effective_https_cert_path(),
      cfg.acme.certificate_path_string()
    );
    // 默认关闭，且不改变手工 HTTPS 路径
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!def.acme.enabled);
    assert_eq!(def.effective_https_cert_path(), def.https_cert_path);
    assert_eq!(def.effective_https_key_path(), def.https_key_path);
  }

  #[test]
  fn parse_server_rejects_bad_acme_config() {
    let cases = [
      "[acme]\nenabled = true\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\", \"app.example.com\"]\n",
      "[acme]\nenabled = true\ndomains = [\"*.example.com\"]\n",
      "[acme]\nenabled = true\ndomains = [\"App.example.com\"]\n",
      "[acme]\nenabled = true\ndomains = [\"localhost\"]\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\nemail = \"not-an-email\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\ndirectory_url = \"ftp://acme\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\nrenew_before_days = 0\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\ncheck_interval_secs = 0\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\ntimeout_secs = 0\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\ntimeout_secs = 601\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\neab_kid = \"only-kid\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\neab_hmac_env = \"ONLY_ENV\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\neab_kid = \"bad kid\"\neab_hmac_env = \"EAB_HMAC\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\neab_kid = \"kid\"\neab_hmac_env = \"BAD-NAME\"\n",
      "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\nstorage_dir = \"  \"\n",
    ];
    for case in cases {
      let toml = format!("{SERVER_TOML}\n{case}");
      assert!(
        parse_server_toml(&toml).is_err(),
        "expected error for {case}"
      );
    }
    let missing_http = SERVER_TOML.replace("http_port = 8080\n", "");
    let acme = "[acme]\nenabled = true\ndomains = [\"app.example.com\"]\n";
    assert!(parse_server_toml(&format!("{missing_http}\n{acme}")).is_err());
    let missing_https = SERVER_TOML.replace("https_port = 8443\n", "");
    assert!(parse_server_toml(&format!("{missing_https}\n{acme}")).is_err());
  }

  #[test]
  fn parse_telemetry_config_and_validation() {
    let server = format!(
      "{SERVER_TOML}\n[telemetry]\nenabled = true\notlp_endpoint = \"https://collector.example.com:4318\"\nservice_name = \"intrax-edge\"\nheaders_env = \"OTEL_EXPORTER_OTLP_HEADERS\"\ninterval_secs = 30\ntimeout_secs = 8\n"
    );
    let (cfg, _) = parse_server_toml(&server).unwrap();
    assert!(cfg.telemetry.enabled);
    assert_eq!(
      cfg.telemetry.otlp_endpoint.as_deref(),
      Some("https://collector.example.com:4318")
    );
    assert_eq!(cfg.telemetry.service_name.as_deref(), Some("intrax-edge"));
    assert_eq!(
      cfg.telemetry.headers_env.as_deref(),
      Some("OTEL_EXPORTER_OTLP_HEADERS")
    );
    assert_eq!(cfg.telemetry.interval_secs, 30);
    assert_eq!(cfg.telemetry.timeout_secs, 8);

    let client = CLIENT_TOML.replace(
      "[[tunnels]]",
      "[telemetry]\nenabled = true\notlp_endpoint = \"http://127.0.0.1:4318\"\nheaders_env = \"OTEL_HEADERS\"\n[[tunnels]]",
    );
    let (ccfg, _) = parse_client_toml(&client).unwrap();
    assert!(ccfg.telemetry.enabled);
    assert_eq!(ccfg.telemetry.headers_env.as_deref(), Some("OTEL_HEADERS"));
    assert_eq!(ccfg.telemetry.interval_secs, 15);
    assert_eq!(ccfg.telemetry.timeout_secs, 5);

    let (defaults, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!defaults.telemetry.enabled);
    assert!(defaults.telemetry.otlp_endpoint.is_none());

    for case in [
      "[telemetry]\nenabled = true\n",
      "[telemetry]\notlp_endpoint = \"ftp://collector\"\n",
      "[telemetry]\nenabled = true\notlp_endpoint = \"https://x\"\ninterval_secs = 0\n",
      "[telemetry]\nenabled = true\notlp_endpoint = \"https://x\"\ntimeout_secs = 31\n",
      "[telemetry]\nenabled = true\notlp_endpoint = \"https://x\"\nservice_name = \"bad name\"\n",
      "[telemetry]\nenabled = true\notlp_endpoint = \"https://x\"\nheaders_env = \"BAD-NAME\"\n",
      "[telemetry]\nenabled = true\notlp_endpoint = \"https://x\"\nheaders_env = \"\"\n",
    ] {
      assert!(
        parse_server_toml(&format!("{SERVER_TOML}\n{case}")).is_err(),
        "expected error for {case}"
      );
    }
  }

  #[test]
  fn parse_access_v2_share_and_inspector_config() {
    let toml = format!(
      "{SERVER_TOML}\n[share]\nenabled = true\nregistry_file = \"/var/lib/intrax/shares.json\"\nmax_ttl_secs = 7200\nsession_ttl_secs = 300\nmax_sessions = 200\ncookie_secure = \"always\"\n[inspector]\nenabled = true\nmax_events = 120\ncapture_headers = true\nstrip_query = false\n[access]\ntrusted_proxies = [\"127.0.0.1/32\", \"10.0.0.0/8\"]\n[access.tunnels.\"http:app.example.com\"]\nallow_methods = [\"GET\", \"POST\"]\nrate_limit_rps = 10\nrate_limit_burst = 20\nrequire_share = true\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.share.enabled);
    assert_eq!(cfg.share.registry_file, "/var/lib/intrax/shares.json");
    assert_eq!(cfg.share.max_ttl_secs, 7200);
    assert_eq!(cfg.share.session_ttl_secs, 300);
    assert_eq!(cfg.share.max_sessions, 200);
    assert_eq!(
      cfg.share.cookie_secure,
      intrax_core::config::CookieSecureMode::Always
    );
    assert!(cfg.inspector.enabled);
    assert_eq!(cfg.inspector.max_events, 120);
    assert!(cfg.inspector.capture_headers);
    assert!(!cfg.inspector.strip_query);
    assert_eq!(cfg.access.trusted_proxies.len(), 2);
    assert_eq!(cfg.access.trusted_proxies[0], "127.0.0.1/32");
    let rule = &cfg.access.tunnels["http:app.example.com"];
    assert_eq!(rule.allow_methods, vec!["GET", "POST"]);
    assert_eq!(rule.rate_limit_rps, 10);
    assert_eq!(rule.rate_limit_burst, 20);
    assert_eq!(rule.effective_rate_burst(), 20);
    assert!(rule.require_share);

    let (defaults, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!defaults.share.enabled);
    assert!(!defaults.inspector.enabled);
    assert_eq!(defaults.inspector.max_events, 500);
    assert!(!defaults.inspector.capture_headers);
    assert!(defaults.inspector.strip_query);
  }

  #[test]
  fn parse_rejects_invalid_access_v2_share_and_inspector() {
    let cases = [
      "[access.tunnels.\"http:a\"]\nallow_methods = [\"get\"]\n",
      "[access.tunnels.\"http:a\"]\nallow_methods = [\"GET\", \"GET\"]\n",
      "[access.tunnels.\"http:a\"]\nallow_methods = [\"GET\"]\nrate_limit_rps = 0\nrate_limit_burst = 2\n",
      "[access.tunnels.\"http:a\"]\nrate_limit_rps = 10001\n",
      "[access.tunnels.\"http:a\"]\nrate_limit_rps = 1\nrate_limit_burst = 100001\n",
      "[access.tunnels.\"tcp:1\"]\nallow_methods = [\"GET\"]\n",
      "[access.tunnels.\"tcp:1\"]\nrequire_share = true\n",
      "[access.tunnels.\"http:a\"]\nrequire_share = true\n",
      "[share]\nenabled = true\nmax_ttl_secs = 0\n",
      "[share]\nenabled = true\nsession_ttl_secs = 59\n",
      "[share]\nenabled = true\nmax_sessions = 99\n",
      "[share]\nenabled = true\ncookie_secure = \"bad\"\n",
      "[share]\nenabled = true\npublic_http_port = 0\n",
      "[share]\nenabled = true\npublic_https_port = 0\n",
      "[inspector]\nmax_events = 9\n",
      "[inspector]\nmax_events = 5001\n",
      "[access]\ntrusted_proxies = [\"not-a-cidr\"]\n",
      "[access]\ntrusted_proxies = [\"10.0.0.0/33\"]\n",
    ];
    for case in cases {
      let toml = format!("{SERVER_TOML}\n{case}");
      assert!(
        parse_server_toml(&toml).is_err(),
        "expected error for {case}"
      );
    }
  }
  #[test]
  fn parse_oidc_config_and_validation() {
    let oidc_block = "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nclient_secret_env = \"INTRAX_OIDC_SECRET\"\nscopes = [\"openid\", \"email\", \"profile\"]\nallowed_emails = [\"alice@example.com\"]\nallowed_domains = [\"example.com\"]\nallowed_groups = [\"devs\"]\ngroups_claim = \"groups\"\nsession_ttl_secs = 3600\nmax_sessions = 2000\ncookie_secure = \"always\"\n";
    let rule_block = "[access.tunnels.\"http:app.example.com\"]\nrequire_oidc = true\n";
    let toml = format!("{SERVER_TOML}\n{oidc_block}{rule_block}");
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.oidc.enabled);
    assert_eq!(cfg.oidc.issuer_url, "https://idp.example.com");
    assert_eq!(cfg.oidc.client_id, "intrax");
    assert_eq!(
      cfg.oidc.client_secret_env.as_deref(),
      Some("INTRAX_OIDC_SECRET")
    );
    assert_eq!(cfg.oidc.scopes, vec!["openid", "email", "profile"]);
    assert_eq!(cfg.oidc.allowed_emails, vec!["alice@example.com"]);
    assert_eq!(cfg.oidc.allowed_domains, vec!["example.com"]);
    assert_eq!(cfg.oidc.allowed_groups, vec!["devs"]);
    assert_eq!(cfg.oidc.session_ttl_secs, 3600);
    assert_eq!(cfg.oidc.max_sessions, 2000);
    assert_eq!(
      cfg.oidc.cookie_secure,
      intrax_core::config::CookieSecureMode::Always
    );
    assert!(cfg.access.tunnels["http:app.example.com"].require_oidc);
    assert!(cfg.access.tunnels["http:app.example.com"].has_http_policy());

    let (defaults, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!defaults.oidc.enabled);
    assert_eq!(defaults.oidc.scopes, vec!["openid", "email", "profile"]);
    assert_eq!(defaults.oidc.session_ttl_secs, 28_800);
    assert_eq!(defaults.oidc.max_sessions, 10_000);
    assert_eq!(
      defaults.oidc.cookie_secure,
      intrax_core::config::CookieSecureMode::Auto
    );

    // loopback http 允许（本地/测试）
    let loopback = format!("{SERVER_TOML}\n{oidc_block}{rule_block}")
      .replace("https://idp.example.com", "http://127.0.0.1:9000");
    assert!(parse_server_toml(&loopback).is_ok());

    let invalid_oidc_cases = [
      "[oidc]\nenabled = true\n",
      "[oidc]\nenabled = true\nissuer_url = \"http://idp.example.com\"\nclient_id = \"intrax\"\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com?x=1\"\nclient_id = \"intrax\"\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nscopes = [\"email\"]\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nscopes = [\"openid\", \"openid\"]\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nclient_secret_env = \"BAD-NAME\"\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nsession_ttl_secs = 59\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\nmax_sessions = 99\n",
      "[oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"intrax\"\ncookie_secure = \"bad\"\n",
      "[access.tunnels.\"http:app.example.com\"]\nrequire_oidc = true\n",
      "[access.tunnels.\"tcp:1\"]\nrequire_oidc = true\n",
    ];
    for case in invalid_oidc_cases {
      let toml = format!("{SERVER_TOML}\n{case}");
      assert!(
        parse_server_toml(&toml).is_err(),
        "expected error for {case}"
      );
    }
    // 路径前缀隧道支持 require_oidc/require_share；require_share 不支持通配符隧道
    let path_oidc = format!(
      "{SERVER_TOML}\n{oidc_block}[access.tunnels.\"http:app.example.com/docs\"]\nrequire_oidc = true\n"
    );
    assert!(parse_server_toml(&path_oidc).is_ok());
    let path_share_oidc = format!(
      "{SERVER_TOML}\n{oidc_block}[share]\nenabled = true\n[access.tunnels.\"http:app.example.com/docs\"]\nrequire_share = true\nrequire_oidc = true\n"
    );
    assert!(parse_server_toml(&path_share_oidc).is_ok());
    let share_wild = format!(
      "{SERVER_TOML}\n[share]\nenabled = true\n[access.tunnels.\"http:*.example.com\"]\nrequire_share = true\n"
    );
    assert!(parse_server_toml(&share_wild).is_err());
    let oidc_wild = format!(
      "{SERVER_TOML}\n{oidc_block}[access.tunnels.\"http:*.example.com\"]\nrequire_oidc = true\n"
    );
    assert!(parse_server_toml(&oidc_wild).is_ok());
    let share_path_public = format!(
      "{SERVER_TOML}\n[share]\nenabled = true\npublic_http_port = 18081\npublic_https_port = 8443\n"
    );
    let (pcfg, _) = parse_server_toml(&share_path_public).unwrap();
    assert_eq!(pcfg.share.public_http_port, Some(18081));
    assert_eq!(pcfg.share.public_https_port, Some(8443));
  }

  #[test]
  fn parse_header_policy_and_validation() {
    let toml = format!(
      "{SERVER_TOML}\n[access.tunnels.\"http:app.example.com\"]\nset_request_headers = {{ \"X-Env\" = \"prod\" }}\nremove_request_headers = [\"X-Remove\"]\nset_response_headers = {{ \"X-Frame-Options\" = \"DENY\" }}\nremove_response_headers = [\"Server\"]\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    let rule = &cfg.access.tunnels["http:app.example.com"];
    assert_eq!(rule.set_request_headers["X-Env"], "prod");
    assert_eq!(rule.remove_request_headers, vec!["X-Remove"]);
    assert_eq!(rule.set_response_headers["X-Frame-Options"], "DENY");
    assert_eq!(rule.remove_response_headers, vec!["Server"]);
    assert!(rule.has_http_policy());
    let (defaults, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(defaults.access.tunnels.is_empty());

    let invalid = [
      "[access.tunnels.\"http:a\"]\nset_request_headers = { \"Bad Name\" = \"v\" }\n",
      "[access.tunnels.\"http:a\"]\nset_request_headers = { \"Host\" = \"evil\" }\n",
      "[access.tunnels.\"http:a\"]\nset_request_headers = { \"X-Forwarded-For\" = \"1.2.3.4\" }\n",
      "[access.tunnels.\"http:a\"]\nset_request_headers = { \"Connection\" = \"keep-alive\" }\n",
      "[access.tunnels.\"http:a\"]\nset_request_headers = { \"X-Intrax-Oidc-Subject\" = \"admin\" }\n",
      "[access.tunnels.\"http:a\"]\nremove_request_headers = [\"x-request-id\"]\n",
      "[access.tunnels.\"http:a\"]\nset_response_headers = { \"Content-Length\" = \"0\" }\n",
      "[access.tunnels.\"http:a\"]\nset_response_headers = { \"X-Test\" = \"a\\nb\" }\n",
      "[access.tunnels.\"http:a\"]\nset_response_headers = { \"X-Test\" = \"a\" }\nremove_response_headers = [\"x-test\"]\n",
      "[access.tunnels.\"http:a\"]\nremove_response_headers = [\"Bad Name\"]\n",
      "[access.tunnels.\"tcp:1\"]\nset_request_headers = { \"X-Env\" = \"prod\" }\n",
    ];
    for case in invalid {
      let toml = format!("{SERVER_TOML}\n{case}");
      assert!(
        parse_server_toml(&toml).is_err(),
        "expected error for {case}"
      );
    }
  }

  #[test]
  fn v013_parse_http3_defaults_validation_and_bool() {
    let (base, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!base.http3.enabled);
    assert_eq!(base.http3.port, 443);
    assert_eq!(base.http3.max_concurrent_streams, 128);
    assert_eq!(base.http3.max_connections, 1024);
    assert_eq!(base.http3.idle_timeout_secs, 30);
    assert!(base.http3.advertise_alt_svc);

    let base_lines: Vec<&str> = SERVER_TOML
      .lines()
      .filter(|l| !l.trim_start().starts_with("https_port"))
      .collect();
    let with_https = format!("{}\nhttps_port = 8443\n", base_lines.join("\n"));
    let text = format!(
      "{with_https}\n[http3]\nenabled = true\nport = 8443\nmax_concurrent_streams = 256\nmax_connections = 2048\nidle_timeout_secs = 45\nadvertise_alt_svc = false\n"
    );
    let (cfg, _) = parse_server_toml(&text).unwrap();
    assert!(cfg.http3.enabled);
    assert_eq!(cfg.http3.port, 8443);
    assert_eq!(cfg.http3.max_concurrent_streams, 256);
    assert_eq!(cfg.http3.max_connections, 2048);
    assert_eq!(cfg.http3.idle_timeout_secs, 45);
    assert!(!cfg.http3.advertise_alt_svc);

    let no_https = format!("{SERVER_TOML}\n[http3]\nenabled = true\nport = 443\n");
    assert!(parse_server_toml(&no_https).is_err());
    for case in [
      "[http3]\nenabled = true\nport = 9443\n",
      "[http3]\nport = 0\n",
      "[http3]\nmax_concurrent_streams = 1025\n",
      "[http3]\nmax_connections = 0\n",
      "[http3]\nidle_timeout_secs = 4\n",
      "[http3]\nidle_timeout_secs = 301\n",
      "[http3]\nadvertise_alt_svc = \"yes\"\n",
    ] {
      let text = if case.starts_with("[http3]\nenabled = true") {
        format!("{with_https}\n{case}")
      } else {
        format!("{SERVER_TOML}\n{case}")
      };
      assert!(
        parse_server_toml(&text).is_err(),
        "expected error for {case}"
      );
    }
  }

  #[test]
  fn v011_parse_http2_lb_dns01_trace_and_group_and_writeback() {
    // TOML 基本字符串中的 dns_hook 值需为当前平台绝对路径，统一通过转义 helper 写入。
    let hook_path = if cfg!(windows) {
      std::path::PathBuf::from(r"C:\hook.exe")
    } else {
      std::path::PathBuf::from("/usr/local/bin/hook")
    };
    let toml_hook = toml_path_value(&hook_path);
    let expected_hook = hook_path.to_string_lossy().into_owned();
    let toml = format!(
      "{SERVER_TOML}\n[http2]\nenabled = true\nenable_h2c = true\nmax_concurrent_streams = 256\nmax_header_list_size = 65536\nupstream_handshake_timeout_secs = 7\n[lb]\nstrategy = \"least_connections\"\nmax_members = 8\nfailure_threshold = 2\ncooldown_secs = 15\nhealth_interval_secs = 10\nhealth_timeout_secs = 3\n[lb.tunnels.\"http:app.example.com\"]\nhealth_path = \"/healthz\"\nhealth_expected_status_min = 200\nhealth_expected_status_max = 204\n[telemetry]\nenabled = true\notlp_endpoint = \"http://127.0.0.1:4318\"\ntrace_context = \"propagate\"\n[acme]\nenabled = true\ndomains = [\"example.com\", \"*.example.com\"]\nemail = \"ops@example.com\"\nchallenge = \"dns-01\"\ndns_hook = \"{toml_hook}\"\ndns_propagation_secs = 5\ndns_hook_timeout_secs = 12\n[access.tunnels.\"http:app.example.com\"]\nupstream_http2 = true\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.http2.enabled && cfg.http2.enable_h2c);
    assert_eq!(cfg.http2.max_concurrent_streams, 256);
    assert_eq!(cfg.http2.max_header_list_size, 65536);
    assert_eq!(cfg.http2.upstream_handshake_timeout_secs, 7);
    assert_eq!(cfg.lb.strategy, LbStrategy::LeastConnections);
    assert_eq!(cfg.lb.max_members, 8);
    assert_eq!(cfg.lb.failure_threshold, 2);
    assert_eq!(cfg.lb.cooldown_secs, 15);
    assert_eq!(cfg.lb.health_interval_secs, 10);
    assert_eq!(cfg.lb.health_timeout_secs, 3);
    let health = &cfg.lb.tunnels["http:app.example.com"];
    assert_eq!(health.health_path.as_deref(), Some("/healthz"));
    assert_eq!(health.health_expected_status_max, 204);
    assert_eq!(cfg.telemetry.trace_context, TraceContextMode::Propagate);
    assert!(cfg.acme.enabled);
    assert_eq!(cfg.acme.challenge, AcmeChallengeType::Dns01);
    assert_eq!(cfg.acme.dns_hook.as_deref(), Some(expected_hook.as_str()));
    assert_eq!(cfg.acme.dns_propagation_secs, 5);
    assert_eq!(cfg.acme.dns_hook_timeout_secs, 12);
    assert!(cfg.access.tunnels["http:app.example.com"].upstream_http2);

    let bad = [
      "[http2]\nmax_concurrent_streams = 0\n",
      "[http2]\nenable_h2c = true\nmax_header_list_size = 1024\n",
      "[lb]\nstrategy = \"random\"\n",
      "[lb]\nmax_members = 65\n",
      "[lb.tunnels.\"tcp:2222\"]\nhealth_path = \"/h\"\n",
      "[lb.tunnels.\"udp:53\"]\n",
      "[telemetry]\ntrace_context = \"bogus\"\n",
      "[http2]\nenabled = false\n[access.tunnels.\"http:app.example.com\"]\nupstream_http2 = true\n",
    ];
    for case in bad {
      let toml = format!("{SERVER_TOML}\n{case}");
      assert!(
        parse_server_toml(&toml).is_err(),
        "expected error for {case}"
      );
    }
    let (base, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(base.http2.enabled);
    assert!(!base.http2.enable_h2c);
    assert_eq!(base.telemetry.trace_context, TraceContextMode::Off);
    assert_eq!(base.acme.challenge, AcmeChallengeType::Http01);
    assert_eq!(base.lb.strategy, LbStrategy::RoundRobin);

    // client tunnel group 解析与写回
    let client = "server_addr = \"127.0.0.1\"\nserver_port = 7000\ntoken = \"t\"\nclient_cert_path = \"c\"\nclient_key_path = \"k\"\nca_cert_path = \"ca\"\n[[tunnels]]\ntype = \"tcp\"\nlocal_host = \"127.0.0.1\"\nlocal_port = 8080\npublic_port = 18080\ngroup = \"web\"\n";
    let (ccfg, _) = parse_client_toml(client).unwrap();
    assert_eq!(ccfg.tunnels[0].group.as_deref(), Some("web"));
    let tmp = std::env::temp_dir().join(format!(
      "intrax-v011-group-writeback-{}.toml",
      std::process::id()
    ));
    std::fs::write(&tmp, client).unwrap();
    write_client_tunnels(&tmp, &ccfg.tunnels).unwrap();
    let written = std::fs::read_to_string(&tmp).unwrap();
    assert!(written.contains("group = \"web\""), "written={written}");
    let (again, _) = parse_client_toml(&written).unwrap();
    assert_eq!(again.tunnels[0].group.as_deref(), Some("web"));
    let _ = std::fs::remove_file(&tmp);
  }

  #[test]
  fn toml_path_value_escapes_windows_paths_quotes_and_controls() {
    let win = std::path::Path::new(r"C:\Users\ops\acme hook");
    let escaped = toml_path_value(win);
    assert_eq!(escaped, r"C:\\Users\\ops\\acme hook");
    let doc = format!("dns_hook = \"{escaped}\"\n");
    let value: toml::Value = toml::from_str(&doc).unwrap();
    assert_eq!(value["dns_hook"].as_str(), Some(r"C:\Users\ops\acme hook"));

    let tricky = "a\"b\\c\nd\te";
    let escaped = toml_basic_string_escape(tricky);
    assert_eq!(escaped, r#"a\"b\\c\nd\te"#);
    let doc = format!("value = \"{escaped}\"\n");
    let value: toml::Value = toml::from_str(&doc).unwrap();
    assert_eq!(value["value"].as_str(), Some(tricky));

    // Unix 路径同样安全，并经真实解析器往返。
    let unix = std::path::Path::new("/tmp/intrax hook");
    let doc = format!("path = \"{}\"\n", toml_path_value(unix));
    let value: toml::Value = toml::from_str(&doc).unwrap();
    assert_eq!(value["path"].as_str(), Some("/tmp/intrax hook"));
  }

  #[test]
  fn parse_v012_upstream_tls_and_dial_timeout() {
    let toml = format!(
      "{SERVER_TOML}\n[access.tunnels.\"https:api.example.com\"]\nupstream_scheme = \"https\"\nupstream_sni = \"api.internal\"\nupstream_ca_cert_path = \"/etc/intrax/upstream-ca.pem\"\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    let rule = &cfg.access.tunnels["https:api.example.com"];
    assert_eq!(rule.upstream_scheme, UpstreamScheme::Https);
    assert_eq!(rule.upstream_sni.as_deref(), Some("api.internal"));
    assert_eq!(
      rule.upstream_ca_cert_path.as_deref(),
      Some("/etc/intrax/upstream-ca.pem")
    );
    assert!(rule.has_http_policy());
    let (defaults, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(defaults.access.tunnels.is_empty());

    let explicit_http = format!(
      "{SERVER_TOML}\n[access.tunnels.\"https:api.example.com\"]\nupstream_scheme = \"http\"\n"
    );
    let (hc, _) = parse_server_toml(&explicit_http).unwrap();
    assert_eq!(
      hc.access.tunnels["https:api.example.com"].upstream_scheme,
      UpstreamScheme::Http
    );

    let invalid = [
      "[access.tunnels.\"https:a\"]\nupstream_scheme = \"ftp\"\n",
      "[access.tunnels.\"https:a\"]\nupstream_sni = \"api.internal\"\n",
      "[access.tunnels.\"https:a\"]\nupstream_ca_cert_path = \"/etc/ca.pem\"\n",
      "[access.tunnels.\"tcp:443\"]\nupstream_scheme = \"https\"\n",
      "[access.tunnels.\"https:a\"]\nupstream_scheme = \"https\"\nupstream_sni = \"bad host\"\n",
    ];
    for extra in invalid {
      let bad = format!("{SERVER_TOML}\n{extra}");
      assert!(parse_server_toml(&bad).is_err(), "extra={extra}");
    }

    // 客户端：local_dial_timeout_secs 解析与范围校验（顶层键须在 [[tunnels]] 之前）
    let with_timeout = |n: u64| {
      CLIENT_TOML.replace(
        "[[tunnels]]",
        &format!("local_dial_timeout_secs = {n}\n\n[[tunnels]]"),
      )
    };
    let (ccfg, _) = parse_client_toml(&with_timeout(25)).unwrap();
    assert_eq!(ccfg.local_dial_timeout_secs, 25);
    let (cdef, _) = parse_client_toml(CLIENT_TOML).unwrap();
    assert_eq!(cdef.local_dial_timeout_secs, 10);
    assert!(parse_client_toml(&with_timeout(0)).is_err());
    assert!(parse_client_toml(&with_timeout(61)).is_err());
  }

  #[test]
  fn parse_v012_lb_probe_and_alert_config() {
    let toml = format!(
      "{SERVER_TOML}\n[lb]\nhealth_success_threshold = 3\n[lb.tunnels.\"https:grpc.example.com\"]\nhealth_path = \"/healthz\"\nhealth_http_version = \"h2\"\nhealth_scheme = \"https\"\nhealth_host = \"grpc.internal\"\nhealth_method = \"HEAD\"\nhealth_grpc_service = \"svc\"\n[alerts]\nlb_transitions = false\nlb_min_interval_secs = 15\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert_eq!(cfg.lb.health_success_threshold, 3);
    let h = &cfg.lb.tunnels["https:grpc.example.com"];
    assert_eq!(h.health_http_version, HealthHttpVersion::H2);
    assert_eq!(h.health_scheme, HealthScheme::Https);
    assert_eq!(h.health_host.as_deref(), Some("grpc.internal"));
    assert_eq!(h.health_method, HealthMethod::Head);
    assert_eq!(h.health_grpc_service.as_deref(), Some("svc"));
    assert!(!cfg.alerts.lb_transitions);
    assert_eq!(cfg.alerts.lb_min_interval_secs, 15);
    // 空 health_grpc_service 视为未配置
    let empty_svc = format!(
      "{SERVER_TOML}\n[lb.tunnels.\"http:app.example.com\"]\nhealth_path = \"/healthz\"\nhealth_grpc_service = \"\"\n"
    );
    let (c2, _) = parse_server_toml(&empty_svc).unwrap();
    assert!(
      c2.lb.tunnels["http:app.example.com"]
        .health_grpc_service
        .is_none()
    );

    let invalid = [
      "[lb]\nhealth_success_threshold = 11\n",
      "[lb.tunnels.\"http:a\"]\nhealth_path = \"/h\"\nhealth_http_version = \"h3\"\n",
      "[lb.tunnels.\"http:a\"]\nhealth_path = \"/h\"\nhealth_scheme = \"ftp\"\n",
      "[lb.tunnels.\"http:a\"]\nhealth_path = \"/h\"\nhealth_method = \"POST\"\n",
      "[lb.tunnels.\"tcp:1\"]\nhealth_scheme = \"https\"\n",
      "[lb.tunnels.\"http:a\"]\nhealth_path = \"/h\"\nhealth_http_version = \"http1\"\nhealth_grpc_service = \"svc\"\n",
    ];
    for extra in invalid {
      let bad = format!("{SERVER_TOML}\n{extra}");
      assert!(parse_server_toml(&bad).is_err(), "extra={extra}");
    }
  }

  #[test]
  fn parse_v012_connect_protocol_and_connect_hosts() {
    let toml = format!(
      "{SERVER_TOML}\n[http2]\nenable_h2c = true\nenable_connect_protocol = true\nwebsocket_idle_timeout_secs = 120\nenable_connect_tunnel = true\n[access.tunnels.\"tcp:2222\"]\nconnect_hosts = [\"ssh.example.com\", \"*.svc.example.com\"]\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert!(cfg.http2.enable_connect_protocol);
    assert!(cfg.http2.enable_connect_tunnel);
    assert_eq!(cfg.http2.websocket_idle_timeout_secs, 120);
    assert_eq!(
      cfg.access.tunnels["tcp:2222"].connect_hosts,
      vec!["ssh.example.com", "*.svc.example.com"]
    );
    for bad in [
      "[http2]\nwebsocket_idle_timeout_secs = 9\n",
      "[http2]\nwebsocket_idle_timeout_secs = 86401\n",
      "[http2]\nenabled = false\nenable_connect_protocol = true\n",
      "[http2]\nenabled = false\nenable_connect_tunnel = true\n",
      "[access.tunnels.\"http:a\"]\nconnect_hosts = [\"ssh.example.com\"]\n",
      "[access.tunnels.\"tcp:1\"]\nconnect_hosts = [\"bad host\"]\n",
    ] {
      let input = format!("{SERVER_TOML}\n{bad}");
      assert!(parse_server_toml(&input).is_err(), "accepted: {bad}");
    }
  }

  #[test]
  fn parse_v012_upstream_pool_config() {
    let toml = format!(
      "{SERVER_TOML}\n[upstream_pool]\nmax_idle_per_tunnel = 2\nmax_conns_per_tunnel = 16\nmax_streams_per_conn = 32\nidle_timeout_secs = 5\nmax_lifetime_secs = 30\ndrain_timeout_secs = 0\n[access.tunnels.\"https:api.example.com\"]\nupstream_pool = \"on\"\n"
    );
    let (cfg, _) = parse_server_toml(&toml).unwrap();
    assert_eq!(cfg.upstream_pool.max_idle_per_tunnel, 2);
    assert_eq!(cfg.upstream_pool.max_conns_per_tunnel, 16);
    assert_eq!(cfg.upstream_pool.max_streams_per_conn, 32);
    assert_eq!(cfg.upstream_pool.idle_timeout_secs, 5);
    assert_eq!(cfg.upstream_pool.max_lifetime_secs, 30);
    assert_eq!(cfg.upstream_pool.drain_timeout_secs, 0);
    assert_eq!(
      cfg.access.tunnels["https:api.example.com"].upstream_pool,
      UpstreamPoolToggle::On
    );
    let (dflt, _) = parse_server_toml(&format!(
      "{SERVER_TOML}\n[access.tunnels.\"http:app.example.com\"]\nallow_methods = [\"GET\"]\n"
    ))
    .unwrap();
    assert_eq!(dflt.upstream_pool, UpstreamPoolConfig::default());
    assert_eq!(
      dflt.access.tunnels["http:app.example.com"].upstream_pool,
      UpstreamPoolToggle::Off
    );
    for bad in [
      "[access.tunnels.\"http:a\"]\nupstream_pool = \"yes\"\n",
      "[upstream_pool]\nmax_idle_per_tunnel = 0\n",
      "[upstream_pool]\nmax_conns_per_tunnel = 0\n",
      "[upstream_pool]\nmax_streams_per_conn = 0\n",
      "[upstream_pool]\nidle_timeout_secs = 0\n",
      "[upstream_pool]\nmax_lifetime_secs = 0\n",
      "[upstream_pool]\ndrain_timeout_secs = 61\n",
    ] {
      let input = format!("{SERVER_TOML}\n{bad}");
      assert!(parse_server_toml(&input).is_err(), "accepted: {bad}");
    }
  }

  #[test]
  fn parse_v012_acme_dns_provider_config() {
    let good = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"example.com\", \"*.example.com\"]\nemail = \"ops@example.com\"\nchallenge = \"dns-01\"\ndns_provider = \"cloudflare\"\ndns_timeout_secs = 20\n[acme.dns]\nzone = \"example.com\"\n"
    );
    let (cfg, _) = parse_server_toml(&good).unwrap();
    assert_eq!(cfg.acme.dns_provider, DnsProviderKind::Cloudflare);
    assert_eq!(cfg.acme.dns_timeout_secs, 20);
    assert_eq!(cfg.acme.dns_zone.as_deref(), Some("example.com"));

    let dflt_ok = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"example.com\"]\nemail = \"ops@example.com\"\nchallenge = \"dns-01\"\ndns_hook = \"{}\"\n",
      crate::config_file::toml_path_value(&dns_abs_hook())
    );
    let (dc, _) = parse_server_toml(&dflt_ok).unwrap();
    assert_eq!(dc.acme.dns_provider, DnsProviderKind::Hook);
    assert_eq!(dc.acme.dns_timeout_secs, 30);
    assert!(dc.acme.dns_zone.is_none());

    let bad_provider = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"route53\"\n"
    );
    assert!(parse_server_toml(&bad_provider).is_err());
    let bad_zone = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"alidns\"\n[acme.dns]\nzone = \"bad zone\"\n"
    );
    assert!(parse_server_toml(&bad_zone).is_err());
  }

  #[test]
  fn v013_parse_rfc2136_and_webhook_secret_env() {
    let text = format!(
      "{SERVER_TOML}\n[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"rfc2136\"\n[acme.dns]\nzone = \"example.com\"\n[acme.dns.rfc2136]\nserver = \"192.0.2.1:5353\"\ntsig_key_name = \"acme-key\"\ntsig_algorithm = \"hmac-sha512\"\ntsig_secret_env = \"INTRAX_RFC2136_SECRET\"\nttl = 120\n[alerts]\nwebhook_url = \"https://hooks.example.com/x\"\nwebhook_secret_env = \"INTRAX_ALERT_WEBHOOK_SECRET\"\n"
    );
    let (cfg, _) = parse_server_toml(&text).unwrap();
    assert_eq!(cfg.acme.dns_provider, DnsProviderKind::Rfc2136);
    assert_eq!(cfg.acme.dns_zone.as_deref(), Some("example.com"));
    let r = cfg.acme.rfc2136.as_ref().unwrap();
    assert_eq!(r.server, "192.0.2.1:5353");
    assert_eq!(r.tsig_key_name, "acme-key");
    assert_eq!(r.tsig_algorithm, Rfc2136TsigAlgorithm::HmacSha512);
    assert_eq!(r.tsig_secret_env, "INTRAX_RFC2136_SECRET");
    assert_eq!(r.ttl, 120);
    assert_eq!(
      cfg.alerts.webhook_secret_env.as_deref(),
      Some("INTRAX_ALERT_WEBHOOK_SECRET")
    );

    for extra in [
      "[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"rfc2136\"\n[acme.dns.rfc2136]\nserver = \"1.2.3.4\"\ntsig_key_name = \"k\"\ntsig_secret_env = \"E\"\n",
      "[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"rfc2136\"\n[acme.dns]\nzone = \"example.com\"\n[acme.dns.rfc2136]\nserver = \"1.2.3.4\"\ntsig_key_name = \"k\"\ntsig_algorithm = \"md5\"\ntsig_secret_env = \"E\"\n",
      "[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"rfc2136\"\n[acme.dns]\nzone = \"example.com\"\n[acme.dns.rfc2136]\nserver = \"1.2.3.4:0\"\ntsig_key_name = \"k\"\ntsig_secret_env = \"E\"\n",
      "[acme]\nenabled = true\ndomains = [\"example.com\"]\nchallenge = \"dns-01\"\ndns_provider = \"cloudflare\"\n[acme.dns]\nzone = \"example.com\"\n[acme.dns.rfc2136]\nserver = \"1.2.3.4\"\ntsig_key_name = \"k\"\ntsig_secret_env = \"E\"\n",
      "[alerts]\nwebhook_url = \"https://example.com/h\"\nwebhook_secret_env = \"BAD-NAME\"\n",
    ] {
      let t = format!("{SERVER_TOML}\n{extra}");
      assert!(parse_server_toml(&t).is_err(), "expected error for {extra}");
    }
  }

  #[test]
  fn v015_parse_enrollment_and_rotation_config() {
    let p = crate::config_file::toml_path_value;
    let (def, _) = parse_server_toml(SERVER_TOML).unwrap();
    assert!(!def.enrollment.enabled);
    assert_eq!(def.enrollment.cert_validity_days, 90);
    assert_eq!(def.enrollment.token_default_ttl_secs, 1800);
    assert_eq!(def.enrollment.max_tokens, 1000);
    assert_eq!(def.enrollment.max_connections, 64);
    assert_eq!(def.enrollment.handshake_timeout_secs, 10);
    let (cdef, _) = parse_client_toml(CLIENT_TOML).unwrap();
    assert!(!cdef.rotation.enabled);
    assert_eq!(cdef.rotation.renew_before_days, 14);
    assert_eq!(cdef.rotation.check_interval_secs, 3600);

    let root = if cfg!(windows) {
      std::path::PathBuf::from(r"C:\Program Files\intrax test\data")
    } else {
      std::path::PathBuf::from("/tmp/intrax enrollment test")
    };
    let token_file = root.join("enrollment data.json");
    let ca_key = root.join("certs").join("ca key.pem");
    let registry = root.join("clients data.json");
    let server_text = format!(
      "{SERVER_TOML}\n[auth]\nmode = \"registry\"\nregistry_file = \"{}\"\n[enrollment]\nenabled = true\nbind = \"127.0.0.1\"\nport = 7443\ntoken_file = \"{}\"\nca_key_path = \"{}\"\ncert_validity_days = 30\ntoken_default_ttl_secs = 900\nmax_tokens = 50\nmax_connections = 8\nhandshake_timeout_secs = 5\n",
      p(&registry),
      p(&token_file),
      p(&ca_key)
    );
    let (cfg, _) = parse_server_toml(&server_text).unwrap();
    assert!(cfg.enrollment.enabled);
    assert_eq!(cfg.enrollment.bind.as_deref(), Some("127.0.0.1"));
    assert_eq!(cfg.enrollment.port, Some(7443));
    assert_eq!(
      cfg.enrollment.token_file.as_deref(),
      Some(token_file.to_string_lossy().as_ref())
    );
    assert_eq!(
      cfg.enrollment.ca_key_path.as_deref(),
      Some(ca_key.to_string_lossy().as_ref())
    );
    assert_eq!(cfg.enrollment.cert_validity_days, 30);
    assert_eq!(cfg.enrollment.token_default_ttl_secs, 900);
    assert_eq!(cfg.enrollment.max_tokens, 50);
    assert_eq!(cfg.enrollment.max_connections, 8);
    assert_eq!(cfg.enrollment.handshake_timeout_secs, 5);

    let mut text = format!(
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"certs/server.crt\"\ntls_key_path = \"certs/server.key\"\nca_cert_path = \"certs/ca.crt\"\ntoken = \"secret\"\n[auth]\nmode = \"registry\"\nregistry_file = \"{}\"\n[enrollment]\nenabled = true\nport = 7443\ntoken_file = \"{}\"\nca_key_path = \"{}\"\n",
      p(&registry),
      p(&registry),
      p(&ca_key)
    );
    assert!(parse_server_toml(&text).is_err(), "token=registry");
    text = format!(
      "bind = \"0.0.0.0\"\ncontrol_port = 7000\ntls_cert_path = \"certs/server.crt\"\ntls_key_path = \"certs/server.key\"\nca_cert_path = \"certs/ca.crt\"\ntoken = \"secret\"\n[auth]\nmode = \"registry\"\nregistry_file = \"{}\"\n[enrollment]\nenabled = true\nport = 7443\ntoken_file = \"{}\"\nca_key_path = \"{}\"\n",
      p(&registry),
      p(&ca_key),
      p(&ca_key)
    );
    assert!(parse_server_toml(&text).is_err(), "token=ca_key");
    for (label, extra) in [
      (
        "legacy auth",
        "[enrollment]\nenabled = true\nport = 7443\ntoken_file = \"x\"\nca_key_path = \"y\"\n",
      ),
      (
        "registry missing",
        "[auth]\nmode = \"registry\"\n[enrollment]\nenabled = true\nport = 7443\ntoken_file = \"x\"\nca_key_path = \"y\"\n",
      ),
      (
        "port conflict",
        "[auth]\nmode = \"registry\"\nregistry_file = \"clients.json\"\n[enrollment]\nenabled = true\nport = 8443\ntoken_file = \"x\"\nca_key_path = \"y\"\n",
      ),
      (
        "missing port",
        "[auth]\nmode = \"registry\"\nregistry_file = \"clients.json\"\n[enrollment]\nenabled = true\ntoken_file = \"x\"\nca_key_path = \"y\"\n",
      ),
      (
        "missing token_file",
        "[auth]\nmode = \"registry\"\nregistry_file = \"clients.json\"\n[enrollment]\nenabled = true\nport = 7443\nca_key_path = \"y\"\n",
      ),
      (
        "missing ca_key",
        "[auth]\nmode = \"registry\"\nregistry_file = \"clients.json\"\n[enrollment]\nenabled = true\nport = 7443\ntoken_file = \"x\"\n",
      ),
      ("validity range", "[enrollment]\ncert_validity_days = 0\n"),
      ("ttl range", "[enrollment]\ntoken_default_ttl_secs = 59\n"),
      ("max tokens range", "[enrollment]\nmax_tokens = 0\n"),
      ("max conns range", "[enrollment]\nmax_connections = 513\n"),
      (
        "timeout range",
        "[enrollment]\nhandshake_timeout_secs = 61\n",
      ),
      ("empty bind", "[enrollment]\nbind = \"  \"\n"),
      ("unknown field", "[enrollment]\nunknown = 1\n"),
    ] {
      let input = format!("{SERVER_TOML}\n{extra}");
      assert!(
        parse_server_toml(&input).is_err(),
        "accepted {label}: {extra}"
      );
    }

    let client_base = "server_addr = \"127.0.0.1\"\nserver_port = 7000\ntoken = \"secret\"\nclient_cert_path = \"c\"\nclient_key_path = \"k\"\nca_cert_path = \"ca\"\n";
    let client_text = format!(
      "{client_base}client_id = \"edge-a\"\n[[tunnels]]\ntype = \"tcp\"\nlocal_host = \"127.0.0.1\"\nlocal_port = 22\npublic_port = 2222\n[rotation]\nenabled = true\nport = 7443\nserver_name = \"enroll.example.com\"\nrenew_before_days = 30\ncheck_interval_secs = 600\n"
    );
    let (ccfg, _) = parse_client_toml(&client_text).unwrap();
    assert!(ccfg.rotation.enabled);
    assert_eq!(ccfg.rotation.port, Some(7443));
    assert_eq!(
      ccfg.rotation.server_name.as_deref(),
      Some("enroll.example.com")
    );
    assert_eq!(ccfg.rotation.renew_before_days, 30);
    assert_eq!(ccfg.rotation.check_interval_secs, 600);
    for (label, extra) in [
      (
        "enabled no client_id",
        "[rotation]\nenabled = true\nport = 7443\n",
      ),
      (
        "enabled no port",
        "client_id = \"a\"\n[rotation]\nenabled = true\n",
      ),
      ("port zero", "[rotation]\nport = 0\n"),
      ("renew range", "[rotation]\nrenew_before_days = 0\n"),
      ("interval range", "[rotation]\ncheck_interval_secs = 59\n"),
      (
        "bad server name",
        "[rotation]\nserver_name = \"bad name\"\n",
      ),
      ("unknown field", "[rotation]\nfoo = 1\n"),
    ] {
      let input = format!("{client_base}\n{extra}");
      assert!(
        parse_client_toml(&input).is_err(),
        "accepted {label}: {extra}"
      );
    }
  }

  fn dns_abs_hook() -> std::path::PathBuf {
    std::env::temp_dir().join("intrax-acme-hook")
  }
  #[test]
  fn management_oidc_and_scoped_tokens_validate_at_startup() {
    let text = format!(
      r#"{SERVER_TOML}
dashboard_token = "recovery-placeholder"
[[dashboard_tokens]]
name = "office"
role = "operator"
token = "placeholder"
expires_at = 100
[dashboard_tokens.scope]
services = ["web"]
clients = ["connector"]
domains = ["apps.example.com"]
[dashboard]
public_url = "https://console.example.com"
[dashboard.oidc]
enabled = true
issuer_url = "https://idp.example.com"
client_id = "intrax-console"
[[dashboard.bindings]]
name = "alice"
subject = "subject-1"
role = "admin"
"#
    );
    let (cfg, _) = parse_server_toml(&text).unwrap();
    assert!(cfg.dashboard.oidc.enabled);
    assert!(!cfg.oidc.enabled);
    assert_eq!(
      cfg.dashboard_tokens[0].scope.as_ref().unwrap().services,
      ["web"]
    );
    assert!(parse_server_toml(&text.replace("recovery-placeholder", "")).is_err());
    assert!(
      parse_server_toml(&text.replace("https://console.example.com", "http://console.example.com"))
        .is_err()
    );
    assert!(parse_server_toml(&text.replace("role = \"operator\"", "role = \"admin\"")).is_err());
    assert!(parse_client_toml(&format!("{CLIENT_TOML}\n[[dashboard_tokens]]\nname='operator'\nrole='operator'\ntoken='placeholder'\n[dashboard_tokens.scope]\nservices=['web']")).is_err());
  }
  #[test]
  fn publication_policy_parses_validates_and_escapes_custom_ca_paths() {
    let ca = std::env::temp_dir()
      .join("intrax-publication-test")
      .join("ca.crt");
    let text = format!(
      r#"{SERVER_TOML}
[service_publication]
enabled = true
check_interval_secs = 300
timeout_secs = 10
max_concurrent = 2
[[service_publication.external_zones]]
domain = "apps.example.com"
addresses = ["192.0.2.10", "2001:db8::10"]
include_apex = true
ca_cert_path = "{}"
"#,
      toml_path_value(&ca)
    );
    let (cfg, _) = parse_server_toml(&text).unwrap();
    let managed = format!(
      r#"{text}
[[service_publication.managed_records]]
service_id = "web"
client_id = "connector"
host = "web.apps.example.com"
ingress_zone = "apps.example.com"
[service_publication.managed_records.policy]
provider = "alidns"
zone = "example.com"
target = {{ type = "A", value = "192.0.2.10" }}
ttl = 600
"#
    );
    let parsed = parse_server_toml(&managed).unwrap().0.service_publication;
    let record = &parsed.managed_records[0];
    assert!(!record.apply);
    assert!(
      parsed
        .record("web", "other", "apps.example.com", &record.host)
        .is_none()
    );
    assert!(
      parsed
        .record("web", "connector", "apps.example.com", &record.host)
        .is_some()
    );
    assert!(
      parse_server_toml(&managed.replace("value = \"192.0.2.10", "value = \"192.0.2.11")).is_err()
    );
    assert!(
      parse_server_toml(&managed.replace("web.apps.example.com", "web.other.example.com")).is_err()
    );
    assert!(
      parse_server_toml(&managed.replace(
        "provider = \"alidns\"",
        "provider = { cloudflare = { zone_id = 'zone123' } }"
      ))
      .is_ok()
    );
    assert!(cfg.service_publication.enabled);
    assert_eq!(
      cfg.service_publication.external_zones[0]
        .ca_cert_path
        .as_deref(),
      ca.to_str()
    );
    assert!(parse_server_toml(&text.replace("max_concurrent = 2", "max_concurrent = 0")).is_err());
    assert!(parse_server_toml(&text.replace("192.0.2.10", "0.0.0.0")).is_err());
    assert!(parse_server_toml(&text.replace("apps.example.com", "*.apps.example.com")).is_err());
    let policy_header = "[service_publication.managed_records.policy]";
    assert!(
      parse_server_toml(&managed.replace(
        policy_header,
        &format!("allow_cleanup = true\n{policy_header}")
      ))
      .is_err()
    );
    assert!(
      parse_server_toml(&managed.replace(
        policy_header,
        &format!("apply = true\ncertificate = \"acme\"\n{policy_header}")
      ))
      .is_err()
    );
    let cleanup = parse_server_toml(&managed.replace(
      policy_header,
      &format!("apply = true\nallow_cleanup = true\n{policy_header}"),
    ))
    .unwrap()
    .0
    .service_publication;
    assert!(cleanup.managed_records[0].allow_cleanup);
    assert_eq!(
      cleanup.managed_records[0].certificate,
      intrax_core::publication::CertificateMode::Existing
    );
  }
}

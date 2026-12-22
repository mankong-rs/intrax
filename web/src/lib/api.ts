export interface TunnelView {
  id: string;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
  egress_bps: number;
  ingress_bps: number;
  daily_quota: number;
  used_today: number;
  remaining: number;
  limited: boolean;
}

export interface ClientView {
  id: string;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
  egress_bps: number;
  ingress_bps: number;
}

export interface FastpathFlows {
  splice: number;
  ktls_copy: number;
  userspace: number;
}

export interface FastpathFallbacks {
  rate_limited: number;
  zero_copy_off: number;
  splice_unsupported: number;
  ktls_unavailable?: number;
}

export interface FastpathLive {
  flows: FastpathFlows;
  fallbacks: FastpathFallbacks;
}

export interface LiveView {
  total_active_flows: number;
  total_bytes_egress: number;
  total_bytes_ingress: number;
  total_errors?: number;
  sessions_online?: number;
  uptime_secs?: number;
  fastpath?: FastpathLive;
  tunnels: TunnelView[];
  clients: ClientView[];
}

export interface LimitStatus {
  daily_quota: number;
  used_today: number;
  reserved?: number;
  remaining: number;
  egress_bps: number;
  limited: boolean;
}

export interface Acc {
  egress: number;
  ingress: number;
  flows: number;
  errors: number;
}

export interface Report {
  from: number;
  to: number;
  tunnels: Record<string, Acc>;
  clients: Record<string, Acc>;
}

let csrfToken: string | null = null;

export function authHeaders(): Record<string, string> {
  const t = localStorage.getItem("intrax_token");
  return t ? { Authorization: `Bearer ${t}` } : csrfToken ? { "X-CSRF-Token": csrfToken } : {};
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: authHeaders() });
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return (await res.json()) as T;
}

export async function fetchMetricsText(): Promise<string> {
  const res = await fetch("/metrics", { headers: authHeaders() });
  if (!res.ok) throw new Error(`GET /metrics -> ${res.status}`);
  return await res.text();
}

export function fetchLimits(): Promise<[string, LimitStatus][]> {
  return getJson("/api/v1/limits");
}

export async function fetchReport(from: number, to: number): Promise<Report | null> {
  const res = await fetch(`/api/v1/ledger/report?from=${from}&to=${to}`, {
    headers: authHeaders(),
  });
  if (res.status === 501) return null;
  if (!res.ok) throw new Error(`report -> ${res.status}`);
  return (await res.json()) as Report;
}

export type Role = "server" | "client" | "unknown";

export interface BuildInfo {
  version: string;
  protocol_version: string;
  git_sha?: string | null;
  target: string;
  os: string;
  arch: string;
  profile: string;
  features: string[];
}

export interface AuthPrincipal {
  name: string;
  role: "viewer" | "operator" | "admin";
  scope?: { services: string[]; clients: string[]; domains: string[]; ports: number[] } | null;
  expires_at?: number | null;
  csrf_token?: string | null;
}

export async function fetchAuth(): Promise<AuthPrincipal> {
  const principal = await getJson<AuthPrincipal>("/api/v1/auth");
  csrfToken = principal.csrf_token ?? null;
  return principal;
}

export interface Meta {
  role: Role;
  version: string;
  protocol_version?: string;
  build?: BuildInfo;
  started_at?: number;
  uptime_secs?: number;
}

export function fetchMeta(): Promise<Meta> {
  return getJson("/api/v1/meta");
}

export interface LinuxProbeDetail {
  basic_ktls: boolean;
  online_rekey: boolean;
  splice: boolean;
  enabled_ktls: boolean;
  enabled_splice: boolean;
  disable_reason?: string | null;
}

export interface SystemHost {
  hostname?: string | null;
  os_name?: string | null;
  os_version?: string | null;
  kernel_version?: string | null;
  cpu_count?: number | null;
  load_avg?: [number, number, number] | null;
  memory_total_bytes?: number | null;
  memory_used_bytes?: number | null;
}

export interface SystemProcess {
  pid: number;
  started_at: number;
  uptime_secs: number;
  rss_bytes?: number | null;
  cpu_percent?: number | null;
  open_fds?: number | null;
}

export interface LinuxConfigView {
  ktls: string;
  zero_copy: string;
}

export interface ServerSystemConfig {
  config_path?: string | null;
  transport: string;
  bind: string;
  control_port: number;
  http_port?: number | null;
  https_port?: number | null;
  dashboard_bind: string;
  dashboard_port?: number | null;
  ledger_enabled: boolean;
  audit_enabled: boolean;
  audit_max_bytes?: number;
  audit_max_files?: number;
  limits_enabled: boolean;
  max_clients?: number;
  max_connections_per_client?: number;
  data_mux?: string;
  data_mux_connections?: number;
  data_mux_streams?: number;
  public_egress_bps?: number;
  linux: LinuxConfigView;
}

export interface ClientSystemConfig {
  config_path?: string | null;
  client_id?: string | null;
  server_addr: string;
  server_port: number;
  transport: string;
  dashboard_bind: string;
  dashboard_port?: number | null;
  tunnels: number;
  data_mux?: string;
  data_mux_connections?: number;
  data_mux_streams?: number;
  linux: LinuxConfigView;
}

export interface PeerGroup {
  version: string;
  platform: string;
  protocol: string;
  count: number;
}

export interface SystemPeers {
  total: number;
  by_version: PeerGroup[];
  unknown: number;
}

export interface SystemPeer {
  server_version?: string | null;
  server_platform?: string | null;
  protocol_version?: string | null;
  session_id?: number | null;
  connected_since?: number | null;
  last_pong_at?: number | null;
}

export interface SystemRuntime {
  sessions_online: number;
  handshake_failures_total: number;
  session_takeovers_total: number;
  admission_denied_total: number;
  audit_write_errors_total: number;
  config_reload_ok_total: number;
  config_reload_error_total: number;
  dashboard_auth_failures_total: number;
  mux_connections_active?: number;
  mux_connections_total?: number;
  mux_streams_total?: number;
  mux_auth_failures_total?: number;
}

export interface MuxInfo {
  enabled: boolean;
  connections: number;
  streams_opened: number;
  fallback_total: number;
  open_timeouts_total?: number;
  ping_timeouts_total?: number;
  connections_evicted_total?: number;
  queued_frames?: number;
  queued_bytes?: number;
  control_frames_total?: number;
  flow_control_stalls_total?: number;
}

export interface ServerStatus {
  name: string;
  addr: string;
  port: number;
  priority: number;
  transport: string;
  active: boolean;
  status: string;
  last_error?: string | null;
  last_success?: number | null;
}

export interface FailoverEvent {
  from: string;
  to: string;
  reason: string;
  at: number;
}

export interface FailoverStatus {
  total: number;
  last?: FailoverEvent | null;
}

export interface CertificateInfo {
  kind: string;
  subject?: string | null;
  issuer?: string | null;
  not_before?: number | null;
  not_after?: number | null;
  days_remaining?: number | null;
  expired: boolean;
  expiring_soon: boolean;
  error?: string | null;
}

export interface StorageEntry {
  enabled: boolean;
  ready: boolean;
  files: number;
  bytes: number;
  backups: number;
}

export interface StorageSnapshot {
  ledger: StorageEntry;
  audit: StorageEntry;
}

export interface AcmeStatus {
  enabled: boolean;
  domains: string[];
  directory_url: string;
  renew_before_days: number;
  check_interval_secs: number;
  timeout_secs: number;
  eab_enabled: boolean;
  challenge?: string;
  dns_hook_configured?: boolean;
  last_attempt_at?: number | null;
  last_success_at?: number | null;
  last_error_at?: number | null;
  last_error?: string | null;
  renewals_success_total: number;
  renewals_failure_total: number;
  next_check_at?: number | null;
}

export interface TelemetryStatus {
  enabled: boolean;
  endpoint?: string | null;
  service_name: string;
  headers_env?: string | null;
  headers_configured: boolean;
  interval_secs: number;
  timeout_secs: number;
  metrics_exports_success_total: number;
  metrics_exports_failure_total: number;
  traces_exports_success_total: number;
  traces_exports_failure_total: number;
  spans_dropped_total: number;
  last_export_at?: number | null;
  last_success_at?: number | null;
  last_error_at?: number | null;
  last_error?: string | null;
}

export interface OidcStatus {
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  client_secret_configured: boolean;
  scopes: string[];
  allowed_emails: number;
  allowed_domains: number;
  allowed_groups: number;
  groups_claim: string;
  active_sessions: number;
  max_sessions: number;
  session_ttl_secs: number;
  cookie_secure: string;
}

export interface Http3Status {
  enabled: boolean;
  listening: boolean;
  port: number;
  max_concurrent_streams: number;
  max_connections: number;
  idle_timeout_secs: number;
  advertise_alt_svc: boolean;
  active_connections: number;
  active_streams: number;
  total_connections: number;
  rejected_connections: number;
  handshake_failures: number;
}

export interface RotationStatus {
  enabled: boolean;
  port?: number | null;
  server_name?: string | null;
  renew_before_days: number;
  check_interval_secs: number;
  last_check_at?: number | null;
  last_success_at?: number | null;
  last_error?: string | null;
  last_cert_not_after?: number | null;
}

export interface EnrollmentSummary {
  enabled: boolean;
  port?: number | null;
  active_tokens: number;
  total_tokens: number;
  clients_with_cert: number;
  clients_expiring_soon: number;
  cert_validity_days?: number;
  token_default_ttl_secs?: number;
  max_tokens?: number;
  max_connections?: number;
}

export interface SystemInfo {
  build?: BuildInfo;
  host?: SystemHost | null;
  process?: SystemProcess | null;
  config?: ServerSystemConfig | ClientSystemConfig | null;
  fastpath?: {
    probe: LinuxProbeDetail;
    flows: FastpathFlows;
    fallbacks: FastpathFallbacks;
  } | null;
  runtime?: SystemRuntime | null;
  observed_egress_bps?: number;
  observed_ingress_bps?: number;
  public_egress_bps?: number;
  egress_utilization_percent?: number;
  mux_queue_frames?: number;
  mux_queue_bytes?: number;
  mux_control_frames_total?: number;
  mux_flow_control_stalls_total?: number;
  mux_ping_timeout_total?: number;
  mux_connections_evicted_total?: number;
  mux?: MuxInfo | null;
  servers?: ServerStatus[] | null;
  failover?: FailoverStatus | null;
  peers?: SystemPeers | null;
  peer?: SystemPeer | null;
  certificates?: CertificateInfo[] | null;
  storage?: StorageSnapshot | null;
  acme?: AcmeStatus | null;
  telemetry?: TelemetryStatus | null;
  inspector?: InspectorStatus | null;
  oidc?: OidcStatus | null;
  http3?: Http3Status | null;
  enrollment?: EnrollmentSummary | null;
  rotation?: RotationStatus | null;
}

export function fetchSystem(): Promise<SystemInfo> {
  return getJson("/api/v1/system");
}

export interface ServerMemberInfo {
  owner: string;
  client_id?: string | null;
  active_flows: number;
  health: {
    status: string;
    consecutive_failures: number;
    last_check_at?: number | null;
    last_success_at?: number | null;
    last_error?: string | null;
    unhealthy_until?: number | null;
    /** v0.12：最近一次主动探测耗时（毫秒）。 */
    last_probe_latency_ms?: number | null;
  };
}

/** v0.12：LB 成员健康转换事件（GET /api/v1/lb/events）。 */
export interface LbHealthEvent {
  at: number;
  tunnel: string;
  group?: string | null;
  owner: string;
  client_id?: string | null;
  from: string;
  to: string;
  reason?: string | null;
  source: string;
  consecutive_failures: number;
  members_total: number;
  members_healthy: number;
}

export function fetchLbEvents(limit = 50): Promise<LbHealthEvent[]> {
  return getJson(`/api/v1/lb/events?limit=${limit}`);
}

export interface ServerTunnelInfo {
  id: string;
  tunnel_type: string;
  public_port?: number | null;
  domain?: string | null;
  group?: string | null;
  member_count?: number;
  healthy_members?: number;
  members?: ServerMemberInfo[];
  local_host: string;
  local_port: number;
  tls_terminate: boolean;
  owner: string;
  client_id?: string | null;
  client_version?: string | null;
  client_platform?: string | null;
  protocol_version?: string | null;
  client_transport?: string | null;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
  daily_quota: number;
  used_today: number;
  reserved?: number;
  remaining: number;
  limited: boolean;
}

export function fetchServerTunnels(): Promise<ServerTunnelInfo[]> {
  return getJson("/api/v1/tunnels");
}

export interface ServiceHealthConfig {
  path?: string | null;
  interval_secs: number;
  timeout_secs: number;
}

export interface ServiceHealthStatus {
  state: "disabled" | "blocked" | "unknown" | "stale" | "healthy" | "unhealthy";
  checking: boolean;
  checked_at: number | null;
  latency_ms: number | null;
  reason: string | null;
  http_status: number | null;
}

export interface ServicePublication {
  mode: "external" | "managed";
  zone: string;
}
export interface PublicationStatus {
  retry_at?: number | null;
  state: "disabled" | "pending" | "ready" | "degraded" | "stale";
  checking: boolean;
  checked_at: number | null;
  reason: string | null;
  dns_state: string;
  tls_state: string;
  observed_addresses: string[];
  connected_address: string | null;
  certificate_not_after: number | null;
  http_status: number | null;
}
export interface PublicationOptions {
  managed_records?: {
    service_id: string;
    client_id: string;
    host: string;
    zone: string;
    apply: boolean;
    certificate?: "existing" | "acme";
    preprovision?: boolean;
  }[];
  enabled: boolean;
  external_zones: { domain: string; include_apex: boolean; https_port: number }[];
}
export function fetchPublicationOptions(): Promise<PublicationOptions> {
  return getJson("/api/v1/services/publication-options");
}
export function retryPublication(id: string): Promise<PublicationStatus> {
  return serviceRequest("POST", `/api/v1/services/${encodeURIComponent(id)}/publish`);
}

export interface DnsCleanupCandidate {
  host: string;
  service_id: string;
  client_id: string;
  record_id: string;
  entry_generation: number;
  superseded: boolean;
}

export interface DnsCleanupPending {
  host: string;
  service_id: string;
  client_id: string;
  record_id: string;
  retry_at: number;
  failures: number;
  superseded: boolean;
}

export interface DnsCleanupList {
  enabled: boolean;
  revision: number;
  candidates: DnsCleanupCandidate[];
  pending: DnsCleanupPending[];
  inventory: {
    host: string;
    service_id: string;
    client_id: string | null;
    record_id: string;
    state: "active" | "detached" | "deleting";
    retry_at: number;
    failures: number;
  }[];
}

export interface DnsCleanupResult {
  state: "removed" | "pending" | "stale" | "error";
  reason: string | null;
}

export function fetchDnsCleanup(): Promise<DnsCleanupList> {
  return getJson("/api/v1/services/dns-cleanup");
}

export function confirmDnsCleanup(request: {
  host: string;
  service_id: string;
  client_id: string;
  record_id: string;
  entry_generation: number;
  catalog_revision: number;
}): Promise<DnsCleanupResult> {
  return serviceRequest("POST", "/api/v1/services/dns-cleanup", request);
}

export interface DnsAdoptionPreview {
  service_id: string;
  client_id: string;
  host: string;
  record_id: string;
  provider: "alidns" | "cloudflare" | "dnspod";
  target: { type: "A" | "AAAA" | "CNAME"; value: string };
  ttl: number;
  catalog_revision: number;
}

export interface DnsAdoptionResult {
  state: "adopted";
  record_id: string;
}

export function previewDnsAdoption(id: string): Promise<DnsAdoptionPreview> {
  return serviceRequest("POST", `/api/v1/services/${encodeURIComponent(id)}/publish/adopt/preview`);
}

export function confirmDnsAdoption(
  id: string,
  request: { record_id: string; catalog_revision: number },
): Promise<DnsAdoptionResult> {
  return serviceRequest(
    "POST",
    `/api/v1/services/${encodeURIComponent(id)}/publish/adopt`,
    request,
  );
}

export function preprovisionDns(
  id: string,
  request: { host: string; catalog_revision: number },
): Promise<PublicationStatus> {
  return serviceRequest(
    "POST",
    `/api/v1/services/${encodeURIComponent(id)}/publish/preprovision`,
    request,
  );
}

export interface ManagedService {
  publication?: ServicePublication | null;
  health?: ServiceHealthConfig | null;
  id: string;
  name: string;
  client_id: string;
  tunnel_type: string;
  local_host: string;
  local_port: number;
  public_port: number | null;
  domain: string | null;
  tls_terminate: boolean;
  group: string | null;
  allow_cidrs: string[];
  deny_cidrs: string[];
  upstream_scheme: string;
  upstream_sni: string | null;
  upstream_ca_cert_path: string | null;
  data_transport: string;
  traffic_class: string;
  upstream_pool: string;
  proxy_protocol: boolean | null;
}

export interface RemoteRejectionInfo {
  service_id: string;
  reason: string;
}

export interface RemoteConfigResultInfo {
  revision: number;
  applied: string[];
  rejected: RemoteRejectionInfo[];
  received_at: number;
}

export interface ServiceView extends ManagedService {
  publication_status?: PublicationStatus;
  health_status?: ServiceHealthStatus;
  key: string;
  client_online: boolean;
  status: string;
  reject_reason?: string | null;
  last_result?: RemoteConfigResultInfo | null;
  egress_bps?: number;
  ingress_bps?: number;
  egress_limit_bps?: number;
  active_flows?: number;
  requests_total?: number;
  response_bytes_total?: number;
  ttfb_p50_ms?: number;
  ttfb_p95_ms?: number;
}

export function checkServiceHealth(id: string): Promise<ServiceHealthStatus> {
  return serviceRequest("POST", `/api/v1/services/${encodeURIComponent(id)}/check`);
}

export interface ServicesList {
  revision: number;
  services: ServiceView[];
}

export interface ServiceFile {
  version: number;
  revision: number;
  services: ManagedService[];
}

async function serviceRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { "content-type": "application/json", ...authHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `${method} ${path} -> ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export function fetchServices(): Promise<ServicesList> {
  return getJson("/api/v1/services");
}

export function createService(
  service: ManagedService,
): Promise<{ revision: number; service: ManagedService }> {
  return serviceRequest("POST", "/api/v1/services", service);
}

export function updateService(
  id: string,
  service: ManagedService,
): Promise<{ revision: number; service: ManagedService }> {
  return serviceRequest("PUT", `/api/v1/services/${encodeURIComponent(id)}`, service);
}

export function deleteService(id: string): Promise<{ revision: number; deleted: string }> {
  return serviceRequest("DELETE", `/api/v1/services/${encodeURIComponent(id)}`);
}

export async function exportServices(): Promise<string> {
  const res = await fetch("/api/v1/services/export", { headers: authHeaders() });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`export services -> ${res.status}`);
  return res.text();
}

export function importServices(file: ServiceFile): Promise<{ revision: number }> {
  return serviceRequest("POST", "/api/v1/services/import", file);
}

export interface ClientConnection {
  state: "connecting" | "connected" | "reconnecting";
  session_id?: number;
  since?: number;
  attempt?: number;
  next_in?: number;
}

export interface ClientTunnel {
  id: string;
  tunnel_type: string;
  local_host: string;
  local_port: number;
  public_port: number | null;
  domain: string | null;
  tls_terminate: boolean;
  group?: string | null;
  data_transport: string;
  traffic_class: string;
  /** v0.17：由服务端服务目录远程下发（本地只读）。 */
  managed?: boolean;
  active_flows: number;
  total_flows: number;
  bytes_egress: number;
  bytes_ingress: number;
  errors: number;
}

export interface LogEntry {
  ts: number;
  level: string;
  target: string;
  message: string;
}

export interface ClientStatus {
  client_id: string | null;
  connection: ClientConnection;
  heartbeat_rtt_ms: number | null;
  reconnect_count: number;
  server_addr: string;
  server_port: number;
  transport: string;
  server_version?: string | null;
  server_platform?: string | null;
  protocol_version?: string | null;
  session_id?: number | null;
  connected_since?: number | null;
  uptime_secs?: number;
  last_pong_at?: number | null;
  mux?: MuxInfo;
  servers?: ServerStatus[];
  failover?: FailoverStatus;
  failover_history?: FailoverEvent[];
  tunnels: ClientTunnel[];
  events: LogEntry[];
}

export function fetchClientStatus(): Promise<ClientStatus> {
  return getJson("/api/v1/status");
}
export function fetchClientTunnels(): Promise<ClientTunnel[]> {
  return getJson("/api/v1/tunnels");
}
export function fetchClientLogs(level?: string, limit = 100): Promise<LogEntry[]> {
  const q = new URLSearchParams();
  if (level) q.set("level", level);
  q.set("limit", String(limit));
  return getJson(`/api/v1/logs?${q.toString()}`);
}

export interface LimitSpec {
  daily_egress_bytes: number;
  egress_bps: number;
  burst_bytes: number;
}

export interface LimitsConfig {
  default: LimitSpec;
  tunnels: Record<string, LimitSpec>;
  client_default: LimitSpec;
  clients: Record<string, LimitSpec>;
}

export function fetchLimitsConfig(): Promise<LimitsConfig> {
  return getJson("/api/v1/limits/config");
}

export async function saveLimitsConfig(cfg: LimitsConfig): Promise<LimitsConfig> {
  const res = await fetch("/api/v1/limits/config", {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders() },
    body: JSON.stringify(cfg),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`save limits -> ${res.status}`);
  return (await res.json()) as LimitsConfig;
}

export interface ReloadReport {
  changed: string[];
  warnings: string[];
}

export async function reloadConfig(): Promise<ReloadReport> {
  const res = await fetch("/api/v1/config/reload", {
    method: "POST",
    headers: authHeaders(),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`reload config -> ${res.status}`);
  return (await res.json()) as ReloadReport;
}

export interface RuntimeShareFeatures {
  enabled: boolean;
  max_ttl_secs: number;
  session_ttl_secs: number;
  max_sessions: number;
}

export interface RuntimeInspectorFeatures {
  enabled: boolean;
  max_events: number;
  capture_headers: boolean;
  strip_query: boolean;
}

export interface RuntimeFeatures {
  share: RuntimeShareFeatures;
  inspector: RuntimeInspectorFeatures;
}

export interface RuntimeFeaturesUpdateResponse extends RuntimeFeatures {
  changed: string[];
  warnings: string[];
}

export function fetchRuntimeFeatures(): Promise<RuntimeFeatures> {
  return getJson("/api/v1/runtime-features");
}

export async function saveRuntimeFeatures(
  features: RuntimeFeatures,
): Promise<RuntimeFeaturesUpdateResponse> {
  const res = await fetch("/api/v1/runtime-features", {
    method: "PUT",
    headers: { "content-type": "application/json", ...authHeaders() },
    body: JSON.stringify(features),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 409) throw new Error("conflict");
  if (!res.ok) throw new Error(`save runtime features -> ${res.status}`);
  return (await res.json()) as RuntimeFeaturesUpdateResponse;
}

export interface AuditEvent {
  ts: number;
  action: string;
  actor: string;
  target: string;
  outcome: string;
  detail?: Record<string, unknown> | null;
}

export interface AuditQuery {
  limit?: number;
  action?: string;
  before_ts?: number;
}

export function fetchAudit(params: AuditQuery = {}): Promise<AuditEvent[]> {
  const q = new URLSearchParams();
  if (params.limit != null) q.set("limit", String(params.limit));
  if (params.action) q.set("action", params.action);
  if (params.before_ts != null) q.set("before_ts", String(params.before_ts));
  const suffix = q.toString();
  return getJson(`/api/v1/audit${suffix ? `?${suffix}` : ""}`);
}

export interface AuditExportQuery extends AuditQuery {
  outcome?: string;
}

export async function fetchAuditExport(
  format: "csv" | "jsonl" = "csv",
  params: AuditExportQuery = {},
): Promise<Blob> {
  const q = new URLSearchParams({ format });
  if (params.limit != null) q.set("limit", String(params.limit));
  if (params.action) q.set("action", params.action);
  if (params.outcome) q.set("outcome", params.outcome);
  if (params.before_ts != null) q.set("before_ts", String(params.before_ts));
  const res = await fetch(`/api/v1/audit/export?${q.toString()}`, { headers: authHeaders() });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`audit export -> ${res.status}`);
  return await res.blob();
}

export interface SessionInfo {
  owner: string;
  session_id: number;
  client_id: string | null;
  protocol_version?: string;
  client_version?: string | null;
  client_platform?: string | null;
  client_transport?: string | null;
  connected_since: number;
  tunnels: string[];
}

export function fetchSessions(): Promise<SessionInfo[]> {
  return getJson("/api/v1/sessions");
}

export async function disconnectSession(owner: string): Promise<void> {
  await fetch(`/api/v1/sessions/${encodeURIComponent(owner)}/disconnect`, {
    method: "POST",
    headers: authHeaders(),
  });
}

async function sendJson(method: string, path: string, body?: unknown): Promise<void> {
  const res = await fetch(path, {
    method,
    headers: { "content-type": "application/json", ...authHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status}`);
}

export interface TunnelInput {
  type: string;
  local_host: string;
  local_port: number;
  public_port?: number | null;
  domain?: string | null;
  tls_terminate: boolean;
  group?: string | null;
  data_transport?: string;
  traffic_class?: string;
}

export function addTunnel(t: TunnelInput): Promise<void> {
  return sendJson("POST", "/api/v1/tunnels", t);
}
export function updateTunnel(id: string, t: TunnelInput): Promise<void> {
  return sendJson("PUT", `/api/v1/tunnels/${encodeURIComponent(id)}`, t);
}
export function removeTunnel(id: string): Promise<void> {
  return sendJson("DELETE", `/api/v1/tunnels/${encodeURIComponent(id)}`);
}
export function reconnectClient(): Promise<void> {
  return sendJson("POST", "/api/v1/reconnect", {});
}

export interface TunnelAclRule {
  tunnel_type: string;
  public_ports: number[];
  domain_suffix?: string | null;
}

export interface RegistryClient {
  client_id: string;
  fingerprint_sha256?: string | null;
  cert_not_after?: number | null;
  enabled: boolean;
  created_at: number;
  expires_at?: number | null;
  revoked_at?: number | null;
  allow_tunnels: TunnelAclRule[];
  online: boolean;
}

async function registryRequest<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { "content-type": "application/json", ...authHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 403) throw new Error("forbidden: admin role required");
  if (res.status === 404 || res.status === 501) throw new Error("registry auth not enabled");
  if (!res.ok) {
    const text = (await res.text()).trim();
    throw new Error(text || `${method} ${path} -> ${res.status}`);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export function fetchRegistryClients(): Promise<RegistryClient[]> {
  return registryRequest("/api/v1/clients");
}

export interface CreateRegistryClientInput {
  client_id: string;
  fingerprint?: string;
  expires_at?: number | null;
  allow_tunnels?: TunnelAclRule[];
}

export function createRegistryClient(
  input: CreateRegistryClientInput,
): Promise<{ client: RegistryClient; token: string }> {
  return registryRequest("/api/v1/clients", "POST", input);
}

export function revokeRegistryClient(clientId: string): Promise<void> {
  return registryRequest(`/api/v1/clients/${encodeURIComponent(clientId)}/revoke`, "POST");
}

export function rotateRegistryToken(
  clientId: string,
): Promise<{ client_id: string; token: string }> {
  return registryRequest(`/api/v1/clients/${encodeURIComponent(clientId)}/rotate-token`, "POST");
}

export function bindRegistryCert(clientId: string, fingerprint: string): Promise<RegistryClient> {
  return registryRequest(`/api/v1/clients/${encodeURIComponent(clientId)}/bind-cert`, "POST", {
    fingerprint,
  });
}

export interface EnrollmentTokenView {
  id: string;
  client_id: string;
  created_at: number;
  expires_at: number;
  max_uses: number;
  used_count: number;
  last_used_at?: number | null;
  revoked_at?: number | null;
  status: string;
  replace_existing: boolean;
  allow_tunnels?: TunnelAclRule[] | null;
  client_expires_at?: number | null;
}

export interface CreateEnrollmentTokenInput {
  client_id: string;
  ttl_secs?: number | null;
  max_uses?: number | null;
  allow_tunnels?: TunnelAclRule[];
  replace_existing?: boolean;
  client_expires_at?: number | null;
}

export interface CreatedEnrollmentToken {
  token: string;
  record: EnrollmentTokenView;
}

async function enrollmentRequest<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { "content-type": "application/json", ...authHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 403) throw new Error("forbidden: admin role required");
  if (res.status === 404 || res.status === 501) throw new Error("enrollment not enabled");
  if (!res.ok) {
    const text = (await res.text()).trim();
    throw new Error(text || `${method} ${path} -> ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchEnrollmentTokens(): Promise<EnrollmentTokenView[]> {
  return enrollmentRequest("/api/v1/enrollment/tokens");
}

export function createEnrollmentToken(
  input: CreateEnrollmentTokenInput,
): Promise<CreatedEnrollmentToken> {
  return enrollmentRequest("/api/v1/enrollment/tokens", "POST", input);
}

export function revokeEnrollmentToken(id: string): Promise<EnrollmentTokenView> {
  return enrollmentRequest(`/api/v1/enrollment/tokens/${encodeURIComponent(id)}/revoke`, "POST");
}

export function switchClientServer(name: string): Promise<void> {
  return sendJson("POST", "/api/v1/switch-server", { name });
}

export async function renewAcme(): Promise<void> {
  const res = await fetch("/api/v1/acme/renew", {
    method: "POST",
    headers: authHeaders(),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 403) throw new Error("forbidden: admin role required");
  if (res.status === 404 || res.status === 501) throw new Error("ACME not enabled");
  if (!res.ok) throw new Error(`POST /api/v1/acme/renew -> ${res.status}`);
}

export interface ShareView {
  id: string;
  tunnel: string;
  label: string;
  path_prefix?: string | null;
  created_at: number;
  created_by: string;
  expires_at: number;
  max_uses?: number | null;
  used_total: number;
  last_used_at?: number | null;
  revoked_at?: number | null;
  status: string;
}

export interface SharesResponse {
  enabled: boolean;
  shares: ShareView[];
}

export interface CreateShareInput {
  tunnel: string;
  label?: string;
  path_prefix?: string | null;
  ttl_secs: number;
  max_uses?: number | null;
}

export interface CreatedShare {
  share: ShareView;
  url: string;
}

async function shareRequest<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { "content-type": "application/json", ...authHeaders() },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 403) throw new Error("forbidden: admin role required");
  if (res.status === 404 && method !== "POST") throw new Error("share API not found");
  if (res.status === 501) throw new Error("share not enabled");
  if (!res.ok) {
    const text = (await res.text()).trim();
    throw new Error(text || `${method} ${path} -> ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchShares(): Promise<SharesResponse> {
  return shareRequest("/api/v1/shares");
}

export function createShare(input: CreateShareInput): Promise<CreatedShare> {
  return shareRequest("/api/v1/shares", "POST", input);
}

export function revokeShare(id: string): Promise<ShareView> {
  return shareRequest(`/api/v1/shares/${encodeURIComponent(id)}/revoke`, "POST");
}

export interface InspectorStatus {
  enabled: boolean;
  max_events: number;
  stored_events: number;
  evicted_total: number;
}

export interface InspectorEvent {
  id: number;
  ts: number;
  request_id: string;
  tunnel: string;
  scheme: string;
  method: string;
  host: string;
  path: string;
  query_stripped: boolean;
  status?: number | null;
  status_class?: string | null;
  decision: string;
  client_ip: string;
  latency_ms?: number | null;
  request_bytes: number;
  response_bytes: number;
  user_agent?: string | null;
  request_headers?: Record<string, string> | null;
  response_headers?: Record<string, string> | null;
  error?: string | null;
  protocol?: string | null;
  trace_id?: string | null;
  upstream_reused?: boolean;
  upgrade?: string | null;
}

export interface InspectorEventsResult {
  enabled: boolean;
  max_events: number;
  stored_events: number;
  evicted_total: number;
  events: InspectorEvent[];
}

export interface InspectorQuery {
  limit?: number;
  before_id?: number;
  tunnel?: string;
  method?: string;
  status?: number;
  status_class?: string;
  decision?: string;
  search?: string;
  trace_id?: string;
}

export async function fetchInspectorEvents(q: InspectorQuery = {}): Promise<InspectorEventsResult> {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(q)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const qs = params.toString();
  const path = `/api/v1/inspector/events${qs ? `?${qs}` : ""}`;
  const res = await fetch(path, { headers: authHeaders() });
  if (res.status === 401) throw new Error("unauthorized");
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return (await res.json()) as InspectorEventsResult;
}

export async function clearInspectorEvents(): Promise<{ cleared: number }> {
  const res = await fetch("/api/v1/inspector/events", {
    method: "DELETE",
    headers: authHeaders(),
  });
  if (res.status === 401) throw new Error("unauthorized");
  if (res.status === 403) throw new Error("forbidden: admin role required");
  if (res.status === 501) throw new Error("inspector not enabled");
  if (!res.ok) throw new Error(`DELETE /api/v1/inspector/events -> ${res.status}`);
  return (await res.json()) as { cleared: number };
}

export interface DashboardTokenRecord {
  id: string;
  name: string;
  role: AuthPrincipal["role"];
  scope: AuthPrincipal["scope"];
  expires_at: number;
  revoked: boolean;
}

export function fetchDashboardTokens(): Promise<DashboardTokenRecord[]> {
  return getJson("/api/v1/auth/tokens");
}

export function createDashboardToken(
  input: Omit<DashboardTokenRecord, "id" | "revoked">,
): Promise<{ record: DashboardTokenRecord; token: string }> {
  return serviceRequest("POST", "/api/v1/auth/tokens", input);
}

export function revokeDashboardToken(id: string): Promise<void> {
  return sendJson("POST", `/api/v1/auth/tokens/${encodeURIComponent(id)}/revoke`);
}

export interface DashboardBinding {
  name: string;
  role: AuthPrincipal["role"];
  subject: string | null;
  group: string | null;
  scope: NonNullable<AuthPrincipal["scope"]> | null;
}
export interface BindingView {
  issuer: string;
  client_id: string;
  bindings: DashboardBinding[];
}
export function fetchBindings(): Promise<BindingView> {
  return getJson("/api/v1/auth/bindings");
}
export function updateBindings(
  expected: BindingView,
  bindings: DashboardBinding[],
): Promise<BindingView> {
  return serviceRequest("PUT", "/api/v1/auth/bindings", { expected, bindings });
}

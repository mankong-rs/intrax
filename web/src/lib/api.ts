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

export interface LiveView {
  total_active_flows: number;
  total_bytes_egress: number;
  total_bytes_ingress: number;
  tunnels: TunnelView[];
  clients: ClientView[];
}

export interface LimitStatus {
  daily_quota: number;
  used_today: number;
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

export function authHeaders(): Record<string, string> {
  const t = localStorage.getItem("intrax_token");
  return t ? { Authorization: `Bearer ${t}` } : {};
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: authHeaders() });
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return (await res.json()) as T;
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

export interface Meta {
  role: Role;
  version: string;
}

export function fetchMeta(): Promise<Meta> {
  return getJson("/api/v1/meta");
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

export interface SessionInfo {
  owner: string;
  session_id: number;
  client_id: string | null;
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

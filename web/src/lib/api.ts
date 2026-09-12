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

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path);
  if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
  return (await res.json()) as T;
}

export function fetchLimits(): Promise<[string, LimitStatus][]> {
  return getJson("/api/v1/limits");
}

export async function fetchReport(from: number, to: number): Promise<Report | null> {
  const res = await fetch(`/api/v1/ledger/report?from=${from}&to=${to}`);
  if (res.status === 501) return null;
  if (!res.ok) throw new Error(`report -> ${res.status}`);
  return (await res.json()) as Report;
}

export type Role = "server" | "client";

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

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

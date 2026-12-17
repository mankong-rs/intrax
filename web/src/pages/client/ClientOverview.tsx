import { useEffect, useRef, useState } from "react";
import { ChartAreaInteractive } from "@/components/chart-area-interactive";
import { Empty } from "@/components/Empty";
import { SectionCards } from "@/components/section-cards";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchClientStatus, type ClientStatus } from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import type { SeriesPoint } from "@/store/live";

const OK_BADGE =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const WARN_BADGE =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function stateBadge(state: ClientStatus["connection"]["state"]) {
  if (state === "connected") {
    return (
      <Badge variant="outline" className={OK_BADGE}>
        connected
      </Badge>
    );
  }
  if (state === "reconnecting") {
    return (
      <Badge variant="outline" className={WARN_BADGE}>
        reconnecting
      </Badge>
    );
  }
  return <Badge variant="secondary">connecting</Badge>;
}

export function ClientOverview() {
  const [status, setStatus] = useState<ClientStatus | null>(null);
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const prev = useRef<{ t: number; e: number; i: number } | null>(null);

  useEffect(() => {
    let alive = true;
    const tick = () =>
      fetchClientStatus()
        .then((s) => {
          if (alive) setStatus(s);
        })
        .catch(() => {});
    tick();
    const h = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(h);
    };
  }, []);

  useEffect(() => {
    if (!status) return;
    const e = status.tunnels.reduce((a, t) => a + t.bytes_egress, 0);
    const i = status.tunnels.reduce((a, t) => a + t.bytes_ingress, 0);
    const now = Date.now();
    const p = prev.current;
    if (p) {
      const dt = Math.max(0.001, (now - p.t) / 1000);
      setSeries((s) =>
        [...s, { ts: now, egress_bps: (e - p.e) / dt, ingress_bps: (i - p.i) / dt }].slice(-300),
      );
    }
    prev.current = { t: now, e, i };
  }, [status]);

  if (!status) return <Empty title="加载中…" />;

  const last = series[series.length - 1];
  const conn = status.connection;
  const since = conn.state === "connected" && conn.since ? conn.since : null;
  const totalUp = status.tunnels.reduce((a, t) => a + t.bytes_egress, 0);

  const cards = [
    {
      title: "Up / s",
      value: formatBps(last?.egress_bps ?? 0),
      badge: "live",
      trend: "up" as const,
      hint: "Upload throughput",
      detail: `${status.tunnels.length} tunnels configured`,
    },
    {
      title: "Down / s",
      value: formatBps(last?.ingress_bps ?? 0),
      badge: "live",
      trend: "up" as const,
      hint: "Download throughput",
      detail: `${status.transport} transport`,
    },
    {
      title: "Tunnels",
      value: String(status.tunnels.length),
      badge: conn.state,
      trend: "neutral" as const,
      hint: "Configured tunnels",
      detail: `client ${status.client_id ?? "unset"}`,
    },
    {
      title: "Total up",
      value: formatBytes(totalUp),
      badge: `${status.reconnect_count} reconnects`,
      trend: "neutral" as const,
      hint: "Total uploaded",
      detail: `connected ${since ? formatDuration(Math.floor(Date.now() / 1000) - since) : "—"}`,
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-4 text-sm">
          <div className="flex items-center gap-2">
            <span className="text-muted-foreground">状态</span>
            {stateBadge(conn.state)}
          </div>
          <div className="text-muted-foreground">
            服务端{" "}
            <span className="text-foreground">
              {status.server_addr}:{status.server_port}
            </span>{" "}
            · {status.transport}
          </div>
          <div className="text-muted-foreground">
            重连 <span className="text-foreground">{status.reconnect_count}</span>
          </div>
          <div className="text-muted-foreground">
            客户端身份{" "}
            {status.client_id ? (
              <span className="text-foreground">{status.client_id}</span>
            ) : (
              <span className="text-amber-600 dark:text-amber-400">
                未配置 client_id（重连后计量将分段，请设置 client_id）
              </span>
            )}
          </div>
          <div className="text-muted-foreground">
            RTT{" "}
            <span className="text-foreground">
              {status.heartbeat_rtt_ms != null ? `${status.heartbeat_rtt_ms} ms` : "—"}
            </span>
          </div>
          {since ? (
            <div className="text-muted-foreground">
              已连接{" "}
              <span className="text-foreground">
                {formatDuration(Math.floor(Date.now() / 1000) - since)}
              </span>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <SectionCards items={cards} />

      <ChartAreaInteractive data={series} />

      <Card>
        <CardHeader>
          <CardTitle>最近事件</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-1 text-xs">
            {status.events.length === 0 ? (
              <Empty title="暂无事件" />
            ) : (
              status.events
                .slice(-20)
                .reverse()
                .map((e) => (
                  <div key={`${e.ts}-${e.target}-${e.message}`} className="flex gap-2">
                    <span className="text-muted-foreground">{e.level}</span>
                    <span className="text-muted-foreground">{e.target}</span>
                    <span>{e.message}</span>
                  </div>
                ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

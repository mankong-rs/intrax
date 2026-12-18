import { useEffect, useRef, useState } from "react";
import { ChartAreaInteractive } from "@/components/chart-area-interactive";
import { Empty } from "@/components/Empty";
import { SectionCards } from "@/components/section-cards";
import { ServersCard } from "@/components/system-panels";
import { VersionSkewBadge } from "@/components/version-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { fetchClientStatus, fetchSystem, switchClientServer, type ClientStatus } from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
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
  const meta = useAppStore((s) => s.meta);
  const [status, setStatus] = useState<ClientStatus | null>(null);
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const prev = useRef<{ t: number; e: number; i: number } | null>(null);
  const canSwitch = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const { data: system } = usePolling(fetchSystem, 5000, true);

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
  const since = conn.state === "connected" ? (conn.since ?? status.connected_since ?? null) : null;
  const sessionId =
    conn.state === "connected" ? (conn.session_id ?? status.session_id ?? null) : null;
  const totalUp = status.tunnels.reduce((a, t) => a + t.bytes_egress, 0);
  const totalDown = status.tunnels.reduce((a, t) => a + t.bytes_ingress, 0);
  const totalFlows = status.tunnels.reduce((a, t) => a + t.active_flows, 0);
  const uptime = status.uptime_secs ?? system?.process?.uptime_secs ?? 0;
  const probe = system?.fastpath?.probe;

  const cards = [
    {
      title: "Up / s",
      value: formatBps(last?.egress_bps ?? 0),
      badge: "live",
      trend: "up" as const,
      hint: "Upload throughput",
      detail: `${formatBytes(totalUp)} total up`,
    },
    {
      title: "Down / s",
      value: formatBps(last?.ingress_bps ?? 0),
      badge: "live",
      trend: "up" as const,
      hint: "Download throughput",
      detail: `${formatBytes(totalDown)} total down`,
    },
    {
      title: "Tunnels",
      value: String(status.tunnels.length),
      badge: `${totalFlows} active flows`,
      trend: "neutral" as const,
      hint: "Configured tunnels",
      detail: `client ${status.client_id ?? "unset"}`,
    },
    {
      title: "Uptime",
      value: formatDuration(uptime),
      badge: `${status.reconnect_count} reconnects`,
      trend: "neutral" as const,
      hint: "Client process uptime",
      detail: `connected ${since ? formatDuration(Math.floor(Date.now() / 1000) - since) : "—"}`,
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3 text-sm">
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
          <div className="flex items-center gap-2 text-muted-foreground">
            服务端版本{" "}
            <span className="font-mono text-foreground">{status.server_version ?? "unknown"}</span>
            <VersionSkewBadge localVersion={meta?.version} remoteVersion={status.server_version} />
          </div>
          <div className="text-muted-foreground">
            平台{" "}
            <span className="font-mono text-foreground">{status.server_platform ?? "unknown"}</span>
          </div>
          <div className="text-muted-foreground">
            协议{" "}
            <span className="font-mono text-foreground">
              {status.protocol_version ?? "unknown"}
            </span>
          </div>
          <div className="text-muted-foreground">
            session <span className="font-mono text-foreground">{sessionId ?? "—"}</span>
          </div>
          {status.failover && status.failover.total > 0 ? (
            <div className="text-muted-foreground">
              failover <span className="text-foreground">{status.failover.total}</span>
              {status.failover.last ? (
                <span className="ml-1">
                  ({status.failover.last.from} → {status.failover.last.to},{" "}
                  {status.failover.last.reason})
                </span>
              ) : null}
            </div>
          ) : null}
          {status.mux ? (
            <div className="flex items-center gap-2 text-muted-foreground">
              数据面 mux{" "}
              <Badge variant="outline" className={status.mux.enabled ? OK_BADGE : undefined}>
                {status.mux.enabled ? "enabled" : "disabled"}
              </Badge>
              <span>
                conns <span className="text-foreground">{status.mux.connections}</span> · streams{" "}
                <span className="text-foreground">{status.mux.streams_opened}</span> · fallback{" "}
                <span className="text-foreground">{status.mux.fallback_total}</span>
              </span>
            </div>
          ) : null}
          <div className="text-muted-foreground">
            重连 <span className="text-foreground">{status.reconnect_count}</span>
          </div>
          <div className="text-muted-foreground">
            RTT{" "}
            <span className="text-foreground">
              {status.heartbeat_rtt_ms != null ? `${status.heartbeat_rtt_ms} ms` : "—"}
            </span>
          </div>
          {status.last_pong_at ? (
            <div className="text-muted-foreground">
              last pong{" "}
              <span className="text-foreground">
                {new Date(status.last_pong_at * 1000).toLocaleTimeString()}
              </span>
            </div>
          ) : null}
          {conn.state === "reconnecting" ? (
            <div className="text-muted-foreground">
              attempt <span className="text-foreground">{conn.attempt}</span> · next{" "}
              <span className="text-foreground">{conn.next_in}s</span>
            </div>
          ) : null}
          {since ? (
            <div className="text-muted-foreground">
              已连接{" "}
              <span className="text-foreground">
                {formatDuration(Math.floor(Date.now() / 1000) - since)}
              </span>
            </div>
          ) : null}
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
        </CardContent>
      </Card>

      <SectionCards items={cards} />

      <ServersCard
        servers={status.servers}
        failover={status.failover}
        canSwitch={canSwitch}
        onSwitch={(name) => void switchClientServer(name).catch(() => {})}
      />

      {probe ? (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center gap-2 space-y-0">
            <CardTitle className="text-sm">Linux fastpath</CardTitle>
            <Badge variant="outline">basic kTLS: {probe.basic_ktls ? "yes" : "no"}</Badge>
            <Badge variant="outline">rekey: {probe.online_rekey ? "yes" : "no"}</Badge>
            <Badge variant="outline">splice: {probe.splice ? "yes" : "no"}</Badge>
            <Badge variant={probe.enabled_ktls ? "default" : "secondary"}>
              {probe.enabled_ktls ? "enabled" : "fallback userspace"}
            </Badge>
            {probe.disable_reason ? (
              <span className="text-xs text-muted-foreground">{probe.disable_reason}</span>
            ) : null}
          </CardHeader>
        </Card>
      ) : null}

      <ChartAreaInteractive data={series} />

      <Card>
        <CardHeader>
          <CardTitle>最近事件</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-1.5 text-xs">
            {status.events.length === 0 ? (
              <Empty title="暂无事件" />
            ) : (
              status.events
                .slice(-20)
                .reverse()
                .map((e) => (
                  <div
                    key={`${e.ts}-${e.target}-${e.message}`}
                    className="flex flex-wrap items-center gap-2"
                  >
                    <span className="text-muted-foreground">
                      {new Date(e.ts * 1000).toLocaleTimeString()}
                    </span>
                    <Badge
                      variant={
                        e.level === "ERROR"
                          ? "destructive"
                          : e.level === "WARN"
                            ? "outline"
                            : "secondary"
                      }
                    >
                      {e.level.toLowerCase()}
                    </Badge>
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

import { useEffect, useRef, useState } from "react";
import { ChartAreaInteractive } from "@/components/chart-area-interactive";
import { Empty } from "@/components/Empty";
import { SectionCards } from "@/components/section-cards";
import { ServersCard } from "@/components/system-panels";
import { VersionSkewBadge } from "@/components/version-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { fetchClientStatus, fetchSystem, switchClientServer, type ClientStatus } from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
import type { SeriesPoint } from "@/store/live";

const OK_BADGE =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const WARN_BADGE =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

export function ClientOverview() {
  const meta = useAppStore((s) => s.meta);
  const [status, setStatus] = useState<ClientStatus | null>(null);
  const [series, setSeries] = useState<SeriesPoint[]>([]);
  const prev = useRef<{ t: number; e: number; i: number } | null>(null);
  const canSwitch = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const { data: system } = usePolling(fetchSystem, 5000, true);
  const { t } = useI18n();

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
    const e = status.tunnels.reduce((a, tunnel) => a + tunnel.bytes_egress, 0);
    const i = status.tunnels.reduce((a, tunnel) => a + tunnel.bytes_ingress, 0);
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

  if (!status) return <Empty title={t("clientOverview.loading")} />;

  const stateBadge = (state: ClientStatus["connection"]["state"]) => {
    if (state === "connected") {
      return (
        <Badge variant="outline" className={OK_BADGE}>
          {t("clientOverview.stateConnected")}
        </Badge>
      );
    }
    if (state === "reconnecting") {
      return (
        <Badge variant="outline" className={WARN_BADGE}>
          {t("clientOverview.stateReconnecting")}
        </Badge>
      );
    }
    return <Badge variant="secondary">{t("clientOverview.stateConnecting")}</Badge>;
  };

  const last = series[series.length - 1];
  const conn = status.connection;
  const since = conn.state === "connected" ? (conn.since ?? status.connected_since ?? null) : null;
  const sessionId =
    conn.state === "connected" ? (conn.session_id ?? status.session_id ?? null) : null;
  const totalUp = status.tunnels.reduce((a, tunnel) => a + tunnel.bytes_egress, 0);
  const totalDown = status.tunnels.reduce((a, tunnel) => a + tunnel.bytes_ingress, 0);
  const totalFlows = status.tunnels.reduce((a, tunnel) => a + tunnel.active_flows, 0);
  const uptime = status.uptime_secs ?? system?.process?.uptime_secs ?? 0;
  const probe = system?.fastpath?.probe;
  const yesNo = (value: boolean) => (value ? t("system.fastpath.yes") : t("system.fastpath.no"));

  const cards = [
    {
      title: t("clientOverview.upTitle"),
      value: formatBps(last?.egress_bps ?? 0),
      badge: t("common.live"),
      trend: "up" as const,
      hint: t("clientOverview.upHint"),
      detail: t("clientOverview.totalUp", { bytes: formatBytes(totalUp) }),
    },
    {
      title: t("clientOverview.downTitle"),
      value: formatBps(last?.ingress_bps ?? 0),
      badge: t("common.live"),
      trend: "up" as const,
      hint: t("clientOverview.downHint"),
      detail: t("clientOverview.totalDown", { bytes: formatBytes(totalDown) }),
    },
    {
      title: t("clientOverview.tunnelsTitle"),
      value: String(status.tunnels.length),
      badge: t("clientOverview.activeFlowsBadge", { count: totalFlows }),
      trend: "neutral" as const,
      hint: t("clientOverview.tunnelsHint"),
      detail: t("clientOverview.clientIdDetail", {
        id: status.client_id ?? t("clientOverview.clientIdUnset"),
      }),
    },
    {
      title: t("clientOverview.uptimeTitle"),
      value: formatDuration(uptime),
      badge: t("clientOverview.reconnectsBadge", { count: status.reconnect_count }),
      trend: "neutral" as const,
      hint: t("clientOverview.uptimeHint"),
      detail: t("clientOverview.connectedFor", {
        duration: since ? formatDuration(Math.floor(Date.now() / 1000) - since) : "—",
      }),
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-4 gap-y-2 py-3 text-sm">
          <div className="flex items-center gap-2">
            <span className="text-muted-foreground">{t("clientOverview.status")}</span>
            {stateBadge(conn.state)}
          </div>
          <div className="text-muted-foreground">
            {t("clientOverview.server")}{" "}
            <span className="text-foreground">
              {status.server_addr}:{status.server_port}
            </span>{" "}
            · {status.transport}
          </div>
          <div className="flex items-center gap-2 text-muted-foreground">
            {t("clientOverview.serverVersion")}{" "}
            <span className="font-mono text-foreground">
              {status.server_version ?? t("common.unknown")}
            </span>
            <VersionSkewBadge localVersion={meta?.version} remoteVersion={status.server_version} />
          </div>
          <div className="text-muted-foreground">
            {t("clientOverview.platform")}{" "}
            <span className="font-mono text-foreground">
              {status.server_platform ?? t("common.unknown")}
            </span>
          </div>
          <div className="text-muted-foreground">
            {t("clientOverview.protocol")}{" "}
            <span className="font-mono text-foreground">
              {status.protocol_version ?? t("common.unknown")}
            </span>
          </div>
          <div className="text-muted-foreground">
            {t("clientOverview.session")}{" "}
            <span className="font-mono text-foreground">{sessionId ?? "—"}</span>
          </div>
          {status.failover && status.failover.total > 0 ? (
            <div className="text-muted-foreground">
              {t("clientOverview.failover")}{" "}
              <span className="text-foreground">{status.failover.total}</span>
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
              {t("clientOverview.dataMux")}{" "}
              <Badge variant="outline" className={status.mux.enabled ? OK_BADGE : undefined}>
                {status.mux.enabled ? t("common.enabled") : t("common.disabled")}
              </Badge>
              <span>
                {t("clientOverview.conns")}{" "}
                <span className="text-foreground">{status.mux.connections}</span> ·{" "}
                {t("clientOverview.streams")}{" "}
                <span className="text-foreground">{status.mux.streams_opened}</span> ·{" "}
                {t("clientOverview.fallback")}{" "}
                <span className="text-foreground">{status.mux.fallback_total}</span>
              </span>
            </div>
          ) : null}
          <div className="text-muted-foreground">
            {t("clientOverview.reconnect")}{" "}
            <span className="text-foreground">{status.reconnect_count}</span>
          </div>
          <div className="text-muted-foreground">
            {t("clientOverview.rtt")}{" "}
            <span className="text-foreground">
              {status.heartbeat_rtt_ms != null ? `${status.heartbeat_rtt_ms} ms` : "—"}
            </span>
          </div>
          {status.last_pong_at ? (
            <div className="text-muted-foreground">
              {t("clientOverview.lastPong")}{" "}
              <span className="text-foreground">
                {new Date(status.last_pong_at * 1000).toLocaleTimeString()}
              </span>
            </div>
          ) : null}
          {conn.state === "reconnecting" ? (
            <div className="text-muted-foreground">
              {t("clientOverview.attempt")} <span className="text-foreground">{conn.attempt}</span>{" "}
              · {t("clientOverview.next")} <span className="text-foreground">{conn.next_in}s</span>
            </div>
          ) : null}
          {since ? (
            <div className="text-muted-foreground">
              {t("clientOverview.connected")}{" "}
              <span className="text-foreground">
                {formatDuration(Math.floor(Date.now() / 1000) - since)}
              </span>
            </div>
          ) : null}
          <div className="text-muted-foreground">
            {t("clientOverview.clientIdentity")}{" "}
            {status.client_id ? (
              <span className="text-foreground">{status.client_id}</span>
            ) : (
              <span className="text-amber-600 dark:text-amber-400">
                {t("clientOverview.noClientId")}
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
            <CardTitle className="text-sm">{t("system.fastpath.title")}</CardTitle>
            <Badge variant="outline">
              {t("system.fastpath.capKtlsBasic")}: {yesNo(probe.basic_ktls)}
            </Badge>
            <Badge variant="outline">
              {t("system.fastpath.capOnlineRekey")}: {yesNo(probe.online_rekey)}
            </Badge>
            <Badge variant="outline">
              {t("system.fastpath.capSplice")}: {yesNo(probe.splice)}
            </Badge>
            <Badge variant={probe.enabled_ktls ? "default" : "secondary"}>
              {probe.enabled_ktls ? t("overview.fastpathEnabled") : t("overview.fastpathFallback")}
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
          <CardTitle>{t("clientOverview.eventsTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          <div
            data-testid="client-recent-events"
            className="flex max-h-56 flex-col gap-1.5 overflow-y-auto pr-1 text-xs"
          >
            {status.events.length === 0 ? (
              <Empty title={t("clientOverview.eventsEmpty")} />
            ) : (
              status.events
                .slice(-10)
                .reverse()
                .map((e) => (
                  <div
                    key={`${e.ts}-${e.target}-${e.message}`}
                    className="flex min-w-0 items-start gap-2"
                  >
                    <span className="shrink-0 font-mono text-muted-foreground">
                      {new Date(e.ts * 1000).toLocaleTimeString()}
                    </span>
                    <Badge
                      className="shrink-0"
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
                    <span className="hidden max-w-56 shrink-0 truncate font-mono text-muted-foreground lg:inline">
                      {e.target}
                    </span>
                    <span className="line-clamp-2 min-w-0 flex-1 break-words" title={e.message}>
                      {e.message}
                    </span>
                  </div>
                ))
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

import { useEffect, useMemo, useState } from "react";
import { type Column, DataTable, compare } from "@/components/DataTable";
import { QuotaBar } from "@/components/QuotaBar";
import { VersionSkewBadge } from "@/components/version-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Input } from "@/components/ui/input";
import { useI18n } from "@/i18n";
import {
  fetchLbEvents,
  fetchServerTunnels,
  type LbHealthEvent,
  type ServerTunnelInfo,
  type TunnelView,
} from "@/lib/api";
import { formatBps, formatBytes } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
import { useLiveStore } from "@/store/live";

type TunnelRow = TunnelView & Partial<ServerTunnelInfo>;

export function Tunnels() {
  const tunnels = useLiveStore((s) => s.tunnels);
  const meta = useAppStore((s) => s.meta);
  const { data: metaRows } = usePolling(fetchServerTunnels, 5000, true);
  const [filter, setFilter] = useState("");
  const [membersOf, setMembersOf] = useState<TunnelRow | null>(null);
  const [lbEvents, setLbEvents] = useState<LbHealthEvent[]>([]);
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" }>({
    key: "bytes_egress",
    dir: "desc",
  });
  const { t } = useI18n();

  const healthLabel = (status: string) => {
    if (status === "healthy") return t("tunnels.healthHealthy");
    if (status === "unhealthy") return t("tunnels.healthUnhealthy");
    return status || t("tunnels.healthUnknown");
  };

  useEffect(() => {
    if (!membersOf) {
      setLbEvents([]);
      return;
    }
    let cancelled = false;
    const id = membersOf.id;
    fetchLbEvents(200)
      .then((evs) => {
        if (!cancelled) setLbEvents(evs.filter((e) => e.tunnel === id).slice(-20));
      })
      .catch(() => {
        if (!cancelled) setLbEvents([]);
      });
    return () => {
      cancelled = true;
    };
  }, [membersOf]);

  const rowsData: TunnelRow[] = useMemo(() => {
    const live = new Map(tunnels.map((t) => [t.id, t]));
    const metaMap = new Map((metaRows ?? []).map((t) => [t.id, t]));
    const ids = new Set<string>([...live.keys(), ...metaMap.keys()]);
    return [...ids].map((id) => {
      const l = live.get(id);
      const m = metaMap.get(id);
      return {
        id,
        active_flows: l?.active_flows ?? m?.active_flows ?? 0,
        total_flows: l?.total_flows ?? m?.total_flows ?? 0,
        bytes_egress: l?.bytes_egress ?? m?.bytes_egress ?? 0,
        bytes_ingress: l?.bytes_ingress ?? m?.bytes_ingress ?? 0,
        errors: l?.errors ?? m?.errors ?? 0,
        egress_bps: l?.egress_bps ?? 0,
        ingress_bps: l?.ingress_bps ?? 0,
        daily_quota: l?.daily_quota ?? m?.daily_quota ?? 0,
        used_today: l?.used_today ?? m?.used_today ?? 0,
        remaining: l?.remaining ?? m?.remaining ?? 0,
        limited: l?.limited ?? m?.limited ?? false,
        ...m,
      };
    });
  }, [tunnels, metaRows]);

  const columns: Column<TunnelRow>[] = [
    {
      key: "id",
      header: t("overview.colId"),
      sortable: true,
      render: (tunnel) => <span className="font-medium">{tunnel.id}</span>,
      sortValue: (tunnel) => tunnel.id,
    },
    {
      key: "type",
      header: t("tunnels.colType"),
      render: (tunnel) => tunnel.tunnel_type ?? "—",
    },
    {
      key: "group",
      header: t("tunnels.colGroup"),
      render: (tunnel) => (tunnel.group ? <Badge variant="outline">{tunnel.group}</Badge> : "—"),
      sortValue: (tunnel) => tunnel.group ?? "",
    },
    {
      key: "route",
      header: t("tunnels.colRoute"),
      render: (tunnel) => tunnel.domain ?? tunnel.public_port ?? "—",
    },
    {
      key: "members",
      header: t("tunnels.colMembers"),
      render: (tunnel) => {
        if (!tunnel.member_count) return "—";
        const healthy = tunnel.healthy_members ?? 0;
        const label = t("tunnels.memberHealthy", {
          healthy,
          total: tunnel.member_count,
        });
        return (
          <Button
            variant="outline"
            size="sm"
            className="h-7 px-2 font-mono text-xs"
            onClick={() => setMembersOf(tunnel)}
          >
            {label}
          </Button>
        );
      },
      sortValue: (tunnel) => tunnel.healthy_members ?? 0,
    },
    {
      key: "local",
      header: t("tunnels.colLocalTarget"),
      render: (tunnel) => (tunnel.local_host ? `${tunnel.local_host}:${tunnel.local_port}` : "—"),
    },
    {
      key: "owner",
      header: t("tunnels.colOwner"),
      render: (tunnel) => tunnel.client_id ?? tunnel.owner ?? "—",
    },
    {
      key: "version",
      header: t("tunnels.colClientVersion"),
      render: (tunnel) =>
        tunnel.client_version ? (
          <div className="flex flex-col gap-1">
            <span className="font-mono text-xs">{tunnel.client_version}</span>
            <VersionSkewBadge localVersion={meta?.version} remoteVersion={tunnel.client_version} />
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">{t("common.unknown")}</span>
        ),
    },
    {
      key: "active_flows",
      header: t("tunnels.colActiveTotal"),
      sortable: true,
      render: (tunnel) => `${tunnel.active_flows} / ${tunnel.total_flows}`,
      sortValue: (tunnel) => tunnel.active_flows,
    },
    {
      key: "egress_bps",
      header: t("tunnels.colEgressPerSec"),
      sortable: true,
      render: (tunnel) => formatBps(tunnel.egress_bps),
      sortValue: (tunnel) => tunnel.egress_bps,
    },
    {
      key: "ingress_bps",
      header: t("tunnels.colIngressPerSec"),
      sortable: true,
      render: (tunnel) => formatBps(tunnel.ingress_bps),
      sortValue: (tunnel) => tunnel.ingress_bps,
    },
    {
      key: "bytes_egress",
      header: t("tunnels.colEgress"),
      sortable: true,
      render: (tunnel) => formatBytes(tunnel.bytes_egress),
      sortValue: (tunnel) => tunnel.bytes_egress,
    },
    {
      key: "bytes_ingress",
      header: t("tunnels.colIngress"),
      sortable: true,
      render: (tunnel) => formatBytes(tunnel.bytes_ingress),
      sortValue: (tunnel) => tunnel.bytes_ingress,
    },
    {
      key: "quota",
      header: t("tunnels.colQuota"),
      render: (tunnel) => <QuotaBar quota={tunnel.daily_quota} used={tunnel.used_today} />,
    },
    {
      key: "errors",
      header: t("tunnels.colErrors"),
      render: (tunnel) => tunnel.errors,
      sortValue: (tunnel) => tunnel.errors,
    },
    {
      key: "limited",
      header: t("tunnels.colState"),
      render: (tunnel) =>
        tunnel.limited ? (
          <Badge variant="destructive">{t("tunnels.limited")}</Badge>
        ) : (
          <Badge
            variant="outline"
            className="border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
          >
            {t("tunnels.ok")}
          </Badge>
        ),
    },
  ];

  const rows = useMemo(() => {
    const filtered = rowsData.filter((tunnel) =>
      `${tunnel.id} ${tunnel.tunnel_type ?? ""} ${tunnel.domain ?? ""} ${tunnel.public_port ?? ""} ${tunnel.group ?? ""} ${tunnel.client_id ?? ""} ${tunnel.owner ?? ""}`
        .toLowerCase()
        .includes(filter.toLowerCase()),
    );
    const col = columns.find((c) => c.key === sort.key);
    const get = col?.sortValue ?? ((tunnel: TunnelRow) => tunnel.bytes_egress);
    return [...filtered].sort((a, b) => (sort.dir === "asc" ? 1 : -1) * compare(get(a), get(b)));
  }, [rowsData, filter, sort, columns]);

  const onSort = (key: string) =>
    setSort((s) => ({ key, dir: s.key === key && s.dir === "desc" ? "asc" : "desc" }));

  return (
    <div className="flex flex-col gap-3">
      <Input
        aria-label={t("tunnels.filterAria")}
        className="w-64"
        placeholder={t("tunnels.filterPlaceholder")}
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <DataTable
        rows={rows}
        columns={columns}
        sort={sort}
        onSort={onSort}
        emptyTitle={t("tunnels.empty")}
      />
      <Sheet open={!!membersOf} onOpenChange={(open) => (!open ? setMembersOf(null) : undefined)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>{t("tunnels.sheetTitle")}</SheetTitle>
            <SheetDescription>
              {membersOf
                ? `${membersOf.id}${membersOf.group ? ` · ${t("tunnels.colGroup")} ${membersOf.group}` : ""}`
                : ""}
            </SheetDescription>
          </SheetHeader>
          <div className="flex flex-col gap-2 p-4">
            {(membersOf?.members ?? []).length === 0 ? (
              <span className="text-sm text-muted-foreground">{t("tunnels.noMembers")}</span>
            ) : (
              (membersOf?.members ?? []).map((m) => (
                <div key={m.owner} className="flex flex-col gap-1 rounded-md border p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono font-medium">{m.client_id ?? m.owner}</span>
                    <Badge
                      variant="outline"
                      className={
                        m.health.status === "healthy"
                          ? "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
                          : "border-destructive/30 bg-destructive/10 text-destructive"
                      }
                    >
                      {healthLabel(m.health.status)}
                    </Badge>
                  </div>
                  <div className="grid grid-cols-2 gap-1 text-muted-foreground sm:grid-cols-3">
                    <span>
                      {t("tunnels.memberOwner")}: {m.owner}
                    </span>
                    <span>
                      {t("tunnels.memberActiveFlows")}: {m.active_flows}
                    </span>
                    <span>
                      {t("tunnels.memberFailureStreak")}: {m.health.consecutive_failures}
                    </span>
                    <span>
                      {t("tunnels.memberLastCheck")}:{" "}
                      {m.health.last_check_at
                        ? new Date(m.health.last_check_at * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      {t("tunnels.memberLastOk")}:{" "}
                      {m.health.last_success_at
                        ? new Date(m.health.last_success_at * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      {t("tunnels.memberUnhealthyUntil")}:{" "}
                      {m.health.unhealthy_until
                        ? new Date(m.health.unhealthy_until * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      {t("tunnels.memberProbe")}:{" "}
                      {m.health.last_probe_latency_ms != null
                        ? `${m.health.last_probe_latency_ms} ms`
                        : "—"}
                    </span>
                  </div>
                  {m.health.last_error ? (
                    <span className="break-all text-destructive">{m.health.last_error}</span>
                  ) : null}
                </div>
              ))
            )}
            <div className="mt-2 flex flex-col gap-2 border-t pt-3">
              <span className="text-sm font-medium">{t("tunnels.eventsTitle")}</span>
              {lbEvents.length === 0 ? (
                <span className="text-xs text-muted-foreground">{t("tunnels.eventsEmpty")}</span>
              ) : (
                lbEvents.map((e, i) => (
                  <div
                    key={`${e.at}-${e.owner}-${e.to}-${i}`}
                    className="flex flex-col gap-1 rounded-md border px-3 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium">{e.client_id ?? e.owner}</span>
                      <Badge variant="outline">
                        {healthLabel(e.from)} → {healthLabel(e.to)}
                      </Badge>
                      <span className="text-muted-foreground">
                        {t("tunnels.eventsMeta", {
                          source: e.source,
                          failures: e.consecutive_failures,
                          healthy: e.members_healthy,
                          total: e.members_total,
                        })}
                      </span>
                      <span className="text-muted-foreground">
                        {new Date(e.at * 1000).toLocaleTimeString()}
                      </span>
                    </div>
                    {e.reason ? (
                      <span className="break-all text-muted-foreground">{e.reason}</span>
                    ) : null}
                  </div>
                ))
              )}
            </div>
          </div>
        </SheetContent>
      </Sheet>
    </div>
  );
}

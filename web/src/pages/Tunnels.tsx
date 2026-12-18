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
      header: "id",
      sortable: true,
      render: (t) => <span className="font-medium">{t.id}</span>,
      sortValue: (t) => t.id,
    },
    { key: "type", header: "type", render: (t) => t.tunnel_type ?? "—" },
    {
      key: "group",
      header: "group",
      render: (t) => (t.group ? <Badge variant="outline">{t.group}</Badge> : "—"),
      sortValue: (t) => t.group ?? "",
    },
    {
      key: "route",
      header: "route",
      render: (t) => t.domain ?? t.public_port ?? "—",
    },
    {
      key: "members",
      header: "members",
      render: (t) => {
        if (!t.member_count) return "—";
        const healthy = t.healthy_members ?? 0;
        const label = `${healthy}/${t.member_count} healthy`;
        return (
          <Button
            variant="outline"
            size="sm"
            className="h-7 px-2 font-mono text-xs"
            onClick={() => setMembersOf(t)}
          >
            {label}
          </Button>
        );
      },
      sortValue: (t) => t.healthy_members ?? 0,
    },
    {
      key: "local",
      header: "local target",
      render: (t) => (t.local_host ? `${t.local_host}:${t.local_port}` : "—"),
    },
    {
      key: "owner",
      header: "owner",
      render: (t) => t.client_id ?? t.owner ?? "—",
    },
    {
      key: "version",
      header: "client version",
      render: (t) =>
        t.client_version ? (
          <div className="flex flex-col gap-1">
            <span className="font-mono text-xs">{t.client_version}</span>
            <VersionSkewBadge localVersion={meta?.version} remoteVersion={t.client_version} />
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">unknown</span>
        ),
    },
    {
      key: "active_flows",
      header: "active / total",
      sortable: true,
      render: (t) => `${t.active_flows} / ${t.total_flows}`,
      sortValue: (t) => t.active_flows,
    },
    {
      key: "egress_bps",
      header: "egress/s",
      sortable: true,
      render: (t) => formatBps(t.egress_bps),
      sortValue: (t) => t.egress_bps,
    },
    {
      key: "ingress_bps",
      header: "ingress/s",
      sortable: true,
      render: (t) => formatBps(t.ingress_bps),
      sortValue: (t) => t.ingress_bps,
    },
    {
      key: "bytes_egress",
      header: "egress",
      sortable: true,
      render: (t) => formatBytes(t.bytes_egress),
      sortValue: (t) => t.bytes_egress,
    },
    {
      key: "bytes_ingress",
      header: "ingress",
      sortable: true,
      render: (t) => formatBytes(t.bytes_ingress),
      sortValue: (t) => t.bytes_ingress,
    },
    {
      key: "quota",
      header: "quota",
      render: (t) => <QuotaBar quota={t.daily_quota} used={t.used_today} />,
    },
    { key: "errors", header: "errors", render: (t) => t.errors, sortValue: (t) => t.errors },
    {
      key: "limited",
      header: "state",
      render: (t) =>
        t.limited ? (
          <Badge variant="destructive">limited</Badge>
        ) : (
          <Badge
            variant="outline"
            className="border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
          >
            ok
          </Badge>
        ),
    },
  ];

  const rows = useMemo(() => {
    const filtered = rowsData.filter((t) =>
      `${t.id} ${t.tunnel_type ?? ""} ${t.domain ?? ""} ${t.public_port ?? ""} ${t.group ?? ""} ${t.client_id ?? ""} ${t.owner ?? ""}`
        .toLowerCase()
        .includes(filter.toLowerCase()),
    );
    const col = columns.find((c) => c.key === sort.key);
    const get = col?.sortValue ?? ((t: TunnelRow) => t.bytes_egress);
    return [...filtered].sort((a, b) => (sort.dir === "asc" ? 1 : -1) * compare(get(a), get(b)));
  }, [rowsData, filter, sort]);

  const onSort = (key: string) =>
    setSort((s) => ({ key, dir: s.key === key && s.dir === "desc" ? "asc" : "desc" }));

  return (
    <div className="flex flex-col gap-3">
      <Input
        aria-label="按 id 过滤隧道"
        className="w-64"
        placeholder="按 id/type/route/client 过滤…"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <DataTable rows={rows} columns={columns} sort={sort} onSort={onSort} emptyTitle="暂无隧道" />
      <Sheet open={!!membersOf} onOpenChange={(open) => (!open ? setMembersOf(null) : undefined)}>
        <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
          <SheetHeader>
            <SheetTitle>成员与健康状态</SheetTitle>
            <SheetDescription>
              {membersOf
                ? `${membersOf.id}${membersOf.group ? ` · group ${membersOf.group}` : ""}`
                : ""}
            </SheetDescription>
          </SheetHeader>
          <div className="flex flex-col gap-2 p-4">
            {(membersOf?.members ?? []).length === 0 ? (
              <span className="text-sm text-muted-foreground">暂无成员数据</span>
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
                      {m.health.status}
                    </Badge>
                  </div>
                  <div className="grid grid-cols-2 gap-1 text-muted-foreground sm:grid-cols-3">
                    <span>owner: {m.owner}</span>
                    <span>active flows: {m.active_flows}</span>
                    <span>failure streak: {m.health.consecutive_failures}</span>
                    <span>
                      last check:{" "}
                      {m.health.last_check_at
                        ? new Date(m.health.last_check_at * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      last ok:{" "}
                      {m.health.last_success_at
                        ? new Date(m.health.last_success_at * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      unhealthy until:{" "}
                      {m.health.unhealthy_until
                        ? new Date(m.health.unhealthy_until * 1000).toLocaleTimeString()
                        : "—"}
                    </span>
                    <span>
                      probe:{" "}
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
              <span className="text-sm font-medium">最近健康转换</span>
              {lbEvents.length === 0 ? (
                <span className="text-xs text-muted-foreground">暂无健康转换记录</span>
              ) : (
                lbEvents.map((e, i) => (
                  <div
                    key={`${e.at}-${e.owner}-${e.to}-${i}`}
                    className="flex flex-col gap-1 rounded-md border px-3 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-medium">{e.client_id ?? e.owner}</span>
                      <Badge variant="outline">
                        {e.from} → {e.to}
                      </Badge>
                      <span className="text-muted-foreground">
                        {e.source} · failures {e.consecutive_failures} · members {e.members_healthy}
                        /{e.members_total}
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

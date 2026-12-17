import { useMemo, useState } from "react";
import { type Column, DataTable, compare } from "@/components/DataTable";
import { QuotaBar } from "@/components/QuotaBar";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import type { TunnelView } from "@/lib/api";
import { formatBps, formatBytes } from "@/lib/format";
import { useLiveStore } from "@/store/live";

export function Tunnels() {
  const tunnels = useLiveStore((s) => s.tunnels);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<{ key: string; dir: "asc" | "desc" }>({
    key: "bytes_egress",
    dir: "desc",
  });

  const columns: Column<TunnelView>[] = [
    {
      key: "id",
      header: "id",
      sortable: true,
      render: (t) => <span className="font-medium">{t.id}</span>,
      sortValue: (t) => t.id,
    },
    {
      key: "active_flows",
      header: "active",
      sortable: true,
      render: (t) => t.active_flows,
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
      key: "quota",
      header: "quota",
      render: (t) => <QuotaBar quota={t.daily_quota} used={t.used_today} />,
    },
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
    { key: "errors", header: "errors", render: (t) => t.errors, sortValue: (t) => t.errors },
  ];

  const rows = useMemo(() => {
    const filtered = tunnels.filter((t) => t.id.toLowerCase().includes(filter.toLowerCase()));
    const col = columns.find((c) => c.key === sort.key);
    const get = col?.sortValue ?? ((t: TunnelView) => t.bytes_egress);
    return [...filtered].sort((a, b) => (sort.dir === "asc" ? 1 : -1) * compare(get(a), get(b)));
  }, [tunnels, filter, sort]);

  const onSort = (key: string) =>
    setSort((s) => ({ key, dir: s.key === key && s.dir === "desc" ? "asc" : "desc" }));

  return (
    <div className="flex flex-col gap-3">
      <Input
        aria-label="按 id 过滤隧道"
        className="w-64"
        placeholder="按 id 过滤…"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <DataTable rows={rows} columns={columns} sort={sort} onSort={onSort} emptyTitle="暂无隧道" />
    </div>
  );
}

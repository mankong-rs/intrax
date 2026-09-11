import { type Column, DataTable } from "@/components/DataTable";
import type { ClientView } from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { useLiveStore } from "@/store/live";

const columns: Column<ClientView>[] = [
  { key: "id", header: "id", render: (c) => c.id },
  { key: "active_flows", header: "active", render: (c) => c.active_flows },
  { key: "total_flows", header: "total", render: (c) => c.total_flows },
  { key: "bytes_egress", header: "egress", render: (c) => formatBytes(c.bytes_egress) },
  { key: "bytes_ingress", header: "ingress", render: (c) => formatBytes(c.bytes_ingress) },
  { key: "errors", header: "errors", render: (c) => c.errors },
];

export function Clients() {
  const clients = useLiveStore((s) => s.clients);
  return <DataTable rows={clients} columns={columns} emptyTitle="暂无客户端" />;
}

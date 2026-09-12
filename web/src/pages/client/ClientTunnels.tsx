import { useEffect, useState } from "react";
import { type Column, DataTable } from "@/components/DataTable";
import { fetchClientTunnels, type ClientTunnel } from "@/lib/api";
import { formatBytes } from "@/lib/format";

const columns: Column<ClientTunnel>[] = [
  { key: "id", header: "id", render: (t) => <span className="font-medium">{t.id}</span> },
  { key: "type", header: "type", render: (t) => t.tunnel_type },
  { key: "local", header: "local", render: (t) => `${t.local_host}:${t.local_port}` },
  { key: "public", header: "public", render: (t) => t.domain ?? t.public_port ?? "—" },
  { key: "tls", header: "tls", render: (t) => (t.tls_terminate ? "yes" : "no") },
  { key: "up", header: "up", render: (t) => formatBytes(t.bytes_egress) },
  { key: "down", header: "down", render: (t) => formatBytes(t.bytes_ingress) },
  { key: "flows", header: "flows", render: (t) => t.active_flows },
  { key: "errors", header: "errors", render: (t) => t.errors },
];

export function ClientTunnels() {
  const [tunnels, setTunnels] = useState<ClientTunnel[]>([]);

  useEffect(() => {
    let alive = true;
    const tick = () =>
      fetchClientTunnels()
        .then((t) => {
          if (alive) setTunnels(t);
        })
        .catch(() => {});
    tick();
    const h = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(h);
    };
  }, []);

  return <DataTable rows={tunnels} columns={columns} emptyTitle="暂无隧道" />;
}

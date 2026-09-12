import { useEffect, useState } from "react";
import { type Column, DataTable } from "@/components/DataTable";
import { Button } from "@/components/ui/button";
import {
  addTunnel,
  fetchClientTunnels,
  reconnectClient,
  removeTunnel,
  updateTunnel,
  type ClientTunnel,
  type TunnelInput,
} from "@/lib/api";
import { formatBytes } from "@/lib/format";

const emptyForm: TunnelInput = {
  type: "tcp",
  local_host: "127.0.0.1",
  local_port: 0,
  public_port: null,
  domain: null,
  tls_terminate: false,
};

function TunnelForm({
  initial,
  onSubmit,
  onCancel,
}: {
  initial: TunnelInput;
  onSubmit: (t: TunnelInput) => Promise<void>;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<TunnelInput>(initial);
  const [error, setError] = useState<string | null>(null);
  const isDomain = form.type === "http" || form.type === "https";

  const submit = async () => {
    setError(null);
    if (form.local_port <= 0) return setError("local_port 必填");
    if (!isDomain && !form.public_port) return setError("tcp/udp 需要 public_port");
    if (isDomain && !form.domain) return setError("http/https 需要 domain");
    try {
      await onSubmit(form);
    } catch (e) {
      setError(e instanceof Error && e.message === "unauthorized" ? "未授权" : String(e));
    }
  };

  return (
    <div className="flex flex-wrap items-end gap-3 rounded-xl border border-[var(--border)] bg-white p-3 text-sm">
      <label className="flex flex-col gap-1">
        type
        <select
          className="rounded-lg border border-[var(--border)] px-2 py-1"
          value={form.type}
          onChange={(e) => setForm({ ...form, type: e.target.value })}
        >
          {["tcp", "udp", "http", "https"].map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
      </label>
      <label className="flex flex-col gap-1">
        local_host
        <input
          className="rounded-lg border border-[var(--border)] px-2 py-1"
          value={form.local_host}
          onChange={(e) => setForm({ ...form, local_host: e.target.value })}
        />
      </label>
      <label className="flex flex-col gap-1">
        local_port
        <input
          type="number"
          className="w-28 rounded-lg border border-[var(--border)] px-2 py-1"
          value={form.local_port || ""}
          onChange={(e) => setForm({ ...form, local_port: Number(e.target.value) || 0 })}
        />
      </label>
      {isDomain ? (
        <label className="flex flex-col gap-1">
          domain
          <input
            className="rounded-lg border border-[var(--border)] px-2 py-1"
            value={form.domain ?? ""}
            onChange={(e) => setForm({ ...form, domain: e.target.value })}
          />
        </label>
      ) : (
        <label className="flex flex-col gap-1">
          public_port
          <input
            type="number"
            className="w-28 rounded-lg border border-[var(--border)] px-2 py-1"
            value={form.public_port ?? ""}
            onChange={(e) => setForm({ ...form, public_port: Number(e.target.value) || null })}
          />
        </label>
      )}
      <label className="flex items-center gap-1">
        <input
          type="checkbox"
          checked={form.tls_terminate}
          onChange={(e) => setForm({ ...form, tls_terminate: e.target.checked })}
        />
        tls_terminate
      </label>
      <Button onClick={submit}>保存</Button>
      <Button onClick={onCancel}>取消</Button>
      {error ? <span className="text-red-700">{error}</span> : null}
    </div>
  );
}

export function ClientTunnels() {
  const [tunnels, setTunnels] = useState<ClientTunnel[]>([]);
  const [editing, setEditing] = useState<{ id: string | null; form: TunnelInput } | null>(null);

  const refresh = () =>
    fetchClientTunnels()
      .then(setTunnels)
      .catch(() => {});

  useEffect(() => {
    refresh();
    const h = setInterval(refresh, 1500);
    return () => clearInterval(h);
  }, []);

  const toInput = (t: ClientTunnel): TunnelInput => ({
    type: t.tunnel_type,
    local_host: t.local_host,
    local_port: t.local_port,
    public_port: t.public_port,
    domain: t.domain,
    tls_terminate: t.tls_terminate,
  });

  const columns: Column<ClientTunnel>[] = [
    { key: "id", header: "id", render: (t) => <span className="font-medium">{t.id}</span> },
    { key: "type", header: "type", render: (t) => t.tunnel_type },
    { key: "local", header: "local", render: (t) => `${t.local_host}:${t.local_port}` },
    { key: "public", header: "public", render: (t) => t.domain ?? t.public_port ?? "—" },
    { key: "up", header: "up", render: (t) => formatBytes(t.bytes_egress) },
    { key: "down", header: "down", render: (t) => formatBytes(t.bytes_ingress) },
    { key: "flows", header: "flows", render: (t) => t.active_flows },
    {
      key: "actions",
      header: "actions",
      render: (t) => (
        <div className="flex gap-2">
          <Button onClick={() => setEditing({ id: t.id, form: toInput(t) })}>编辑</Button>
          <Button
            onClick={async () => {
              await removeTunnel(t.id).catch(() => {});
              refresh();
            }}
          >
            删除
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex gap-2">
        <Button onClick={() => setEditing({ id: null, form: emptyForm })}>新增隧道</Button>
        <Button
          onClick={async () => {
            await reconnectClient().catch(() => {});
          }}
        >
          重连
        </Button>
      </div>

      {editing ? (
        <TunnelForm
          initial={editing.form}
          onCancel={() => setEditing(null)}
          onSubmit={async (form) => {
            if (editing.id) await updateTunnel(editing.id, form);
            else await addTunnel(form);
            setEditing(null);
            refresh();
          }}
        />
      ) : null}

      <DataTable rows={tunnels} columns={columns} emptyTitle="暂无隧道" />
    </div>
  );
}

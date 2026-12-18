import { useEffect, useState } from "react";
import { type Column, DataTable } from "@/components/DataTable";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
import { useAppStore } from "@/store/app";

const emptyForm: TunnelInput = {
  type: "tcp",
  local_host: "127.0.0.1",
  local_port: 0,
  public_port: null,
  domain: null,
  tls_terminate: false,
  group: null,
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
    <Card>
      <CardContent className="flex flex-wrap items-end gap-3 p-4 text-sm">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-type" className="text-xs">
            type
          </Label>
          <Select value={form.type} onValueChange={(value) => setForm({ ...form, type: value })}>
            <SelectTrigger id="tunnel-type" className="w-28">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {["tcp", "udp", "http", "https"].map((t) => (
                <SelectItem key={t} value={t}>
                  {t}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-local-host" className="text-xs">
            local_host
          </Label>
          <Input
            id="tunnel-local-host"
            className="w-40"
            value={form.local_host}
            onChange={(e) => setForm({ ...form, local_host: e.target.value })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-local-port" className="text-xs">
            local_port
          </Label>
          <Input
            id="tunnel-local-port"
            type="number"
            className="w-28"
            value={form.local_port || ""}
            onChange={(e) => setForm({ ...form, local_port: Number(e.target.value) || 0 })}
          />
        </div>
        {isDomain ? (
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="tunnel-domain" className="text-xs">
              domain
            </Label>
            <Input
              id="tunnel-domain"
              className="w-40"
              placeholder="app.example.com"
              value={form.domain ?? ""}
              onChange={(e) => setForm({ ...form, domain: e.target.value })}
            />
            <span className="max-w-64 text-xs text-muted-foreground">
              支持路径前缀 app.example.com/docs 与通配符 *.example.com（HTTPS 透传不支持路径前缀）
            </span>
          </div>
        ) : (
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="tunnel-public-port" className="text-xs">
              public_port
            </Label>
            <Input
              id="tunnel-public-port"
              type="number"
              className="w-28"
              value={form.public_port ?? ""}
              onChange={(e) => setForm({ ...form, public_port: Number(e.target.value) || null })}
            />
          </div>
        )}
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-group" className="text-xs">
            group
          </Label>
          <Input
            id="tunnel-group"
            className="w-32"
            placeholder="可选"
            value={form.group ?? ""}
            onChange={(e) => setForm({ ...form, group: e.target.value.trim() || null })}
          />
        </div>
        <div className="flex items-center gap-2 pb-2">
          <Checkbox
            id="tunnel-tls-terminate"
            checked={form.tls_terminate}
            onCheckedChange={(checked) => setForm({ ...form, tls_terminate: checked === true })}
          />
          <Label htmlFor="tunnel-tls-terminate" className="text-xs">
            tls_terminate
          </Label>
        </div>
        <Button onClick={submit}>保存</Button>
        <Button variant="outline" onClick={onCancel}>
          取消
        </Button>
        {error ? <span className="text-destructive">{error}</span> : null}
      </CardContent>
    </Card>
  );
}

export function ClientTunnels() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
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
    group: t.group ?? null,
  });

  const columns: Column<ClientTunnel>[] = [
    { key: "id", header: "id", render: (t) => <span className="font-medium">{t.id}</span> },
    { key: "type", header: "type", render: (t) => t.tunnel_type },
    {
      key: "local",
      header: "local target",
      render: (t) => `${t.local_host}:${t.local_port}`,
    },
    {
      key: "public",
      header: "public route",
      render: (t) => (
        <div className="flex flex-col">
          <span>{t.domain ?? t.public_port ?? "—"}</span>
          {t.tunnel_type === "https" && t.tls_terminate ? (
            <span className="text-xs text-muted-foreground">server TLS terminate</span>
          ) : null}
          {t.group ? <span className="text-xs text-muted-foreground">group {t.group}</span> : null}
        </div>
      ),
    },
    { key: "up", header: "up total", render: (t) => formatBytes(t.bytes_egress) },
    { key: "down", header: "down total", render: (t) => formatBytes(t.bytes_ingress) },
    {
      key: "flows",
      header: "active / total",
      render: (t) => `${t.active_flows} / ${t.total_flows}`,
    },
    { key: "errors", header: "errors", render: (t) => t.errors },
    {
      key: "actions",
      header: "actions",
      render: (t) => (
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={!canWrite}
            onClick={() => setEditing({ id: t.id, form: toInput(t) })}
          >
            编辑
          </Button>
          <Button
            variant="destructive"
            size="sm"
            disabled={!canWrite}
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
        <Button onClick={() => setEditing({ id: null, form: emptyForm })} disabled={!canWrite}>
          新增隧道
        </Button>
        <Button
          variant="outline"
          disabled={!canWrite}
          onClick={async () => {
            await reconnectClient().catch(() => {});
          }}
        >
          重连
        </Button>
      </div>

      {editing ? (
        <TunnelForm
          key={editing.id ?? "new"}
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

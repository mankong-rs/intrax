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
import { useI18n } from "@/i18n";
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
  data_transport: "auto",
  traffic_class: "standard",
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
  const { t } = useI18n();
  const isDomain = form.type === "http" || form.type === "https";

  const submit = async () => {
    setError(null);
    if (form.local_port <= 0) return setError(t("clientTunnels.localPortRequired"));
    if (!isDomain && !form.public_port) {
      return setError(t("clientTunnels.publicPortRequired"));
    }
    if (isDomain && !form.domain) return setError(t("clientTunnels.domainRequired"));
    try {
      await onSubmit(form);
    } catch (e) {
      setError(
        e instanceof Error && e.message === "unauthorized"
          ? t("error.unauthorizedShort")
          : String(e),
      );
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
              {["tcp", "udp", "http", "https"].map((tunnelType) => (
                <SelectItem key={tunnelType} value={tunnelType}>
                  {tunnelType}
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
              {t("clientTunnels.domainHint")}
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
            placeholder={t("clientTunnels.groupPlaceholder")}
            value={form.group ?? ""}
            onChange={(e) => setForm({ ...form, group: e.target.value.trim() || null })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-data-transport" className="text-xs">
            {t("services.dataTransport")}
          </Label>
          <Select
            value={form.data_transport ?? "auto"}
            onValueChange={(value) => setForm({ ...form, data_transport: value })}
          >
            <SelectTrigger id="tunnel-data-transport" className="w-28">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {["auto", "mux", "direct"].map((mode) => (
                <SelectItem key={mode} value={mode}>
                  {mode}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="tunnel-traffic-class" className="text-xs">
            {t("services.trafficClass")}
          </Label>
          <Select
            value={form.traffic_class ?? "standard"}
            onValueChange={(value) => setForm({ ...form, traffic_class: value })}
          >
            <SelectTrigger id="tunnel-traffic-class" className="w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {["standard", "interactive", "bulk"].map((kind) => (
                <SelectItem key={kind} value={kind}>
                  {kind}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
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
        <Button onClick={submit}>{t("common.save")}</Button>
        <Button variant="outline" onClick={onCancel}>
          {t("common.cancel")}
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
  const { t } = useI18n();

  const refresh = () =>
    fetchClientTunnels()
      .then(setTunnels)
      .catch(() => {});

  useEffect(() => {
    refresh();
    const h = setInterval(refresh, 1500);
    return () => clearInterval(h);
  }, []);

  const toInput = (tunnel: ClientTunnel): TunnelInput => ({
    type: tunnel.tunnel_type,
    local_host: tunnel.local_host,
    local_port: tunnel.local_port,
    public_port: tunnel.public_port,
    domain: tunnel.domain,
    tls_terminate: tunnel.tls_terminate,
    group: tunnel.group ?? null,
    data_transport: tunnel.data_transport,
    traffic_class: tunnel.traffic_class,
  });

  const columns: Column<ClientTunnel>[] = [
    {
      key: "id",
      header: t("overview.colId"),
      render: (tunnel) => (
        <div className="flex flex-col gap-0.5">
          <span className="font-medium">{tunnel.id}</span>
          {tunnel.managed ? (
            <span className="text-xs text-sky-600 dark:text-sky-400">
              {t("clientTunnels.managed")}
            </span>
          ) : null}
        </div>
      ),
    },
    { key: "type", header: t("clientTunnels.colType"), render: (tunnel) => tunnel.tunnel_type },
    {
      key: "local",
      header: t("clientTunnels.colLocalTarget"),
      render: (tunnel) => `${tunnel.local_host}:${tunnel.local_port}`,
    },
    {
      key: "public",
      header: t("clientTunnels.colPublicRoute"),
      render: (tunnel) => (
        <div className="flex flex-col">
          <span>{tunnel.domain ?? tunnel.public_port ?? "—"}</span>
          {tunnel.tunnel_type === "https" && tunnel.tls_terminate ? (
            <span className="text-xs text-muted-foreground">
              {t("clientTunnels.serverTlsTerminate")}
            </span>
          ) : null}
          {tunnel.group ? (
            <span className="text-xs text-muted-foreground">
              {t("clientTunnels.groupLabel", { group: tunnel.group })}
            </span>
          ) : null}
        </div>
      ),
    },
    {
      key: "up",
      header: t("clientTunnels.colUpTotal"),
      render: (tunnel) => formatBytes(tunnel.bytes_egress),
    },
    {
      key: "down",
      header: t("clientTunnels.colDownTotal"),
      render: (tunnel) => formatBytes(tunnel.bytes_ingress),
    },
    {
      key: "flows",
      header: t("clientTunnels.colActiveTotal"),
      render: (tunnel) => `${tunnel.active_flows} / ${tunnel.total_flows}`,
    },
    { key: "errors", header: t("clientTunnels.colErrors"), render: (tunnel) => tunnel.errors },
    {
      key: "actions",
      header: t("clientTunnels.colActions"),
      render: (tunnel) => (
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={!canWrite || tunnel.managed}
            title={tunnel.managed ? t("clientTunnels.managedReadOnly") : undefined}
            onClick={() => setEditing({ id: tunnel.id, form: toInput(tunnel) })}
          >
            {t("clientTunnels.edit")}
          </Button>
          <Button
            variant="destructive"
            size="sm"
            disabled={!canWrite || tunnel.managed}
            title={tunnel.managed ? t("clientTunnels.managedReadOnly") : undefined}
            onClick={async () => {
              await removeTunnel(tunnel.id).catch(() => {});
              refresh();
            }}
          >
            {t("clientTunnels.delete")}
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-3">
      <div className="flex gap-2">
        <Button onClick={() => setEditing({ id: null, form: emptyForm })} disabled={!canWrite}>
          {t("clientTunnels.add")}
        </Button>
        <Button
          variant="outline"
          disabled={!canWrite}
          onClick={async () => {
            await reconnectClient().catch(() => {});
          }}
        >
          {t("clientTunnels.reconnect")}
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

      <DataTable rows={tunnels} columns={columns} emptyTitle={t("clientTunnels.empty")} />
    </div>
  );
}

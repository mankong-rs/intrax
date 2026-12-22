import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useI18n } from "@/i18n";
import {
  checkServiceHealth,
  confirmDnsAdoption,
  confirmDnsCleanup,
  createService,
  deleteService,
  exportServices,
  fetchDnsCleanup,
  fetchRegistryClients,
  fetchServices,
  fetchPublicationOptions,
  retryPublication,
  type DnsCleanupCandidate,
  type DnsCleanupList,
  type PublicationOptions,
  fetchSessions,
  importServices,
  preprovisionDns,
  previewDnsAdoption,
  updateService,
  type ManagedService,
  type ServiceFile,
  type ServiceView,
} from "@/lib/api";
import { usePolling } from "@/lib/hooks";
import { formatBps, formatBytes } from "@/lib/format";
import { useAppStore } from "@/store/app";

function emptyService(): ManagedService {
  return {
    id: "",
    name: "",
    client_id: "",
    tunnel_type: "http",
    local_host: "127.0.0.1",
    local_port: 0,
    public_port: null,
    domain: "",
    tls_terminate: false,
    group: null,
    allow_cidrs: [],
    deny_cidrs: [],
    upstream_scheme: "http",
    upstream_sni: null,
    upstream_ca_cert_path: null,
    data_transport: "auto",
    traffic_class: "standard",
    upstream_pool: "off",
    proxy_protocol: null,
  };
}

function parseCidrs(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function errorText(e: unknown, unauthorized: string): string {
  if (e instanceof Error && e.message === "unauthorized") return unauthorized;
  return e instanceof Error ? e.message : String(e);
}

function ServiceForm({
  initial,
  editingId,
  clients,
  publicationOptions,
  onSubmit,
  onCancel,
}: {
  initial: ManagedService;
  editingId: string | null;
  clients: string[];
  publicationOptions: PublicationOptions;
  onSubmit: (service: ManagedService) => Promise<void>;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<ManagedService>(initial);
  const [allowText, setAllowText] = useState(initial.allow_cidrs.join(", "));
  const [denyText, setDenyText] = useState(initial.deny_cidrs.join(", "));
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const { t } = useI18n();
  const isDomain = form.tunnel_type === "http" || form.tunnel_type === "https";
  const isTcp = form.tunnel_type === "tcp";
  const managed = form.publication?.mode === "managed";
  const grant = publicationOptions.managed_records?.find(
    (r) =>
      r.service_id === form.id.trim() &&
      r.client_id === form.client_id.trim() &&
      r.zone === form.publication?.zone &&
      r.host === form.domain?.trim().split("/")[0]?.toLowerCase(),
  );
  const upstreamHttps = isDomain && form.upstream_scheme === "https";
  const upstreamPoolAllowed =
    form.tunnel_type === "http" || (form.tunnel_type === "https" && form.tls_terminate);

  const submit = async () => {
    setError(null);
    const id = form.id.trim();
    if (!id) return setError(t("services.idRequired"));
    if (!form.client_id.trim()) return setError(t("services.clientRequired"));
    if (!form.local_host.trim()) return setError(t("services.localHostRequired"));
    if (form.local_port <= 0) return setError(t("services.localPortRequired"));
    if (isDomain && !form.domain?.trim()) return setError(t("services.domainRequired"));
    if (isTcp && !form.public_port) return setError(t("services.publicPortRequired"));
    if (
      managed &&
      grant?.certificate === "acme" &&
      !(form.tunnel_type === "https" && form.tls_terminate)
    )
      return setError(t("publication.acme"));
    if (managed && !grant) return setError(t("publication.grant"));
    if (
      managed &&
      grant?.apply &&
      initial.publication?.mode !== "managed" &&
      !window.confirm(t("publication.confirm"))
    )
      return;
    const payload: ManagedService = {
      ...form,
      id,
      name: form.name.trim(),
      client_id: form.client_id.trim(),
      local_host: form.local_host.trim(),
      domain: isDomain ? form.domain?.trim() || null : null,
      public_port: isTcp ? form.public_port : null,
      tls_terminate: form.tunnel_type === "https" ? form.tls_terminate : false,
      group: form.group?.trim() || null,
      allow_cidrs: parseCidrs(allowText),
      deny_cidrs: parseCidrs(denyText),
      upstream_scheme: isDomain ? form.upstream_scheme : "http",
      upstream_sni: upstreamHttps ? form.upstream_sni?.trim() || null : null,
      upstream_ca_cert_path: upstreamHttps ? form.upstream_ca_cert_path?.trim() || null : null,
      data_transport: form.data_transport,
      traffic_class: form.traffic_class,
      upstream_pool: upstreamPoolAllowed ? form.upstream_pool : "off",
      proxy_protocol: isTcp ? form.proxy_protocol : null,
    };
    setSaving(true);
    try {
      await onSubmit(payload);
    } catch (e) {
      setError(errorText(e, t("error.unauthorizedShort")));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>{editingId ? t("services.editTitle") : t("services.addTitle")}</CardTitle>
        <CardDescription>{t("services.formDesc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-id" className="text-xs">
              {t("services.id")}
            </Label>
            <Input
              id="service-id"
              value={form.id}
              disabled={!!editingId}
              placeholder="pve"
              onChange={(e) => setForm({ ...form, id: e.target.value })}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-name" className="text-xs">
              {t("services.name")}
            </Label>
            <Input
              id="service-name"
              value={form.name}
              placeholder={t("services.namePlaceholder")}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-client" className="text-xs">
              {t("services.clientId")}
            </Label>
            <Input
              id="service-client"
              list="service-client-list"
              value={form.client_id}
              placeholder="pve-gw"
              onChange={(e) => setForm({ ...form, client_id: e.target.value })}
            />
            <datalist id="service-client-list">
              {clients.map((id) => (
                <option key={id} value={id} />
              ))}
            </datalist>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-type" className="text-xs">
              {t("services.type")}
            </Label>
            <Select
              value={form.tunnel_type}
              onValueChange={(value) =>
                setForm({
                  ...form,
                  tunnel_type: value,
                  health: null,
                  publication: null,
                  public_port: value === "tcp" ? form.public_port : null,
                  domain: value === "tcp" ? null : (form.domain ?? ""),
                  upstream_scheme: value === "tcp" ? "http" : form.upstream_scheme,
                })
              }
            >
              <SelectTrigger id="service-type" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {["http", "https", "tcp"].map((kind) => (
                  <SelectItem key={kind} value={kind}>
                    {kind}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-local-host" className="text-xs">
              {t("services.localHost")}
            </Label>
            <Input
              id="service-local-host"
              value={form.local_host}
              onChange={(e) => setForm({ ...form, local_host: e.target.value })}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-local-port" className="text-xs">
              {t("services.localPort")}
            </Label>
            <Input
              id="service-local-port"
              type="number"
              value={form.local_port || ""}
              onChange={(e) => setForm({ ...form, local_port: Number(e.target.value) || 0 })}
            />
          </div>
          {isDomain ? (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="service-domain" className="text-xs">
                {t("services.domain")}
              </Label>
              <Input
                id="service-domain"
                value={form.domain ?? ""}
                placeholder="app.example.com"
                onChange={(e) => setForm({ ...form, domain: e.target.value })}
              />
            </div>
          ) : (
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="service-public-port" className="text-xs">
                {t("services.publicPort")}
              </Label>
              <Input
                id="service-public-port"
                type="number"
                value={form.public_port ?? ""}
                onChange={(e) => setForm({ ...form, public_port: Number(e.target.value) || null })}
              />
            </div>
          )}
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-group" className="text-xs">
              {t("services.group")}
            </Label>
            <Input
              id="service-group"
              value={form.group ?? ""}
              placeholder={t("services.optional")}
              onChange={(e) => setForm({ ...form, group: e.target.value || null })}
            />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-data-transport" className="text-xs">
              {t("services.dataTransport")}
            </Label>
            <Select
              value={form.data_transport}
              onValueChange={(value) => setForm({ ...form, data_transport: value })}
            >
              <SelectTrigger id="service-data-transport" className="w-full">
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
            <Label htmlFor="service-traffic-class" className="text-xs">
              {t("services.trafficClass")}
            </Label>
            <Select
              value={form.traffic_class}
              onValueChange={(value) => setForm({ ...form, traffic_class: value })}
            >
              <SelectTrigger id="service-traffic-class" className="w-full">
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
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-upstream-pool" className="text-xs">
              {t("services.upstreamPool")}
            </Label>
            <Select
              value={upstreamPoolAllowed ? form.upstream_pool : "off"}
              disabled={!upstreamPoolAllowed}
              onValueChange={(value) => setForm({ ...form, upstream_pool: value })}
            >
              <SelectTrigger id="service-upstream-pool" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {["off", "on"].map((mode) => (
                  <SelectItem key={mode} value={mode}>
                    {mode}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>

        {isDomain ? (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="service-upstream" className="text-xs">
                {t("services.upstreamScheme")}
              </Label>
              <Select
                value={form.upstream_scheme}
                onValueChange={(value) => setForm({ ...form, upstream_scheme: value })}
              >
                <SelectTrigger id="service-upstream" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["http", "https"].map((scheme) => (
                    <SelectItem key={scheme} value={scheme}>
                      {scheme}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {form.tunnel_type === "https" ? (
              <div className="flex items-center gap-2 pt-5">
                <Checkbox
                  id="service-tls-terminate"
                  checked={form.tls_terminate}
                  onCheckedChange={(checked) =>
                    setForm({ ...form, tls_terminate: checked === true })
                  }
                />
                <Label htmlFor="service-tls-terminate" className="text-xs">
                  {t("services.tlsTerminate")}
                </Label>
              </div>
            ) : null}
            {upstreamHttps ? (
              <>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="service-sni" className="text-xs">
                    {t("services.upstreamSni")}
                  </Label>
                  <Input
                    id="service-sni"
                    value={form.upstream_sni ?? ""}
                    placeholder="pve.example.com"
                    onChange={(e) => setForm({ ...form, upstream_sni: e.target.value || null })}
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="service-ca" className="text-xs">
                    {t("services.upstreamCa")}
                  </Label>
                  <Input
                    id="service-ca"
                    value={form.upstream_ca_cert_path ?? ""}
                    placeholder="/etc/intrax/certs/ca.pem"
                    onChange={(e) =>
                      setForm({
                        ...form,
                        upstream_ca_cert_path: e.target.value || null,
                      })
                    }
                  />
                </div>
              </>
            ) : null}
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="service-proxy-protocol" className="text-xs">
                {t("services.proxyProtocol")}
              </Label>
              <Select
                value={
                  form.proxy_protocol === null ? "inherit" : form.proxy_protocol ? "true" : "false"
                }
                onValueChange={(value) =>
                  setForm({
                    ...form,
                    proxy_protocol: value === "inherit" ? null : value === "true",
                  })
                }
              >
                <SelectTrigger id="service-proxy-protocol" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="inherit">{t("services.proxyInherit")}</SelectItem>
                  <SelectItem value="true">{t("services.proxyTrue")}</SelectItem>
                  <SelectItem value="false">{t("services.proxyFalse")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-allow" className="text-xs">
              {t("services.allowCidrs")}
            </Label>
            <Input
              id="service-allow"
              value={allowText}
              placeholder="203.0.113.0/24"
              onChange={(e) => setAllowText(e.target.value)}
            />
            <span className="text-xs text-muted-foreground">{t("services.allowHint")}</span>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="service-deny" className="text-xs">
              {t("services.denyCidrs")}
            </Label>
            <Input
              id="service-deny"
              value={denyText}
              placeholder={t("services.optional")}
              onChange={(e) => setDenyText(e.target.value)}
            />
            <span className="text-xs text-muted-foreground">{t("services.denyHint")}</span>
          </div>
        </div>

        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-2">
            <Checkbox
              id="service-health"
              checked={!!form.health}
              onCheckedChange={(checked) =>
                setForm({
                  ...form,
                  health: checked
                    ? { path: isTcp ? null : "/health", interval_secs: 0, timeout_secs: 3 }
                    : null,
                })
              }
            />
            <Label htmlFor="service-health">{t("health.enable")}</Label>
          </div>
          {form.health ? (
            <div className="grid gap-3 sm:grid-cols-3">
              {!isTcp ? (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="health-path">{t("health.path")}</Label>
                  <Input
                    id="health-path"
                    value={form.health.path ?? ""}
                    onChange={(e) =>
                      setForm({ ...form, health: { ...form.health!, path: e.target.value } })
                    }
                  />
                </div>
              ) : null}
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="health-interval">{t("health.interval")}</Label>
                <Input
                  id="health-interval"
                  type="number"
                  min={0}
                  max={3600}
                  value={form.health.interval_secs}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      health: { ...form.health!, interval_secs: Number(e.target.value) },
                    })
                  }
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="health-timeout">{t("health.timeout")}</Label>
                <Input
                  id="health-timeout"
                  type="number"
                  min={1}
                  max={5}
                  value={form.health.timeout_secs}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      health: { ...form.health!, timeout_secs: Number(e.target.value) },
                    })
                  }
                />
              </div>
              <span className="text-xs text-muted-foreground sm:col-span-3">
                {t("health.hint")}
              </span>
            </div>
          ) : null}
        </div>

        {(publicationOptions.enabled && publicationOptions.external_zones.length > 0) ||
        form.publication ? (
          <div className="flex flex-col gap-2">
            <div className="flex items-center gap-2">
              <Checkbox
                id="service-publication"
                disabled={isTcp}
                checked={!!form.publication}
                onCheckedChange={(checked) =>
                  setForm({
                    ...form,
                    publication: checked
                      ? {
                          mode: "external",
                          zone:
                            publicationOptions.external_zones[0]?.domain ??
                            form.publication?.zone ??
                            "",
                        }
                      : null,
                  })
                }
              />
              <Label htmlFor="service-publication">{t("publication.enable")}</Label>
            </div>
            {form.publication ? (
              <>
                <Label htmlFor="publication-zone">{t("publication.zone")}</Label>
                <Select
                  value={form.publication.zone}
                  onValueChange={(zone) =>
                    setForm({ ...form, publication: { mode: "external", zone } })
                  }
                >
                  <SelectTrigger id="publication-zone">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {[
                      ...new Set([
                        ...publicationOptions.external_zones.map((z) => z.domain),
                        form.publication.zone,
                      ]),
                    ]
                      .filter(Boolean)
                      .map((zone) => (
                        <SelectItem key={zone} value={zone}>
                          {zone}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
                {grant || managed ? (
                  <div className="flex items-center gap-2">
                    <Checkbox
                      id="managed-dns"
                      checked={managed}
                      onCheckedChange={(checked) => {
                        if (form.publication)
                          setForm({
                            ...form,
                            publication: {
                              zone: form.publication.zone,
                              mode: checked ? "managed" : "external",
                            },
                          });
                      }}
                    />
                    <Label htmlFor="managed-dns">{t("publication.managed")}</Label>
                  </div>
                ) : null}
                <p className="text-xs text-muted-foreground">
                  {t(
                    !managed
                      ? "publication.hint"
                      : !grant
                        ? "publication.grant"
                        : grant.apply
                          ? grant.certificate === "acme"
                            ? "publication.acme"
                            : "publication.apply"
                          : "publication.preview",
                  )}
                </p>
              </>
            ) : null}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={submit} disabled={saving}>
            {t("common.save")}
          </Button>
          <Button variant="outline" onClick={onCancel}>
            {t("common.cancel")}
          </Button>
          {error ? <span className="text-sm text-destructive">{error}</span> : null}
        </div>
      </CardContent>
    </Card>
  );
}

const STATUS_OK =
  "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300";
const STATUS_WARN =
  "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300";

function publicationReasonKey(reason: string) {
  if (reason === "acme_loading") return "publication.acmeLoading";
  if (reason === "provider_preview") return "publication.previewReady";
  if (reason === "provider_conflict") return "publication.conflict";
  if (reason === "provider_credentials") return "publication.credentials";
  if (reason === "provider_limit") return "publication.providerLimit";
  if (reason === "provider_uncertain") return "publication.uncertain";
  if (reason === "provider_pending") return "publication.propagating";
  if (reason === "provider_error") return "publication.providerError";
  if (reason.startsWith("dns_")) return "publication.dnsError";
  if (reason.startsWith("http_")) return "publication.httpError";
  if (reason === "tls_config" || reason === "tls_verify") return "publication.tlsError";
  if (reason === "certificate_expiring") return "publication.expiring";
  if (reason === "timeout") return "publication.timeout";
  if (reason === "storage") return "publication.storageError";
  if (reason === "configuration_pending") return "publication.waiting";
  if (reason === "configuration") return "publication.configuration";
  return "publication.connectError";
}

export function Services() {
  const principal = useAppStore((s) => s.principal);
  const canWrite = ["admin", "operator"].includes(principal?.role ?? "admin");
  const canImport = canWrite && !principal?.scope;
  const canCleanup = principal?.role === "admin" && !principal?.scope;
  const { data, refresh } = usePolling(fetchServices, 10000, true);
  const [editing, setEditing] = useState<{ id: string | null; form: ManagedService } | null>(null);
  const [publicationOptions, setPublicationOptions] = useState<PublicationOptions>({
    enabled: false,
    external_zones: [],
  });
  const [publishingId, setPublishingId] = useState<string | null>(null);
  const [clients, setClients] = useState<string[]>([]);
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [dnsCleanup, setDnsCleanup] = useState<DnsCleanupList | null>(null);
  const [cleaningHost, setCleaningHost] = useState<string | null>(null);
  const [adoptingId, setAdoptingId] = useState<string | null>(null);
  const [preprovisioningHost, setPreprovisioningHost] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { t } = useI18n();

  useEffect(() => {
    let alive = true;
    fetchPublicationOptions()
      .then((options) => {
        if (alive && Array.isArray(options.external_zones)) setPublicationOptions(options);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [principal]);

  useEffect(() => {
    let alive = true;
    if (principal?.scope) {
      setClients(principal.scope.clients);
      return;
    }
    Promise.allSettled([fetchSessions(), fetchRegistryClients()]).then((results) => {
      if (!alive) return;
      const ids = new Set<string>();
      const sessions = results[0];
      if (sessions.status === "fulfilled") {
        for (const s of sessions.value) {
          if (s.client_id) ids.add(s.client_id);
        }
      }
      const registry = results[1];
      if (registry.status === "fulfilled") {
        for (const c of registry.value) ids.add(c.client_id);
      }
      setClients([...ids].sort());
    });
    return () => {
      alive = false;
    };
  }, [principal]);

  const services = data?.services ?? [];
  const revision = data?.revision ?? 0;

  useEffect(() => {
    if (!canCleanup) {
      setDnsCleanup(null);
      return;
    }
    let alive = true;
    const load = () => {
      fetchDnsCleanup()
        .then((list) => {
          if (alive) setDnsCleanup(list);
        })
        .catch(() => {});
    };
    load();
    const timer = window.setInterval(load, 10000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [canCleanup, revision]);

  const knownClients = useMemo(
    () => [...new Set([...clients, ...services.map((s) => s.client_id)])].sort(),
    [clients, services],
  );
  const cleanupInventory = dnsCleanup?.inventory ?? [];
  const preprovisionGrantsFor = (svc: ServiceView) =>
    (publicationOptions.managed_records ?? []).filter(
      (grant) =>
        grant.preprovision &&
        grant.apply &&
        grant.service_id === svc.id &&
        grant.client_id === svc.client_id &&
        grant.zone === svc.publication?.zone &&
        grant.host !== svc.domain?.split("/")[0]?.toLowerCase(),
    );

  const statusBadge = (svc: ServiceView) => {
    const label =
      svc.status === "applied"
        ? t("services.statusApplied")
        : svc.status === "rejected"
          ? t("services.statusRejected")
          : svc.status === "offline"
            ? t("services.statusOffline")
            : t("services.statusPending");
    const variant =
      svc.status === "applied"
        ? "outline"
        : svc.status === "rejected"
          ? "destructive"
          : "secondary";
    const cls =
      svc.status === "applied" ? STATUS_OK : svc.status === "pending" ? STATUS_WARN : undefined;
    return (
      <div className="flex flex-col gap-1">
        <Badge variant={variant} className={cls}>
          {label}
        </Badge>
        {svc.reject_reason ? (
          <span className="max-w-64 break-words text-xs text-destructive">{svc.reject_reason}</span>
        ) : null}
      </div>
    );
  };

  const copyService = async (svc: ServiceView) => {
    const route = svc.domain ?? `:${svc.public_port ?? ""}`;
    const text = `${svc.name || svc.id} (${svc.tunnel_type}) ${route} -> ${svc.local_host}:${svc.local_port}`;
    try {
      await navigator.clipboard.writeText(text);
      setNotice(t("services.copied"));
      setTimeout(() => setNotice(null), 2000);
    } catch {
      setError(t("services.copyFailed"));
    }
  };

  const doExport = async () => {
    setError(null);
    try {
      const text = await exportServices();
      const blob = new Blob([text], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "services.json";
      a.click();
      URL.revokeObjectURL(url);
      setNotice(t("services.exported"));
      setTimeout(() => setNotice(null), 2000);
    } catch (e) {
      setError(errorText(e, t("error.unauthorizedShort")));
    }
  };

  const doImport = async (file: File) => {
    setError(null);
    setNotice(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as ServiceFile;
      await importServices(parsed);
      refresh();
      setNotice(t("services.imported"));
    } catch (e) {
      setError(errorText(e, t("error.unauthorizedShort")));
    }
  };

  const cleanupReasonText = (reason: string | null) => {
    if (reason === "provider_credentials") return t("publication.credentials");
    if (reason === "provider_limit") return t("publication.providerLimit");
    if (reason === "remote_conflict") return t("publication.conflict");
    if (reason === "provider_pending") return t("dnsCleanup.pending");
    if (reason === "changed") return t("dnsCleanup.changed");
    return t("dnsCleanup.error");
  };

  const doDnsCleanup = async (candidate: DnsCleanupCandidate) => {
    if (!dnsCleanup || cleaningHost) return;
    if (
      !window.confirm(
        t(candidate.superseded ? "dnsCleanup.confirmSuperseded" : "dnsCleanup.confirm", {
          host: candidate.host,
        }),
      )
    )
      return;
    setError(null);
    setNotice(null);
    setCleaningHost(candidate.host);
    try {
      const result = await confirmDnsCleanup({
        host: candidate.host,
        service_id: candidate.service_id,
        client_id: candidate.client_id,
        record_id: candidate.record_id,
        entry_generation: candidate.entry_generation,
        catalog_revision: dnsCleanup.revision,
      });
      if (result.state === "removed") {
        setNotice(t("dnsCleanup.removed", { host: candidate.host }));
      } else if (result.state === "pending") {
        setNotice(t("dnsCleanup.pending"));
      } else {
        setError(cleanupReasonText(result.reason));
      }
      refresh();
    } catch (e) {
      const raw = e instanceof Error ? e.message : "";
      if (raw === "changed" || raw === "stale") setError(t("dnsCleanup.changed"));
      else if (raw === "busy") setError(t("dnsCleanup.busy"));
      else setError(t("dnsCleanup.error"));
    } finally {
      setCleaningHost(null);
      fetchDnsCleanup()
        .then(setDnsCleanup)
        .catch(() => {});
    }
  };

  const doDnsAdoption = async (svc: ServiceView) => {
    if (adoptingId) return;
    setError(null);
    setNotice(null);
    setAdoptingId(svc.id);
    try {
      const preview = await previewDnsAdoption(svc.id);
      if (
        !window.confirm(
          t("dnsAdoption.confirm", {
            host: preview.host,
            record: preview.record_id,
          }),
        )
      ) {
        return;
      }
      const result = await confirmDnsAdoption(svc.id, {
        record_id: preview.record_id,
        catalog_revision: preview.catalog_revision,
      });
      setNotice(t("dnsAdoption.adopted", { record: result.record_id }));
      refresh();
    } catch (e) {
      const raw = e instanceof Error ? e.message : "";
      if (raw === "adoption_unavailable") setError(t("dnsAdoption.unavailable"));
      else if (raw === "already_owned") setError(t("dnsAdoption.alreadyOwned"));
      else if (raw === "changed" || raw === "stale") setError(t("dnsAdoption.changed"));
      else if (raw === "busy") setError(t("dnsAdoption.busy"));
      else if (raw === "provider_credentials") setError(t("publication.credentials"));
      else if (raw === "provider_limit") setError(t("publication.providerLimit"));
      else if (raw === "storage") setError(t("publication.storageError"));
      else setError(t("publication.providerError"));
    } finally {
      setAdoptingId(null);
    }
  };

  const doPreprovision = async (svc: ServiceView, host: string) => {
    if (preprovisioningHost) return;
    if (!window.confirm(t("dnsPreprovision.confirm", { host }))) return;
    setError(null);
    setNotice(null);
    setPreprovisioningHost(host);
    try {
      const view = await preprovisionDns(svc.id, {
        host,
        catalog_revision: revision,
      });
      if (view.state === "ready") {
        setNotice(t("dnsPreprovision.ready", { host }));
      } else {
        setError(t(publicationReasonKey(view.reason ?? "")));
      }
    } catch (e) {
      const raw = e instanceof Error ? e.message : "";
      if (raw === "rate_limited" || raw === "capacity") setError(t("dnsPreprovision.limited"));
      else if (raw === "blocked") setError(t("dnsPreprovision.blocked"));
      else if (raw === "configuration") setError(t("dnsPreprovision.configuration"));
      else if (raw === "changed" || raw === "stale") setError(t("dnsAdoption.changed"));
      else if (raw === "provider_credentials") setError(t("publication.credentials"));
      else if (raw === "provider_limit") setError(t("publication.providerLimit"));
      else setError(t("publication.providerError"));
    } finally {
      setPreprovisioningHost(null);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm text-muted-foreground">
          {t("services.revision", { revision })}
        </span>
        <Button
          className="ml-auto"
          disabled={!canWrite}
          onClick={() => setEditing({ id: null, form: emptyService() })}
        >
          {t("services.add")}
        </Button>
        <Button variant="outline" onClick={() => void doExport()}>
          {t("services.export")}
        </Button>
        <Label
          htmlFor="services-import"
          className="inline-flex h-9 cursor-pointer items-center rounded-md border px-3 text-sm font-medium hover:bg-accent"
        >
          {t("services.import")}
          <Input
            id="services-import"
            type="file"
            accept="application/json,.json"
            className="hidden"
            disabled={!canImport}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void doImport(file);
              e.target.value = "";
            }}
          />
        </Label>
      </div>

      {notice ? (
        <span className="text-sm text-emerald-600 dark:text-emerald-400">{notice}</span>
      ) : null}
      {error ? <span className="text-sm text-destructive">{error}</span> : null}

      {editing ? (
        <ServiceForm
          key={editing.id ?? "new"}
          initial={editing.form}
          editingId={editing.id}
          clients={knownClients}
          publicationOptions={publicationOptions}
          onCancel={() => setEditing(null)}
          onSubmit={async (service) => {
            if (editing.id) await updateService(editing.id, service);
            else await createService(service);
            setEditing(null);
            refresh();
          }}
        />
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("services.listTitle")}</CardTitle>
          <CardDescription>{t("services.listDesc")}</CardDescription>
        </CardHeader>
        <CardContent>
          {services.length === 0 ? (
            <span className="text-sm text-muted-foreground">{t("services.empty")}</span>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("services.colName")}</TableHead>
                  <TableHead>{t("services.colClient")}</TableHead>
                  <TableHead>{t("services.colType")}</TableHead>
                  <TableHead>{t("services.colRoute")}</TableHead>
                  <TableHead>{t("services.colTarget")}</TableHead>
                  <TableHead>{t("services.colPolicy")}</TableHead>
                  <TableHead>{t("services.colStatus")}</TableHead>
                  <TableHead>{t("services.colActions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {services.map((svc) => (
                  <TableRow key={svc.id}>
                    <TableCell>
                      <div className="flex flex-col">
                        <span className="font-medium">{svc.name || svc.id}</span>
                        <span className="font-mono text-xs text-muted-foreground">{svc.id}</span>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-1">
                        <span className="font-mono text-xs">{svc.client_id}</span>
                        <Badge
                          variant={svc.client_online ? "outline" : "secondary"}
                          className={svc.client_online ? STATUS_OK : undefined}
                        >
                          {svc.client_online
                            ? t("services.clientOnline")
                            : t("services.clientOffline")}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell>{svc.tunnel_type}</TableCell>
                    <TableCell>
                      <span className="font-mono text-xs">
                        {svc.domain || (svc.public_port ? `:${svc.public_port}` : "—")}
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className="font-mono text-xs">
                        {svc.local_host}:{svc.local_port}
                      </span>
                    </TableCell>
                    <TableCell>
                      <div className="flex max-w-64 flex-col gap-1 text-xs text-muted-foreground">
                        <span>
                          {svc.allow_cidrs.length
                            ? svc.allow_cidrs.join(", ")
                            : t("services.anySource")}
                        </span>
                        {(svc.tunnel_type === "http" || svc.tunnel_type === "https") &&
                        svc.upstream_scheme === "https" ? (
                          <span>
                            upstream https
                            {svc.upstream_sni ? ` · ${svc.upstream_sni}` : ""}
                          </span>
                        ) : null}
                        {svc.proxy_protocol != null ? (
                          <span>proxy_protocol={String(svc.proxy_protocol)}</span>
                        ) : null}
                        <span>
                          {svc.data_transport}/{svc.traffic_class}
                          {svc.upstream_pool === "on" ? " · upstream_pool=on" : ""}
                        </span>
                        {svc.egress_bps ? (
                          <span>
                            {formatBps(svc.egress_bps)}
                            {svc.egress_limit_bps ? ` / ${formatBps(svc.egress_limit_bps)}` : ""}
                          </span>
                        ) : null}
                        {(svc.active_flows ?? 0) > 0 || (svc.requests_total ?? 0) > 0 ? (
                          <span>
                            {svc.active_flows ?? 0} flows · {svc.requests_total ?? 0} req ·{" "}
                            {formatBytes(svc.response_bytes_total ?? 0)}
                            {" · "}TTFB {Math.round(svc.ttfb_p50_ms ?? 0)}/
                            {Math.round(svc.ttfb_p95_ms ?? 0)} ms
                          </span>
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-1">
                        {statusBadge(svc)}
                        {svc.publication_status && svc.publication_status.state !== "disabled" ? (
                          <>
                            <span className="text-xs">
                              {t(`publication.${svc.publication_status.state}`)}
                              {svc.publication_status.http_status
                                ? ` · HTTP ${svc.publication_status.http_status}`
                                : ""}
                            </span>
                            {svc.publication_status.certificate_not_after ? (
                              <span className="text-xs text-muted-foreground">
                                {t("publication.certificateExpiry", {
                                  date: new Date(
                                    svc.publication_status.certificate_not_after * 1000,
                                  ).toLocaleDateString(),
                                })}
                              </span>
                            ) : null}
                            {svc.publication_status.retry_at ? (
                              <span className="text-xs text-muted-foreground">
                                {t("publication.retryAt", {
                                  date: new Date(
                                    svc.publication_status.retry_at * 1000,
                                  ).toLocaleString(),
                                })}
                              </span>
                            ) : null}
                            {svc.publication_status.reason ? (
                              <span className="text-xs text-muted-foreground">
                                {t(publicationReasonKey(svc.publication_status.reason))}
                              </span>
                            ) : null}
                          </>
                        ) : null}
                        {svc.health_status && svc.health_status.state !== "disabled" ? (
                          <>
                            <span className="text-xs">
                              {t(`health.${svc.health_status.state}`)}
                              {svc.health_status.http_status
                                ? ` · HTTP ${svc.health_status.http_status}`
                                : ""}
                              {svc.health_status.latency_ms != null
                                ? ` · ${svc.health_status.latency_ms} ms`
                                : ""}
                            </span>
                            {svc.health_status.checked_at ? (
                              <time
                                className="text-xs text-muted-foreground"
                                dateTime={new Date(
                                  svc.health_status.checked_at * 1000,
                                ).toISOString()}
                              >
                                {new Date(svc.health_status.checked_at * 1000).toLocaleString()}
                              </time>
                            ) : null}
                          </>
                        ) : null}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1.5">
                        {canCleanup && svc.publication?.mode === "managed"
                          ? preprovisionGrantsFor(svc).map((grant) => (
                              <Button
                                key={grant.host}
                                variant="outline"
                                size="sm"
                                disabled={
                                  preprovisioningHost !== null ||
                                  !svc.client_online ||
                                  svc.status !== "applied"
                                }
                                onClick={() => void doPreprovision(svc, grant.host)}
                              >
                                {t("dnsPreprovision.action", { host: grant.host })}
                              </Button>
                            ))
                          : null}
                        {canCleanup &&
                        svc.publication?.mode === "managed" &&
                        svc.publication_status?.reason === "provider_conflict" &&
                        publicationOptions.managed_records?.some(
                          (grant) =>
                            grant.service_id === svc.id &&
                            grant.client_id === svc.client_id &&
                            grant.zone === svc.publication?.zone &&
                            grant.host === svc.domain?.split("/")[0]?.toLowerCase() &&
                            grant.apply,
                        ) ? (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={adoptingId !== null}
                            onClick={() => void doDnsAdoption(svc)}
                          >
                            {t("dnsAdoption.action")}
                          </Button>
                        ) : null}
                        {svc.health && svc.health_status ? (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={
                              !canWrite || checkingId === svc.id || svc.health_status.checking
                            }
                            onClick={async () => {
                              setCheckingId(svc.id);
                              setError(null);
                              try {
                                await checkServiceHealth(svc.id);
                                refresh();
                              } catch (e) {
                                setError(errorText(e, t("error.unauthorizedShort")));
                              } finally {
                                setCheckingId(null);
                              }
                            }}
                          >
                            {t("health.check")}
                          </Button>
                        ) : null}
                        {svc.publication && svc.publication_status ? (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={
                              !canWrite ||
                              publishingId === svc.id ||
                              svc.publication_status.checking ||
                              (svc.publication_status.retry_at ?? 0) * 1000 > Date.now() ||
                              !publicationOptions.enabled
                            }
                            onClick={async () => {
                              setPublishingId(svc.id);
                              setError(null);
                              try {
                                await retryPublication(svc.id);
                                refresh();
                              } catch (e) {
                                setError(errorText(e, t("error.unauthorizedShort")));
                              } finally {
                                setPublishingId(null);
                              }
                            }}
                          >
                            {t(
                              svc.publication.mode === "managed"
                                ? "publication.reconcile"
                                : "publication.check",
                            )}
                          </Button>
                        ) : null}
                        <Button variant="outline" size="sm" onClick={() => void copyService(svc)}>
                          {t("services.copy")}
                        </Button>
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={!canWrite}
                          onClick={() => setEditing({ id: svc.id, form: { ...svc } })}
                        >
                          {t("services.editAction")}
                        </Button>
                        <Button
                          variant="destructive"
                          size="sm"
                          disabled={!canWrite}
                          onClick={async () => {
                            setError(null);
                            try {
                              await deleteService(svc.id);
                              refresh();
                            } catch (e) {
                              setError(errorText(e, t("error.unauthorizedShort")));
                            }
                          }}
                        >
                          {t("services.delete")}
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      {canCleanup && dnsCleanup && typeof dnsCleanup.revision === "number" ? (
        <Card>
          <CardHeader>
            <CardTitle>
              {t(dnsCleanup.enabled ? "dnsCleanup.title" : "dnsCleanup.retainedTitle")}
            </CardTitle>
            <CardDescription>
              {t(dnsCleanup.enabled ? "dnsCleanup.desc" : "dnsCleanup.disabledDesc")}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            {dnsCleanup.enabled ? (
              <>
                {dnsCleanup.candidates.length === 0 && dnsCleanup.pending.length === 0 ? (
                  <span className="text-sm text-muted-foreground">{t("dnsCleanup.empty")}</span>
                ) : null}
                {dnsCleanup.candidates.length > 0 ? (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("dnsCleanup.host")}</TableHead>
                        <TableHead>{t("dnsCleanup.service")}</TableHead>
                        <TableHead>{t("dnsCleanup.record")}</TableHead>
                        <TableHead />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {dnsCleanup.candidates.map((candidate) => (
                        <TableRow key={candidate.host}>
                          <TableCell className="break-all font-mono text-xs">
                            {candidate.host}
                          </TableCell>
                          <TableCell>
                            <div className="flex flex-col text-xs">
                              <span>{candidate.service_id}</span>
                              <span className="text-muted-foreground">{candidate.client_id}</span>
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{candidate.record_id}</TableCell>
                          <TableCell>
                            <Button
                              variant="destructive"
                              size="sm"
                              disabled={cleaningHost !== null}
                              onClick={() => void doDnsCleanup(candidate)}
                            >
                              {t(
                                candidate.superseded
                                  ? "dnsCleanup.removeSuperseded"
                                  : "dnsCleanup.remove",
                              )}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : null}
                {dnsCleanup.pending.length > 0 ? (
                  <div className="flex flex-col gap-2">
                    <span className="text-sm font-medium">{t("dnsCleanup.pending")}</span>
                    {dnsCleanup.pending.map((pending) => (
                      <div
                        key={pending.host}
                        className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground"
                      >
                        <span className="break-all font-mono text-foreground">{pending.host}</span>
                        <span>{pending.service_id}</span>
                        {pending.superseded ? <span>{t("dnsCleanup.superseded")}</span> : null}
                        {pending.retry_at ? (
                          <span>
                            {t("dnsCleanup.retryAt", {
                              date: new Date(pending.retry_at * 1000).toLocaleString(),
                            })}
                          </span>
                        ) : null}
                      </div>
                    ))}
                  </div>
                ) : null}
              </>
            ) : (
              <>
                <span className="text-sm text-muted-foreground">
                  {t("dnsCleanup.disabledNotice")}
                </span>
                {cleanupInventory.length === 0 ? (
                  <span className="text-sm text-muted-foreground">
                    {t("dnsCleanup.inventoryEmpty")}
                  </span>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("dnsCleanup.host")}</TableHead>
                        <TableHead>{t("dnsCleanup.service")}</TableHead>
                        <TableHead>{t("dnsCleanup.record")}</TableHead>
                        <TableHead>{t("services.colStatus")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {cleanupInventory.map((item) => (
                        <TableRow key={item.host}>
                          <TableCell className="break-all font-mono text-xs">{item.host}</TableCell>
                          <TableCell>
                            <div className="flex flex-col text-xs">
                              <span>{item.service_id}</span>
                              {item.client_id ? (
                                <span className="text-muted-foreground">{item.client_id}</span>
                              ) : null}
                            </div>
                          </TableCell>
                          <TableCell className="font-mono text-xs">{item.record_id}</TableCell>
                          <TableCell className="text-xs">
                            {t(
                              item.state === "active"
                                ? "dnsCleanup.stateActive"
                                : item.state === "deleting"
                                  ? "dnsCleanup.stateDeleting"
                                  : "dnsCleanup.stateDetached",
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

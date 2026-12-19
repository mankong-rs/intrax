import { useMemo, useState } from "react";
import { VersionSkewBadge } from "@/components/version-badge";
import { Empty } from "@/components/Empty";
import { ErrorState } from "@/components/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useI18n, type MessageKey, type MessageVars } from "@/i18n";
import {
  bindRegistryCert,
  createEnrollmentToken,
  createRegistryClient,
  disconnectSession,
  fetchEnrollmentTokens,
  fetchRegistryClients,
  fetchSessions,
  revokeEnrollmentToken,
  revokeRegistryClient,
  rotateRegistryToken,
  type EnrollmentTokenView,
  type RegistryClient,
  type SessionInfo,
  type TunnelAclRule,
} from "@/lib/api";
import { formatBps, formatBytes, formatDuration } from "@/lib/format";
import { usePolling } from "@/lib/hooks";
import { useAppStore } from "@/store/app";
import { useLiveStore } from "@/store/live";

type Translator = (key: MessageKey, vars?: MessageVars) => string;

export function Clients() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const meta = useAppStore((s) => s.meta);
  const liveClients = useLiveStore((s) => s.clients);
  const { data, error, refresh } = usePolling(fetchSessions, 2000, true);
  const [filter, setFilter] = useState("");
  const { t } = useI18n();
  const sessions = data ?? [];
  const liveById = useMemo(() => {
    const m = new Map<string, (typeof liveClients)[number]>();
    for (const c of liveClients) m.set(c.id, c);
    return m;
  }, [liveClients]);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter((s) =>
      `${s.client_id ?? ""} ${s.owner} ${s.client_version ?? ""} ${s.client_platform ?? ""}`
        .toLowerCase()
        .includes(q),
    );
  }, [sessions, filter]);

  const onDisconnect = async (owner: string) => {
    await disconnectSession(owner).catch(() => {});
    refresh();
  };

  if (error && !data) return <ErrorState message={error} />;

  const now = Math.floor(Date.now() / 1000);
  return (
    <Tabs defaultValue="sessions" className="gap-3">
      <TabsList>
        <TabsTrigger value="sessions">{t("clients.tabSessions")}</TabsTrigger>
        <TabsTrigger value="registry">{t("clients.tabRegistry")}</TabsTrigger>
        <TabsTrigger value="enrollment">{t("clients.tabEnrollment")}</TabsTrigger>
      </TabsList>
      <TabsContent value="sessions" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            className="w-64"
            placeholder={t("clients.filterPlaceholder")}
            aria-label={t("clients.filterAria")}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <Badge variant="outline">{t("clients.onlineBadge", { count: sessions.length })}</Badge>
          <Button variant="outline" size="sm" onClick={refresh}>
            {t("common.refresh")}
          </Button>
        </div>
        {sessions.length === 0 ? (
          <Empty title={t("clients.emptySessions")} />
        ) : (
          <Card>
            <CardContent className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("clients.colClient")}</TableHead>
                    <TableHead>{t("clients.colVersion")}</TableHead>
                    <TableHead>{t("clients.colPlatform")}</TableHead>
                    <TableHead>{t("clients.colProtocol")}</TableHead>
                    <TableHead>{t("clients.colTransport")}</TableHead>
                    <TableHead>{t("clients.colConnected")}</TableHead>
                    <TableHead>{t("clients.colTunnels")}</TableHead>
                    <TableHead>{t("clients.colFlows")}</TableHead>
                    <TableHead>{t("clients.colEgressPerSec")}</TableHead>
                    <TableHead>{t("clients.colEgress")}</TableHead>
                    <TableHead>{t("clients.colActions")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {filtered.map((s: SessionInfo) => {
                    const key = s.client_id ?? s.owner;
                    const live = liveById.get(key);
                    return (
                      <TableRow key={s.owner}>
                        <TableCell className="font-medium">
                          {s.client_id ?? (
                            <span className="text-muted-foreground">
                              {t("common.legacyNoClientId")}
                            </span>
                          )}
                          <div className="font-mono text-xs text-muted-foreground">{s.owner}</div>
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-col gap-1">
                            <span className="font-mono text-xs">
                              {s.client_version ?? t("common.unknown")}
                            </span>
                            <VersionSkewBadge
                              localVersion={meta?.version}
                              remoteVersion={s.client_version}
                            />
                          </div>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.client_platform ?? t("common.unknown")}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.protocol_version ?? t("common.unknown")}
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {s.client_transport ?? t("common.unknown")}
                        </TableCell>
                        <TableCell>{formatDuration(now - s.connected_since)}</TableCell>
                        <TableCell className="text-xs">
                          {s.tunnels.length === 0 ? "—" : s.tunnels.join(", ")}
                        </TableCell>
                        <TableCell>{live?.active_flows ?? "—"}</TableCell>
                        <TableCell>{live ? formatBps(live.egress_bps) : "—"}</TableCell>
                        <TableCell>{live ? formatBytes(live.bytes_egress) : "—"}</TableCell>
                        <TableCell>
                          <Button
                            variant="destructive"
                            size="sm"
                            disabled={!canWrite}
                            onClick={() => void onDisconnect(s.owner)}
                          >
                            {t("clients.disconnect")}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {filtered.length === 0 ? <Empty title={t("clients.noMatches")} /> : null}
            </CardContent>
          </Card>
        )}
      </TabsContent>
      <TabsContent value="registry">
        <RegistryPanel canWrite={canWrite} />
      </TabsContent>
      <TabsContent value="enrollment">
        <EnrollmentTokensPanel canWrite={canWrite} />
      </TabsContent>
    </Tabs>
  );
}

function formatAllowRule(rule: TunnelAclRule): string {
  if (rule.tunnel_type === "http" || rule.tunnel_type === "https") {
    return `${rule.tunnel_type}:${rule.domain_suffix ?? ""}`;
  }
  return `${rule.tunnel_type}:${rule.public_ports.length ? rule.public_ports.join(",") : "*"}`;
}

function parseAllowRules(text: string, t: Translator): TunnelAclRule[] {
  const rules: TunnelAclRule[] = [];
  for (const raw of text
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean)) {
    const idx = raw.indexOf(":");
    if (idx <= 0) throw new Error(t("clients.ruleFormat", { raw }));
    const tunnel_type = raw.slice(0, idx).trim().toLowerCase();
    const value = raw.slice(idx + 1).trim();
    if (!["tcp", "udp", "http", "https"].includes(tunnel_type)) {
      throw new Error(t("clients.unknownTunnelType", { type: tunnel_type }));
    }
    if (tunnel_type === "http" || tunnel_type === "https") {
      if (!value) throw new Error(t("clients.domainValueRequired", { raw }));
      rules.push({ tunnel_type, public_ports: [], domain_suffix: value.toLowerCase() });
    } else {
      const public_ports =
        !value || value === "*"
          ? []
          : value.split(",").map((p) => {
              const n = Number(p.trim());
              if (!Number.isInteger(n) || n <= 0 || n > 65535) {
                throw new Error(t("clients.invalidPort", { port: p }));
              }
              return n;
            });
      rules.push({ tunnel_type, public_ports, domain_suffix: null });
    }
  }
  return rules;
}

function RegistryPanel({ canWrite }: { canWrite: boolean }) {
  const { data, error, loading, refresh } = usePolling(fetchRegistryClients, 3000, true);
  const clients: RegistryClient[] = data ?? [];
  const now = Math.floor(Date.now() / 1000);
  const [clientId, setClientId] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [expires, setExpires] = useState("");
  const [allowText, setAllowText] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [oneTime, setOneTime] = useState<{ clientId: string; token: string } | null>(null);
  const [bindingId, setBindingId] = useState<string | null>(null);
  const [bindFp, setBindFp] = useState("");
  const { t } = useI18n();

  const onCreate = async () => {
    setActionError(null);
    setOneTime(null);
    if (!clientId.trim()) {
      setActionError(t("clients.clientIdRequired"));
      return;
    }
    let allow_tunnels: TunnelAclRule[] = [];
    try {
      allow_tunnels = parseAllowRules(allowText, t);
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
      return;
    }
    let expires_at: number | null | undefined = undefined;
    if (expires.trim()) {
      if (/^\d+$/.test(expires.trim())) expires_at = Number(expires.trim());
      else {
        const ms = Date.parse(expires.trim());
        if (Number.isNaN(ms)) {
          setActionError(t("clients.expiresInvalid"));
          return;
        }
        expires_at = Math.floor(ms / 1000);
      }
    }
    setBusy(true);
    try {
      const out = await createRegistryClient({
        client_id: clientId.trim(),
        fingerprint: fingerprint.trim() || undefined,
        expires_at,
        allow_tunnels,
      });
      setOneTime({ clientId: out.client.client_id, token: out.token });
      setClientId("");
      setFingerprint("");
      setExpires("");
      setAllowText("");
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const runAction = async (fn: () => Promise<void>) => {
    setActionError(null);
    setBusy(true);
    try {
      await fn();
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  if (loading && !data) return <Empty title={t("clients.registryLoading")} />;
  if (error && !data) {
    if (error.includes("registry auth not enabled")) {
      return (
        <Empty
          title={t("clients.registryDisabledTitle")}
          hint={t("clients.registryDisabledHint")}
        />
      );
    }
    return <ErrorState message={error} />;
  }

  return (
    <div className="flex flex-col gap-3">
      {oneTime ? (
        <Alert>
          <AlertDescription className="flex flex-col gap-2">
            <span>{t("clients.oneTimeNotice", { id: oneTime.clientId })}</span>
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-muted px-2 py-1 font-mono text-xs break-all">
                {oneTime.token}
              </code>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void navigator.clipboard?.writeText(oneTime.token)}
              >
                {t("common.copy")}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setOneTime(null)}>
                {t("common.close")}
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      ) : null}
      {actionError ? (
        <Alert variant="destructive">
          <AlertDescription>{actionError}</AlertDescription>
        </Alert>
      ) : null}
      {error ? (
        <div className="text-xs text-amber-600 dark:text-amber-400">
          {t("clients.staleError", { error })}
        </div>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">{t("clients.createTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-2">
            <Input
              className="w-48"
              placeholder={t("clients.phClientId")}
              aria-label={t("clients.ariaClientId")}
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-64"
              placeholder={t("clients.phFingerprint")}
              aria-label={t("clients.ariaFingerprint")}
              value={fingerprint}
              onChange={(e) => setFingerprint(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-48"
              placeholder={t("clients.phExpires")}
              aria-label={t("clients.ariaExpires")}
              value={expires}
              onChange={(e) => setExpires(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-64"
              placeholder={t("clients.phAllow")}
              aria-label={t("clients.ariaAllowTunnels")}
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              disabled={!canWrite}
            />
            <Button onClick={() => void onCreate()} disabled={busy || !canWrite}>
              {t("clients.create")}
            </Button>
          </div>
          {!canWrite ? (
            <div className="text-xs text-muted-foreground">{t("common.viewerReadOnly")}</div>
          ) : null}
        </CardContent>
      </Card>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{t("clients.registeredBadge", { count: clients.length })}</Badge>
        <Button variant="outline" size="sm" onClick={refresh}>
          {t("common.refresh")}
        </Button>
      </div>
      {clients.length === 0 ? (
        <Empty title={t("clients.emptyRegistry")} />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>client_id</TableHead>
                  <TableHead>{t("clients.colStatus")}</TableHead>
                  <TableHead>{t("clients.colFingerprint")}</TableHead>
                  <TableHead>{t("clients.colCertExpires")}</TableHead>
                  <TableHead>{t("clients.colExpires")}</TableHead>
                  <TableHead>{t("clients.colAllowTunnels")}</TableHead>
                  <TableHead>{t("clients.colActions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {clients.map((c) => {
                  const revoked = Boolean(c.revoked_at);
                  const certNotAfter = c.cert_not_after ?? null;
                  const certRemaining = certNotAfter != null ? certNotAfter - now : null;
                  return (
                    <TableRow key={c.client_id}>
                      <TableCell className="font-mono">{c.client_id}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {c.online ? <Badge variant="outline">{t("clients.online")}</Badge> : null}
                          {revoked ? (
                            <Badge variant="destructive">{t("clients.revoked")}</Badge>
                          ) : c.enabled ? (
                            <Badge variant="secondary">{t("common.enabled")}</Badge>
                          ) : (
                            <Badge variant="outline">{t("common.disabled")}</Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs" title={c.fingerprint_sha256 ?? ""}>
                        {c.fingerprint_sha256
                          ? `${c.fingerprint_sha256.slice(0, 12)}…`
                          : t("clients.tofu")}
                      </TableCell>
                      <TableCell className="text-xs">
                        {certNotAfter == null ? (
                          "—"
                        ) : (
                          <div className="flex flex-col gap-1">
                            <span className="font-mono">
                              {new Date(certNotAfter * 1000).toLocaleString()}
                            </span>
                            {certRemaining != null && certRemaining <= 0 ? (
                              <Badge variant="destructive" className="w-fit">
                                {t("clients.certExpired")}
                              </Badge>
                            ) : certRemaining != null && certRemaining <= 30 * 86_400 ? (
                              <Badge
                                variant="outline"
                                className="w-fit border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300"
                              >
                                {t("clients.certExpiringSoon")}
                              </Badge>
                            ) : (
                              <Badge
                                variant="outline"
                                className="w-fit border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
                              >
                                {t("clients.certValid")}
                              </Badge>
                            )}
                            {certRemaining != null && certRemaining > 0 ? (
                              <span className="text-[11px] text-muted-foreground">
                                {t("clients.certRemainingDays", {
                                  days: Math.ceil(certRemaining / 86_400),
                                })}
                              </span>
                            ) : null}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {c.expires_at ? new Date(c.expires_at * 1000).toLocaleString() : "—"}
                      </TableCell>
                      <TableCell className="text-xs">
                        {c.allow_tunnels.length === 0
                          ? "*"
                          : c.allow_tunnels.map(formatAllowRule).join("; ")}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy || revoked}
                            onClick={() =>
                              void runAction(async () => {
                                await revokeRegistryClient(c.client_id);
                              })
                            }
                          >
                            {t("clients.revoke")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy}
                            onClick={() =>
                              void runAction(async () => {
                                const out = await rotateRegistryToken(c.client_id);
                                setOneTime({ clientId: out.client_id, token: out.token });
                              })
                            }
                          >
                            {t("clients.rotate")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={!canWrite || busy}
                            onClick={() => {
                              setBindingId(bindingId === c.client_id ? null : c.client_id);
                              setBindFp(c.fingerprint_sha256 ?? "");
                            }}
                          >
                            {t("clients.bind")}
                          </Button>
                        </div>
                        {bindingId === c.client_id ? (
                          <div className="mt-2 flex items-center gap-1">
                            <Input
                              className="h-8 w-56 font-mono text-xs"
                              placeholder={t("clients.bindPlaceholder")}
                              aria-label={t("clients.bindAria")}
                              value={bindFp}
                              onChange={(e) => setBindFp(e.target.value)}
                            />
                            <Button
                              size="sm"
                              disabled={!canWrite || busy || !bindFp.trim()}
                              onClick={() =>
                                void runAction(async () => {
                                  await bindRegistryCert(c.client_id, bindFp.trim());
                                  setBindingId(null);
                                })
                              }
                            >
                              {t("common.save")}
                            </Button>
                          </div>
                        ) : null}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function EnrollmentTokensPanel({ canWrite }: { canWrite: boolean }) {
  const { data, error, loading, refresh } = usePolling(fetchEnrollmentTokens, 3000, true);
  const tokens: EnrollmentTokenView[] = data ?? [];
  const [clientId, setClientId] = useState("");
  const [ttlSecs, setTtlSecs] = useState("");
  const [maxUses, setMaxUses] = useState("");
  const [allowText, setAllowText] = useState("");
  const [clientExpires, setClientExpires] = useState("");
  const [replaceExisting, setReplaceExisting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [oneTime, setOneTime] = useState<{ id: string; token: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const { t } = useI18n();

  const statusLabel = (status: string) => {
    switch (status) {
      case "active":
        return t("clients.enrollmentStatusActive");
      case "consumed":
        return t("clients.enrollmentStatusConsumed");
      case "expired":
        return t("clients.enrollmentStatusExpired");
      case "revoked":
        return t("clients.enrollmentStatusRevoked");
      default:
        return status;
    }
  };

  const onCreate = async () => {
    setActionError(null);
    setOneTime(null);
    setCopied(false);
    if (!clientId.trim()) {
      setActionError(t("clients.clientIdRequired"));
      return;
    }
    let ttl: number | undefined;
    if (ttlSecs.trim()) {
      const n = Number(ttlSecs.trim());
      if (!Number.isInteger(n) || n < 60 || n > 604800) {
        setActionError(t("clients.enrollmentTtlInvalid"));
        return;
      }
      ttl = n;
    }
    let uses: number | undefined;
    if (maxUses.trim()) {
      const n = Number(maxUses.trim());
      if (!Number.isInteger(n) || n < 1 || n > 10) {
        setActionError(t("clients.enrollmentMaxUsesInvalid"));
        return;
      }
      uses = n;
    }
    let allow_tunnels: TunnelAclRule[];
    try {
      allow_tunnels = parseAllowRules(allowText, t);
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
      return;
    }
    let client_expires_at: number | undefined;
    if (clientExpires.trim()) {
      if (/^\d+$/.test(clientExpires.trim())) client_expires_at = Number(clientExpires.trim());
      else {
        const ms = Date.parse(clientExpires.trim());
        if (Number.isNaN(ms)) {
          setActionError(t("clients.expiresInvalid"));
          return;
        }
        client_expires_at = Math.floor(ms / 1000);
      }
    }
    setBusy(true);
    try {
      const out = await createEnrollmentToken({
        client_id: clientId.trim(),
        ttl_secs: ttl,
        max_uses: uses,
        allow_tunnels: allow_tunnels.length > 0 ? allow_tunnels : undefined,
        replace_existing: replaceExisting,
        client_expires_at,
      });
      setOneTime({ id: out.record.client_id, token: out.token });
      setCopied(false);
      setClientId("");
      setTtlSecs("");
      setMaxUses("");
      setAllowText("");
      setClientExpires("");
      setReplaceExisting(false);
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const onRevoke = async (id: string) => {
    setActionError(null);
    setRevokingId(id);
    try {
      await revokeEnrollmentToken(id);
      refresh();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    } finally {
      setRevokingId(null);
    }
  };

  if (loading && !data) return <Empty title={t("clients.enrollmentLoading")} />;
  if (error && !data) {
    if (
      error.includes("enrollment not enabled") ||
      error.includes("404") ||
      error.includes("501")
    ) {
      return (
        <Empty
          title={t("clients.enrollmentUnsupportedTitle")}
          hint={t("clients.enrollmentUnsupportedHint")}
        />
      );
    }
    return <ErrorState message={error} />;
  }

  return (
    <div className="flex flex-col gap-3">
      {oneTime ? (
        <Alert>
          <AlertDescription className="flex flex-col gap-2">
            <span>{t("clients.enrollmentOneTimeNotice", { id: oneTime.id })}</span>
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-muted px-2 py-1 font-mono text-xs break-all">
                {oneTime.token}
              </code>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  const clip = navigator.clipboard;
                  if (!clip) return;
                  void clip
                    .writeText(oneTime.token)
                    .then(() => setCopied(true))
                    .catch(() => {});
                }}
              >
                {copied ? t("clients.enrollmentCopied") : t("common.copy")}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setOneTime(null);
                  setCopied(false);
                }}
              >
                {t("common.close")}
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      ) : null}
      {actionError ? (
        <Alert variant="destructive">
          <AlertDescription>{actionError}</AlertDescription>
        </Alert>
      ) : null}
      {error ? (
        <div className="text-xs text-amber-600 dark:text-amber-400">
          {t("clients.staleError", { error })}
        </div>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">{t("clients.enrollmentCreateTitle")}</CardTitle>
          <CardDescription>{t("clients.enrollmentDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-2">
            <Input
              className="w-48"
              placeholder={t("clients.enrollmentClientId")}
              aria-label={t("clients.ariaClientId")}
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-40"
              placeholder={t("clients.enrollmentTtl")}
              aria-label={t("clients.enrollmentAriaTtl")}
              value={ttlSecs}
              onChange={(e) => setTtlSecs(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-36"
              placeholder={t("clients.enrollmentMaxUses")}
              aria-label={t("clients.enrollmentAriaMaxUses")}
              value={maxUses}
              onChange={(e) => setMaxUses(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-48"
              placeholder={t("clients.enrollmentExpires")}
              aria-label={t("clients.enrollmentAriaClientExpires")}
              value={clientExpires}
              onChange={(e) => setClientExpires(e.target.value)}
              disabled={!canWrite}
            />
            <Input
              className="w-64"
              placeholder={t("clients.enrollmentAllow")}
              aria-label={t("clients.ariaAllowTunnels")}
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              disabled={!canWrite}
            />
            <Button onClick={() => void onCreate()} disabled={busy || !canWrite}>
              {t("clients.enrollmentCreate")}
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <Checkbox
              id="enrollment-replace-existing"
              checked={replaceExisting}
              onCheckedChange={(checked) => setReplaceExisting(checked === true)}
              disabled={!canWrite}
            />
            <Label htmlFor="enrollment-replace-existing" className="text-xs">
              {t("clients.enrollmentReplace")}
            </Label>
          </div>
          {!canWrite ? (
            <div className="text-xs text-muted-foreground">{t("common.viewerReadOnly")}</div>
          ) : null}
        </CardContent>
      </Card>
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">
          {t("clients.enrollmentTokensBadge", { count: tokens.length })}
        </Badge>
        <Button variant="outline" size="sm" onClick={refresh}>
          {t("common.refresh")}
        </Button>
      </div>
      {tokens.length === 0 ? (
        <Empty title={t("clients.enrollmentEmpty")} />
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("clients.enrollmentColId")}</TableHead>
                  <TableHead>{t("clients.enrollmentColClient")}</TableHead>
                  <TableHead>{t("clients.enrollmentColStatus")}</TableHead>
                  <TableHead>{t("clients.enrollmentColExpires")}</TableHead>
                  <TableHead>{t("clients.enrollmentColUses")}</TableHead>
                  <TableHead>{t("clients.enrollmentColAllow")}</TableHead>
                  <TableHead>{t("clients.enrollmentColClientExpires")}</TableHead>
                  <TableHead>{t("clients.enrollmentColReplace")}</TableHead>
                  <TableHead>{t("common.actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tokens.map((tok) => (
                  <TableRow key={tok.id}>
                    <TableCell className="font-mono text-xs">{tok.id}</TableCell>
                    <TableCell className="font-mono text-xs">{tok.client_id}</TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          tok.status === "revoked"
                            ? "destructive"
                            : tok.status === "active"
                              ? "outline"
                              : "secondary"
                        }
                      >
                        {statusLabel(tok.status)}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {new Date(tok.expires_at * 1000).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {tok.used_count} / {tok.max_uses}
                    </TableCell>
                    <TableCell className="text-xs">
                      {tok.allow_tunnels && tok.allow_tunnels.length > 0
                        ? tok.allow_tunnels.map(formatAllowRule).join("; ")
                        : "*"}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {tok.client_expires_at
                        ? new Date(tok.client_expires_at * 1000).toLocaleString()
                        : "—"}
                    </TableCell>
                    <TableCell className="text-xs">
                      {tok.replace_existing ? t("common.yes") : t("common.no")}
                    </TableCell>
                    <TableCell>
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={!canWrite || busy || tok.status !== "active"}
                        onClick={() => void onRevoke(tok.id)}
                      >
                        {revokingId === tok.id
                          ? t("clients.enrollmentRevoking")
                          : t("clients.enrollmentRevoke")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

import { useEffect, useState } from "react";
import { ErrorState } from "@/components/ErrorState";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
  fetchLimits,
  fetchLimitsConfig,
  saveLimitsConfig,
  type LimitSpec,
  type LimitsConfig,
} from "@/lib/api";
import { formatBytes } from "@/lib/format";
import { useAppStore } from "@/store/app";
import { usePolling } from "@/lib/hooks";

const FIELDS: (keyof LimitSpec)[] = ["daily_egress_bytes", "egress_bps", "burst_bytes"];

const CLIENT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

function LimitRow({
  title,
  spec,
  onChange,
  onRemove,
}: {
  title: string;
  spec: LimitSpec;
  onChange: (patch: Partial<LimitSpec>) => void;
  onRemove?: () => void;
}) {
  const { t } = useI18n();
  const labels: Record<keyof LimitSpec, string> = {
    daily_egress_bytes: t("limits.dailyEgressBytes"),
    egress_bps: t("limits.egressBps"),
    burst_bytes: t("limits.burstBytes"),
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <span className="w-56 truncate font-medium">{title}</span>
      {FIELDS.map((f) => (
        <Label key={f} className="gap-1 text-xs font-normal text-muted-foreground">
          {labels[f]}
          <Input
            type="number"
            min={0}
            className="w-32"
            value={spec[f]}
            onChange={(e) => onChange({ [f]: Math.max(0, Number(e.target.value) || 0) })}
          />
        </Label>
      ))}
      {onRemove ? (
        <Button type="button" variant="outline" size="sm" onClick={onRemove}>
          {t("limits.remove")}
        </Button>
      ) : null}
    </div>
  );
}

export function Limits() {
  const canWrite = useAppStore((s) => (s.principal?.role ?? "admin") === "admin");
  const [cfg, setCfg] = useState<LimitsConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [newClientId, setNewClientId] = useState("");
  const { data: statuses } = usePolling(fetchLimits, 5000, Boolean(cfg));
  const { t } = useI18n();

  useEffect(() => {
    fetchLimitsConfig()
      .then(setCfg)
      .catch((e: unknown) => setError(String(e)));
  }, []);

  if (!cfg) {
    if (error) return <ErrorState message={error} />;
    return <div className="text-sm text-muted-foreground">{t("limits.loading")}</div>;
  }

  const save = async () => {
    setError(null);
    setSaved(false);
    try {
      const next = await saveLimitsConfig(cfg);
      setCfg(next);
      setSaved(true);
    } catch (e) {
      setError(
        e instanceof Error && e.message === "unauthorized" ? t("error.unauthorized") : String(e),
      );
    }
  };

  const addClientOverride = () => {
    const id = newClientId.trim();
    if (!CLIENT_ID_RE.test(id)) {
      setError(t("limits.clientIdInvalid"));
      return;
    }
    if (cfg.clients[id]) {
      setError(t("limits.clientExists", { id }));
      return;
    }
    setError(null);
    setCfg({
      ...cfg,
      clients: {
        ...cfg.clients,
        [id]: { daily_egress_bytes: 0, egress_bps: 0, burst_bytes: 0 },
      },
    });
    setNewClientId("");
  };

  return (
    <div className="flex flex-col gap-4">
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {statuses && statuses.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle>{t("limits.realtimeTitle")}</CardTitle>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("limits.colScope")}</TableHead>
                  <TableHead>{t("limits.colQuota")}</TableHead>
                  <TableHead>{t("limits.colUsed")}</TableHead>
                  <TableHead>{t("limits.colReserved")}</TableHead>
                  <TableHead>{t("limits.colRemaining")}</TableHead>
                  <TableHead>{t("limits.colLimited")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {statuses.map(([id, st]) => (
                  <TableRow key={id}>
                    <TableCell className="font-medium">{id}</TableCell>
                    <TableCell>
                      {st.daily_quota ? formatBytes(st.daily_quota) : t("common.unlimited")}
                    </TableCell>
                    <TableCell>{formatBytes(st.used_today)}</TableCell>
                    <TableCell>{formatBytes(st.reserved ?? 0)}</TableCell>
                    <TableCell>{st.daily_quota ? formatBytes(st.remaining) : "—"}</TableCell>
                    <TableCell>
                      {st.limited ? (
                        <Badge variant="destructive">{t("limits.limited")}</Badge>
                      ) : (
                        t("limits.ok")
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t("limits.defaultTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <LimitRow
            title="[limits.default]"
            spec={cfg.default}
            onChange={(patch) => setCfg({ ...cfg, default: { ...cfg.default, ...patch } })}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("limits.tunnelsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {Object.entries(cfg.tunnels).length === 0 ? (
            <div className="text-sm text-muted-foreground">{t("limits.noTunnelsHint")}</div>
          ) : (
            Object.entries(cfg.tunnels).map(([id, spec]) => (
              <LimitRow
                key={id}
                title={id}
                spec={spec}
                onChange={(patch) =>
                  setCfg({
                    ...cfg,
                    tunnels: { ...cfg.tunnels, [id]: { ...spec, ...patch } },
                  })
                }
              />
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("limits.clientTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <LimitRow
            title="[limits.client_default]"
            spec={cfg.client_default}
            onChange={(patch) =>
              setCfg({ ...cfg, client_default: { ...cfg.client_default, ...patch } })
            }
          />
          {Object.entries(cfg.clients).map(([id, spec]) => (
            <LimitRow
              key={id}
              title={id}
              spec={spec}
              onChange={(patch) =>
                setCfg({
                  ...cfg,
                  clients: { ...cfg.clients, [id]: { ...spec, ...patch } },
                })
              }
              onRemove={() => {
                const clients = { ...cfg.clients };
                delete clients[id];
                setCfg({ ...cfg, clients });
              }}
            />
          ))}
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="w-64"
              placeholder={t("limits.clientPlaceholder")}
              value={newClientId}
              onChange={(e) => setNewClientId(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") addClientOverride();
              }}
            />
            <Button
              type="button"
              variant="outline"
              onClick={addClientOverride}
              disabled={!canWrite}
            >
              {t("limits.addClient")}
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="flex items-center gap-3">
        <Button onClick={save} disabled={!canWrite}>
          {t("common.save")}
        </Button>
        {saved ? (
          <Badge
            variant="outline"
            className="border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300"
          >
            {t("limits.saved")}
          </Badge>
        ) : null}
      </div>
    </div>
  );
}

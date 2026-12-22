import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
  createDashboardToken,
  fetchDashboardTokens,
  revokeDashboardToken,
  type DashboardTokenRecord,
} from "@/lib/api";

function list(value: string): string[] {
  return value
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

export function ManagementTokens() {
  const { t } = useI18n();
  const [records, setRecords] = useState<DashboardTokenRecord[] | null>(null);
  const [name, setName] = useState("");
  const [role, setRole] = useState<"viewer" | "operator">("viewer");
  const [services, setServices] = useState("");
  const [clients, setClients] = useState("");
  const [domains, setDomains] = useState("");
  const [ports, setPorts] = useState("");
  const [hours, setHours] = useState(24);
  const [token, setToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let alive = true;
    fetchDashboardTokens()
      .then((v) => {
        if (alive && Array.isArray(v)) setRecords(v);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  if (records === null) return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("tokens.title")}</CardTitle>
        <CardDescription>{t("tokens.description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-name">{t("tokens.name")}</Label>
            <Input id="api-token-name" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-role">{t("tokens.role")}</Label>
            <Select value={role} onValueChange={(v) => setRole(v as "viewer" | "operator")}>
              <SelectTrigger id="api-token-role">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="viewer">viewer</SelectItem>
                <SelectItem value="operator">operator</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-services">{t("tokens.services")}</Label>
            <Input
              id="api-token-services"
              value={services}
              onChange={(e) => setServices(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-hours">{t("tokens.hours")}</Label>
            <Input
              id="api-token-hours"
              type="number"
              min={1}
              max={8760}
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
            />
          </div>
          {role === "operator" ? (
            <>
              <div className="flex flex-col gap-2">
                <Label htmlFor="api-token-clients">{t("tokens.clients")}</Label>
                <Input
                  id="api-token-clients"
                  value={clients}
                  onChange={(e) => setClients(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="api-token-domains">{t("tokens.domains")}</Label>
                <Input
                  id="api-token-domains"
                  value={domains}
                  onChange={(e) => setDomains(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-2">
                <Label htmlFor="api-token-ports">{t("tokens.ports")}</Label>
                <Input
                  id="api-token-ports"
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                />
              </div>
            </>
          ) : null}
        </div>
        <Button
          className="self-start"
          disabled={busy || !name.trim() || !Number.isFinite(hours) || hours <= 0 || hours > 8760}
          onClick={async () => {
            setBusy(true);
            setError(null);
            setToken(null);
            try {
              const result = await createDashboardToken({
                name,
                role,
                scope: {
                  services: list(services),
                  clients: list(clients),
                  domains: list(domains),
                  ports: list(ports).map(Number),
                },
                expires_at: Math.floor(Date.now() / 1000 + hours * 3600),
              });
              setToken(result.token);
              setRecords(await fetchDashboardTokens());
            } catch (e) {
              setError(String(e));
            } finally {
              setBusy(false);
            }
          }}
        >
          {t("tokens.create")}
        </Button>
        {token ? (
          <div className="flex flex-col gap-2">
            <Label htmlFor="api-token-secret">{t("tokens.once")}</Label>
            <Input id="api-token-secret" type="password" readOnly value={token} />
            <Button
              variant="outline"
              className="self-start"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(token);
                } catch {
                  setError(t("tokens.copyFailed"));
                }
              }}
            >
              {t("services.copy")}
            </Button>
            <Button variant="outline" className="self-start" onClick={() => setToken(null)}>
              {t("tokens.dismiss")}
            </Button>
          </div>
        ) : null}
        {error ? (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        ) : null}
        {records.map((record) => (
          <div key={record.id} className="flex flex-wrap items-center gap-3 border-t py-2 text-sm">
            <span>
              {record.name} · {record.role} · {record.scope?.services.join(", ") || "—"} ·{" "}
              {new Date(record.expires_at * 1000).toLocaleString()}
            </span>
            <Button
              variant="outline"
              size="sm"
              disabled={busy || record.revoked}
              onClick={async () => {
                setBusy(true);
                setError(null);
                try {
                  await revokeDashboardToken(record.id);
                  setRecords(await fetchDashboardTokens());
                } catch (e) {
                  setError(String(e));
                } finally {
                  setBusy(false);
                }
              }}
            >
              {record.revoked ? t("tokens.revoked") : t("tokens.revoke")}
            </Button>
          </div>
        ))}
      </CardContent>
    </Card>
  );
}

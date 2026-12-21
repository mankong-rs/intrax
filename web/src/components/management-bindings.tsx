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
import { fetchBindings, updateBindings, type BindingView, type DashboardBinding } from "@/lib/api";

const fields = ["services", "clients", "domains", "ports"] as const;
function split(value: string) {
  return value
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}
function draft(b?: DashboardBinding) {
  return {
    name: b?.name ?? "",
    kind: b?.group != null ? "group" : "subject",
    identity: b?.group ?? b?.subject ?? "",
    access: b?.role === "viewer" && !b.scope ? "global-viewer" : (b?.role ?? "viewer"),
    services: b?.scope?.services.join(", ") ?? "",
    clients: b?.scope?.clients.join(", ") ?? "",
    domains: b?.scope?.domains.join(", ") ?? "",
    ports: b?.scope?.ports.join(", ") ?? "",
  };
}

export function ManagementBindings({ session }: { session: boolean }) {
  const { t } = useI18n();
  const [view, setView] = useState<BindingView | null>(null);
  const [index, setIndex] = useState<number | null>(null);
  const [form, setForm] = useState(draft());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  useEffect(() => {
    let alive = true;
    fetchBindings()
      .then((data) => {
        if (alive && Array.isArray(data?.bindings)) setView(data);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  if (!view) return null;
  const scoped = form.access === "viewer" || form.access === "operator";
  async function save(next: DashboardBinding[]) {
    if (!view || busy || !window.confirm(t("bindings.confirm"))) return;
    setBusy(true);
    setError(false);
    try {
      const updated = await updateBindings(view, next);
      setView(updated);
      setIndex(null);
      if (session) window.location.reload();
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("bindings.title")}</CardTitle>
        <CardDescription>
          {view.issuer} · {view.client_id}
        </CardDescription>
        <CardDescription>{t("bindings.hint")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {view.bindings.map((b, i) => (
          <div key={b.name} className="flex flex-wrap items-center gap-2 border-b pb-2">
            <div className="min-w-0 flex-1 break-all">
              <strong>{b.name}</strong> · {b.role} ·{" "}
              {b.scope ? b.scope.services.join(", ") || t("bindings.none") : t("bindings.global")}
              <div className="text-sm text-muted-foreground">
                {b.group != null ? "group" : "subject"} = {b.group ?? b.subject}
              </div>
            </div>
            <Button
              variant="outline"
              disabled={busy || index !== null}
              onClick={() => {
                setForm(draft(b));
                setIndex(i);
                setError(false);
              }}
            >
              {t("services.editAction")}
            </Button>
            <Button
              variant="destructive"
              disabled={busy || index !== null || view.bindings.length === 1}
              onClick={() => void save(view.bindings.filter((_, j) => i !== j))}
            >
              {t("services.delete")}
            </Button>
          </div>
        ))}
        {index === null ? (
          <Button
            className="self-start"
            disabled={busy || view.bindings.length >= 128}
            onClick={() => {
              setIndex(view.bindings.length);
              setForm(draft());
              setError(false);
            }}
          >
            {t("bindings.add")}
          </Button>
        ) : (
          <form
            className="grid gap-3 sm:grid-cols-2"
            onSubmit={(e) => {
              e.preventDefault();
              const next = view.bindings.slice();
              next[index] = {
                name: form.name.trim(),
                subject: form.kind === "subject" ? form.identity : null,
                group: form.kind === "group" ? form.identity : null,
                role:
                  form.access === "admin"
                    ? "admin"
                    : form.access === "operator"
                      ? "operator"
                      : "viewer",
                scope: scoped
                  ? {
                      services: split(form.services),
                      clients: split(form.clients),
                      domains: split(form.domains),
                      ports: split(form.ports).map(Number),
                    }
                  : null,
              };
              void save(next);
            }}
          >
            <Label className="flex-col items-start">
              {t("tokens.name")}
              <Input
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </Label>
            <div>
              <Label htmlFor="binding-access">{t("tokens.role")}</Label>
              <Select value={form.access} onValueChange={(access) => setForm({ ...form, access })}>
                <SelectTrigger id="binding-access">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["viewer", "operator", "global-viewer", "admin"].map((v) => (
                    <SelectItem key={v} value={v}>
                      {v === "global-viewer" ? "viewer" : v} ·{" "}
                      {v === "admin" || v === "global-viewer"
                        ? t("bindings.global")
                        : t("bindings.scoped")}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div>
              <Label htmlFor="binding-kind">{t("bindings.kind")}</Label>
              <Select
                value={form.kind}
                onValueChange={(kind) => setForm({ ...form, kind, identity: "" })}
              >
                <SelectTrigger id="binding-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="subject">subject</SelectItem>
                  <SelectItem value="group">group</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Label className="flex-col items-start">
              {form.kind}
              <Input
                required
                value={form.identity}
                onChange={(e) => setForm({ ...form, identity: e.target.value })}
              />
            </Label>
            {scoped &&
              fields.map((key) => (
                <Label className="flex-col items-start" key={key}>
                  {t(`tokens.${key}`)}
                  <Input
                    value={form[key]}
                    onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                  />
                </Label>
              ))}
            <div className="flex gap-2 sm:col-span-2">
              <Button type="submit" disabled={busy}>
                {t("common.save")}
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => {
                  setIndex(null);
                  setError(false);
                }}
              >
                {t("common.cancel")}
              </Button>
            </div>
          </form>
        )}
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {t("bindings.error")}
          </p>
        )}
      </CardContent>
    </Card>
  );
}

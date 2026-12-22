import { Suspense, lazy, useEffect, useState, type FormEvent } from "react";
import { CircleAlert } from "lucide-react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useI18n } from "@/i18n";
import { bootstrapApp } from "@/lib/bootstrap";
import { useAppStore } from "@/store/app";

const Audit = lazy(() => import("@/pages/Audit").then((m) => ({ default: m.Audit })));
const Clients = lazy(() => import("@/pages/Clients").then((m) => ({ default: m.Clients })));
const Inspector = lazy(() => import("@/pages/Inspector").then((m) => ({ default: m.Inspector })));
const Shares = lazy(() => import("@/pages/Shares").then((m) => ({ default: m.Shares })));
const ClientLogs = lazy(() =>
  import("@/pages/client/ClientLogs").then((m) => ({ default: m.ClientLogs })),
);
const ClientOverview = lazy(() =>
  import("@/pages/client/ClientOverview").then((m) => ({ default: m.ClientOverview })),
);
const ClientTunnels = lazy(() =>
  import("@/pages/client/ClientTunnels").then((m) => ({ default: m.ClientTunnels })),
);
const Limits = lazy(() => import("@/pages/Limits").then((m) => ({ default: m.Limits })));
const Metrics = lazy(() => import("@/pages/Metrics").then((m) => ({ default: m.Metrics })));
const Overview = lazy(() => import("@/pages/Overview").then((m) => ({ default: m.Overview })));
const Services = lazy(() => import("@/pages/Services").then((m) => ({ default: m.Services })));
const Settings = lazy(() => import("@/pages/Settings").then((m) => ({ default: m.Settings })));
const System = lazy(() => import("@/pages/System").then((m) => ({ default: m.System })));
const Traffic = lazy(() => import("@/pages/Traffic").then((m) => ({ default: m.Traffic })));
const Tunnels = lazy(() => import("@/pages/Tunnels").then((m) => ({ default: m.Tunnels })));

export function App() {
  const role = useAppStore((s) => s.role);
  const scoped = useAppStore((s) => !!s.principal?.scope);
  const [oidcEnabled, setOidcEnabled] = useState(false);
  useEffect(() => {
    let alive = true;
    fetch("/auth/oidc/info")
      .then((r) => (r.ok ? r.json() : null))
      .then((v) => {
        if (alive) setOidcEnabled(v?.enabled === true);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  const { t } = useI18n();
  const [token, setToken] = useState(() => localStorage.getItem("intrax_token") ?? "");
  const [retrying, setRetrying] = useState(false);

  const saveTokenAndRetry = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const next = token.trim();
    if (next) localStorage.setItem("intrax_token", next);
    else localStorage.removeItem("intrax_token");
    setRetrying(true);
    useAppStore.setState({ role: null, meta: null, principal: null });
    await bootstrapApp();
    setRetrying(false);
  };

  if (!role) {
    return <div className="p-6 text-sm text-muted-foreground">{t("app.loading")}</div>;
  }
  if (role === "unknown") {
    return (
      <div className="mx-auto flex min-h-svh w-full max-w-xl flex-col justify-center gap-4 p-6">
        <Alert className="border-amber-500/50 bg-amber-50 text-amber-900 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
          <CircleAlert className="h-4 w-4" />
          <AlertTitle>{t("app.apiUnavailableTitle")}</AlertTitle>
          <AlertDescription className="text-amber-800/90 dark:text-amber-200/90">
            {t("app.apiUnavailableDesc")}
          </AlertDescription>
        </Alert>
        <Card>
          <CardHeader>
            <CardTitle>{t("app.tokenTitle")}</CardTitle>
            <CardDescription>{t("app.tokenDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            {oidcEnabled ? (
              <Button asChild className="mb-4">
                <a href="/auth/oidc/login" onClick={() => localStorage.removeItem("intrax_token")}>
                  {t("auth.oidcLogin")}
                </a>
              </Button>
            ) : null}
            <form className="flex flex-col gap-3" onSubmit={saveTokenAndRetry}>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="bootstrap-token">{t("settings.tokenLabel")}</Label>
                <Input
                  id="bootstrap-token"
                  type="password"
                  autoComplete="off"
                  placeholder="Bearer token"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                />
              </div>
              <Button type="submit" disabled={retrying} className="self-start">
                {retrying ? t("app.retrying") : t("app.saveTokenRetry")}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    );
  }
  return (
    <BrowserRouter>
      <Suspense
        fallback={<div className="p-6 text-sm text-muted-foreground">{t("app.loading")}</div>}
      >
        <Routes>
          <Route element={<Layout />}>
            {role === "server" ? (
              <>
                <Route
                  index
                  element={scoped ? <Navigate to="/services" replace /> : <Overview />}
                />
                <Route path="tunnels" element={<Tunnels />} />
                <Route path="services" element={<Services />} />
                <Route path="clients" element={<Clients />} />
                <Route path="shares" element={<Shares />} />
                <Route path="inspector" element={<Inspector />} />
                <Route path="traffic" element={<Traffic />} />
                <Route path="limits" element={<Limits />} />
                <Route path="audit" element={<Audit />} />
                <Route path="settings" element={<Settings />} />
                <Route path="system" element={<System />} />
                <Route path="observability" element={<Metrics />} />
              </>
            ) : (
              <>
                <Route index element={<ClientOverview />} />
                <Route path="tunnels" element={<ClientTunnels />} />
                <Route path="logs" element={<ClientLogs />} />
                <Route path="settings" element={<Settings />} />
                <Route path="system" element={<System />} />
                <Route path="observability" element={<Metrics />} />
              </>
            )}
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}

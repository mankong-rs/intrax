import { Suspense, lazy } from "react";
import { CircleAlert } from "lucide-react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { useI18n } from "@/i18n";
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
const Overview = lazy(() => import("@/pages/Overview").then((m) => ({ default: m.Overview })));
const Settings = lazy(() => import("@/pages/Settings").then((m) => ({ default: m.Settings })));
const System = lazy(() => import("@/pages/System").then((m) => ({ default: m.System })));
const Traffic = lazy(() => import("@/pages/Traffic").then((m) => ({ default: m.Traffic })));
const Tunnels = lazy(() => import("@/pages/Tunnels").then((m) => ({ default: m.Tunnels })));

export function App() {
  const role = useAppStore((s) => s.role);
  const { t } = useI18n();
  if (!role) {
    return <div className="p-6 text-sm text-muted-foreground">{t("app.loading")}</div>;
  }
  if (role === "unknown") {
    return (
      <div className="p-6">
        <Alert className="border-amber-500/50 bg-amber-50 text-amber-900 dark:border-amber-500/30 dark:bg-amber-950/30 dark:text-amber-200 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
          <CircleAlert className="h-4 w-4" />
          <AlertTitle>{t("app.apiUnavailableTitle")}</AlertTitle>
          <AlertDescription className="text-amber-800/90 dark:text-amber-200/90">
            {t("app.apiUnavailableDesc")}
          </AlertDescription>
        </Alert>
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
                <Route index element={<Overview />} />
                <Route path="tunnels" element={<Tunnels />} />
                <Route path="clients" element={<Clients />} />
                <Route path="shares" element={<Shares />} />
                <Route path="inspector" element={<Inspector />} />
                <Route path="traffic" element={<Traffic />} />
                <Route path="limits" element={<Limits />} />
                <Route path="audit" element={<Audit />} />
                <Route path="settings" element={<Settings />} />
                <Route path="system" element={<System />} />
              </>
            ) : (
              <>
                <Route index element={<ClientOverview />} />
                <Route path="tunnels" element={<ClientTunnels />} />
                <Route path="logs" element={<ClientLogs />} />
                <Route path="settings" element={<Settings />} />
                <Route path="system" element={<System />} />
              </>
            )}
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}

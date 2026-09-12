import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "@/app/Layout";
import { Clients } from "@/pages/Clients";
import { ClientLogs } from "@/pages/client/ClientLogs";
import { ClientOverview } from "@/pages/client/ClientOverview";
import { ClientTunnels } from "@/pages/client/ClientTunnels";
import { Limits } from "@/pages/Limits";
import { Overview } from "@/pages/Overview";
import { Settings } from "@/pages/Settings";
import { Traffic } from "@/pages/Traffic";
import { Tunnels } from "@/pages/Tunnels";
import { useAppStore } from "@/store/app";

export function App() {
  const role = useAppStore((s) => s.role);
  if (!role) {
    return <div className="p-6 text-[var(--muted)]">loading…</div>;
  }
  if (role === "unknown") {
    return (
      <div className="m-6 rounded-xl border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800">
        无法连接面板 API（`/api/v1/meta`），请在 Settings 检查地址与 token。
      </div>
    );
  }
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          {role === "server" ? (
            <>
              <Route index element={<Overview />} />
              <Route path="tunnels" element={<Tunnels />} />
              <Route path="clients" element={<Clients />} />
              <Route path="traffic" element={<Traffic />} />
              <Route path="limits" element={<Limits />} />
              <Route path="settings" element={<Settings />} />
            </>
          ) : (
            <>
              <Route index element={<ClientOverview />} />
              <Route path="tunnels" element={<ClientTunnels />} />
              <Route path="logs" element={<ClientLogs />} />
              <Route path="settings" element={<Settings />} />
            </>
          )}
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

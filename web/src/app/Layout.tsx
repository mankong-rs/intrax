import { Outlet, useLocation } from "react-router-dom";
import { ConnBar } from "@/components/ConnBar";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";

const titles: Record<string, string> = {
  "/": "Overview",
  "/tunnels": "Tunnels",
  "/clients": "Clients",
  "/traffic": "Traffic",
  "/limits": "Limits",
  "/logs": "Logs",
  "/settings": "Settings",
};

export function Layout() {
  const { pathname } = useLocation();
  return (
    <div className="flex h-full">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar title={titles[pathname] ?? "intrax"} />
        <ConnBar />
        <main className="min-h-0 flex-1 overflow-auto p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

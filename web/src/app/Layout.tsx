import type * as React from "react";
import { Outlet, useLocation } from "react-router-dom";
import { AppSidebar } from "@/components/app-sidebar";
import { ConnBar } from "@/components/ConnBar";
import { SiteHeader } from "@/components/site-header";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";

const titles: Record<string, string> = {
  "/": "Overview",
  "/tunnels": "Tunnels",
  "/clients": "Clients",
  "/traffic": "Traffic",
  "/limits": "Limits",
  "/audit": "Audit",
  "/logs": "Logs",
  "/settings": "Settings",
  "/system": "System",
};

export function Layout() {
  const { pathname } = useLocation();
  return (
    <SidebarProvider
      style={
        {
          "--sidebar-width": "calc(var(--spacing) * 72)",
          "--header-height": "calc(var(--spacing) * 12)",
        } as React.CSSProperties
      }
    >
      <AppSidebar variant="inset" />
      <SidebarInset>
        <SiteHeader title={titles[pathname] ?? "intrax"} />
        <ConnBar />
        <div className="@container/main flex min-h-0 flex-1 flex-col gap-4 overflow-auto px-4 py-4 md:py-6 lg:px-6">
          <Outlet />
        </div>
      </SidebarInset>
    </SidebarProvider>
  );
}

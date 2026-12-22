import type * as React from "react";
import { Outlet, useLocation } from "react-router-dom";
import { AppSidebar } from "@/components/app-sidebar";
import { ConnBar } from "@/components/ConnBar";
import { SiteHeader } from "@/components/site-header";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { useI18n, type MessageKey } from "@/i18n";

const titles: Record<string, MessageKey> = {
  "/": "nav.overview",
  "/tunnels": "nav.tunnels",
  "/services": "nav.services",
  "/clients": "nav.clients",
  "/shares": "nav.shares",
  "/inspector": "nav.inspector",
  "/traffic": "nav.traffic",
  "/limits": "nav.limits",
  "/audit": "nav.audit",
  "/logs": "nav.logs",
  "/settings": "nav.settings",
  "/system": "nav.system",
  "/observability": "nav.metrics",
};

export function Layout() {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const titleKey = titles[pathname];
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
        <SiteHeader title={titleKey ? t(titleKey) : "intrax"} />
        <ConnBar />
        <div className="@container/main flex min-h-0 flex-1 flex-col gap-4 overflow-auto px-4 py-4 md:py-6 lg:px-6">
          <Outlet />
        </div>
      </SidebarInset>
    </SidebarProvider>
  );
}

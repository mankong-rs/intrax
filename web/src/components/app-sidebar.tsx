import * as React from "react";
import {
  IconActivity,
  IconChartBar,
  IconDashboard,
  IconFileDescription,
  IconGauge,
  IconInnerShadowTop,
  IconListDetails,
  IconReport,
  IconServer2,
  IconSettings,
  IconShare,
  IconStack2,
  IconUsers,
} from "@tabler/icons-react";

import { NavMain } from "@/components/nav-main";
import { NavSecondary } from "@/components/nav-secondary";
import { NavUser } from "@/components/nav-user";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { useI18n } from "@/i18n";
import { useAppStore } from "@/store/app";

const serverNav = [
  { titleKey: "nav.overview", url: "/", icon: IconDashboard, end: true },
  { titleKey: "nav.tunnels", url: "/tunnels", icon: IconListDetails },
  { titleKey: "nav.services", url: "/services", icon: IconServer2 },
  { titleKey: "nav.clients", url: "/clients", icon: IconUsers },
  { titleKey: "nav.shares", url: "/shares", icon: IconShare },
  { titleKey: "nav.inspector", url: "/inspector", icon: IconActivity },
  { titleKey: "nav.traffic", url: "/traffic", icon: IconChartBar },
  { titleKey: "nav.limits", url: "/limits", icon: IconGauge },
  { titleKey: "nav.audit", url: "/audit", icon: IconFileDescription },
  { titleKey: "nav.system", url: "/system", icon: IconStack2 },
  { titleKey: "nav.settings", url: "/settings", icon: IconSettings },
] as const;

const clientNav = [
  { titleKey: "nav.overview", url: "/", icon: IconDashboard, end: true },
  { titleKey: "nav.tunnels", url: "/tunnels", icon: IconListDetails },
  { titleKey: "nav.logs", url: "/logs", icon: IconFileDescription },
  { titleKey: "nav.system", url: "/system", icon: IconStack2 },
  { titleKey: "nav.settings", url: "/settings", icon: IconSettings },
] as const;

const navSecondary = [
  { titleKey: "nav.metrics", url: "/observability", icon: IconReport },
] as const;

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const role = useAppStore((s) => s.role);
  const scoped = useAppStore((s) => !!s.principal?.scope);
  const { t } = useI18n();
  const items = (
    role === "client"
      ? clientNav
      : scoped
        ? serverNav.filter((item) => item.url === "/services" || item.url === "/settings")
        : serverNav
  ).map(({ titleKey, ...item }) => ({
    ...item,
    title: t(titleKey),
  }));
  const secondaryItems = (scoped ? [] : navSecondary).map(({ titleKey, ...item }) => ({
    ...item,
    title: t(titleKey),
  }));
  const user = {
    name: "intrax",
    email: role === "client" ? t("nav.clientDashboard") : t("nav.serverDashboard"),
    avatar: "",
  };

  return (
    <Sidebar collapsible="offcanvas" {...props}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild className="data-[slot=sidebar-menu-button]:p-1.5!">
              <a href="/">
                <IconInnerShadowTop className="size-5!" />
                <span className="text-base font-semibold">intrax</span>
              </a>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={items} />
        <NavSecondary items={secondaryItems} className="mt-auto" />
      </SidebarContent>
      <SidebarFooter>
        <NavUser user={user} />
      </SidebarFooter>
    </Sidebar>
  );
}

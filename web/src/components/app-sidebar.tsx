import * as React from "react";
import {
  IconChartBar,
  IconDashboard,
  IconFileDescription,
  IconGauge,
  IconInnerShadowTop,
  IconListDetails,
  IconReport,
  IconSettings,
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
import { VersionBadge } from "@/components/version-badge";
import { useAppStore } from "@/store/app";

const serverNav = [
  { title: "Overview", url: "/", icon: IconDashboard, end: true },
  { title: "Tunnels", url: "/tunnels", icon: IconListDetails },
  { title: "Clients", url: "/clients", icon: IconUsers },
  { title: "Traffic", url: "/traffic", icon: IconChartBar },
  { title: "Limits", url: "/limits", icon: IconGauge },
  { title: "Audit", url: "/audit", icon: IconFileDescription },
  { title: "System", url: "/system", icon: IconStack2 },
  { title: "Settings", url: "/settings", icon: IconSettings },
];

const clientNav = [
  { title: "Overview", url: "/", icon: IconDashboard, end: true },
  { title: "Tunnels", url: "/tunnels", icon: IconListDetails },
  { title: "Logs", url: "/logs", icon: IconFileDescription },
  { title: "System", url: "/system", icon: IconStack2 },
  { title: "Settings", url: "/settings", icon: IconSettings },
];

const navSecondary = [{ title: "Metrics", url: "/metrics", icon: IconReport }];

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const role = useAppStore((s) => s.role);
  const meta = useAppStore((s) => s.meta);
  const items = role === "client" ? clientNav : serverNav;
  const user = {
    name: "intrax",
    email: `${role === "client" ? "client" : "server"} · v${meta?.version ?? "unknown"}`,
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
        <div className="px-2 pb-1 pt-1">
          <VersionBadge className="w-full justify-center" />
        </div>
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={items} />
        <NavSecondary items={navSecondary} className="mt-auto" />
      </SidebarContent>
      <SidebarFooter>
        <NavUser user={user} />
      </SidebarFooter>
    </Sidebar>
  );
}

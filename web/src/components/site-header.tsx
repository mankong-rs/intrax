import { IconMoon, IconSun } from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { Badge } from "@/components/ui/badge";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { VersionBadge } from "@/components/version-badge";
import { useAppStore } from "@/store/app";
import { useConnectionStore } from "@/store/connection";
import { useThemeStore } from "@/store/theme";

export function SiteHeader({ title }: { title: string }) {
  const theme = useThemeStore((s) => s.theme);
  const toggleTheme = useThemeStore((s) => s.toggleTheme);
  const role = useAppStore((s) => s.role);
  const principal = useAppStore((s) => s.principal);
  const connected = useConnectionStore((s) => s.connected);
  const dark = theme === "dark";

  return (
    <header className="flex h-(--header-height) shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-(--header-height)">
      <div className="flex w-full items-center gap-1 px-4 lg:gap-2 lg:px-6">
        <SidebarTrigger className="-ml-1" />
        <Separator orientation="vertical" className="mx-2 data-[orientation=vertical]:h-4" />
        <h1 className="text-base font-medium">{title}</h1>
        <div className="ml-auto flex items-center gap-2">
          {role === "server" ? (
            <Badge variant="outline" className="hidden sm:inline-flex">
              <span
                className={`mr-1 inline-block size-2 rounded-full ${
                  connected ? "bg-emerald-500" : "bg-amber-500"
                }`}
              />
              {connected ? "live" : "reconnecting"}
            </Badge>
          ) : null}
          {principal ? (
            <Badge variant="outline" className="hidden sm:inline-flex font-mono">
              {principal.name} · {principal.role}
            </Badge>
          ) : null}
          <VersionBadge className="hidden md:inline-flex" />
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={toggleTheme}
            aria-label={dark ? "切换到亮色主题" : "切换到暗色主题"}
            title={dark ? "切换到亮色主题" : "切换到暗色主题"}
          >
            {dark ? <IconSun /> : <IconMoon />}
          </Button>
          <Button variant="ghost" asChild size="sm" className="hidden sm:flex">
            <a href="/metrics">/metrics</a>
          </Button>
        </div>
      </div>
    </header>
  );
}

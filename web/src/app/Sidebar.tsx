import { Activity, Boxes, Gauge, Network, ScrollText, Server, Settings2 } from "lucide-react";
import { NavLink } from "react-router-dom";
import { cn } from "@/lib/utils";
import { useAppStore } from "@/store/app";

const serverItems = [
  { to: "/", label: "Overview", icon: Activity, end: true },
  { to: "/tunnels", label: "Tunnels", icon: Boxes, end: false },
  { to: "/clients", label: "Clients", icon: Server, end: false },
  { to: "/traffic", label: "Traffic", icon: Network, end: false },
  { to: "/limits", label: "Limits", icon: Gauge, end: false },
  { to: "/settings", label: "Settings", icon: Settings2, end: false },
];

const clientItems = [
  { to: "/", label: "Overview", icon: Activity, end: true },
  { to: "/tunnels", label: "Tunnels", icon: Boxes, end: false },
  { to: "/logs", label: "Logs", icon: ScrollText, end: false },
  { to: "/settings", label: "Settings", icon: Settings2, end: false },
];

export function Sidebar() {
  const role = useAppStore((s) => s.role);
  const items = role === "client" ? clientItems : serverItems;
  return (
    <aside className="w-56 shrink-0 border-r border-[var(--border)] bg-[var(--surface)] px-3 py-4">
      <div className="px-2 pb-4 text-lg font-bold tracking-tight">intrax</div>
      <nav className="flex flex-col gap-1">
        {items.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2 rounded-lg px-3 py-2 text-sm",
                isActive
                  ? "bg-indigo-50 font-medium text-[var(--primary)]"
                  : "text-[var(--muted)] hover:bg-slate-50",
              )
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}

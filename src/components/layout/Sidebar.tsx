import { NavLink } from "react-router-dom";
import {
  BellRing,
  Bug,
  Code2,
  FileText,
  FolderKanban,
  Globe,
  LayoutDashboard,
  Radar,
  Settings as SettingsIcon,
  Shield,
  Wrench,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { useApp } from "@/context/AppContext";
import { SimpleTooltip } from "@/components/ui/tooltip";
import { Separator } from "@/components/ui/separator";

interface NavItem {
  to: string;
  label: string;
  icon: React.ElementType;
  section: "primary" | "workspace" | "analysis" | "system";
  /** Primary entry points render larger with stronger emphasis. */
  primary?: boolean;
}

const NAV: NavItem[] = [
  // Primary: Discovery sources everything; Overview is posture at a glance.
  { to: "/discovery", label: "Discovery", icon: Radar, section: "primary", primary: true },
  { to: "/", label: "Overview", icon: LayoutDashboard, section: "primary" },
  // Workspace structure.
  { to: "/projects", label: "Projects", icon: FolderKanban, section: "workspace" },
  { to: "/assets", label: "Assets", icon: Globe, section: "workspace" },
  // Analysis tools over collected data.
  { to: "/web-security", label: "Web Security", icon: Shield, section: "analysis" },
  { to: "/code-security", label: "Code Security", icon: Code2, section: "analysis" },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, section: "analysis" },
  { to: "/cve-intelligence", label: "CVE Intelligence", icon: Radar, section: "analysis" },
  { to: "/monitoring", label: "Monitoring", icon: BellRing, section: "analysis" },
  { to: "/reports", label: "Reports", icon: FileText, section: "analysis" },
  { to: "/tools", label: "Tool Manager", icon: Wrench, section: "system" },
];

const SECTION_LABELS: Record<NavItem["section"], string> = {
  primary: "Assess",
  workspace: "Workspace",
  analysis: "Analysis",
  system: "System",
};

function NavEntry({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  const app = useApp();
  const Icon = item.icon;
  const badge =
    item.to === "/monitoring" && app.unreadNotifications > 0
      ? app.unreadNotifications
      : null;
  const linkClass = ({ isActive }: { isActive: boolean }) =>
    cn(
      "flex items-center gap-2 rounded-md px-2 transition-colors",
      item.primary ? "h-10 text-sm font-semibold" : "h-8 text-[13px] font-medium",
      collapsed && "justify-center px-0",
      isActive
        ? item.primary
          ? "bg-primary text-primary-foreground shadow-sm"
          : "bg-primary/10 text-primary shadow-[inset_2px_0_0_hsl(var(--primary))]"
        : item.primary
          ? "bg-primary/5 text-foreground hover:bg-primary/10"
          : "text-muted-foreground hover:bg-accent hover:text-foreground",
    );

  const inner = collapsed ? (
    <span className="relative">
      <Icon className="h-4 w-4 shrink-0" aria-hidden />
      {badge !== null ? (
        <span className="absolute -right-2 -top-1.5 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-destructive px-0.5 text-[9px] font-bold text-destructive-foreground">
          {badge > 99 ? "99+" : badge}
        </span>
      ) : null}
    </span>
  ) : (
    <>
      <Icon className="h-4 w-4 shrink-0 opacity-80" aria-hidden />
      <span className="flex-1 truncate">{item.label}</span>
      {badge !== null ? (
        <span className="flex h-5 min-w-5 items-center justify-center rounded-full bg-destructive px-1 text-[10px] font-bold text-destructive-foreground">
          {badge > 99 ? "99+" : badge}
        </span>
      ) : null}
    </>
  );

  if (collapsed) {
    return (
      <SimpleTooltip label={item.label} side="right">
        <NavLink to={item.to} className={linkClass} aria-label={item.label}>
          {inner}
        </NavLink>
      </SimpleTooltip>
    );
  }
  return (
    <NavLink to={item.to} className={linkClass} aria-label={item.label}>
      {inner}
    </NavLink>
  );
}

export function Sidebar() {
  const { sidebarCollapsed } = useApp();
  const collapsed = sidebarCollapsed;
  const sections: NavItem["section"][] = ["primary", "workspace", "analysis", "system"];

  return (
    <aside
      className={cn(
        "flex shrink-0 flex-col border-r bg-sidebar text-sidebar-foreground transition-[width] duration-200",
        collapsed ? "w-14" : "w-56",
      )}
      aria-label="Primary"
    >
      <div
        className={cn(
          "flex h-12 items-center gap-2 border-b px-3",
          collapsed && "justify-center px-0",
        )}
      >
        <img src="/icon.png" alt="" className="h-6 w-6 rounded-[5px]" aria-hidden />
        {!collapsed ? (
          <span className="text-[15px] font-semibold tracking-tight">Theodolite</span>
        ) : null}
      </div>

      <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 py-2" aria-label="Main navigation">
        {sections.map((section) => (
          <div key={section} className="pt-1 first:pt-0">
            {!collapsed ? (
              <p className="px-2 pb-1 pt-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground first:pt-0">
                {SECTION_LABELS[section]}
              </p>
            ) : null}
            {NAV.filter((i) => i.section === section).map((item) => (
              <NavEntry key={item.to} item={item} collapsed={collapsed} />
            ))}
          </div>
        ))}
        <Separator className="mx-1 my-2" />
        <NavEntry
          item={{ to: "/settings", label: "Settings", icon: SettingsIcon, section: "system" }}
          collapsed={collapsed}
        />
      </nav>

      {!collapsed ? (
        <div className="border-t px-3 py-2.5 text-[11px] leading-relaxed text-muted-foreground">
          Local-first · scope enforced in Rust core
        </div>
      ) : null}
    </aside>
  );
}

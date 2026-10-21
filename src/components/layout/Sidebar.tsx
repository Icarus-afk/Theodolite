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
  section: "plan" | "assess" | "track" | "system";
}

const NAV: NavItem[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard, section: "plan" },
  { to: "/projects", label: "Projects", icon: FolderKanban, section: "plan" },
  { to: "/assets", label: "Assets", icon: Globe, section: "assess" },
  { to: "/discovery", label: "Discovery", icon: Radar, section: "assess" },
  { to: "/web-security", label: "Web Security", icon: Shield, section: "assess" },
  { to: "/code-security", label: "Code Security", icon: Code2, section: "assess" },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, section: "track" },
  { to: "/cve-intelligence", label: "CVE Intelligence", icon: Radar, section: "track" },
  { to: "/monitoring", label: "Monitoring", icon: BellRing, section: "track" },
  { to: "/reports", label: "Reports", icon: FileText, section: "track" },
  { to: "/tools", label: "Tool Manager", icon: Wrench, section: "system" },
];

const SECTION_LABELS: Record<NavItem["section"], string> = {
  plan: "Workspace",
  assess: "Scanning",
  track: "Findings",
  system: "System",
};

function NavEntry({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  const Icon = item.icon;
  const linkClass = ({ isActive }: { isActive: boolean }) =>
    cn(
      "flex h-8 items-center gap-2 rounded px-2 text-[13px] font-medium transition-colors",
      collapsed && "justify-center px-0",
      isActive
        ? "bg-primary/10 text-primary shadow-[inset_2px_0_0_hsl(var(--primary))]"
        : "text-muted-foreground hover:bg-accent hover:text-foreground",
    );

  const inner = collapsed ? (
    <Icon className="h-4 w-4 shrink-0" aria-hidden />
  ) : (
    <>
      <Icon className="h-4 w-4 shrink-0 opacity-80" aria-hidden />
      <span className="flex-1 truncate">{item.label}</span>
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
  const sections: NavItem["section"][] = ["plan", "assess", "track", "system"];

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

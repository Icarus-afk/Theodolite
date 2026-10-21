import { useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

import { AppProvider, useApp } from "@/context/AppContext";
import { ToastProvider } from "@/context/ToastContext";
import { Sidebar } from "@/components/layout/Sidebar";
import { Topbar } from "@/components/layout/Topbar";
import { Onboarding } from "@/components/Onboarding";
import { LockScreen } from "@/components/LockScreen";
import { useCommandPaletteShortcut } from "@/components/CommandPalette";
import { LoadingState } from "@/components/patterns/states";
import { ScrollArea } from "@/components/ui/scroll-area";
import { OverviewPage } from "@/pages/OverviewPage";
import { ProjectsPage } from "@/pages/ProjectsPage";
import { ProjectDetailPage } from "@/pages/ProjectDetailPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { AssetsPage } from "@/pages/AssetsPage";
import { DiscoveryPage } from "@/pages/DiscoveryPage";
import { WebSecurityPage } from "@/pages/WebSecurityPage";
import { FindingDetailPage, VulnerabilitiesPage } from "@/pages/VulnerabilitiesPage";
import { MonitoringPage } from "@/pages/MonitoringPage";
import { CodeSecurityPage } from "@/pages/CodeSecurityPage";
import { ReportsPage } from "@/pages/ReportsPage";
import { ToolsPage } from "@/pages/ToolsPage";
import { CvePage } from "@/pages/CvePage";

function Shell() {
  const app = useApp();
  const [paletteOpen, setPaletteOpen] = useState(false);
  useCommandPaletteShortcut(setPaletteOpen);

  if (app.loading) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <LoadingState label="Starting Theodolite…" />
      </div>
    );
  }

  // Browser-only fallback: outside Tauri (e.g. `npm run dev` in a browser)
  // IPC calls fail. Show an honest message instead of a broken shell.
  if (app.profiles.length === 0 && app.error) {
    return (
      <div className="flex min-h-screen items-center justify-center p-4">
        <div className="max-w-md rounded-lg border bg-card p-6 text-center shadow-sm">
          <h1 className="text-lg font-semibold">Theodolite needs the desktop shell</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            The web frontend communicates with the Rust core over Tauri IPC.
            Run the app with <code className="font-mono">npm run tauri dev</code>{" "}
            (or the packaged build) instead of a plain browser.
          </p>
          <p className="mt-3 font-mono text-xs text-destructive">{app.error}</p>
        </div>
      </div>
    );
  }

  if (!app.activeProfile) {
    return <Onboarding />;
  }

  if (app.locked) {
    return <LockScreen />;
  }

  return (
    <div className="flex h-screen overflow-hidden bg-background">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          paletteOpen={paletteOpen}
          onPaletteOpenChange={setPaletteOpen}
        />
        <ScrollArea className="min-h-0 flex-1">
          <Routes>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/workspaces" element={<Navigate to="/projects" replace />} />
            <Route path="/workspaces/:workspaceId" element={<Navigate to="/projects" replace />} />
            <Route path="/projects" element={<ProjectsPage />} />
            <Route path="/projects/:projectId" element={<ProjectDetailPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/discovery" element={<DiscoveryPage />} />
            <Route path="/web-security" element={<WebSecurityPage />} />
            <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="/vulnerabilities/:findingId" element={<FindingDetailPage />} />
            <Route path="/cve-intelligence" element={<CvePage />} />
            <Route path="/monitoring" element={<MonitoringPage />} />
            <Route path="/code-security" element={<CodeSecurityPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/tools" element={<ToolsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </ScrollArea>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <AppProvider>
        <Shell />
      </AppProvider>
    </ToastProvider>
  );
}

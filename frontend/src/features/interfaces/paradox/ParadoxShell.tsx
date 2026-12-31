import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Activity,
  Binary,
  BookOpen,
  FileText,
  Flag,
  FolderKanban,
  Globe,
  KeyRound,
  Keyboard,
  LayoutDashboard,
  LayoutGrid,
  LogOut,
  Microscope,
  Palette,
  RotateCw,
  Search,
  Settings,
  Shield,
  Terminal,
  TerminalSquare,
  Users,
  Wrench,
} from "lucide-react";
import { isPasswordlessLocalMode } from "../../auth/localSessionState";
import { useAppearance } from "../../appearance/AppearanceContext";
import { InterfaceQuickSwitcher } from "../../appearance/InterfaceQuickSwitcher";
import { useInterfaceTelemetry } from "../../appearance/InterfaceTelemetryContext";
import { LiveContentSlot } from "../../appearance/LiveContentHost";
import { useIsDesktop } from "../../appearance/useIsDesktop";
import {
  createDefaultParadoxLayout,
  isInterfaceId,
  type ParadoxWindowGeometry,
  type ParadoxWindowId,
} from "../../appearance/appearanceState";
import {
  getVisibleNavItems,
  renderNavBadgeLabel,
  type EnhancedShellProps,
  type NavSection,
} from "../../appearance/shellNavigation";
import { ParadoxWindowFrame } from "./ParadoxWindowFrame";

function appDockIcon(id: NavSection) {
  switch (id) {
    case "dashboard":
      return <LayoutDashboard className="h-4 w-4" />;
    case "challenges":
      return <Flag className="h-4 w-4" />;
    case "jobs":
      return <TerminalSquare className="h-4 w-4" />;
    case "reports":
      return <FileText className="h-4 w-4" />;
    case "lab-crypto":
      return <KeyRound className="h-4 w-4" />;
    case "lab-forensics":
      return <Microscope className="h-4 w-4" />;
    case "lab-web":
      return <Globe className="h-4 w-4" />;
    case "lab-binary":
      return <Binary className="h-4 w-4" />;
    case "kb":
      return <BookOpen className="h-4 w-4" />;
    case "scopes":
      return <Shield className="h-4 w-4" />;
    case "tools":
      return <Wrench className="h-4 w-4" />;
    case "settings":
      return <Settings className="h-4 w-4" />;
    case "users":
      return <Users className="h-4 w-4" />;
    case "audit":
      return <FolderKanban className="h-4 w-4" />;
  }
}

export function ParadoxShell({
  user,
  health,
  activeSection,
  selectedChallengeId,
  onSelectSection,
  onOpenChallenge,
  onOpenPalette,
  onOpenShortcuts,
  onLogout,
}: EnhancedShellProps) {
  const {
    activePreferences,
    layouts,
    updateLayout,
    resetLayout,
    setStudioOpen,
    setInterfaceId,
  } = useAppearance();
  const layout = layouts.paradox;
  const { challenges, jobs, uiEvents, ensureLoaded, ensureChallengePresent, refreshTelemetry, recordUiEvent } =
    useInterfaceTelemetry();

  const stageRef = useRef<HTMLDivElement | null>(null);
  const isDesktop = useIsDesktop();
  const orderedWindows = (Object.keys(layout.windows) as ParadoxWindowId[])
    .sort((a, b) => layout.windows[b].z - layout.windows[a].z);
  const focusedWindow = orderedWindows.find((id) => layout.windows[id].open && !layout.windows[id].minimized);
  const [jobFilter, setJobFilter] = useState<"ALL" | "running" | "succeeded" | "failed">("ALL");
  const [consoleInput, setConsoleInput] = useState("");
  const [consoleLines, setConsoleLines] = useState<string[]>([
    "PARADOX OS Application Console ready (sanitized app commands only).",
    "Commands: help | go <module> | open <challenge> | ui <obsidian|paradox|ghost> | tile | reset | clear",
  ]);
  const [mobilePanel, setMobilePanel] = useState<"workspace" | "jobs" | "console" | "challenges">(
    "workspace",
  );
  const [launcherFilter, setLauncherFilter] = useState("");
  const [appMenuOpen, setAppMenuOpen] = useState(false);
  const passwordless = isPasswordlessLocalMode(health);
  const compact = activePreferences.density === "compact";

  useEffect(() => {
    ensureLoaded();
  }, [ensureLoaded]);

  useEffect(() => {
    ensureChallengePresent(selectedChallengeId);
    if (selectedChallengeId && activeSection === "challenges") {
      updateLayout("paradox", (p) => (p.desktop === 2 ? p : { ...p, desktop: 2 }));
    }
  }, [activeSection, ensureChallengePresent, selectedChallengeId, updateLayout]);

  const visibleNav = useMemo(() => getVisibleNavItems(user.role), [user.role]);

  const filteredJobs = useMemo(() => {
    if (jobFilter === "ALL") return jobs;
    return jobs.filter((j) =>
      jobFilter === "running"
        ? j.status === "running" || j.status === "queued"
        : j.status === jobFilter,
    );
  }, [jobs, jobFilter]);

  const filteredChallenges = useMemo(() => {
    const q = launcherFilter.trim().toLowerCase();
    if (!q) return challenges;
    return challenges.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [challenges, launcherFilter]);

  const activeChallengeTitle = useMemo(() => {
    if (!selectedChallengeId) return null;
    return challenges.find((c) => c.id === selectedChallengeId)?.title ?? "Active Challenge";
  }, [challenges, selectedChallengeId]);

  const focusWin = (id: ParadoxWindowId) => {
    if (!isDesktop && id === "workspace") setMobilePanel("workspace");
    if (focusedWindow === id) return;
    updateLayout("paradox", (prev) => {
      const windows = { ...prev.windows };
      const order = (Object.keys(windows) as ParadoxWindowId[])
        .filter((key) => key !== id)
        .sort((a, b) => windows[a].z - windows[b].z);
      order.forEach((key, index) => {
        windows[key] = { ...windows[key], z: index + 1 };
      });
      windows[id] = { ...windows[id], open: true, minimized: false, z: order.length + 1 };
      return { ...prev, windows };
    });
  };

  const patchWin = (id: ParadoxWindowId, patch: Partial<ParadoxWindowGeometry>) => {
    updateLayout("paradox", (prev) => ({
      ...prev,
      windows: {
        ...prev.windows,
        [id]: { ...prev.windows[id], ...patch },
      },
    }));
  };

  const tileWorkspaceDefault = () => {
    const fresh = createDefaultParadoxLayout();
    updateLayout("paradox", (prev) => ({ ...fresh, desktop: prev.desktop, dockExpanded: prev.dockExpanded }));
  };

  const handleConsoleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const raw = consoleInput.trim();
    if (!raw) return;
    setConsoleInput("");
    const lower = raw.toLowerCase();
    const echo = `paradox> ${raw}`;

    if (lower === "clear") {
      setConsoleLines([]);
      return;
    }
    if (lower === "help") {
      setConsoleLines((prev) => [
        ...prev.slice(-18),
        echo,
        "go <module> | open <challenge> | ui <obsidian|paradox|ghost> | tile | reset | clear",
      ]);
      return;
    }
    if (lower === "tile") {
      tileWorkspaceDefault();
      setConsoleLines((prev) => [...prev.slice(-18), echo, "Tiled default OS windows."]);
      return;
    }
    if (lower === "reset") {
      resetLayout("paradox");
      setConsoleLines((prev) => [...prev.slice(-18), echo, "Reset PARADOX desktop layout."]);
      return;
    }
    if (lower.startsWith("ui ")) {
      const target = lower.slice(3).trim();
      if (isInterfaceId(target)) {
        setInterfaceId(target);
        recordUiEvent("OK", "PARADOX", `Switched UI -> ${target}`);
      } else {
        setConsoleLines((prev) => [...prev.slice(-18), echo, `Unknown interface '${target}'. Valid: obsidian, paradox, ghost.`]);
      }
      return;
    }
    if (lower.startsWith("go ")) {
      const q = lower.slice(3).trim();
      const hit = visibleNav.find(
        (n) =>
          n.id === q ||
          n.id === `lab-${q}` ||
          n.label.toLowerCase().includes(q) ||
          n.shortLabel.toLowerCase() === q,
      );
      if (hit) {
        onSelectSection(hit.id);
        focusWin("workspace");
        setConsoleLines((prev) => [...prev.slice(-18), echo, `Routed -> ${hit.label}`]);
      } else {
        setConsoleLines((prev) => [...prev.slice(-18), echo, `Module '${q}' not found.`]);
      }
      return;
    }
    if (lower.startsWith("open ")) {
      const q = lower.slice(5).trim();
      const ch = challenges.find((c) => c.title.toLowerCase().includes(q) || c.id === q);
      if (ch) {
        onOpenChallenge(ch.id);
        updateLayout("paradox", (p) => ({ ...p, desktop: 2 }));
        focusWin("workspace");
        setConsoleLines((prev) => [...prev.slice(-18), echo, `Opened challenge -> ${ch.title}`]);
      } else {
        setConsoleLines((prev) => [...prev.slice(-18), echo, `Challenge '${q}' not found.`]);
      }
      return;
    }
    setConsoleLines((prev) => [
      ...prev.slice(-18),
      echo,
      `Unknown command '${raw}'. Type 'help' for non-shell commands.`,
    ]);
  };

  const renderProcessMonitorBody = () => (
    <div className="space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-1.5">
        <div className="flex flex-wrap gap-1">
          {(["ALL", "running", "succeeded", "failed"] as const).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setJobFilter(st)}
              className="rounded-md border px-2 py-0.5 font-mono text-[10px] uppercase transition-colors"
              style={{
                borderColor: jobFilter === st ? "var(--accent-primary)" : "var(--border-subtle)",
                background: jobFilter === st ? "var(--accent-primary-soft)" : "var(--surface-base)",
                color: jobFilter === st ? "var(--accent-primary)" : "var(--ink-secondary)",
              }}
            >
              {st}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => void refreshTelemetry()}
          className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] hover:bg-[var(--surface-hover)]"
          style={{
            borderColor: "var(--border-default)",
            background: "var(--surface-base)",
            color: "var(--accent-secondary)",
          }}
        >
          <RotateCw className="h-3 w-3" />
          <span>Sync</span>
        </button>
      </div>

      <div className="space-y-1">
        {filteredJobs.slice(0, 10).map((job) => (
          <button
            key={job.id}
            type="button"
            onClick={() => {
              if (job.challenge_id) {
                onOpenChallenge(job.challenge_id);
              } else {
                onSelectSection("jobs");
              }
              focusWin("workspace");
            }}
            className="flex w-full items-center justify-between gap-2 rounded-md border px-2.5 py-2 text-left text-[11px] transition-colors hover:border-[var(--accent-primary)] hover:bg-[var(--surface-hover)]"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-base)",
            }}
          >
            <span className="min-w-0 truncate font-mono" style={{ color: "var(--ink-primary)" }}>
              <strong>{job.tool_id}</strong>{" "}
              <span style={{ color: "var(--ink-muted)" }}>{job.file_name ?? job.challenge_title ?? ""}</span>
            </span>
            <span
              className="shrink-0 rounded px-1.5 py-0.5 font-mono text-[9px] uppercase"
              style={{
                background:
                  job.status === "succeeded"
                    ? "var(--status-ok-soft)"
                    : job.status === "failed"
                      ? "var(--status-danger-soft)"
                      : "var(--status-warn-soft)",
                color:
                  job.status === "succeeded"
                    ? "var(--status-ok)"
                    : job.status === "failed"
                      ? "var(--status-danger)"
                      : "var(--status-warn)",
              }}
            >
              {job.status}
            </span>
          </button>
        ))}
        {filteredJobs.length === 0 ? (
          <div
            className="rounded-md border border-dashed p-3 text-center text-[11px]"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            No matching background jobs.
          </div>
        ) : null}
      </div>
    </div>
  );

  const renderForgeConsoleBody = () => (
    <div className="flex h-full flex-col justify-between gap-2 font-mono text-[11px]">
      <div className="space-y-1.5 overflow-y-auto">
        <div className="text-[10px] uppercase tracking-wider" style={{ color: "var(--accent-primary)" }}>
          System Activity ({uiEvents.length})
        </div>
        {uiEvents.slice(0, 6).map((ev) => (
          <div key={ev.id} className="text-[10px] leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
            <span style={{ color: "var(--ink-muted)" }}>{ev.timestamp}</span>{" "}
            <span style={{ color: "var(--accent-secondary)" }}>[{ev.module}]</span> {ev.message}
          </div>
        ))}
        <div className="space-y-1 border-t pt-1.5" style={{ borderColor: "var(--border-subtle)" }}>
          {consoleLines.map((line, i) => (
            <div key={`${i}-${line.slice(0, 12)}`} className="text-[10px]" style={{ color: "var(--accent-secondary)" }}>
              {line}
            </div>
          ))}
        </div>
      </div>

      <form
        onSubmit={handleConsoleSubmit}
        className="flex items-center gap-1.5 border-t pt-2"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <span className="shrink-0 font-bold" style={{ color: "var(--accent-primary)" }}>
          paradox&gt;
        </span>
        <input
          type="text"
          aria-label="PARADOX Forge Console command"
          value={consoleInput}
          onChange={(e) => setConsoleInput(e.target.value)}
          placeholder="help | go crypto | open ... | tile"
          className="ui-input min-w-0 flex-1 py-1 text-[11px]"
        />
        <button
          type="submit"
          className="ui-btn ui-btn-primary px-2.5 py-1 text-[10px]"
        >
          RUN
        </button>
      </form>
    </div>
  );

  const renderLauncherBody = () => (
    <div className="space-y-2.5 text-xs">
      <div className="flex items-center gap-2">
        <input
          type="text"
          aria-label="Filter challenges in PARADOX launcher"
          value={launcherFilter}
          onChange={(e) => setLauncherFilter(e.target.value)}
          placeholder="Filter challenges..."
          className="ui-input min-w-0 flex-1 py-1 text-xs"
        />
        <button
          type="button"
          onClick={() => void refreshTelemetry()}
          className="ui-btn ui-btn-secondary px-2.5 py-1 text-[11px]"
        >
          Refresh
        </button>
      </div>
      <div className="space-y-1.5">
        {filteredChallenges.map((ch) => (
          <button
            key={ch.id}
            type="button"
            onClick={() => {
              onOpenChallenge(ch.id);
              updateLayout("paradox", (p) => ({ ...p, desktop: 2 }));
              focusWin("workspace");
            }}
            className="flex w-full items-center justify-between gap-2 rounded-md border px-3 py-2 text-left transition-colors hover:border-[var(--accent-primary)] hover:bg-[var(--surface-hover)]"
            style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
          >
            <div className="min-w-0">
              <div className="truncate font-semibold" style={{ color: "var(--ink-primary)" }}>
                {ch.title}
              </div>
              <div className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                {ch.category} · {ch.difficulty} · {ch.status}
              </div>
            </div>
            <span
              className="shrink-0 rounded px-2 py-0.5 font-mono text-[10px] font-medium"
              style={{ background: "var(--accent-primary-soft)", color: "var(--accent-primary)" }}
            >
              Open →
            </span>
          </button>
        ))}
      </div>
    </div>
  );

  const winTitle =
    activeSection === "challenges" && activeChallengeTitle
      ? `Workspace — ${activeChallengeTitle}`
      : activeSection === "dashboard"
        ? "Forge Manager"
        : renderNavBadgeLabel(activeSection);

  const wsGeom = layout.windows.workspace;
  const pmGeom = layout.windows["process-monitor"];
  const fcGeom = layout.windows["forge-console"];
  const clGeom = layout.windows["challenge-launcher"];

  return (
    <div
      data-testid="shell-paradox"
      className="paradox-desktop-canvas flex h-dvh w-full flex-col overflow-hidden"
      style={{ color: "var(--ink-primary)" }}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:border focus:px-3 focus:py-1.5 focus:text-xs"
        style={{
          borderColor: "var(--accent-primary)",
          background: "var(--surface-elevated)",
          color: "var(--accent-primary)",
        }}
      >
        Skip to main content
      </a>

      {/* Top OS Menu Bar */}
      <header
        className="relative z-10 flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-1 text-xs"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="flex h-5 w-5 items-center justify-center rounded border font-mono text-[9px] font-bold"
              style={{
                borderColor: "var(--accent-primary)",
                background: "var(--accent-primary-soft)",
                color: "var(--accent-primary)",
              }}
            >
              PX
            </span>
            <span className="font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
              PARADOX OS
            </span>
          </div>

          <div
            className="hidden sm:inline-flex rounded-md border p-0.5 text-[10px] font-mono"
            style={{ borderColor: "var(--border-subtle)", background: "var(--surface-canvas)" }}
          >
            <button
              type="button"
              onClick={() => {
                updateLayout("paradox", (p) => ({ ...p, desktop: 1 }));
                onSelectSection("dashboard");
                focusWin("workspace");
              }}
              className="rounded px-2 py-0.5 transition-colors"
              style={{
                background: layout.desktop === 1 ? "var(--accent-primary-soft)" : "transparent",
                color: layout.desktop === 1 ? "var(--accent-primary)" : "var(--ink-secondary)",
                fontWeight: layout.desktop === 1 ? 600 : 400,
              }}
            >
              Desktop 1
            </button>
            <button
              type="button"
              onClick={() => {
                updateLayout("paradox", (p) => ({ ...p, desktop: 2 }));
                onSelectSection("challenges");
                focusWin("workspace");
              }}
              className="rounded px-2 py-0.5 transition-colors"
              style={{
                background: layout.desktop === 2 ? "var(--accent-primary-soft)" : "transparent",
                color: layout.desktop === 2 ? "var(--accent-primary)" : "var(--ink-secondary)",
                fontWeight: layout.desktop === 2 ? 600 : 400,
              }}
            >
              Desktop 2
            </button>
          </div>

          <div className="hidden items-center gap-1 lg:inline-flex">
            <button
              type="button"
              onClick={tileWorkspaceDefault}
              className="rounded-md border px-2 py-0.5 text-[11px] hover:bg-[var(--surface-hover)]"
              style={{
                borderColor: "var(--border-subtle)",
                background: "var(--surface-subtle)",
                color: "var(--ink-secondary)",
              }}
            >
              Tile
            </button>
            <button
              type="button"
              onClick={() => focusWin("challenge-launcher")}
              className="rounded-md border px-2 py-0.5 text-[11px] hover:bg-[var(--surface-hover)]"
              style={{
                borderColor: "var(--border-subtle)",
                background: "var(--surface-subtle)",
                color: "var(--accent-secondary)",
              }}
            >
              Launcher
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={onOpenPalette}
            aria-label="Search or jump to command Ctrl+K"
            className="inline-flex items-center gap-1.5 rounded-md border p-1.5 text-[11px] hover:border-[var(--border-strong)] sm:px-2.5 sm:py-1"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--ink-muted)",
            }}
          >
            <Search className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
            <span className="hidden sm:inline">Search or jump to command</span>{" "}
            <kbd className="hidden font-mono text-[9px] sm:inline">Ctrl+K</kbd>
          </button>

          <button
            type="button"
            onClick={onOpenShortcuts}
            aria-label="Keyboard shortcuts"
            className="rounded-md border p-1.5 hover:bg-[var(--surface-hover)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            <Keyboard className="h-3.5 w-3.5" />
          </button>

          <InterfaceQuickSwitcher compact />

          <span
            className="hidden rounded-md border px-2 py-0.5 font-mono text-[10px] md:inline-block"
            style={{
              borderColor: passwordless ? "var(--status-warn-border)" : "var(--status-ok-border)",
              background: passwordless ? "var(--status-warn-soft)" : "var(--status-ok-soft)",
              color: passwordless ? "var(--status-warn)" : "var(--status-ok)",
            }}
          >
            {passwordless ? "LOCAL · NO AUTH" : "AUTH + CSRF"}
          </span>

          <button
            type="button"
            onClick={onLogout}
            title={passwordless ? "Reset local session" : "Sign out"}
            aria-label={passwordless ? "Reset local session" : "Sign out"}
            className="rounded-md border p-1.5 hover:bg-[var(--status-danger-soft)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            {passwordless ? <RotateCw className="h-3.5 w-3.5" /> : <LogOut className="h-3.5 w-3.5" />}
          </button>
        </div>
      </header>

      {/* Main Desktop Area */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        {/* Clean Tactile Left OS Icon Rail */}
        {isDesktop && layout.dockExpanded ? (
          <nav
            aria-label="PARADOX App Dock"
            className="flex w-12 shrink-0 flex-col items-center gap-1 overflow-y-auto border-r py-1.5"
            style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
          >
            {visibleNav.map((item) => {
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  title={item.label}
                  aria-current={active ? "page" : undefined}
                  onClick={() => {
                    onSelectSection(item.id);
                    focusWin("workspace");
                  }}
                  className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-md border transition-colors"
                  style={{
                    borderColor: active ? "var(--accent-primary)" : "var(--border-subtle)",
                    background: active ? "var(--accent-primary-soft)" : "var(--surface-subtle)",
                    color: active ? "var(--accent-primary)" : "var(--ink-secondary)",
                  }}
                >
                  {appDockIcon(item.id)}
                  <span className="sr-only">{item.label}</span>
                </button>
              );
            })}
          </nav>
        ) : null}

        {/* Full-Label App Launcher Popover */}
        {isDesktop && appMenuOpen ? (
          <div
            role="dialog"
            aria-label="PARADOX Applications Menu"
            className="absolute bottom-2 left-3 z-40 w-80 rounded-xl border p-3"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-elevated)",
              boxShadow: "var(--shadow-window)",
            }}
          >
            <div className="mb-2 flex items-center justify-between border-b pb-2" style={{ borderColor: "var(--border-subtle)" }}>
              <span className="font-mono text-[10px] uppercase tracking-wider" style={{ color: "var(--accent-primary)" }}>
                PARADOX Applications
              </span>
              <button
                type="button"
                onClick={() => setAppMenuOpen(false)}
                className="text-[11px]"
                style={{ color: "var(--ink-muted)" }}
              >
                Close
              </button>
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {visibleNav.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectSection(item.id);
                    focusWin("workspace");
                    setAppMenuOpen(false);
                  }}
                  className="flex items-center gap-2 rounded-md border px-2.5 py-2 text-left text-xs transition-colors hover:border-[var(--accent-primary)] hover:bg-[var(--surface-hover)]"
                  style={{
                    borderColor: activeSection === item.id ? "var(--accent-primary)" : "var(--border-subtle)",
                    background: "var(--surface-base)",
                    color: "var(--ink-primary)",
                  }}
                >
                  <span style={{ color: "var(--accent-primary)" }}>{appDockIcon(item.id)}</span>
                  <span className="truncate">{item.label}</span>
                </button>
              ))}
            </div>
          </div>
        ) : null}

        {isDesktop ? (
          <div ref={stageRef} className="relative isolate min-w-0 flex-1 overflow-hidden">
            <div
              inert={wsGeom.minimized}
              aria-hidden={wsGeom.minimized}
              className={wsGeom.minimized ? "pointer-events-none invisible" : ""}
            >
              <ParadoxWindowFrame
                id="workspace"
                title={winTitle}
                subtitle={`Desktop ${layout.desktop}`}
                geometry={wsGeom}
                focused={focusedWindow === "workspace"}
                stageRef={stageRef}
                closable={false}
                onFocus={() => focusWin("workspace")}
                onChangeGeometry={(patch) => patchWin("workspace", patch)}
                onMinimize={() => patchWin("workspace", { minimized: true })}
                onToggleMaximize={() =>
                  patchWin("workspace", { maximized: !wsGeom.maximized, minimized: false })
                }
              >
                <main id="main-content" tabIndex={-1} className="focus:outline-none">
                  <LiveContentSlot className={compact ? "space-y-3" : "space-y-4"} />
                </main>
              </ParadoxWindowFrame>
            </div>

            {pmGeom.open && !pmGeom.minimized ? (
              <ParadoxWindowFrame
                id="process-monitor"
                title="Process Monitor"
                subtitle="bwrap + seccomp"
                geometry={pmGeom}
                focused={focusedWindow === "process-monitor"}
                stageRef={stageRef}
                onFocus={() => focusWin("process-monitor")}
                onChangeGeometry={(patch) => patchWin("process-monitor", patch)}
                onMinimize={() => patchWin("process-monitor", { minimized: true })}
                onToggleMaximize={() =>
                  patchWin("process-monitor", { maximized: !pmGeom.maximized })
                }
                onClose={() => patchWin("process-monitor", { open: false })}
              >
                {renderProcessMonitorBody()}
              </ParadoxWindowFrame>
            ) : null}

            {fcGeom.open && !fcGeom.minimized ? (
              <ParadoxWindowFrame
                id="forge-console"
                title="Forge Console"
                subtitle="Non-shell"
                geometry={fcGeom}
                focused={focusedWindow === "forge-console"}
                stageRef={stageRef}
                onFocus={() => focusWin("forge-console")}
                onChangeGeometry={(patch) => patchWin("forge-console", patch)}
                onMinimize={() => patchWin("forge-console", { minimized: true })}
                onToggleMaximize={() =>
                  patchWin("forge-console", { maximized: !fcGeom.maximized })
                }
                onClose={() => patchWin("forge-console", { open: false })}
              >
                {renderForgeConsoleBody()}
              </ParadoxWindowFrame>
            ) : null}

            {clGeom.open && !clGeom.minimized ? (
              <ParadoxWindowFrame
                id="challenge-launcher"
                title="Challenge Explorer"
                geometry={clGeom}
                focused={focusedWindow === "challenge-launcher"}
                stageRef={stageRef}
                onFocus={() => focusWin("challenge-launcher")}
                onChangeGeometry={(patch) => patchWin("challenge-launcher", patch)}
                onMinimize={() => patchWin("challenge-launcher", { minimized: true })}
                onToggleMaximize={() =>
                  patchWin("challenge-launcher", { maximized: !clGeom.maximized })
                }
                onClose={() => patchWin("challenge-launcher", { open: false })}
              >
                {renderLauncherBody()}
              </ParadoxWindowFrame>
            ) : null}
          </div>
        ) : (
          <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
            <div
              className="flex items-center justify-between gap-2 border-b px-2.5 py-1.5 font-mono text-[10px]"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
            >
              <div className="no-scrollbar flex items-center gap-1 overflow-x-auto">
                {(
                  [
                    { id: "workspace", label: "Active App" },
                    { id: "challenges", label: "Challenges" },
                    { id: "jobs", label: "Processes" },
                    { id: "console", label: "Console" },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    aria-pressed={mobilePanel === tab.id}
                    onClick={() => setMobilePanel(tab.id)}
                    className="shrink-0 rounded-md border px-2 py-1"
                    style={{
                      borderColor: mobilePanel === tab.id ? "var(--accent-primary)" : "var(--border-subtle)",
                      background: mobilePanel === tab.id ? "var(--accent-primary-soft)" : "var(--surface-subtle)",
                      color: mobilePanel === tab.id ? "var(--accent-primary)" : "var(--ink-secondary)",
                    }}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
              <select
                aria-label="PARADOX App Selector"
                value={activeSection}
                onChange={(e) => {
                  onSelectSection(e.target.value as NavSection);
                  setMobilePanel("workspace");
                }}
                className="max-w-28 shrink-0 rounded border px-1.5 py-1 text-[10px]"
                style={{
                  borderColor: "var(--border-default)",
                  background: "var(--surface-canvas)",
                  color: "var(--ink-primary)",
                }}
              >
                {visibleNav.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.shortLabel}
                  </option>
                ))}
              </select>
            </div>

            <main id="main-content" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto p-3">
              <div className={mobilePanel === "workspace" ? "" : "hidden"}>
                <LiveContentSlot />
              </div>
              {mobilePanel === "challenges" ? renderLauncherBody() : null}
              {mobilePanel === "jobs" ? renderProcessMonitorBody() : null}
              {mobilePanel === "console" ? renderForgeConsoleBody() : null}
            </main>
          </div>
        )}
      </div>

      {/* Bottom OS Taskbar */}
      <footer
        className="hidden h-10 shrink-0 items-center justify-between gap-2 border-t px-3 text-[11px] lg:flex"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
      >
        <div className="flex items-center gap-1.5 overflow-x-auto">
          <button
            type="button"
            onClick={() => setAppMenuOpen((v) => !v)}
            aria-expanded={appMenuOpen}
            className="inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[10px] font-semibold"
            style={{
              borderColor: appMenuOpen ? "var(--accent-primary)" : "var(--border-default)",
              background: appMenuOpen ? "var(--accent-primary-soft)" : "var(--surface-elevated)",
              color: "var(--accent-primary)",
            }}
          >
            <LayoutGrid className="h-3.5 w-3.5" />
            <span>Applications</span>
          </button>

          {(
            [
              { id: "workspace" as const, label: winTitle },
              { id: "process-monitor" as const, label: "Process Monitor" },
              { id: "forge-console" as const, label: "Forge Console" },
              { id: "challenge-launcher" as const, label: "Explorer" },
            ] as const
          ).map((w) => {
            const g = layout.windows[w.id];
            const isActive = g.open && !g.minimized && focusedWindow === w.id;
            return (
              <button
                key={w.id}
                type="button"
                onClick={() => focusWin(w.id)}
                className="max-w-52 truncate rounded-md border px-2.5 py-1 text-[11px] transition-colors"
                style={{
                  borderColor: isActive ? "var(--accent-primary)" : "var(--border-subtle)",
                  background: isActive ? "var(--accent-primary-soft)" : g.open ? "var(--surface-subtle)" : "transparent",
                  color: isActive ? "var(--accent-primary)" : g.open ? "var(--ink-primary)" : "var(--ink-muted)",
                }}
              >
                {g.minimized ? `Minimized · ${w.label}` : w.label}
              </button>
            );
          })}
        </div>

        <div className="flex shrink-0 items-center gap-2 font-mono text-[10px]">
          <span
            className="inline-flex items-center gap-1.5 rounded-md border px-2 py-1"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
              color: "var(--accent-secondary)",
            }}
          >
            <Activity className="h-3 w-3" />
            {jobs.length} JOBS
          </span>
          <button
            type="button"
            onClick={() => focusWin("forge-console")}
            className="inline-flex items-center gap-1 rounded-md border px-2 py-1 hover:bg-[var(--surface-hover)]"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            <Terminal className="h-3 w-3" />
            <span>Console</span>
          </button>
          <button
            type="button"
            onClick={() => setStudioOpen(true)}
            className="inline-flex items-center gap-1 rounded-md border px-2 py-1 hover:border-[var(--accent-primary)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--accent-primary)",
            }}
          >
            <Palette className="h-3 w-3" />
            <span>Studio</span>
          </button>
        </div>
      </footer>
    </div>
  );
}

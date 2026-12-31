import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Binary,
  BookOpen,
  ChevronRight,
  ChevronUp,
  FileText,
  Flag,
  FolderKanban,
  Globe,
  KeyRound,
  Keyboard,
  LayoutDashboard,
  LogOut,
  Maximize2,
  Menu,
  Microscope,
  Minimize2,
  PanelBottom,
  PanelLeftClose,
  PanelLeftOpen,
  RotateCw,
  Search,
  Settings,
  Shield,
  TerminalSquare,
  Users,
  Wrench,
  X,
} from "lucide-react";
import { isPasswordlessLocalMode } from "../../auth/localSessionState";
import { useAppearance } from "../../appearance/AppearanceContext";
import { InterfaceQuickSwitcher } from "../../appearance/InterfaceQuickSwitcher";
import { useInterfaceTelemetry } from "../../appearance/InterfaceTelemetryContext";
import { useIsDesktop } from "../../appearance/useIsDesktop";
import { describeToolCounts } from "../../jobs/toolsRegistryState";
import { LiveContentSlot } from "../../appearance/LiveContentHost";
import {
  getVisibleNavItems,
  renderNavBadgeLabel,
  type EnhancedShellProps,
  type NavSection,
} from "../../appearance/shellNavigation";

function navIcon(id: NavSection) {
  switch (id) {
    case "dashboard":
      return <LayoutDashboard className="h-3.5 w-3.5 shrink-0" />;
    case "challenges":
      return <Flag className="h-3.5 w-3.5 shrink-0" />;
    case "jobs":
      return <TerminalSquare className="h-3.5 w-3.5 shrink-0" />;
    case "reports":
      return <FileText className="h-3.5 w-3.5 shrink-0" />;
    case "lab-crypto":
      return <KeyRound className="h-3.5 w-3.5 shrink-0" />;
    case "lab-forensics":
      return <Microscope className="h-3.5 w-3.5 shrink-0" />;
    case "lab-web":
      return <Globe className="h-3.5 w-3.5 shrink-0" />;
    case "lab-binary":
      return <Binary className="h-3.5 w-3.5 shrink-0" />;
    case "kb":
      return <BookOpen className="h-3.5 w-3.5 shrink-0" />;
    case "scopes":
      return <Shield className="h-3.5 w-3.5 shrink-0" />;
    case "tools":
      return <Wrench className="h-3.5 w-3.5 shrink-0" />;
    case "settings":
      return <Settings className="h-3.5 w-3.5 shrink-0" />;
    case "users":
      return <Users className="h-3.5 w-3.5 shrink-0" />;
    case "audit":
      return <FolderKanban className="h-3.5 w-3.5 shrink-0" />;
  }
}

export function ObsidianShell({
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
  const { layouts, updateLayout, activePreferences } = useAppearance();
  const layout = layouts.obsidian;
  const { summary, challenges, jobs, tools, loading, uiEvents, ensureLoaded, ensureChallengePresent, refreshTelemetry, recordUiEvent } =
    useInterfaceTelemetry();

  const isDesktop = useIsDesktop();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  useEffect(() => {
    if (isDesktop) setMobileMenuOpen(false);
  }, [isDesktop]);
  const [challengeFilter, setChallengeFilter] = useState("");
  const dragRef = useRef<{ startX: number; startWidth: number } | null>(null);
  const mobileDrawerRef = useRef<HTMLElement | null>(null);
  const mobileTriggerRef = useRef<HTMLButtonElement | null>(null);
  const passwordless = isPasswordlessLocalMode(health);
  const compact = activePreferences.density === "compact";

  useEffect(() => {
    ensureLoaded();
  }, [ensureLoaded]);

  useEffect(() => {
    ensureChallengePresent(selectedChallengeId);
  }, [ensureChallengePresent, selectedChallengeId]);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const trigger = mobileTriggerRef.current;
    const controls = () =>
      Array.from(mobileDrawerRef.current?.querySelectorAll<HTMLElement>("button:not([disabled]), input:not([disabled])") ?? []);
    controls()[0]?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setMobileMenuOpen(false);
      } else if (e.key === "Tab") {
        const list = controls();
        if (!list.length) return;
        const first = list[0]!;
        const last = list[list.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      if (trigger?.isConnected && trigger.getClientRects().length) trigger.focus({ preventScroll: true });
    };
  }, [mobileMenuOpen]);

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      if (!dragRef.current) return;
      const next = Math.max(180, Math.min(360, dragRef.current.startWidth + (e.clientX - dragRef.current.startX)));
      updateLayout("obsidian", (prev) => ({ ...prev, explorerWidth: Math.round(next) }));
    };
    const onUp = () => {
      dragRef.current = null;
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
  }, [updateLayout]);

  const visibleNav = useMemo(() => getVisibleNavItems(user.role), [user.role]);
  const groups = useMemo(() => {
    const order: Array<"Operations" | "Labs" | "Platform" | "Admin"> = [
      "Operations",
      "Labs",
      "Platform",
      "Admin",
    ];
    return order
      .map((g) => ({ heading: g, items: visibleNav.filter((it) => it.group === g) }))
      .filter((g) => g.items.length > 0);
  }, [visibleNav]);

  const filteredChallenges = useMemo(() => {
    const q = challengeFilter.trim().toLowerCase();
    if (!q) return challenges.slice(0, 12);
    return challenges
      .filter(
        (c) =>
          c.title.toLowerCase().includes(q) ||
          c.category.toLowerCase().includes(q) ||
          c.tags.some((t) => t.toLowerCase().includes(q)),
      )
      .slice(0, 12);
  }, [challenges, challengeFilter]);

  const activeChallengeTitle = useMemo(() => {
    if (!selectedChallengeId) return null;
    return challenges.find((c) => c.id === selectedChallengeId)?.title ?? "Active Challenge";
  }, [challenges, selectedChallengeId]);

  const runningJobs = useMemo(
    () => jobs.filter((j) => j.status === "running" || j.status === "queued").length,
    [jobs],
  );
  const toolCounts = summary ? describeToolCounts(summary) : null;
  const toolsOk = toolCounts?.runnable ?? tools.filter((t) => t.available).length;
  const toolsTotal = toolCounts?.total ?? tools.length;

  const explorerBody = (
    <div
      className="flex h-full flex-col"
      style={{ background: "var(--surface-base)", color: "var(--ink-primary)" }}
    >
      {/* Brand Row */}
      <div
        className="flex h-12 shrink-0 items-center justify-between border-b px-3"
        style={{ borderColor: "var(--border-subtle)" }}
      >
        <div className="flex min-w-0 items-center gap-2.5">
          <div
            className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md border font-mono text-[10px] font-semibold"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-elevated)",
              color: "var(--accent-primary)",
            }}
          >
            CF
          </div>
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold tracking-tight">CTFForge</div>
            <div className="truncate font-mono text-[9px] uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
              OBSIDIAN 2.0
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            if (!isDesktop) {
              setMobileMenuOpen(false);
              return;
            }
            updateLayout("obsidian", (prev) => ({ ...prev, explorerOpen: false }));
          }}
          aria-label={isDesktop ? "Collapse explorer" : "Close explorer"}
          className="rounded p-1 transition-colors hover:bg-[var(--surface-hover)]"
          style={{ color: "var(--ink-muted)" }}
        >
          <PanelLeftClose className="hidden h-3.5 w-3.5 lg:block" />
          <X className="h-3.5 w-3.5 lg:hidden" />
        </button>
      </div>

      {/* Grouped IDE Navigation */}
      <nav aria-label="Primary IDE Navigation" className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
        {groups.map((grp) => (
          <div key={grp.heading}>
            <div
              className="mb-1 px-2 font-mono text-[10px] font-medium uppercase tracking-[0.11em]"
              style={{ color: "var(--ink-muted)" }}
            >
              {grp.heading}
            </div>
            <div className="space-y-0.5">
              {grp.items.map((item) => {
                const active = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => {
                      setMobileMenuOpen(false);
                      onSelectSection(item.id);
                      recordUiEvent("INFO", "OBSIDIAN", `Navigated to ${item.label}`);
                    }}
                    className="group relative flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left text-[12.5px] transition-colors"
                    style={{
                      background: active ? "var(--surface-elevated)" : "transparent",
                      color: active ? "var(--ink-primary)" : "var(--ink-secondary)",
                      fontWeight: active ? 600 : 400,
                    }}
                  >
                    {active ? (
                      <span
                        aria-hidden="true"
                        className="absolute inset-y-1.5 left-0 w-0.5 rounded-r"
                        style={{ background: "var(--accent-secondary)" }}
                      />
                    ) : null}
                    <span className="flex min-w-0 items-center gap-2.5 truncate">
                      <span style={{ color: active ? "var(--accent-secondary)" : "var(--ink-muted)" }}>
                        {navIcon(item.id)}
                      </span>
                      <span className="truncate">{item.label}</span>
                    </span>
                    {active ? (
                      <ChevronRight className="h-3 w-3 shrink-0 opacity-65" />
                    ) : null}
                  </button>
                );
              })}
            </div>
          </div>
        ))}

        {/* Active Challenge Tree */}
        <div className="border-t pt-3" style={{ borderColor: "var(--border-subtle)" }}>
          <div className="mb-1.5 flex items-center justify-between px-2">
            <span className="font-mono text-[10px] font-medium uppercase tracking-[0.11em]" style={{ color: "var(--ink-muted)" }}>
              Workspaces ({challenges.length})
            </span>
            <button
              type="button"
              onClick={() => void refreshTelemetry()}
              aria-label="Refresh explorer telemetry"
              className="rounded p-0.5 transition-colors hover:bg-[var(--surface-hover)]"
              style={{ color: "var(--ink-muted)" }}
            >
              <RotateCw className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
          <input
            type="text"
            aria-label="Filter explorer challenges"
            value={challengeFilter}
            onChange={(e) => setChallengeFilter(e.target.value)}
            placeholder="Filter tree..."
            className="ui-input mb-1.5 py-1 text-[11px] font-mono"
          />
          <div className="space-y-0.5">
            {filteredChallenges.map((ch) => {
              const selected = selectedChallengeId === ch.id && activeSection === "challenges";
              return (
                <button
                  key={ch.id}
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onOpenChallenge(ch.id);
                    recordUiEvent("INFO", "OBSIDIAN", `Opened challenge ${ch.title}`);
                  }}
                  className="flex w-full items-center justify-between gap-1.5 rounded-md px-2 py-1 text-left text-[11.5px] transition-colors hover:bg-[var(--surface-hover)]"
                  style={{
                    background: selected ? "var(--surface-active)" : "transparent",
                    color: selected ? "var(--ink-primary)" : "var(--ink-secondary)",
                  }}
                >
                  <span className="truncate">{ch.title}</span>
                  <span className="shrink-0 font-mono text-[9px] uppercase" style={{ color: "var(--ink-muted)" }}>
                    {ch.category.slice(0, 4)}
                  </span>
                </button>
              );
            })}
            {filteredChallenges.length === 0 ? (
              <div className="px-2 py-1 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                {loading ? "Syncing challenges..." : "No matching challenges."}
              </div>
            ) : null}
          </div>
        </div>
      </nav>

      {/* Bottom Security Rail */}
      <div
        className="border-t px-3 py-2 font-mono text-[10px]"
        style={{
          borderColor: "var(--border-subtle)",
          background: "var(--surface-canvas)",
          color: "var(--ink-muted)",
        }}
      >
        <div className="flex items-center justify-between gap-2">
          <span>{health?.run_mode ?? "dev-local"}</span>
          <span style={{ color: passwordless ? "var(--status-warn)" : "var(--status-ok)" }}>
            {passwordless ? "LOCAL · NO AUTH" : "CSRF + AUTH"}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <div
      data-testid="shell-obsidian"
      className="flex h-dvh w-full flex-col overflow-hidden"
      style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:border focus:px-3 focus:py-1.5 focus:text-xs"
        style={{
          borderColor: "var(--accent-secondary)",
          background: "var(--surface-elevated)",
          color: "var(--ink-primary)",
        }}
      >
        Skip to main content
      </a>

      {/* Slim Top Engineering Header */}
      <header
        inert={mobileMenuOpen}
        className="flex h-12 shrink-0 items-center justify-between gap-2 border-b px-3 sm:px-4"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
      >
        <div className="flex min-w-0 items-center gap-2">
          <button
            ref={mobileTriggerRef}
            type="button"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open OBSIDIAN explorer"
            className="rounded-md border p-1.5 lg:hidden"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            <Menu className="h-4 w-4" />
          </button>

          {!layout.maximized && !layout.explorerOpen ? (
            <button
              type="button"
              onClick={() => updateLayout("obsidian", (prev) => ({ ...prev, explorerOpen: true }))}
              aria-label="Expand explorer"
              className="hidden items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] lg:inline-flex hover:bg-[var(--surface-hover)]"
              style={{
                borderColor: "var(--border-default)",
                background: "var(--surface-subtle)",
                color: "var(--ink-secondary)",
              }}
            >
              <PanelLeftOpen className="h-3.5 w-3.5" />
              <span>Explorer</span>
            </button>
          ) : null}

          <div className="flex min-w-0 items-center gap-1.5 text-xs">
            <span className="font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
              OBSIDIAN
            </span>
            <span style={{ color: "var(--ink-muted)" }}>/</span>
            <span className="truncate" style={{ color: "var(--ink-secondary)" }}>
              {renderNavBadgeLabel(activeSection)}
            </span>
            {activeChallengeTitle ? (
              <>
                <span className="hidden sm:inline" style={{ color: "var(--ink-muted)" }}>
                  /
                </span>
                <span
                  className="hidden max-w-44 truncate font-mono text-[11px] sm:inline"
                  style={{ color: "var(--accent-secondary)" }}
                >
                  {activeChallengeTitle}
                </span>
              </>
            ) : null}
          </div>
        </div>

        {/* Central / Mobile Command Search Trigger */}
        <button
          type="button"
          onClick={onOpenPalette}
          aria-label="Search or jump to command Ctrl+K"
          className="inline-flex items-center justify-between gap-2 rounded-md border p-1.5 text-xs transition-colors hover:border-[var(--border-strong)] md:w-64 md:px-2.5 md:py-1 lg:w-72"
          style={{
            borderColor: "var(--border-default)",
            background: "var(--surface-canvas)",
            color: "var(--ink-muted)",
          }}
        >
          <span className="flex min-w-0 items-center gap-2 truncate">
            <Search className="h-3.5 w-3.5 shrink-0" />
            <span className="hidden truncate md:inline">Search or jump to command</span>
          </span>{" "}
          <kbd
            className="hidden shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] md:inline"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            Ctrl+K
          </kbd>
        </button>

        {/* Right Utility Cluster */}
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() =>
              updateLayout("obsidian", (prev) => ({ ...prev, maximized: !prev.maximized }))
            }
            aria-label={layout.maximized ? "Restore IDE panels" : "Maximize workspace pane"}
            title={layout.maximized ? "Restore IDE panels" : "Maximize workspace pane"}
            className="hidden items-center gap-1 rounded-md border px-2 py-1 text-[11px] sm:inline-flex hover:bg-[var(--surface-hover)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-subtle)",
              color: "var(--ink-secondary)",
            }}
          >
            {layout.maximized ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
            <span className="hidden xl:inline">{layout.maximized ? "Restore" : "Maximize"}</span>
          </button>

          <button
            type="button"
            onClick={onOpenShortcuts}
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts (?)"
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

          <div
            className="hidden items-center gap-1.5 border-l pl-2 font-mono text-[10px] xl:flex"
            style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
          >
            <span className="max-w-24 truncate" style={{ color: "var(--ink-primary)" }}>
              {user.username}
            </span>
            <span className="uppercase">({user.role})</span>
          </div>

          <button
            type="button"
            onClick={onLogout}
            title={passwordless ? "Reset local session" : "Sign out"}
            aria-label={passwordless ? "Reset local session" : "Sign out"}
            className="rounded-md border p-1.5 transition-colors hover:bg-[var(--status-danger-soft)]"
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

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen ? (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="OBSIDIAN Mobile Navigation"
        >
          <div className="fixed inset-0 bg-black/75" onClick={() => setMobileMenuOpen(false)} />
          <aside
            ref={mobileDrawerRef}
            className="relative z-10 h-full w-64 max-w-[85vw] border-r"
            style={{ borderColor: "var(--border-default)" }}
          >
            {explorerBody}
          </aside>
        </div>
      ) : null}

      {/* Main Split IDE Body */}
      <div inert={mobileMenuOpen} className="flex min-h-0 flex-1 overflow-hidden">
        {isDesktop && !layout.maximized && layout.explorerOpen ? (
          <>
            <aside
              aria-label="OBSIDIAN Explorer"
              className="hidden shrink-0 flex-col border-r lg:flex"
              style={{ width: layout.explorerWidth, borderColor: "var(--border-subtle)" }}
            >
              {explorerBody}
            </aside>
            <div
              role="separator"
              aria-orientation="vertical"
              aria-label="Resize explorer width"
              aria-valuenow={layout.explorerWidth}
              aria-valuemin={180}
              aria-valuemax={360}
              tabIndex={0}
              onPointerDown={(e) => {
                e.preventDefault();
                e.currentTarget.setPointerCapture(e.pointerId);
                dragRef.current = { startX: e.clientX, startWidth: layout.explorerWidth };
              }}
              onLostPointerCapture={() => {
                dragRef.current = null;
              }}
              onKeyDown={(e) => {
                if (e.key === "ArrowLeft" || e.key === "ArrowRight") e.preventDefault();
                if (e.key === "ArrowLeft") {
                  updateLayout("obsidian", (p) => ({
                    ...p,
                    explorerWidth: Math.max(180, p.explorerWidth - 16),
                  }));
                } else if (e.key === "ArrowRight") {
                  updateLayout("obsidian", (p) => ({
                    ...p,
                    explorerWidth: Math.min(360, p.explorerWidth + 16),
                  }));
                }
              }}
              className="hidden w-1 shrink-0 cursor-col-resize touch-none items-center justify-center transition-colors hover:bg-[var(--accent-secondary)] lg:flex"
              style={{ background: "transparent" }}
            />
          </>
        ) : null}

        {/* Center Viewport */}
        <main
          id="main-content"
          tabIndex={-1}
          className={`min-w-0 flex-1 overflow-y-auto focus:outline-none ${
            compact ? "p-3 sm:p-4" : "p-4 sm:p-6 lg:px-8 lg:py-6"
          }`}
          style={{ background: "var(--surface-canvas)" }}
        >
          <div className="mx-auto max-w-[92rem]">
            <LiveContentSlot />
          </div>
        </main>
      </div>

      {/* Collapsible IDE Output & Event Dock */}
      {!layout.maximized ? (
        <footer
          inert={mobileMenuOpen}
          className="shrink-0 border-t text-[11px]"
          style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
        >
          {layout.dockOpen ? (
            <div
              className="max-h-44 overflow-y-auto border-b p-3"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-canvas)" }}
            >
              <div
                className="mb-2 flex items-center justify-between font-mono text-[10px]"
                style={{ color: "var(--ink-muted)" }}
              >
                <span>
                  WORKSPACE DOCK · JOBS ({jobs.length}) · EVENTS ({uiEvents.length})
                </span>
                <button
                  type="button"
                  onClick={() => void refreshTelemetry()}
                  className="hover:underline"
                  style={{ color: "var(--accent-secondary)" }}
                >
                  Sync
                </button>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  {jobs.length === 0 ? (
                    <p style={{ color: "var(--ink-muted)" }}>No recent jobs.</p>
                  ) : null}
                  {jobs.slice(0, 4).map((job) => (
                    <button
                      key={job.id}
                      type="button"
                      onClick={() => onSelectSection("jobs")}
                      className="flex w-full items-center justify-between rounded border px-2.5 py-1.5 text-left font-mono text-[10px] hover:bg-[var(--surface-hover)]"
                      style={{
                        borderColor: "var(--border-subtle)",
                        background: "var(--surface-subtle)",
                      }}
                    >
                      <span className="truncate" style={{ color: "var(--ink-primary)" }}>
                        {job.tool_id} · {job.file_name ?? job.challenge_title ?? "artifact"}
                      </span>
                      <span
                        style={{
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
                </div>
                <ul
                  aria-label="Recent workspace events"
                  className="space-y-1 border-l pl-3 font-mono text-[11px]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  {uiEvents.length === 0 ? (
                    <li style={{ color: "var(--ink-muted)" }}>No recent events.</li>
                  ) : null}
                  {uiEvents.slice(0, 8).map((event) => (
                    <li key={event.id} className="break-words">
                      <span style={{ color: "var(--ink-muted)" }}>
                        {event.timestamp} · {event.module}{" "}
                      </span>
                      <span>{event.message}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          ) : null}

          <div
            className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 font-mono text-[10px]"
            style={{ color: "var(--ink-muted)" }}
          >
            <div className="flex items-center gap-3">
              <button
                type="button"
                aria-expanded={layout.dockOpen}
                onClick={() => updateLayout("obsidian", (p) => ({ ...p, dockOpen: !p.dockOpen }))}
                className="inline-flex items-center gap-1.5 hover:opacity-85"
                style={{ color: "var(--ink-primary)" }}
              >
                <PanelBottom className="h-3 w-3" />
                <span>Output Dock</span>
                <ChevronUp className={`h-3 w-3 transition-transform ${layout.dockOpen ? "rotate-180" : ""}`} />
              </button>
              <span className="inline-flex items-center gap-1">
                <Activity className="h-3 w-3" style={{ color: "var(--accent-secondary)" }} />
                {runningJobs} active / {jobs.length} jobs
              </span>
              {toolsTotal > 0 ? (
                <span className="hidden sm:inline">
                  Tools: {toolsOk}/{toolsTotal} can run
                </span>
              ) : null}
            </div>
            <div className="flex items-center gap-3">
              <span>Backend: {health?.job_backend ?? "inline"}</span>
              <span style={{ color: passwordless ? "var(--status-warn)" : "var(--status-ok)" }}>
                {passwordless ? "LOCAL · NO AUTH" : "CSRF + AUTH"}
              </span>
            </div>
          </div>
        </footer>
      ) : null}
    </div>
  );
}

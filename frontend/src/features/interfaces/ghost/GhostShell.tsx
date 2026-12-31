import { useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  LogOut,
  Maximize2,
  Menu,
  Minimize2,
  RotateCw,
  Terminal,
  X,
} from "lucide-react";
import { isEditableTarget } from "../../../components/commandPaletteState";
import { isPasswordlessLocalMode } from "../../auth/localSessionState";
import { useAppearance } from "../../appearance/AppearanceContext";
import { InterfaceQuickSwitcher } from "../../appearance/InterfaceQuickSwitcher";
import { useInterfaceTelemetry } from "../../appearance/InterfaceTelemetryContext";
import { useIsDesktop } from "../../appearance/useIsDesktop";
import { LiveContentSlot } from "../../appearance/LiveContentHost";
import { isInterfaceId } from "../../appearance/appearanceState";
import {
  getVisibleNavItems,
  type EnhancedShellProps,
} from "../../appearance/shellNavigation";
import { GhostCommandBar } from "./GhostCommandBar";

export function GhostShell({
  user,
  health,
  activeSection,
  onSelectSection,
  onOpenChallenge,
  onOpenPalette,
  onOpenShortcuts,
  onLogout,
}: EnhancedShellProps) {
  const {
    activePreferences,
    effectiveReducedMotion,
    commitPreferences,
    setInterfaceId,
    setStudioOpen,
    layouts,
    updateLayout,
  } = useAppearance();
  const layout = layouts.ghost;
  const { challenges, uiEvents, ensureLoaded, refreshTelemetry, recordUiEvent } =
    useInterfaceTelemetry();

  const isDesktop = useIsDesktop();
  const [mobileRailOpen, setMobileRailOpen] = useState(false);
  useEffect(() => {
    if (isDesktop) setMobileRailOpen(false);
  }, [isDesktop]);
  const [cmdFeedback, setCmdFeedback] = useState<string | null>(null);
  const cmdInputRef = useRef<HTMLInputElement | null>(null);
  const mobileDrawerRef = useRef<HTMLElement | null>(null);
  const mobileTriggerRef = useRef<HTMLButtonElement | null>(null);
  const navBtnRefs = useRef<Array<HTMLButtonElement | null>>([]);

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

  const passwordless = isPasswordlessLocalMode(health);
  const compact = activePreferences.density === "compact";

  useEffect(() => {
    ensureLoaded();
  }, [ensureLoaded]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (
        e.key === "/" &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        !mobileRailOpen &&
        !document.querySelector('[role="dialog"][aria-modal="true"]') &&
        !isEditableTarget(
          (e.target as HTMLElement | null)?.tagName,
          Boolean((e.target as HTMLElement | null)?.isContentEditable),
        )
      ) {
        e.preventDefault();
        if (!layout.commandBarVisible) {
          updateLayout("ghost", (p) => ({ ...p, commandBarVisible: true }));
        }
        window.setTimeout(() => cmdInputRef.current?.focus(), 0);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [layout.commandBarVisible, mobileRailOpen, updateLayout]);

  useEffect(() => {
    if (!mobileRailOpen) return;
    const trigger = mobileTriggerRef.current;
    const controls = () =>
      Array.from(mobileDrawerRef.current?.querySelectorAll<HTMLElement>("button:not([disabled])") ?? []);
    controls()[0]?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setMobileRailOpen(false);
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
  }, [mobileRailOpen]);

  const executeCommand = (raw: string) => {
    const trimmed = raw.trim();
    const lower = trimmed.toLowerCase();
    if (lower === "help") {
      const msg =
        "Commands: go <dashboard|challenges|jobs|reports|crypto|forensics|web|binary|kb|tools|settings>, open <challenge>, ui <obsidian|paradox|ghost>, appearance, crt, max, refresh, clear";
      setCmdFeedback(msg);
      recordUiEvent("INFO", "CMD", "Displayed non-shell command help");
      return;
    }
    if (lower === "clear") {
      setCmdFeedback(null);
      return;
    }
    if (lower === "appearance" || lower === "studio") {
      setStudioOpen(true);
      setCmdFeedback("Opened Appearance Studio.");
      return;
    }
    if (lower === "crt") {
      commitPreferences({ ...activePreferences, ghostCrt: !activePreferences.ghostCrt });
      setCmdFeedback(`CRT scanlines ${!activePreferences.ghostCrt ? "ENABLED" : "DISABLED"}.`);
      return;
    }
    if (lower === "max" || lower === "maximize") {
      updateLayout("ghost", (p) => ({ ...p, maximized: !p.maximized }));
      setCmdFeedback("Toggled maximized terminal viewport.");
      return;
    }
    if (lower === "refresh") {
      void refreshTelemetry();
      setCmdFeedback("Refreshing shared telemetry...");
      return;
    }
    if (lower.startsWith("ui ")) {
      const target = lower.slice(3).trim();
      if (isInterfaceId(target)) {
        setInterfaceId(target);
        recordUiEvent("OK", "UI", `Switched interface -> ${target.toUpperCase()}`);
      } else {
        setCmdFeedback(`Unknown interface '${target}'. Valid: obsidian, paradox, ghost.`);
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
        setCmdFeedback(`Routed -> [${hit.num}] ${hit.label}`);
        recordUiEvent("OK", "ROUTE", `Switched module to ${hit.label}`);
      } else {
        setCmdFeedback(`Unknown module '${q}'. Try: go crypto, go challenges, go jobs.`);
      }
      return;
    }
    if (lower.startsWith("open ")) {
      const q = lower.slice(5).trim();
      const ch = challenges.find((c) => c.title.toLowerCase().includes(q) || c.id === q);
      if (ch) {
        onOpenChallenge(ch.id);
        setCmdFeedback(`Opened workspace -> ${ch.title}`);
        recordUiEvent("OK", "WORKSPACE", `Loaded challenge ${ch.title}`);
      } else {
        setCmdFeedback(`Challenge matching '${q}' not found.`);
      }
      return;
    }
    setCmdFeedback(`Unrecognized command '${trimmed}'. Type 'help' for non-shell commands.`);
  };

  const railContent = (
    <div
      className="flex min-h-0 flex-1 flex-col justify-between font-mono"
      style={{ background: "var(--surface-base)", color: "var(--ink-primary)" }}
    >
      <nav aria-label="GHOST PROTOCOL Terminal Menu" className="flex-1 space-y-2 overflow-y-auto px-2.5 py-2">
        {groups.map((grp) => (
          <div key={grp.heading} className="space-y-0.5">
            <div
              className="border-b px-1.5 py-0.5 text-[9.5px] font-semibold tracking-widest"
              style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
            >
              [{grp.heading.toUpperCase()}]
            </div>
            <div className="space-y-0.5">
              {grp.items.map((item) => {
                const flatIdx = visibleNav.findIndex((x) => x.id === item.id);
                const active = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    ref={(el) => {
                      navBtnRefs.current[flatIdx] = el;
                    }}
                    type="button"
                    aria-current={active ? "page" : undefined}
                    onClick={() => {
                      setMobileRailOpen(false);
                      onSelectSection(item.id);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "ArrowDown") {
                        e.preventDefault();
                        navBtnRefs.current[(flatIdx + 1) % visibleNav.length]?.focus();
                      } else if (e.key === "ArrowUp") {
                        e.preventDefault();
                        navBtnRefs.current[(flatIdx - 1 + visibleNav.length) % visibleNav.length]?.focus();
                      }
                    }}
                    className="flex w-full items-center justify-between border px-2 py-1 text-left text-[11.5px] transition-colors"
                    style={{
                      borderColor: active ? "var(--accent-primary)" : "transparent",
                      background: active ? "var(--surface-elevated)" : "transparent",
                      color: active ? "var(--accent-primary)" : "var(--ink-secondary)",
                    }}
                  >
                    <span className="truncate">
                      <span style={{ color: active ? "var(--accent-primary)" : "var(--ink-muted)" }}>
                        {active ? "> " : "  "}[{item.num}]{" "}
                      </span>
                      <span>{item.label}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div
        className="space-y-0.5 border-t px-2.5 py-2 text-[10px]"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-canvas)" }}
      >
        <div className="flex justify-between">
          <span style={{ color: "var(--ink-muted)" }}>RUNNER</span>
          <span style={{ color: "var(--accent-primary)" }}>{health?.job_backend ?? "inline"}</span>
        </div>
        <div className="flex justify-between">
          <span style={{ color: "var(--ink-muted)" }}>DENSITY</span>
          <span style={{ color: "var(--ink-primary)" }}>{activePreferences.density.toUpperCase()}</span>
        </div>
        <div className="border-t pt-1 text-[9.5px]" style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}>
          ↑/↓ menu · / cmd · Ctrl+K
        </div>
      </div>
    </div>
  );

  return (
    <div
      data-testid="shell-ghost"
      className="relative flex h-dvh w-full flex-col overflow-hidden font-mono"
      style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
    >
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:border focus:px-3 focus:py-1.5 focus:text-xs"
        style={{
          borderColor: "var(--accent-primary)",
          background: "var(--surface-base)",
          color: "var(--accent-primary)",
        }}
      >
        Skip to main content
      </a>

      {activePreferences.ghostCrt && !effectiveReducedMotion ? (
        <div aria-hidden="true" className="ghost-crt-overlay pointer-events-none fixed inset-0 z-40" />
      ) : null}

      {/* Top Terminal Telemetry Header */}
      <header
        inert={mobileRailOpen}
        className="flex min-h-10 shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-1.5 text-xs"
        style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <button
            ref={mobileTriggerRef}
            type="button"
            onClick={() => setMobileRailOpen(true)}
            aria-label="Open terminal navigation"
            className="border p-1 lg:hidden"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--accent-primary)",
            }}
          >
            <Menu className="h-3.5 w-3.5" />
          </button>

          <span className="font-semibold tracking-wider text-[11px] sm:text-xs" style={{ color: "var(--accent-primary)" }}>
            <span className="hidden sm:inline">CTFFORGE // </span>GHOST_PROTOCOL
          </span>
          <span className="hidden sm:inline" style={{ color: "var(--ink-muted)" }}>|</span>
          <span className="hidden text-[11px] sm:inline" style={{ color: "var(--ink-secondary)" }}>
            SYS: <strong style={{ color: "var(--ink-primary)" }}>{health?.run_mode ?? "dev-local"}</strong>
          </span>
          <span className="hidden md:inline" style={{ color: "var(--ink-muted)" }}>|</span>
          <span className="hidden text-[11px] md:inline" style={{ color: "var(--ink-secondary)" }}>
            OP: <strong style={{ color: "var(--accent-secondary)" }}>{user.username}</strong>
          </span>
          <span
            className="border px-1.5 py-0.5 text-[10px]"
            style={{
              borderColor: passwordless ? "var(--status-warn-border)" : "var(--status-ok-border)",
              background: passwordless ? "var(--status-warn-soft)" : "var(--status-ok-soft)",
              color: passwordless ? "var(--status-warn)" : "var(--status-ok)",
            }}
          >
            {passwordless ? "LOCAL · NO AUTH" : "AUTH_CSRF"}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() =>
              updateLayout("ghost", (p) => ({ ...p, commandBarVisible: !p.commandBarVisible }))
            }
            className="border px-2 py-1 text-[10px] hover:border-[var(--accent-primary)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--accent-primary)",
            }}
          >
            [CMD /]
          </button>

          <button
            type="button"
            onClick={() =>
              commitPreferences({ ...activePreferences, ghostCrt: !activePreferences.ghostCrt })
            }
            className="hidden border px-2 py-1 text-[10px] hover:border-[var(--accent-primary)] sm:inline-block"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--ink-secondary)",
            }}
          >
            [CRT: {activePreferences.ghostCrt ? "ON" : "OFF"}]
          </button>

          <button
            type="button"
            onClick={() => updateLayout("ghost", (p) => ({ ...p, maximized: !p.maximized }))}
            aria-label={layout.maximized ? "[RESTORE] terminal rails" : "[MAX] Maximize terminal viewport"}
            className="hidden items-center gap-1 border px-2 py-1 text-[10px] hover:border-[var(--accent-secondary)] sm:inline-flex"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--accent-secondary)",
            }}
          >
            {layout.maximized ? <Minimize2 className="h-3 w-3" /> : <Maximize2 className="h-3 w-3" />}
            <span>{layout.maximized ? "[RESTORE]" : "[MAX]"}</span>
          </button>

          <button
            type="button"
            onClick={onOpenPalette}
            className="hidden border px-2 py-1 text-[10px] hover:border-[var(--accent-primary)] md:inline-block"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--ink-secondary)",
            }}
          >
            <span className="sr-only">Search or jump to command</span>
            [Ctrl+K]
          </button>

          <button
            type="button"
            onClick={onOpenShortcuts}
            aria-label="Keyboard shortcuts"
            className="border px-1.5 py-1 text-[10px] hover:border-[var(--accent-primary)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--ink-secondary)",
            }}
          >
            [?]
          </button>

          <InterfaceQuickSwitcher compact />

          <button
            type="button"
            onClick={onLogout}
            title={passwordless ? "Reset local session" : "Sign out"}
            aria-label={passwordless ? "Reset local session" : "Sign out"}
            className="border p-1 hover:bg-[var(--status-danger-soft)]"
            style={{
              borderColor: "var(--border-default)",
              background: "var(--surface-canvas)",
              color: "var(--ink-secondary)",
            }}
          >
            {passwordless ? <RotateCw className="h-3.5 w-3.5" /> : <LogOut className="h-3.5 w-3.5" />}
          </button>
        </div>
      </header>

      {/* Command Bar */}
      <div inert={mobileRailOpen}>
        {layout.commandBarVisible ? (
          <GhostCommandBar inputRef={cmdInputRef} onExecuteCommand={executeCommand} />
        ) : null}

        {cmdFeedback ? (
          <div
            role="status"
            className="flex items-center justify-between gap-2 border-b px-3 py-1 text-[11px]"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-subtle)",
              color: "var(--accent-secondary)",
            }}
          >
            <span className="min-w-0 break-words">{cmdFeedback}</span>
            <button
              type="button"
              onClick={() => setCmdFeedback(null)}
              className="text-[10px] hover:underline"
              style={{ color: "var(--ink-muted)" }}
            >
              [DISMISS]
            </button>
          </div>
        ) : null}
      </div>

      {/* Mobile Rail Overlay */}
      {mobileRailOpen ? (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="GHOST Terminal Menu"
        >
          <div className="fixed inset-0 bg-black/80" onClick={() => setMobileRailOpen(false)} />
          <aside
            ref={mobileDrawerRef}
            className="relative z-10 flex h-full w-64 max-w-[85vw] flex-col border-r"
            style={{ borderColor: "var(--border-default)" }}
          >
            <div
              className="flex justify-end border-b p-1.5"
              style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
            >
              <button
                type="button"
                onClick={() => setMobileRailOpen(false)}
                aria-label="Close terminal navigation"
                className="border p-1"
                style={{ borderColor: "var(--border-default)", color: "var(--ink-secondary)" }}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            {railContent}
          </aside>
        </div>
      ) : null}

      {/* Body Split: Left TUI Rail + Live Viewport */}
      <div inert={mobileRailOpen} className="flex min-h-0 flex-1 overflow-hidden">
        {isDesktop && !layout.maximized && !layout.railCollapsed ? (
          <aside
            className="hidden w-56 shrink-0 flex-col border-r lg:flex"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            {railContent}
          </aside>
        ) : null}

        <main
          id="main-content"
          tabIndex={-1}
          className={`min-w-0 flex-1 overflow-y-auto focus:outline-none ${
            compact ? "p-3 sm:p-4" : "p-4 sm:p-6"
          }`}
          style={{ background: "var(--surface-canvas)" }}
        >
          <div className="mx-auto max-w-[92rem]">
            <LiveContentSlot />
          </div>
        </main>
      </div>

      {/* Collapsible Sanitized Event Stream Bar */}
      {!layout.maximized ? (
        <section
          inert={mobileRailOpen}
          aria-label="Sanitized Event Stream"
          className="shrink-0 border-t text-[11px]"
          style={{ borderColor: "var(--border-subtle)", background: "var(--surface-base)" }}
        >
          <button
            type="button"
            onClick={() => updateLayout("ghost", (p) => ({ ...p, streamExpanded: !p.streamExpanded }))}
            aria-expanded={layout.streamExpanded}
            className="flex w-full flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-left"
          >
            <span className="flex items-center gap-1.5 font-semibold" style={{ color: "var(--accent-primary)" }}>
              {layout.streamExpanded ? (
                <ChevronDown className="h-3.5 w-3.5" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5" />
              )}
              <Terminal className="h-3.5 w-3.5" />
              <span>[EVENT_STREAM] ({uiEvents.length})</span>
            </span>
            {!layout.streamExpanded && uiEvents[0] ? (
              <span className="hidden max-w-md truncate sm:block" style={{ color: "var(--ink-secondary)" }}>
                [{uiEvents[0].level}] {uiEvents[0].message}
              </span>
            ) : null}
            <span className="text-[10px]" style={{ color: "var(--ink-muted)" }}>
              {layout.streamExpanded ? "[COLLAPSE]" : "[EXPAND]"}
            </span>
          </button>

          {layout.streamExpanded ? (
            <div
              className="max-h-32 divide-y overflow-y-auto border-t"
              style={{
                borderColor: "var(--border-subtle)",
                background: "var(--surface-canvas)",
              }}
            >
              {uiEvents.slice(0, 12).map((ev) => (
                <div
                  key={ev.id}
                  className="flex flex-wrap gap-x-2 px-3 py-1 text-[10px]"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <span style={{ color: "var(--ink-muted)" }}>{ev.timestamp}</span>
                  <span
                    className="font-bold"
                    style={{
                      color:
                        ev.level === "OK"
                          ? "var(--status-ok)"
                          : ev.level === "WARN"
                            ? "var(--status-warn)"
                            : "var(--accent-secondary)",
                    }}
                  >
                    [{ev.level}]
                  </span>
                  <span style={{ color: "var(--status-warn)" }}>[{ev.module}]</span>
                  <span style={{ color: "var(--ink-primary)" }}>{ev.message}</span>
                </div>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

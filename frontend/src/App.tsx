import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { MotionConfig } from "framer-motion";
import {
  ApiClientError,
  api,
  markSessionAuthenticated,
  registerUnauthorizedHandler,
} from "./api/client";
import type { HealthResponse, User } from "./types/api";
import { type NavSection } from "./features/appearance/shellNavigation";
import { CommandPalette, type PaletteAction } from "./components/CommandPalette";
import { isEditableTarget } from "./components/commandPaletteState";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { KeyboardShortcutsModal } from "./components/KeyboardShortcutsModal";
import { ActiveInterfaceShell } from "./features/appearance/ActiveInterfaceShell";
import { AppearanceProvider, useAppearance } from "./features/appearance/AppearanceContext";
import { ALL_INTERFACE_IDS, INTERFACE_METADATA } from "./features/appearance/appearanceState";
import {
  applyOpenChallengeNavigation,
  applyTopLevelSectionNavigation,
  applyWorkspaceLabHandoffNavigation,
  type TopLevelNavigationSource,
} from "./components/appNavigationState";
import { Badge, Button, Skeleton } from "./components/ui/Primitives";
import { LoginView } from "./features/auth/LoginView";
import {
  bootstrapAppSession,
  isPasswordlessLocalMode,
} from "./features/auth/localSessionState";
import {
  ADMIN_ONLY_NAV_SECTIONS,
  createExplicitLogoutAppSnapshot,
  createSessionExpiredAppSnapshot,
  syncUserRoleAfterRbacForbidden,
} from "./features/auth/sessionExpiryState";
import {
  DashboardView,
  type DashboardChallengeInitialTab,
} from "./features/dashboard/DashboardView";

const AdminUsersView = lazy(() =>
  import("./features/admin/AdminUsersView").then((m) => ({ default: m.AdminUsersView })),
);
const SettingsView = lazy(() =>
  import("./features/settings/SettingsView").then((m) => ({ default: m.SettingsView })),
);
const AuditLogView = lazy(() =>
  import("./features/audit/AuditLogView").then((m) => ({ default: m.AuditLogView })),
);
const ChallengesListView = lazy(() =>
  import("./features/challenges/ChallengesListView").then((m) => ({
    default: m.ChallengesListView,
  })),
);
const ChallengeWorkspaceView = lazy(() =>
  import("./features/challenges/ChallengeWorkspaceView").then((m) => ({
    default: m.ChallengeWorkspaceView,
  })),
);
const JobsHistoryView = lazy(() =>
  import("./features/jobs/JobsAndToolsViews").then((m) => ({ default: m.JobsHistoryView })),
);
const ToolsRegistryView = lazy(() =>
  import("./features/jobs/JobsAndToolsViews").then((m) => ({ default: m.ToolsRegistryView })),
);
const CryptoLabView = lazy(() =>
  import("./features/labs/CryptoLabView").then((m) => ({ default: m.CryptoLabView })),
);
const ForensicsLabView = lazy(() =>
  import("./features/labs/ForensicsLabView").then((m) => ({ default: m.ForensicsLabView })),
);
const WebLabView = lazy(() =>
  import("./features/labs/web/WebLabView").then((m) => ({ default: m.WebLabView })),
);
const BinaryLabView = lazy(() =>
  import("./features/labs/binary/BinaryLabView").then((m) => ({ default: m.BinaryLabView })),
);
const ReportsView = lazy(() =>
  import("./features/reports/ReportsView").then((m) => ({ default: m.ReportsView })),
);
const ScopesView = lazy(() =>
  import("./features/scopes/ScopesView").then((m) => ({ default: m.ScopesView })),
);
const KnowledgeBaseView = lazy(() =>
  import("./features/kb/KnowledgeBaseView").then((m) => ({ default: m.KnowledgeBaseView })),
);

function AppWorkspace() {
  const { setInterfaceId, setStudioOpen, resetAppearance, effectiveReducedMotion } = useAppearance();
  const [user, setUser] = useState<User | null>(null);
  const [health, setHealth] = useState<HealthResponse | undefined>(undefined);
  const healthRef = useRef<HealthResponse | undefined>(undefined);
  healthRef.current = health;
  const [bootstrapping, setBootstrapping] = useState(true);
  const [localDisconnected, setLocalDisconnected] = useState(false);
  const [localReconnectBusy, setLocalReconnectBusy] = useState(false);
  const [localReconnectError, setLocalReconnectError] = useState<string | null>(null);
  const [hasReconnectCapability, setHasReconnectCapability] = useState(false);
  const reconnectCapabilityRef = useRef<string | null>(null);
  const [activeSection, setActiveSection] = useState<NavSection>("dashboard");
  const [selectedChallengeId, setSelectedChallengeId] = useState<string | null>(null);
  const [selectedChallengeInitialTab, setSelectedChallengeInitialTab] =
    useState<DashboardChallengeInitialTab>("overview");
  const [cryptoContext, setCryptoContext] = useState<{
    challengeId?: string | null;
    fileId?: string | null;
  }>({});
  const [forensicsContext, setForensicsContext] = useState<{
    challengeId?: string | null;
    fileId?: string | null;
  }>({});
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<string | null>(null);
  const [roleNotice, setRoleNotice] = useState<string | null>(null);
  const roleSyncInFlightRef = useRef(false);
  const sessionChannel = useRef<BroadcastChannel | null>(null);
  const activeSectionRef = useRef<NavSection>(activeSection);
  activeSectionRef.current = activeSection;

  const applyProtectedStateReset = useCallback(
    (snap: ReturnType<typeof createSessionExpiredAppSnapshot<NavSection>>) => {
      setUser(snap.user);
      setActiveSection(snap.activeSection);
      setSelectedChallengeId(snap.selectedChallengeId);
      setSelectedChallengeInitialTab("overview");
      setCryptoContext(snap.cryptoContext);
      setForensicsContext(snap.forensicsContext);
      setPaletteOpen(snap.paletteOpen);
      setShortcutsOpen(false);
      setSessionExpiredNotice(snap.sessionExpiredNotice);
      setRoleNotice(null);
    },
    [],
  );

  const handleRbacForbidden = useCallback(async () => {
    if (roleSyncInFlightRef.current) {
      return;
    }
    roleSyncInFlightRef.current = true;
    try {
      await syncUserRoleAfterRbacForbidden({
        activeSection: activeSectionRef.current,
        fallbackSection: "dashboard",
        adminOnlySections: ADMIN_ONLY_NAV_SECTIONS,
        fetchMe: () => api.me(),
        onUserUpdated: setUser,
        onRedirectSection: (sec, notice) => {
          setActiveSection(sec);
          setRoleNotice(notice);
        },
      });
    } finally {
      roleSyncInFlightRef.current = false;
    }
  }, []);

  const stableOnRbacForbidden = useCallback(() => {
    void handleRbacForbidden();
  }, [handleRbacForbidden]);

  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const channel = new BroadcastChannel("ctfforge-session");
    sessionChannel.current = channel;
    channel.onmessage = event => {
      if (event.data !== "changed") return;
      sessionChannel.current = null;
      channel.close();
      markSessionAuthenticated(false);
      // Remove the previous session's DOM before bootstrapping with the shared cookie.
      flushSync(() => setBootstrapping(true));
      window.location.reload();
    };
    return () => { channel.close(); sessionChannel.current = null; };
  }, []);

  useEffect(() => {
    return () => {
      reconnectCapabilityRef.current = null;
    };
  }, []);

  useEffect(() => {
    return registerUnauthorizedHandler((ev) => {
      reconnectCapabilityRef.current = null;
      setHasReconnectCapability(false);
      applyProtectedStateReset(createSessionExpiredAppSnapshot("dashboard", ev.message));
      if (isPasswordlessLocalMode(healthRef.current)) {
        setLocalDisconnected(true);
        setLocalReconnectError(ev.message);
      }
      sessionChannel.current?.postMessage("changed");
    });
  }, [applyProtectedStateReset]);

  const bootstrapStarted = useRef(false);
  const loadSession = useCallback(async () => {
    if (bootstrapStarted.current) return;
    bootstrapStarted.current = true;
    try {
      const result = await bootstrapAppSession({
        fetchHealth: () => api.health(),
        fetchMe: () => api.me({ bootstrap: true }),
      });
      setHealth(result.health);
      if (result.user) {
        reconnectCapabilityRef.current = null;
        setHasReconnectCapability(false);
        setSessionExpiredNotice(null);
        setLocalDisconnected(false);
        setLocalReconnectError(null);
        setUser(result.user);
      } else {
        markSessionAuthenticated(false);
        setLocalDisconnected(result.localDisconnected);
        setLocalReconnectError(result.errorMessage);
        setUser(null);
      }
    } finally {
      setBootstrapping(false);
    }
  }, []);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  useEffect(() => {
    if (!user || bootstrapping) return;
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setShortcutsOpen(false);
        setPaletteOpen((prev) => !prev);
      } else if (
        e.key === "?" &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        !paletteOpen &&
        !document.querySelector('[role="dialog"][aria-modal="true"]') &&
        !isEditableTarget(
          (e.target as HTMLElement | null)?.tagName,
          Boolean((e.target as HTMLElement | null)?.isContentEditable),
        )
      ) {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [bootstrapping, paletteOpen, user]);

  const applyNavigationSnapshot = useCallback(
    (snap: {
      activeSection: NavSection;
      selectedChallengeId: string | null;
      selectedChallengeInitialTab: DashboardChallengeInitialTab;
      roleNotice: string | null;
    }) => {
      setActiveSection(snap.activeSection);
      setSelectedChallengeId(snap.selectedChallengeId);
      setSelectedChallengeInitialTab(snap.selectedChallengeInitialTab);
      setRoleNotice(snap.roleNotice);
    },
    [],
  );

  const navigateToTopLevelSection = useCallback(
    (nextSection: NavSection, source: TopLevelNavigationSource) => {
      setCryptoContext({});
      setForensicsContext({});
      applyNavigationSnapshot(
        applyTopLevelSectionNavigation(
          {
            activeSection,
            selectedChallengeId,
            selectedChallengeInitialTab,
            roleNotice,
          },
          nextSection,
          source,
        ),
      );
    },
    [
      activeSection,
      applyNavigationSnapshot,
      roleNotice,
      selectedChallengeId,
      selectedChallengeInitialTab,
    ],
  );

  const openChallengeWorkspace = useCallback(
    (challengeId: string, initialTab: DashboardChallengeInitialTab = "overview") => {
      applyNavigationSnapshot(
        applyOpenChallengeNavigation(
          {
            activeSection,
            selectedChallengeId,
            selectedChallengeInitialTab,
            roleNotice,
          },
          "challenges",
          challengeId,
          initialTab,
        ),
      );
    },
    [
      activeSection,
      applyNavigationSnapshot,
      roleNotice,
      selectedChallengeId,
      selectedChallengeInitialTab,
    ],
  );

  const paletteActions = useMemo<PaletteAction[]>(() => {
    const base: PaletteAction[] = [
      {
        id: "go-dashboard",
        label: "Go to Dashboard",
        section: "Navigation",
        onSelect: () => navigateToTopLevelSection("dashboard", "palette"),
      },
      {
        id: "go-challenges",
        label: "Go to Challenges",
        section: "Navigation",
        onSelect: () => navigateToTopLevelSection("challenges", "palette"),
      },
      {
        id: "go-crypto",
        label: "Go to Crypto Lab",
        section: "Labs",
        onSelect: () => navigateToTopLevelSection("lab-crypto", "palette"),
      },
      {
        id: "go-forensics",
        label: "Go to Forensics Lab",
        section: "Labs",
        onSelect: () => navigateToTopLevelSection("lab-forensics", "palette"),
      },
      {
        id: "go-web",
        label: "Go to Web Security Lab",
        section: "Labs",
        onSelect: () => navigateToTopLevelSection("lab-web", "palette"),
      },
      {
        id: "go-binary",
        label: "Go to Binary Analysis Lab",
        section: "Labs",
        onSelect: () => navigateToTopLevelSection("lab-binary", "palette"),
      },
      {
        id: "go-jobs",
        label: "Go to Jobs",
        section: "Navigation",
        onSelect: () => navigateToTopLevelSection("jobs", "palette"),
      },
      {
        id: "go-kb",
        label: "Go to Knowledge Base",
        section: "Platform",
        onSelect: () => navigateToTopLevelSection("kb", "palette"),
      },
      {
        id: "go-tools",
        label: "Go to Tools",
        section: "Navigation",
        onSelect: () => navigateToTopLevelSection("tools", "palette"),
      },
      {
        id: "go-reports",
        label: "Go to Reports",
        section: "Navigation",
        onSelect: () => navigateToTopLevelSection("reports", "palette"),
      },
      {
        id: "go-settings",
        label: "Go to Settings",
        section: "Platform",
        onSelect: () => navigateToTopLevelSection("settings", "palette"),
      },
    ];
    if (user?.role === "admin") {
      base.push(
        {
          id: "go-scopes",
          label: "Authorization scopes",
          section: "Admin",
          onSelect: () => navigateToTopLevelSection("scopes", "palette"),
        },
        {
          id: "go-users",
          label: "Manage Users",
          section: "Admin",
          onSelect: () => navigateToTopLevelSection("users", "palette"),
        },
        {
          id: "go-audit",
          label: "View Audit Log",
          section: "Admin",
          onSelect: () => navigateToTopLevelSection("audit", "palette"),
        },
      );
    }
    base.push({
      id: "ui-appearance-studio",
      label: "Open Appearance Studio",
      section: "Interface",
      onSelect: () => setStudioOpen(true),
    });
    for (const id of ALL_INTERFACE_IDS) {
      const meta = INTERFACE_METADATA[id];
      base.push({
        id: `ui-switch-${id}`,
        label: `Switch Interface: ${meta.name} (${meta.subtitle})`,
        section: "Interface",
        onSelect: () => setInterfaceId(id),
      });
    }
    base.push({
      id: "ui-reset-appearance",
      label: "Reset Interface Appearance to Default (OBSIDIAN)",
      section: "Interface",
      onSelect: () => resetAppearance(),
    });
    return base;
  }, [navigateToTopLevelSection, resetAppearance, setInterfaceId, setStudioOpen, user?.role]);

  async function handleLogout() {
    let reconnectCap: string | null = null;
    try {
      const res = await api.logout();
      if (res && typeof res.reconnect_capability === "string" && res.reconnect_capability) {
        reconnectCap = res.reconnect_capability;
      }
    } catch (err) {
      if (!(err instanceof ApiClientError && err.status === 401)) {
        // Still clear local session state cleanly even if network/server logout errored
      }
    } finally {
      applyProtectedStateReset(createExplicitLogoutAppSnapshot("dashboard"));
      if (isPasswordlessLocalMode(healthRef.current)) {
        reconnectCapabilityRef.current = reconnectCap;
        setHasReconnectCapability(Boolean(reconnectCap));
        setLocalDisconnected(true);
        setLocalReconnectError(null);
      } else {
        reconnectCapabilityRef.current = null;
        setHasReconnectCapability(false);
      }
      sessionChannel.current?.postMessage("changed");
    }
  }

  async function handleLocalReconnect() {
    const cap = reconnectCapabilityRef.current;
    if (localReconnectBusy || !cap) return;
    reconnectCapabilityRef.current = null;
    setHasReconnectCapability(false);
    setLocalReconnectBusy(true);
    setLocalReconnectError(null);
    try {
      const res = await api.localSession(cap);
      setSessionExpiredNotice(null);
      setLocalDisconnected(false);
      setUser(res.user);
      sessionChannel.current?.postMessage("changed");
    } catch (err) {
      setLocalReconnectError(
        err instanceof Error ? err.message : "Failed to reconnect local session.",
      );
    } finally {
      setLocalReconnectBusy(false);
    }
  }

  if (bootstrapping) {
    return (
      <div
        className="flex min-h-screen items-center justify-center p-8"
        style={{ background: "var(--surface-canvas)" }}
      >
        <div className="w-full max-w-md space-y-3">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-32 w-full" />
        </div>
      </div>
    );
  }

  if (!user && !health && localReconnectError) {
    return (
      <MotionConfig reducedMotion="user">
        <main
          className="flex min-h-screen items-center justify-center p-6"
          style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
        >
          <div
            className="w-full max-w-md space-y-4 rounded-xl border p-6"
            style={{
              background: "var(--surface-elevated)",
              borderColor: "var(--border-default)",
              boxShadow: "var(--shadow-md)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
                CTFForge
              </span>
              <Badge tone="danger">API UNAVAILABLE</Badge>
            </div>
            <div className="space-y-1.5">
              <h1 className="text-lg font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
                Unable to Reach Backend
              </h1>
              <p className="text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                Ensure the CTFForge server is running on loopback and retry.
              </p>
            </div>
            <div
              role="alert"
              className="ui-alert ui-alert-danger rounded-md px-3 py-2 text-xs"
            >
              {localReconnectError}
            </div>
            <Button
              type="button"
              variant="primary"
              onClick={() => {
                bootstrapStarted.current = false;
                setBootstrapping(true);
                void loadSession();
              }}
              className="w-full justify-center py-2 text-sm"
            >
              Retry Connection
            </Button>
          </div>
        </main>
      </MotionConfig>
    );
  }

  if (!user && (localDisconnected || isPasswordlessLocalMode(health))) {
    return (
      <MotionConfig reducedMotion="user">
        <main
          className="flex min-h-screen items-center justify-center p-6"
          style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
        >
          <div
            className="w-full max-w-md space-y-4 rounded-xl border p-6"
            style={{
              background: "var(--surface-elevated)",
              borderColor: "var(--border-default)",
              boxShadow: "var(--shadow-md)",
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
                CTFForge
              </span>
              <Badge tone="warn">LOCAL · NO AUTH</Badge>
            </div>
            <div className="space-y-1.5">
              <h1 className="text-lg font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
                Local Session Disconnected
              </h1>
              <p className="text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                CTFForge is running in loopback passwordless local mode (127.0.0.1 only).
              </p>
            </div>
            {localReconnectError ? (
              <div
                role="alert"
                className="ui-alert ui-alert-danger rounded-md px-3 py-2 text-xs"
              >
                {localReconnectError}
              </div>
            ) : null}
            {hasReconnectCapability ? (
              <Button
                type="button"
                variant="primary"
                disabled={localReconnectBusy}
                onClick={() => void handleLocalReconnect()}
                className="w-full justify-center py-2 text-sm"
              >
                {localReconnectBusy ? "Reconnecting..." : "Reconnect to Mission Control"}
              </Button>
            ) : (
              <div className="space-y-2.5">
                <p className="text-xs leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                  Open the single-use browser handoff URI printed by <code style={{ color: "var(--ink-primary)" }}>./ctfforge</code> to authorize this browser session.
                </p>
                <Button
                  type="button"
                  variant="primary"
                  onClick={() => {
                    bootstrapStarted.current = false;
                    setBootstrapping(true);
                    void loadSession();
                  }}
                  className="w-full justify-center py-2 text-sm"
                >
                  Retry Session Check
                </Button>
              </div>
            )}
          </div>
        </main>
      </MotionConfig>
    );
  }
  if (!user) {
    return (
      <MotionConfig reducedMotion="user">
        <LoginView
          sessionNotice={sessionExpiredNotice}
          onClearSessionNotice={() => setSessionExpiredNotice(null)}
          onSuccess={(authedUser) => {
            sessionChannel.current?.postMessage("changed");
            setSessionExpiredNotice(null);
            setPaletteOpen(false);
            setShortcutsOpen(false);
            setUser(authedUser);
            void api.health().then(setHealth).catch(() => undefined);
          }}
        />
      </MotionConfig>
    );
  }

  return (
    <MotionConfig reducedMotion={effectiveReducedMotion ? "always" : "user"}>
      <ActiveInterfaceShell
        user={user}
        health={health}
        activeSection={activeSection}
        selectedChallengeId={selectedChallengeId}
        onSelectSection={(sec) => {
          navigateToTopLevelSection(sec, "sidebar");
        }}
        onOpenChallenge={(cid) => {
          openChallengeWorkspace(cid, "overview");
        }}
        onOpenPalette={() => setPaletteOpen(true)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onLogout={() => void handleLogout()}
        liveContent={
          <ErrorBoundary resetKey={`${activeSection}:${selectedChallengeId ?? ""}`}>
            <Suspense
              fallback={
                <div className="space-y-3 p-4">
                  <Skeleton className="h-8 w-56" />
                  <Skeleton className="h-40 w-full" />
                </div>
              }
            >
              {roleNotice ? (
                <div
                  role="status"
                  className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
                >
                  <span>{roleNotice}</span>
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => setRoleNotice(null)}
                    className="px-2 py-0.5 text-xs"
                  >
                    Dismiss
                  </Button>
                </div>
              ) : null}
              {activeSection === "dashboard" ? (
                <DashboardView
                  user={user}
                  health={health}
                  onNavigate={(sec) => navigateToTopLevelSection(sec, "dashboard")}
                  onOpenChallenge={(id, initialTab = "overview") => {
                    openChallengeWorkspace(id, initialTab);
                  }}
                />
              ) : activeSection === "challenges" ? (
                selectedChallengeId ? (
                  <ChallengeWorkspaceView
                    actorId={user.id}
                    challengeId={selectedChallengeId}
                    initialTab={selectedChallengeInitialTab}
                    onBack={() => {
                      navigateToTopLevelSection("challenges", "sidebar");
                    }}
                    onOpenCryptoLab={(cid, fid) => {
                      setCryptoContext({ challengeId: cid, fileId: fid });
                      applyNavigationSnapshot(
                        applyWorkspaceLabHandoffNavigation(
                          {
                            activeSection,
                            selectedChallengeId,
                            selectedChallengeInitialTab,
                            roleNotice,
                          },
                          "lab-crypto",
                        ),
                      );
                    }}
                    onOpenForensicsLab={(cid, fid) => {
                      setForensicsContext({ challengeId: cid, fileId: fid });
                      applyNavigationSnapshot(
                        applyWorkspaceLabHandoffNavigation(
                          {
                            activeSection,
                            selectedChallengeId,
                            selectedChallengeInitialTab,
                            roleNotice,
                          },
                          "lab-forensics",
                        ),
                      );
                    }}
                  />
                ) : (
                  <ChallengesListView
                    onSelectChallenge={(cid) => {
                      openChallengeWorkspace(cid, "overview");
                    }}
                  />
                )
              ) : activeSection === "lab-crypto" ? (
                <CryptoLabView
                  initialChallengeId={cryptoContext.challengeId ?? null}
                  initialFileId={cryptoContext.fileId ?? null}
                  onOpenChallenge={(cid) => {
                    openChallengeWorkspace(cid, "overview");
                  }}
                />
              ) : activeSection === "lab-forensics" ? (
                <ForensicsLabView
                  initialChallengeId={forensicsContext.challengeId ?? null}
                  initialFileId={forensicsContext.fileId ?? null}
                  onOpenChallenge={(cid) => {
                    openChallengeWorkspace(cid, "overview");
                  }}
                />
              ) : activeSection === "lab-web" ? (
                <WebLabView onOpen={(cid) => openChallengeWorkspace(cid, "findings")} />
              ) : activeSection === "lab-binary" ? (
                <BinaryLabView
                  onOpen={(cid) => openChallengeWorkspace(cid, "findings")}
                  onChallenges={() => navigateToTopLevelSection("challenges", "sidebar")}
                />
              ) : activeSection === "jobs" ? (
                <JobsHistoryView
                  onOpenChallenge={(cid) => {
                    openChallengeWorkspace(cid, "overview");
                  }}
                />
              ) : activeSection === "kb" ? (
                <KnowledgeBaseView
                  user={user}
                  onOpenChallenge={(cid) => {
                    openChallengeWorkspace(cid, "overview");
                  }}
                />
              ) : activeSection === "tools" ? (
                <ToolsRegistryView />
              ) : activeSection === "reports" ? (
                <ReportsView />
              ) : activeSection === "scopes" && user.role === "admin" ? (
                <ScopesView
                  key={user.id}
                  actorId={user.id}
                  onRbacForbidden={stableOnRbacForbidden}
                  onWeb={() => navigateToTopLevelSection("lab-web", "sidebar")}
                  onForensics={() => navigateToTopLevelSection("lab-forensics", "sidebar")}
                />
              ) : activeSection === "users" && user.role === "admin" ? (
                <AdminUsersView onRbacForbidden={stableOnRbacForbidden} />
              ) : activeSection === "audit" && user.role === "admin" ? (
                <AuditLogView onRbacForbidden={stableOnRbacForbidden} />
              ) : activeSection === "settings" ? (
                <SettingsView user={user} onRbacForbidden={stableOnRbacForbidden} />
              ) : null}
            </Suspense>
          </ErrorBoundary>
        }
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
        onOpenChallenge={(cid) => openChallengeWorkspace(cid, "overview")}
        onOpenKnowledgeBase={() => navigateToTopLevelSection("kb", "palette")}
      />
      <KeyboardShortcutsModal
        open={shortcutsOpen}
        onClose={() => setShortcutsOpen(false)}
      />
    </MotionConfig>
  );
}

export function App() {
  return (
    <AppearanceProvider>
      <AppWorkspace />
    </AppearanceProvider>
  );
}

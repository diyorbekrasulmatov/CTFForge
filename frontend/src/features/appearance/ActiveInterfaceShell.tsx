import { Suspense, lazy, useEffect, type ReactNode } from "react";
import { Skeleton } from "../../components/ui/Primitives";
import type { HealthResponse, User } from "../../types/api";
import { useAppearance } from "./AppearanceContext";
import { AppearanceStudioModal } from "./AppearanceStudioModal";
import { InterfaceTelemetryProvider } from "./InterfaceTelemetryContext";
import { LiveContentHostProvider, LiveContentSlot } from "./LiveContentHost";
import { resolveAppearanceShortcut } from "./appearanceState";
import type { NavSection } from "./shellNavigation";

const ObsidianShell = lazy(() =>
  import("../interfaces/obsidian/ObsidianShell").then((m) => ({ default: m.ObsidianShell })),
);
const ParadoxShell = lazy(() =>
  import("../interfaces/paradox/ParadoxShell").then((m) => ({ default: m.ParadoxShell })),
);
const GhostShell = lazy(() =>
  import("../interfaces/ghost/GhostShell").then((m) => ({ default: m.GhostShell })),
);

function ShellTransitionFallback({ liveContentSlot }: { liveContentSlot: ReactNode }) {
  return (
    <div
      className="flex min-h-dvh flex-col p-4"
      style={{ background: "var(--surface-canvas)", color: "var(--ink-primary)" }}
    >
      <div
        className="mb-3 flex items-center gap-2 font-mono text-xs"
        style={{ color: "var(--ink-muted)" }}
      >
        <Skeleton className="h-4 w-32" />
        <span>Loading interface environment…</span>
      </div>
      <div className="mx-auto w-full max-w-[100rem]">{liveContentSlot}</div>
    </div>
  );
}

export function ActiveInterfaceShell({
  user,
  health,
  activeSection,
  selectedChallengeId,
  onSelectSection,
  onOpenChallenge,
  onOpenPalette,
  onOpenShortcuts,
  onLogout,
  liveContent,
}: {
  user: User;
  health: HealthResponse | undefined;
  activeSection: NavSection;
  selectedChallengeId: string | null;
  onSelectSection: (section: NavSection) => void;
  onOpenChallenge: (challengeId: string) => void;
  onOpenPalette: () => void;
  onOpenShortcuts: () => void;
  onLogout: () => void;
  liveContent: ReactNode;
}) {
  const { interfaceId, setInterfaceId, setStudioOpen } = useAppearance();

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const action = resolveAppearanceShortcut(e);
      if (!action) return;
      e.preventDefault();
      if (action.type === "toggle-studio") {
        setStudioOpen((prev) => !prev);
      } else {
        setInterfaceId(action.interfaceId);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [setInterfaceId, setStudioOpen]);

  const shellProps = {
    user,
    health,
    activeSection,
    selectedChallengeId,
    onSelectSection,
    onOpenChallenge,
    onOpenPalette,
    onOpenShortcuts,
    onLogout,
  };

  return (
    <InterfaceTelemetryProvider actorId={user.id}>
      <LiveContentHostProvider content={liveContent}>
        <Suspense fallback={<ShellTransitionFallback liveContentSlot={<LiveContentSlot />} />}>
          {interfaceId === "paradox" ? (
            <ParadoxShell {...shellProps} />
          ) : interfaceId === "ghost" ? (
            <GhostShell {...shellProps} />
          ) : (
            <ObsidianShell {...shellProps} />
          )}
        </Suspense>
        <AppearanceStudioModal />
      </LiveContentHostProvider>
    </InterfaceTelemetryProvider>
  );
}

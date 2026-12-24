import {
  createContext,
  useCallback,
  useContext,
  useLayoutEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  DEFAULT_APPEARANCE_PREFERENCES,
  applyAppearanceAttributesToRoot,
  loadAllLayouts,
  loadAppearancePreferences,
  resetLayoutForInterface,
  saveAppearancePreferences,
  saveInterfaceLayout,
  type AppearancePreferences,
  type InterfaceId,
  type InterfaceLayoutsMap,
} from "./appearanceState";

export interface AppearanceContextValue {
  /** Committed persistent preferences. */
  preferences: AppearancePreferences;
  /** Uncommitted live preview preferences when Appearance Studio live-preview is active. */
  previewPreferences: AppearancePreferences | null;
  /** Effective preferences currently rendered in the UI. */
  activePreferences: AppearancePreferences;
  /** Convenience active interfaceId. */
  interfaceId: InterfaceId;
  /** Effective reduced-motion flag combining OS/App preference & studio controls. */
  effectiveReducedMotion: boolean;
  /** Appearance Studio dialog visibility. */
  studioOpen: boolean;
  setStudioOpen: (open: boolean | ((prev: boolean) => boolean)) => void;
  setPreviewPreferences: (prefs: AppearancePreferences | null) => void;
  commitPreferences: (next: AppearancePreferences) => void;
  setInterfaceId: (id: InterfaceId) => void;
  resetAppearance: () => void;
  /** Independent saved layouts per interface. */
  layouts: InterfaceLayoutsMap;
  updateLayout: <K extends InterfaceId>(
    id: K,
    updater: InterfaceLayoutsMap[K] | ((prev: InterfaceLayoutsMap[K]) => InterfaceLayoutsMap[K]),
  ) => void;
  resetLayout: (id?: InterfaceId) => void;
}

const AppearanceContext = createContext<AppearanceContextValue | null>(null);

export function AppearanceProvider({ children }: { children: ReactNode }) {
  const [preferences, setPreferences] = useState<AppearancePreferences>(() =>
    loadAppearancePreferences(),
  );
  const [previewPreferences, setPreviewPreferences] = useState<AppearancePreferences | null>(null);
  const [studioOpen, setStudioOpenState] = useState(false);
  const [layouts, setLayouts] = useState<InterfaceLayoutsMap>(() => loadAllLayouts());

  const activePreferences = previewPreferences ?? preferences;

  const effectiveReducedMotion =
    activePreferences.reducedMotion || activePreferences.animation === "reduced";

  useLayoutEffect(() => {
    applyAppearanceAttributesToRoot(activePreferences);
  }, [activePreferences]);

  const setStudioOpen = useCallback((next: boolean | ((prev: boolean) => boolean)) => {
    setStudioOpenState((prev) => {
      const open = typeof next === "function" ? next(prev) : next;
      if (!open) {
        setPreviewPreferences(null);
      }
      return open;
    });
  }, []);

  const commitPreferences = useCallback((next: AppearancePreferences) => {
    setPreviewPreferences(null);
    setPreferences(next);
    saveAppearancePreferences(next);
  }, []);

  const setInterfaceId = useCallback((id: InterfaceId) => {
    setPreviewPreferences(null);
    setPreferences((prev) => {
      if (prev.interfaceId === id) return prev;
      const next: AppearancePreferences = { ...prev, interfaceId: id };
      saveAppearancePreferences(next);
      return next;
    });
  }, []);

  const resetAppearance = useCallback(() => {
    const def = { ...DEFAULT_APPEARANCE_PREFERENCES };
    setPreviewPreferences(null);
    setPreferences(def);
    saveAppearancePreferences(def);
  }, []);

  const updateLayout = useCallback(
    <K extends InterfaceId>(
      id: K,
      updater: InterfaceLayoutsMap[K] | ((prev: InterfaceLayoutsMap[K]) => InterfaceLayoutsMap[K]),
    ) => {
      setLayouts((prev) => {
        const current = prev[id];
        const nextVal =
          typeof updater === "function"
            ? (updater as (p: InterfaceLayoutsMap[K]) => InterfaceLayoutsMap[K])(current)
            : updater;
        saveInterfaceLayout(id, nextVal);
        return { ...prev, [id]: nextVal };
      });
    },
    [],
  );

  const resetLayout = useCallback(
    (targetId?: InterfaceId) => {
      const id = targetId ?? activePreferences.interfaceId;
      const fresh = resetLayoutForInterface(id);
      setLayouts((prev) => {
        saveInterfaceLayout(id, fresh);
        return { ...prev, [id]: fresh };
      });
    },
    [activePreferences.interfaceId],
  );

  const value = useMemo<AppearanceContextValue>(
    () => ({
      preferences,
      previewPreferences,
      activePreferences,
      interfaceId: activePreferences.interfaceId,
      effectiveReducedMotion,
      studioOpen,
      setStudioOpen,
      setPreviewPreferences,
      commitPreferences,
      setInterfaceId,
      resetAppearance,
      layouts,
      updateLayout,
      resetLayout,
    }),
    [
      preferences,
      previewPreferences,
      activePreferences,
      effectiveReducedMotion,
      studioOpen,
      setStudioOpen,
      commitPreferences,
      setInterfaceId,
      resetAppearance,
      layouts,
      updateLayout,
      resetLayout,
    ],
  );

  return <AppearanceContext.Provider value={value}>{children}</AppearanceContext.Provider>;
}

export function useAppearance(): AppearanceContextValue {
  const ctx = useContext(AppearanceContext);
  if (!ctx) {
    throw new Error("useAppearance must be used inside AppearanceProvider");
  }
  return ctx;
}

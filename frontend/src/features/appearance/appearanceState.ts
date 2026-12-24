export type InterfaceId = "obsidian" | "paradox" | "ghost";

export const DEFAULT_INTERFACE_ID: InterfaceId = "obsidian";

export const ALL_INTERFACE_IDS: readonly InterfaceId[] = [
  "obsidian",
  "paradox",
  "ghost",
] as const;

export type DensityMode = "comfortable" | "compact";
export type AnimationMode = "standard" | "minimal" | "reduced";

export interface AppearancePreferences {
  interfaceId: InterfaceId;
  density: DensityMode;
  animation: AnimationMode;
  reducedMotion: boolean;
  ghostCrt: boolean;
}

export interface InterfaceMeta {
  id: InterfaceId;
  name: string;
  subtitle: string;
  metaphor: string;
  shortcut: string;
  bgHex: string;
  surfaceHex: string;
  accentHex: string;
  accentSecondaryHex: string;
  borderHex: string;
  badgeText: string;
}

export const INTERFACE_METADATA: Record<InterfaceId, InterfaceMeta> = {
  obsidian: {
    id: "obsidian",
    name: "OBSIDIAN",
    subtitle: "Engineering Workspace",
    metaphor: "Graphite 3-pane security IDE with hairline elevation and high-clarity typography",
    shortcut: "Alt+Shift+1",
    bgHex: "#09090B",
    surfaceHex: "#131418",
    accentHex: "#EAECEF",
    accentSecondaryHex: "#7C9CFF",
    borderHex: "#272930",
    badgeText: "IDE",
  },
  paradox: {
    id: "paradox",
    name: "PARADOX",
    subtitle: "Cyber Operating System",
    metaphor: "Warm charcoal future-industrial desktop, floating windows, dock & virtual desktops",
    shortcut: "Alt+Shift+2",
    bgHex: "#12110E",
    surfaceHex: "#1C1A15",
    accentHex: "#E8B95C",
    accentSecondaryHex: "#98C986",
    borderHex: "#464035",
    badgeText: "OS",
  },
  ghost: {
    id: "ghost",
    name: "GHOST PROTOCOL",
    subtitle: "Terminal Environment",
    metaphor: "Near-black structured monospace console, non-shell command bar & event ledger",
    shortcut: "Alt+Shift+3",
    bgHex: "#050806",
    surfaceHex: "#0C150F",
    accentHex: "#5CE08A",
    accentSecondaryHex: "#6CC4D8",
    borderHex: "#1D472B",
    badgeText: "TUI",
  },
};

export const DEFAULT_APPEARANCE_PREFERENCES: AppearancePreferences = {
  interfaceId: DEFAULT_INTERFACE_ID,
  density: "comfortable",
  animation: "standard",
  reducedMotion: false,
  ghostCrt: false,
};

export interface ObsidianLayoutState {
  explorerOpen: boolean;
  explorerWidth: number;
  dockOpen: boolean;
  maximized: boolean;
}

export interface GhostLayoutState {
  railCollapsed: boolean;
  commandBarVisible: boolean;
  streamExpanded: boolean;
  maximized: boolean;
}

export type ParadoxWindowId =
  | "workspace"
  | "process-monitor"
  | "forge-console"
  | "challenge-launcher";

export interface ParadoxWindowGeometry {
  xPct: number;
  yPct: number;
  wPct: number;
  hPct: number;
  z: number;
  open: boolean;
  minimized: boolean;
  maximized: boolean;
}

export interface ParadoxLayoutState {
  desktop: 1 | 2;
  dockExpanded: boolean;
  windows: Record<ParadoxWindowId, ParadoxWindowGeometry>;
}

export type InterfaceLayoutsMap = {
  obsidian: ObsidianLayoutState;
  paradox: ParadoxLayoutState;
  ghost: GhostLayoutState;
};

export function createDefaultObsidianLayout(): ObsidianLayoutState {
  return {
    explorerOpen: true,
    explorerWidth: 232,
    dockOpen: false,
    maximized: false,
  };
}

export function createDefaultGhostLayout(): GhostLayoutState {
  return {
    railCollapsed: false,
    commandBarVisible: true,
    streamExpanded: false,
    maximized: false,
  };
}

export function createDefaultParadoxLayout(): ParadoxLayoutState {
  return {
    desktop: 1,
    dockExpanded: true,
    windows: {
      workspace: {
        xPct: 1,
        yPct: 1.5,
        wPct: 67.5,
        hPct: 97,
        z: 3,
        open: true,
        minimized: false,
        maximized: false,
      },
      "process-monitor": {
        xPct: 69.5,
        yPct: 1.5,
        wPct: 29.5,
        hPct: 50,
        z: 2,
        open: true,
        minimized: false,
        maximized: false,
      },
      "forge-console": {
        xPct: 69.5,
        yPct: 53.5,
        wPct: 29.5,
        hPct: 45,
        z: 1,
        open: true,
        minimized: false,
        maximized: false,
      },
      "challenge-launcher": {
        xPct: 16,
        yPct: 7,
        wPct: 50,
        hPct: 76,
        z: 4,
        open: false,
        minimized: false,
        maximized: false,
      },
    },
  };
}

export function createDefaultLayoutsMap(): InterfaceLayoutsMap {
  return {
    obsidian: createDefaultObsidianLayout(),
    paradox: createDefaultParadoxLayout(),
    ghost: createDefaultGhostLayout(),
  };
}

export const APPEARANCE_STORAGE_KEY = "ctfforge.ui.appearance.v1";
export const LAYOUT_STORAGE_KEY_PREFIX = "ctfforge.ui.layout.";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem?(key: string): void;
}

function getDefaultStorage(): StorageLike | null {
  try {
    if (typeof globalThis !== "undefined" && "localStorage" in globalThis && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}

export function isInterfaceId(value: unknown): value is InterfaceId {
  return typeof value === "string" && (ALL_INTERFACE_IDS as readonly string[]).includes(value);
}

/**
 * Normalizes persisted appearance preferences and safely migrates obsolete
 * legacy interface IDs (such as "classic" or "nexus") to "obsidian",
 * while preserving any supported interface choice unchanged.
 */
export function sanitizeAppearancePreferences(raw: unknown): AppearancePreferences {
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const interfaceId = isInterfaceId(obj.interfaceId) ? obj.interfaceId : DEFAULT_INTERFACE_ID;
  const density: DensityMode = obj.density === "compact" ? "compact" : "comfortable";
  const animation: AnimationMode =
    obj.animation === "minimal" || obj.animation === "reduced" ? obj.animation : "standard";
  const reducedMotion = Boolean(obj.reducedMotion);
  const ghostCrt = Boolean(obj.ghostCrt);
  return { interfaceId, density, animation, reducedMotion, ghostCrt };
}

function clampNum(v: unknown, min: number, max: number, fallback: number): number {
  if (typeof v !== "number" || !Number.isFinite(v)) return fallback;
  return Math.max(min, Math.min(max, v));
}

export function sanitizeObsidianLayout(raw: unknown): ObsidianLayoutState {
  const def = createDefaultObsidianLayout();
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  return {
    explorerOpen: typeof obj.explorerOpen === "boolean" ? obj.explorerOpen : def.explorerOpen,
    explorerWidth: clampNum(obj.explorerWidth, 180, 360, def.explorerWidth),
    dockOpen: typeof obj.dockOpen === "boolean" ? obj.dockOpen : def.dockOpen,
    maximized: typeof obj.maximized === "boolean" ? obj.maximized : def.maximized,
  };
}

export function sanitizeGhostLayout(raw: unknown): GhostLayoutState {
  const def = createDefaultGhostLayout();
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  return {
    railCollapsed: typeof obj.railCollapsed === "boolean" ? obj.railCollapsed : def.railCollapsed,
    commandBarVisible:
      typeof obj.commandBarVisible === "boolean" ? obj.commandBarVisible : def.commandBarVisible,
    streamExpanded:
      typeof obj.streamExpanded === "boolean" ? obj.streamExpanded : def.streamExpanded,
    maximized: typeof obj.maximized === "boolean" ? obj.maximized : def.maximized,
  };
}

export function sanitizeParadoxLayout(raw: unknown): ParadoxLayoutState {
  const def = createDefaultParadoxLayout();
  const obj = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const rawWin =
    obj.windows && typeof obj.windows === "object" ? (obj.windows as Record<string, unknown>) : {};
  const windows = { ...def.windows };
  (Object.keys(def.windows) as ParadoxWindowId[]).forEach((id) => {
    const candidate =
      rawWin[id] && typeof rawWin[id] === "object" ? (rawWin[id] as Record<string, unknown>) : {};
    const base = def.windows[id];
    windows[id] = {
      xPct: clampNum(candidate.xPct, 0, 82, base.xPct),
      yPct: clampNum(candidate.yPct, 0, 82, base.yPct),
      wPct: clampNum(candidate.wPct, 18, 100, base.wPct),
      hPct: clampNum(candidate.hPct, 18, 100, base.hPct),
      z: clampNum(candidate.z, 1, 999, base.z),
      open: id === "workspace" ? true : typeof candidate.open === "boolean" ? candidate.open : base.open,
      minimized: typeof candidate.minimized === "boolean" ? candidate.minimized : base.minimized,
      maximized: typeof candidate.maximized === "boolean" ? candidate.maximized : base.maximized,
    };
  });
  return {
    desktop: obj.desktop === 2 ? 2 : 1,
    dockExpanded: typeof obj.dockExpanded === "boolean" ? obj.dockExpanded : def.dockExpanded,
    windows,
  };
}

export function loadAppearancePreferences(
  storage: StorageLike | null = getDefaultStorage(),
): AppearancePreferences {
  if (!storage) return { ...DEFAULT_APPEARANCE_PREFERENCES };
  try {
    const raw = storage.getItem(APPEARANCE_STORAGE_KEY);
    if (!raw) return { ...DEFAULT_APPEARANCE_PREFERENCES };
    const parsed = JSON.parse(raw) as Record<string, unknown> | null;
    const sanitized = sanitizeAppearancePreferences(parsed);
    // Persist clean migration when obsolete interface IDs ("classic", "nexus") are encountered
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.interfaceId === "string" &&
      !isInterfaceId(parsed.interfaceId)
    ) {
      saveAppearancePreferences(sanitized, storage);
    }
    return sanitized;
  } catch {
    return { ...DEFAULT_APPEARANCE_PREFERENCES };
  }
}

export function saveAppearancePreferences(
  prefs: AppearancePreferences,
  storage: StorageLike | null = getDefaultStorage(),
): void {
  if (!storage) return;
  try {
    storage.setItem(APPEARANCE_STORAGE_KEY, JSON.stringify(sanitizeAppearancePreferences(prefs)));
  } catch {
    // Ignore storage quota or private-mode restrictions safely
  }
}

export function loadAllLayouts(storage: StorageLike | null = getDefaultStorage()): InterfaceLayoutsMap {
  const defaults = createDefaultLayoutsMap();
  if (!storage) return defaults;
  const parseKey = (id: InterfaceId): unknown => {
    try {
      const raw = storage.getItem(`${LAYOUT_STORAGE_KEY_PREFIX}${id}.v1`);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  };
  return {
    obsidian: sanitizeObsidianLayout(parseKey("obsidian")),
    paradox: sanitizeParadoxLayout(parseKey("paradox")),
    ghost: sanitizeGhostLayout(parseKey("ghost")),
  };
}

export function saveInterfaceLayout<K extends InterfaceId>(
  id: K,
  layout: InterfaceLayoutsMap[K],
  storage: StorageLike | null = getDefaultStorage(),
): void {
  if (!storage) return;
  try {
    storage.setItem(`${LAYOUT_STORAGE_KEY_PREFIX}${id}.v1`, JSON.stringify(layout));
  } catch {
    // Ignore storage errors cleanly
  }
}

export function resetLayoutForInterface<K extends InterfaceId>(id: K): InterfaceLayoutsMap[K] {
  switch (id) {
    case "paradox":
      return createDefaultParadoxLayout() as InterfaceLayoutsMap[K];
    case "ghost":
      return createDefaultGhostLayout() as InterfaceLayoutsMap[K];
    case "obsidian":
    default:
      return createDefaultObsidianLayout() as InterfaceLayoutsMap[K];
  }
}

export type AppearanceShortcutAction =
  | { type: "toggle-studio" }
  | { type: "set-interface"; interfaceId: InterfaceId };

const CODE_TO_INTERFACE: Record<string, InterfaceId> = {
  Digit1: "obsidian",
  Digit2: "paradox",
  Digit3: "ghost",
};

const KEY_TO_INTERFACE: Record<string, InterfaceId> = {
  "1": "obsidian",
  "!": "obsidian",
  "2": "paradox",
  "@": "paradox",
  "3": "ghost",
  "#": "ghost",
};

export function resolveAppearanceShortcut(e: {
  altKey: boolean;
  shiftKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  key: string;
  code?: string;
}): AppearanceShortcutAction | null {
  if (!e.altKey || !e.shiftKey || e.ctrlKey || e.metaKey) {
    return null;
  }
  if (e.code === "KeyA" || e.key.toLowerCase() === "a") {
    return { type: "toggle-studio" };
  }
  const byCode = e.code ? CODE_TO_INTERFACE[e.code] : undefined;
  if (byCode) {
    return { type: "set-interface", interfaceId: byCode };
  }
  const byKey = KEY_TO_INTERFACE[e.key];
  if (byKey) {
    return { type: "set-interface", interfaceId: byKey };
  }
  return null;
}

export function applyAppearanceAttributesToRoot(
  prefs: AppearancePreferences,
  root: HTMLElement | null = typeof document !== "undefined" ? document.documentElement : null,
): void {
  if (!root) return;
  root.setAttribute("data-interface", prefs.interfaceId);
  root.setAttribute("data-density", prefs.density);
  root.setAttribute("data-motion", prefs.animation);
  root.setAttribute("data-reduced-motion", prefs.reducedMotion || prefs.animation === "reduced" ? "true" : "false");
  root.setAttribute("data-ghost-crt", prefs.interfaceId === "ghost" && prefs.ghostCrt ? "true" : "false");
}

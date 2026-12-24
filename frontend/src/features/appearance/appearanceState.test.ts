import {
  ALL_INTERFACE_IDS,
  DEFAULT_APPEARANCE_PREFERENCES,
  DEFAULT_INTERFACE_ID,
  applyAppearanceAttributesToRoot,
  createDefaultLayoutsMap,
  loadAllLayouts,
  loadAppearancePreferences,
  resetLayoutForInterface,
  resolveAppearanceShortcut,
  sanitizeAppearancePreferences,
  sanitizeGhostLayout,
  sanitizeObsidianLayout,
  sanitizeParadoxLayout,
  saveAppearancePreferences,
  saveInterfaceLayout,
  type StorageLike,
} from "./appearanceState";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(`${message}: expected ${String(expected)}, got ${String(actual)}`);
  }
}

class MemoryStorage implements StorageLike {
  readonly data = new Map<string, string>();
  getItem(key: string): string | null {
    return this.data.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.data.set(key, value);
  }
}

// 1. Default production interface is OBSIDIAN and only 3 interfaces exist
assertEqual(DEFAULT_INTERFACE_ID, "obsidian", "Default production interface must be obsidian");
assertEqual(
  DEFAULT_APPEARANCE_PREFERENCES.interfaceId,
  "obsidian",
  "Default preferences interfaceId must be obsidian",
);
assertEqual(ALL_INTERFACE_IDS.length, 3, "Only 3 interfaces (obsidian, paradox, ghost) active");
assertEqual(DEFAULT_APPEARANCE_PREFERENCES.ghostCrt, false, "CRT must default OFF");

// 2. Obsolete legacy IDs ('classic', 'nexus') and unknown values safely migrate to 'obsidian'
for (const obsoleteId of ["classic", "nexus", "unknown-ui"]) {
  const migrated = sanitizeAppearancePreferences({
    interfaceId: obsoleteId,
    density: "compact",
    animation: "minimal",
    reducedMotion: true,
    ghostCrt: false,
  });
  assertEqual(
    migrated.interfaceId,
    "obsidian",
    `Obsolete/unknown interface '${obsoleteId}' migrates to obsidian`,
  );
  assertEqual(migrated.density, "compact", "Density preserved across migration");
  assertEqual(migrated.animation, "minimal", "Animation preserved across migration");
}

const corrupted = sanitizeAppearancePreferences({
  interfaceId: "nexus",
  density: "giant",
  animation: "warp",
  reducedMotion: 1,
  ghostCrt: true,
});
assertEqual(corrupted.interfaceId, "obsidian", "Legacy nexus falls back to obsidian");
assertEqual(corrupted.density, "comfortable", "Invalid density falls back to comfortable");
assertEqual(corrupted.animation, "standard", "Invalid animation falls back to standard");
assertEqual(corrupted.reducedMotion, true, "Boolean coercion preserves reducedMotion");
assertEqual(corrupted.ghostCrt, true, "Boolean coercion preserves ghostCrt");

// 3. Round-trip persistence & safe storage migration without overwriting valid preferences
const storage = new MemoryStorage();
saveAppearancePreferences(
  {
    interfaceId: "paradox",
    density: "compact",
    animation: "minimal",
    reducedMotion: false,
    ghostCrt: false,
  },
  storage,
);
const loadedValid = loadAppearancePreferences(storage);
assertEqual(loadedValid.interfaceId, "paradox", "Valid paradox preference preserved");
assertEqual(loadedValid.density, "compact", "Loaded density");
assertEqual(loadedValid.animation, "minimal", "Loaded animation");

// Legacy stored 'nexus' migrates on load to 'obsidian' and updates storage
storage.setItem(
  "ctfforge.ui.appearance.v1",
  JSON.stringify({ interfaceId: "nexus", density: "compact", animation: "standard", reducedMotion: false, ghostCrt: false }),
);
const migratedOnLoad = loadAppearancePreferences(storage);
assertEqual(migratedOnLoad.interfaceId, "obsidian", "Stored legacy nexus migrates to obsidian");
assertEqual(migratedOnLoad.density, "compact", "Migrated load preserves density");
assertEqual(
  JSON.parse(storage.getItem("ctfforge.ui.appearance.v1") ?? "{}").interfaceId,
  "obsidian",
  "Migrated preference persisted cleanly",
);

// Corrupted JSON falls back cleanly
storage.setItem("ctfforge.ui.appearance.v1", "{bad-json");
const fallback = loadAppearancePreferences(storage);
assertEqual(fallback.interfaceId, "obsidian", "Corrupted storage JSON falls back to obsidian");

// 4. Independent per-interface layout persistence and reset across all 3 interfaces
const defaults = createDefaultLayoutsMap();
const customObsidian = sanitizeObsidianLayout({
  ...defaults.obsidian,
  explorerWidth: 310,
  dockOpen: true,
});
const customParadox = sanitizeParadoxLayout({
  ...defaults.paradox,
  desktop: 2,
  windows: {
    ...defaults.paradox.windows,
    workspace: { ...defaults.paradox.windows.workspace, wPct: 88 },
  },
});
const customGhost = sanitizeGhostLayout({
  ...defaults.ghost,
  railCollapsed: true,
  streamExpanded: true,
});

saveInterfaceLayout("obsidian", customObsidian, storage);
saveInterfaceLayout("paradox", customParadox, storage);
saveInterfaceLayout("ghost", customGhost, storage);

const reloadedLayouts = loadAllLayouts(storage);
assertEqual(reloadedLayouts.obsidian.explorerWidth, 310, "OBSIDIAN layout persists independently");
assertEqual(reloadedLayouts.obsidian.dockOpen, true, "OBSIDIAN dock state persists");
assertEqual(reloadedLayouts.paradox.desktop, 2, "PARADOX desktop persists independently");
assertEqual(
  reloadedLayouts.paradox.windows.workspace.wPct,
  88,
  "PARADOX window geometry persists",
);
assertEqual(reloadedLayouts.ghost.railCollapsed, true, "GHOST layout persists independently");
assertEqual(reloadedLayouts.ghost.streamExpanded, true, "GHOST stream state persists");

// Resetting one layout only resets that layout
const resetParadox = resetLayoutForInterface("paradox");
assertEqual(resetParadox.desktop, 1, "Reset paradox restores desktop 1");
assertEqual(resetParadox.windows.workspace.open, true, "PARADOX workspace stays open");

// Workspace window in paradox cannot be marked closed even if storage is tampered
const tamperedParadox = sanitizeParadoxLayout({
  windows: { workspace: { open: false, wPct: 5 } },
});
assertEqual(tamperedParadox.windows.workspace.open, true, "Workspace window forced open");
assertEqual(tamperedParadox.windows.workspace.wPct, 18, "Workspace width clamped to min 18%");

// 5. Conflict-free keyboard shortcuts (Alt+Shift+A / Alt+Shift+1..3)
assert(
  resolveAppearanceShortcut({
    altKey: true,
    shiftKey: true,
    ctrlKey: false,
    metaKey: false,
    key: "A",
    code: "KeyA",
  })?.type === "toggle-studio",
  "Alt+Shift+A opens Appearance Studio",
);
assert(
  resolveAppearanceShortcut({
    altKey: false,
    shiftKey: true,
    ctrlKey: true,
    metaKey: false,
    key: "k",
    code: "KeyK",
  }) === null,
  "Ctrl+Shift+K does not trigger appearance shortcut",
);
const obsidianAction = resolveAppearanceShortcut({
  altKey: true,
  shiftKey: true,
  ctrlKey: false,
  metaKey: false,
  key: "!",
  code: "Digit1",
});
assert(
  obsidianAction?.type === "set-interface" && obsidianAction.interfaceId === "obsidian",
  "Alt+Shift+1 resolves to obsidian",
);
const paradoxAction = resolveAppearanceShortcut({
  altKey: true,
  shiftKey: true,
  ctrlKey: false,
  metaKey: false,
  key: "@",
  code: "Digit2",
});
assert(
  paradoxAction?.type === "set-interface" && paradoxAction.interfaceId === "paradox",
  "Alt+Shift+2 resolves to paradox",
);
const ghostAction = resolveAppearanceShortcut({
  altKey: true,
  shiftKey: true,
  ctrlKey: false,
  metaKey: false,
  key: "#",
  code: "Digit3",
});
assert(
  ghostAction?.type === "set-interface" && ghostAction.interfaceId === "ghost",
  "Alt+Shift+3 resolves to ghost",
);
assert(
  resolveAppearanceShortcut({
    altKey: true,
    shiftKey: true,
    ctrlKey: false,
    metaKey: false,
    key: "$",
    code: "Digit4",
  }) === null,
  "Removed Alt+Shift+4 shortcut returns null",
);

// 6. DOM root attribute application
const attrs = new Map<string, string>();
const mockRoot = {
  setAttribute: (k: string, v: string) => attrs.set(k, v),
} as unknown as HTMLElement;
applyAppearanceAttributesToRoot(
  {
    interfaceId: "ghost",
    density: "compact",
    animation: "reduced",
    reducedMotion: false,
    ghostCrt: true,
  },
  mockRoot,
);
assertEqual(attrs.get("data-interface"), "ghost", "Sets data-interface");
assertEqual(attrs.get("data-density"), "compact", "Sets data-density");
assertEqual(attrs.get("data-reduced-motion"), "true", "Animation reduced sets data-reduced-motion");
assertEqual(attrs.get("data-ghost-crt"), "true", "Ghost CRT attribute active in ghost mode");

console.log("appearanceState.test.ts: ALL ASSERTIONS PASSED");

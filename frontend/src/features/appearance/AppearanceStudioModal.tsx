import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, Eye, Layers, Monitor, Palette, RotateCcw, Terminal, X } from "lucide-react";
import {
  ALL_INTERFACE_IDS,
  INTERFACE_METADATA,
  type AnimationMode,
  type AppearancePreferences,
  type DensityMode,
  type InterfaceId,
} from "./appearanceState";
import { useAppearance } from "./AppearanceContext";

function InterfacePreviewArt({ id }: { id: InterfaceId }) {
  const m = INTERFACE_METADATA[id];
  if (id === "paradox") {
    return (
      <div
        aria-hidden="true"
        className="relative flex h-24 w-full flex-col justify-between overflow-hidden rounded-md border p-2"
        style={{
          background: `radial-gradient(circle at 50% 0%, rgba(232,185,92,0.12), transparent 70%), ${m.bgHex}`,
          borderColor: m.borderHex,
        }}
      >
        <div className="flex items-center justify-between gap-1 rounded px-1.5 py-0.5 text-[7px] font-mono" style={{ background: m.surfaceHex, color: m.accentHex }}>
          <span>PARADOX // OS</span>
          <span className="opacity-70">D1 · D2</span>
        </div>
        <div className="my-1 grid flex-1 grid-cols-12 gap-1.5">
          <div className="col-span-8 flex flex-col rounded border p-1" style={{ background: m.surfaceHex, borderColor: m.accentHex }}>
            <div className="mb-1 flex items-center gap-1">
              <span className="h-1.5 w-1.5 rounded-full" style={{ background: m.accentHex }} />
              <span className="h-1 w-10 rounded-full opacity-70" style={{ background: "#F1ECE1" }} />
            </div>
            <div className="grid grid-cols-3 gap-1 flex-1">
              <span className="rounded-xs opacity-20" style={{ background: m.accentHex }} />
              <span className="rounded-xs opacity-15" style={{ background: m.accentSecondaryHex }} />
              <span className="rounded-xs opacity-15" style={{ background: "#F1ECE1" }} />
            </div>
          </div>
          <div className="col-span-4 flex flex-col gap-1">
            <div className="flex-1 rounded border p-1" style={{ background: m.surfaceHex, borderColor: m.borderHex }}>
              <div className="h-1 w-6 rounded-full" style={{ background: m.accentSecondaryHex }} />
            </div>
            <div className="flex-1 rounded border p-1" style={{ background: m.surfaceHex, borderColor: m.borderHex }}>
              <div className="h-1 w-8 rounded-full opacity-50" style={{ background: m.accentHex }} />
            </div>
          </div>
        </div>
        <div className="mx-auto flex items-center gap-1.5 rounded-full border px-2.5 py-0.5" style={{ background: m.surfaceHex, borderColor: m.borderHex }}>
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: m.accentHex }} />
          <span className="h-1.5 w-3 rounded-full opacity-60" style={{ background: "#F1ECE1" }} />
          <span className="h-1.5 w-1.5 rounded-full" style={{ background: m.accentSecondaryHex }} />
        </div>
      </div>
    );
  }
  if (id === "ghost") {
    return (
      <div
        aria-hidden="true"
        className="flex h-24 w-full flex-col gap-1.5 overflow-hidden rounded-xs border p-2 font-mono text-[8px]"
        style={{ background: m.bgHex, borderColor: m.borderHex, color: m.accentHex }}
      >
        <div className="flex items-center justify-between border-b pb-1" style={{ borderColor: m.borderHex }}>
          <span>ghost://cmd &gt; _</span>
          <span style={{ color: m.accentSecondaryHex }}>[TUI]</span>
        </div>
        <div className="grid flex-1 grid-cols-12 gap-1.5">
          <div className="col-span-4 flex flex-col gap-0.5 border-r pr-1 text-[7px] leading-tight" style={{ borderColor: m.borderHex }}>
            <span>&gt;[01] SYS</span>
            <span className="opacity-65"> [02] CTF</span>
            <span className="opacity-65"> [03] JOB</span>
          </div>
          <div className="col-span-8 flex flex-col justify-between">
            <div className="text-[7px] tracking-tight">[████████░░░░] 67%</div>
            <div className="space-y-0.5 opacity-80">
              <div className="h-1 w-full opacity-40" style={{ background: m.accentHex }} />
              <div className="h-1 w-4/5 opacity-30" style={{ background: m.accentSecondaryHex }} />
            </div>
            <div className="text-[6.5px] opacity-65">[OK] CONFINED · 11/11</div>
          </div>
        </div>
      </div>
    );
  }
  return (
    <div
      aria-hidden="true"
      className="flex h-24 w-full gap-1.5 overflow-hidden rounded-md border p-2"
      style={{ background: m.bgHex, borderColor: m.borderHex }}
    >
      <div
        className="flex w-10 flex-col gap-1 rounded border p-1"
        style={{ background: m.surfaceHex, borderColor: "rgba(255,255,255,0.06)" }}
      >
        <span className="h-1.5 w-5 rounded-full" style={{ background: m.accentSecondaryHex }} />
        <span className="mt-1 h-1 w-full rounded-full opacity-55" style={{ background: m.accentHex }} />
        <span className="h-1 w-4/5 rounded-full opacity-30" style={{ background: m.accentHex }} />
        <span className="h-1 w-3/4 rounded-full opacity-25" style={{ background: m.accentHex }} />
      </div>
      <div className="flex flex-1 flex-col gap-1.5">
        <div
          className="flex items-center justify-between rounded border px-1.5 py-1"
          style={{ background: m.surfaceHex, borderColor: "rgba(255,255,255,0.06)" }}
        >
          <span className="h-1.5 w-12 rounded-full opacity-80" style={{ background: m.accentHex }} />
          <span className="h-1.5 w-4 rounded-full" style={{ background: m.accentSecondaryHex }} />
        </div>
        <div
          className="flex-1 space-y-1 rounded border p-1.5"
          style={{ background: m.surfaceHex, borderColor: "rgba(255,255,255,0.06)" }}
        >
          <div className="flex items-center justify-between">
            <span className="h-1.5 w-14 rounded-full opacity-70" style={{ background: m.accentHex }} />
            <span className="h-1.5 w-6 rounded-full opacity-40" style={{ background: m.accentSecondaryHex }} />
          </div>
          <div className="h-px w-full opacity-15" style={{ background: m.accentHex }} />
          <div className="flex items-center justify-between">
            <span className="h-1.5 w-11 rounded-full opacity-45" style={{ background: m.accentHex }} />
            <span className="h-1.5 w-5 rounded-full opacity-30" style={{ background: m.accentHex }} />
          </div>
        </div>
      </div>
    </div>
  );
}

function CardIcon({ id }: { id: InterfaceId }) {
  switch (id) {
    case "paradox":
      return <Monitor className="h-4 w-4 shrink-0" />;
    case "ghost":
      return <Terminal className="h-4 w-4 shrink-0" />;
    case "obsidian":
    default:
      return <Layers className="h-4 w-4 shrink-0" />;
  }
}

export function AppearanceStudioModal() {
  const {
    preferences,
    studioOpen,
    setStudioOpen,
    setPreviewPreferences,
    commitPreferences,
    resetAppearance,
    resetLayout,
  } = useAppearance();

  const [draft, setDraft] = useState<AppearancePreferences>(preferences);
  const [livePreview, setLivePreview] = useState(true);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const latestPrefsRef = useRef<AppearancePreferences>(preferences);
  latestPrefsRef.current = preferences;

  useLayoutEffect(() => {
    if (!studioOpen) return;
    const prevFocus = document.activeElement;
    setDraft(latestPrefsRef.current);
    const firstBtn = dialogRef.current?.querySelector<HTMLElement>("button");
    firstBtn?.focus({ preventScroll: true });
    return () => {
      if (prevFocus instanceof HTMLElement && prevFocus.isConnected) {
        prevFocus.focus({ preventScroll: true });
      } else {
        document
          .querySelector<HTMLElement>('[data-testid="interface-switcher"]')
          ?.focus({ preventScroll: true });
      }
    };
  }, [studioOpen]);

  useEffect(() => {
    if (!studioOpen) return;
    if (livePreview) {
      setPreviewPreferences(draft);
    } else {
      setPreviewPreferences(null);
    }
  }, [studioOpen, livePreview, draft, setPreviewPreferences]);

  useEffect(() => {
    if (!studioOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setStudioOpen(false);
      } else if (e.key === "Tab" && dialogRef.current) {
        const focusables = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), select:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusables.length === 0) return;
        const first = focusables[0]!;
        const last = focusables[focusables.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [studioOpen, setStudioOpen]);

  if (!studioOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label="Appearance Studio"
      onClick={() => setStudioOpen(false)}
    >
      <div
        ref={dialogRef}
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[92dvh] w-full max-w-4xl flex-col overflow-hidden border"
        style={{
          borderRadius: "var(--radius-lg)",
          borderColor: "var(--border-default)",
          background: "var(--surface-subtle)",
          color: "var(--ink-primary)",
          boxShadow: "var(--shadow-window)",
        }}
      >
        <div
          className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5 sm:flex-nowrap"
          style={{
            borderColor: "var(--border-subtle)",
            background: "var(--surface-elevated)",
          }}
        >
          <div className="flex items-center gap-2.5">
            <Palette className="h-4.5 w-4.5 shrink-0" style={{ color: "var(--accent-secondary)" }} />
            <div>
              <h2 className="text-sm font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
                Appearance Studio
              </h2>
              <p className="text-[11px]" style={{ color: "var(--ink-muted)" }}>
                Switch environment live without reloading or interrupting active investigations.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <label
              className="inline-flex cursor-pointer items-center gap-1.5 rounded border px-2.5 py-1 text-[11px]"
              style={{
                borderColor: "var(--border-default)",
                background: "var(--surface-base)",
                color: "var(--ink-secondary)",
              }}
            >
              <input
                type="checkbox"
                checked={livePreview}
                onChange={(e) => setLivePreview(e.target.checked)}
              />
              <Eye className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
              <span>Live Preview</span>
            </label>
            <button
              type="button"
              onClick={() => setStudioOpen(false)}
              aria-label="Close Appearance Studio"
              className="rounded border p-1.5 transition-colors hover:opacity-85"
              style={{
                borderColor: "var(--border-default)",
                color: "var(--ink-secondary)",
              }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="min-h-0 space-y-5 overflow-y-auto p-5 text-xs">
          <div>
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-wider" style={{ color: "var(--ink-muted)" }}>
                Environments · Alt+Shift+1..3
              </span>
              <span className="font-mono text-[10px]" style={{ color: "var(--ink-muted)" }}>
                Default: OBSIDIAN 2.0
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {ALL_INTERFACE_IDS.map((id) => {
                const meta = INTERFACE_METADATA[id];
                const selected = draft.interfaceId === id;
                return (
                  <button
                    key={id}
                    type="button"
                    data-testid={`studio-select-${id}`}
                    aria-pressed={selected}
                    onClick={() => setDraft((d) => ({ ...d, interfaceId: id }))}
                    className="flex flex-col gap-2.5 rounded-lg border p-3.5 text-left transition-colors"
                    style={{
                      borderColor: selected ? "var(--accent-secondary)" : "var(--border-default)",
                      background: selected ? "var(--accent-secondary-soft)" : "var(--surface-base)",
                      boxShadow: selected ? "inset 0 0 0 1px var(--accent-secondary)" : "none",
                    }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold" style={{ color: "var(--ink-primary)" }}>
                        <CardIcon id={id} />
                        <span>{meta.name}</span>
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <kbd
                          className="rounded border px-1.5 py-0.5 font-mono text-[9px]"
                          style={{
                            borderColor: "var(--border-default)",
                            background: "var(--surface-canvas)",
                            color: "var(--ink-secondary)",
                          }}
                        >
                          {meta.shortcut}
                        </kbd>
                        {selected ? <Check className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} /> : null}
                      </span>
                    </div>

                    <InterfacePreviewArt id={id} />

                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-medium" style={{ color: "var(--ink-primary)" }}>
                        {meta.subtitle}
                      </span>
                      <span className="inline-flex items-center gap-1">
                        <span className="h-2 w-2 rounded-full border border-white/15" style={{ background: meta.bgHex }} />
                        <span className="h-2 w-2 rounded-full border border-white/15" style={{ background: meta.accentHex }} />
                        <span className="h-2 w-2 rounded-full border border-white/15" style={{ background: meta.accentSecondaryHex }} />
                      </span>
                    </div>
                    <p className="text-[11px] leading-relaxed" style={{ color: "var(--ink-secondary)" }}>
                      {meta.metaphor}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          <div
            className="grid gap-3 rounded-lg border p-3.5 sm:grid-cols-3"
            style={{
              borderColor: "var(--border-subtle)",
              background: "var(--surface-base)",
            }}
          >
            <label className="block space-y-1">
              <span className="text-[11px] font-medium" style={{ color: "var(--ink-secondary)" }}>
                Workspace Density
              </span>
              <select
                aria-label="Workspace Density"
                value={draft.density}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, density: e.target.value as DensityMode }))
                }
                className="ui-input"
              >
                <option value="comfortable">Comfortable</option>
                <option value="compact">Compact (High Density)</option>
              </select>
            </label>

            <label className="block space-y-1">
              <span className="text-[11px] font-medium" style={{ color: "var(--ink-secondary)" }}>
                Animation Intensity
              </span>
              <select
                aria-label="Animation Intensity"
                value={draft.animation}
                onChange={(e) =>
                  setDraft((d) => ({ ...d, animation: e.target.value as AnimationMode }))
                }
                className="ui-input"
              >
                <option value="standard">Standard (120–180ms)</option>
                <option value="minimal">Minimal</option>
                <option value="reduced">Reduced</option>
              </select>
            </label>

            <div className="space-y-2 pt-1 sm:pt-4">
              <label className="flex cursor-pointer items-center gap-2" style={{ color: "var(--ink-primary)" }}>
                <input
                  type="checkbox"
                  checked={draft.reducedMotion}
                  onChange={(e) =>
                    setDraft((d) => ({ ...d, reducedMotion: e.target.checked }))
                  }
                />
                <span>Force Reduced Motion</span>
              </label>

              <label className="flex cursor-pointer items-center gap-2" style={{ color: "var(--ink-primary)" }}>
                <input
                  type="checkbox"
                  checked={draft.ghostCrt}
                  onChange={(e) => setDraft((d) => ({ ...d, ghostCrt: e.target.checked }))}
                />
                <span>GHOST CRT Scanlines (Optional)</span>
              </label>
            </div>
          </div>
        </div>

        <div
          className="flex flex-wrap items-center justify-between gap-2 border-t px-5 py-3 text-xs"
          style={{
            borderColor: "var(--border-subtle)",
            background: "var(--surface-elevated)",
          }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="studio-reset-appearance"
              onClick={() => {
                resetAppearance();
                setStudioOpen(false);
              }}
              className="ui-btn ui-btn-secondary px-3 py-1.5 text-xs"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset Appearance</span>
            </button>

            <button
              type="button"
              data-testid="studio-reset-layout"
              onClick={() => resetLayout(draft.interfaceId)}
              className="ui-btn ui-btn-secondary px-3 py-1.5 text-xs"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset {INTERFACE_METADATA[draft.interfaceId].name} Layout</span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              data-testid="studio-cancel"
              onClick={() => setStudioOpen(false)}
              className="ui-btn ui-btn-secondary px-3 py-1.5 text-xs"
            >
              Cancel
            </button>
            <button
              type="button"
              data-testid="studio-apply"
              onClick={() => {
                commitPreferences(draft);
                setStudioOpen(false);
              }}
              className="ui-btn ui-btn-primary px-3.5 py-1.5 text-xs"
            >
              <Check className="h-3.5 w-3.5" />
              <span>Apply Changes</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

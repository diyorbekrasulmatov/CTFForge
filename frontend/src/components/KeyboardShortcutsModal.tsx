import { useEffect, useLayoutEffect, useRef } from "react";
import { Keyboard, X } from "lucide-react";

const SHORTCUTS: ReadonlyArray<{ keys: string; description: string }> = [
  { keys: "Ctrl + K / Cmd + K", description: "Open Command Palette & global Knowledge Base search" },
  { keys: "Alt + Shift + A", description: "Open or close Appearance Studio" },
  { keys: "Alt + Shift + 1..3", description: "Switch interface (OBSIDIAN, PARADOX, GHOST PROTOCOL)" },
  { keys: "?", description: "Open or close this keyboard shortcuts reference" },
  { keys: "Arrow Up / Down", description: "Navigate Command Palette results" },
  { keys: "Enter", description: "Open highlighted Command Palette result" },
  { keys: "Esc", description: "Close open dialogs, modals, or mobile navigation drawer" },
];

export function KeyboardShortcutsModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  const dialogRef = useRef<HTMLDivElement | null>(null);

  useLayoutEffect(() => {
    if (!open) return;
    const prevFocus = document.activeElement;
    dialogRef.current?.querySelector<HTMLElement>("button")?.focus({ preventScroll: true });
    return () => {
      if (prevFocus instanceof HTMLElement && prevFocus.isConnected) {
        prevFocus.focus({ preventScroll: true });
      }
    };
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      } else if (e.key === "Tab" && dialogRef.current) {
        const btns = Array.from(dialogRef.current.querySelectorAll<HTMLElement>("button:not([disabled])"));
        if (!btns.length) return;
        const first = btns[0]!;
        const last = btns[btns.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4 backdrop-blur-xs"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
    >
      <div
        ref={dialogRef}
        className="w-full max-w-md overflow-hidden border"
        style={{
          borderRadius: "var(--radius-lg)",
          borderColor: "var(--border-default)",
          background: "var(--surface-subtle)",
          boxShadow: "var(--shadow-window)",
          color: "var(--ink-primary)",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center justify-between border-b px-4 py-3"
          style={{ borderColor: "var(--border-subtle)", background: "var(--surface-elevated)" }}
        >
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Keyboard className="h-4 w-4" style={{ color: "var(--accent-secondary)" }} />
            <span>Keyboard Shortcuts</span>
          </div>
          <button
            type="button"
            aria-label="Close keyboard shortcuts"
            onClick={onClose}
            className="rounded p-1 transition-colors hover:opacity-80"
            style={{ color: "var(--ink-secondary)" }}
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="divide-y px-4 py-2" style={{ borderColor: "var(--border-subtle)" }}>
          {SHORTCUTS.map((s) => (
            <div
              key={s.keys}
              className="flex items-center justify-between gap-4 py-2.5 text-xs"
              style={{ borderColor: "var(--border-subtle)" }}
            >
              <span style={{ color: "var(--ink-secondary)" }}>{s.description}</span>
              <kbd
                className="shrink-0 border px-2 py-0.5 font-mono text-[10px]"
                style={{
                  borderRadius: "var(--radius-xs)",
                  borderColor: "var(--border-default)",
                  background: "var(--surface-base)",
                  color: "var(--accent-secondary)",
                }}
              >
                {s.keys}
              </kbd>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

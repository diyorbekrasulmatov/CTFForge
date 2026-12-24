import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Check, ChevronDown, Layers, Monitor, Palette, RotateCcw, Terminal } from "lucide-react";
import {
  ALL_INTERFACE_IDS,
  INTERFACE_METADATA,
  type InterfaceId,
} from "./appearanceState";
import { useAppearance } from "./AppearanceContext";

function InterfaceIcon({ id, className = "h-3.5 w-3.5" }: { id: InterfaceId; className?: string }) {
  switch (id) {
    case "paradox":
      return <Monitor className={className} />;
    case "ghost":
      return <Terminal className={className} />;
    case "obsidian":
    default:
      return <Layers className={className} />;
  }
}

export function InterfaceQuickSwitcher({
  compact = false,
  className = "",
  onInterfaceSelected,
}: {
  compact?: boolean;
  className?: string;
  onInterfaceSelected?: (id: InterfaceId) => void;
}) {
  const { interfaceId, setInterfaceId, setStudioOpen, resetLayout } = useAppearance();
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const panel = menu.current;
    const anchor = trigger.current;
    if (!open || !panel || !anchor) return;
    panel.showPopover();
    const position = () => {
      const rect = anchor.getBoundingClientRect();
      const right = document.documentElement.clientWidth - panel.offsetWidth - 8;
      panel.style.left = `${Math.max(8, Math.min(right, rect.right - panel.offsetWidth))}px`;
      panel.style.top = `${Math.max(8, Math.min(rect.bottom + 6, window.innerHeight - panel.offsetHeight - 8))}px`;
    };
    position();
    panel.querySelector<HTMLElement>('[aria-checked="true"]')?.focus({ preventScroll: true });
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    return () => {
      window.removeEventListener("resize", position);
      window.removeEventListener("scroll", position, true);
    };
  }, [open]);

  const currentMeta = INTERFACE_METADATA[interfaceId];

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        trigger.current?.focus({ preventScroll: true });
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const handleChoose = (nextId: InterfaceId) => {
    setInterfaceId(nextId);
    setOpen(false);
    onInterfaceSelected?.(nextId);
  };

  return (
    <div ref={containerRef} className={`relative inline-flex items-center gap-1 ${className}`}>
      <button
        type="button"
        ref={trigger}
        data-testid="interface-switcher"
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setOpen(true);
          }
        }}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`Switch UI environment (current: ${currentMeta.name})`}
        title={`Switch interface environment (${currentMeta.shortcut})`}
        onClick={() => setOpen((v) => !v)}
        className={`inline-flex items-center gap-1.5 border text-xs transition-colors ${
          compact ? "px-2 py-1" : "px-2.5 py-1"
        }`}
        style={{
          borderRadius: "var(--radius-sm)",
          borderColor: "var(--border-default)",
          background: "var(--surface-elevated)",
          color: "var(--ink-primary)",
        }}
      >
        <span
          aria-hidden="true"
          className="inline-block h-2 w-2 shrink-0 rounded-full"
          style={{ background: currentMeta.accentHex }}
        />
        <InterfaceIcon id={interfaceId} className="h-3.5 w-3.5 shrink-0" />
        <span className="hidden max-w-28 truncate font-medium sm:inline">{currentMeta.name}</span>
        <ChevronDown className="h-3 w-3 shrink-0 opacity-70" />
      </button>

      <button
        type="button"
        data-testid="open-appearance-studio"
        aria-label="Open Appearance Studio (Alt+Shift+A)"
        title="Appearance Studio (Alt+Shift+A)"
        onClick={() => {
          setOpen(false);
          setStudioOpen(true);
        }}
        className="border p-1.5 transition-colors hover:opacity-90"
        style={{
          borderRadius: "var(--radius-sm)",
          borderColor: "var(--border-default)",
          background: "var(--surface-elevated)",
          color: "var(--ink-secondary)",
        }}
      >
        <Palette className="h-3.5 w-3.5" />
      </button>

      {open ? (
        <div
          ref={menu}
          popover="manual"
          role="menu"
          onBlur={(e) => {
            if (!e.currentTarget.contains(e.relatedTarget) && !containerRef.current?.contains(e.relatedTarget)) {
              setOpen(false);
            }
          }}
          onKeyDown={(e) => {
            const items = Array.from(e.currentTarget.querySelectorAll("button"));
            const index = items.indexOf(document.activeElement as HTMLButtonElement);
            let next = index;
            if (e.key === "ArrowDown") next = (index + 1) % items.length;
            else if (e.key === "ArrowUp") next = (index - 1 + items.length) % items.length;
            else if (e.key === "Home") next = 0;
            else if (e.key === "End") next = items.length - 1;
            else return;
            e.preventDefault();
            items[next]?.focus();
          }}
          aria-label="Interface Environments"
          className="fixed inset-auto m-0 max-h-[calc(100dvh-1rem)] w-72 max-w-[calc(100vw-1rem)] overflow-y-auto border p-1.5 text-left text-xs"
          style={{
            borderRadius: "var(--radius-md)",
            borderColor: "var(--border-default)",
            background: "var(--surface-subtle)",
            color: "var(--ink-primary)",
            boxShadow: "var(--shadow-window)",
          }}
        >
          <div
            className="px-2 py-1 font-mono text-[10px] uppercase tracking-wider"
            style={{ color: "var(--ink-muted)" }}
          >
            Interface Environment (No Reload)
          </div>
          <div className="space-y-0.5">
            {ALL_INTERFACE_IDS.map((id) => {
              const meta = INTERFACE_METADATA[id];
              const active = id === interfaceId;
              return (
                <button
                  key={id}
                  type="button"
                  role="menuitemradio"
                  aria-checked={active}
                  data-testid={`switch-interface-${id}`}
                  onClick={() => handleChoose(id)}
                  className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left transition-colors"
                  style={{
                    borderRadius: "var(--radius-sm)",
                    borderWidth: "1px",
                    borderStyle: "solid",
                    borderColor: active ? "var(--accent-secondary)" : "transparent",
                    background: active ? "var(--accent-secondary-soft)" : "transparent",
                    color: active ? "var(--ink-primary)" : "var(--ink-secondary)",
                  }}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span
                      aria-hidden="true"
                      className="h-2.5 w-2.5 shrink-0 rounded-full border border-white/20"
                      style={{ background: meta.accentHex }}
                    />
                    <span className="min-w-0">
                      <span className="block truncate font-semibold">{meta.name}</span>
                      <span className="block truncate text-[10px]" style={{ color: "var(--ink-muted)" }}>
                        {meta.subtitle}
                      </span>
                    </span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1.5">
                    <kbd
                      className="border px-1 py-0.5 font-mono text-[9px]"
                      style={{
                        borderRadius: "var(--radius-xs)",
                        borderColor: "var(--border-default)",
                        background: "var(--surface-canvas)",
                        color: "var(--ink-muted)",
                      }}
                    >
                      {meta.shortcut}
                    </kbd>
                    {active ? <Check className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} /> : null}
                  </span>
                </button>
              );
            })}
          </div>

          <div
            className="mt-1.5 flex items-center justify-between gap-1 border-t px-1 pt-1.5"
            style={{ borderColor: "var(--border-subtle)" }}
          >
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setOpen(false);
                setStudioOpen(true);
              }}
              className="inline-flex items-center gap-1.5 rounded px-2 py-1 text-[11px] hover:opacity-90"
              style={{ color: "var(--accent-secondary)" }}
            >
              <Palette className="h-3 w-3" />
              <span>Appearance Studio…</span>
            </button>
            <button
              type="button"
              onClick={() => {
                trigger.current?.focus();
                resetLayout(interfaceId);
                setOpen(false);
              }}
              className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] hover:opacity-90"
              style={{ color: "var(--ink-secondary)" }}
            >
              <RotateCcw className="h-3 w-3" />
              <span>Reset Layout</span>
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}

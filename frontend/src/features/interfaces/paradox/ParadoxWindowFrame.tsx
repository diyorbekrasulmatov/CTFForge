import { useRef, useState, type ReactNode } from "react";
import { Maximize2, Minimize2, Minus, PanelLeft, PanelRight, X } from "lucide-react";
import type { ParadoxWindowGeometry, ParadoxWindowId } from "../../appearance/appearanceState";

export function ParadoxWindowFrame({
  id,
  title,
  subtitle,
  geometry,
  focused,
  stageRef,
  closable = true,
  onFocus,
  onChangeGeometry,
  onMinimize,
  onToggleMaximize,
  onClose,
  children,
}: {
  id: ParadoxWindowId;
  title: string;
  subtitle?: string;
  geometry: ParadoxWindowGeometry;
  focused: boolean;
  stageRef: React.RefObject<HTMLDivElement | null>;
  closable?: boolean;
  onFocus: () => void;
  onChangeGeometry: (patch: Partial<ParadoxWindowGeometry>) => void;
  onMinimize: () => void;
  onToggleMaximize: () => void;
  onClose?: () => void;
  children: ReactNode;
}) {
  type Gesture = "move" | "resize";
  type Bounds = Pick<ParadoxWindowGeometry, "xPct" | "yPct" | "wPct" | "hPct">;
  const session = useRef<{
    kind: Gesture;
    id: number;
    x: number;
    y: number;
    original: Bounds;
    stage: DOMRect;
  } | null>(null);
  const [preview, setPreview] = useState<Bounds | null>(null);
  const bounds = preview ?? geometry;
  const tile = (left: boolean) =>
    onChangeGeometry({
      xPct: left ? 0.6 : 50.4,
      yPct: 1,
      wPct: 49,
      hPct: 98,
      maximized: false,
    });

  function adjust(kind: Gesture, original: Bounds, dx: number, dy: number): Bounds {
    const clamp = (value: number, min: number, max: number) =>
      Math.round(Math.min(max, Math.max(min, value)) * 10) / 10;
    return kind === "move"
      ? {
          ...original,
          xPct: clamp(original.xPct + dx, 0, 100 - original.wPct),
          yPct: clamp(original.yPct + dy, 0, 100 - original.hPct),
        }
      : {
          ...original,
          wPct: clamp(original.wPct + dx, 22, 100 - original.xPct),
          hPct: clamp(original.hPct + dy, 24, 100 - original.yPct),
        };
  }

  const pointerHandlers = (kind: Gesture) => ({
    onPointerDown(e: React.PointerEvent<HTMLElement>) {
      const stage = stageRef.current?.getBoundingClientRect();
      if (!stage || geometry.maximized || e.button !== 0 || !e.isPrimary) return;
      const { xPct, yPct, wPct, hPct } = geometry;
      session.current = {
        kind,
        id: e.pointerId,
        x: e.clientX,
        y: e.clientY,
        original: { xPct, yPct, wPct, hPct },
        stage,
      };
      e.currentTarget.setPointerCapture(e.pointerId);
    },
    onPointerMove(e: React.PointerEvent) {
      const s = session.current;
      if (!s || s.id !== e.pointerId) return;
      setPreview(
        adjust(
          kind,
          s.original,
          (100 * (e.clientX - s.x)) / s.stage.width,
          (100 * (e.clientY - s.y)) / s.stage.height,
        ),
      );
    },
    onPointerUp(e: React.PointerEvent) {
      const s = session.current;
      if (!s || s.id !== e.pointerId) return;
      const dx = e.clientX - s.x,
        dy = e.clientY - s.y;
      session.current = null;
      setPreview(null);
      if (Math.abs(dx) + Math.abs(dy) < 4) return;
      if (kind === "move" && e.clientX <= s.stage.left + 16) tile(true);
      else if (kind === "move" && e.clientX >= s.stage.right - 16) tile(false);
      else if (kind === "move" && e.clientY <= s.stage.top + 12) onToggleMaximize();
      else
        onChangeGeometry(
          adjust(kind, s.original, (dx * 100) / s.stage.width, (dy * 100) / s.stage.height),
        );
    },
    onLostPointerCapture() {
      session.current = null;
      setPreview(null);
    },
    onKeyDown(e: React.KeyboardEvent) {
      if (geometry.maximized || !["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key))
        return;
      e.preventDefault();
      const step = e.shiftKey ? 5 : 1;
      const dx = e.key === "ArrowLeft" ? -step : e.key === "ArrowRight" ? step : 0;
      const dy = e.key === "ArrowUp" ? -step : e.key === "ArrowDown" ? step : 0;
      const { xPct, yPct, wPct, hPct } = geometry;
      onChangeGeometry(adjust(kind, { xPct, yPct, wPct, hPct }, dx, dy));
    },
  });

  const posStyle = geometry.maximized
    ? { left: "0.5%", top: "0.5%", width: "99%", height: "99%", zIndex: geometry.z }
    : {
        left: `${bounds.xPct}%`,
        top: `${bounds.yPct}%`,
        width: `${bounds.wPct}%`,
        height: `${bounds.hPct}%`,
        zIndex: geometry.z,
      };

  return (
    <section
      aria-label={title}
      data-paradox-window={id}
      onPointerDownCapture={onFocus}
      onFocusCapture={onFocus}
      style={{
        ...posStyle,
        borderColor: focused ? "var(--border-strong)" : "var(--border-default)",
        background: "var(--surface-subtle)",
        borderRadius: "var(--radius-lg)",
        boxShadow: focused ? "var(--shadow-window)" : "var(--shadow-md)",
      }}
      className="absolute flex flex-col overflow-hidden border transition-[border-color,box-shadow] duration-150"
    >
      {/* Machined Window Chrome Header */}
      <div
        className={`flex h-9 shrink-0 select-none items-center justify-between gap-2 border-b px-3 text-xs ${
          geometry.maximized ? "cursor-default" : "cursor-grab active:cursor-grabbing"
        }`}
        style={{
          borderColor: "var(--border-subtle)",
          background: focused ? "var(--surface-elevated)" : "var(--surface-base)",
        }}
      >
        <div
          {...pointerHandlers("move")}
          data-window-move
          role="group"
          tabIndex={0}
          aria-label={`Move ${title} using arrow keys`}
          title="Drag to move or snap to an edge. Arrow keys move, Shift moves farther."
          onDoubleClick={onToggleMaximize}
          className="flex min-w-0 flex-1 touch-none items-center gap-2 self-stretch"
        >
          <span
            aria-hidden="true"
            className="h-2 w-2 shrink-0 rounded-full"
            style={{ background: focused ? "var(--accent-primary)" : "var(--ink-muted)" }}
          />
          <span className="truncate font-semibold tracking-tight" style={{ color: "var(--ink-primary)" }}>
            {title}
          </span>
          {subtitle ? (
            <span
              className="hidden rounded px-1.5 py-0.5 font-mono text-[9px] xl:inline"
              style={{
                background: "var(--surface-canvas)",
                color: "var(--ink-muted)",
              }}
            >
              {subtitle}
            </span>
          ) : null}
        </div>

        <div
          className="flex shrink-0 items-center gap-1"
          onPointerDown={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            onClick={() => tile(true)}
            aria-label={`Tile ${title} left`}
            title="Snap Left"
            className="flex h-6 w-6 items-center justify-center rounded-md border border-transparent hover:border-[var(--border-default)] hover:bg-[var(--surface-hover)]"
            style={{ color: "var(--ink-secondary)" }}
          >
            <PanelLeft className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => tile(false)}
            aria-label={`Tile ${title} right`}
            title="Snap Right"
            className="flex h-6 w-6 items-center justify-center rounded-md border border-transparent hover:border-[var(--border-default)] hover:bg-[var(--surface-hover)]"
            style={{ color: "var(--ink-secondary)" }}
          >
            <PanelRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onMinimize}
            aria-label={`Minimize ${title}`}
            title="Minimize to Dock"
            className="flex h-6 w-6 items-center justify-center rounded-md border border-transparent hover:border-[var(--border-default)] hover:bg-[var(--surface-hover)]"
            style={{ color: "var(--ink-secondary)" }}
          >
            <Minus className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onToggleMaximize}
            aria-label={geometry.maximized ? `Restore ${title}` : `Maximize ${title}`}
            title={geometry.maximized ? "Restore Window" : "Maximize Window"}
            className="flex h-6 w-6 items-center justify-center rounded-md border border-transparent hover:border-[var(--border-default)] hover:bg-[var(--surface-hover)]"
            style={{ color: "var(--ink-secondary)" }}
          >
            {geometry.maximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
          {closable && onClose ? (
            <button
              type="button"
              onClick={onClose}
              aria-label={`Close ${title}`}
              title="Close Window"
              className="flex h-6 w-6 items-center justify-center rounded-md border border-transparent hover:bg-[var(--status-danger-soft)]"
              style={{ color: "var(--status-danger)" }}
            >
              <X className="h-3.5 w-3.5" />
            </button>
          ) : null}
        </div>
      </div>

      {/* Window Content Viewport */}
      <div className="min-h-0 flex-1 overflow-y-auto p-3.5 sm:p-4">{children}</div>

      {/* Subtle Tactile Corner Resize Grip */}
      {!geometry.maximized ? (
        <div
          {...pointerHandlers("resize")}
          role="group"
          tabIndex={0}
          aria-label={`Resize ${title}`}
          title="Drag or use arrow keys to resize window"
          className="absolute bottom-0.5 right-0.5 z-10 h-4 w-4 touch-none cursor-nwse-resize"
          style={{
            background: `repeating-linear-gradient(-45deg, transparent, transparent 2px, ${
              focused ? "rgba(232,185,92,0.5)" : "rgba(232,223,202,0.22)"
            } 2px, ${focused ? "rgba(232,185,92,0.5)" : "rgba(232,223,202,0.22)"} 3.5px)`,
            borderBottomRightRadius: "var(--radius-md)",
          }}
        />
      ) : null}
    </section>
  );
}

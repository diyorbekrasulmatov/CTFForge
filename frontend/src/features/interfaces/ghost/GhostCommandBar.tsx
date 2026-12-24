import { useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { ChevronRight } from "lucide-react";

export function GhostCommandBar({
  inputRef,
  onExecuteCommand,
}: {
  inputRef?: React.RefObject<HTMLInputElement | null>;
  onExecuteCommand: (rawCmd: string) => void;
}) {
  const [value, setValue] = useState("");
  const [history, setHistory] = useState<string[]>([]);
  const draftRef = useRef("");
  const [histIdx, setHistIdx] = useState(-1);
  const localRef = useRef<HTMLInputElement | null>(null);
  const targetRef = inputRef ?? localRef;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = value.trim();
    if (!trimmed) return;
    setHistory((prev) => [trimmed, ...prev.slice(0, 19)]);
    setHistIdx(-1);
    onExecuteCommand(trimmed);
    setValue("");
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (history.length === 0) return;
      if (histIdx === -1) draftRef.current = value;
      const nextIdx = Math.min(history.length - 1, histIdx + 1);
      setHistIdx(nextIdx);
      setValue(history[nextIdx] ?? "");
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (histIdx < 0) return;
      if (histIdx === 0) {
        setHistIdx(-1);
        setValue(draftRef.current);
        return;
      }
      const nextIdx = histIdx - 1;
      setHistIdx(nextIdx);
      setValue(history[nextIdx] ?? "");
    }
  };

  return (
    <form
      onSubmit={submit}
      aria-label="GHOST PROTOCOL non-shell command bar"
      className="flex flex-wrap items-center gap-2 border-b px-3 py-1.5 font-mono text-xs sm:flex-nowrap"
      style={{ borderColor: "var(--border-subtle)", background: "var(--surface-canvas)" }}
    >
      <span
        className="inline-flex shrink-0 items-center gap-1 font-semibold"
        style={{ color: "var(--accent-primary)" }}
      >
        <ChevronRight className="h-3.5 w-3.5" />
        ghost://cmd
      </span>
      <input
        ref={targetRef}
        autoComplete="off"
        spellCheck={false}
        type="text"
        aria-label="Terminal application command input"
        value={value}
        onChange={(e) => {
          setValue(e.target.value);
          setHistIdx(-1);
        }}
        onKeyDown={onKeyDown}
        placeholder="help · go <mod> · open <ch>"
        className="min-w-0 flex-1 bg-transparent text-xs focus:outline-none"
        style={{ color: "var(--ink-primary)" }}
      />
      <span className="hidden shrink-0 text-[10px] md:inline" style={{ color: "var(--ink-muted)" }}>
        [/ focus · ↑/↓ hist]
      </span>
      <button
        type="submit"
        className="shrink-0 border px-2 py-0.5 text-[10px] font-semibold transition-colors hover:bg-[var(--surface-hover)]"
        style={{ borderColor: "var(--border-default)", color: "var(--accent-primary)" }}
      >
        [RUN]
      </button>
    </form>
  );
}

import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { CornerDownLeft, Command, Search } from "lucide-react";
import { motion, useReducedMotion } from "framer-motion";
import { api } from "../api/client";
import type { KBSearchHit } from "../types/api";
import { toSafePlainTextDisplay } from "../utils/safeTextRendering";
import {
  filterStaticPaletteItems,
  mapSearchHitsToPaletteItems,
  stepActiveIndex,
  type PaletteItem,
} from "./commandPaletteState";

export interface PaletteAction {
  id: string;
  label: string;
  section: string;
  onSelect: () => void;
}

export function CommandPalette({
  open,
  onClose,
  actions,
  onOpenChallenge,
  onOpenKnowledgeBase,
}: {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
  onOpenChallenge?: (challengeId: string) => void;
  onOpenKnowledgeBase?: () => void;
}) {
  const reduceMotion = useReducedMotion();
  const inputRef = useRef<HTMLInputElement>(null);
  useLayoutEffect(() => {
    if (!open) return;
    const trigger = document.activeElement;
    inputRef.current?.focus({ preventScroll: true });
    return () => {
      if (trigger instanceof HTMLElement && trigger.isConnected) trigger.focus({ preventScroll: true });
    };
  }, [open]);

  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [searchHits, setSearchHits] = useState<KBSearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!open) {
      abortRef.current?.abort();
      abortRef.current = null;
      setQuery("");
      setSearchHits([]);
      setSearching(false);
      setActiveIndex(0);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onEscape = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onEscape, true);
    return () => window.removeEventListener("keydown", onEscape, true);
  }, [open, onClose]);

  useEffect(() => {
    const onHide = () => {
      if (document.hidden && open) {
        abortRef.current?.abort();
        abortRef.current = null;
        setSearchHits([]);
        onClose();
      }
    };
    document.addEventListener("visibilitychange", onHide);
    return () => document.removeEventListener("visibilitychange", onHide);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const trimmed = query.trim();
    abortRef.current?.abort();
    abortRef.current = null;
    if (trimmed.length < 2) {
      setSearchHits([]);
      setSearching(false);
      return;
    }
    const timer = window.setTimeout(() => {
      const controller = new AbortController();
      abortRef.current = controller;
      setSearching(true);
      void api
        .kbSearch(trimmed, "all", 8, controller.signal)
        .then((res) => {
          if (!controller.signal.aborted) {
            setSearchHits(res.items);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setSearchHits([]);
          }
        })
        .finally(() => {
          if (abortRef.current === controller) {
            abortRef.current = null;
            setSearching(false);
          }
        });
    }, 180);
    return () => {
      window.clearTimeout(timer);
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, [open, query]);

  const combined = useMemo<PaletteItem[]>(() => {
    const staticFiltered = filterStaticPaletteItems(actions, query);
    const liveItems = mapSearchHitsToPaletteItems(searchHits, {
      onOpenChallenge: (cid) => onOpenChallenge?.(cid),
      onOpenKnowledgeBase: () => onOpenKnowledgeBase?.(),
    });
    const groups = new Map<string, PaletteItem[]>();
    for (const item of [...staticFiltered, ...liveItems]) {
      const group = groups.get(item.section);
      if (group) group.push(item);
      else groups.set(item.section, [item]);
    }
    return [...groups.values()].flat();
  }, [actions, query, searchHits, onOpenChallenge, onOpenKnowledgeBase]);

  useEffect(() => {
    setActiveIndex(combined.length > 0 ? 0 : -1);
  }, [combined.length, query]);

  const activeItem = activeIndex >= 0 ? combined[activeIndex] : undefined;
  useEffect(() => {
    if (open && activeItem) {
      document.getElementById(`palette-opt-${activeItem.id}`)?.scrollIntoView({ block: "nearest" });
    }
  }, [open, activeItem?.id]);

  if (!open) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-3 pt-16 backdrop-blur-xs sm:pt-24"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <motion.div
        initial={reduceMotion ? false : { y: -8, opacity: 0.88 }}
        animate={{ y: 0, opacity: 1 }}
        transition={{ type: "spring", damping: 32, stiffness: 480 }}
        className="palette-surface flex max-h-[75dvh] w-full max-w-xl flex-col overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="flex items-center gap-3 border-b px-4 py-3.5"
          style={{ borderColor: "var(--border-subtle)" }}
        >
          <Search className="h-4.5 w-4.5 shrink-0" style={{ color: "var(--accent-secondary)" }} />
          <input
            ref={inputRef}
            role="combobox"
            aria-expanded="true"
            aria-controls="ctfforge-palette-list"
            aria-activedescendant={activeItem ? `palette-opt-${activeItem.id}` : undefined}
            aria-label="Search commands, challenges, writeups, findings, and techniques"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Tab") {
                e.preventDefault();
              } else if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              } else if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((idx) => stepActiveIndex(idx, 1, combined.length));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((idx) => stepActiveIndex(idx, -1, combined.length));
              } else if (e.key === "Home") {
                e.preventDefault();
                setActiveIndex(combined.length > 0 ? 0 : -1);
              } else if (e.key === "End") {
                e.preventDefault();
                setActiveIndex(combined.length > 0 ? combined.length - 1 : -1);
              } else if (e.key === "Enter" && activeItem) {
                e.preventDefault();
                activeItem.onSelect();
                onClose();
              }
            }}
            placeholder="Jump to module or search challenges, findings, writeups, techniques..."
            className="w-full bg-transparent text-sm focus:outline-none"
            style={{ color: "var(--ink-primary)" }}
          />
          {searching ? (
            <span className="font-mono text-[10px]" style={{ color: "var(--accent-secondary)" }} role="status">
              Searching
            </span>
          ) : null}
          <kbd className="px-1.5 py-0.5 font-mono text-[10px]">
            ESC
          </kbd>
        </div>
        <div
          id="ctfforge-palette-list"
          role="listbox"
          aria-label="Command and search results"
          className="min-h-0 max-h-96 overflow-y-auto p-2"
        >
          {combined.length === 0 ? (
            <div className="px-3 py-6 text-center text-xs" style={{ color: "var(--ink-muted)" }}>
              No matching commands or knowledge base records.
            </div>
          ) : (
            combined.map((item, idx) => {
              const isSelected = idx === activeIndex;
              return (
                <Fragment key={item.id}>
                  {combined[idx - 1]?.section !== item.section && (
                    <div role="presentation" className="palette-section">{toSafePlainTextDisplay(item.section)}</div>
                  )}
                  <button
                    id={`palette-opt-${item.id}`}
                    role="option"
                    tabIndex={-1}
                    aria-selected={isSelected}
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.onSelect();
                      onClose();
                    }}
                    className="flex w-full items-start justify-between gap-3 rounded-md px-3 py-2 text-left text-sm transition-colors focus-visible:outline-none"
                    style={
                      isSelected
                        ? {
                            background: "var(--accent-secondary-soft)",
                            color: "var(--ink-primary)",
                            boxShadow: "inset 0 0 0 1px var(--border-strong)",
                          }
                        : {
                            color: "var(--ink-secondary)",
                          }
                    }
                  >
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-2">
                        <Command
                          className="h-3.5 w-3.5 shrink-0"
                          style={{ color: isSelected ? "var(--accent-secondary)" : "var(--ink-muted)" }}
                        />
                        <span className="truncate">{toSafePlainTextDisplay(item.label)}</span>
                      </span>
                      {item.subtitle ? (
                        <span className="mt-0.5 block truncate pl-5 text-[11px]" style={{ color: "var(--ink-muted)" }}>
                          {toSafePlainTextDisplay(item.subtitle)}
                        </span>
                      ) : null}
                    </span>
                    {isSelected && (
                      <CornerDownLeft
                        aria-hidden="true"
                        className="size-3.5 self-center"
                        style={{ color: "var(--accent-secondary)" }}
                      />
                    )}
                  </button>
                </Fragment>
              );
            })
          )}
        </div>
        <div
          className="flex items-center justify-between flex-wrap gap-2 border-t px-4 py-2.5 text-[11px]"
          style={{
            borderColor: "var(--border-subtle)",
            background: "var(--surface-base)",
            color: "var(--ink-muted)",
          }}
        >
          <span><kbd>↑</kbd> <kbd>↓</kbd> Navigate &nbsp; <kbd>Enter</kbd> Open</span>
          <span>Redacted FTS5 live search</span>
        </div>
      </motion.div>
    </div>
  );
}

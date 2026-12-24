/** Pure state helpers for CommandPalette keyboard navigation, filtering, and shortcut guards. */

import type { KBSearchHit } from "../types/api";

export interface PaletteItem {
  id: string;
  label: string;
  section: string;
  subtitle?: string;
  badge?: string;
  onSelect: () => void;
}

export function filterStaticPaletteItems<T extends { label: string; section: string }>(
  items: readonly T[],
  query: string,
): T[] {
  const needle = query.trim().toLowerCase();
  if (!needle) return [...items];
  return items.filter((item) => `${item.section} ${item.label}`.toLowerCase().includes(needle));
}

export function mapSearchHitsToPaletteItems(
  hits: readonly KBSearchHit[],
  handlers: {
    onOpenChallenge: (challengeId: string) => void;
    onOpenKnowledgeBase: () => void;
  },
): PaletteItem[] {
  return hits.map((hit) => ({
    id: `kb-hit:${hit.entity_type}:${hit.entity_id}`,
    label: hit.title,
    section: `Search · ${hit.entity_type}`,
    subtitle: hit.snippet || undefined,
    badge: hit.category ?? undefined,
    onSelect: () => {
      if (hit.challenge_id) {
        handlers.onOpenChallenge(hit.challenge_id);
      } else {
        handlers.onOpenKnowledgeBase();
      }
    },
  }));
}

export function stepActiveIndex(current: number, delta: number, total: number): number {
  if (total <= 0) return -1;
  if (current < 0 || current >= total) {
    return delta >= 0 ? 0 : total - 1;
  }
  return (current + delta + total) % total;
}

export function isEditableTarget(tagName: string | undefined, isContentEditable: boolean): boolean {
  if (isContentEditable) return true;
  const tag = (tagName ?? "").toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

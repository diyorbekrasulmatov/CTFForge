import type { ForensicsArchiveEntry } from "../../types/api";

export const MAX_ARCHIVE_EXTRACT_SELECTION = 32;

export function getArchiveEntrySelectionKey(
  entry: Pick<ForensicsArchiveEntry, "entry_index">,
  fallbackIndex: number,
): number {
  return typeof entry.entry_index === "number" && entry.entry_index >= 0
    ? entry.entry_index
    : fallbackIndex;
}

export function isArchiveEntrySelected(
  selectedIndices: readonly number[],
  entryIndex: number,
): boolean {
  return selectedIndices.includes(entryIndex);
}

export function toggleArchiveEntryIndex(
  selectedIndices: readonly number[],
  entryIndex: number,
  checked: boolean,
  maxSelected = MAX_ARCHIVE_EXTRACT_SELECTION,
): number[] {
  if (entryIndex < 0) {
    return [...selectedIndices];
  }
  if (!checked) {
    return selectedIndices.filter((idx) => idx !== entryIndex);
  }
  if (selectedIndices.includes(entryIndex) || selectedIndices.length >= maxSelected) {
    return [...selectedIndices];
  }
  return [...selectedIndices, entryIndex];
}

export function buildArchiveExtractPayload(
  selectedIndices: readonly number[],
  maxFiles: number,
): {
  mode: "extract";
  selected_entry_indices: number[] | null;
  max_files: number;
} {
  const uniqueSorted = Array.from(new Set(selectedIndices.filter((i) => i >= 0))).sort(
    (a, b) => a - b,
  );
  return {
    mode: "extract",
    selected_entry_indices:
      uniqueSorted.length > 0 ? uniqueSorted.slice(0, MAX_ARCHIVE_EXTRACT_SELECTION) : null,
    max_files: Math.max(1, Math.min(MAX_ARCHIVE_EXTRACT_SELECTION, maxFiles)),
  };
}

import type { ForensicsArchiveEntry } from "../../types/api";
import {
  MAX_ARCHIVE_EXTRACT_SELECTION,
  buildArchiveExtractPayload,
  getArchiveEntrySelectionKey,
  isArchiveEntrySelected,
  toggleArchiveEntryIndex,
} from "./forensicsArchiveState";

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

function makeMaskedEntry(entryIndex: number): ForensicsArchiveEntry {
  return {
    entry_index: entryIndex,
    name: "CTF{***REDACTED***}.txt",
    is_dir: false,
    size_bytes: 128,
    compressed_bytes: 64,
    encrypted: false,
    is_symlink: false,
    is_special: false,
    is_traversal: false,
    bomb_indicator: false,
    extractable: true,
  };
}

function runForensicsArchiveStateTests(): void {
  let passed = 0;

  // 1: Identical masked entry names remain independently selectable by entry_index
  {
    const ent0 = makeMaskedEntry(0);
    const ent1 = makeMaskedEntry(1);
    assertEqual(ent0.name, ent1.name, "both entries share identical masked display name");

    const k0 = getArchiveEntrySelectionKey(ent0, 0);
    const k1 = getArchiveEntrySelectionKey(ent1, 1);
    assertEqual(k0, 0, "first entry key");
    assertEqual(k1, 1, "second entry key");

    let selected: number[] = [];
    selected = toggleArchiveEntryIndex(selected, k1, true);
    assertEqual(isArchiveEntrySelected(selected, k0), false, "entry #0 stays unchecked when #1 checked");
    assertEqual(isArchiveEntrySelected(selected, k1), true, "entry #1 is checked");

    selected = toggleArchiveEntryIndex(selected, k0, true);
    assertEqual(isArchiveEntrySelected(selected, k0), true, "entry #0 checked independently");
    assertEqual(isArchiveEntrySelected(selected, k1), true, "entry #1 stays checked");

    selected = toggleArchiveEntryIndex(selected, k0, false);
    assertEqual(isArchiveEntrySelected(selected, k0), false, "entry #0 unchecked cleanly");
    assertEqual(isArchiveEntrySelected(selected, k1), true, "entry #1 remains checked");

    const payload = buildArchiveExtractPayload(selected, 16);
    assertEqual(payload.mode, "extract", "payload mode extract");
    assert(
      payload.selected_entry_indices !== null &&
        payload.selected_entry_indices.length === 1 &&
        payload.selected_entry_indices[0] === 1,
      "extract payload sends [1] only",
    );
  }
  passed += 1;

  // 2: Empty selection maps to null, sorted deduped indices, and 32-entry cap enforced
  {
    const emptyPayload = buildArchiveExtractPayload([], 64);
    assertEqual(emptyPayload.selected_entry_indices, null, "empty selection sends null");
    assertEqual(emptyPayload.max_files, MAX_ARCHIVE_EXTRACT_SELECTION, "max_files clamped at 32");

    let bulk: number[] = [];
    for (let i = 0; i < MAX_ARCHIVE_EXTRACT_SELECTION + 5; i += 1) {
      bulk = toggleArchiveEntryIndex(bulk, i, true);
    }
    assertEqual(bulk.length, MAX_ARCHIVE_EXTRACT_SELECTION, "selection capped at 32 indices");

    const fallbackEntry = { name: "legacy.txt", entry_index: undefined };
    assertEqual(getArchiveEntrySelectionKey(fallbackEntry, 7), 7, "falls back cleanly to row index");
  }
  passed += 1;

  if (typeof console !== "undefined") {
    console.log(`forensicsArchiveState unit tests passed: ${passed}/${passed}`);
  }
}

runForensicsArchiveStateTests();

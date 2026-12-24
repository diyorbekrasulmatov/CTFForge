import type { Challenge } from "../../types/api";
import {
  CHALLENGE_PICKER_PAGE_SIZE,
  buildChallengePickerQueryParams,
  deriveChallengePickerNotice,
  ensureSelectedChallengePresent,
  mergeChallengePickerPages,
} from "./challengePickerState";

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

function makeChallenge(id: string, status = "investigating"): Challenge {
  return {
    id,
    title: `Challenge ${id}`,
    slug: `ch-${id}`,
    category: "crypto",
    difficulty: "medium",
    points: 100,
    event_name: null,
    description: "",
    flag_format_regex: null,
    remote_info: null,
    status,
    time_spent_seconds: 0,
    tags: [],
    file_count: 0,
    flag_count: 0,
    confirmed_flag_count: 0,
    archived_at: null,
    created_at: "2026-12-06T00:00:00Z",
    updated_at: "2026-12-06T00:00:00Z",
  };
}

export function runChallengePickerStateTests(): number {
  let passed = 0;

  // 1: Query construction & deduplicated page merging
  {
    const q = buildChallengePickerQueryParams({
      query: "  rsa ",
      includeArchived: true,
      limit: CHALLENGE_PICKER_PAGE_SIZE,
      offset: 100,
    });
    assertEqual(q.q, "rsa", "search trimmed");
    assertEqual(q.include_archived, true, "include_archived preserved");
    assertEqual(q.limit, 100, "limit 100");
    assertEqual(q.offset, 100, "offset 100");

    const merged = mergeChallengePickerPages(
      [makeChallenge("c1"), makeChallenge("c2")],
      [makeChallenge("c2"), makeChallenge("c3")],
    );
    assertEqual(merged.length, 3, "duplicates skipped on Load More");
    assertEqual(merged.map((c) => c.id).join(","), "c1,c2,c3", "order preserved");
  }
  passed += 1;

  // 2: Archived / off-page pinned challenge injection + truncation warning
  {
    const items = [makeChallenge("c1"), makeChallenge("c2")];
    const pinnedArchived = makeChallenge("arch-99", "archived");
    const withPinned = ensureSelectedChallengePresent(items, pinnedArchived);
    assertEqual(withPinned.length, 3, "pinned archived challenge added");
    assertEqual(withPinned[0]!.id, "arch-99", "pinned challenge accessible first");

    const notice = deriveChallengePickerNotice(140, 100, false);
    assertEqual(notice.isTruncated, true, "truncation detected when total > loaded");
    assertEqual(notice.remainingCount, 40, "remaining count accurate");
    assert(notice.message !== null && notice.message.includes("100 of 140"), "clear message");

    const clean = deriveChallengePickerNotice(100, 100, false);
    assertEqual(clean.isTruncated, false, "no truncation when all loaded");
    assertEqual(clean.message, null, "no message when not truncated");
  }
  passed += 1;

  return passed;
}

const count = runChallengePickerStateTests();
if (typeof console !== "undefined") {
  console.log(`challengePickerState unit tests passed: ${count}/${count}`);
}

import type { ChallengeListQueryParams } from "../../api/client";
import type { Challenge } from "../../types/api";

export const CHALLENGE_PICKER_PAGE_SIZE = 100;

export function buildChallengePickerQueryParams(options: {
  query?: string;
  includeArchived?: boolean;
  limit?: number;
  offset?: number;
}): ChallengeListQueryParams {
  const safeLimit = Math.max(
    1,
    Math.min(200, Math.trunc(options.limit ?? CHALLENGE_PICKER_PAGE_SIZE)),
  );
  const safeOffset = Math.max(0, Math.trunc(options.offset ?? 0));
  const cleanQ = options.query?.trim() ?? "";
  return {
    q: cleanQ || undefined,
    include_archived: options.includeArchived ? true : undefined,
    limit: safeLimit,
    offset: safeOffset,
  };
}

export function mergeChallengePickerPages(
  existing: readonly Challenge[],
  incoming: readonly Challenge[],
): Challenge[] {
  const seen = new Set<string>();
  const merged: Challenge[] = [];
  for (const ch of existing) {
    if (!seen.has(ch.id)) {
      seen.add(ch.id);
      merged.push(ch);
    }
  }
  for (const ch of incoming) {
    if (!seen.has(ch.id)) {
      seen.add(ch.id);
      merged.push(ch);
    }
  }
  return merged;
}

export function ensureSelectedChallengePresent(
  items: readonly Challenge[],
  pinnedChallenge: Challenge | null | undefined,
): Challenge[] {
  if (!pinnedChallenge) {
    return [...items];
  }
  if (items.some((ch) => ch.id === pinnedChallenge.id)) {
    return [...items];
  }
  return [pinnedChallenge, ...items];
}

export function deriveChallengePickerNotice(
  total: number,
  loadedCount: number,
  hasQuery: boolean,
): { isTruncated: boolean; remainingCount: number; message: string | null } {
  const safeTotal = Math.max(0, total);
  const safeLoaded = Math.max(0, loadedCount);
  const remaining = Math.max(0, safeTotal - safeLoaded);
  if (remaining === 0) {
    return { isTruncated: false, remainingCount: 0, message: null };
  }
  const suffix = hasQuery ? "matching this filter" : "available";
  return {
    isTruncated: true,
    remainingCount: remaining,
    message: `Showing ${safeLoaded} of ${safeTotal} ${suffix} challenges. Search or load more to access earlier records.`,
  };
}

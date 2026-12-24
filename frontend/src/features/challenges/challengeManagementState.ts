import type { ChallengeListQueryParams } from "../../api/client";
import type {
  Challenge,
  ChallengeCategory,
  ChallengeDifficulty,
  ChallengeHint,
} from "../../types/api";

export const CHALLENGE_CATEGORIES: readonly ChallengeCategory[] = [
  "crypto",
  "forensics",
  "web",
  "pwn",
  "reversing",
  "misc",
  "osint",
  "stego",
  "network",
  "other",
] as const;

export const CHALLENGE_DIFFICULTIES: readonly ChallengeDifficulty[] = [
  "easy",
  "medium",
  "hard",
  "insane",
] as const;

export interface ChallengeFormDraft {
  title: string;
  category: string;
  difficulty: string;
  points: string;
  eventName: string;
  description: string;
  flagFormatRegex: string;
  remoteInfo: string;
  tagsInput: string;
}

export type ChallengeFieldKey =
  | "title"
  | "category"
  | "difficulty"
  | "points"
  | "event_name"
  | "description"
  | "flag_format_regex"
  | "remote_info"
  | "tags";

export type ChallengeFieldErrors = Partial<Record<ChallengeFieldKey, string>>;

export interface ValidatedChallengePayload {
  title: string;
  category: ChallengeCategory;
  difficulty: ChallengeDifficulty;
  points: number | null;
  event_name: string | null;
  description: string;
  flag_format_regex: string | null;
  remote_info: string | null;
  tags: string[];
}

export function createEmptyChallengeDraft(): ChallengeFormDraft {
  return {
    title: "",
    category: "forensics",
    difficulty: "medium",
    points: "",
    eventName: "",
    description: "",
    flagFormatRegex: "",
    remoteInfo: "",
    tagsInput: "",
  };
}

/**
 * Parse comma-separated tags into normalized lowercase names matching backend
 * ``sync_challenge_tags`` rules (trimmed, lowercased, deduplicated, non-empty).
 */
export function parseNormalizedTags(raw: string): {
  tags: string[];
  oversizedTag: string | null;
} {
  const seen = new Set<string>();
  const tags: string[] = [];
  let oversizedTag: string | null = null;

  for (const part of raw.split(",")) {
    const trimmed = part.trim().toLowerCase();
    if (!trimmed) {
      continue;
    }
    if (trimmed.length > 64 && oversizedTag === null) {
      oversizedTag = trimmed;
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      tags.push(trimmed);
    }
  }
  return { tags, oversizedTag };
}

export function formatTagsForInput(tags: readonly string[]): string {
  return tags.join(", ");
}

export function buildChallengeDraftFromModel(challenge: Challenge): ChallengeFormDraft {
  return {
    title: challenge.title,
    category: challenge.category,
    difficulty: challenge.difficulty,
    points: challenge.points !== null && challenge.points !== undefined ? String(challenge.points) : "",
    eventName: challenge.event_name ?? "",
    description: challenge.description ?? "",
    flagFormatRegex: challenge.flag_format_regex ?? "",
    remoteInfo: challenge.remote_info ?? "",
    tagsInput: formatTagsForInput(challenge.tags ?? []),
  };
}

export class SingleFlightOperationGuard {
  private generation = 0;
  private activeKeys = new Set<string>();

  isBusy(key = "default"): boolean {
    return this.activeKeys.has(key);
  }

  tryAcquire(key = "default"): { release: () => void; ownsLock: () => boolean } | null {
    if (this.activeKeys.has(key)) {
      return null;
    }
    const capturedGen = this.generation;
    this.activeKeys.add(key);
    return {
      ownsLock: () => this.generation === capturedGen && this.activeKeys.has(key),
      release: () => {
        if (this.generation === capturedGen) {
          this.activeKeys.delete(key);
        }
      },
    };
  }

  reset(): void {
    this.generation += 1;
    this.activeKeys.clear();
  }
}

export type ChallengeEditOutcome =
  | { status: "duplicate_busy" }
  | { status: "validation_failed"; fieldErrors: ChallengeFieldErrors; message: string }
  | { status: "stale" }
  | { status: "failed"; fieldErrors: ChallengeFieldErrors; message: string }
  | { status: "saved"; updated: Challenge };

export async function executeChallengeEditSave(params: {
  challengeId: string;
  draft: ChallengeFormDraft;
  guard: SingleFlightOperationGuard;
  isCurrentChallenge: () => boolean;
  updateChallengeApi: (challengeId: string, payload: Record<string, unknown>) => Promise<Challenge>;
  onSavingChange: (saving: boolean) => void;
  onErrorChange: (banner: string | null, fieldErrors: ChallengeFieldErrors) => void;
  onSaved: (updated: Challenge) => void;
}): Promise<ChallengeEditOutcome> {
  const {
    challengeId,
    draft,
    guard,
    isCurrentChallenge,
    updateChallengeApi,
    onSavingChange,
    onErrorChange,
    onSaved,
  } = params;

  if (!isCurrentChallenge()) {
    return { status: "stale" };
  }

  const lock = guard.tryAcquire(`edit:${challengeId}`);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  const validated = validateChallengeFormDraft(draft);
  if (!validated.ok) {
    lock.release();
    const msg = "Please resolve the highlighted errors before saving changes.";
    onErrorChange(msg, validated.errors);
    return { status: "validation_failed", fieldErrors: validated.errors, message: msg };
  }

  onSavingChange(true);
  onErrorChange(null, {});

  try {
    const updated = await updateChallengeApi(
      challengeId,
      validated.payload as unknown as Record<string, unknown>,
    );
    if (!isCurrentChallenge() || updated.id !== challengeId) {
      return { status: "stale" };
    }
    onSaved(updated);
    return { status: "saved", updated };
  } catch (err) {
    if (!isCurrentChallenge()) {
      return { status: "stale" };
    }
    const mapped = mapChallengeApiError(err, "Failed to update challenge");
    onErrorChange(mapped.bannerMessage, mapped.fieldErrors);
    return {
      status: "failed",
      fieldErrors: mapped.fieldErrors,
      message: mapped.bannerMessage,
    };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentChallenge()) {
        onSavingChange(false);
      }
    }
  }
}

/**
 * Validate required and bounded challenge fields without evaluating arbitrary regexes
 * in the browser (server-side ``validate_safe_flag_regex`` remains authoritative).
 */
export function validateChallengeFormDraft(draft: ChallengeFormDraft):
  | { ok: true; payload: ValidatedChallengePayload; errors: ChallengeFieldErrors }
  | { ok: false; errors: ChallengeFieldErrors } {
  const errors: ChallengeFieldErrors = {};

  const cleanTitle = draft.title.trim();
  if (!cleanTitle) {
    errors.title = "Title is required.";
  } else if (cleanTitle.length > 200) {
    errors.title = "Title must be 200 characters or fewer.";
  }

  if (!(CHALLENGE_CATEGORIES as readonly string[]).includes(draft.category)) {
    errors.category = "Select a valid challenge category.";
  }

  if (!(CHALLENGE_DIFFICULTIES as readonly string[]).includes(draft.difficulty)) {
    errors.difficulty = "Select a valid difficulty level.";
  }

  let parsedPoints: number | null = null;
  const rawPoints = draft.points.trim();
  if (rawPoints !== "") {
    if (!/^\d+$/.test(rawPoints)) {
      errors.points = "Points must be a whole number between 0 and 100,000.";
    } else {
      const n = Number.parseInt(rawPoints, 10);
      if (!Number.isSafeInteger(n) || n < 0 || n > 100_000) {
        errors.points = "Points must be between 0 and 100,000.";
      } else {
        parsedPoints = n;
      }
    }
  }

  const cleanEvent = draft.eventName.trim();
  if (cleanEvent.length > 128) {
    errors.event_name = "Event name must be 128 characters or fewer.";
  }

  if (draft.description.length > 50_000) {
    errors.description = "Description must be 50,000 characters or fewer.";
  }

  // Preserve exact trimmed regex pattern without browser RegExp evaluation
  const cleanRegex = draft.flagFormatRegex.trim();
  if (cleanRegex.length > 256) {
    errors.flag_format_regex = "Custom flag pattern must be 256 characters or fewer.";
  }

  const cleanRemote = draft.remoteInfo.trim();
  if (cleanRemote.length > 2_000) {
    errors.remote_info = "Remote connection info must be 2,000 characters or fewer.";
  }

  const { tags, oversizedTag } = parseNormalizedTags(draft.tagsInput);
  if (oversizedTag !== null) {
    errors.tags = "Each tag must be 64 characters or fewer.";
  } else if (tags.length > 20) {
    errors.tags = "A challenge can have at most 20 tags.";
  }

  if (Object.keys(errors).length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    errors: {},
    payload: {
      title: cleanTitle,
      category: draft.category as ChallengeCategory,
      difficulty: draft.difficulty as ChallengeDifficulty,
      points: parsedPoints,
      event_name: cleanEvent ? cleanEvent : null,
      description: draft.description,
      flag_format_regex: cleanRegex ? cleanRegex : null,
      remote_info: cleanRemote ? cleanRemote : null,
      tags,
    },
  };
}

export function mapChallengeApiError(
  err: unknown,
  fallbackMessage: string,
): { bannerMessage: string; fieldErrors: ChallengeFieldErrors } {
  const fieldErrors: ChallengeFieldErrors = {};
  if (!err || typeof err !== "object") {
    return { bannerMessage: fallbackMessage, fieldErrors };
  }

  const rawMessage =
    "message" in err && typeof (err as { message?: unknown }).message === "string"
      ? (err as { message: string }).message
      : fallbackMessage;

  const details = "details" in err ? (err as { details?: unknown }).details : undefined;
  if (Array.isArray(details)) {
    const knownFields = new Set<ChallengeFieldKey>([
      "title",
      "category",
      "difficulty",
      "points",
      "event_name",
      "description",
      "flag_format_regex",
      "remote_info",
      "tags",
    ]);
    for (const item of details) {
      if (item && typeof item === "object") {
        const loc = (item as { loc?: unknown }).loc;
        const msg = (item as { msg?: unknown }).msg;
        if (Array.isArray(loc) && typeof msg === "string") {
          const lastSeg = String(loc[loc.length - 1] ?? "");
          if (knownFields.has(lastSeg as ChallengeFieldKey) && !fieldErrors[lastSeg as ChallengeFieldKey]) {
            fieldErrors[lastSeg as ChallengeFieldKey] = msg;
          }
        }
      }
    }
  }

  if (
    !fieldErrors.flag_format_regex &&
    rawMessage.toLowerCase().includes("flag_format_regex")
  ) {
    fieldErrors.flag_format_regex = rawMessage;
  }
  if (!fieldErrors.title && rawMessage.toLowerCase().includes("title")) {
    fieldErrors.title = rawMessage;
  }

  return {
    bannerMessage: rawMessage || fallbackMessage,
    fieldErrors,
  };
}

export interface ChallengeFilterState {
  search: string;
  category: string;
  difficulty: string;
  tag: string;
  status: string;
  includeArchived: boolean;
}

export function createDefaultChallengeFilters(): ChallengeFilterState {
  return {
    search: "",
    category: "",
    difficulty: "",
    tag: "",
    status: "",
    includeArchived: false,
  };
}

export function hasActiveChallengeFilters(filters: ChallengeFilterState): boolean {
  return Boolean(
    filters.search.trim() ||
      filters.category.trim() ||
      filters.difficulty.trim() ||
      filters.tag.trim().replace(/^#+/, "").trim() ||
      filters.status.trim() ||
      filters.includeArchived,
  );
}

export const CHALLENGES_PAGE_SIZE = 50;

export function toChallengeListApiParams(
  filters: ChallengeFilterState,
  pageIndex?: number,
  pageSize = CHALLENGES_PAGE_SIZE,
): ChallengeListQueryParams {
  const cleanTag = filters.tag.trim().replace(/^#+/, "").trim().toLowerCase();
  const base: ChallengeListQueryParams = {
    q: filters.search.trim() || undefined,
    category: filters.category.trim() || undefined,
    difficulty: filters.difficulty.trim() || undefined,
    tag: cleanTag || undefined,
    status: filters.status.trim() || undefined,
    include_archived: filters.includeArchived ? true : undefined,
  };
  if (typeof pageIndex === "number" && Number.isFinite(pageIndex)) {
    const safeSize = Math.max(1, Math.min(200, Math.trunc(pageSize)));
    const safePage = Math.max(0, Math.trunc(pageIndex));
    base.limit = safeSize;
    base.offset = safePage * safeSize;
  }
  return base;
}

export function computeChallengePageSummary(
  total: number,
  itemCount: number,
  pageIndex: number,
  pageSize = CHALLENGES_PAGE_SIZE,
): {
  total: number;
  pageIndex: number;
  totalPages: number;
  startIndex: number;
  endIndex: number;
  canPrevious: boolean;
  canNext: boolean;
} {
  const safeTotal = Math.max(0, total);
  const totalPages = Math.max(1, Math.ceil(safeTotal / pageSize));
  const clampedPage = Math.max(0, Math.min(pageIndex, totalPages - 1));
  const offset = clampedPage * pageSize;
  const startIndex = safeTotal === 0 || itemCount === 0 ? 0 : offset + 1;
  const endIndex = safeTotal === 0 || itemCount === 0 ? 0 : offset + itemCount;
  return {
    total: safeTotal,
    pageIndex: clampedPage,
    totalPages,
    startIndex,
    endIndex,
    canPrevious: clampedPage > 0,
    canNext: offset + itemCount < safeTotal,
  };
}

export interface HintFormDraft {
  title: string;
  content: string;
  costPoints: string;
  isUnlocked: boolean;
  preserveLockedContent?: boolean;
}

export interface ValidatedHintCreatePayload {
  title: string;
  content: string;
  cost_points: number | null;
  is_unlocked: boolean;
}

export interface ValidatedHintUpdatePayload {
  title: string;
  content?: string;
  cost_points: number | null;
  is_unlocked: boolean;
}

export type ValidatedHintPayload = ValidatedHintCreatePayload;

export function createEmptyHintDraft(): HintFormDraft {
  return {
    title: "",
    content: "",
    costPoints: "",
    isUnlocked: true,
    preserveLockedContent: false,
  };
}

export function buildHintDraftFromModel(hint: ChallengeHint): HintFormDraft {
  const isConcealed = !hint.is_unlocked && (hint.content === null || hint.content === undefined);
  return {
    title: hint.title,
    content: isConcealed ? "" : (hint.content ?? ""),
    costPoints:
      hint.cost_points !== null && hint.cost_points !== undefined
        ? String(hint.cost_points)
        : "",
    isUnlocked: hint.is_unlocked,
    preserveLockedContent: isConcealed,
  };
}

export function validateHintFormDraft(
  draft: HintFormDraft,
): { ok: true; payload: ValidatedHintCreatePayload; updatePayload: ValidatedHintUpdatePayload } | { ok: false; error: string } {
  const cleanTitle = draft.title.trim();
  if (!cleanTitle) {
    return { ok: false, error: "Hint title is required." };
  }
  if (cleanTitle.length > 160) {
    return { ok: false, error: "Hint title must be 160 characters or fewer." };
  }
  if (draft.content.length > 10_000) {
    return { ok: false, error: "Hint content must be 10,000 characters or fewer." };
  }

  let parsedCost: number | null = null;
  const rawCost = draft.costPoints.trim();
  if (rawCost !== "") {
    if (!/^\d+$/.test(rawCost)) {
      return { ok: false, error: "Unlock cost must be a whole number between 0 and 10,000." };
    }
    const n = Number.parseInt(rawCost, 10);
    if (!Number.isSafeInteger(n) || n < 0 || n > 10_000) {
      return { ok: false, error: "Unlock cost must be between 0 and 10,000." };
    }
    parsedCost = n;
  }

  const createPayload: ValidatedHintCreatePayload = {
    title: cleanTitle,
    content: draft.content,
    cost_points: parsedCost,
    is_unlocked: draft.isUnlocked,
  };
  const updatePayload: ValidatedHintUpdatePayload = {
    title: cleanTitle,
    cost_points: parsedCost,
    is_unlocked: draft.isUnlocked,
    ...(draft.preserveLockedContent ? {} : { content: draft.content }),
  };

  return {
    ok: true,
    payload: createPayload,
    updatePayload,
  };
}

export function mergeHintIntoList(
  existingHints: readonly ChallengeHint[],
  updated: ChallengeHint,
  expectedChallengeId: string,
): ChallengeHint[] {
  if (updated.challenge_id !== expectedChallengeId) {
    return [...existingHints];
  }
  return existingHints.map((h) => (h.id === updated.id ? updated : h));
}

export type HintSaveOutcome =
  | { status: "duplicate_busy" }
  | { status: "validation_failed"; message: string }
  | { status: "stale" }
  | { status: "failed"; message: string }
  | { status: "saved"; updated: ChallengeHint };

export async function executeHintEditSave(params: {
  challengeId: string;
  hintId: string;
  draft: HintFormDraft;
  guard: SingleFlightOperationGuard;
  isCurrentChallenge: () => boolean;
  updateHintApi: (
    challengeId: string,
    hintId: string,
    payload: ValidatedHintUpdatePayload,
  ) => Promise<ChallengeHint>;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onSaved: (updated: ChallengeHint) => void;
}): Promise<HintSaveOutcome> {
  const {
    challengeId,
    hintId,
    draft,
    guard,
    isCurrentChallenge,
    updateHintApi,
    onBusyKeyChange,
    onErrorChange,
    onSaved,
  } = params;

  if (!isCurrentChallenge()) {
    return { status: "stale" };
  }

  const lockKey = `hint:${challengeId}:${hintId}`;
  const lock = guard.tryAcquire(lockKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  const validated = validateHintFormDraft(draft);
  if (!validated.ok) {
    lock.release();
    onErrorChange(validated.error);
    return { status: "validation_failed", message: validated.error };
  }

  onBusyKeyChange(lockKey);
  onErrorChange(null);

  try {
    const updated = await updateHintApi(challengeId, hintId, validated.updatePayload);
    if (
      !isCurrentChallenge() ||
      updated.challenge_id !== challengeId ||
      updated.id !== hintId
    ) {
      return { status: "stale" };
    }
    onSaved(updated);
    return { status: "saved", updated };
  } catch (err) {
    if (!isCurrentChallenge()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "Failed to update hint";
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentChallenge()) {
        onBusyKeyChange(null);
      }
    }
  }
}

export async function executeHintUnlock(params: {
  challengeId: string;
  hintId: string;
  guard: SingleFlightOperationGuard;
  isCurrentChallenge: () => boolean;
  unlockHintApi: (
    challengeId: string,
    hintId: string,
    payload: { is_unlocked: true },
  ) => Promise<ChallengeHint>;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onUnlocked: (updated: ChallengeHint) => void;
}): Promise<HintSaveOutcome> {
  const {
    challengeId,
    hintId,
    guard,
    isCurrentChallenge,
    unlockHintApi,
    onBusyKeyChange,
    onErrorChange,
    onUnlocked,
  } = params;

  if (!isCurrentChallenge()) {
    return { status: "stale" };
  }

  const lockKey = `unlock:${challengeId}:${hintId}`;
  const lock = guard.tryAcquire(lockKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  onBusyKeyChange(lockKey);
  onErrorChange(null);

  try {
    const updated = await unlockHintApi(challengeId, hintId, { is_unlocked: true });
    if (
      !isCurrentChallenge() ||
      updated.challenge_id !== challengeId ||
      updated.id !== hintId
    ) {
      return { status: "stale" };
    }
    onUnlocked(updated);
    return { status: "saved", updated };
  } catch (err) {
    if (!isCurrentChallenge()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "Failed to unlock hint";
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentChallenge()) {
        onBusyKeyChange(null);
      }
    }
  }
}

export type ChallengeStatusTransitionOutcome =
  | { status: "duplicate_busy" }
  | { status: "stale" }
  | { status: "failed"; message: string }
  | { status: "saved"; updated: Challenge };

export async function executeChallengeStatusTransition(params: {
  challengeId: string;
  nextStatus: string;
  guard: SingleFlightOperationGuard;
  isCurrentChallenge: () => boolean;
  updateChallengeApi: (challengeId: string, payload: Record<string, unknown>) => Promise<Challenge>;
  archiveChallengeApi: (challengeId: string) => Promise<Challenge>;
  onBusyChange: (busy: boolean) => void;
  onErrorChange: (message: string | null) => void;
  onSaved: (updated: Challenge) => Promise<void> | void;
}): Promise<ChallengeStatusTransitionOutcome> {
  const {
    challengeId,
    nextStatus,
    guard,
    isCurrentChallenge,
    updateChallengeApi,
    archiveChallengeApi,
    onBusyChange,
    onErrorChange,
    onSaved,
  } = params;

  if (!isCurrentChallenge()) {
    return { status: "stale" };
  }

  const lock = guard.tryAcquire(`status:${challengeId}`);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  onBusyChange(true);
  onErrorChange(null);

  try {
    const updated =
      nextStatus === "archived"
        ? await archiveChallengeApi(challengeId)
        : await updateChallengeApi(challengeId, { status: nextStatus });
    if (!isCurrentChallenge() || updated.id !== challengeId) {
      return { status: "stale" };
    }
    await onSaved(updated);
    return { status: "saved", updated };
  } catch (err) {
    if (!isCurrentChallenge()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string" &&
      (err as { message: string }).message.trim()
        ? (err as { message: string }).message
        : "Failed to update status";
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentChallenge()) {
        onBusyChange(false);
      }
    }
  }
}

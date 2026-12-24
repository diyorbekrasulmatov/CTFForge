import { buildChallengesListPath } from "../../api/client";
import type { Challenge, ChallengeHint } from "../../types/api";
import {
  SingleFlightOperationGuard,
  buildChallengeDraftFromModel,
  buildHintDraftFromModel,
  computeChallengePageSummary,
  createDefaultChallengeFilters,
  createEmptyChallengeDraft,
  executeChallengeEditSave,
  executeChallengeStatusTransition,
  executeHintEditSave,
  executeHintUnlock,
  hasActiveChallengeFilters,
  mapChallengeApiError,
  mergeHintIntoList,
  parseNormalizedTags,
  toChallengeListApiParams,
  validateChallengeFormDraft,
  type ChallengeFieldErrors,
} from "./challengeManagementState";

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

export function runChallengeCreateTests(): number {
  let passed = 0;

  // 1 & 2: Create Challenge payload preserves custom flag_format_regex verbatim and deduplicates tags
  {
    const draft = {
      ...createEmptyChallengeDraft(),
      title: "  RSA Broadcast Lab  ",
      category: "crypto",
      difficulty: "hard",
      points: "350",
      eventName: "  DefCon Quals  ",
      description: "Recover plaintext from 3 ciphertexts.",
      flagFormatRegex: "  CORP\\{[A-Za-z0-9_]{8,32}\\}  ",
      remoteInfo: "  nc 10.0.0.5 31337  ",
      tagsInput: " RSA, Broadcast , rsa ,  crt , ",
    };

    const res = validateChallengeFormDraft(draft);
    assertEqual(res.ok, true, "valid draft passes validation");
    if (res.ok) {
      assertEqual(res.payload.title, "RSA Broadcast Lab", "title trimmed");
      assertEqual(res.payload.category, "crypto", "category preserved");
      assertEqual(res.payload.difficulty, "hard", "difficulty preserved");
      assertEqual(res.payload.points, 350, "points parsed as integer");
      assertEqual(res.payload.event_name, "DefCon Quals", "event_name trimmed");
      assertEqual(
        res.payload.flag_format_regex,
        "CORP\\{[A-Za-z0-9_]{8,32}\\}",
        "custom flag_format_regex preserved verbatim without silent alteration",
      );
      assertEqual(res.payload.remote_info, "nc 10.0.0.5 31337", "remote_info trimmed");
      assertEqual(res.payload.tags.join(","), "rsa,broadcast,crt", "tags normalized & deduplicated");
    }
  }
  passed += 1;

  // Field-level validation & no arbitrary browser regex evaluation (even invalid syntax passes client length check so server validates safely)
  {
    const invalidDraft = {
      ...createEmptyChallengeDraft(),
      title: "   ",
      points: "100005",
      tagsInput: Array.from({ length: 21 }, (_, i) => `tag${i}`).join(","),
    };
    const res = validateChallengeFormDraft(invalidDraft);
    assertEqual(res.ok, false, "invalid draft rejected with field errors");
    if (!res.ok) {
      assert(Boolean(res.errors.title), "blank title flagged");
      assert(Boolean(res.errors.points), "out-of-range points flagged");
      assert(Boolean(res.errors.tags), ">20 tags flagged");
    }

    // Arbitrary regex syntax is NOT evaluated in browser; passed intact to backend validator
    const uncompiledSyntaxDraft = {
      ...createEmptyChallengeDraft(),
      title: "Server Validates Regex",
      flagFormatRegex: "[unclosed_group",
    };
    const syntaxRes = validateChallengeFormDraft(uncompiledSyntaxDraft);
    assertEqual(syntaxRes.ok, true, "browser does not evaluate regex syntax directly");
    if (syntaxRes.ok) {
      assertEqual(syntaxRes.payload.flag_format_regex, "[unclosed_group", "sent intact to backend");
    }

    // Backend 400 / 422 error mapping attaches field-level errors
    const mapped400 = mapChallengeApiError(
      {
        status: 400,
        message: "Invalid or unsafe flag_format_regex: missing ), unterminated subpattern",
      },
      "Failed",
    );
    assert(
      Boolean(mapped400.fieldErrors.flag_format_regex),
      "backend flag_format_regex 400 mapped to field error",
    );
    assertEqual(parseNormalizedTags("").tags.length, 0, "empty tag list handled cleanly");
  }
  passed += 1;

  return passed;
}

function makeChallengeModel(overrides?: Partial<Challenge>): Challenge {
  return {
    id: "ch-101",
    title: "Initial Challenge",
    slug: "initial-challenge",
    category: "crypto",
    difficulty: "medium",
    points: 200,
    event_name: "InitCTF",
    description: "Initial description.",
    flag_format_regex: "INIT\\{[0-9a-f]{16}\\}",
    remote_info: "nc 127.0.0.1 4000",
    status: "investigating",
    time_spent_seconds: 0,
    tags: ["rsa", "padding"],
    file_count: 1,
    flag_count: 0,
    confirmed_flag_count: 0,
    archived_at: null,
    created_at: "2026-11-28T00:00:00Z",
    updated_at: "2026-11-28T00:00:00Z",
    ...overrides,
  };
}

export async function runChallengeEditTests(): Promise<number> {
  let passed = 0;

  // 3, 4 & 5: Edit all supported challenge fields, edit tags, and clear custom flag_format_regex cleanly
  {
    const initial = makeChallengeModel();
    const draft = buildChallengeDraftFromModel(initial);
    assertEqual(draft.flagFormatRegex, "INIT\\{[0-9a-f]{16}\\}", "existing regex hydrated verbatim");
    assertEqual(draft.tagsInput, "rsa, padding", "existing tags hydrated");

    const editedDraft = {
      ...draft,
      title: "Updated Wiener Attack",
      category: "forensics",
      difficulty: "insane",
      points: "500",
      eventName: "Finals 2026",
      description: "Updated full description",
      flagFormatRegex: "", // Clear custom regex
      remoteInfo: "", // Clear remote info
      tagsInput: "wiener, continued-fraction, WIENER",
    };

    let capturedPayload = null as Record<string, unknown> | null;
    let persistedChallenge = initial;
    const guard = new SingleFlightOperationGuard();

    const outcome = await executeChallengeEditSave({
      challengeId: "ch-101",
      draft: editedDraft,
      guard,
      isCurrentChallenge: () => true,
      updateChallengeApi: async (_cid, payload) => {
        capturedPayload = payload;
        return makeChallengeModel({
          title: String(payload["title"]),
          category: String(payload["category"]),
          difficulty: String(payload["difficulty"]),
          points: payload["points"] as number | null,
          event_name: payload["event_name"] as string | null,
          description: String(payload["description"]),
          flag_format_regex: payload["flag_format_regex"] as string | null,
          remote_info: payload["remote_info"] as string | null,
          tags: payload["tags"] as string[],
        });
      },
      onSavingChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: (upd) => {
        persistedChallenge = upd;
      },
    });

    assertEqual(outcome.status, "saved", "edit save succeeded");
    assert(capturedPayload !== null, "PATCH payload captured");
    assertEqual(capturedPayload!["title"], "Updated Wiener Attack", "edited title sent");
    assertEqual(capturedPayload!["category"], "forensics", "edited category sent");
    assertEqual(capturedPayload!["difficulty"], "insane", "edited difficulty sent");
    assertEqual(capturedPayload!["points"], 500, "edited points sent");
    assertEqual(capturedPayload!["event_name"], "Finals 2026", "edited event_name sent");
    assertEqual(capturedPayload!["flag_format_regex"], null, "cleared flag_format_regex sent as null");
    assertEqual(capturedPayload!["remote_info"], null, "cleared remote_info sent as null");
    assertEqual(
      (capturedPayload!["tags"] as string[]).join(","),
      "wiener,continued-fraction",
      "edited tags deduplicated",
    );
    assertEqual(persistedChallenge.flag_format_regex, null, "state updated after persistence");
  }
  passed += 1;

  // 12 & 13: API validation error is displayed, challenge state is NOT prematurely mutated, and unsaved input is preserved
  {
    const initial = makeChallengeModel({ title: "Original Title" });
    let persisted = initial;
    const userUnsavedDraft = {
      ...buildChallengeDraftFromModel(initial),
      title: "Unsaved Edited Title",
      flagFormatRegex: "(a+)+$",
    };
    let surfacedBanner = null as string | null;
    let surfacedFieldErrs: ChallengeFieldErrors = {};
    const guard = new SingleFlightOperationGuard();

    const failOutcome = await executeChallengeEditSave({
      challengeId: "ch-101",
      draft: userUnsavedDraft,
      guard,
      isCurrentChallenge: () => true,
      updateChallengeApi: async () => {
        throw {
          status: 400,
          message: "Invalid or unsafe flag_format_regex: nested quantifier rejected",
        };
      },
      onSavingChange: () => undefined,
      onErrorChange: (banner, errs) => {
        surfacedBanner = banner;
        surfacedFieldErrs = errs;
      },
      onSaved: (upd) => {
        persisted = upd;
      },
    });

    assertEqual(failOutcome.status, "failed", "failed PATCH returns failed status");
    assertEqual(persisted.title, "Original Title", "persisted challenge state unchanged on error");
    assertEqual(
      userUnsavedDraft.title,
      "Unsaved Edited Title",
      "user unsaved draft preserved on API failure",
    );
    assert(
      surfacedBanner !== null && surfacedBanner.includes("nested quantifier"),
      "API validation error banner surfaced",
    );
    assert(
      Boolean(surfacedFieldErrs.flag_format_regex),
      "flag_format_regex field error populated",
    );
    assertEqual(guard.isBusy("edit:ch-101"), false, "lock released after failure so retry works");
  }
  passed += 1;

  // 14: Switching challenges invalidates in-flight edit response (cannot overwrite Challenge B) + blocks duplicate clicks
  {
    let activeChallengeId = "ch-A";
    let appliedChallenge = makeChallengeModel({ id: "ch-B", title: "Challenge B Clean" });
    let resolvePatchA = null as ((ch: Challenge) => void) | null;
    let apiCalls = 0;
    const guard = new SingleFlightOperationGuard();
    const draftA = {
      ...buildChallengeDraftFromModel(makeChallengeModel({ id: "ch-A", title: "Old Ch A" })),
      title: "Edited Ch A",
    };

    const p1 = executeChallengeEditSave({
      challengeId: "ch-A",
      draft: draftA,
      guard,
      isCurrentChallenge: () => activeChallengeId === "ch-A",
      updateChallengeApi: () => {
        apiCalls += 1;
        return new Promise<Challenge>((resolve) => {
          resolvePatchA = resolve;
        });
      },
      onSavingChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: (upd) => {
        appliedChallenge = upd;
      },
    });

    // Duplicate concurrent click while p1 is in-flight
    const dup = await executeChallengeEditSave({
      challengeId: "ch-A",
      draft: draftA,
      guard,
      isCurrentChallenge: () => activeChallengeId === "ch-A",
      updateChallengeApi: async () => {
        apiCalls += 1;
        return makeChallengeModel({ id: "ch-A" });
      },
      onSavingChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "duplicate concurrent edit submission blocked");
    assertEqual(apiCalls, 1, "only one PATCH request sent");

    // Switch workspace from ch-A to ch-B before ch-A PATCH resolves
    activeChallengeId = "ch-B";
    guard.reset();
    assert(resolvePatchA !== null, "captured ch-A resolver");
    resolvePatchA!(makeChallengeModel({ id: "ch-A", title: "Edited Ch A" }));

    const staleOutcome = await p1;
    assertEqual(staleOutcome.status, "stale", "in-flight ch-A edit marked stale after switch");
    assertEqual(
      appliedChallenge.id,
      "ch-B",
      "Challenge B state was NOT overwritten by Challenge A edit response",
    );
    assertEqual(appliedChallenge.title, "Challenge B Clean", "Challenge B title intact");
  }
  passed += 1;

  return passed;
}

export function runChallengeFilterAndTagTests(): number {
  let passed = 0;

  // 7 & 8: Difficulty filter and Tag filter send exact API query parameters
  {
    const diffOnly = {
      ...createDefaultChallengeFilters(),
      difficulty: "insane",
    };
    assertEqual(hasActiveChallengeFilters(diffOnly), true, "difficulty marks filters active");
    assertEqual(
      buildChallengesListPath(toChallengeListApiParams(diffOnly)),
      "/api/v1/challenges?difficulty=insane",
      "difficulty filter query string",
    );

    const tagOnly = {
      ...createDefaultChallengeFilters(),
      tag: "  #RSA  ",
    };
    assertEqual(hasActiveChallengeFilters(tagOnly), true, "tag marks filters active");
    assertEqual(
      buildChallengesListPath(toChallengeListApiParams(tagOnly)),
      "/api/v1/challenges?tag=rsa",
      "tag filter strips leading # and normalizes lowercase",
    );
  }
  passed += 1;

  // 9 & 10: Combined filters compose cleanly and Reset Filters restores normal unfiltered URL
  {
    const combined = {
      search: "  broadcast  ",
      category: "crypto",
      difficulty: "hard",
      tag: "CRT",
      status: "investigating",
      includeArchived: true,
    };
    assertEqual(
      buildChallengesListPath(toChallengeListApiParams(combined)),
      "/api/v1/challenges?category=crypto&status=investigating&difficulty=hard&tag=crt&q=broadcast&include_archived=true",
      "all combined filters reflected in API URL",
    );

    const reset = createDefaultChallengeFilters();
    assertEqual(hasActiveChallengeFilters(reset), false, "reset filters marks active=false");
    assertEqual(
      buildChallengesListPath(toChallengeListApiParams(reset)),
      "/api/v1/challenges",
      "reset filters restores clean /api/v1/challenges request",
    );
    const summary = computeChallengePageSummary(120, 50, 1, 50);
    assertEqual(summary.totalPages, 3, "3 pages for 120 challenges");
    assertEqual(summary.startIndex, 51, "page 2 starts at 51");
    assertEqual(summary.endIndex, 100, "page 2 ends at 100");
    assertEqual(summary.canPrevious, true, "can go previous");
    assertEqual(summary.canNext, true, "can go next");
  }
  passed += 1;

  return passed;
}

export async function runHintManagementTests(): Promise<number> {
  let passed = 0;

  const baseHint: ChallengeHint = {
    id: "hint-1",
    challenge_id: "ch-101",
    title: "Check modulus GCD",
    content: "Compare moduli across ciphertexts.",
    cost_points: 50,
    is_unlocked: true,
    created_at: "2026-11-28T00:00:00Z",
  };

  // 11: Edit hint content while preserving unlock cost, status, and challenge scoping
  {
    const draft = {
      ...buildHintDraftFromModel(baseHint),
      content: "Updated: run batch GCD across all PEM public keys.",
    };
    const guard = new SingleFlightOperationGuard();
    let capturedPayload = null as Record<string, unknown> | null;
    let hintsList = [baseHint];

    const res = await executeHintEditSave({
      challengeId: "ch-101",
      hintId: "hint-1",
      draft,
      guard,
      isCurrentChallenge: () => true,
      updateHintApi: async (_cid, _hid, payload) => {
        capturedPayload = payload as unknown as Record<string, unknown>;
        return {
          ...baseHint,
          title: payload.title,
          content: payload.content ?? null,
          cost_points: payload.cost_points,
          is_unlocked: payload.is_unlocked,
        };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: (updated) => {
        hintsList = mergeHintIntoList(hintsList, updated, "ch-101");
      },
    });

    assertEqual(res.status, "saved", "hint edit saved");
    assert(capturedPayload !== null, "hint PATCH payload captured");
    assertEqual(capturedPayload!["cost_points"], 50, "unlock cost_points preserved");
    assertEqual(capturedPayload!["is_unlocked"], true, "is_unlocked preserved");
    assertEqual(
      hintsList[0]!.content,
      "Updated: run batch GCD across all PEM public keys.",
      "hint list updated after persistence",
    );

    // Cross-challenge hint response cannot merge into another challenge's list
    const crossHint: ChallengeHint = { ...baseHint, challenge_id: "ch-other", content: "cross" };
    const protectedList = mergeHintIntoList(hintsList, crossHint, "ch-101");
    assertEqual(
      protectedList[0]!.content,
      "Updated: run batch GCD across all PEM public keys.",
      "cross-challenge hint rejected by mergeHintIntoList",
    );
  }
  passed += 1;

  // 12, 13 & 14 (for Hints): Failed hint edit preserves unsaved input, blocks duplicate clicks, and rejects stale switch
  {
    const unsavedHintDraft = {
      ...buildHintDraftFromModel(baseHint),
      content: "Unsaved operator hint edit",
    };
    let surfacedErr = null as string | null;
    const guard = new SingleFlightOperationGuard();

    const failRes = await executeHintEditSave({
      challengeId: "ch-101",
      hintId: "hint-1",
      draft: unsavedHintDraft,
      guard,
      isCurrentChallenge: () => true,
      updateHintApi: async () => {
        throw { status: 500, message: "Database write conflict" };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: (m) => {
        surfacedErr = m;
      },
      onSaved: () => undefined,
    });
    assertEqual(failRes.status, "failed", "hint API error reports failed");
    assertEqual(surfacedErr, "Database write conflict", "hint error surfaced");
    assertEqual(
      unsavedHintDraft.content,
      "Unsaved operator hint edit",
      "unsaved hint input preserved on failure",
    );

    // Duplicate click + challenge switch isolation
    let activeCid = "ch-101";
    let resolveHint = null as ((h: ChallengeHint) => void) | null;
    let calls = 0;
    const inFlight = executeHintEditSave({
      challengeId: "ch-101",
      hintId: "hint-1",
      draft: unsavedHintDraft,
      guard,
      isCurrentChallenge: () => activeCid === "ch-101",
      updateHintApi: () => {
        calls += 1;
        return new Promise<ChallengeHint>((r) => {
          resolveHint = r;
        });
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });

    const dup = await executeHintEditSave({
      challengeId: "ch-101",
      hintId: "hint-1",
      draft: unsavedHintDraft,
      guard,
      isCurrentChallenge: () => activeCid === "ch-101",
      updateHintApi: async () => {
        calls += 1;
        return baseHint;
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "duplicate hint save click prevented");
    assertEqual(calls, 1, "single PATCH sent");

    activeCid = "ch-202";
    guard.reset();
    resolveHint!(baseHint);
    const staleRes = await inFlight;
    assertEqual(staleRes.status, "stale", "stale hint response discarded after challenge switch");
  }
  passed += 1;

  // 15 (R0.4 QA-C-03): Concealed locked hint (content: null), unlock flow, error handling, & non-destructive locked edit
  {
    const concealedHint: ChallengeHint = {
      id: "hint-locked-1",
      challenge_id: "ch-101",
      title: "Locked Spoiler",
      content: null,
      cost_points: 75,
      is_unlocked: false,
      created_at: "2026-12-03T00:00:00Z",
    };

    const lockedEditDraft = {
      ...buildHintDraftFromModel(concealedHint),
      title: "Locked Spoiler (Renamed)",
    };
    assertEqual(lockedEditDraft.preserveLockedContent, true, "concealed hint marks preserveLockedContent");
    const guard = new SingleFlightOperationGuard();
    let capturedPatch: Record<string, unknown> | null = null;
    await executeHintEditSave({
      challengeId: "ch-101",
      hintId: "hint-locked-1",
      draft: lockedEditDraft,
      guard,
      isCurrentChallenge: () => true,
      updateHintApi: async (_cid, _hid, payload) => {
        capturedPatch = payload as unknown as Record<string, unknown>;
        return { ...concealedHint, title: payload.title };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });
    assert(capturedPatch !== null && !("content" in capturedPatch), "untouched concealed content omitted from PATCH");

    let hintsState: ChallengeHint[] = [concealedHint];
    let unlockErr: string | null = null;
    const unlockFail = await executeHintUnlock({
      challengeId: "ch-101",
      hintId: "hint-locked-1",
      guard,
      isCurrentChallenge: () => true,
      unlockHintApi: async () => {
        throw { status: 403, message: "Not authorized to access this challenge" };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: (m) => {
        unlockErr = m;
      },
      onUnlocked: (upd) => {
        hintsState = mergeHintIntoList(hintsState, upd, "ch-101");
      },
    });
    assertEqual(unlockFail.status, "failed", "unlock failure reported");
    assertEqual(unlockErr, "Not authorized to access this challenge", "unlock error surfaced visibly");
    assertEqual(hintsState[0]!.content, null, "hint remains concealed after failed unlock");

    const unlockOk = await executeHintUnlock({
      challengeId: "ch-101",
      hintId: "hint-locked-1",
      guard,
      isCurrentChallenge: () => true,
      unlockHintApi: async () => ({
        ...concealedHint,
        is_unlocked: true,
        content: "Inspect trailing zlib stream at 0x410",
      }),
      onBusyKeyChange: () => undefined,
      onErrorChange: (m) => {
        unlockErr = m;
      },
      onUnlocked: (upd) => {
        hintsState = mergeHintIntoList(hintsState, upd, "ch-101");
      },
    });
    assertEqual(unlockOk.status, "saved", "unlock succeeded");
    assertEqual(unlockErr, null, "unlock error cleared on success");
    assertEqual(hintsState[0]!.is_unlocked, true, "hint marked unlocked");
    assertEqual(
      hintsState[0]!.content,
      "Inspect trailing zlib stream at 0x410",
      "revealed hint content populated",
    );
  }
  passed += 1;

  // QA-C-04: Workspace status selector busy guard and dedicated archive path
  {
    const guard = new SingleFlightOperationGuard();
    let patchCalls = 0;
    let archiveCalls = 0;
    const busyTrace: boolean[] = [];
    let resolveArchive = null as ((ch: Challenge) => void) | null;

    const pArch = executeChallengeStatusTransition({
      challengeId: "ch-status-1",
      nextStatus: "archived",
      guard,
      isCurrentChallenge: () => true,
      updateChallengeApi: async () => {
        patchCalls += 1;
        return makeChallengeModel({ id: "ch-status-1" });
      },
      archiveChallengeApi: () => {
        archiveCalls += 1;
        return new Promise<Challenge>((resolve) => {
          resolveArchive = resolve;
        });
      },
      onBusyChange: (b) => busyTrace.push(b),
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });

    const dup = await executeChallengeStatusTransition({
      challengeId: "ch-status-1",
      nextStatus: "investigating",
      guard,
      isCurrentChallenge: () => true,
      updateChallengeApi: async () => {
        patchCalls += 1;
        return makeChallengeModel({ id: "ch-status-1" });
      },
      archiveChallengeApi: async () => {
        archiveCalls += 1;
        return makeChallengeModel({ id: "ch-status-1", status: "archived" });
      },
      onBusyChange: (b) => busyTrace.push(b),
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "concurrent status transition blocked while in flight");
    assertEqual(archiveCalls, 1, "archived selection routes through POST /archive");
    assertEqual(patchCalls, 0, "PATCH not used for duplicate or archive selection");

    resolveArchive!(makeChallengeModel({ id: "ch-status-1", status: "archived" }));
    const resArch = await pArch;
    assertEqual(resArch.status, "saved", "archive status transition completed");
    assertEqual(busyTrace[0], true, "busy guard set true before request");
    assertEqual(busyTrace[busyTrace.length - 1], false, "busy guard cleared in finally");

    const resUnarch = await executeChallengeStatusTransition({
      challengeId: "ch-status-1",
      nextStatus: "investigating",
      guard,
      isCurrentChallenge: () => true,
      updateChallengeApi: async (_cid, payload) => {
        patchCalls += 1;
        assertEqual(payload.status, "investigating", "PATCH carries target non-archived status");
        return makeChallengeModel({ id: "ch-status-1", status: "investigating" });
      },
      archiveChallengeApi: async () => {
        archiveCalls += 1;
        return makeChallengeModel({ id: "ch-status-1", status: "archived" });
      },
      onBusyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaved: () => undefined,
    });
    assertEqual(resUnarch.status, "saved", "non-archived transition routes through PATCH");
    assertEqual(patchCalls, 1, "PATCH invoked once for unarchive");
  }
  passed += 1;

  return passed;
}

async function runAllChallengeManagementTests(): Promise<void> {
  const countA = runChallengeCreateTests();
  const countB = await runChallengeEditTests();
  const countC = runChallengeFilterAndTagTests();
  const countD = await runHintManagementTests();
  const total = countA + countB + countC + countD;
  if (typeof console !== "undefined") {
    console.log(
      `challengeManagementState unit tests passed: ${total}/${total} (Checkpoints A:${countA}, B:${countB}, C:${countC}, D:${countD})`,
    );
  }
}

void runAllChallengeManagementTests();

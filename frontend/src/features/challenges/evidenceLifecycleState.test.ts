import type { ChallengeFile, FindingItem, JobItem, MaskedFlag, NoteItem } from "../../types/api";
import {
  createExplicitLogoutAppSnapshot,
  createSessionExpiredAppSnapshot,
} from "../auth/sessionExpiryState";
import { SingleFlightOperationGuard } from "./challengeManagementState";
import {
  buildFindingDraftFromModel,
  buildNoteDraftFromModel,
  buildSelectableFindingJobs,
  clearRevealedFlagsState,
  createEmptyFindingDraft,
  createEmptyManualFlagDraft,
  createEmptyNoteDraft,
  deriveFindingDisplayMetadata,
  deriveFlagCardPresentation,
  detachDeletedFileFromFindingDraft,
  executeScopedFindingMutation,
  hideRevealedFlagValue,
  mergeFindingIntoList,
  mergeNoteIntoList,
  setRevealedFlagValue,
  shouldOfferRevertSolvedChallenge,
  syncPristineFindingDraftCategory,
  validateFindingFormDraft,
  validateManualFlagDraft,
  validateNoteFormDraft,
} from "./evidenceLifecycleState";
import {
  WorkspaceAsyncTracker,
  createResetWorkspaceStateSnapshot,
  unwrapScopedChallengeData,
} from "./workspaceHexState";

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

export async function runEvidenceLifecycleTests(): Promise<number> {
  let passed = 0;

  // Subgroup A (P1-3A): Finding draft validation, attribution checks, and metadata resolution
  {
    const fileIds = new Set(["file-1"]);
    const jobIds = new Set(["job-1"]);

    const empty = createEmptyFindingDraft("crypto", null);
    assertEqual(empty.fileId, "", "default draft does not silently bind a file");

    const badTitle = validateFindingFormDraft({ ...empty, title: "   " }, fileIds, jobIds);
    assertEqual(badTitle.ok, false, "blank finding title rejected");

    const badFile = validateFindingFormDraft(
      { ...empty, title: "Offset", fileId: "foreign-file" },
      fileIds,
      jobIds,
    );
    assertEqual(badFile.ok, false, "foreign file_id rejected");

    const badJob = validateFindingFormDraft(
      { ...empty, title: "Job hit", jobId: "foreign-job" },
      fileIds,
      jobIds,
    );
    assertEqual(badJob.ok, false, "foreign job_id rejected");

    const badJson = validateFindingFormDraft(
      { ...empty, title: "JSON", evidenceJsonText: "{unclosed" },
      fileIds,
      jobIds,
    );
    assertEqual(badJson.ok, false, "malformed evidence JSON rejected cleanly");

    const valid = validateFindingFormDraft(
      {
        title: "  RSA small e  ",
        category: "crypto",
        severity: "high",
        confidence: "hypothesis",
        content: "Observed e=3",
        fileId: "file-1",
        jobId: "job-1",
        evidenceJsonText: '{"e": 3}',
      },
      fileIds,
      jobIds,
    );
    assertEqual(valid.ok, true, "valid finding draft accepted");
    if (valid.ok) {
      assertEqual(valid.payload.title, "RSA small e", "title trimmed");
      assertEqual(valid.payload.confidence, "hypothesis", "confidence preserved");
      assertEqual(valid.payload.file_id, "file-1", "file_id attributed");
      assertEqual(valid.payload.job_id, "job-1", "job_id attributed");
    }

    const sampleFinding: FindingItem = {
      id: "fd-1",
      challenge_id: "ch-1",
      file_id: "file-1",
      job_id: "job-1",
      title: "Header match",
      category: "forensics",
      severity: "high",
      confidence: "confirmed",
      content: "Details",
      evidence_json: { offset: 512 },
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:01:00Z",
    };
    const rebuilt = buildFindingDraftFromModel(sampleFinding);
    assertEqual(rebuilt.fileId, "file-1", "edit draft preserves linked file_id");
    assertEqual(rebuilt.jobId, "job-1", "edit draft preserves linked job_id");
    assert(rebuilt.evidenceJsonText.includes("512"), "edit draft preserves evidence_json");

    const files: ChallengeFile[] = [
      {
        id: "file-1",
        challenge_id: "ch-1",
        parent_file_id: null,
        original_filename: "capture.pcap",
        sha256: "a".repeat(64),
        md5: "b".repeat(32),
        sha1: "c".repeat(40),
        size_bytes: 256,
        detected_mime: "application/vnd.tcpdump.pcap",
        magic_description: "pcap",
        is_extracted_child: false,
        is_notable: false,
        created_at: "2026-11-29T00:00:00Z",
      },
    ];
    const jobs: JobItem[] = [
      {
        id: "job-1",
        challenge_id: "ch-1",
        file_id: "file-1",
        tool_id: "tshark",
        worker_profile: "heavy",
        status: "succeeded",
        params_json: {},
        equivalent_cli: "tshark",
        exit_code: 0,
        stdout_preview: "",
        stderr_preview: "",
        is_truncated: false,
        error_message: null,
        started_at: null,
        finished_at: null,
        created_at: "2026-11-29T00:00:00Z",
        artifacts: [],
      },
    ];
    const meta = deriveFindingDisplayMetadata(sampleFinding, files, jobs);
    assertEqual(meta.linkedFileName, "capture.pcap", "linked filename resolved");
    assertEqual(meta.linkedJobLabel, "tshark (succeeded)", "linked job label resolved");
    assertEqual(meta.hasEvidenceJson, true, "evidence availability flagged");
    assertEqual(meta.wasUpdated, true, "updated timestamp detected");
  }
  passed += 1;

  // Subgroup A (#27, #29, #30): Duplicate save/delete blocked, failed mutation preserves local draft, stale challenge ignored
  {
    const guard = new SingleFlightOperationGuard();
    let activeChallenge = "ch-1";
    let localDraftTitle = "Unsaved local edit";
    let errorBanner = null as string | null;

    // Failed mutation leaves localDraftTitle intact
    const failRes = await executeScopedFindingMutation({
      lockKey: "edit-finding:ch-1:fd-1",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      mutateApi: async () => {
        throw new Error("Network failure during PATCH");
      },
      fallbackError: "Failed",
      onBusyKeyChange: () => undefined,
      onErrorChange: (msg) => {
        errorBanner = msg;
      },
      onSuccess: () => {
        localDraftTitle = "";
      },
    });
    assertEqual(failRes.status, "failed", "failed mutation reported");
    assertEqual(localDraftTitle, "Unsaved local edit", "unsaved local draft preserved on error");
    assertEqual(errorBanner, "Network failure during PATCH", "error banner populated");

    // Duplicate & stale challenge check
    let resolvePatch = null as ((v: FindingItem) => void) | null;
    let mergedList: FindingItem[] = [];
    const p1 = executeScopedFindingMutation<FindingItem>({
      lockKey: "edit-finding:ch-1:fd-1",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      mutateApi: () =>
        new Promise((r) => {
          resolvePatch = r;
        }),
      fallbackError: "Failed",
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSuccess: (updated) => {
        mergedList = mergeFindingIntoList(mergedList, updated, activeChallenge);
      },
    });
    const dup = await executeScopedFindingMutation({
      lockKey: "edit-finding:ch-1:fd-1",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      mutateApi: async () => ({}),
      fallbackError: "Failed",
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSuccess: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "duplicate finding mutation blocked");

    activeChallenge = "ch-2";
    guard.reset();
    resolvePatch!({
      id: "fd-1",
      challenge_id: "ch-1",
      file_id: null,
      job_id: null,
      title: "Stale",
      category: "crypto",
      severity: "low",
      confidence: "info",
      content: "",
      evidence_json: null,
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:01Z",
    });
    const staleRes = await p1;
    assertEqual(staleRes.status, "stale", "stale finding mutation suppressed after challenge switch");
    assertEqual(mergedList.length, 0, "stale finding not merged into ch-2");
  }
  passed += 1;

  // Subgroup B (P1-3B): Note validation, Markdown preservation, pin ordering, and rapid-pin lock
  {
    const blankNote = validateNoteFormDraft({ ...createEmptyNoteDraft(), title: "   " });
    assertEqual(blankNote.ok, false, "blank note title rejected");

    const md = "# Steps\n- Step 1\n```bash\nstrings bin\n```";
    const okNote = validateNoteFormDraft({
      title: "  Scratchpad  ",
      contentMarkdown: md,
      pinned: true,
    });
    assertEqual(okNote.ok, true, "valid note draft accepted");
    if (okNote.ok) {
      assertEqual(okNote.payload.title, "Scratchpad", "note title trimmed");
      assertEqual(okNote.payload.content_markdown, md, "Markdown preserved verbatim");
      assertEqual(okNote.payload.pinned, true, "pinned state preserved");
    }

    const n1: NoteItem = {
      id: "n-1",
      challenge_id: "ch-1",
      title: "Older Unpinned",
      content_markdown: "body 1",
      pinned: false,
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:05:00Z",
    };
    const n2: NoteItem = {
      id: "n-2",
      challenge_id: "ch-1",
      title: "Pinned Note",
      content_markdown: "body 2",
      pinned: true,
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:01:00Z",
    };
    const merged = mergeNoteIntoList([n1], n2, "ch-1");
    assertEqual(merged[0]!.id, "n-2", "pinned note sorted before newer unpinned note");
    const draftFromModel = buildNoteDraftFromModel(n2);
    assertEqual(draftFromModel.pinned, true, "edit draft populates pinned");
  }
  passed += 1;

  // Subgroup C (P1-3C #16-#19, #22-#24): Manual candidate/confirmed draft, lifecycle transitions, Reveal/Hide, challenge-switch & logout/expiry clearing
  {
    const defaultFlagDraft = createEmptyManualFlagDraft();
    assertEqual(
      defaultFlagDraft.status,
      "candidate",
      "manual flag creation defaults to candidate, not hardcoded confirmed",
    );
    assertEqual(defaultFlagDraft.markChallengeSolved, false, "candidate does not mark solved");

    const candVal = validateManualFlagDraft(
      { value: "  SYNTH_CAND_01  ", status: "candidate", markChallengeSolved: true },
      false,
    );
    assertEqual(candVal.ok, true, "candidate flag validated");
    if (candVal.ok) {
      assertEqual(candVal.payload.status, "candidate", "candidate status preserved");
      assertEqual(candVal.payload.mark_challenge_solved, false, "candidate forces mark_solved=false");
    }

    const confVal = validateManualFlagDraft(
      { value: "SYNTH_CONF_01", status: "confirmed", markChallengeSolved: true },
      false,
    );
    assertEqual(confVal.ok, true, "confirmed flag validated");
    if (confVal.ok) {
      assertEqual(confVal.payload.status, "confirmed", "confirmed status preserved");
      assertEqual(confVal.payload.mark_challenge_solved, true, "confirmed allows mark_solved=true");
    }

    const mkMasked = (status: string): MaskedFlag => ({
      id: "flg-1",
      challenge_id: "ch-1",
      value_masked: "CTF{***REDACTED***}",
      status,
      source_type: "manual",
      source_ref_id: null,
      confirmed_at: null,
      created_at: "2026-11-29T00:00:00Z",
    });

    // Candidate allows Confirm + Reject; Rejected requires explicit Restore Candidate before Confirm
    const candPres = deriveFlagCardPresentation(mkMasked("candidate"), null);
    assertEqual(candPres.canConfirm, true, "candidate can be confirmed");
    assertEqual(candPres.canReject, true, "candidate can be rejected");
    assertEqual(candPres.isRevealed, false, "masked by default");

    const rejPres = deriveFlagCardPresentation(mkMasked("rejected"), null);
    assertEqual(rejPres.statusTone, "danger", "rejected visually distinct");
    assertEqual(rejPres.canConfirm, false, "rejected cannot jump straight to confirmed without restore");
    assertEqual(rejPres.canRestoreCandidate, true, "rejected offers explicit Restore Candidate");

    // #22, #23, #24: Reveal -> Hide -> Challenge switch -> Logout/unmount state clearing
    const tokenValue = "SYNTH_REVEALED_TOKEN_VALUE";
    let revMap = setRevealedFlagValue({}, "ch-1", "flg-1", tokenValue);
    assertEqual(
      unwrapScopedChallengeData(revMap["flg-1"] ?? null, "ch-1"),
      tokenValue,
      "revealed in active challenge",
    );
    assertEqual(
      unwrapScopedChallengeData(revMap["flg-1"] ?? null, "ch-2"),
      null,
      "never visible under another challenge (#23)",
    );

    // Hide removes plaintext from React state map (#22)
    const afterHide = hideRevealedFlagValue(revMap, "flg-1");
    assertEqual("flg-1" in afterHide, false, "Hide removes plaintext entry from map");
    const hiddenPres = deriveFlagCardPresentation(
      mkMasked("candidate"),
      unwrapScopedChallengeData(afterHide["flg-1"] ?? null, "ch-1"),
    );
    assertEqual(hiddenPres.displayValue, "CTF{***REDACTED***}", "display reverts to masked value");

    // Challenge reset snapshot & unmount/logout clear (#23, #24)
    revMap = setRevealedFlagValue({}, "ch-1", "flg-1", tokenValue);
    const resetSnap = createResetWorkspaceStateSnapshot();
    assertEqual(Object.keys(resetSnap.revealedMap).length, 0, "challenge reset clears revealedMap");
    assertEqual(
      Object.keys(clearRevealedFlagsState()).length,
      0,
      "unmount/logout/expiry helper clears all revealed flags",
    );
  }
  passed += 1;

  // Subgroup D (P1-3D #24, #27-#30): Challenge-switch async invalidation, file-switch non-misattribution, deleted-file draft detachment, and session-expiry/logout reset
  {
    const tracker = new WorkspaceAsyncTracker();
    tracker.setActiveChallenge("ch-1");
    tracker.selectFile("file-a");

    // Explicit linked file on Finding draft stays 'file-a' even when user switches active viewer to 'file-b' (#28)
    let draft = createEmptyFindingDraft("forensics", "file-a");
    draft = { ...draft, title: "PNG IHDR anomaly" };
    tracker.selectFile("file-b");
    assertEqual(
      draft.fileId,
      "file-a",
      "switching active file in Hex/Analysis viewer does not misattribute Finding draft (#28)",
    );

    // Non-pristine draft category is not overwritten by background refresh
    assertEqual(
      syncPristineFindingDraftCategory(draft, "crypto").category,
      "forensics",
      "non-pristine draft category preserved",
    );
    assertEqual(
      syncPristineFindingDraftCategory(createEmptyFindingDraft("forensics", null), "crypto").category,
      "crypto",
      "pristine draft category syncs to challenge category",
    );

    // Deleting a file detaches open draft fileId cleanly without losing title/content
    const detached = detachDeletedFileFromFindingDraft(draft, "file-a");
    assertEqual(detached.fileId, "", "deleted file detached from open Finding draft");
    assertEqual(detached.title, "PNG IHDR anomaly", "draft title preserved when file deleted");

    // Switching challenges invalidates in-flight Note/Flag/Finding operations (#27)
    const opCh1 = tracker.beginChallengeOp("ch-1");
    assertEqual(opCh1.isCurrent(), true, "op current before challenge switch");
    tracker.setActiveChallenge("ch-2");
    assertEqual(opCh1.isCurrent(), false, "op invalidated on challenge switch (#27)");

    // Logout & 401 session expiry reset selectedChallengeId & user, unmounting Workspace and clearing revealed state (#24)
    const expSnap = createSessionExpiredAppSnapshot("dashboard", "Session expired");
    const outSnap = createExplicitLogoutAppSnapshot("dashboard");
    assertEqual(expSnap.user, null, "session expiry clears user");
    assertEqual(expSnap.selectedChallengeId, null, "session expiry unmounts challenge workspace");
    assertEqual(outSnap.user, null, "explicit logout clears user");
    assertEqual(outSnap.selectedChallengeId, null, "explicit logout unmounts challenge workspace");
  }
  passed += 1;

  // QA-F-01: Demoting or rejecting the last confirmed flag on a solved challenge surfaces revert prompt
  {
    const mkUpdated = (
      status: string,
      remainingConfirmed: number,
      challengeStatus = "solved",
    ): MaskedFlag => ({
      id: "flg-1",
      challenge_id: "ch-1",
      value_masked: "CTF{***REDACTED***}",
      status,
      source_type: "manual",
      source_ref_id: null,
      confirmed_at: null,
      created_at: "2026-11-29T00:00:00Z",
      remaining_confirmed_flags: remainingConfirmed,
      challenge_status: challengeStatus,
    });

    assertEqual(
      shouldOfferRevertSolvedChallenge({
        previousFlagStatus: "confirmed",
        updatedFlag: mkUpdated("rejected", 0, "solved"),
        currentChallengeStatus: "solved",
      }),
      true,
      "offers revert when last confirmed flag is rejected on solved challenge",
    );
    assertEqual(
      shouldOfferRevertSolvedChallenge({
        previousFlagStatus: "confirmed",
        updatedFlag: mkUpdated("candidate", 0, "solved"),
        currentChallengeStatus: "solved",
      }),
      true,
      "offers revert when last confirmed flag is demoted to candidate",
    );
    assertEqual(
      shouldOfferRevertSolvedChallenge({
        previousFlagStatus: "confirmed",
        updatedFlag: mkUpdated("rejected", 1, "solved"),
        currentChallengeStatus: "solved",
      }),
      false,
      "does not offer revert while other confirmed flags remain",
    );
    assertEqual(
      shouldOfferRevertSolvedChallenge({
        previousFlagStatus: "candidate",
        updatedFlag: mkUpdated("rejected", 0, "solved"),
        currentChallengeStatus: "solved",
      }),
      false,
      "does not trigger when previous status was candidate",
    );
    assertEqual(
      shouldOfferRevertSolvedChallenge({
        previousFlagStatus: "confirmed",
        updatedFlag: mkUpdated("rejected", 0, "investigating"),
        currentChallengeStatus: "investigating",
      }),
      false,
      "does not offer revert when challenge is not solved",
    );

    // QA-E-02: Finding linked job outside latest 50 stays selectable and validates cleanly
    const olderJobId = "11111111-1111-4111-8111-111111111111";
    const recentJob: JobItem = {
      id: "22222222-2222-4222-8222-222222222222",
      challenge_id: "ch-1",
      file_id: null,
      tool_id: "strings",
      worker_profile: "offline",
      status: "succeeded",
      params_json: null,
      equivalent_cli: "strings a.bin",
      exit_code: 0,
      stdout_preview: "",
      stderr_preview: "",
      is_truncated: false,
      error_message: null,
      started_at: null,
      finished_at: null,
      created_at: "2026-12-06T00:00:00Z",
      artifacts: [],
    };
    const selectable = buildSelectableFindingJobs([recentJob], olderJobId);
    assertEqual(selectable.options.length, 2, "includes historical job alongside recent jobs");
    assertEqual(selectable.validJobIds.has(olderJobId), true, "historical job accepted in set");
    const editValidated = validateFindingFormDraft(
      {
        title: "Preserved Old Job Finding",
        category: "forensics",
        severity: "medium",
        confidence: "confirmed",
        content: "details",
        fileId: "",
        jobId: olderJobId,
        evidenceJsonText: "",
      },
      new Set(),
      selectable.validJobIds,
    );
    assertEqual(editValidated.ok, true, "finding validation accepts historical linked job_id");
    if (editValidated.ok) {
      assertEqual(editValidated.payload.job_id, olderJobId, "payload preserves historical job_id");
    }
  }
  passed += 1;

  return passed;
}

async function main(): Promise<void> {
  const count = await runEvidenceLifecycleTests();
  if (typeof console !== "undefined") {
    console.log(`evidenceLifecycleState unit tests passed: ${count}/${count}`);
  }
}

void main();

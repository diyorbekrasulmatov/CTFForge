import type { ReportExportResponse, WriteupItem } from "../../types/api";
import { WorkspaceAsyncTracker } from "./workspaceHexState";
import {
  WriteupOperationGuard,
  buildWriteupBaselineFromApi,
  createInitialIncludeFlagOptIn,
  executeWriteupExportFlow,
  executeWriteupSaveFlow,
  isWriteupDraftDirty,
  type PersistedWriteupBaseline,
  type WriteupOpStatus,
} from "./workspaceWriteupState";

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

function makeWriteupItem(overrides: Partial<WriteupItem> = {}): WriteupItem {
  return {
    id: "wu-1",
    challenge_id: "ch-1",
    version: 1,
    title: "RSA Challenge — Writeup",
    content_markdown: "Initial saved narrative.",
    lessons_learned: "Initial lesson.",
    include_flag_explicit: false,
    is_published_kb: false,
    created_at: "2026-11-28T00:00:00Z",
    updated_at: "2026-11-28T00:00:00Z",
    ...overrides,
  };
}

export async function runWorkspaceWriteupUnitTests(): Promise<number> {
  let passed = 0;

  // 1. Dirty-state detection for unpersisted & persisted writeups
  const unpersisted = buildWriteupBaselineFromApi(null, "Crypto 101 — Writeup", "Crypto 101");
  assertEqual(
    isWriteupDraftDirty(
      { title: "Crypto 101 — Writeup", contentMarkdown: "", lessonsLearned: "" },
      unpersisted,
      "Crypto 101",
    ),
    false,
    "fresh untouched draft is clean",
  );
  assertEqual(
    isWriteupDraftDirty(
      { title: "Crypto 101 — Writeup", contentMarkdown: "New unsaved solution", lessonsLearned: "" },
      unpersisted,
      "Crypto 101",
    ),
    true,
    "typing narrative marks draft dirty",
  );
  assertEqual(
    isWriteupDraftDirty(
      { title: "Custom Title", contentMarkdown: "", lessonsLearned: "" },
      unpersisted,
      "Crypto 101",
    ),
    true,
    "editing title marks draft dirty",
  );
  passed += 1;

  // 2. Editing title/body then exporting saves via PUT first, updates version, then calls POST export & downloads
  {
    const events: string[] = [];
    let persisted: PersistedWriteupBaseline | null = unpersisted;
    const statusHistory: WriteupOpStatus[] = [];
    let exported = null as ReportExportResponse | null;
    let downloadedFile = "";
    let downloadedMd = "";
    let dbWriteup = null as WriteupItem | null;

    const guard = new WriteupOperationGuard();
    const outcome = await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "Crypto 101",
      draft: {
        title: "Crypto 101 — Wiener Attack",
        contentMarkdown: "Step 1: Continued fractions recovered d.",
        lessonsLearned: "Check small d bounds.",
        includeFlag: true,
      },
      baseline: persisted,
      guard,
      deps: {
        upsertWriteup: async (_cid, payload) => {
          events.push("PUT /writeup");
          dbWriteup = makeWriteupItem({
            version: 1,
            title: payload.title,
            content_markdown: payload.content_markdown,
            lessons_learned: payload.lessons_learned,
            include_flag_explicit: payload.include_flag_explicit,
          });
          return dbWriteup;
        },
        exportChallengeReport: async (_cid, payload) => {
          events.push("POST /report/export");
          assert(dbWriteup !== null, "DB writeup must exist BEFORE POST /report/export runs");
          return {
            filename: "crypto-101-report.md",
            included_flag: payload.include_flag,
            markdown: `# Crypto 101\n\n## Final Solution\n### ${dbWriteup!.title} (v${dbWriteup!.version})\n\n${dbWriteup!.content_markdown}\n\n## Lessons Learned\n${payload.lessons_learned ?? ""}\n`,
          };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: (st) => statusHistory.push(st),
        onErrorChange: () => undefined,
        onSaved: (_saved, nextBase) => {
          events.push(`SAVED v${nextBase.version}`);
          persisted = nextBase;
        },
        onExported: (rep) => {
          events.push("EXPORTED_STATE");
          exported = rep;
        },
        onDownload: (fname, md) => {
          events.push("DOWNLOAD");
          downloadedFile = fname;
          downloadedMd = md;
        },
      },
    });

    assertEqual(outcome.status, "completed", "dirty export completed");
    assert(outcome.status === "completed" && outcome.savedFirst === true, "savedFirst true");
    assertEqual(
      events.join(" -> "),
      "PUT /writeup -> SAVED v1 -> POST /report/export -> EXPORTED_STATE -> DOWNLOAD",
      "strict PUT -> state update -> POST -> download ordering",
    );
    assertEqual(persisted?.version, 1, "persisted baseline updated to v1");
    assert(
      downloadedMd.includes("Crypto 101 — Wiener Attack (v1)") &&
        downloadedMd.includes("Step 1: Continued fractions recovered d.") &&
        downloadedMd.includes("Check small d bounds."),
      "exported report contains exact unsaved title, narrative, and lessons_learned",
    );
    assertEqual(downloadedFile, "crypto-101-report.md", "downloaded filename");
    assert(exported !== null && exported.included_flag === true, "include_flag forwarded");
    assertEqual(statusHistory[statusHistory.length - 1], "idle", "status returned to idle");
  }
  passed += 1;

  // 3. Previously saved, unchanged writeup exports directly WITHOUT redundant PUT
  {
    const savedItem = makeWriteupItem({ version: 2 });
    const cleanBaseline = buildWriteupBaselineFromApi(savedItem, undefined, "RSA Challenge");
    const events: string[] = [];

    const outcome = await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "RSA Challenge",
      draft: {
        title: savedItem.title,
        contentMarkdown: savedItem.content_markdown,
        lessonsLearned: savedItem.lessons_learned,
        includeFlag: false,
      },
      baseline: cleanBaseline,
      guard: new WriteupOperationGuard(),
      deps: {
        upsertWriteup: async () => {
          events.push("PUT /writeup");
          return savedItem;
        },
        exportChallengeReport: async () => {
          events.push("POST /report/export");
          return { filename: "rsa.md", included_flag: false, markdown: "Initial saved narrative." };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => events.push("SAVED"),
        onExported: () => events.push("EXPORTED"),
        onDownload: () => events.push("DOWNLOAD"),
      },
    });

    assert(outcome.status === "completed" && outcome.savedFirst === false, "clean export skipped PUT");
    assertEqual(
      events.join(" -> "),
      "POST /report/export -> EXPORTED -> DOWNLOAD",
      "clean writeup skips PUT and exports directly",
    );
  }
  passed += 1;

  // 4. If PUT fails, POST export is NEVER called, error is surfaced, and local editor draft is preserved
  {
    const localDraft = {
      title: "Unsaved Important Title",
      contentMarkdown: "Critical unsaved exploit derivation...",
      lessonsLearned: "Unsaved lesson",
      includeFlag: false,
    };
    const events: string[] = [];
    let recordedError = null as string | null;

    const outcome = await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "Crypto 101",
      draft: localDraft,
      baseline: unpersisted,
      guard: new WriteupOperationGuard(),
      deps: {
        upsertWriteup: async () => {
          events.push("PUT /writeup");
          throw new Error("Database write locked");
        },
        exportChallengeReport: async () => {
          events.push("POST /report/export");
          return { filename: "stale.md", included_flag: false, markdown: "STALE" };
        },
        extractErrorMessage: (e, fb) => (e instanceof Error ? e.message : fb),
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: (err) => {
          recordedError = err;
        },
        onSaved: () => events.push("SAVED"),
        onExported: () => events.push("EXPORTED"),
        onDownload: () => events.push("DOWNLOAD"),
      },
    });

    assertEqual(outcome.status, "save_failed", "PUT failure returns save_failed");
    assertEqual(events.join(","), "PUT /writeup", "POST export and download never called on PUT failure");
    assert(
      recordedError !== null && recordedError.includes("Database write locked"),
      "actionable save error surfaced",
    );
    assertEqual(
      localDraft.contentMarkdown,
      "Critical unsaved exploit derivation...",
      "local editor contents preserved",
    );

    // Direct Save Writeup failure also preserves draft and surfaces error
    let saveOnlyErr = null as string | null;
    const saveFail = await executeWriteupSaveFlow({
      challengeId: "ch-1",
      challengeTitle: "Crypto 101",
      draft: localDraft,
      guard: new WriteupOperationGuard(),
      deps: {
        upsertWriteup: async () => {
          throw new Error("Validation error");
        },
        extractErrorMessage: (e, fb) => (e instanceof Error ? e.message : fb),
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: (err) => {
          saveOnlyErr = err;
        },
        onSaved: () => undefined,
      },
    });
    assertEqual(saveFail.status, "save_failed", "direct save failure status");
    assert(saveOnlyErr !== null && saveOnlyErr.includes("Validation error"), "direct save error message");
  }
  passed += 1;

  // 5. Repeated rapid clicks do NOT create concurrent duplicate PUT or POST exports
  {
    const guard = new WriteupOperationGuard();
    let putCalls = 0;
    let postCalls = 0;
    let resolvePut!: (w: WriteupItem) => void;

    const p1 = executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "Crypto 101",
      draft: {
        title: "Edited",
        contentMarkdown: "Body",
        lessonsLearned: "",
        includeFlag: false,
      },
      baseline: unpersisted,
      guard,
      deps: {
        upsertWriteup: () => {
          putCalls += 1;
          return new Promise<WriteupItem>((res) => {
            resolvePut = res;
          });
        },
        exportChallengeReport: async () => {
          postCalls += 1;
          return { filename: "ok.md", included_flag: false, markdown: "ok" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
      },
    });

    // Second click while p1 is still awaiting PUT
    const p2 = await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "Crypto 101",
      draft: {
        title: "Edited",
        contentMarkdown: "Body",
        lessonsLearned: "",
        includeFlag: false,
      },
      baseline: unpersisted,
      guard,
      deps: {
        upsertWriteup: async () => {
          putCalls += 1;
          return makeWriteupItem();
        },
        exportChallengeReport: async () => {
          postCalls += 1;
          return { filename: "dup.md", included_flag: false, markdown: "dup" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
      },
    });

    assertEqual(p2.status, "busy", "second concurrent click rejected cleanly");
    resolvePut(makeWriteupItem({ title: "Edited", content_markdown: "Body" }));
    const r1 = await p1;
    assertEqual(r1.status, "completed", "first click finishes cleanly");
    assertEqual(putCalls, 1, "exactly one PUT executed");
    assertEqual(postCalls, 1, "exactly one POST executed");
    assertEqual(guard.isBusy(), false, "guard unlocked after completion");
  }
  passed += 1;

  // 6. Switching challenges while saving aborts BEFORE POST export, and does not clobber new challenge lock
  {
    const tracker = new WorkspaceAsyncTracker();
    tracker.mount();
    tracker.setActiveChallenge("ch-A");
    const guard = new WriteupOperationGuard();
    const opA = tracker.beginChallengeOp("ch-A");

    let resolvePutA!: (w: WriteupItem) => void;
    let postCalledForA = false;
    let exportedForA = false;
    let downloadedForA = false;

    const flowA = executeWriteupExportFlow({
      challengeId: "ch-A",
      challengeTitle: "Challenge A",
      draft: {
        title: "ChA Title",
        contentMarkdown: "ChA Unsaved Body",
        lessonsLearned: "",
        includeFlag: false,
      },
      baseline: unpersisted,
      guard,
      deps: {
        upsertWriteup: () =>
          new Promise<WriteupItem>((res) => {
            resolvePutA = res;
          }),
        exportChallengeReport: async () => {
          postCalledForA = true;
          return { filename: "cha.md", included_flag: false, markdown: "ChA" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => opA.isCurrent(),
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => {
          exportedForA = true;
        },
        onDownload: () => {
          downloadedForA = true;
        },
      },
    });

    // User switches Workspace from ch-A to ch-B while ch-A's PUT is in flight!
    tracker.setActiveChallenge("ch-B");
    guard.resetForChallengeSwitch();
    const chBToken = guard.tryAcquire();
    assert(chBToken !== null, "ch-B can immediately acquire writeup guard after switch");

    // Now ch-A's PUT resolves late
    resolvePutA(makeWriteupItem({ challenge_id: "ch-A" }));
    const outA = await flowA;

    assertEqual(outA.status, "stale", "ch-A flow aborted as stale");
    assertEqual(postCalledForA, false, "POST export never called for stale ch-A");
    assertEqual(exportedForA, false, "ch-B exported state untouched");
    assertEqual(downloadedForA, false, "no stale file downloaded");
    assertEqual(guard.ownsToken(chBToken!), true, "stale ch-A finally block did not unlock ch-B");
    guard.release(chBToken!);
  }
  passed += 1;

  // 7 (R0.4 QA-K-02): One-time include_flag opt-in resets after success, failure, and legacy persisted true
  {
    const legacyStickyItem = makeWriteupItem({ include_flag_explicit: true });
    const hydratedBase = buildWriteupBaselineFromApi(legacyStickyItem, undefined, "RSA Challenge");
    assertEqual(hydratedBase.includeFlagExplicit, false, "legacy sticky include_flag_explicit ignored");
    assertEqual(createInitialIncludeFlagOptIn(), false, "initial opt-in defaults to false");

    let uiIncludeFlag = createInitialIncludeFlagOptIn();
    const sentExportFlags: boolean[] = [];
    const sentPutFlags: boolean[] = [];
    const guard = new WriteupOperationGuard();

    // Export #1: default redacted (includeFlag=false)
    await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "RSA Challenge",
      draft: {
        title: legacyStickyItem.title,
        contentMarkdown: legacyStickyItem.content_markdown,
        lessonsLearned: legacyStickyItem.lessons_learned,
        includeFlag: uiIncludeFlag,
      },
      baseline: hydratedBase,
      guard,
      deps: {
        upsertWriteup: async (_cid, p) => {
          sentPutFlags.push(p.include_flag_explicit);
          return legacyStickyItem;
        },
        exportChallengeReport: async (_cid, p) => {
          sentExportFlags.push(p.include_flag);
          return { filename: "r1.md", included_flag: p.include_flag, markdown: "REDACTED" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
        onResetIncludeFlag: () => {
          uiIncludeFlag = createInitialIncludeFlagOptIn();
        },
      },
    });
    assertEqual(sentExportFlags[0], false, "first export sent include_flag=false");

    // Export #2: user explicitly selects includeFlag=true for one dirty export
    uiIncludeFlag = true;
    await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "RSA Challenge",
      draft: {
        title: legacyStickyItem.title,
        contentMarkdown: "Updated narrative v2",
        lessonsLearned: legacyStickyItem.lessons_learned,
        includeFlag: uiIncludeFlag,
      },
      baseline: hydratedBase,
      guard,
      deps: {
        upsertWriteup: async (_cid, p) => {
          sentPutFlags.push(p.include_flag_explicit);
          return makeWriteupItem({ version: 2, content_markdown: "Updated narrative v2" });
        },
        exportChallengeReport: async (_cid, p) => {
          sentExportFlags.push(p.include_flag);
          return { filename: "r2.md", included_flag: p.include_flag, markdown: "WITH_FLAG" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
        onResetIncludeFlag: () => {
          uiIncludeFlag = createInitialIncludeFlagOptIn();
        },
      },
    });
    assertEqual(sentPutFlags[0], false, "PUT /writeup never persists include_flag_explicit=true");
    assertEqual(sentExportFlags[1], true, "second export sent include_flag=true");
    assertEqual(uiIncludeFlag, false, "opt-in reset to false immediately after successful export");

    // Export #3: subsequent export without new selection sends include_flag=false
    await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "RSA Challenge",
      draft: {
        title: legacyStickyItem.title,
        contentMarkdown: "Updated narrative v2",
        lessonsLearned: legacyStickyItem.lessons_learned,
        includeFlag: uiIncludeFlag,
      },
      baseline: buildWriteupBaselineFromApi(
        makeWriteupItem({ version: 2, content_markdown: "Updated narrative v2" }),
        undefined,
        "RSA Challenge",
      ),
      guard,
      deps: {
        upsertWriteup: async () => legacyStickyItem,
        exportChallengeReport: async (_cid, p) => {
          sentExportFlags.push(p.include_flag);
          return { filename: "r3.md", included_flag: p.include_flag, markdown: "REDACTED_AGAIN" };
        },
        extractErrorMessage: (_e, fb) => fb,
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
        onResetIncludeFlag: () => {
          uiIncludeFlag = createInitialIncludeFlagOptIn();
        },
      },
    });
    assertEqual(sentExportFlags[2], false, "third export defaulted back to include_flag=false");

    // Failed include-flag export ALSO resets opt-in while preserving dirty draft
    uiIncludeFlag = true;
    const dirtyDraft = {
      title: "Unsaved v3",
      contentMarkdown: "Keep this draft on failure",
      lessonsLearned: "Lesson",
      includeFlag: uiIncludeFlag,
    };
    const failExport = await executeWriteupExportFlow({
      challengeId: "ch-1",
      challengeTitle: "RSA Challenge",
      draft: dirtyDraft,
      baseline: hydratedBase,
      guard,
      deps: {
        upsertWriteup: async () => makeWriteupItem({ version: 3, title: "Unsaved v3" }),
        exportChallengeReport: async () => {
          throw new Error("Network timeout during export");
        },
        extractErrorMessage: (e, fb) => (e instanceof Error ? e.message : fb),
      },
      callbacks: {
        isCurrent: () => true,
        onStatusChange: () => undefined,
        onErrorChange: () => undefined,
        onSaved: () => undefined,
        onExported: () => undefined,
        onDownload: () => undefined,
        onResetIncludeFlag: () => {
          uiIncludeFlag = createInitialIncludeFlagOptIn();
        },
      },
    });
    assertEqual(failExport.status, "export_failed", "export failure reported");
    assertEqual(uiIncludeFlag, false, "failed include-flag export resets opt-in to false");
    assertEqual(dirtyDraft.contentMarkdown, "Keep this draft on failure", "draft preserved");
  }
  passed += 1;

  return passed;
}

void runWorkspaceWriteupUnitTests().then((count) => {
  if (typeof console !== "undefined") {
    console.log(`workspaceWriteupState unit tests passed: ${count}/${count}`);
  }
});

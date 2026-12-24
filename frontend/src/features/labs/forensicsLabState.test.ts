import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import {
  ForensicsSlotTracker,
  buildForensicsManualFlagPayload,
  deriveForensicsArchivedControls,
  deriveForensicsBootstrapError,
  evaluateForensicsPollStep,
  executeForensicsSingleFlightSave,
  resolveForensicsPinnedChallenge,
} from "./forensicsLabState";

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

async function runForensicsLabStateTests(): Promise<number> {
  let passed = 0;

  // 1. ForensicsSlotTracker isolates independent slots and invalidates all on reset
  {
    const tracker = new ForensicsSlotTracker();
    const s1 = tracker.begin("pcap_follow");
    const s2 = tracker.begin("pcap_follow");
    assertEqual(tracker.isCurrent("pcap_follow", s1), false, "superseded pcap_follow sequence rejected");
    assertEqual(tracker.isCurrent("pcap_follow", s2), true, "latest pcap_follow sequence active");

    const other = tracker.begin("other_slot");
    assertEqual(tracker.isCurrent("pcap_follow", s2), true, "other slot does not cancel pcap_follow");
    assertEqual(tracker.isCurrent("other_slot", other), true, "other slot active");

    tracker.invalidateAll();
    assertEqual(tracker.isCurrent("pcap_follow", s2), false, "invalidateAll revokes pcap_follow");
    assertEqual(tracker.isCurrent("other_slot", other), false, "invalidateAll revokes other_slot");
  }
  passed += 1;

  // 2. evaluateForensicsPollStep distinguishes active continue, timeout resume, and terminal status
  {
    assertEqual(evaluateForensicsPollStep("queued", 1, 250), "continue", "queued continues before limit");
    assertEqual(evaluateForensicsPollStep("running", 249, 250), "continue", "running continues at max-1");
    assertEqual(
      evaluateForensicsPollStep("running", 250, 250),
      "timeout_resume",
      "running transitions to timeout_resume at max attempts",
    );
    assertEqual(evaluateForensicsPollStep("succeeded", 250, 250), "terminal", "succeeded is terminal");
    assertEqual(evaluateForensicsPollStep("failed", 10, 250), "terminal", "failed is terminal");
    assertEqual(evaluateForensicsPollStep("cancelled", 1, 250), "terminal", "cancelled is terminal");
  }
  passed += 1;

  // 3. buildForensicsManualFlagPayload trims input and pins source_type='lab'
  {
    assertEqual(buildForensicsManualFlagPayload("   "), null, "whitespace-only flag returns null");
    const payload = buildForensicsManualFlagPayload("  CTF{spec_gram_flag}  ");
    assert(payload !== null, "valid flag payload built");
    assertEqual(payload!.value, "CTF{spec_gram_flag}", "flag value trimmed");
    assertEqual(payload!.status, "candidate", "status pinned to candidate");
    assertEqual(payload!.mark_challenge_solved, false, "never auto-solves challenge");
    assertEqual(payload!.source_type, "lab", "source_type set to lab");
  }
  passed += 1;

  // 4. executeForensicsSingleFlightSave deduplicates rapid clicks, drops stale results, and propagates errors
  {
    const guard = new SingleFlightOperationGuard();
    let inScope = true;
    let apiCalls = 0;
    let resolvePending = null as ((val: { id: string }) => void) | null;
    const busyHistory: (string | null)[] = [];
    const errorHistory: (string | null)[] = [];
    const successes: string[] = [];

    const first = executeForensicsSingleFlightSave({
      lockKey: "save-finding:ch-1:file-1",
      guard,
      isCurrentScope: () => inScope,
      saveApi: () => {
        apiCalls += 1;
        return new Promise<{ id: string }>((resolve) => {
          resolvePending = resolve;
        });
      },
      fallbackError: "Save failed",
      onBusyKeyChange: (k) => busyHistory.push(k),
      onErrorChange: (m) => errorHistory.push(m),
      onSuccess: (res) => successes.push(res.id),
    });

    const dup = await executeForensicsSingleFlightSave({
      lockKey: "save-finding:ch-1:file-1",
      guard,
      isCurrentScope: () => inScope,
      saveApi: async () => {
        apiCalls += 1;
        return { id: "dup" };
      },
      fallbackError: "Save failed",
      onBusyKeyChange: (k) => busyHistory.push(k),
      onErrorChange: (m) => errorHistory.push(m),
      onSuccess: (res) => successes.push(res.id),
    });

    assertEqual(dup.status, "duplicate_busy", "duplicate concurrent save rejected");
    assertEqual(apiCalls, 1, "API only invoked once while lock held");

    resolvePending!({ id: "fd-1" });
    const firstOutcome = await first;
    assertEqual(firstOutcome.status, "succeeded", "first save succeeded");
    assertEqual(successes.length, 1, "onSuccess ran once");
    assertEqual(busyHistory[busyHistory.length - 1], null, "busy key cleared after release");

    // Scope switch invalidates in-flight completion
    let resolveStale = null as ((val: { id: string }) => void) | null;
    const staleCall = executeForensicsSingleFlightSave({
      lockKey: "save-note:ch-1:file-1",
      guard,
      isCurrentScope: () => inScope,
      saveApi: () =>
        new Promise<{ id: string }>((resolve) => {
          resolveStale = resolve;
        }),
      fallbackError: "Save failed",
      onBusyKeyChange: (k) => busyHistory.push(k),
      onErrorChange: (m) => errorHistory.push(m),
      onSuccess: (res) => successes.push(res.id),
    });
    inScope = false;
    resolveStale!({ id: "stale-note" });
    const staleOutcome = await staleCall;
    assertEqual(staleOutcome.status, "stale", "stale completion dropped");
    assertEqual(successes.length, 1, "stale completion did not invoke onSuccess");

    // Failed save records error cleanly
    inScope = true;
    const failOutcome = await executeForensicsSingleFlightSave<{ id: string }>({
      lockKey: "save-note:ch-2:file-9",
      guard,
      isCurrentScope: () => inScope,
      saveApi: async () => {
        throw new Error("422 Invalid note");
      },
      fallbackError: "Fallback save error",
      onBusyKeyChange: (k) => busyHistory.push(k),
      onErrorChange: (m) => errorHistory.push(m),
      onSuccess: (res) => {
        successes.push(res.id);
      },
    });
    assertEqual(failOutcome.status, "failed", "failed save returns failed outcome");
    assertEqual(errorHistory[errorHistory.length - 1], "422 Invalid note", "error message preserved");
  }
  passed += 1;

  // 5. NEW-AUDIT-03: deriveForensicsArchivedControls disables upload, promotion, archive extract, and job launches when archived
  {
    const archived = deriveForensicsArchivedControls("archived");
    assertEqual(archived.isArchived, true, "archived status detected");
    assertEqual(archived.canUploadArtifact, false, "upload disabled when archived");
    assertEqual(archived.canPromoteChildren, false, "child promotion disabled when archived");
    assertEqual(archived.canExtractArchives, false, "archive extraction disabled when archived");
    assertEqual(archived.canSubmitJobs, false, "Binwalk/TShark job submission disabled when archived");
    assert(archived.notice !== null && archived.notice.includes("archived"), "archived notice set");

    const upperArchived = deriveForensicsArchivedControls("  ARCHIVED  ");
    assertEqual(upperArchived.isArchived, true, "case-insensitive archived status normalized");

    const active = deriveForensicsArchivedControls("investigating");
    assertEqual(active.isArchived, false, "active challenge not archived");
    assertEqual(active.canUploadArtifact, true, "upload enabled when active");
    assertEqual(active.canPromoteChildren, true, "child promotion enabled when active");
    assertEqual(active.canExtractArchives, true, "archive extraction enabled when active");
    assertEqual(active.canSubmitJobs, true, "job submission enabled when active");
    assertEqual(active.notice, null, "no archived notice when active");

    const unset = deriveForensicsArchivedControls(undefined);
    assertEqual(unset.isArchived, false, "undefined challenge status defaults to non-archived");
  }
  passed += 1;

  // 6. POST-R6-AUDIT-07 / QA-H-05: resolveForensicsPinnedChallenge rejects stale initialChallengeId clobbering
  //    and deriveForensicsBootstrapError preserves catalog failure when challenges succeed
  {
    const chA = { id: "ch-a", status: "investigating" };
    const chBArchived = { id: "ch-b", status: "archived" };

    // Stale fetchedChallenge (chA) must NOT overwrite or leak into selection when chB is active
    const pinnedStale = resolveForensicsPinnedChallenge({
      selectedChallengeId: "ch-b",
      loadedChallenges: [chA],
      fetchedChallenge: chA,
    });
    assertEqual(pinnedStale, null, "stale fetched initial challenge rejected when another challenge is active");

    // Matching fetchedChallenge (chBArchived) stays pinned even when filtered out of loadedChallenges
    const pinnedArchived = resolveForensicsPinnedChallenge({
      selectedChallengeId: "ch-b",
      loadedChallenges: [chA],
      fetchedChallenge: chBArchived,
    });
    assertEqual(pinnedArchived?.id, "ch-b", "active off-page archived challenge remains pinned");
    assertEqual(
      deriveForensicsArchivedControls(pinnedArchived?.status).isArchived,
      true,
      "archived controls accurately derived from pinned challenge",
    );

    // Loaded page takes precedence over older fetchedChallenge copy
    const chBUnarchived = { id: "ch-b", status: "investigating" };
    const pinnedFresh = resolveForensicsPinnedChallenge({
      selectedChallengeId: "ch-b",
      loadedChallenges: [chBUnarchived],
      fetchedChallenge: chBArchived,
    });
    assertEqual(pinnedFresh?.status, "investigating", "loaded page copy supersedes stale fetched copy");

    // Bootstrap error separation
    assertEqual(
      deriveForensicsBootstrapError("Catalog failed", null),
      "Catalog failed",
      "catalog error is preserved when challenge list succeeds",
    );
    assertEqual(
      deriveForensicsBootstrapError(null, "Challenges failed"),
      "Challenges failed",
      "challenges error is surfaced when catalog succeeds",
    );
    assertEqual(
      deriveForensicsBootstrapError(null, null),
      null,
      "bootstrap error clears only when both succeed",
    );
  }
  passed += 1;

  return passed;
}

void runForensicsLabStateTests().then((count) => {
  console.log(
    `forensicsLabState unit tests passed: ${count}/${count} (covering QA-H-03, QA-H-05, NEW-AUDIT-03, POST-R6-AUDIT-07)`,
  );
});

import type { DashboardSummary } from "../../types/api";
import {
  DashboardLoadController,
  deriveDashboardViewState,
  getDashboardJobBadgeTone,
  type DashboardSnapshotState,
} from "./dashboardState";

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

function makeEmptySummary(): DashboardSummary {
  return {
    counts: {
      total_challenges: 0,
      active_challenges: 0,
      solved_challenges: 0,
      total_jobs: 0,
      total_findings: 0,
      flag_candidates: 0,
      confirmed_flags: 0,
      tools_available: 5,
      tools_total: 5,
    },
    recent_challenges: [],
    recent_jobs: [],
    recent_findings: [],
  };
}

function makePopulatedSummary(totalChallenges = 4): DashboardSummary {
  return {
    counts: {
      total_challenges: totalChallenges,
      active_challenges: 3,
      solved_challenges: 1,
      total_jobs: 7,
      total_findings: 5,
      flag_candidates: 2,
      confirmed_flags: 1,
      tools_available: 5,
      tools_total: 5,
    },
    recent_challenges: [
      { id: "ch-1", title: "RSABroadcast", category: "crypto", status: "investigating" },
    ],
    recent_jobs: [
      { id: "job-1", challenge_id: "ch-1", tool_id: "strings", status: "succeeded", exit_code: 0 },
    ],
    recent_findings: [
      {
        id: "fd-1",
        challenge_id: "ch-1",
        title: "Recovered public modulus parameters",
        severity: "medium",
        confidence: "confirmed",
      },
    ],
  };
}

export async function runDashboardStateTests(): Promise<number> {
  let passed = 0;

  // 23: Initial loading state shows skeletons and hides EmptyState / error banners
  {
    const derived = deriveDashboardViewState({ summary: null, loading: true, error: null });
    assertEqual(derived.mode, "loading", "initial mode is loading");
    assertEqual(derived.showMetricSkeletons, true, "metric skeletons visible while loading");
    assertEqual(derived.showMetricValues, false, "no fake 0 metrics while loading");
    assertEqual(derived.showEmptyChallengesState, false, "EmptyState hidden while loading");
    assertEqual(derived.showErrorBanner, false, "no error banner while loading");
  }
  passed += 1;

  // 24 & 29: Populated successful response preserves real SQL-derived values
  {
    let latestState: DashboardSnapshotState = { summary: null, loading: true, error: null };
    const sqlData = makePopulatedSummary(4);
    const ctrl = new DashboardLoadController({
      fetchSummary: async () => sqlData,
      onStateChange: (s) => {
        latestState = s;
      },
    });
    await ctrl.load();

    const derived = deriveDashboardViewState(latestState);
    assertEqual(derived.mode, "populated", "mode is populated");
    assertEqual(derived.showMetricValues, true, "real SQL metrics displayed");
    assertEqual(derived.showEmptyChallengesState, false, "EmptyState hidden when populated");
    assertEqual(derived.showErrorBanner, false, "no error banner on success");
    assertEqual(latestState.summary?.counts.total_challenges, 4, "SQL total_challenges preserved");
    assertEqual(latestState.summary?.counts.confirmed_flags, 1, "SQL confirmed_flags preserved");
    assertEqual(latestState.summary?.counts.flag_candidates, 2, "SQL flag_candidates preserved");
    assertEqual(latestState.summary?.counts.tools_available, 5, "SQL tools_available preserved");
    assertEqual(latestState.summary?.recent_jobs.length, 1, "recent_jobs preserved");
    assertEqual(latestState.summary?.recent_findings.length, 1, "recent_findings preserved");
  }
  passed += 1;

  // 25: Genuine empty account state shows EmptyState + real tool counts without error banner
  {
    let latestState: DashboardSnapshotState = { summary: null, loading: true, error: null };
    const ctrl = new DashboardLoadController({
      fetchSummary: async () => makeEmptySummary(),
      onStateChange: (s) => {
        latestState = s;
      },
    });
    await ctrl.load();

    const derived = deriveDashboardViewState(latestState);
    assertEqual(derived.mode, "empty", "genuine 0-challenge account mode is empty");
    assertEqual(derived.showEmptyChallengesState, true, "EmptyState displayed on genuine empty account");
    assertEqual(derived.showMetricValues, true, "real 0/tool SQL counts displayed");
    assertEqual(latestState.summary?.counts.tools_available, 5, "real tool availability shown");
    assertEqual(derived.showErrorBanner, false, "no error banner on empty account");
  }
  passed += 1;

  // 26 & 27: API failure state does NOT show EmptyState, does not loop, and Retry succeeds cleanly
  {
    let calls = 0;
    let latestState: DashboardSnapshotState = { summary: null, loading: true, error: null };
    const ctrl = new DashboardLoadController({
      fetchSummary: async () => {
        calls += 1;
        if (calls === 1) {
          throw new Error("Database connection pool exhausted (503)");
        }
        return makePopulatedSummary(6);
      },
      onStateChange: (s) => {
        latestState = s;
      },
    });

    await ctrl.load();
    assertEqual(calls, 1, "single request made — no uncontrolled retry loop");
    const failedDerived = deriveDashboardViewState(latestState);
    assertEqual(failedDerived.mode, "error", "mode is error when initial load fails");
    assertEqual(failedDerived.showErrorBanner, true, "explicit error banner shown");
    assertEqual(failedDerived.showFatalErrorPanel, true, "error panel shown instead of EmptyState");
    assertEqual(
      failedDerived.showEmptyChallengesState,
      false,
      "EmptyState MUST NOT appear on API failure",
    );
    assertEqual(failedDerived.showMetricValues, false, "fake zero metrics hidden on initial error");
    assert(
      failedDerived.errorMessage !== null && failedDerived.errorMessage.includes("503"),
      "error message preserved",
    );

    // Operator clicks Retry -> succeeds
    await ctrl.load();
    assertEqual(calls, 2, "manual retry executed once");
    const recoveredDerived = deriveDashboardViewState(latestState);
    assertEqual(recoveredDerived.mode, "populated", "recovered to populated mode on Retry");
    assertEqual(recoveredDerived.showErrorBanner, false, "error banner cleared after Retry");
    assertEqual(latestState.summary?.counts.total_challenges, 6, "fresh SQL summary loaded");

    // Subsequent transient refresh error preserves already-loaded summary
    let failRefreshCalls = 0;
    const ctrlPreserve = new DashboardLoadController({
      fetchSummary: async () => {
        failRefreshCalls += 1;
        if (failRefreshCalls === 1) {
          return makePopulatedSummary(9);
        }
        throw new Error("Temporary network timeout");
      },
      onStateChange: (s) => {
        latestState = s;
      },
    });
    await ctrlPreserve.load();
    await ctrlPreserve.load();
    const preservedDerived = deriveDashboardViewState(latestState);
    assertEqual(latestState.summary?.counts.total_challenges, 9, "previous valid summary preserved");
    assertEqual(preservedDerived.showErrorBanner, true, "refresh error banner shown alongside data");
    assertEqual(preservedDerived.showEmptyChallengesState, false, "EmptyState still hidden");
  }
  passed += 1;

  // 28: Stale dashboard response cannot overwrite a newer request (plus unmount safety)
  {
    let resolveFirst = null as ((s: DashboardSummary) => void) | null;
    let latestState: DashboardSnapshotState = { summary: null, loading: true, error: null };
    let callIdx = 0;

    const ctrl = new DashboardLoadController({
      fetchSummary: () => {
        callIdx += 1;
        if (callIdx === 1) {
          return new Promise<DashboardSummary>((resolve) => {
            resolveFirst = resolve;
          });
        }
        return Promise.resolve(makePopulatedSummary(12));
      },
      onStateChange: (s) => {
        latestState = s;
      },
    });

    const p1 = ctrl.load();
    const p2 = ctrl.load();
    await p2;
    assertEqual(latestState.summary?.counts.total_challenges, 12, "newer request applied");

    // Resolve stale request #1 with outdated data (total_challenges=1)
    assert(resolveFirst !== null, "captured stale resolver");
    resolveFirst!(makePopulatedSummary(1));
    await p1;

    assertEqual(
      latestState.summary?.counts.total_challenges,
      12,
      "stale dashboard response ignored and did not overwrite newer state",
    );

    ctrl.dispose();
  }
  passed += 1;

  // 30 (QA-B-01): Archived-only account renders archived_only mode instead of fake "empty account"
  {
    const archivedOnlySummary: DashboardSummary = {
      counts: {
        total_challenges: 0,
        active_challenges: 0,
        solved_challenges: 0,
        archived_challenges: 2,
        total_jobs: 0,
        total_findings: 0,
        flag_candidates: 0,
        confirmed_flags: 0,
        tools_available: 5,
        tools_total: 5,
      },
      recent_challenges: [],
      recent_jobs: [],
      recent_findings: [],
    };
    const archivedDerived = deriveDashboardViewState({
      summary: archivedOnlySummary,
      loading: false,
      error: null,
    });
    assertEqual(archivedDerived.mode, "archived_only", "archived-only account mode detected");
    assertEqual(
      archivedDerived.showArchivedOnlyState,
      true,
      "archived-only summary card enabled",
    );
    assertEqual(
      archivedDerived.showEmptyChallengesState,
      false,
      "archived-only account must not masquerade as empty account",
    );
    assertEqual(archivedDerived.archivedChallengesCount, 2, "archived_challenges count preserved");

    const mixedSummary: DashboardSummary = {
      ...makePopulatedSummary(3),
      counts: {
        ...makePopulatedSummary(3).counts,
        archived_challenges: 1,
      },
    };
    const mixedDerived = deriveDashboardViewState({
      summary: mixedSummary,
      loading: false,
      error: null,
    });
    assertEqual(mixedDerived.mode, "populated", "mixed active+archived stays populated");
    assertEqual(mixedDerived.showArchivedOnlyState, false, "populated hides archived-only card");
    assertEqual(mixedDerived.archivedChallengesCount, 1, "archived count exposed on populated view");
  }
  passed += 1;

  // 31 (QA-B-03 / QA-B-04 / QA-B-05): rejected/failed job badge tone & reset() across account switch
  {
    assertEqual(getDashboardJobBadgeTone("succeeded"), "success", "succeeded -> success");
    assertEqual(getDashboardJobBadgeTone("running"), "cyan", "running -> cyan");
    assertEqual(getDashboardJobBadgeTone("queued"), "cyan", "queued -> cyan");
    assertEqual(getDashboardJobBadgeTone("cancelled"), "warn", "cancelled -> warn");
    assertEqual(getDashboardJobBadgeTone("timed_out"), "warn", "timed_out -> warn");
    assertEqual(getDashboardJobBadgeTone("failed"), "danger", "failed -> danger");
    assertEqual(getDashboardJobBadgeTone("rejected"), "danger", "rejected -> danger");

    let latestState: DashboardSnapshotState = { summary: null, loading: true, error: null };
    const ctrl = new DashboardLoadController({
      fetchSummary: async () => makePopulatedSummary(5),
      onStateChange: (s) => {
        latestState = s;
      },
    });
    await ctrl.load();
    assertEqual(latestState.summary?.counts.total_challenges, 5, "initial user summary loaded");

    ctrl.reset();
    assertEqual(latestState.summary, null, "reset clears stale user summary immediately");
    assertEqual(latestState.loading, true, "reset sets loading=true");
    assertEqual(latestState.error, null, "reset clears error");
    ctrl.dispose();
  }
  passed += 1;

  return passed;
}

async function main(): Promise<void> {
  const count = await runDashboardStateTests();
  if (typeof console !== "undefined") {
    console.log(
      `dashboardState unit tests passed: ${count}/${count} (covering P0-4D + QA-B-01 + QA-B-03/04/05)`,
    );
  }
}

void main();

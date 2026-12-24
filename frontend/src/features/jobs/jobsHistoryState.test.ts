import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import { buildJobsListPath } from "../../api/client";
import type { JobItem } from "../../types/api";
import {
  JobsRequestEpochTracker,
  applyJobsHistoryFilterChange,
  applyJobsHistoryPageOffset,
  buildJobsPollerScopeKey,
  createInitialJobsHistoryFilterState,
  deriveJobsPaginationView,
  executeSingleFlightJobAction,
  formatJobDuration,
  formatSanitizedJobParams,
  hasActiveJobsHistoryFilters,
  isJobHiddenByStatusFilter,
  mergeEnrichedPolledJob,
  resetJobsHistoryFilters,
  resolveJobChallengeTitle,
  resolveJobInputFilename,
  resolveSelectedJobAfterListLoad,
  toJobsListQueryParams,
} from "./jobsHistoryState";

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

function makeJob(overrides: Partial<JobItem> & { id: string; challenge_id: string }): JobItem {
  return {
    id: overrides.id,
    challenge_id: overrides.challenge_id,
    challenge_title: overrides.challenge_title ?? null,
    file_id: overrides.file_id !== undefined ? overrides.file_id : "file-11111111",
    file_name: overrides.file_name ?? null,
    tool_id: overrides.tool_id ?? "strings",
    worker_profile: overrides.worker_profile ?? "offline",
    status: overrides.status ?? "succeeded",
    params_json: overrides.params_json ?? { min_len: 4 },
    equivalent_cli: overrides.equivalent_cli ?? "/usr/bin/strings -n 4 -- ./target_artifact",
    exit_code: overrides.exit_code !== undefined ? overrides.exit_code : 0,
    stdout_preview: overrides.stdout_preview ?? "sample output\n",
    stderr_preview: overrides.stderr_preview ?? "",
    is_truncated: overrides.is_truncated ?? false,
    error_message: overrides.error_message ?? null,
    started_at: overrides.started_at ?? "2026-05-10T12:00:00.000Z",
    finished_at:
      overrides.finished_at !== undefined ? overrides.finished_at : "2026-05-10T12:00:02.400Z",
    created_at: overrides.created_at ?? "2026-05-10T12:00:00.000Z",
    artifacts: overrides.artifacts ?? [],
  };
}

async function runJobsHistoryStateTests(): Promise<number> {
  let passed = 0;

  // 1. Initial filter state, active detection, filter change offset reset, and query URL construction
  {
    const init = createInitialJobsHistoryFilterState(20);
    assertEqual(hasActiveJobsHistoryFilters(init), false, "initial filters inactive");
    assertEqual(
      buildJobsListPath(toJobsListQueryParams(init)),
      "/api/v1/jobs?limit=20&offset=0",
      "default listJobs URL",
    );

    const paged = applyJobsHistoryPageOffset(init, 40);
    assertEqual(paged.offset, 40, "page offset updated");

    const filtered = applyJobsHistoryFilterChange(paged, {
      status: "failed",
      toolId: "tshark",
      challengeId: "ch-99",
    });
    assertEqual(filtered.offset, 0, "filter change resets pagination offset to 0");
    assertEqual(hasActiveJobsHistoryFilters(filtered), true, "filters detected active");
    assertEqual(
      buildJobsListPath(toJobsListQueryParams(filtered)),
      "/api/v1/jobs?status=failed&tool_id=tshark&challenge_id=ch-99&limit=20&offset=0",
      "filtered listJobs URL encodes status, tool_id, and challenge_id",
    );

    const reset = resetJobsHistoryFilters(20);
    assertEqual(hasActiveJobsHistoryFilters(reset), false, "reset clears active filters");
    assertEqual(reset.offset, 0, "reset clears offset");
  }
  passed += 1;

  // 2. Bounded pagination view calculations (empty, middle page, last partial page)
  {
    const emptyPage = deriveJobsPaginationView(0, 20, 0);
    assertEqual(emptyPage.rangeStart, 0, "empty rangeStart");
    assertEqual(emptyPage.rangeEnd, 0, "empty rangeEnd");
    assertEqual(emptyPage.totalPages, 1, "empty totalPages");
    assertEqual(emptyPage.canPrev, false, "empty canPrev");
    assertEqual(emptyPage.canNext, false, "empty canNext");

    const page2 = deriveJobsPaginationView(45, 20, 20);
    assertEqual(page2.currentPage, 2, "page 2 currentPage");
    assertEqual(page2.totalPages, 3, "45 items / 20 = 3 pages");
    assertEqual(page2.rangeStart, 21, "page 2 rangeStart");
    assertEqual(page2.rangeEnd, 40, "page 2 rangeEnd");
    assertEqual(page2.canPrev, true, "page 2 canPrev");
    assertEqual(page2.canNext, true, "page 2 canNext");
    assertEqual(page2.prevOffset, 0, "page 2 prevOffset");
    assertEqual(page2.nextOffset, 40, "page 2 nextOffset");

    const page3 = deriveJobsPaginationView(45, 20, 40);
    assertEqual(page3.rangeStart, 41, "page 3 rangeStart");
    assertEqual(page3.rangeEnd, 45, "page 3 rangeEnd");
    assertEqual(page3.canNext, false, "page 3 canNext false");
  }
  passed += 1;

  // 3. Duration formatting across queued, running, sub-second, multi-second, multi-minute, and clock skew
  {
    assertEqual(formatJobDuration(null, null, "queued"), "Queued", "queued job duration label");
    assertEqual(
      formatJobDuration("2026-05-10T12:00:00.000Z", null, "running"),
      "Running...",
      "running job duration label",
    );
    assertEqual(
      formatJobDuration("2026-05-10T12:00:00.000Z", "2026-05-10T12:00:00.425Z", "succeeded"),
      "425 ms",
      "sub-second duration",
    );
    assertEqual(
      formatJobDuration("2026-05-10T12:00:00.000Z", "2026-05-10T12:00:02.400Z", "succeeded"),
      "2.4 s",
      "seconds duration",
    );
    assertEqual(
      formatJobDuration("2026-05-10T12:00:00.000Z", "2026-05-10T12:02:05.000Z", "succeeded"),
      "2m 5s",
      "minutes duration",
    );
    assertEqual(
      formatJobDuration("2026-05-10T12:05:00.000Z", "2026-05-10T12:00:00.000Z", "failed"),
      "-",
      "negative skew handled safely",
    );
  }
  passed += 1;

  // 4. Challenge title / input file resolution, path sanitization, and detached file handling
  {
    const map = new Map<string, string>([["ch-abc12345", "Mapped Challenge Title"]]);
    const jobWithTitle = makeJob({
      id: "j-1",
      challenge_id: "ch-abc12345",
      challenge_title: "Enriched Title",
      file_name: "capture.pcap",
    });
    assertEqual(
      resolveJobChallengeTitle(jobWithTitle, map),
      "Enriched Title",
      "prefers enriched challenge_title",
    );
    assertEqual(resolveJobInputFilename(jobWithTitle).label, "capture.pcap", "uses file_name");
    assertEqual(resolveJobInputFilename(jobWithTitle).isDetached, false, "not detached");

    const detachedJob = makeJob({
      id: "j-2",
      challenge_id: "ch-abc12345",
      challenge_title: null,
      file_id: null,
      file_name: null,
    });
    assertEqual(
      resolveJobChallengeTitle(detachedJob, map),
      "Mapped Challenge Title",
      "falls back to challenge map",
    );
    assertEqual(
      resolveJobInputFilename(detachedJob).label,
      "Detached / Removed",
      "detached file label",
    );
    assertEqual(resolveJobInputFilename(detachedJob).isDetached, true, "detached flag true");

    const sanitizedParams = formatSanitizedJobParams({
      min_len: 6,
      note: "failed at /var/lib/ctfforge/blobs/ab/secret",
    });
    assertEqual(sanitizedParams.length, 2, "sorted params length");
    assertEqual(sanitizedParams[0]?.key, "min_len", "first sorted param");
    assert(
      !(sanitizedParams[1]?.valueText ?? "").includes("/var/lib/ctfforge"),
      "filesystem path scrubbed from param display",
    );
  }
  passed += 1;

  // 5. Enriched poll merge, selected-job preservation, poller scope keys, and stale-response epoch guard
  {
    const initialList = [
      makeJob({
        id: "j-active",
        challenge_id: "ch-1",
        challenge_title: "Case One",
        file_name: "firmware.bin",
        status: "running",
        finished_at: null,
      }),
      makeJob({
        id: "j-done",
        challenge_id: "ch-2",
        challenge_title: "Case Two",
        file_name: "trace.pcap",
        status: "succeeded",
      }),
    ];

    // Poll update without optional labels preserves existing enriched labels
    const updatedFromPoll = makeJob({
      id: "j-active",
      challenge_id: "ch-1",
      challenge_title: null,
      file_name: null,
      status: "succeeded",
    });
    const merged = mergeEnrichedPolledJob(initialList, updatedFromPoll);
    assertEqual(merged[0]?.status, "succeeded", "polled status updated");
    assertEqual(merged[0]?.challenge_title, "Case One", "challenge_title preserved across merge");
    assertEqual(merged[0]?.file_name, "firmware.bin", "file_name preserved across merge");

    assertEqual(
      resolveSelectedJobAfterListLoad(merged, "j-done")?.id,
      "j-done",
      "preserves operator selection when still on page",
    );
    assertEqual(
      resolveSelectedJobAfterListLoad(merged, "j-missing")?.id,
      "j-active",
      "falls back to first job when previous selection left page",
    );
    assertEqual(
      resolveSelectedJobAfterListLoad([], "j-done"),
      null,
      "clears selection on empty list",
    );

    const s1 = createInitialJobsHistoryFilterState(20);
    const s2 = applyJobsHistoryFilterChange(s1, { status: "running" });
    assert(
      buildJobsPollerScopeKey(s1) !== buildJobsPollerScopeKey(s2),
      "poller scope key changes on filter change so stale timers are cancelled",
    );

    const tracker = new JobsRequestEpochTracker();
    const ep1 = tracker.nextEpoch();
    const ep2 = tracker.nextEpoch();
    assertEqual(tracker.isCurrent(ep1), false, "superseded filter/page request epoch ignored");
    assertEqual(tracker.isCurrent(ep2), true, "latest request epoch accepted");
    tracker.unmount();
    assertEqual(tracker.isCurrent(ep2), false, "unmounted view ignores late responses");
  }
  passed += 1;

  // 6 (QA-I-02 & QA-J-02): single-flight cancel/rerun guard and pinned rerun selection under status filter
  {
    const guard = new SingleFlightOperationGuard();
    let activeScope = "ch-1";
    let calls = 0;
    let resolveMutation = null as ((job: JobItem) => void) | null;
    const busyKeys: (string | null)[] = [];
    const succeededIds: string[] = [];

    const p1 = executeSingleFlightJobAction<JobItem>({
      lockKey: "rerun:job-1",
      guard,
      isCurrentScope: () => activeScope === "ch-1",
      actionApi: () => {
        calls += 1;
        return new Promise<JobItem>((resolve) => {
          resolveMutation = resolve;
        });
      },
      fallbackError: "Rerun failed",
      onBusyKeyChange: (k) => busyKeys.push(k),
      onErrorChange: () => {},
      onSuccess: (j) => {
        succeededIds.push(j.id);
      },
    });

    const dup = await executeSingleFlightJobAction<JobItem>({
      lockKey: "rerun:job-1",
      guard,
      isCurrentScope: () => activeScope === "ch-1",
      actionApi: async () => {
        calls += 1;
        return makeJob({ id: "job-dup", challenge_id: "ch-1" });
      },
      fallbackError: "Rerun failed",
      onBusyKeyChange: (k) => busyKeys.push(k),
      onErrorChange: () => {},
      onSuccess: (j) => {
        succeededIds.push(j.id);
      },
    });

    assertEqual(dup.status, "duplicate_busy", "duplicate rerun suppressed while in flight");
    assertEqual(calls, 1, "rerun API invoked only once");

    const pinnedNewJob = makeJob({ id: "job-2", challenge_id: "ch-1", status: "queued" });
    resolveMutation!(pinnedNewJob);
    const out = await p1;
    assertEqual(out.status, "succeeded", "first rerun resolved cleanly");
    assertEqual(succeededIds[0], "job-2", "succeeded job passed to onSuccess");
    assertEqual(busyKeys[busyKeys.length - 1], null, "busy lock released cleanly");

    // Status filter notice + pinned job fallback
    assertEqual(
      isJobHiddenByStatusFilter(pinnedNewJob, "failed"),
      true,
      "queued rerun job is hidden under status='failed' filter",
    );
    assertEqual(
      isJobHiddenByStatusFilter(pinnedNewJob, "all"),
      false,
      "all-statuses filter never hides rerun job",
    );
    const existingFailed = makeJob({ id: "job-1", challenge_id: "ch-1", status: "failed" });
    assertEqual(
      resolveSelectedJobAfterListLoad([existingFailed], "job-2", pinnedNewJob)?.id,
      "job-2",
      "pinned rerun job remains selected when filtered list omits queued job",
    );
    assertEqual(
      resolveSelectedJobAfterListLoad([], "job-2", pinnedNewJob)?.id,
      "job-2",
      "pinned rerun job remains selected even when filtered page has 0 matching rows",
    );
    activeScope = "ch-2";
    const stale = await executeSingleFlightJobAction<JobItem>({
      lockKey: "rerun:job-1",
      guard,
      isCurrentScope: () => activeScope === "ch-1",
      actionApi: async () => pinnedNewJob,
      fallbackError: "Rerun failed",
      onBusyKeyChange: () => {},
      onErrorChange: () => {},
      onSuccess: () => {},
    });
    assertEqual(stale.status, "stale", "out-of-scope action exits as stale");
  }
  passed += 1;

  return passed;
}

const count = runJobsHistoryStateTests();
if (count instanceof Promise) {
  void count.then((n) => console.log(`jobsHistoryState unit tests passed: ${n}/6`));
}

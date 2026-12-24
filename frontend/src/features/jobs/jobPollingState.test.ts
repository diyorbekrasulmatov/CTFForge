import type { JobItem } from "../../types/api";
import {
  JobPollingCoordinator,
  isJobNonTerminal,
  isJobTerminal,
  mergeJobIntoList,
  type JobPollingTimerApi,
} from "./jobPollingState";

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

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 8; i += 1) {
    await Promise.resolve();
  }
}

class FakeTimerHarness implements JobPollingTimerApi {
  private nextId = 1;
  currentTimeMs = 1_000;
  readonly scheduled = new Map<number, { fn: () => void; delayMs: number }>();

  setTimeout = (fn: () => void, delayMs: number): unknown => {
    const id = this.nextId++;
    this.scheduled.set(id, { fn, delayMs });
    return id;
  };

  clearTimeout = (handle: unknown): void => {
    if (typeof handle === "number") {
      this.scheduled.delete(handle);
    }
  };

  now = (): number => this.currentTimeMs;

  pendingCount(): number {
    return this.scheduled.size;
  }

  fireNext(advanceMs = 100): boolean {
    const firstKey = this.scheduled.keys().next().value as number | undefined;
    if (firstKey === undefined) {
      return false;
    }
    const item = this.scheduled.get(firstKey)!;
    this.scheduled.delete(firstKey);
    this.currentTimeMs += advanceMs;
    item.fn();
    return true;
  }

  async fireNextAndFlush(advanceMs = 100): Promise<boolean> {
    const fired = this.fireNext(advanceMs);
    await flushMicrotasks();
    return fired;
  }
}

function makeJob(
  id: string,
  challengeId: string,
  status: string,
  overrides?: Partial<JobItem>,
): JobItem {
  return {
    id,
    challenge_id: challengeId,
    file_id: "file-1",
    tool_id: "strings",
    worker_profile: "light",
    status,
    params_json: { min_len: 4 },
    equivalent_cli: "strings -n 4 artifact.bin",
    exit_code: status === "succeeded" || status === "completed" ? 0 : null,
    stdout_preview: status === "succeeded" ? "sample output\n" : "",
    stderr_preview: "",
    is_truncated: false,
    error_message: status === "failed" ? "Process exited with code 1" : null,
    started_at: "2026-11-28T00:00:00Z",
    finished_at: isJobTerminal(status) ? "2026-11-28T00:00:02Z" : null,
    created_at: "2026-11-28T00:00:00Z",
    artifacts: [],
    ...overrides,
  };
}

export async function runJobPollingTests(): Promise<number> {
  let passed = 0;

  // 1, 2 & 3: Queued job continues polling -> Running job continues polling -> Completed/Succeeded job stops polling
  {
    const timers = new FakeTimerHarness();
    const responses: JobItem[] = [
      makeJob("job-1", "ch-A", "queued"),
      makeJob("job-1", "ch-A", "running"),
      makeJob("job-1", "ch-A", "succeeded", { exit_code: 0, stdout_preview: "ASCII text\n" }),
    ];
    let fetchCalls = 0;
    const updates: Array<{ status: string; terminal: boolean }> = [];

    const coord = new JobPollingCoordinator({
      fetchJob: async () => {
        const next = responses[Math.min(fetchCalls, responses.length - 1)]!;
        fetchCalls += 1;
        return next;
      },
      onJobUpdate: (job, terminal) => {
        updates.push({ status: job.status, terminal });
      },
      intervalMs: 100,
      timers,
    });
    coord.setScope("ch-A", "ch-A");
    coord.trackJob(makeJob("job-1", "ch-A", "queued"));
    assertEqual(timers.pendingCount(), 1, "queued job schedules single poll timer");

    // Tick 1: still queued -> continues polling
    await timers.fireNextAndFlush(100);
    assertEqual(fetchCalls, 1, "polled queued job once");
    assertEqual(updates[0]?.status, "queued", "queued update delivered");
    assertEqual(updates[0]?.terminal, false, "queued is non-terminal");
    assertEqual(timers.pendingCount(), 1, "queued job continues polling");

    // Tick 2: running -> continues polling
    await timers.fireNextAndFlush(100);
    assertEqual(fetchCalls, 2, "polled running job");
    assertEqual(updates[1]?.status, "running", "running update delivered");
    assertEqual(updates[1]?.terminal, false, "running is non-terminal");
    assertEqual(timers.pendingCount(), 1, "running job continues polling");

    // Tick 3: succeeded -> stops polling
    await timers.fireNextAndFlush(100);
    assertEqual(fetchCalls, 3, "polled until succeeded");
    assertEqual(updates[2]?.status, "succeeded", "succeeded update delivered");
    assertEqual(updates[2]?.terminal, true, "succeeded flagged as terminal");
    assertEqual(coord.getActiveJobIds().length, 0, "no active jobs left");
    assertEqual(timers.pendingCount(), 0, "timer stopped when completed/succeeded");

    // Already terminal jobs (including 'completed') never start polling
    assertEqual(
      coord.trackJob(makeJob("job-done", "ch-A", "completed")),
      false,
      "already completed job is not polled",
    );
    assertEqual(timers.pendingCount(), 0, "no timer scheduled for terminal job");
  }
  passed += 1;

  // 4 & 5: Failed, timed_out, cancelled, and rejected jobs stop polling immediately
  {
    for (const terminalStatus of ["failed", "cancelled", "timed_out", "rejected"]) {
      const timers = new FakeTimerHarness();
      let calls = 0;
      let terminalFlag = false;
      const coord = new JobPollingCoordinator({
        fetchJob: async (id) => {
          calls += 1;
          return makeJob(id, "ch-A", terminalStatus);
        },
        onJobUpdate: (_job, isTerm) => {
          terminalFlag = isTerm;
        },
        intervalMs: 100,
        timers,
      });
      coord.setScope("ch-A", "ch-A");
      assertEqual(isJobNonTerminal("running"), true, "running non-terminal");
      coord.trackJob(makeJob(`job-${terminalStatus}`, "ch-A", "running"));
      await timers.fireNextAndFlush(100);

      assertEqual(calls, 1, `polled ${terminalStatus} once`);
      assertEqual(terminalFlag, true, `${terminalStatus} marked terminal`);
      assertEqual(coord.getActiveJobIds().length, 0, `${terminalStatus} removed from active set`);
      assertEqual(timers.pendingCount(), 0, `${terminalStatus} stopped timer`);
    }
  }
  passed += 1;

  // 6: Polling attempt limit and duration limit stop safely (and syncJobs does not restart halted jobs)
  {
    const timers = new FakeTimerHarness();
    let calls = 0;
    let timeoutMsg = null as string | null;
    const stillRunning = makeJob("job-long", "ch-A", "running");

    const coord = new JobPollingCoordinator({
      fetchJob: async () => {
        calls += 1;
        return stillRunning;
      },
      onJobUpdate: () => undefined,
      onPollTimeout: (_id, msg) => {
        timeoutMsg = msg;
      },
      intervalMs: 100,
      maxAttempts: 3,
      maxDurationMs: 60_000,
      timers,
    });
    coord.setScope("ch-A", "ch-A");
    coord.trackJob(stillRunning);

    for (let i = 0; i < 4; i += 1) {
      await timers.fireNextAndFlush(100);
    }

    assertEqual(calls, 3, "stopped at maxAttempts=3 without further fetch calls");
    assert(timeoutMsg !== null && timeoutMsg.includes("paused"), "timeout notice surfaced");
    assertEqual(coord.getActiveJobIds().length, 0, "exhausted job removed");
    assertEqual(timers.pendingCount(), 0, "no runaway timer after maxAttempts");

    // Re-syncing stale React list with running status must NOT re-trigger polling unless forced
    coord.syncJobs([stillRunning]);
    assertEqual(timers.pendingCount(), 0, "syncJobs respects halted timeout state");

    // Duration limit check
    let durTimeoutMsg = null as string | null;
    const coordDur = new JobPollingCoordinator({
      fetchJob: async () => stillRunning,
      onJobUpdate: () => undefined,
      onPollTimeout: (_id, msg) => {
        durTimeoutMsg = msg;
      },
      intervalMs: 100,
      maxAttempts: 100,
      maxDurationMs: 500,
      timers,
    });
    coordDur.setScope("ch-A", "ch-A");
    coordDur.trackJob(stillRunning, { forceRestart: true });
    await timers.fireNextAndFlush(600);
    assert(durTimeoutMsg !== null, "maxDurationMs limit halted polling safely");
    assertEqual(coordDur.getActiveJobIds().length, 0, "duration-exceeded job removed");
  }
  passed += 1;

  // 7: Unmount cleans up pending timers and ignores late in-flight responses
  {
    const timers = new FakeTimerHarness();
    let resolveLate = null as ((job: JobItem) => void) | null;
    let updateCount = 0;

    const coord = new JobPollingCoordinator({
      fetchJob: () =>
        new Promise<JobItem>((resolve) => {
          resolveLate = resolve;
        }),
      onJobUpdate: () => {
        updateCount += 1;
      },
      intervalMs: 100,
      timers,
    });
    coord.setScope("ch-A", "ch-A");
    coord.trackJob(makeJob("job-unmount", "ch-A", "running"));
    assertEqual(timers.pendingCount(), 1, "timer scheduled before unmount");

    // Fire tick so request is in-flight, then unmount before response arrives
    timers.fireNext(100);
    coord.dispose();
    assertEqual(timers.pendingCount(), 0, "unmount cleared timers");
    assert(resolveLate !== null, "captured in-flight resolver");
    resolveLate!(makeJob("job-unmount", "ch-A", "succeeded"));
    await flushMicrotasks();

    assertEqual(updateCount, 0, "unmounted coordinator ignored late job response");
    assertEqual(timers.pendingCount(), 0, "no timer rescheduled after unmount");
  }
  passed += 1;

  // 8: Challenge switch invalidates old job responses and prevents cross-challenge list corruption
  {
    const timers = new FakeTimerHarness();
    let resolveChA = null as ((job: JobItem) => void) | null;
    const receivedIds: string[] = [];

    const coord = new JobPollingCoordinator({
      fetchJob: (id) => {
        if (id === "job-A") {
          return new Promise<JobItem>((resolve) => {
            resolveChA = resolve;
          });
        }
        return Promise.resolve(makeJob(id, "ch-B", "succeeded"));
      },
      onJobUpdate: (job) => {
        receivedIds.push(`${job.challenge_id}:${job.id}:${job.status}`);
      },
      intervalMs: 100,
      timers,
    });

    coord.setScope("ch-A", "ch-A");
    coord.trackJob(makeJob("job-A", "ch-A", "running"));
    timers.fireNext(100);

    // Switch workspace to Challenge B while job-A request is still in-flight
    coord.setScope("ch-B", "ch-B");
    assertEqual(coord.getActiveJobIds().length, 0, "ch-A jobs cleared on switch to ch-B");

    resolveChA!(makeJob("job-A", "ch-A", "succeeded"));
    await flushMicrotasks();
    assertEqual(receivedIds.length, 0, "late ch-A response rejected after switching to ch-B");

    // Also verify mergeJobIntoList rejects cross-challenge payloads
    const chBList = [makeJob("job-B1", "ch-B", "running")];
    const untouched = mergeJobIntoList(chBList, makeJob("job-A", "ch-A", "succeeded"), "ch-B");
    assertEqual(untouched.length, 1, "cross-challenge job not merged into ch-B list");
    assertEqual(untouched[0]!.id, "job-B1", "ch-B job preserved");
  }
  passed += 1;

  // 9: Multiple active job cards share a single polling loop without duplicate timers or duplicate calls
  {
    const timers = new FakeTimerHarness();
    const callCounts: Record<string, number> = {};

    const coord = new JobPollingCoordinator({
      fetchJob: async (id) => {
        callCounts[id] = (callCounts[id] ?? 0) + 1;
        return makeJob(id, "ch-A", id === "job-2" ? "succeeded" : "running");
      },
      onJobUpdate: () => undefined,
      intervalMs: 100,
      timers,
    });

    coord.setScope("ch-A", "ch-A");
    const activeCards = [
      makeJob("job-1", "ch-A", "queued"),
      makeJob("job-2", "ch-A", "running"),
      makeJob("job-3", "ch-A", "succeeded"),
    ];
    // Repeated syncJobs calls (simulating React re-renders) must keep exactly 1 timer
    coord.syncJobs(activeCards);
    coord.syncJobs(activeCards);
    coord.syncJobs(activeCards);

    assertEqual(timers.pendingCount(), 1, "single shared timer across multiple job cards");
    assertEqual(coord.getActiveJobIds().length, 2, "only non-terminal jobs tracked");

    await timers.fireNextAndFlush(100);

    assertEqual(callCounts["job-1"], 1, "job-1 polled once in tick");
    assertEqual(callCounts["job-2"], 1, "job-2 polled once in tick");
    assertEqual(callCounts["job-3"] ?? 0, 0, "terminal job-3 never polled");
    assertEqual(coord.getActiveJobIds().length, 1, "job-2 removed upon succeeding; job-1 continues");
    assertEqual(timers.pendingCount(), 1, "single timer continues for remaining job-1");
  }
  passed += 1;

  // 10: API error is displayed and stops boundedly without infinite polling
  {
    const timers = new FakeTimerHarness();
    let apiAttempts = 0;
    const surfacedErrors: Array<{ msg: string; stopped: boolean }> = [];
    const runningJob = makeJob("job-err", "ch-A", "running");

    const coord = new JobPollingCoordinator({
      fetchJob: async () => {
        apiAttempts += 1;
        throw { status: 503, message: "Worker database unavailable" };
      },
      onJobUpdate: () => undefined,
      onPollError: (_id, msg, stopped) => {
        surfacedErrors.push({ msg, stopped });
      },
      intervalMs: 100,
      maxConsecutiveErrors: 2,
      timers,
    });
    coord.setScope("ch-A", "ch-A");
    coord.trackJob(runningJob);

    // First failure: surfaces error, retries once more
    await timers.fireNextAndFlush(100);
    assertEqual(apiAttempts, 1, "first attempt ran");
    assertEqual(surfacedErrors[0]?.msg, "Worker database unavailable", "error surfaced");
    assertEqual(surfacedErrors[0]?.stopped, false, "allowed one bounded retry");

    // Second consecutive failure: halts polling completely
    await timers.fireNextAndFlush(100);
    assertEqual(apiAttempts, 2, "second attempt ran");
    assertEqual(surfacedErrors[1]?.stopped, true, "polling halted after maxConsecutiveErrors=2");
    assertEqual(coord.getActiveJobIds().length, 0, "failed-poll job removed");
    assertEqual(timers.pendingCount(), 0, "no infinite retry timer scheduled");

    // Non-retryable 404 halts on the very first error
    let notFoundCalls = 0;
    const coord404 = new JobPollingCoordinator({
      fetchJob: async () => {
        notFoundCalls += 1;
        throw { status: 404, message: "Job not found" };
      },
      onJobUpdate: () => undefined,
      intervalMs: 100,
      maxConsecutiveErrors: 3,
      timers,
    });
    coord404.setScope("ch-A", "ch-A");
    coord404.trackJob(makeJob("job-missing", "ch-A", "queued"));
    await timers.fireNextAndFlush(100);
    assertEqual(notFoundCalls, 1, "404 polled once");
    assertEqual(coord404.getActiveJobIds().length, 0, "404 stopped immediately without retries");
  }
  passed += 1;

  return passed;
}

async function main(): Promise<void> {
  const count = await runJobPollingTests();
  if (typeof console !== "undefined") {
    console.log(`jobPollingState unit tests passed: ${count}/7 (covering P0-4A scenarios 1-10)`);
  }
}

void main();

import type { JobItem } from "../../types/api";

export const NON_TERMINAL_JOB_STATUSES: ReadonlySet<string> = new Set([
  "queued",
  "running",
  "pending",
]);

export const TERMINAL_JOB_STATUSES: ReadonlySet<string> = new Set([
  "succeeded",
  "completed",
  "failed",
  "timed_out",
  "cancelled",
  "rejected",
]);

export const JOB_POLL_DEFAULT_INTERVAL_MS = 750;
export const JOB_POLL_DEFAULT_MAX_ATTEMPTS = 120;
export const JOB_POLL_DEFAULT_MAX_DURATION_MS = 90_000;
export const JOB_POLL_DEFAULT_MAX_CONSECUTIVE_ERRORS = 2;

export function isJobNonTerminal(status: string | null | undefined): boolean {
  if (!status) {
    return false;
  }
  const normalized = status.trim().toLowerCase();
  if (TERMINAL_JOB_STATUSES.has(normalized)) {
    return false;
  }
  return NON_TERMINAL_JOB_STATUSES.has(normalized);
}

export function isJobTerminal(status: string | null | undefined): boolean {
  if (!status) {
    return false;
  }
  const normalized = status.trim().toLowerCase();
  return TERMINAL_JOB_STATUSES.has(normalized);
}

export function mergeJobIntoList(
  existingJobs: readonly JobItem[],
  incoming: JobItem,
  expectedChallengeId?: string | null,
): JobItem[] {
  if (expectedChallengeId && incoming.challenge_id !== expectedChallengeId) {
    return [...existingJobs];
  }
  const idx = existingJobs.findIndex((j) => j.id === incoming.id);
  if (idx === -1) {
    return [incoming, ...existingJobs];
  }
  const next = [...existingJobs];
  next[idx] = incoming;
  return next;
}

export interface JobPollingTimerApi {
  setTimeout: (fn: () => void, delayMs: number) => unknown;
  clearTimeout: (handle: unknown) => void;
  now: () => number;
}

const defaultTimerApi: JobPollingTimerApi = {
  setTimeout: (fn, delayMs) => globalThis.setTimeout(fn, delayMs),
  clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
  now: () => Date.now(),
};

interface TrackedPollEntry {
  jobId: string;
  challengeId: string;
  lastStatus: string;
  startedAtMs: number;
  attempts: number;
  consecutiveErrors: number;
  inFlight: boolean;
}

export interface JobPollingCoordinatorOptions {
  fetchJob: (jobId: string) => Promise<JobItem>;
  extractErrorInfo?: (err: unknown) => { message: string; status?: number | null };
  onJobUpdate: (job: JobItem, transitionedToTerminal: boolean) => void;
  onPollError?: (jobId: string, message: string, stoppedPolling: boolean) => void;
  onPollTimeout?: (jobId: string, message: string) => void;
  intervalMs?: number;
  maxAttempts?: number;
  maxDurationMs?: number;
  maxConsecutiveErrors?: number;
  timers?: JobPollingTimerApi;
}

function defaultExtractErrorInfo(err: unknown): { message: string; status?: number | null } {
  if (err && typeof err === "object") {
    const maybeStatus =
      "status" in err && typeof (err as { status?: unknown }).status === "number"
        ? ((err as { status: number }).status)
        : null;
    const maybeMessage =
      "message" in err && typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "Failed to poll job status";
    return { message: maybeMessage, status: maybeStatus };
  }
  return { message: "Failed to poll job status", status: null };
}

/**
 * Coordinates bounded, deduplicated polling of non-terminal jobs within an active scope
 * (either a specific challengeId in ChallengeWorkspaceView or global jobs in JobsHistoryView).
 */
export class JobPollingCoordinator {
  private readonly fetchJob: (jobId: string) => Promise<JobItem>;
  private readonly extractErrorInfo: (err: unknown) => { message: string; status?: number | null };
  private readonly onJobUpdate: (job: JobItem, transitionedToTerminal: boolean) => void;
  private readonly onPollError?: (jobId: string, message: string, stoppedPolling: boolean) => void;
  private readonly onPollTimeout?: (jobId: string, message: string) => void;
  private readonly intervalMs: number;
  private readonly maxAttempts: number;
  private readonly maxDurationMs: number;
  private readonly maxConsecutiveErrors: number;
  private readonly timers: JobPollingTimerApi;

  private mounted = true;
  private epoch = 0;
  private scopeKey = "";
  private expectedChallengeId: string | null = null;
  private tracked = new Map<string, TrackedPollEntry>();
  private haltedJobIds = new Set<string>();
  private timerHandle: unknown = null;
  private tickRunning = false;

  constructor(options: JobPollingCoordinatorOptions) {
    this.fetchJob = options.fetchJob;
    this.extractErrorInfo = options.extractErrorInfo ?? defaultExtractErrorInfo;
    this.onJobUpdate = options.onJobUpdate;
    this.onPollError = options.onPollError;
    this.onPollTimeout = options.onPollTimeout;
    this.intervalMs = Math.max(25, options.intervalMs ?? JOB_POLL_DEFAULT_INTERVAL_MS);
    this.maxAttempts = Math.max(1, options.maxAttempts ?? JOB_POLL_DEFAULT_MAX_ATTEMPTS);
    this.maxDurationMs = Math.max(100, options.maxDurationMs ?? JOB_POLL_DEFAULT_MAX_DURATION_MS);
    this.maxConsecutiveErrors = Math.max(
      1,
      options.maxConsecutiveErrors ?? JOB_POLL_DEFAULT_MAX_CONSECUTIVE_ERRORS,
    );
    this.timers = options.timers ?? defaultTimerApi;
  }

  mount(): void {
    this.mounted = true;
  }

  dispose(): void {
    this.mounted = false;
    this.epoch += 1;
    this.clearScheduledTimer();
    this.tracked.clear();
    this.haltedJobIds.clear();
    this.tickRunning = false;
  }

  setScope(scopeKey: string, expectedChallengeId: string | null = null): boolean {
    if (this.scopeKey === scopeKey && this.expectedChallengeId === expectedChallengeId) {
      return false;
    }
    this.scopeKey = scopeKey;
    this.expectedChallengeId = expectedChallengeId;
    this.epoch += 1;
    this.clearScheduledTimer();
    this.tracked.clear();
    this.haltedJobIds.clear();
    this.tickRunning = false;
    return true;
  }

  resetHaltedJobs(): void {
    this.haltedJobIds.clear();
  }

  getActiveJobIds(): string[] {
    return Array.from(this.tracked.keys());
  }

  hasScheduledTimer(): boolean {
    return this.timerHandle !== null;
  }

  trackJob(job: JobItem, options?: { forceRestart?: boolean }): boolean {
    if (!this.mounted) {
      return false;
    }
    if (this.expectedChallengeId && job.challenge_id !== this.expectedChallengeId) {
      return false;
    }
    if (options?.forceRestart) {
      this.haltedJobIds.delete(job.id);
    }
    if (!isJobNonTerminal(job.status)) {
      this.tracked.delete(job.id);
      this.haltedJobIds.delete(job.id);
      if (this.tracked.size === 0) {
        this.clearScheduledTimer();
      }
      return false;
    }
    if (this.haltedJobIds.has(job.id)) {
      return false;
    }

    const existing = this.tracked.get(job.id);
    if (existing) {
      existing.lastStatus = job.status;
      if (options?.forceRestart) {
        existing.startedAtMs = this.timers.now();
        existing.attempts = 0;
        existing.consecutiveErrors = 0;
      }
    } else {
      this.tracked.set(job.id, {
        jobId: job.id,
        challengeId: job.challenge_id,
        lastStatus: job.status,
        startedAtMs: this.timers.now(),
        attempts: 0,
        consecutiveErrors: 0,
        inFlight: false,
      });
    }

    this.ensureTimerScheduled();
    return true;
  }

  syncJobs(jobs: readonly JobItem[], options?: { forceRestart?: boolean }): void {
    if (!this.mounted) {
      return;
    }
    if (options?.forceRestart) {
      this.haltedJobIds.clear();
    }
    for (const job of jobs) {
      if (this.expectedChallengeId && job.challenge_id !== this.expectedChallengeId) {
        continue;
      }
      if (isJobNonTerminal(job.status)) {
        this.trackJob(job, options);
      } else {
        this.tracked.delete(job.id);
        this.haltedJobIds.delete(job.id);
      }
    }
    if (this.tracked.size === 0) {
      this.clearScheduledTimer();
    }
  }

  private clearScheduledTimer(): void {
    if (this.timerHandle !== null) {
      this.timers.clearTimeout(this.timerHandle);
      this.timerHandle = null;
    }
  }

  private ensureTimerScheduled(): void {
    if (!this.mounted || this.tracked.size === 0 || this.timerHandle !== null || this.tickRunning) {
      return;
    }
    const capturedEpoch = this.epoch;
    this.timerHandle = this.timers.setTimeout(() => {
      this.timerHandle = null;
      if (!this.mounted || this.epoch !== capturedEpoch) {
        return;
      }
      void this.runPollTick(capturedEpoch);
    }, this.intervalMs);
  }

  async runPollTick(capturedEpoch: number = this.epoch): Promise<void> {
    if (!this.mounted || this.epoch !== capturedEpoch || this.tickRunning) {
      return;
    }
    if (this.tracked.size === 0) {
      this.clearScheduledTimer();
      return;
    }

    this.tickRunning = true;
    const capturedScope = this.scopeKey;
    const capturedChallengeId = this.expectedChallengeId;
    const nowMs = this.timers.now();

    try {
      const entries = Array.from(this.tracked.values());
      const tasks: Promise<void>[] = [];

      for (const entry of entries) {
        if (entry.inFlight) {
          continue;
        }
        const elapsedMs = nowMs - entry.startedAtMs;
        if (entry.attempts >= this.maxAttempts || elapsedMs >= this.maxDurationMs) {
          this.tracked.delete(entry.jobId);
          this.haltedJobIds.add(entry.jobId);
          this.onPollTimeout?.(
            entry.jobId,
            "Job is still running; automatic live polling paused after reaching the safety limit. Click Refresh to check status.",
          );
          continue;
        }

        entry.inFlight = true;
        entry.attempts += 1;
        tasks.push(
          this.pollSingleEntry(entry, capturedEpoch, capturedScope, capturedChallengeId),
        );
      }

      if (tasks.length > 0) {
        await Promise.all(tasks);
      }
    } finally {
      if (this.epoch === capturedEpoch) {
        this.tickRunning = false;
        if (this.mounted && this.tracked.size > 0) {
          this.ensureTimerScheduled();
        } else {
          this.clearScheduledTimer();
        }
      }
    }
  }

  private async pollSingleEntry(
    entry: TrackedPollEntry,
    capturedEpoch: number,
    capturedScope: string,
    capturedChallengeId: string | null,
  ): Promise<void> {
    try {
      const fresh = await this.fetchJob(entry.jobId);
      if (
        !this.mounted ||
        this.epoch !== capturedEpoch ||
        this.scopeKey !== capturedScope ||
        this.expectedChallengeId !== capturedChallengeId
      ) {
        return;
      }
      if (capturedChallengeId && fresh.challenge_id !== capturedChallengeId) {
        this.tracked.delete(entry.jobId);
        return;
      }

      entry.consecutiveErrors = 0;
      const stillActive = isJobNonTerminal(fresh.status);
      if (!stillActive) {
        this.tracked.delete(entry.jobId);
        this.haltedJobIds.delete(entry.jobId);
      } else {
        entry.lastStatus = fresh.status;
      }
      this.onJobUpdate(fresh, !stillActive);
    } catch (err) {
      if (
        !this.mounted ||
        this.epoch !== capturedEpoch ||
        this.scopeKey !== capturedScope ||
        this.expectedChallengeId !== capturedChallengeId
      ) {
        return;
      }
      entry.consecutiveErrors += 1;
      const info = this.extractErrorInfo(err);
      const nonRetryable =
        info.status === 401 || info.status === 403 || info.status === 404 || info.status === 422;
      const stopNow = nonRetryable || entry.consecutiveErrors >= this.maxConsecutiveErrors;
      if (stopNow) {
        this.tracked.delete(entry.jobId);
        this.haltedJobIds.add(entry.jobId);
      }
      this.onPollError?.(entry.jobId, info.message, stopNow);
    } finally {
      entry.inFlight = false;
    }
  }
}

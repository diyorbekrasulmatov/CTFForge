import { sanitizeJobErrorMessage } from "../../components/outputDockState";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import type { JobItem, JobsListQueryParams } from "../../types/api";
import { isJobNonTerminal, mergeJobIntoList } from "./jobPollingState";

export const DEFAULT_JOBS_PAGE_LIMIT = 20;

export const ALLOWED_JOB_STATUS_FILTERS = [
  "all",
  "queued",
  "running",
  "succeeded",
  "failed",
  "timed_out",
  "cancelled",
  "rejected",
] as const;

export type JobStatusFilterValue = (typeof ALLOWED_JOB_STATUS_FILTERS)[number];

export const ALLOWED_JOB_TOOL_FILTERS = [
  "all",
  "file",
  "strings",
  "exiftool",
  "binwalk",
  "tshark",
  "readelf",
  "objdump",
  "pdfid",
  "sevenz",
  "steghide_info",
  "upx_info",
] as const;

export type JobToolFilterValue = (typeof ALLOWED_JOB_TOOL_FILTERS)[number];

export interface JobsHistoryFilterState {
  status: JobStatusFilterValue;
  toolId: JobToolFilterValue;
  challengeId: string;
  limit: number;
  offset: number;
}

export interface JobsPaginationView {
  total: number;
  limit: number;
  offset: number;
  currentPage: number;
  totalPages: number;
  rangeStart: number;
  rangeEnd: number;
  canPrev: boolean;
  canNext: boolean;
  prevOffset: number;
  nextOffset: number;
}

export function createInitialJobsHistoryFilterState(
  limit = DEFAULT_JOBS_PAGE_LIMIT,
): JobsHistoryFilterState {
  const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
  return {
    status: "all",
    toolId: "all",
    challengeId: "",
    limit: safeLimit,
    offset: 0,
  };
}

export function hasActiveJobsHistoryFilters(state: JobsHistoryFilterState): boolean {
  return (
    state.status !== "all" ||
    state.toolId !== "all" ||
    state.challengeId.trim().length > 0
  );
}

export function resetJobsHistoryFilters(
  limit = DEFAULT_JOBS_PAGE_LIMIT,
): JobsHistoryFilterState {
  return createInitialJobsHistoryFilterState(limit);
}

export function applyJobsHistoryFilterChange(
  prev: JobsHistoryFilterState,
  patch: Partial<Pick<JobsHistoryFilterState, "status" | "toolId" | "challengeId">>,
): JobsHistoryFilterState {
  return {
    ...prev,
    ...patch,
    offset: 0,
  };
}

export function applyJobsHistoryPageOffset(
  prev: JobsHistoryFilterState,
  nextOffset: number,
): JobsHistoryFilterState {
  return {
    ...prev,
    offset: Math.max(0, Math.trunc(nextOffset)),
  };
}

export function toJobsListQueryParams(state: JobsHistoryFilterState): JobsListQueryParams {
  const query: JobsListQueryParams = {
    limit: state.limit,
    offset: state.offset,
  };
  if (state.status !== "all") {
    query.status = state.status;
  }
  if (state.toolId !== "all") {
    query.toolId = state.toolId;
  }
  const cid = state.challengeId.trim();
  if (cid) {
    query.challengeId = cid;
  }
  return query;
}

export function buildJobsPollerScopeKey(state: JobsHistoryFilterState): string {
  const cid = state.challengeId.trim() || "all";
  return `global-jobs:${state.status}:${state.toolId}:${cid}:${state.limit}:${state.offset}`;
}

export function deriveJobsPaginationView(
  total: number,
  limit: number,
  offset: number,
): JobsPaginationView {
  const safeTotal = Math.max(0, Math.trunc(total));
  const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
  const safeOffset = Math.max(0, Math.trunc(offset));
  const totalPages = Math.max(1, Math.ceil(safeTotal / safeLimit));
  const currentPage = Math.min(totalPages, Math.floor(safeOffset / safeLimit) + 1);
  const rangeStart = safeTotal === 0 ? 0 : Math.min(safeTotal, safeOffset + 1);
  const rangeEnd = safeTotal === 0 ? 0 : Math.min(safeTotal, safeOffset + safeLimit);
  const canPrev = safeOffset > 0;
  const canNext = safeOffset + safeLimit < safeTotal;
  const prevOffset = Math.max(0, safeOffset - safeLimit);
  const nextOffset = safeOffset + safeLimit;
  return {
    total: safeTotal,
    limit: safeLimit,
    offset: safeOffset,
    currentPage,
    totalPages,
    rangeStart,
    rangeEnd,
    canPrev,
    canNext,
    prevOffset,
    nextOffset,
  };
}

export function formatJobDuration(
  startedAt: string | null | undefined,
  finishedAt: string | null | undefined,
  status?: string | null,
): string {
  if (!startedAt) {
    return isJobNonTerminal(status) ? "Queued" : "-";
  }
  const startMs = Date.parse(startedAt);
  if (!Number.isFinite(startMs)) {
    return "-";
  }
  if (!finishedAt) {
    return isJobNonTerminal(status) ? "Running..." : "-";
  }
  const endMs = Date.parse(finishedAt);
  if (!Number.isFinite(endMs) || endMs < startMs) {
    return "-";
  }
  const diffMs = endMs - startMs;
  if (diffMs < 1_000) {
    return `${diffMs} ms`;
  }
  if (diffMs < 60_000) {
    return `${(diffMs / 1_000).toFixed(1)} s`;
  }
  const minutes = Math.floor(diffMs / 60_000);
  const seconds = Math.round((diffMs % 60_000) / 1_000);
  return `${minutes}m ${seconds}s`;
}

export function resolveJobChallengeTitle(
  job: JobItem,
  challengesById?: ReadonlyMap<string, string>,
): string {
  const fromJob = job.challenge_title?.trim();
  if (fromJob) {
    return sanitizeJobErrorMessage(fromJob) ?? fromJob;
  }
  const fromMap = challengesById?.get(job.challenge_id)?.trim();
  if (fromMap) {
    return sanitizeJobErrorMessage(fromMap) ?? fromMap;
  }
  return `Challenge ${job.challenge_id.slice(0, 8)}`;
}

export function resolveJobInputFilename(job: JobItem): {
  label: string;
  isDetached: boolean;
} {
  const fromJob = job.file_name?.trim();
  if (fromJob) {
    return {
      label: sanitizeJobErrorMessage(fromJob) ?? fromJob,
      isDetached: false,
    };
  }
  if (job.file_id) {
    return {
      label: `Artifact ${job.file_id.slice(0, 8)}`,
      isDetached: false,
    };
  }
  return {
    label: "Detached / Removed",
    isDetached: true,
  };
}

export interface SanitizedParamEntry {
  key: string;
  valueText: string;
}

export function formatSanitizedJobParams(
  params: Record<string, unknown> | null | undefined,
): SanitizedParamEntry[] {
  if (!params || typeof params !== "object") {
    return [];
  }
  const entries: SanitizedParamEntry[] = [];
  for (const key of Object.keys(params).sort()) {
    const rawVal = params[key];
    let text: string;
    if (typeof rawVal === "string") {
      text = sanitizeJobErrorMessage(rawVal) ?? "";
    } else if (typeof rawVal === "number" || typeof rawVal === "boolean") {
      text = String(rawVal);
    } else if (rawVal === null || rawVal === undefined) {
      text = "null";
    } else {
      try {
        const serialized = JSON.stringify(rawVal);
        text = sanitizeJobErrorMessage(serialized) ?? serialized;
      } catch {
        text = "[complex]";
      }
    }
    entries.push({ key, valueText: text });
  }
  return entries;
}

export function mergeEnrichedPolledJob(
  prevJobs: readonly JobItem[],
  updated: JobItem,
): JobItem[] {
  const existing = prevJobs.find((j) => j.id === updated.id);
  const mergedItem: JobItem = existing
    ? {
        ...updated,
        challenge_title: updated.challenge_title ?? existing.challenge_title ?? null,
        file_name:
          updated.file_id !== null
            ? (updated.file_name ?? existing.file_name ?? null)
            : null,
      }
    : updated;
  return mergeJobIntoList(prevJobs, mergedItem);
}

export function isJobHiddenByStatusFilter(
  job: Pick<JobItem, "status">,
  statusFilter: JobStatusFilterValue,
): boolean {
  if (statusFilter === "all") {
    return false;
  }
  return job.status.trim().toLowerCase() !== statusFilter;
}

export async function executeSingleFlightJobAction<T>(params: {
  lockKey: string;
  guard: SingleFlightOperationGuard;
  isCurrentScope: () => boolean;
  actionApi: () => Promise<T>;
  fallbackError: string;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onSuccess: (data: T) => Promise<void> | void;
}): Promise<{ status: "duplicate_busy" | "stale" | "failed" | "succeeded"; data?: T }> {
  const {
    lockKey,
    guard,
    isCurrentScope,
    actionApi,
    fallbackError,
    onBusyKeyChange,
    onErrorChange,
    onSuccess,
  } = params;

  if (!isCurrentScope()) {
    return { status: "stale" };
  }
  const lock = guard.tryAcquire(lockKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  onBusyKeyChange(lockKey);
  onErrorChange(null);

  try {
    const data = await actionApi();
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    await onSuccess(data);
    return { status: "succeeded", data };
  } catch (err) {
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const rawMsg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string" &&
      (err as { message: string }).message.trim()
        ? (err as { message: string }).message
        : fallbackError;
    onErrorChange(sanitizeJobErrorMessage(rawMsg) ?? rawMsg);
    return { status: "failed" };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentScope()) {
        onBusyKeyChange(null);
      }
    }
  }
}

export function resolveSelectedJobAfterListLoad(
  items: readonly JobItem[],
  previousSelectedId: string | null,
  pinnedJob?: JobItem | null,
): JobItem | null {
  if (previousSelectedId) {
    const matched = items.find((j) => j.id === previousSelectedId);
    if (matched) {
      return matched;
    }
    if (pinnedJob && pinnedJob.id === previousSelectedId) {
      return pinnedJob;
    }
  }
  if (items.length === 0) {
    return null;
  }
  return items[0] ?? null;
}

export class JobsRequestEpochTracker {
  private epoch = 0;
  private mounted = true;

  mount(): void {
    this.mounted = true;
  }

  unmount(): void {
    this.mounted = false;
    this.epoch += 1;
  }

  nextEpoch(): number {
    this.epoch += 1;
    return this.epoch;
  }

  invalidate(): void {
    this.epoch += 1;
  }

  isCurrent(candidateEpoch: number): boolean {
    return this.mounted && candidateEpoch === this.epoch;
  }
}

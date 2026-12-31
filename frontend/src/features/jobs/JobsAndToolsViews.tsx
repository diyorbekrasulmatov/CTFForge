import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  FileText,
  FilterX,
  Loader2,
  Play,
  RotateCw,
  Square,
  TerminalSquare,
  Wrench,
} from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import { OutputDock } from "../../components/OutputDock";
import { sanitizeJobErrorMessage } from "../../components/outputDockState";
import {
  Badge,
  Button,
  EmptyState,
  Input,
  Panel,
  RaisedPanel,
  Skeleton,
} from "../../components/ui/Primitives";
import {
  CHALLENGE_PICKER_PAGE_SIZE,
  buildChallengePickerQueryParams,
  deriveChallengePickerNotice,
  ensureSelectedChallengePresent,
  mergeChallengePickerPages,
} from "../challenges/challengePickerState";
import {
  deriveArchivedArtifactControls,
  executeScopedArtifactDownload,
} from "../challenges/artifactLifecycleState";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import type { Challenge, JobArtifact, JobItem, ToolStatus } from "../../types/api";
import { JobPollingCoordinator, isJobNonTerminal } from "./jobPollingState";
import {
  ALLOWLISTED_TOOL_IDS,
  ALLOWLISTED_TOOL_PARAM_CATALOG,
  type AllowlistedToolId,
} from "./toolParamsState";
import {
  ALLOWED_JOB_STATUS_FILTERS,
  ALLOWED_JOB_TOOL_FILTERS,
  JobsRequestEpochTracker,
  applyJobsHistoryFilterChange,
  applyJobsHistoryPageOffset,
  buildJobsPollerScopeKey,
  createInitialJobsHistoryFilterState,
  deriveJobsPaginationView,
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
  type JobStatusFilterValue,
  type JobToolFilterValue,
  type JobsHistoryFilterState,
} from "./jobsHistoryState";
import { deriveToolsRegistryViewState, describeToolState } from "./toolsRegistryState";

export function ToolsRegistryView() {
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef(0);
  const mountedRef = useRef(true);

  const loadTools = useCallback(async () => {
    const reqId = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await api.listTools();
      if (!mountedRef.current || reqId !== reqSeqRef.current) return;
      setTools(res.items);
    } catch (err) {
      if (!mountedRef.current || reqId !== reqSeqRef.current) return;
      setError(err instanceof ApiClientError ? err.message : "Failed to load tool registry");
    } finally {
      if (mountedRef.current && reqId === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void loadTools();
    return () => {
      mountedRef.current = false;
      reqSeqRef.current += 1;
    };
  }, [loadTools]);

  const viewState = deriveToolsRegistryViewState({ tools, loading, error });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Allowlisted Security Tools</h1>
          <p className="text-xs text-slate-400">
            Typed parameter schemas enforced by runner/executor.py (shell=False, no free-form flags).
          </p>
        </div>
        <Button
          type="button"
          variant="secondary"
          disabled={loading}
          onClick={() => void loadTools()}
          className="text-xs"
        >
          <RotateCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          {loading ? "Refreshing..." : "Refresh"}
        </Button>
      </div>

      {viewState.showErrorPanel ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={loading}
            onClick={() => void loadTools()}
            className="px-3 py-1 text-xs"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      {viewState.mode === "loading" ? (
        <Skeleton className="h-40 w-full" />
      ) : viewState.showEmptyState ? (
        <EmptyState
          icon={<Wrench className="h-5 w-5 text-cyan-400" />}
          title="No allowlisted tools configured"
          description="No security tool specifications were returned by the backend registry."
          action={
            <Button type="button" variant="secondary" onClick={() => void loadTools()}>
              <RotateCw className="h-3.5 w-3.5" />
              Retry
            </Button>
          }
        />
      ) : viewState.showToolsGrid ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {tools.map((t) => {
            const toolState = describeToolState(t);
            return (
            <Panel key={t.tool_id} className="p-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Wrench className="h-4 w-4 text-cyan-400" />
                  <span className="text-sm font-semibold text-slate-100">{t.display_name}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {t.confinement_active ? (
                    <Badge tone="cyan">bwrap+seccomp</Badge>
                  ) : t.require_confinement ? (
                    <Badge tone="warn">confinement required</Badge>
                  ) : null}
                  <span data-testid={`tool-state-${t.tool_id}`}>
                    <Badge tone={toolState.tone}>{toolState.label}</Badge>
                  </span>
                </div>
              </div>
              <p className="mt-1.5 text-xs text-slate-400">{t.description}</p>
              {toolState.detail ? (
                <p className="mt-1.5 text-xs text-amber-200">{toolState.detail}</p>
              ) : null}
              <div className="mt-3 space-y-1 rounded border border-slate-800 bg-[#06090E] p-2.5 font-mono text-[11px] text-slate-300">
                <div>id: {t.tool_id} &middot; profile: {t.worker_profile}</div>
                <div>binary: {t.binary_path ?? "not found"}</div>
                <div>version: {t.version ?? "-"}</div>
                <div>
                  last successful job:{" "}
                  {t.last_succeeded_at ? new Date(t.last_succeeded_at).toLocaleString() : "none yet"}
                </div>
              </div>
              {(ALLOWLISTED_TOOL_IDS as readonly string[]).includes(t.tool_id) ? (
                <div className="mt-3 space-y-1.5">
                  <div className="text-[11px] font-medium text-slate-400">
                    Allowlisted Parameters
                  </div>
                  <div className="space-y-1">
                    {ALLOWLISTED_TOOL_PARAM_CATALOG[t.tool_id as AllowlistedToolId].map((param) => (
                      <div
                        key={param.name}
                        className="rounded border border-slate-800/80 bg-[#121A26]/60 px-2.5 py-1.5 text-[11px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-1">
                          <span className="font-mono font-semibold text-cyan-300">
                            {param.name}
                          </span>
                          <span className="font-mono text-[10px] text-slate-400">
                            {param.allowedRangeDisplay} &middot; default: {param.defaultDisplay}
                          </span>
                        </div>
                        <div className="mt-0.5 text-slate-400">{param.description}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </Panel>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}

const STATUS_LABELS: Record<JobStatusFilterValue, string> = {
  all: "All Statuses",
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  timed_out: "Timed Out",
  cancelled: "Cancelled",
  rejected: "Rejected",
};

const TOOL_LABELS: Record<JobToolFilterValue, string> = {
  all: "All Allowlisted Tools",
  file: "file (libmagic)",
  strings: "GNU strings",
  exiftool: "ExifTool",
  binwalk: "Binwalk",
  tshark: "TShark",
  readelf: "GNU readelf",
  objdump: "GNU objdump",
  pdfid: "PDFiD",
  sevenz: "7-Zip (List-Only)",
  steghide_info: "Steghide Info",
  upx_info: "UPX (Info/Integrity)",
};

function jobStatusTone(status: string): "success" | "cyan" | "warn" | "danger" {
  if (status === "succeeded") return "success";
  if (isJobNonTerminal(status)) return "cyan";
  if (status === "cancelled" || status === "timed_out") return "warn";
  return "danger";
}

export function JobsHistoryView({
  onOpenChallenge,
}: {
  onOpenChallenge?: (challengeId: string) => void;
}) {
  const [filters, setFilters] = useState<JobsHistoryFilterState>(() =>
    createInitialJobsHistoryFilterState(),
  );
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [totalJobs, setTotalJobs] = useState(0);
  const [challenges, setChallenges] = useState<Challenge[]>([]);
  const [challengesTotal, setChallengesTotal] = useState(0);
  const [challengeSearch, setChallengeSearch] = useState("");
  const [challengesLoading, setChallengesLoading] = useState(false);
  const [challengeLoadError, setChallengeLoadError] = useState<string | null>(null);
  const [selected, setSelected] = useState<JobItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionBusyKey, setActionBusyKey] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [downloadingArtifactKey, setDownloadingArtifactKey] = useState<string | null>(null);
  const [fetchedSelectedChallenge, setFetchedSelectedChallenge] = useState<{
    id: string;
    status: Challenge["status"];
  } | null>(null);

  const selectedIdRef = useRef<string | null>(null);
  const pinnedRerunJobRef = useRef<JobItem | null>(null);
  const epochTrackerRef = useRef(new JobsRequestEpochTracker());
  const challengeListReqSeqRef = useRef(0);
  const selectedFilterChallengeIdRef = useRef("");
  const [pinnedFilterChallenge, setPinnedFilterChallenge] = useState<Challenge | null>(null);
  const actionGuardRef = useRef(new SingleFlightOperationGuard());
  const artifactGuardRef = useRef(new SingleFlightOperationGuard());
  const pollerRef = useRef<JobPollingCoordinator | null>(null);
  const mountedRef = useRef(true);

  if (pollerRef.current === null) {
    pollerRef.current = new JobPollingCoordinator({
      fetchJob: (jobId) => api.getJob(jobId),
      extractErrorInfo: (err) =>
        err instanceof ApiClientError
          ? { message: err.message, status: err.status }
          : {
              message: err instanceof Error ? err.message : "Failed to poll job status",
              status: null,
            },
      onJobUpdate: (updated) => {
        setError(null);
        if (pinnedRerunJobRef.current?.id === updated.id) {
          pinnedRerunJobRef.current = {
            ...updated,
            challenge_title:
              updated.challenge_title ?? pinnedRerunJobRef.current.challenge_title ?? null,
            file_name:
              updated.file_id !== null
                ? (updated.file_name ?? pinnedRerunJobRef.current.file_name ?? null)
                : null,
          };
        }
        setJobs((prev) => mergeEnrichedPolledJob(prev, updated));
        setSelected((prev) => {
          if (selectedIdRef.current !== updated.id && prev?.id !== updated.id) {
            return prev;
          }
          return {
            ...updated,
            challenge_title: updated.challenge_title ?? prev?.challenge_title ?? null,
            file_name:
              updated.file_id !== null
                ? (updated.file_name ?? prev?.file_name ?? null)
                : null,
          };
        });
      },
      onPollError: (_jobId, message) => {
        setError(sanitizeJobErrorMessage(message) ?? "Failed to poll job status");
      },
      onPollTimeout: (_jobId, message) => {
        setError(sanitizeJobErrorMessage(message) ?? "Job status polling timed out");
      },
    });
  }

  const challengesById = useMemo(() => {
    const map = new Map<string, string>();
    for (const ch of challenges) {
      map.set(ch.id, ch.title);
    }
    return map;
  }, [challenges]);

  const challengeStatusById = useMemo(() => {
    const map = new Map<string, Challenge["status"]>();
    for (const ch of challenges) {
      map.set(ch.id, ch.status);
    }
    return map;
  }, [challenges]);

  const loadJobChallenges = useCallback(
    async (options: { query: string; append: boolean; offset: number }) => {
      const reqId = ++challengeListReqSeqRef.current;
      setChallengesLoading(true);
      try {
        const res = await api.listChallenges(
          buildChallengePickerQueryParams({
            query: options.query,
            includeArchived: true,
            limit: CHALLENGE_PICKER_PAGE_SIZE,
            offset: options.offset,
          }),
        );
        if (!mountedRef.current || reqId !== challengeListReqSeqRef.current) return;
        setChallengesTotal(res.meta.total);
        setChallenges((prev) =>
          options.append ? mergeChallengePickerPages(prev, res.items) : res.items,
        );
        setChallengeLoadError(null);
      } catch (err) {
        if (mountedRef.current && reqId === challengeListReqSeqRef.current) {
          setChallengeLoadError(
            err instanceof ApiClientError ? err.message : "Failed to load challenge filter list",
          );
        }
      } finally {
        if (mountedRef.current && reqId === challengeListReqSeqRef.current) {
          setChallengesLoading(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    mountedRef.current = true;
    epochTrackerRef.current.mount();
    pollerRef.current?.mount();
    return () => {
      mountedRef.current = false;
      challengeListReqSeqRef.current += 1;
      epochTrackerRef.current.unmount();
      actionGuardRef.current.reset();
      artifactGuardRef.current.reset();
      pollerRef.current?.dispose();
    };
  }, []);

  useEffect(() => {
    selectedFilterChallengeIdRef.current = filters.challengeId;
    const cid = filters.challengeId.trim();
    if (!cid) {
      setPinnedFilterChallenge(null);
      return;
    }
    const inLoaded = challenges.find((ch) => ch.id === cid);
    if (inLoaded) {
      setPinnedFilterChallenge(inLoaded);
      return;
    }
    let cancelled = false;
    void api
      .getChallenge(cid)
      .then((ch) => {
        if (
          !cancelled &&
          mountedRef.current &&
          selectedFilterChallengeIdRef.current.trim() === ch.id
        ) {
          setPinnedFilterChallenge(ch);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [filters.challengeId, challenges]);

  useEffect(() => {
    void loadJobChallenges({ query: challengeSearch, append: false, offset: 0 });
  }, [challengeSearch, loadJobChallenges]);

  const loadJobs = useCallback(
    async (targetFilters: JobsHistoryFilterState, forceRestartPolling = false) => {
      const reqEpoch = epochTrackerRef.current.nextEpoch();
      const scopeKey = buildJobsPollerScopeKey(targetFilters);
      pollerRef.current?.setScope(scopeKey, targetFilters.challengeId.trim() || null);
      setLoading(true);
      try {
        const res = await api.listJobs(toJobsListQueryParams(targetFilters));
        if (!epochTrackerRef.current.isCurrent(reqEpoch)) {
          return;
        }
        setError(null);
        setJobs(res.items);
        setTotalJobs(res.meta.total);
        const nextSelected = resolveSelectedJobAfterListLoad(
          res.items,
          selectedIdRef.current,
          pinnedRerunJobRef.current,
        );
        if (!nextSelected || pinnedRerunJobRef.current?.id !== nextSelected.id) {
          pinnedRerunJobRef.current = null;
        }
        selectedIdRef.current = nextSelected?.id ?? null;
        setSelected(nextSelected);
        const pollList =
          nextSelected && !res.items.some((j) => j.id === nextSelected.id)
            ? [nextSelected, ...res.items]
            : res.items;
        pollerRef.current?.syncJobs(pollList, { forceRestart: forceRestartPolling });
      } catch (err) {
        if (!epochTrackerRef.current.isCurrent(reqEpoch)) {
          return;
        }
        const rawMsg =
          err instanceof ApiClientError ? err.message : "Failed to load background jobs";
        setError(sanitizeJobErrorMessage(rawMsg) ?? "Failed to load background jobs");
      } finally {
        if (epochTrackerRef.current.isCurrent(reqEpoch)) {
          setLoading(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    void loadJobs(filters, false);
  }, [filters, loadJobs]);

  useEffect(() => {
    artifactGuardRef.current.reset();
    setDownloadingArtifactKey(null);
    setActionError(null);
  }, [selected?.id]);

  useEffect(() => {
    const targetChallengeId = selected?.challenge_id ?? null;
    if (!targetChallengeId || challengeStatusById.has(targetChallengeId)) {
      return;
    }
    let cancelled = false;
    void api
      .getChallenge(targetChallengeId)
      .then((ch) => {
        if (!cancelled && mountedRef.current) {
          setFetchedSelectedChallenge({ id: ch.id, status: ch.status });
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [selected?.challenge_id, challengeStatusById]);

  async function handleCancelSelectedJob(job: JobItem) {
    const lockKey = `cancel:${job.id}`;
    const lock = actionGuardRef.current.tryAcquire(lockKey);
    if (!lock) return;
    setActionBusyKey(lockKey);
    setActionError(null);
    try {
      const updated = await api.cancelJob(job.id);
      if (!mountedRef.current) return;
      setJobs((prev) => mergeEnrichedPolledJob(prev, updated));
      if (selectedIdRef.current === updated.id) {
        setSelected((prev) => ({
          ...updated,
          challenge_title: updated.challenge_title ?? prev?.challenge_title ?? null,
          file_name:
            updated.file_id !== null ? (updated.file_name ?? prev?.file_name ?? null) : null,
        }));
      }
      pollerRef.current?.trackJob(updated);
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = err instanceof ApiClientError ? err.message : "Failed to cancel job";
      setActionError(sanitizeJobErrorMessage(msg) ?? "Failed to cancel job");
    } finally {
      if (lock.ownsLock()) {
        lock.release();
        if (mountedRef.current) {
          setActionBusyKey(null);
        }
      }
    }
  }

  async function handleRerunSelectedJob(job: JobItem) {
    const lockKey = `rerun:${job.id}`;
    const lock = actionGuardRef.current.tryAcquire(lockKey);
    if (!lock) return;
    setActionBusyKey(lockKey);
    setActionError(null);
    try {
      const created = await api.rerunJob(job.id);
      if (!mountedRef.current) return;
      pinnedRerunJobRef.current = created;
      selectedIdRef.current = created.id;
      setSelected(created);
      if (isJobNonTerminal(created.status)) {
        pollerRef.current?.trackJob(created, { forceRestart: true });
      }
      const resetPage = applyJobsHistoryPageOffset(filters, 0);
      if (resetPage.offset !== filters.offset) {
        setFilters(resetPage);
      } else {
        await loadJobs(resetPage, true);
      }
    } catch (err) {
      if (!mountedRef.current) return;
      const msg = err instanceof ApiClientError ? err.message : "Failed to rerun job";
      setActionError(sanitizeJobErrorMessage(msg) ?? "Failed to rerun job");
    } finally {
      if (lock.ownsLock()) {
        lock.release();
        if (mountedRef.current) {
          setActionBusyKey(null);
        }
      }
    }
  }

  async function handleDownloadJobArtifact(job: JobItem, artifact: JobArtifact) {
    const jobIdSnapshot = job.id;
    const lockKey = `global-job-art:${jobIdSnapshot}:${artifact.id}`;
    await executeScopedArtifactDownload({
      lockKey,
      fallbackFilename: artifact.name || `${job.tool_id}-${artifact.artifact_type}.txt`,
      guard: artifactGuardRef.current,
      isCurrentScope: () => mountedRef.current && selectedIdRef.current === jobIdSnapshot,
      downloadApi: () =>
        api.downloadJobArtifact(
          jobIdSnapshot,
          artifact.id,
          artifact.name || `${job.tool_id}-${artifact.artifact_type}.txt`,
        ),
      onBusyKeyChange: setDownloadingArtifactKey,
      onErrorChange: (msg) => setActionError(sanitizeJobErrorMessage(msg) ?? msg),
    });
  }

  const pagination = deriveJobsPaginationView(totalJobs, filters.limit, filters.offset);
  const filtersActive = hasActiveJobsHistoryFilters(filters);
  const selectedChallengeTitle = selected
    ? resolveJobChallengeTitle(selected, challengesById)
    : null;
  const selectedInputInfo = selected ? resolveJobInputFilename(selected) : null;
  const selectedParams = selected ? formatSanitizedJobParams(selected.params_json) : [];
  const selectedSafeError = selected ? sanitizeJobErrorMessage(selected.error_message) : null;
  const selectedChallengeStatus = selected
    ? (challengeStatusById.get(selected.challenge_id) ??
      (fetchedSelectedChallenge?.id === selected.challenge_id
        ? fetchedSelectedChallenge.status
        : undefined))
    : undefined;
  const isResolvingChallengeStatus = Boolean(selected && selectedChallengeStatus === undefined);
  const selectedJobControls = deriveArchivedArtifactControls(selectedChallengeStatus);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Background Jobs History</h1>
          <p className="text-xs text-slate-400">
            Global execution history, status filters, produced artifacts, and read-only output logs across your authorized challenges.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {filtersActive ? (
            <Button
              variant="ghost"
              onClick={() => setFilters(resetJobsHistoryFilters(filters.limit))}
              className="text-xs"
            >
              <FilterX className="h-3.5 w-3.5" />
              Reset Filters
            </Button>
          ) : null}
          <Button
            variant="secondary"
            disabled={loading}
            onClick={() => void loadJobs(filters, true)}
          >
            <RotateCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </div>

      {/* Filter Controls */}
      <Panel className="p-3 min-w-0 overflow-hidden">
        <div className="jobs-filter-grid min-w-0">
          <div className="min-w-0">
            <label
              htmlFor="jobs-filter-status"
              className="mb-1 block text-[11px] font-medium"
              style={{ color: "var(--ink-muted)" }}
            >
              Status
            </label>
            <select
              id="jobs-filter-status"
              value={filters.status}
              onChange={(e) =>
                setFilters((prev) =>
                  applyJobsHistoryFilterChange(prev, {
                    status: e.target.value as JobStatusFilterValue,
                  }),
                )
              }
              className="ui-input py-1.5 text-xs"
            >
              {ALLOWED_JOB_STATUS_FILTERS.map((st) => (
                <option key={st} value={st}>
                  {STATUS_LABELS[st]}
                </option>
              ))}
            </select>
          </div>

          <div className="min-w-0">
            <label
              htmlFor="jobs-filter-tool"
              className="mb-1 block text-[11px] font-medium"
              style={{ color: "var(--ink-muted)" }}
            >
              Tool
            </label>
            <select
              id="jobs-filter-tool"
              value={filters.toolId}
              onChange={(e) =>
                setFilters((prev) =>
                  applyJobsHistoryFilterChange(prev, {
                    toolId: e.target.value as JobToolFilterValue,
                  }),
                )
              }
              className="ui-input py-1.5 text-xs"
            >
              {ALLOWED_JOB_TOOL_FILTERS.map((tid) => (
                <option key={tid} value={tid}>
                  {TOOL_LABELS[tid]}
                </option>
              ))}
            </select>
          </div>

          <div className="jobs-challenge-filter min-w-0 space-y-1.5">
            <label
              htmlFor="jobs-filter-challenge"
              className="block text-[11px] font-medium"
              style={{ color: "var(--ink-muted)" }}
            >
              Challenge
            </label>
            <div className="jobs-challenge-controls min-w-0 max-w-full">
              <Input
                aria-label="Search challenges for jobs filter"
                value={challengeSearch}
                onChange={(e) => setChallengeSearch(e.target.value)}
                placeholder="Search challenge options..."
                className="min-w-0 py-1 text-xs"
              />
              <select
                id="jobs-filter-challenge"
                value={filters.challengeId}
                onChange={(e) =>
                  setFilters((prev) =>
                    applyJobsHistoryFilterChange(prev, {
                      challengeId: e.target.value,
                    }),
                  )
                }
                className="ui-input min-w-0 max-w-full py-1.5 text-xs"
              >
                <option value="">All Authorized Challenges</option>
                {ensureSelectedChallengePresent(challenges, pinnedFilterChallenge).map((ch) => (
                  <option key={ch.id} value={ch.id}>
                    {ch.title} ({ch.category})
                  </option>
                ))}
              </select>
              <Button
                variant="secondary"
                disabled={!filtersActive && filters.offset === 0}
                onClick={() => setFilters(resetJobsHistoryFilters(filters.limit))}
                className="shrink-0 px-2.5 py-1.5 text-xs"
                title="Clear all filters and return to page 1"
              >
                <FilterX className="h-3.5 w-3.5" />
                Clear
              </Button>
            </div>
            {challengeLoadError ? (
              <div className="flex items-center justify-between gap-2 text-[11px] text-rose-300">
                <span>{challengeLoadError}</span>
                <button
                  type="button"
                  disabled={challengesLoading}
                  onClick={() =>
                    void loadJobChallenges({ query: challengeSearch, append: false, offset: 0 })
                  }
                  className="text-cyan-300 underline hover:text-cyan-200"
                >
                  Retry
                </button>
              </div>
            ) : (
              (() => {
                const pickerNotice = deriveChallengePickerNotice(
                  challengesTotal,
                  challenges.length,
                  Boolean(challengeSearch.trim()),
                );
                return pickerNotice.isTruncated ? (
                  <div className="flex items-center justify-between gap-2 text-[10px] text-amber-300">
                    <span>{pickerNotice.message}</span>
                    <button
                      type="button"
                      disabled={challengesLoading}
                      onClick={() =>
                        void loadJobChallenges({
                          query: challengeSearch,
                          append: true,
                          offset: challenges.length,
                        })
                      }
                      className="shrink-0 text-cyan-300 underline hover:text-cyan-200 disabled:opacity-50"
                    >
                      {challengesLoading ? "Loading..." : "Load More"}
                    </button>
                  </div>
                ) : null;
              })()
            )}
          </div>
        </div>
      </Panel>

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
          <Button
            variant="ghost"
            className="px-2 py-1 text-xs text-rose-200"
            onClick={() => void loadJobs(filters, true)}
          >
            Retry
          </Button>
        </div>
      ) : null}

      {loading && jobs.length === 0 ? (
        <Skeleton className="h-48 w-full" />
      ) : jobs.length === 0 && !error ? (
        <EmptyState
          icon={<TerminalSquare className="h-5 w-5 text-cyan-400" />}
          title={
            filtersActive
              ? "No jobs match the selected filters"
              : "No background jobs recorded yet"
          }
          description={
            filtersActive
              ? "Adjust or reset your status, tool, or challenge filters to view matching executions."
              : "Run an allowlisted tool inside a Challenge Workspace or Forensics Lab to populate execution history."
          }
          action={
            filtersActive ? (
              <Button
                variant="secondary"
                onClick={() => setFilters(resetJobsHistoryFilters(filters.limit))}
              >
                <FilterX className="h-3.5 w-3.5" />
                Reset Filters
              </Button>
            ) : undefined
          }
        />
      ) : jobs.length === 0 ? (
        <div className="rounded-md border border-slate-800 bg-[#0B111A] p-5 text-xs text-rose-300/80">
          Background jobs could not be loaded. Use Retry above.
        </div>
      ) : (
        <Panel className="overflow-hidden">
          <div className="overflow-x-auto" role="region" aria-label="Jobs table" tabIndex={0}>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-[#121A26] text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Challenge</th>
                  <th className="px-4 py-2.5">Associated File</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Created</th>
                  <th className="px-4 py-2.5">Completed / Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {jobs.map((j) => {
                  const chTitle = resolveJobChallengeTitle(j, challengesById);
                  const fileInfo = resolveJobInputFilename(j);
                  const rowErr = sanitizeJobErrorMessage(j.error_message);
                  const isSelected = selected?.id === j.id;
                  const durationStr = formatJobDuration(j.started_at, j.finished_at, j.status);

                  return (
                    <tr
                      key={j.id}
                      tabIndex={0}
                      aria-selected={isSelected}
                      onClick={() => {
                        selectedIdRef.current = j.id;
                        setSelected(j);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          selectedIdRef.current = j.id;
                          setSelected(j);
                        }
                      }}
                      className={`cursor-pointer transition-colors hover:bg-[#121A26] focus-visible:bg-[#121A26] focus-visible:outline-none ${
                        isSelected ? "bg-cyan-500/10" : ""
                      }`}
                    >
                      <td className="px-4 py-2.5 font-mono text-cyan-300">
                        <div className="inline-flex items-center gap-1.5 font-semibold">
                          <TerminalSquare className="h-3.5 w-3.5 shrink-0" />
                          <span>{j.tool_id}</span>
                        </div>
                        {j.artifacts.length > 0 ? (
                          <div className="mt-0.5 text-[10px] font-sans text-slate-400">
                            {j.artifacts.length} artifact{j.artifacts.length === 1 ? "" : "s"}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-4 py-2.5 text-slate-200">
                        <div className="flex items-center gap-1.5">
                          <span className="max-w-[200px] truncate font-medium" title={chTitle}>
                            {chTitle}
                          </span>
                          {onOpenChallenge ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onOpenChallenge(j.challenge_id);
                              }}
                              className="inline-flex items-center gap-0.5 rounded border border-slate-700/80 bg-[#06090E] px-1.5 py-0.5 text-[10px] text-cyan-300 hover:border-cyan-400/60 hover:text-cyan-200"
                              title={`Open ${chTitle} workspace`}
                            >
                              Open
                              <ArrowUpRight className="h-3 w-3" />
                            </button>
                          ) : null}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px]">
                        <span
                          className={
                            fileInfo.isDetached ? "italic text-slate-500" : "text-slate-300"
                          }
                          title={fileInfo.label}
                        >
                          {fileInfo.label}
                        </span>
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge tone={jobStatusTone(j.status)}>{j.status}</Badge>
                          {j.exit_code !== null ? (
                            <span className="font-mono text-[11px] text-slate-400">
                              exit={j.exit_code}
                            </span>
                          ) : null}
                        </div>
                        {rowErr ? (
                          <div
                            className="mt-0.5 max-w-[240px] truncate text-[11px] text-amber-300/90"
                            title={rowErr}
                          >
                            {rowErr}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                        {new Date(j.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                        <div>{durationStr}</div>
                        {j.finished_at ? (
                          <div className="text-[10px] text-slate-500">
                            {new Date(j.finished_at).toLocaleTimeString()}
                          </div>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Bounded Pagination Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-[#121A26] px-4 py-2.5 text-xs text-slate-400">
            <div>
              Showing{" "}
              <span className="font-mono text-slate-200">{pagination.rangeStart}</span>
              {" – "}
              <span className="font-mono text-slate-200">{pagination.rangeEnd}</span> of{" "}
              <span className="font-mono text-slate-200">{pagination.total}</span> job
              {pagination.total === 1 ? "" : "s"} &middot; Page{" "}
              <span className="font-mono text-slate-200">{pagination.currentPage}</span> of{" "}
              <span className="font-mono text-slate-200">{pagination.totalPages}</span>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                disabled={!pagination.canPrev || loading}
                onClick={() =>
                  setFilters((prev) => applyJobsHistoryPageOffset(prev, pagination.prevOffset))
                }
                className="px-2.5 py-1 text-xs"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </Button>
              <Button
                variant="secondary"
                disabled={!pagination.canNext || loading}
                onClick={() =>
                  setFilters((prev) => applyJobsHistoryPageOffset(prev, pagination.nextOffset))
                }
                className="px-2.5 py-1 text-xs"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </Button>
            </div>
          </div>
        </Panel>
      )}

      {/* Selected Job Details Panel + OutputDock */}
      {selected ? (
        <div className="space-y-4">
          {isJobHiddenByStatusFilter(selected, filters.status) ? (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-cyan-500/35 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-200"
            >
              <span>
                Tracking rerun job ({selected.status}) while status filter is set to{" "}
                <strong className="font-mono">{filters.status}</strong>.
              </span>
              <Button
                type="button"
                variant="secondary"
                className="px-2.5 py-1 text-xs"
                onClick={() =>
                  setFilters((prev) => applyJobsHistoryFilterChange(prev, { status: "all" }))
                }
              >
                Show All Statuses
              </Button>
            </div>
          ) : null}
          <Panel className="p-4">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <TerminalSquare className="h-4 w-4 text-cyan-400" />
                  <h2 className="font-mono text-sm font-semibold text-slate-100">
                    {selected.tool_id}
                  </h2>
                  <Badge tone={jobStatusTone(selected.status)}>{selected.status}</Badge>
                  <Badge tone="neutral">profile: {selected.worker_profile}</Badge>
                  {selected.exit_code !== null ? (
                    <span className="font-mono text-xs text-slate-400">
                      exit={selected.exit_code}
                    </span>
                  ) : null}
                </div>
                <div className="font-mono text-[11px] text-slate-500">job_id: {selected.id}</div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {onOpenChallenge ? (
                  <Button
                    variant="secondary"
                    className="px-2.5 py-1 text-xs"
                    onClick={() => onOpenChallenge(selected.challenge_id)}
                  >
                    <ArrowUpRight className="h-3.5 w-3.5" />
                    Open Challenge Workspace
                  </Button>
                ) : null}
                {isJobNonTerminal(selected.status) ? (
                  <Button
                    variant="danger"
                    disabled={actionBusyKey === `cancel:${selected.id}`}
                    className="px-2.5 py-1 text-xs"
                    onClick={() => void handleCancelSelectedJob(selected)}
                  >
                    {actionBusyKey === `cancel:${selected.id}` ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Square className="h-3.5 w-3.5" />
                    )}
                    Cancel Job
                  </Button>
                ) : selected.file_id ? (
                  <Button
                    variant="secondary"
                    disabled={
                      isResolvingChallengeStatus ||
                      !selectedJobControls.canRunJobs ||
                      actionBusyKey === `rerun:${selected.id}`
                    }
                    className="px-2.5 py-1 text-xs"
                    onClick={() => {
                      if (isResolvingChallengeStatus || !selectedJobControls.canRunJobs) {
                        return;
                      }
                      void handleRerunSelectedJob(selected);
                    }}
                  >
                    {actionBusyKey === `rerun:${selected.id}` ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Play className="h-3.5 w-3.5" />
                    )}
                    Rerun Job
                  </Button>
                ) : null}
              </div>
            </div>

            {selectedJobControls.isArchived ? (
              <div
                role="status"
                className="mt-3 rounded border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-200"
              >
                Challenge is archived. Historical job outputs and artifact downloads remain
                available, while job reruns are disabled until the challenge is unarchived.
              </div>
            ) : null}

            {actionError ? (
              <div
                role="alert"
                className="mt-3 flex items-center justify-between gap-2 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs text-rose-200"
              >
                <span>{actionError}</span>
                <button
                  type="button"
                  onClick={() => setActionError(null)}
                  className="text-rose-300 underline hover:text-rose-100"
                >
                  Dismiss
                </button>
              </div>
            ) : null}

            <div className="mt-3 grid grid-cols-1 gap-3 text-xs md:grid-cols-3">
              <RaisedPanel className="p-3">
                <div className="text-[11px] font-medium text-slate-400">
                  Challenge & Input Artifact
                </div>
                <div className="mt-1 font-medium text-slate-100">{selectedChallengeTitle}</div>
                <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-slate-300">
                  <FileText className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                  <span
                    className={selectedInputInfo?.isDetached ? "italic text-slate-500" : ""}
                  >
                    {selectedInputInfo?.label}
                  </span>
                </div>
              </RaisedPanel>

              <RaisedPanel className="p-3">
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
                  <Clock className="h-3.5 w-3.5 text-cyan-400" />
                  Execution Timing
                </div>
                <div className="mt-1 space-y-0.5 font-mono text-[11px] text-slate-300">
                  <div>Created: {new Date(selected.created_at).toLocaleString()}</div>
                  <div>
                    Started:{" "}
                    {selected.started_at
                      ? new Date(selected.started_at).toLocaleString()
                      : "-"}
                  </div>
                  <div>
                    Completed:{" "}
                    {selected.finished_at
                      ? new Date(selected.finished_at).toLocaleString()
                      : "-"}
                  </div>
                  <div className="text-cyan-300">
                    Duration:{" "}
                    {formatJobDuration(
                      selected.started_at,
                      selected.finished_at,
                      selected.status,
                    )}
                  </div>
                </div>
              </RaisedPanel>

              <RaisedPanel className="p-3">
                <div className="text-[11px] font-medium text-slate-400">
                  Allowlisted Parameters
                </div>
                {selectedParams.length === 0 ? (
                  <div className="mt-1 font-mono text-[11px] text-slate-400">
                    Default parameters (&#123;&#125;)
                  </div>
                ) : (
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {selectedParams.map((entry) => (
                      <span
                        key={entry.key}
                        className="rounded border border-slate-700 bg-[#06090E] px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                      >
                        {entry.key}={entry.valueText}
                      </span>
                    ))}
                  </div>
                )}
                {selectedSafeError ? (
                  <div className="mt-2 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 font-mono text-[11px] text-amber-200">
                    {selectedSafeError}
                  </div>
                ) : null}
              </RaisedPanel>
            </div>

            {/* Produced Job Artifacts */}
            <div className="mt-3 border-t border-slate-800/80 pt-3">
              <div className="mb-2 text-[11px] font-medium text-slate-400">
                Produced Job Artifacts ({selected.artifacts.length})
              </div>
              {selected.artifacts.length === 0 ? (
                <div className="text-xs text-slate-500">
                  No persisted output artifacts recorded for this job.
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                  {selected.artifacts.map((art) => {
                    const dlKey = `global-job-art:${selected.id}:${art.id}`;
                    const isDownloading = downloadingArtifactKey === dlKey;
                    return (
                      <RaisedPanel
                        key={art.id}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <Badge tone="cyan">{art.artifact_type}</Badge>
                            <span className="truncate font-mono text-slate-200">{art.name}</span>
                          </div>
                          <div className="font-mono text-[10px] text-slate-400">
                            {art.size_bytes} B &middot; sha256: {art.sha256.slice(0, 16)}&hellip;
                          </div>
                        </div>
                        <Button
                          variant="secondary"
                          disabled={isDownloading}
                          onClick={() => void handleDownloadJobArtifact(selected, art)}
                          className="px-2.5 py-1 text-xs"
                        >
                          {isDownloading ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Download className="h-3.5 w-3.5" />
                          )}
                          {isDownloading ? "Downloading..." : "Download"}
                        </Button>
                      </RaisedPanel>
                    );
                  })}
                </div>
              )}
            </div>
          </Panel>

          <OutputDock job={selected} />
        </div>
      ) : null}
    </div>
  );
}

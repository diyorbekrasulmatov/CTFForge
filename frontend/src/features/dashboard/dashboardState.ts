import type { DashboardSummary } from "../../types/api";

export type DashboardUiMode = "loading" | "error" | "empty" | "archived_only" | "populated";

export interface DashboardSnapshotState {
  summary: DashboardSummary | null;
  loading: boolean;
  error: string | null;
}

export interface DerivedDashboardViewState {
  mode: DashboardUiMode;
  showMetricSkeletons: boolean;
  showMetricValues: boolean;
  showEmptyChallengesState: boolean;
  showArchivedOnlyState: boolean;
  archivedChallengesCount: number;
  showFatalErrorPanel: boolean;
  showErrorBanner: boolean;
  errorMessage: string | null;
}

export function deriveDashboardViewState(state: DashboardSnapshotState): DerivedDashboardViewState {
  const { summary, loading, error } = state;

  if (summary === null) {
    if (loading) {
      return {
        mode: "loading",
        showMetricSkeletons: true,
        showMetricValues: false,
        showEmptyChallengesState: false,
        showArchivedOnlyState: false,
        archivedChallengesCount: 0,
        showFatalErrorPanel: false,
        showErrorBanner: false,
        errorMessage: null,
      };
    }
    if (error !== null) {
      return {
        mode: "error",
        showMetricSkeletons: false,
        showMetricValues: false,
        showEmptyChallengesState: false,
        showArchivedOnlyState: false,
        archivedChallengesCount: 0,
        showFatalErrorPanel: true,
        showErrorBanner: true,
        errorMessage: error,
      };
    }
    return {
      mode: "loading",
      showMetricSkeletons: true,
      showMetricValues: false,
      showEmptyChallengesState: false,
      showArchivedOnlyState: false,
      archivedChallengesCount: 0,
      showFatalErrorPanel: false,
      showErrorBanner: false,
      errorMessage: null,
    };
  }

  const archivedCount = Math.max(0, summary.counts.archived_challenges ?? 0);
  const hasActiveActivity =
    summary.recent_challenges.length > 0 ||
    summary.recent_findings.length > 0 ||
    summary.recent_jobs.length > 0;

  if (summary.counts.total_challenges === 0 && !hasActiveActivity && archivedCount > 0) {
    return {
      mode: "archived_only",
      showMetricSkeletons: false,
      showMetricValues: true,
      showEmptyChallengesState: false,
      showArchivedOnlyState: true,
      archivedChallengesCount: archivedCount,
      showFatalErrorPanel: false,
      showErrorBanner: error !== null,
      errorMessage: error,
    };
  }

  const isEmptyAccount = summary.counts.total_challenges === 0 && !hasActiveActivity;

  return {
    mode: isEmptyAccount ? "empty" : "populated",
    showMetricSkeletons: false,
    showMetricValues: true,
    showEmptyChallengesState: isEmptyAccount,
    showArchivedOnlyState: false,
    archivedChallengesCount: archivedCount,
    showFatalErrorPanel: false,
    showErrorBanner: error !== null,
    errorMessage: error,
  };
}

export function getDashboardJobBadgeTone(
  status: string,
): "success" | "cyan" | "warn" | "danger" {
  const norm = status.trim().toLowerCase();
  if (norm === "succeeded") return "success";
  if (norm === "running" || norm === "queued") return "cyan";
  if (norm === "cancelled" || norm === "timed_out") return "warn";
  return "danger";
}

export interface DashboardLoadControllerOptions {
  fetchSummary: () => Promise<DashboardSummary>;
  extractErrorMessage?: (err: unknown) => string;
  onStateChange: (next: DashboardSnapshotState) => void;
}

function defaultExtractDashboardError(err: unknown): string {
  if (err && typeof err === "object" && "message" in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim()) {
      return msg;
    }
  }
  return "Failed to load dashboard overview";
}

/**
 * Manages sequenced, single-flight-safe Dashboard summary loading so API failures never
 * masquerade as an empty account, previously loaded data is preserved across transient
 * refresh errors, and stale responses cannot overwrite newer requests.
 */
export class DashboardLoadController {
  private readonly fetchSummary: () => Promise<DashboardSummary>;
  private readonly extractErrorMessage: (err: unknown) => string;
  private readonly onStateChange: (next: DashboardSnapshotState) => void;

  private mounted = true;
  private latestRequestId = 0;
  private state: DashboardSnapshotState = {
    summary: null,
    loading: true,
    error: null,
  };

  constructor(options: DashboardLoadControllerOptions) {
    this.fetchSummary = options.fetchSummary;
    this.extractErrorMessage = options.extractErrorMessage ?? defaultExtractDashboardError;
    this.onStateChange = options.onStateChange;
  }

  mount(): void {
    this.mounted = true;
  }

  reset(): void {
    this.latestRequestId += 1;
    this.emit({
      summary: null,
      loading: true,
      error: null,
    });
  }

  dispose(): void {
    this.mounted = false;
    this.latestRequestId += 1;
  }

  getState(): DashboardSnapshotState {
    return { ...this.state };
  }

  private emit(patch: Partial<DashboardSnapshotState>): void {
    this.state = { ...this.state, ...patch };
    if (this.mounted) {
      this.onStateChange({ ...this.state });
    }
  }

  async load(): Promise<void> {
    if (!this.mounted) {
      return;
    }
    const reqId = ++this.latestRequestId;
    this.emit({ loading: true, error: null });

    try {
      const data = await this.fetchSummary();
      if (!this.mounted || reqId !== this.latestRequestId) {
        return;
      }
      this.emit({
        summary: data,
        loading: false,
        error: null,
      });
    } catch (err) {
      if (!this.mounted || reqId !== this.latestRequestId) {
        return;
      }
      // Preserve any previously loaded valid summary while surfacing explicit error state
      this.emit({
        loading: false,
        error: this.extractErrorMessage(err),
      });
    }
  }
}

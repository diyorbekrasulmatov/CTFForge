import type { JobArtifact, JobItem } from "../types/api";

export type OutputDockBadgeTone = "neutral" | "cyan" | "success" | "warn" | "danger";
export type OutputDockBannerTone = "info" | "warn" | "danger";

export const MAX_OUTPUT_DOCK_RENDER_CHARS = 65_536;

const UNIX_ABS_PATH_RE = /(?:^|[\s"'=(])(\/(?:home|root|tmp|var|opt|etc|usr|srv|proc|sys|mnt|run)\/[^\s"'):;]+)/g;
const WIN_ABS_PATH_RE = /\b[A-Za-z]:\\[^\s"'):;]+/g;

export function sanitizeJobErrorMessage(raw: string | null | undefined): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  const withoutUnixPaths = trimmed.replace(UNIX_ABS_PATH_RE, (match, pathGroup: string) =>
    match.slice(0, match.length - pathGroup.length) + "[redacted-path]",
  );
  const withoutWinPaths = withoutUnixPaths.replace(WIN_ABS_PATH_RE, "[redacted-path]");
  return withoutWinPaths.slice(0, 512);
}

export interface OutputDockPresentation {
  normalizedStatus: string;
  statusLabel: string;
  statusTone: OutputDockBadgeTone;
  isTerminal: boolean;
  isActive: boolean;
  exitCodeLabel: string | null;
  banner: {
    tone: OutputDockBannerTone;
    headline: string;
    detail: string | null;
  } | null;
  truncationNotice: string | null;
  matchingArtifact: JobArtifact | null;
  renderedStreamText: string;
  emptyStateMessage: string | null;
  stdoutCharCount: number;
  stderrCharCount: number;
}

export function deriveOutputDockPresentation(
  job: JobItem,
  streamTab: "stdout" | "stderr",
  filterText: string,
): OutputDockPresentation {
  const normStatus = (job.status || "unknown").trim().toLowerCase();
  const safeError = sanitizeJobErrorMessage(job.error_message);
  const stdoutRaw = job.stdout_preview ?? "";
  const stderrRaw = job.stderr_preview ?? "";
  const activeRaw = streamTab === "stdout" ? stdoutRaw : stderrRaw;
  const otherStream: "stdout" | "stderr" = streamTab === "stdout" ? "stderr" : "stdout";
  const otherRaw = streamTab === "stdout" ? stderrRaw : stdoutRaw;

  let statusLabel = normStatus.toUpperCase();
  let statusTone: OutputDockBadgeTone = "neutral";
  let isTerminal = true;
  let isActive = false;

  if (normStatus === "queued" || normStatus === "pending") {
    statusLabel = normStatus === "pending" ? "PENDING" : "QUEUED";
    statusTone = "cyan";
    isTerminal = false;
    isActive = true;
  } else if (normStatus === "running") {
    statusLabel = "RUNNING";
    statusTone = "cyan";
    isTerminal = false;
    isActive = true;
  } else if (normStatus === "succeeded" || normStatus === "completed") {
    statusLabel = normStatus === "completed" ? "COMPLETED" : "SUCCEEDED";
    statusTone = "success";
  } else if (normStatus === "timed_out") {
    statusLabel = "TIMED OUT";
    statusTone = "warn";
  } else if (normStatus === "cancelled") {
    statusLabel = "CANCELLED";
    statusTone = "warn";
  } else if (normStatus === "failed" || normStatus === "rejected") {
    statusLabel = normStatus === "rejected" ? "REJECTED" : "FAILED";
    statusTone = "danger";
  } else {
    statusTone = "warn";
  }

  let exitCodeLabel: string | null = null;
  if (job.exit_code !== null && job.exit_code !== undefined) {
    exitCodeLabel =
      job.exit_code < 0
        ? `exit=${job.exit_code} (signal ${Math.abs(job.exit_code)})`
        : `exit=${job.exit_code}`;
  }

  let banner: OutputDockPresentation["banner"] = null;
  if (normStatus === "queued" || normStatus === "pending") {
    banner = {
      tone: "info",
      headline: "Job queued for sandboxed execution",
      detail: "Waiting for an allowlisted worker slot.",
    };
  } else if (normStatus === "running") {
    banner = {
      tone: "info",
      headline: "Job currently running",
      detail: "Live status polling is active; output updates automatically when execution finishes.",
    };
  } else if (normStatus === "timed_out") {
    banner = {
      tone: "warn",
      headline: "Execution timed out",
      detail: safeError ?? "Tool exceeded its wall-clock safety budget and was terminated.",
    };
  } else if (normStatus === "cancelled") {
    banner = {
      tone: "warn",
      headline: "Job cancelled",
      detail: safeError ?? "Execution was cancelled before normal completion.",
    };
  } else if (normStatus === "failed" || normStatus === "rejected") {
    banner = {
      tone: "danger",
      headline: normStatus === "rejected" ? "Job rejected by execution guard" : "Tool execution failed",
      detail:
        safeError ??
        (job.exit_code !== null && job.exit_code !== 0
          ? `Process exited with non-zero status (${job.exit_code}).`
          : "Execution failed without an explicit error message."),
    };
  } else if (safeError) {
    banner = {
      tone: "warn",
      headline: "Execution warning",
      detail: safeError,
    };
  }

  const matchingArtifact = (job.artifacts ?? []).find((a) => a.artifact_type === streamTab) ?? null;
  let truncationNotice: string | null = null;
  if (job.is_truncated) {
    truncationNotice = matchingArtifact
      ? `Output exceeded the preview stream cap and was safely truncated (recorded ${matchingArtifact.artifact_type} size: ${matchingArtifact.size_bytes} B).`
      : "Output exceeded the preview stream cap and was safely truncated (incomplete trailing lines withheld).";
  }

  const boundedSource =
    activeRaw.length > MAX_OUTPUT_DOCK_RENDER_CHARS
      ? `${activeRaw.slice(0, MAX_OUTPUT_DOCK_RENDER_CHARS)}\n[preview capped at ${MAX_OUTPUT_DOCK_RENDER_CHARS} chars in UI]`
      : activeRaw;

  const needle = filterText.trim().toLowerCase();
  const filteredText = needle
    ? boundedSource
        .split("\n")
        .filter((line) => line.toLowerCase().includes(needle))
        .join("\n")
    : boundedSource;

  let emptyStateMessage: string | null = null;
  if (!filteredText) {
    if (boundedSource.length > 0 && needle) {
      emptyStateMessage = `(no ${streamTab} lines matched filter "${filterText.trim()}")`;
    } else {
      const otherHint =
        otherRaw.length > 0 ? ` — ${otherStream} contains ${otherRaw.length} chars` : "";
      if (normStatus === "queued" || normStatus === "pending") {
        emptyStateMessage = `(waiting in queue — no ${streamTab} output yet)`;
      } else if (normStatus === "running") {
        emptyStateMessage = `(running — no ${streamTab} output captured yet${otherHint})`;
      } else if (normStatus === "succeeded" || normStatus === "completed") {
        emptyStateMessage = `(completed cleanly with no ${streamTab} output${otherHint})`;
      } else if (normStatus === "timed_out") {
        emptyStateMessage = `(no ${streamTab} output captured before timeout${otherHint})`;
      } else if (normStatus === "cancelled") {
        emptyStateMessage = `(no ${streamTab} output captured before cancellation${otherHint})`;
      } else if (normStatus === "failed" || normStatus === "rejected") {
        emptyStateMessage = `(job ${normStatus} with no ${streamTab} output${otherHint})`;
      } else {
        emptyStateMessage = `(no ${streamTab} output${otherHint})`;
      }
    }
  }

  return {
    normalizedStatus: normStatus,
    statusLabel,
    statusTone,
    isTerminal,
    isActive,
    exitCodeLabel,
    banner,
    truncationNotice,
    matchingArtifact,
    renderedStreamText: filteredText,
    emptyStateMessage,
    stdoutCharCount: stdoutRaw.length,
    stderrCharCount: stderrRaw.length,
  };
}

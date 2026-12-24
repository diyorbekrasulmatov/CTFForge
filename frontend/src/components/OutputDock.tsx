import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Copy,
  Download,
  Loader2,
  Search,
  ShieldAlert,
  TerminalSquare,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { executeScopedArtifactDownload } from "../features/challenges/artifactLifecycleState";
import { SingleFlightOperationGuard } from "../features/challenges/challengeManagementState";
import type { JobArtifact, JobItem } from "../types/api";
import { deriveOutputDockPresentation } from "./outputDockState";
import { Badge, Button, Input, Panel } from "./ui/Primitives";

export function OutputDock({ job }: { job: JobItem | null }) {
  const [streamTab, setStreamTab] = useState<"stdout" | "stderr">("stdout");
  const [filterText, setFilterText] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const copyRequest = useRef(0);
  const copyTimer = useRef<number | undefined>(undefined);
  const filterInput = useRef<HTMLDivElement>(null);
  const [downloadingArtifactKey, setDownloadingArtifactKey] = useState<string | null>(null);
  const [artifactDownloadError, setArtifactDownloadError] = useState<string | null>(null);
  const artifactGuardRef = useRef(new SingleFlightOperationGuard());
  const activeJobIdRef = useRef<string | null>(job?.id ?? null);
  activeJobIdRef.current = job?.id ?? null;

  useEffect(() => {
    artifactGuardRef.current.reset();
    setDownloadingArtifactKey(null);
    setArtifactDownloadError(null);
    setCopyStatus("");
    return () => {
      copyRequest.current += 1;
      window.clearTimeout(copyTimer.current);
    };
  }, [job?.id, streamTab]);

  if (!job) {
    return (
      <Panel className="flex items-center gap-3 p-4 text-xs" >
        <TerminalSquare className="size-4 shrink-0" style={{ color: "var(--accent-secondary)" }} />
        <span style={{ color: "var(--ink-secondary)" }}>Select or run a job to inspect read-only tool output.</span>
      </Panel>
    );
  }

  const currentJob = job;
  const rawText = streamTab === "stdout" ? currentJob.stdout_preview : currentJob.stderr_preview;
  const presentation = deriveOutputDockPresentation(currentJob, streamTab, filterText);
  const matchingArtifact = presentation.matchingArtifact;
  const artifactLockKey = matchingArtifact ? `job-art:${currentJob.id}:${matchingArtifact.id}` : null;
  const isDownloadingArtifact =
    artifactLockKey !== null && downloadingArtifactKey === artifactLockKey;

  async function handleCopy() {
    const request = ++copyRequest.current;
    window.clearTimeout(copyTimer.current);
    let message = "Copied";
    try {
      await navigator.clipboard.writeText(rawText);
    } catch {
      message = "Copy failed";
    }
    if (request !== copyRequest.current) return;
    setCopyStatus(message);
    copyTimer.current = window.setTimeout(() => setCopyStatus(""), 1600);
  }

  function handleDownload() {
    const blob = new Blob([rawText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${currentJob.tool_id ?? "job"}-${streamTab}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleDownloadStoredArtifact(artifact: JobArtifact) {
    const jobIdSnapshot = currentJob.id;
    const lockKey = `job-art:${jobIdSnapshot}:${artifact.id}`;
    await executeScopedArtifactDownload({
      lockKey,
      fallbackFilename: artifact.name || `${currentJob.tool_id}-${artifact.artifact_type}.txt`,
      guard: artifactGuardRef.current,
      isCurrentScope: () => activeJobIdRef.current === jobIdSnapshot,
      downloadApi: () =>
        api.downloadJobArtifact(
          jobIdSnapshot,
          artifact.id,
          artifact.name || `${currentJob.tool_id}-${artifact.artifact_type}.txt`,
        ),
      onBusyKeyChange: setDownloadingArtifactKey,
      onErrorChange: setArtifactDownloadError,
    });
  }

  return (
    <Panel className="overflow-hidden">
      <div className="dock-toolbar flex flex-wrap items-center justify-between gap-3 border-b px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <TerminalSquare className="h-4 w-4" style={{ color: "var(--accent-secondary)" }} />
          <span className="font-mono text-xs font-semibold" style={{ color: "var(--ink-primary)" }}>{job.tool_id}</span>
          <Badge tone={presentation.statusTone}>
            {presentation.isActive && <span aria-hidden="true" className="dock-live" />}
            {presentation.statusLabel}
          </Badge>
          {presentation.exitCodeLabel ? (
            <span className="font-mono text-[11px]" style={{ color: "var(--ink-muted)" }}>
              {presentation.exitCodeLabel}
            </span>
          ) : null}
          {job.is_truncated ? <Badge tone="warn">TRUNCATED</Badge> : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div role="group" aria-label="Output stream" className="dock-streams flex p-0.5 font-mono text-xs">
            <button
              type="button"
              aria-pressed={streamTab === "stdout"}
              onClick={() => setStreamTab("stdout")}
              className="rounded px-2.5 py-1 transition-colors"
              style={{ color: streamTab === "stdout" ? "var(--ink-primary)" : "var(--ink-muted)" }}
            >
              stdout{presentation.stdoutCharCount > 0 ? " •" : ""}
            </button>
            <button
              type="button"
              aria-pressed={streamTab === "stderr"}
              onClick={() => setStreamTab("stderr")}
              className="rounded px-2.5 py-1 transition-colors"
              style={{ color: streamTab === "stderr" ? "var(--ink-primary)" : "var(--ink-muted)" }}
            >
              stderr{presentation.stderrCharCount > 0 ? " •" : ""}
            </button>
          </div>
          <div ref={filterInput} className="relative max-w-full w-44">
            <Search className="pointer-events-none absolute top-2 left-2 h-3.5 w-3.5" style={{ color: "var(--ink-muted)" }} />
            <Input
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              aria-label="Filter output"
              placeholder="Filter output..."
              className="py-1.5 pr-7 pl-7 text-xs"
            />
            {filterText && (
              <button type="button" aria-label="Clear output filter" title="Clear filter"
                className="absolute inset-y-0 right-0 grid w-7 place-items-center text-slate-400 hover:text-cyan-200"
                onClick={() => {
                  setFilterText("");
                  filterInput.current?.querySelector("input")?.focus();
                }}>
                <X className="size-3.5" />
              </button>
            )}
          </div>
          <Button
            variant="ghost"
            disabled={!rawText}
            title="Copy entire stream preview"
            onClick={() => void handleCopy()}
            className="px-2 py-1 text-xs"
          >
            <Copy className="h-3.5 w-3.5" />
            <span aria-live="polite">{copyStatus || "Copy"}</span>
          </Button>
          <Button
            variant="ghost"
            disabled={!rawText}
            onClick={handleDownload}
            className="px-2 py-1 text-xs"
            title="Save preview stream text"
          >
            <Download className="h-3.5 w-3.5" />
            Save
          </Button>
          {matchingArtifact ? (
            <Button
              variant={currentJob.is_truncated ? "secondary" : "ghost"}
              disabled={isDownloadingArtifact}
              onClick={() => void handleDownloadStoredArtifact(matchingArtifact)}
              className="px-2 py-1 text-xs"
              title={`Download recorded ${matchingArtifact.artifact_type} artifact (${matchingArtifact.size_bytes} B)`}
            >
              {isDownloadingArtifact ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Download className="h-3.5 w-3.5" />
              )}
              {isDownloadingArtifact ? "Downloading..." : "Artifact"}
            </Button>
          ) : null}
        </div>
      </div>

      {artifactDownloadError ? (
        <div
          role="alert"
          className="flex items-center justify-between gap-2 border-b border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-[11px] text-rose-200"
        >
          <span>{artifactDownloadError}</span>
          <button
            type="button"
            onClick={() => setArtifactDownloadError(null)}
            className="text-rose-300 underline hover:text-rose-100"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {job.equivalent_cli ? (
        <div
          className="border-b px-3 py-1 font-mono text-[11px]"
          style={{
            borderColor: "var(--border-subtle)",
            background: "var(--surface-code)",
            color: "var(--ink-secondary)",
          }}
        >
          $ {job.equivalent_cli}
        </div>
      ) : null}

      {presentation.banner ? (
        <div
          role={presentation.banner.tone === "info" ? "status" : "alert"}
          className={`flex items-start gap-2 border-b px-3 py-2 text-xs ${
            presentation.banner.tone === "danger"
              ? "ui-alert-danger"
              : presentation.banner.tone === "warn"
                ? "ui-alert-warn"
                : ""
          }`}
          style={
            presentation.banner.tone === "info"
              ? {
                  borderColor: "var(--status-info-border)",
                  background: "var(--status-info-soft)",
                  color: "var(--ink-primary)",
                }
              : undefined
          }
        >
          {presentation.banner.tone === "danger" ? (
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          ) : presentation.banner.tone === "warn" ? (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin" style={{ color: "var(--status-info)" }} />
          )}
          <div className="min-w-0">
            <div className="font-semibold">{presentation.banner.headline}</div>
            {presentation.banner.detail ? (
              <div className="mt-0.5 font-mono text-[11px] opacity-90">
                {presentation.banner.detail}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {presentation.truncationNotice ? (
        <div
          role="status"
          className="ui-alert-warn flex flex-wrap items-center justify-between gap-2 border-b px-3 py-1.5 text-[11px]"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>{presentation.truncationNotice}</span>
          </div>
          {matchingArtifact ? (
            <Button
              variant="secondary"
              disabled={isDownloadingArtifact}
              onClick={() => void handleDownloadStoredArtifact(matchingArtifact)}
              className="px-2 py-0.5 text-[11px]"
            >
              <Download className="h-3 w-3" />
              {isDownloadingArtifact
                ? "Downloading..."
                : `Download Full ${matchingArtifact.artifact_type} (${matchingArtifact.size_bytes} B)`}
            </Button>
          ) : null}
        </div>
      ) : null}

      <pre
        tabIndex={0}
        aria-label={`${streamTab} preview`}
        className={`max-h-64 overflow-auto p-3 font-mono text-[11px] leading-5 ${
          presentation.emptyStateMessage ? "italic" : ""
        }`}
        style={{
          background: "var(--surface-code)",
          color: presentation.emptyStateMessage ? "var(--ink-muted)" : "var(--ink-primary)",
        }}
      >
        {presentation.emptyStateMessage ?? presentation.renderedStreamText}
      </pre>
    </Panel>
  );
}

import type { JobItem } from "../types/api";
import {
  MAX_OUTPUT_DOCK_RENDER_CHARS,
  deriveOutputDockPresentation,
  sanitizeJobErrorMessage,
} from "./outputDockState";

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

function makeJob(overrides: Partial<JobItem>): JobItem {
  return {
    id: "job-101",
    challenge_id: "ch-1",
    file_id: "file-1",
    tool_id: "binwalk",
    worker_profile: "heavy",
    status: "succeeded",
    params_json: {},
    equivalent_cli: "binwalk artifact.bin",
    exit_code: 0,
    stdout_preview: "",
    stderr_preview: "",
    is_truncated: false,
    error_message: null,
    started_at: "2026-11-28T00:00:00Z",
    finished_at: "2026-11-28T00:00:02Z",
    created_at: "2026-11-28T00:00:00Z",
    artifacts: [],
    ...overrides,
  };
}

export function runOutputDockTests(): number {
  let passed = 0;

  // 11: Failed job displays error_message prominently, exit code, and danger status
  {
    const failedJob = makeJob({
      status: "failed",
      exit_code: 2,
      error_message: "Process exited with code 2",
      stdout_preview: "",
      stderr_preview: "Invalid archive header\n",
    });
    const pres = deriveOutputDockPresentation(failedJob, "stdout", "");
    assertEqual(pres.statusLabel, "FAILED", "failed status badge label");
    assertEqual(pres.statusTone, "danger", "failed status badge tone");
    assertEqual(pres.exitCodeLabel, "exit=2", "exit code label rendered");
    assert(pres.banner !== null, "failed job shows banner");
    assertEqual(pres.banner!.tone, "danger", "failed banner tone");
    assertEqual(
      pres.banner!.detail,
      "Process exited with code 2",
      "failed job displays error_message",
    );
    assert(
      pres.emptyStateMessage !== null &&
        pres.emptyStateMessage.includes("job failed with no stdout output") &&
        pres.emptyStateMessage.includes("stderr contains"),
      "failed empty stdout mentions failure and available stderr",
    );
  }
  passed += 1;

  // 12: Timed-out job displays error_message and distinct TIMED OUT status
  {
    const timedOutJob = makeJob({
      status: "timed_out",
      exit_code: -9,
      error_message: "Execution timed out after 30s",
      stdout_preview: "",
    });
    const pres = deriveOutputDockPresentation(timedOutJob, "stdout", "");
    assertEqual(pres.statusLabel, "TIMED OUT", "timed_out status label");
    assertEqual(pres.statusTone, "warn", "timed_out status tone");
    assertEqual(pres.exitCodeLabel, "exit=-9 (signal 9)", "signal exit code formatted");
    assert(pres.banner !== null, "timed_out shows banner");
    assertEqual(pres.banner!.headline, "Execution timed out", "timed_out headline");
    assertEqual(
      pres.banner!.detail,
      "Execution timed out after 30s",
      "timed_out displays error_message",
    );
    assert(
      pres.emptyStateMessage !== null && pres.emptyStateMessage.includes("before timeout"),
      "timed_out empty placeholder distinct",
    );
  }
  passed += 1;

  // 13: Cancelled job displays terminal status and cancellation notice
  {
    const cancelledJob = makeJob({
      status: "cancelled",
      exit_code: null,
      error_message: "Job cancelled by operator",
      stdout_preview: "",
    });
    const pres = deriveOutputDockPresentation(cancelledJob, "stdout", "");
    assertEqual(pres.statusLabel, "CANCELLED", "cancelled status label");
    assertEqual(pres.statusTone, "warn", "cancelled status tone");
    assertEqual(pres.isTerminal, true, "cancelled is terminal");
    assert(pres.banner !== null, "cancelled shows banner");
    assertEqual(pres.banner!.headline, "Job cancelled", "cancelled headline");
    assertEqual(pres.banner!.detail, "Job cancelled by operator", "cancelled detail");
    assert(
      pres.emptyStateMessage !== null && pres.emptyStateMessage.includes("before cancellation"),
      "cancelled empty message distinct",
    );
  }
  passed += 1;

  // 14: Empty successful job differs clearly from failed/queued/running empty jobs
  {
    const okEmpty = deriveOutputDockPresentation(
      makeJob({ status: "succeeded", exit_code: 0, stdout_preview: "" }),
      "stdout",
      "",
    );
    const failEmpty = deriveOutputDockPresentation(
      makeJob({ status: "failed", exit_code: 1, error_message: "Process exited with code 1", stdout_preview: "" }),
      "stdout",
      "",
    );
    const queuedEmpty = deriveOutputDockPresentation(
      makeJob({ status: "queued", exit_code: null, stdout_preview: "", finished_at: null }),
      "stdout",
      "",
    );
    const runningEmpty = deriveOutputDockPresentation(
      makeJob({ status: "running", exit_code: null, stdout_preview: "", finished_at: null }),
      "stdout",
      "",
    );

    assertEqual(okEmpty.banner, null, "clean succeeded job has no error banner");
    assert(
      okEmpty.emptyStateMessage !== null &&
        okEmpty.emptyStateMessage.includes("completed cleanly with no stdout output"),
      "succeeded empty message states clean completion",
    );
    assert(
      okEmpty.emptyStateMessage !== failEmpty.emptyStateMessage,
      "empty succeeded output differs from failed empty job",
    );
    assertEqual(queuedEmpty.isActive, true, "queued job marked active");
    assertEqual(runningEmpty.isActive, true, "running job marked active");
    assert(
      queuedEmpty.banner?.headline.includes("queued") === true &&
        runningEmpty.banner?.headline.includes("running") === true,
      "queued and running banners shown",
    );
  }
  passed += 1;

  // 15: Existing flag redaction, truncation indicators, host-path scrubbing, & UI output cap preserved
  {
    const redactedText = "Header line\nMatched token: CTF{***REDACTED***}\n[output line truncated at stream limit]";
    const truncatedJob = makeJob({
      status: "succeeded",
      stdout_preview: redactedText,
      is_truncated: true,
      artifacts: [
        {
          id: "art-1",
          job_id: "job-101",
          artifact_type: "stdout",
          name: "binwalk.stdout.txt",
          sha256: "abcdef0123456789",
          size_bytes: 131072,
          created_at: "2026-11-28T00:00:02Z",
        },
      ],
    });
    const pres = deriveOutputDockPresentation(truncatedJob, "stdout", "");
    assertEqual(pres.renderedStreamText, redactedText, "redacted stdout preserved verbatim");
    assertEqual(pres.emptyStateMessage, null, "non-empty output has null emptyStateMessage");
    assert(
      pres.truncationNotice !== null && pres.truncationNotice.includes("131072 B"),
      "truncation notice preserved with recorded artifact byte count",
    );
    assert(
      pres.matchingArtifact !== null && pres.matchingArtifact.id === "art-1",
      "matchingArtifact exposed for active stdout tab",
    );
    const stderrPres = deriveOutputDockPresentation(truncatedJob, "stderr", "");
    assertEqual(stderrPres.matchingArtifact, null, "no matchingArtifact when stderr has none");

    // Filter with no matches distinguishes filter miss from empty output
    const noMatch = deriveOutputDockPresentation(truncatedJob, "stdout", "nonexistent_keyword");
    assert(
      noMatch.emptyStateMessage !== null &&
        noMatch.emptyStateMessage.includes('matched filter "nonexistent_keyword"'),
      "filter miss message shown",
    );

    // Host paths stripped from error_message if ever present
    const scrubbedErr = sanitizeJobErrorMessage(
      "Failed opening /home/user/CTFForge/data/blobs/ab/secret at C:\\Users\\op\\blob",
    );
    assert(
      scrubbedErr !== null &&
        !scrubbedErr.includes("/home/user") &&
        !scrubbedErr.includes("C:\\Users") &&
        scrubbedErr.includes("[redacted-path]"),
      "absolute host paths stripped from error_message",
    );

    // Huge output stays bounded at MAX_OUTPUT_DOCK_RENDER_CHARS
    const hugeJob = makeJob({
      stdout_preview: "A".repeat(MAX_OUTPUT_DOCK_RENDER_CHARS + 500),
    });
    const hugePres = deriveOutputDockPresentation(hugeJob, "stdout", "");
    assert(
      hugePres.renderedStreamText.includes("preview capped at"),
      "oversized output bounded safely in OutputDock",
    );
  }
  passed += 1;

  return passed;
}

const passedOutputDock = runOutputDockTests();
if (typeof console !== "undefined") {
  console.log(
    `outputDockState unit tests passed: ${passedOutputDock}/5 (covering P0-4B scenarios 11-15)`,
  );
}

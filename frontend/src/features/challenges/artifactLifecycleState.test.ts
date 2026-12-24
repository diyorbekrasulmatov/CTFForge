import { parseAttachmentFilename } from "../../api/client";
import type { ChallengeFile, FindingItem, JobItem } from "../../types/api";
import { SingleFlightOperationGuard } from "./challengeManagementState";
import {
  buildArtifactListPresentation,
  computeFileDeleteImpact,
  deriveArchivedArtifactControls,
  executeScopedArtifactDownload,
  executeScopedChallengeFileDelete,
  resolveSelectionAfterFileDelete,
} from "./artifactLifecycleState";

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

export async function runArtifactDownloadTests(): Promise<number> {
  let passed = 0;

  // Header filename parsing & traversal/CRLF sanitization
  {
    assertEqual(
      parseAttachmentFilename('attachment; filename="capture_01.pcap"', "fallback.bin"),
      "capture_01.pcap",
      "clean attachment filename parsed",
    );
    const traversal = parseAttachmentFilename(
      'attachment; filename="../../etc/passwd"',
      "fallback.bin",
    );
    assert(!traversal.includes("/") && !traversal.includes(".."), "path traversal stripped");

    const crlf = parseAttachmentFilename(
      'attachment; filename="bad\r\nX-Evil: 1.bin"',
      "safe.bin",
    );
    assert(!crlf.includes("\r") && !crlf.includes("\n"), "CRLF stripped");
  }
  passed += 1;

  // Duplicate download prevention, error reporting, and challenge-switch stale isolation
  {
    const guard = new SingleFlightOperationGuard();
    let activeChallenge = "ch-1";
    let apiCalls = 0;
    let savedName = null as string | null;
    let resolveBlob = null as ((v: { blob: Blob; filename: string }) => void) | null;

    const p1 = executeScopedArtifactDownload({
      lockKey: "dl:ch-1:file-1",
      fallbackFilename: "cipher.bin",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      downloadApi: () => {
        apiCalls += 1;
        return new Promise((r) => {
          resolveBlob = r;
        });
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaveBlob: (fname) => {
        savedName = fname;
      },
    });

    const dup = await executeScopedArtifactDownload({
      lockKey: "dl:ch-1:file-1",
      fallbackFilename: "cipher.bin",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      downloadApi: async () => {
        apiCalls += 1;
        return { blob: new Blob(["x"]), filename: "cipher.bin" };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaveBlob: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "duplicate concurrent download blocked");
    assertEqual(apiCalls, 1, "single download request issued");

    resolveBlob!({ blob: new Blob(["abc"]), filename: "cipher.bin" });
    const done1 = await p1;
    assertEqual(done1.status, "downloaded", "download succeeded");
    assertEqual(savedName, "cipher.bin", "saved with sanitized filename");

    // Challenge switch while download is in-flight prevents triggering browser save for wrong challenge
    savedName = null;
    let resolveStale = null as ((v: { blob: Blob; filename: string }) => void) | null;
    const pStale = executeScopedArtifactDownload({
      lockKey: "dl:ch-1:file-2",
      fallbackFilename: "old.bin",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      downloadApi: () =>
        new Promise((r) => {
          resolveStale = r;
        }),
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onSaveBlob: (fname) => {
        savedName = fname;
      },
    });
    activeChallenge = "ch-2";
    guard.reset();
    resolveStale!({ blob: new Blob(["stale"]), filename: "old.bin" });
    const staleRes = await pStale;
    assertEqual(staleRes.status, "stale", "stale download suppressed after challenge switch");
    assertEqual(savedName, null, "browser save not triggered for stale challenge");
  }
  passed += 1;

  // Subgroup C: File delete impact warnings (children, active/terminal jobs, findings) & selection non-switching
  {
    const mkFile = (id: string, parent: string | null = null): ChallengeFile => ({
      id,
      challenge_id: "ch-1",
      parent_file_id: parent,
      original_filename: `${id}.bin`,
      sha256: "a".repeat(64),
      md5: "b".repeat(32),
      sha1: "c".repeat(40),
      size_bytes: 100,
      detected_mime: "application/octet-stream",
      magic_description: "data",
      is_extracted_child: parent !== null,
      is_notable: false,
      created_at: "2026-11-29T00:00:00Z",
    });

    const parent = mkFile("parent-1", null);
    const child = mkFile("child-1", "parent-1");
    const other = mkFile("other-1", null);

    const finding: FindingItem = {
      id: "fn-1",
      challenge_id: "ch-1",
      file_id: "other-1",
      job_id: null,
      title: "Hidden header",
      category: "forensics",
      severity: "high",
      confidence: "confirmed",
      content: "Found offset",
      evidence_json: null,
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:00Z",
    };

    const doneJob: JobItem = {
      id: "job-done",
      challenge_id: "ch-1",
      file_id: "other-1",
      tool_id: "strings",
      worker_profile: "light",
      status: "succeeded",
      params_json: {},
      equivalent_cli: "strings other-1.bin",
      exit_code: 0,
      stdout_preview: "ok",
      stderr_preview: "",
      is_truncated: false,
      error_message: null,
      started_at: null,
      finished_at: null,
      created_at: "2026-11-29T00:00:00Z",
      artifacts: [],
    };

    const parentImpact = computeFileDeleteImpact("parent-1", [parent, child, other], [finding], [doneJob]);
    assertEqual(parentImpact.isBlockedClientSide, true, "parent with child blocked client-side");
    assertEqual(parentImpact.dependentChildren.length, 1, "dependent child counted");

    const otherImpact = computeFileDeleteImpact("other-1", [parent, child, other], [finding], [doneJob]);
    assertEqual(otherImpact.isBlockedClientSide, false, "detached evidence does not block delete");
    assertEqual(otherImpact.linkedFindings.length, 1, "linked finding detected for warning");
    assertEqual(otherImpact.terminalJobs.length, 1, "terminal job detected for warning");
    assertEqual(otherImpact.warnings.length, 2, "warnings generated for findings and jobs");

    // Deleting selected file clears selection to null instead of silently switching to another file
    assertEqual(
      resolveSelectionAfterFileDelete("other-1", "other-1"),
      null,
      "deleting selected file clears selection without silent switch",
    );
    assertEqual(
      resolveSelectionAfterFileDelete("parent-1", "other-1"),
      "parent-1",
      "deleting unselected file preserves active selection",
    );
  }
  passed += 1;

  // Subgroup C: Scoped single-flight delete execution, duplicate prevention, and stale challenge isolation
  {
    const guard = new SingleFlightOperationGuard();
    let activeChallenge = "ch-1";
    let deleteCalls = 0;
    let deletedCallbackCount = 0;
    let resolveDel = null as ((v: {
      deleted: boolean;
      file_id: string;
      blob_removed: boolean;
      detached_findings: number;
      detached_jobs: number;
      used_challenge_bytes: number;
      remaining_quota_bytes: number;
    }) => void) | null;

    const pDel = executeScopedChallengeFileDelete({
      challengeId: "ch-1",
      fileId: "file-del-1",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      deleteApi: () => {
        deleteCalls += 1;
        return new Promise((r) => {
          resolveDel = r;
        });
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onDeleted: () => {
        deletedCallbackCount += 1;
      },
    });

    const dupDel = await executeScopedChallengeFileDelete({
      challengeId: "ch-1",
      fileId: "file-del-1",
      guard,
      isCurrentScope: () => activeChallenge === "ch-1",
      deleteApi: async () => {
        deleteCalls += 1;
        return {
          deleted: true,
          file_id: "file-del-1",
          blob_removed: true,
          detached_findings: 0,
          detached_jobs: 0,
          used_challenge_bytes: 0,
          remaining_quota_bytes: 1000,
        };
      },
      onBusyKeyChange: () => undefined,
      onErrorChange: () => undefined,
      onDeleted: () => {
        deletedCallbackCount += 1;
      },
    });
    assertEqual(dupDel.status, "duplicate_busy", "duplicate concurrent delete blocked");
    assertEqual(deleteCalls, 1, "only one delete API request sent");

    // Switch challenge before delete resolves -> stale callback suppressed
    activeChallenge = "ch-2";
    guard.reset();
    resolveDel!({
      deleted: true,
      file_id: "file-del-1",
      blob_removed: true,
      detached_findings: 0,
      detached_jobs: 0,
      used_challenge_bytes: 0,
      remaining_quota_bytes: 1000,
    });
    const staleDel = await pDel;
    assertEqual(staleDel.status, "stale", "stale delete response ignored after challenge switch");
    assertEqual(deletedCallbackCount, 0, "onDeleted not invoked for stale challenge");
  }
  passed += 1;

  // Subgroup D (#33): Parent-child provenance lookup, auto-analysis status, and artifact list filtering
  {
    const rootArchive: ChallengeFile = {
      id: "root-zip",
      challenge_id: "ch-1",
      parent_file_id: null,
      original_filename: "evidence_bundle.zip",
      sha256: "1".repeat(64),
      md5: "2".repeat(32),
      sha1: "3".repeat(40),
      size_bytes: 4096,
      detected_mime: "application/zip",
      magic_description: "Zip archive data",
      is_extracted_child: false,
      is_notable: false,
      has_analysis: true,
      created_at: "2026-11-29T00:00:00Z",
    };
    const childAnalyzed: ChallengeFile = {
      id: "child-a",
      challenge_id: "ch-1",
      parent_file_id: "root-zip",
      original_filename: "notes.txt",
      sha256: "4".repeat(64),
      md5: "5".repeat(32),
      sha1: "6".repeat(40),
      size_bytes: 128,
      detected_mime: "text/plain",
      magic_description: "ASCII text",
      is_extracted_child: true,
      is_notable: false,
      has_analysis: true,
      created_at: "2026-11-29T00:00:01Z",
    };
    const childDeferred: ChallengeFile = {
      id: "child-b",
      challenge_id: "ch-1",
      parent_file_id: "root-zip",
      original_filename: "heavy.bin",
      sha256: "7".repeat(64),
      md5: "8".repeat(32),
      sha1: "9".repeat(40),
      size_bytes: 512,
      detected_mime: "application/octet-stream",
      magic_description: "data",
      is_extracted_child: true,
      is_notable: false,
      has_analysis: false,
      created_at: "2026-11-29T00:00:02Z",
    };

    const allPres = buildArtifactListPresentation(
      [rootArchive, childAnalyzed, childDeferred],
      "",
      "all",
    );
    assertEqual(allPres.rootCount, 1, "1 uploaded root artifact");
    assertEqual(allPres.extractedCount, 2, "2 extracted child artifacts");
    assertEqual(allPres.items[0]!.childCount, 2, "root archive tracks 2 extracted children");
    assertEqual(
      allPres.items[1]!.parentFilename,
      "evidence_bundle.zip",
      "child resolves parent filename",
    );
    assertEqual(allPres.items[1]!.analysisStatus, "analyzed", "auto-analyzed child status");
    assertEqual(allPres.items[2]!.analysisStatus, "pending", "deferred child status");

    const extractedOnly = buildArtifactListPresentation(
      [rootArchive, childAnalyzed, childDeferred],
      "",
      "extracted",
    );
    assertEqual(extractedOnly.items.length, 2, "extracted filter isolates children");

    const parentQuery = buildArtifactListPresentation(
      [rootArchive, childAnalyzed, childDeferred],
      "evidence_bundle",
      "extracted",
    );
    assertEqual(parentQuery.items.length, 2, "children searchable by parent filename");
  }
  passed += 1;

  // QA-D-03 / NEW-AUDIT-03: Archived challenge read-only artifact & job controls helper
  {
    const archivedControls = deriveArchivedArtifactControls("archived");
    assertEqual(archivedControls.isArchived, true, "archived flag set");
    assertEqual(archivedControls.canUpload, false, "upload disabled on archived challenge");
    assertEqual(archivedControls.canDelete, false, "delete disabled on archived challenge");
    assertEqual(archivedControls.canAnalyze, false, "analyze disabled on archived challenge");
    assertEqual(archivedControls.canRunJobs, false, "run/rerun jobs disabled on archived challenge");
    assert(archivedControls.notice !== null, "archived notice returned");

    const activeControls = deriveArchivedArtifactControls("investigating");
    assertEqual(activeControls.isArchived, false, "investigating not archived");
    assertEqual(activeControls.canUpload, true, "upload enabled when active");
    assertEqual(activeControls.canDelete, true, "delete enabled when active");
    assertEqual(activeControls.canAnalyze, true, "analyze enabled when active");
    assertEqual(activeControls.canRunJobs, true, "run/rerun jobs enabled when active");
    assertEqual(activeControls.notice, null, "no archived notice when active");
  }
  passed += 1;

  return passed;
}

async function main(): Promise<void> {
  const count = await runArtifactDownloadTests();
  if (typeof console !== "undefined") {
    console.log(`artifactLifecycleState unit tests passed: ${count}/${count}`);
  }
}

void main();

import type {
  ChallengeFile,
  ChallengeFileDeleteResponse,
  FindingItem,
  JobItem,
} from "../../types/api";
import { SingleFlightOperationGuard } from "./challengeManagementState";

export function triggerBinaryBlobDownload(filename: string, blob: Blob): void {
  if (typeof document === "undefined" || typeof URL.createObjectURL !== "function") {
    return;
  }
  const safeBlob =
    blob.type === "application/octet-stream"
      ? blob
      : new Blob([blob], { type: "application/octet-stream" });
  const url = URL.createObjectURL(safeBlob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename || "artifact.bin";
  a.rel = "noopener";
  a.click();
  URL.revokeObjectURL(url);
}

export type ArtifactDownloadOutcome =
  | { status: "duplicate_busy" }
  | { status: "stale" }
  | { status: "failed"; message: string }
  | { status: "downloaded"; filename: string };

export async function executeScopedArtifactDownload(params: {
  lockKey: string;
  fallbackFilename: string;
  guard: SingleFlightOperationGuard;
  isCurrentScope: () => boolean;
  downloadApi: () => Promise<{ blob: Blob; filename: string }>;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onSaveBlob?: (filename: string, blob: Blob) => void;
}): Promise<ArtifactDownloadOutcome> {
  const {
    lockKey,
    fallbackFilename,
    guard,
    isCurrentScope,
    downloadApi,
    onBusyKeyChange,
    onErrorChange,
    onSaveBlob = triggerBinaryBlobDownload,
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
    const { blob, filename } = await downloadApi();
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const finalName = filename || fallbackFilename || "artifact.bin";
    onSaveBlob(finalName, blob);
    return { status: "downloaded", filename: finalName };
  } catch (err) {
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "Failed to download artifact";
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentScope()) {
        onBusyKeyChange(null);
      }
    }
  }
}

export type ArtifactListFilterKind = "all" | "roots" | "extracted";

export interface ArchivedArtifactControlsState {
  isArchived: boolean;
  canUpload: boolean;
  canDelete: boolean;
  canAnalyze: boolean;
  canRunJobs: boolean;
  notice: string | null;
}

export function deriveArchivedArtifactControls(
  challengeStatus: string | undefined,
): ArchivedArtifactControlsState {
  const isArchived = (challengeStatus ?? "").trim().toLowerCase() === "archived";
  if (isArchived) {
    return {
      isArchived: true,
      canUpload: false,
      canDelete: false,
      canAnalyze: false,
      canRunJobs: false,
      notice:
        "Challenge is archived. Unarchive it to upload, delete, re-analyze artifacts, or run/rerun tool jobs.",
    };
  }
  return {
    isArchived: false,
    canUpload: true,
    canDelete: true,
    canAnalyze: true,
    canRunJobs: true,
    notice: null,
  };
}

export interface PresentedChallengeFile {
  file: ChallengeFile;
  parentFilename: string | null;
  childCount: number;
  analysisStatus: "analyzed" | "pending" | "unknown";
}

export function buildArtifactListPresentation(
  files: readonly ChallengeFile[],
  filterQuery = "",
  filterKind: ArtifactListFilterKind = "all",
): {
  items: PresentedChallengeFile[];
  totalCount: number;
  rootCount: number;
  extractedCount: number;
} {
  const byId = new Map<string, ChallengeFile>();
  const childCountById = new Map<string, number>();

  for (const f of files) {
    byId.set(f.id, f);
    if (f.parent_file_id) {
      childCountById.set(f.parent_file_id, (childCountById.get(f.parent_file_id) ?? 0) + 1);
    }
  }

  let rootCount = 0;
  let extractedCount = 0;
  const enriched: PresentedChallengeFile[] = files.map((file) => {
    const isChild = Boolean(file.is_extracted_child || file.parent_file_id);
    if (isChild) {
      extractedCount += 1;
    } else {
      rootCount += 1;
    }
    const parent = file.parent_file_id ? byId.get(file.parent_file_id) ?? null : null;
    const parentFilename = isChild
      ? parent
        ? parent.original_filename
        : "Unavailable parent"
      : null;
    const analysisStatus: PresentedChallengeFile["analysisStatus"] =
      file.has_analysis === true
        ? "analyzed"
        : file.has_analysis === false
          ? "pending"
          : "unknown";
    return {
      file,
      parentFilename,
      childCount: childCountById.get(file.id) ?? 0,
      analysisStatus,
    };
  });

  const q = filterQuery.trim().toLowerCase();
  const filtered = enriched.filter((entry) => {
    const isChild = Boolean(entry.file.is_extracted_child || entry.file.parent_file_id);
    if (filterKind === "roots" && isChild) {
      return false;
    }
    if (filterKind === "extracted" && !isChild) {
      return false;
    }
    if (!q) {
      return true;
    }
    return (
      entry.file.original_filename.toLowerCase().includes(q) ||
      entry.file.detected_mime.toLowerCase().includes(q) ||
      entry.file.sha256.toLowerCase().includes(q) ||
      (entry.parentFilename !== null && entry.parentFilename.toLowerCase().includes(q))
    );
  });

  return {
    items: filtered,
    totalCount: files.length,
    rootCount,
    extractedCount,
  };
}

export interface FileDeleteImpact {
  dependentChildren: ChallengeFile[];
  activeJobs: JobItem[];
  terminalJobs: JobItem[];
  linkedFindings: FindingItem[];
  isBlockedClientSide: boolean;
  warnings: string[];
}

export function computeFileDeleteImpact(
  fileId: string,
  files: readonly ChallengeFile[],
  findings: readonly FindingItem[],
  jobs: readonly JobItem[],
): FileDeleteImpact {
  const dependentChildren = files.filter((f) => f.parent_file_id === fileId);
  const activeJobs = jobs.filter(
    (j) => j.file_id === fileId && (j.status === "queued" || j.status === "running"),
  );
  const terminalJobs = jobs.filter(
    (j) => j.file_id === fileId && j.status !== "queued" && j.status !== "running",
  );
  const linkedFindings = findings.filter((fn) => fn.file_id === fileId);

  const warnings: string[] = [];
  if (dependentChildren.length > 0) {
    warnings.push(
      `This parent artifact has ${dependentChildren.length} extracted child artifact(s). Delete extracted child artifacts first.`,
    );
  }
  if (activeJobs.length > 0) {
    warnings.push(
      `${activeJobs.length} job(s) are currently queued or running against this artifact. Wait for completion or cancel them first.`,
    );
  }
  if (linkedFindings.length > 0) {
    warnings.push(
      `${linkedFindings.length} linked finding(s) will be preserved and safely detached from this file.`,
    );
  }
  if (terminalJobs.length > 0) {
    warnings.push(
      `${terminalJobs.length} completed job record(s) and recorded job output artifacts will be preserved.`,
    );
  }

  return {
    dependentChildren,
    activeJobs,
    terminalJobs,
    linkedFindings,
    isBlockedClientSide: dependentChildren.length > 0 || activeJobs.length > 0,
    warnings,
  };
}

export function resolveSelectionAfterFileDelete(
  currentSelectedFileId: string | null,
  deletedFileId: string,
): string | null {
  if (!currentSelectedFileId) {
    return null;
  }
  return currentSelectedFileId === deletedFileId ? null : currentSelectedFileId;
}

export type ChallengeFileDeleteOutcome =
  | { status: "duplicate_busy" }
  | { status: "stale" }
  | { status: "failed"; message: string }
  | { status: "deleted"; response: ChallengeFileDeleteResponse };

export async function executeScopedChallengeFileDelete(params: {
  challengeId: string;
  fileId: string;
  guard: SingleFlightOperationGuard;
  isCurrentScope: () => boolean;
  deleteApi: (challengeId: string, fileId: string) => Promise<ChallengeFileDeleteResponse>;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onDeleted: (response: ChallengeFileDeleteResponse) => Promise<void> | void;
}): Promise<ChallengeFileDeleteOutcome> {
  const {
    challengeId,
    fileId,
    guard,
    isCurrentScope,
    deleteApi,
    onBusyKeyChange,
    onErrorChange,
    onDeleted,
  } = params;

  if (!isCurrentScope()) {
    return { status: "stale" };
  }

  const lockKey = `del:${challengeId}:${fileId}`;
  const lock = guard.tryAcquire(lockKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  onBusyKeyChange(lockKey);
  onErrorChange(null);

  try {
    const response = await deleteApi(challengeId, fileId);
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    await onDeleted(response);
    return { status: "deleted", response };
  } catch (err) {
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "Failed to delete artifact";
    onErrorChange(msg);
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isCurrentScope()) {
        onBusyKeyChange(null);
      }
    }
  }
}

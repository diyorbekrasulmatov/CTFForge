import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";

export class ForensicsSlotTracker {
  private readonly epochs = new Map<string, number>();

  begin(slot: string): number {
    const next = (this.epochs.get(slot) ?? 0) + 1;
    this.epochs.set(slot, next);
    return next;
  }

  isCurrent(slot: string, seq: number): boolean {
    return (this.epochs.get(slot) ?? 0) === seq;
  }

  invalidateAll(): void {
    for (const key of Array.from(this.epochs.keys())) {
      this.epochs.set(key, (this.epochs.get(key) ?? 0) + 1);
    }
  }
}

export function evaluateForensicsPollStep(
  status: string,
  attempts: number,
  maxAttempts: number,
): "continue" | "timeout_resume" | "terminal" {
  const active = status === "queued" || status === "running";
  if (!active) {
    return "terminal";
  }
  return attempts < maxAttempts ? "continue" : "timeout_resume";
}

export interface ForensicsArchivedControlsState {
  isArchived: boolean;
  canUploadArtifact: boolean;
  canPromoteChildren: boolean;
  canExtractArchives: boolean;
  canSubmitJobs: boolean;
  notice: string | null;
}

export function deriveForensicsArchivedControls(
  challengeStatus: string | undefined,
): ForensicsArchivedControlsState {
  const isArchived = (challengeStatus ?? "").trim().toLowerCase() === "archived";
  if (isArchived) {
    return {
      isArchived: true,
      canUploadArtifact: false,
      canPromoteChildren: false,
      canExtractArchives: false,
      canSubmitJobs: false,
      notice:
        "Bound challenge is archived (read-only mode). Read-only triage, hex/strings, slice preview, archive manifest inspection, stego/PCAP inspection, and downloads remain available; unarchive the challenge to upload artifacts, promote carved/extracted child files, or launch Binwalk/TShark jobs.",
    };
  }
  return {
    isArchived: false,
    canUploadArtifact: true,
    canPromoteChildren: true,
    canExtractArchives: true,
    canSubmitJobs: true,
    notice: null,
  };
}

export function deriveForensicsBootstrapError(
  catalogError: string | null,
  challengesError: string | null,
): string | null {
  return catalogError ?? challengesError;
}

export function resolveForensicsPinnedChallenge<T extends { id: string }>(params: {
  selectedChallengeId: string;
  loadedChallenges: readonly T[];
  fetchedChallenge: T | null;
}): T | null {
  const targetId = params.selectedChallengeId.trim();
  if (!targetId) {
    return null;
  }
  const inLoaded = params.loadedChallenges.find((ch) => ch.id === targetId);
  if (inLoaded) {
    return inLoaded;
  }
  if (params.fetchedChallenge && params.fetchedChallenge.id === targetId) {
    return params.fetchedChallenge;
  }
  return null;
}

export function buildForensicsManualFlagPayload(rawValue: string): {
  value: string;
  status: "candidate";
  mark_challenge_solved: false;
  source_type: "lab";
} | null {
  const clean = rawValue.trim();
  if (!clean) {
    return null;
  }
  return {
    value: clean,
    status: "candidate",
    mark_challenge_solved: false,
    source_type: "lab",
  };
}

export async function executeForensicsSingleFlightSave<T>(params: {
  lockKey: string;
  guard: SingleFlightOperationGuard;
  isCurrentScope: () => boolean;
  saveApi: () => Promise<T>;
  fallbackError: string;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onSuccess: (result: T) => void;
}): Promise<{ status: "duplicate_busy" | "stale" | "failed" | "succeeded"; data?: T }> {
  const {
    lockKey,
    guard,
    isCurrentScope,
    saveApi,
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
    const data = await saveApi();
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    onSuccess(data);
    return { status: "succeeded", data };
  } catch (err) {
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const msg =
      err &&
      typeof err === "object" &&
      "message" in err &&
      typeof (err as { message?: unknown }).message === "string" &&
      (err as { message: string }).message.trim()
        ? (err as { message: string }).message
        : fallbackError;
    onErrorChange(msg);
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

import type {
  ChallengeFile,
  FindingItem,
  JobItem,
  MaskedFlag,
  NoteItem,
} from "../../types/api";
import { SingleFlightOperationGuard } from "./challengeManagementState";
import type { ScopedChallengeData } from "./workspaceHexState";

export const FINDING_SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export const FINDING_CONFIDENCES = ["confirmed", "hypothesis", "info"] as const;

export type FindingSeverityOption = (typeof FINDING_SEVERITIES)[number];
export type FindingConfidenceOption = (typeof FINDING_CONFIDENCES)[number];

export interface FindingFormDraft {
  title: string;
  category: string;
  severity: FindingSeverityOption;
  confidence: FindingConfidenceOption;
  content: string;
  fileId: string;
  jobId: string;
  evidenceJsonText: string;
}

export interface ValidatedFindingPayload {
  title: string;
  category: string;
  severity: FindingSeverityOption;
  confidence: FindingConfidenceOption;
  content: string;
  file_id: string | null;
  job_id: string | null;
  evidence_json: Record<string, unknown> | unknown[] | null;
}

function normalizeSeverity(raw: string | undefined): FindingSeverityOption {
  const lower = (raw ?? "medium").trim().toLowerCase();
  return (FINDING_SEVERITIES as readonly string[]).includes(lower)
    ? (lower as FindingSeverityOption)
    : "medium";
}

function normalizeConfidence(raw: string | undefined): FindingConfidenceOption {
  const lower = (raw ?? "confirmed").trim().toLowerCase();
  return (FINDING_CONFIDENCES as readonly string[]).includes(lower)
    ? (lower as FindingConfidenceOption)
    : "confirmed";
}

export function createEmptyFindingDraft(
  defaultCategory = "forensics",
  initialFileId: string | null = null,
): FindingFormDraft {
  return {
    title: "",
    category: defaultCategory.trim() || "forensics",
    severity: "medium",
    confidence: "confirmed",
    content: "",
    fileId: initialFileId ?? "",
    jobId: "",
    evidenceJsonText: "",
  };
}

export function buildFindingDraftFromModel(finding: FindingItem): FindingFormDraft {
  let evidenceJsonText = "";
  if (finding.evidence_json !== null && finding.evidence_json !== undefined) {
    try {
      evidenceJsonText = JSON.stringify(finding.evidence_json, null, 2);
    } catch {
      evidenceJsonText = "";
    }
  }
  return {
    title: finding.title,
    category: finding.category || "forensics",
    severity: normalizeSeverity(finding.severity),
    confidence: normalizeConfidence(finding.confidence),
    content: finding.content ?? "",
    fileId: finding.file_id ?? "",
    jobId: finding.job_id ?? "",
    evidenceJsonText,
  };
}

export function validateFindingFormDraft(
  draft: FindingFormDraft,
  validChallengeFileIds: ReadonlySet<string>,
  validChallengeJobIds: ReadonlySet<string>,
): { ok: true; payload: ValidatedFindingPayload } | { ok: false; error: string } {
  const cleanTitle = draft.title.trim();
  if (!cleanTitle) {
    return { ok: false, error: "Finding title is required." };
  }
  if (cleanTitle.length > 200) {
    return { ok: false, error: "Finding title must be 200 characters or fewer." };
  }

  const cleanCategory = draft.category.trim() || "forensics";
  if (cleanCategory.length > 32) {
    return { ok: false, error: "Finding category must be 32 characters or fewer." };
  }

  if (draft.content.length > 30_000) {
    return { ok: false, error: "Finding content must be 30,000 characters or fewer." };
  }

  const cleanFileId = draft.fileId.trim();
  if (cleanFileId && !validChallengeFileIds.has(cleanFileId)) {
    return {
      ok: false,
      error: "Selected linked file does not belong to the active challenge.",
    };
  }

  const cleanJobId = draft.jobId.trim();
  if (cleanJobId && !validChallengeJobIds.has(cleanJobId)) {
    return {
      ok: false,
      error: "Selected linked job does not belong to the active challenge.",
    };
  }

  let parsedEvidence: Record<string, unknown> | unknown[] | null = null;
  const trimmedJson = draft.evidenceJsonText.trim();
  if (trimmedJson) {
    try {
      const parsed: unknown = JSON.parse(trimmedJson);
      if (parsed === null || typeof parsed !== "object") {
        return {
          ok: false,
          error: "Evidence JSON must be a JSON object ({...}) or array ([...]).",
        };
      }
      parsedEvidence = parsed as Record<string, unknown> | unknown[];
    } catch {
      return {
        ok: false,
        error: "Evidence JSON is not valid JSON syntax.",
      };
    }
  }

  return {
    ok: true,
    payload: {
      title: cleanTitle,
      category: cleanCategory,
      severity: normalizeSeverity(draft.severity),
      confidence: normalizeConfidence(draft.confidence),
      content: draft.content,
      file_id: cleanFileId || null,
      job_id: cleanJobId || null,
      evidence_json: parsedEvidence,
    },
  };
}

export interface FindingDisplayMetadata {
  linkedFileName: string | null;
  missingLinkedFile: boolean;
  linkedJobLabel: string | null;
  missingLinkedJob: boolean;
  hasEvidenceJson: boolean;
  formattedEvidenceJson: string | null;
  wasUpdated: boolean;
}

export function deriveFindingDisplayMetadata(
  finding: FindingItem,
  files: readonly ChallengeFile[],
  jobs: readonly JobItem[],
): FindingDisplayMetadata {
  let linkedFileName: string | null = null;
  let missingLinkedFile = false;
  if (finding.file_id) {
    const f = files.find((item) => item.id === finding.file_id && item.challenge_id === finding.challenge_id);
    if (f) {
      linkedFileName = f.original_filename;
    } else {
      missingLinkedFile = true;
    }
  }

  let linkedJobLabel: string | null = null;
  let missingLinkedJob = false;
  if (finding.job_id) {
    const j = jobs.find((item) => item.id === finding.job_id && item.challenge_id === finding.challenge_id);
    if (j) {
      linkedJobLabel = `${j.tool_id} (${j.status})`;
    } else {
      missingLinkedJob = true;
    }
  }

  const hasEvidenceJson = finding.evidence_json !== null && finding.evidence_json !== undefined;
  let formattedEvidenceJson: string | null = null;
  if (hasEvidenceJson) {
    try {
      formattedEvidenceJson = JSON.stringify(finding.evidence_json, null, 2);
    } catch {
      formattedEvidenceJson = String(finding.evidence_json);
    }
  }

  return {
    linkedFileName,
    missingLinkedFile,
    linkedJobLabel,
    missingLinkedJob,
    hasEvidenceJson,
    formattedEvidenceJson,
    wasUpdated: Boolean(finding.updated_at && finding.updated_at !== finding.created_at),
  };
}

export function mergeFindingIntoList(
  prev: readonly FindingItem[],
  updated: FindingItem,
  expectedChallengeId: string,
): FindingItem[] {
  if (updated.challenge_id !== expectedChallengeId) {
    return [...prev];
  }
  const idx = prev.findIndex((f) => f.id === updated.id);
  if (idx === -1) {
    return [updated, ...prev];
  }
  const next = [...prev];
  next[idx] = updated;
  return next;
}

export type ScopedMutationOutcome<T> =
  | { status: "validation_error"; message: string }
  | { status: "duplicate_busy" }
  | { status: "stale" }
  | { status: "failed"; message: string }
  | { status: "succeeded"; data: T };

function extractErrorMessage(err: unknown, fallback: string): string {
  if (
    err &&
    typeof err === "object" &&
    "message" in err &&
    typeof (err as { message?: unknown }).message === "string" &&
    (err as { message: string }).message.trim()
  ) {
    return (err as { message: string }).message;
  }
  return fallback;
}

export async function executeScopedFindingMutation<T>(params: {
  lockKey: string;
  guard: SingleFlightOperationGuard;
  isCurrentScope: () => boolean;
  mutateApi: () => Promise<T>;
  fallbackError: string;
  onBusyKeyChange: (key: string | null) => void;
  onErrorChange: (message: string | null) => void;
  onSuccess: (data: T) => Promise<void> | void;
}): Promise<ScopedMutationOutcome<T>> {
  const {
    lockKey,
    guard,
    isCurrentScope,
    mutateApi,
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
    const result = await mutateApi();
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    await onSuccess(result);
    return { status: "succeeded", data: result };
  } catch (err) {
    if (!isCurrentScope()) {
      return { status: "stale" };
    }
    const msg = extractErrorMessage(err, fallbackError);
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

// ---------------- Subgroup B: Note Lifecycle ---------------- //

export interface NoteFormDraft {
  title: string;
  contentMarkdown: string;
  pinned: boolean;
}

export interface ValidatedNotePayload {
  title: string;
  content_markdown: string;
  pinned: boolean;
}

export function createEmptyNoteDraft(): NoteFormDraft {
  return {
    title: "",
    contentMarkdown: "",
    pinned: false,
  };
}

export function buildNoteDraftFromModel(note: NoteItem): NoteFormDraft {
  return {
    title: note.title,
    contentMarkdown: note.content_markdown ?? "",
    pinned: Boolean(note.pinned),
  };
}

export function validateNoteFormDraft(
  draft: NoteFormDraft,
): { ok: true; payload: ValidatedNotePayload } | { ok: false; error: string } {
  const cleanTitle = draft.title.trim();
  if (!cleanTitle) {
    return { ok: false, error: "Note title is required." };
  }
  if (cleanTitle.length > 200) {
    return { ok: false, error: "Note title must be 200 characters or fewer." };
  }
  if (draft.contentMarkdown.length > 50_000) {
    return { ok: false, error: "Note Markdown content must be 50,000 characters or fewer." };
  }
  return {
    ok: true,
    payload: {
      title: cleanTitle,
      content_markdown: draft.contentMarkdown,
      pinned: Boolean(draft.pinned),
    },
  };
}

export function sortNotesPinnedFirst(notes: readonly NoteItem[]): NoteItem[] {
  return [...notes].sort((a, b) => {
    if (a.pinned !== b.pinned) {
      return a.pinned ? -1 : 1;
    }
    return b.updated_at.localeCompare(a.updated_at);
  });
}

export function mergeNoteIntoList(
  prev: readonly NoteItem[],
  updated: NoteItem,
  expectedChallengeId: string,
): NoteItem[] {
  if (updated.challenge_id !== expectedChallengeId) {
    return [...prev];
  }
  const filtered = prev.filter((n) => n.id !== updated.id);
  return sortNotesPinnedFirst([updated, ...filtered]);
}

// ---------------- Subgroup C: Flag Candidate Lifecycle ---------------- //

export type ManualFlagCreateStatus = "candidate" | "confirmed";
export type FlagLifecycleStatus = "candidate" | "confirmed" | "rejected";

export interface ManualFlagDraft {
  value: string;
  status: ManualFlagCreateStatus;
  markChallengeSolved: boolean;
}

export function createEmptyManualFlagDraft(): ManualFlagDraft {
  return {
    value: "",
    status: "candidate",
    markChallengeSolved: false,
  };
}

export function validateManualFlagDraft(
  draft: ManualFlagDraft,
  challengeIsArchived: boolean,
):
  | {
      ok: true;
      payload: {
        value: string;
        status: ManualFlagCreateStatus;
        mark_challenge_solved: boolean;
        source_type: "manual";
      };
    }
  | { ok: false; error: string } {
  const cleanValue = draft.value.trim();
  if (!cleanValue) {
    return { ok: false, error: "Flag or candidate value is required." };
  }
  if (cleanValue.length > 512) {
    return { ok: false, error: "Flag value must be 512 characters or fewer." };
  }
  const markSolved =
    draft.status === "confirmed" && !challengeIsArchived ? Boolean(draft.markChallengeSolved) : false;

  return {
    ok: true,
    payload: {
      value: cleanValue,
      status: draft.status,
      mark_challenge_solved: markSolved,
      source_type: "manual",
    },
  };
}

export type RevealedFlagsStateMap = Record<string, ScopedChallengeData<string>>;

export function setRevealedFlagValue(
  prev: RevealedFlagsStateMap,
  challengeId: string,
  flagId: string,
  plaintext: string,
): RevealedFlagsStateMap {
  return {
    ...prev,
    [flagId]: { challengeId, data: plaintext },
  };
}

export function hideRevealedFlagValue(
  prev: RevealedFlagsStateMap,
  flagId: string,
): RevealedFlagsStateMap {
  if (!(flagId in prev)) {
    return prev;
  }
  const next: RevealedFlagsStateMap = {};
  for (const [k, v] of Object.entries(prev)) {
    if (k !== flagId) {
      next[k] = v;
    }
  }
  return next;
}

export function clearRevealedFlagsState(): RevealedFlagsStateMap {
  return {};
}

export interface FlagCardPresentation {
  normalizedStatus: FlagLifecycleStatus;
  statusLabel: string;
  statusTone: "success" | "warn" | "danger";
  isRevealed: boolean;
  displayValue: string;
  canConfirm: boolean;
  canReject: boolean;
  canRestoreCandidate: boolean;
  sourceBadgeLabel: string;
}

export function deriveFlagCardPresentation(
  flag: MaskedFlag,
  revealedValue: string | null,
): FlagCardPresentation {
  const rawStatus = (flag.status || "candidate").trim().toLowerCase();
  const normalizedStatus: FlagLifecycleStatus =
    rawStatus === "confirmed"
      ? "confirmed"
      : rawStatus === "rejected"
        ? "rejected"
        : "candidate";

  const statusLabel = normalizedStatus.toUpperCase();
  const statusTone: FlagCardPresentation["statusTone"] =
    normalizedStatus === "confirmed"
      ? "success"
      : normalizedStatus === "rejected"
        ? "danger"
        : "warn";

  const isRevealed = revealedValue !== null;
  // Avoid treating an already rejected candidate as newly confirmed in one click:
  // rejected candidates must first be restored to 'candidate' explicitly.
  const canConfirm = normalizedStatus === "candidate";
  const canReject = normalizedStatus === "candidate" || normalizedStatus === "confirmed";
  const canRestoreCandidate =
    normalizedStatus === "rejected" || normalizedStatus === "confirmed";

  return {
    normalizedStatus,
    statusLabel,
    statusTone,
    isRevealed,
    displayValue: revealedValue ?? flag.value_masked,
    canConfirm,
    canReject,
    canRestoreCandidate,
    sourceBadgeLabel: `src:${flag.source_type || "manual"}`,
  };
}

export function shouldOfferRevertSolvedChallenge(params: {
  previousFlagStatus: string;
  updatedFlag: MaskedFlag;
  currentChallengeStatus: string | undefined;
}): boolean {
  const { previousFlagStatus, updatedFlag, currentChallengeStatus } = params;
  const wasConfirmed = previousFlagStatus.trim().toLowerCase() === "confirmed";
  const nextStatus = (updatedFlag.status || "").trim().toLowerCase();
  const effectiveChallengeStatus = (
    updatedFlag.challenge_status ??
    currentChallengeStatus ??
    ""
  )
    .trim()
    .toLowerCase();
  return (
    wasConfirmed &&
    nextStatus !== "confirmed" &&
    effectiveChallengeStatus === "solved" &&
    updatedFlag.remaining_confirmed_flags === 0
  );
}

// ---------------- Subgroup D: Attribution & File-Switch Preservation ---------------- //

export function detachDeletedFileFromFindingDraft(
  draft: FindingFormDraft,
  deletedFileId: string,
): FindingFormDraft {
  if (!draft.fileId || draft.fileId !== deletedFileId) {
    return draft;
  }
  return {
    ...draft,
    fileId: "",
  };
}

export function syncPristineFindingDraftCategory(
  draft: FindingFormDraft,
  challengeCategory: string,
): FindingFormDraft {
  const isPristine =
    !draft.title.trim() &&
    !draft.content.trim() &&
    !draft.fileId &&
    !draft.jobId &&
    !draft.evidenceJsonText.trim();
  if (!isPristine) {
    return draft;
  }
  const cleanCat = challengeCategory.trim() || "forensics";
  if (draft.category === cleanCat) {
    return draft;
  }
  return {
    ...draft,
    category: cleanCat,
  };
}

export interface SelectableFindingJobOption {
  id: string;
  label: string;
  isHistorical: boolean;
}

export function buildSelectableFindingJobs(
  jobs: readonly JobItem[],
  preservedJobId: string | null | undefined,
): { options: SelectableFindingJobOption[]; validJobIds: Set<string> } {
  const options: SelectableFindingJobOption[] = jobs.map((jb) => ({
    id: jb.id,
    label: `${jb.tool_id} — ${jb.status} (${jb.id.slice(0, 8)})`,
    isHistorical: false,
  }));
  const validJobIds = new Set<string>(jobs.map((jb) => jb.id));
  const cleanPreserved = preservedJobId?.trim() ?? "";
  if (cleanPreserved && !validJobIds.has(cleanPreserved)) {
    validJobIds.add(cleanPreserved);
    options.push({
      id: cleanPreserved,
      label: `Historical linked job (${cleanPreserved.slice(0, 8)})`,
      isHistorical: true,
    });
  }
  return { options, validJobIds };
}

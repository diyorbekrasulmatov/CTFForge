import type {
  AnalysisRun,
  Challenge,
  ChallengeFile,
  ChallengeHint,
  FindingItem,
  HexPage,
  JobItem,
  MaskedFlag,
  NoteItem,
  ReportExportResponse,
  TimelineEvent,
} from "../../types/api";
import type { PersistedWriteupBaseline, WriteupOpStatus } from "./workspaceWriteupState";

export const WORKSPACE_HEX_MIN_LIMIT = 64;
export const WORKSPACE_HEX_MAX_LIMIT = 4096;
export const WORKSPACE_HEX_DEFAULT_LIMIT = 512;
export const WORKSPACE_HEX_MAX_OFFSET = 52_428_800;
export const WORKSPACE_HEX_WINDOW_SIZES = [64, 256, 512, 1024, 2048, 4096] as const;

const HEX_ROW_BYTES = 16;
const HEX_COLUMN_WIDTH = HEX_ROW_BYTES * 3 - 1; // 47 chars: "00 01 ... 0f"

export interface ScopedChallengeData<T> {
  challengeId: string;
  data: T;
}

export interface ScopedWorkspaceArtifactData<T> {
  challengeId: string;
  fileId: string;
  data: T;
}

export function unwrapScopedChallengeData<T>(
  scoped: ScopedChallengeData<T> | null,
  challengeId: string,
): T | null {
  if (!scoped || scoped.challengeId !== challengeId) {
    return null;
  }
  return scoped.data;
}

export function unwrapScopedArtifactData<T>(
  scoped: ScopedWorkspaceArtifactData<T> | null,
  challengeId: string,
  fileId: string | null,
): T | null {
  if (!scoped || !fileId || scoped.challengeId !== challengeId || scoped.fileId !== fileId) {
    return null;
  }
  return scoped.data;
}

export function formatHexOffset(offset: number): string {
  const safe = Number.isFinite(offset) ? Math.max(0, Math.trunc(offset)) : 0;
  return `0x${safe.toString(16).padStart(8, "0")}`;
}

export function clampHexWindowLimit(limit: number): number {
  if (!Number.isFinite(limit)) {
    return WORKSPACE_HEX_DEFAULT_LIMIT;
  }
  return Math.max(WORKSPACE_HEX_MIN_LIMIT, Math.min(WORKSPACE_HEX_MAX_LIMIT, Math.trunc(limit)));
}

export type ParsedHexOffsetResult =
  | { ok: true; offset: number }
  | { ok: false; error: string };

export function parseHexJumpOffset(raw: string): ParsedHexOffsetResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      ok: false,
      error: "Enter a non-negative decimal (e.g. 512) or hexadecimal (e.g. 0x200) offset.",
    };
  }

  let parsed: number;
  if (/^0[xX][0-9a-fA-F]+$/.test(trimmed)) {
    parsed = Number.parseInt(trimmed.slice(2), 16);
  } else if (/^\d+$/.test(trimmed)) {
    parsed = Number.parseInt(trimmed, 10);
  } else {
    return {
      ok: false,
      error: "Invalid offset format. Use non-negative decimal digits or a 0x hexadecimal prefix.",
    };
  }

  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return { ok: false, error: "Offset exceeds safe integer range." };
  }

  return { ok: true, offset: parsed };
}

export interface ClampedHexOffset {
  offset: number;
  clampedToFileEnd: boolean;
  clampedToMaxOffset: boolean;
}

export function clampHexOffsetToBounds(
  requestedOffset: number,
  totalSize: number | null,
): ClampedHexOffset {
  const nonNegative = Number.isFinite(requestedOffset)
    ? Math.max(0, Math.trunc(requestedOffset))
    : 0;

  let offset = nonNegative;
  let clampedToMaxOffset = false;
  if (offset > WORKSPACE_HEX_MAX_OFFSET) {
    offset = WORKSPACE_HEX_MAX_OFFSET;
    clampedToMaxOffset = true;
  }

  let clampedToFileEnd = false;
  if (totalSize !== null && Number.isFinite(totalSize)) {
    const cleanTotal = Math.max(0, Math.trunc(totalSize));
    if (cleanTotal === 0) {
      if (offset > 0) {
        clampedToFileEnd = true;
      }
      offset = 0;
    } else if (offset >= cleanTotal) {
      const lastRowStart = Math.floor((cleanTotal - 1) / HEX_ROW_BYTES) * HEX_ROW_BYTES;
      offset = Math.min(WORKSPACE_HEX_MAX_OFFSET, lastRowStart);
      clampedToFileEnd = true;
    }
  }

  return { offset, clampedToFileEnd, clampedToMaxOffset };
}

export interface HexPaginationState {
  offset: number;
  limit: number;
  totalSize: number;
  bytesReturned: number;
  canPrev: boolean;
  canNext: boolean;
  prevOffset: number;
  nextOffset: number;
  startByte: number;
  endByteInclusive: number;
}

export function computeHexPaginationState(
  offset: number,
  limit: number,
  totalSize: number,
  bytesReturned: number,
): HexPaginationState {
  const safeOffset = Number.isFinite(offset) ? Math.max(0, Math.trunc(offset)) : 0;
  const safeLimit = clampHexWindowLimit(limit);
  const safeTotal = Number.isFinite(totalSize) ? Math.max(0, Math.trunc(totalSize)) : 0;
  const safeReturned = Number.isFinite(bytesReturned) ? Math.max(0, Math.trunc(bytesReturned)) : 0;

  const canPrev = safeOffset > 0;
  const prevOffset = canPrev ? Math.max(0, safeOffset - safeLimit) : 0;

  const nextCandidate = safeOffset + safeLimit;
  const canNext =
    safeTotal > 0 && nextCandidate < safeTotal && nextCandidate <= WORKSPACE_HEX_MAX_OFFSET;
  const nextOffset = canNext ? nextCandidate : safeOffset;

  const startByte = safeReturned > 0 ? safeOffset : 0;
  const endByteInclusive = safeReturned > 0 ? safeOffset + safeReturned - 1 : 0;

  return {
    offset: safeOffset,
    limit: safeLimit,
    totalSize: safeTotal,
    bytesReturned: safeReturned,
    canPrev,
    canNext,
    prevOffset,
    nextOffset,
    startByte,
    endByteInclusive,
  };
}

export function padHexBytesColumn(hex: string): string {
  return hex.padEnd(HEX_COLUMN_WIDTH, " ");
}

export function padAsciiColumn(ascii: string): string {
  return ascii.padEnd(HEX_ROW_BYTES, " ");
}

export class WorkspaceAsyncTracker {
  private mounted = true;
  private activeChallengeId = "";
  private activeFileId: string | null = null;
  private challengeEpoch = 0;
  private fileEpoch = 0;
  private hexReqEpoch = 0;
  private analysisReqEpoch = 0;

  mount(): void {
    this.mounted = true;
  }

  unmount(): void {
    this.mounted = false;
    this.challengeEpoch += 1;
    this.fileEpoch += 1;
    this.hexReqEpoch += 1;
    this.analysisReqEpoch += 1;
  }

  getChallengeId(): string {
    return this.activeChallengeId;
  }

  getFileId(): string | null {
    return this.activeFileId;
  }

  /**
   * Bind tracker to ``challengeId``. Returns ``true`` when switching away from a
   * previously active challenge so callers can reset challenge-scoped UI state.
   */
  setActiveChallenge(challengeId: string): boolean {
    if (this.activeChallengeId === "") {
      this.activeChallengeId = challengeId;
      this.challengeEpoch += 1;
      return false;
    }
    if (this.activeChallengeId !== challengeId) {
      this.activeChallengeId = challengeId;
      this.activeFileId = null;
      this.challengeEpoch += 1;
      this.fileEpoch += 1;
      this.hexReqEpoch += 1;
      this.analysisReqEpoch += 1;
      return true;
    }
    return false;
  }

  selectFile(fileId: string | null): boolean {
    if (this.activeFileId === fileId) {
      return false;
    }
    this.activeFileId = fileId;
    this.fileEpoch += 1;
    this.hexReqEpoch += 1;
    this.analysisReqEpoch += 1;
    return true;
  }

  beginChallengeOp(challengeId: string): { isCurrent: () => boolean } {
    const capChEpoch = this.challengeEpoch;
    return {
      isCurrent: () =>
        this.mounted &&
        this.activeChallengeId === challengeId &&
        this.challengeEpoch === capChEpoch,
    };
  }

  beginHexRequest(challengeId: string, fileId: string): { isCurrent: () => boolean } {
    const capChEpoch = this.challengeEpoch;
    const capFileEpoch = this.fileEpoch;
    const capHexEpoch = ++this.hexReqEpoch;
    return {
      isCurrent: () =>
        this.mounted &&
        this.activeChallengeId === challengeId &&
        this.activeFileId === fileId &&
        this.challengeEpoch === capChEpoch &&
        this.fileEpoch === capFileEpoch &&
        this.hexReqEpoch === capHexEpoch,
    };
  }

  beginAnalysisRequest(challengeId: string, fileId: string): { isCurrent: () => boolean } {
    const capChEpoch = this.challengeEpoch;
    const capFileEpoch = this.fileEpoch;
    const capAnEpoch = ++this.analysisReqEpoch;
    return {
      isCurrent: () =>
        this.mounted &&
        this.activeChallengeId === challengeId &&
        this.activeFileId === fileId &&
        this.challengeEpoch === capChEpoch &&
        this.fileEpoch === capFileEpoch &&
        this.analysisReqEpoch === capAnEpoch,
    };
  }
}

export interface WorkspaceChallengeResetSnapshot {
  challenge: Challenge | null;
  files: ChallengeFile[];
  hints: ChallengeHint[];
  flags: MaskedFlag[];
  timeline: TimelineEvent[];
  jobs: JobItem[];
  findings: FindingItem[];
  notes: NoteItem[];
  selectedFileId: string | null;
  hexOffset: number;
  hexJumpInput: string;
  hexState: ScopedWorkspaceArtifactData<HexPage> | null;
  hexLoading: boolean;
  hexError: string | null;
  hexBoundaryNotice: string | null;
  analysisState: ScopedWorkspaceArtifactData<AnalysisRun> | null;
  analysisLoading: boolean;
  activeJob: JobItem | null;
  runningJob: boolean;
  toolLaunchError: string | null;
  toolParamFieldErrors: Record<string, string>;
  revealedMap: Record<string, ScopedChallengeData<string>>;
  exportedReportState: ScopedChallengeData<ReportExportResponse> | null;
  persistedWriteupState: ScopedChallengeData<PersistedWriteupBaseline> | null;
  writeupOpStatus: WriteupOpStatus;
  writeupError: string | null;
  includeFlagExport: boolean;
  writeupTitle: string;
  writeupBody: string;
  lessonsLearned: string;
  flagInput: string;
  hintTitle: string;
  hintContent: string;
  findingTitle: string;
  findingSeverity: string;
  findingContent: string;
  noteTitle: string;
  noteContent: string;
  uploading: boolean;
  error: string | null;
  loading: boolean;
}

export function createResetWorkspaceStateSnapshot(): WorkspaceChallengeResetSnapshot {
  return {
    challenge: null,
    files: [],
    hints: [],
    flags: [],
    timeline: [],
    jobs: [],
    findings: [],
    notes: [],
    selectedFileId: null,
    hexOffset: 0,
    hexJumpInput: formatHexOffset(0),
    hexState: null,
    hexLoading: false,
    hexError: null,
    hexBoundaryNotice: null,
    analysisState: null,
    analysisLoading: false,
    activeJob: null,
    runningJob: false,
    toolLaunchError: null,
    toolParamFieldErrors: {},
    revealedMap: {},
    exportedReportState: null,
    persistedWriteupState: null,
    writeupOpStatus: "idle",
    writeupError: null,
    includeFlagExport: false,
    writeupTitle: "",
    writeupBody: "",
    lessonsLearned: "",
    flagInput: "",
    hintTitle: "",
    hintContent: "",
    findingTitle: "",
    findingSeverity: "medium",
    findingContent: "",
    noteTitle: "",
    noteContent: "",
    uploading: false,
    error: null,
    loading: true,
  };
}

import type {
  CryptoAutoSolveResponse,
  CryptoClassicalResponse,
  CryptoFrequencyResponse,
  CryptoHashResponse,
  CryptoPaddingOracleResponse,
  CryptoRecipeOperation,
  CryptoRecipeResponse,
  CryptoRecipeStepSpec,
  CryptoRsaResponse,
  CryptoSymmetricResponse,
  CryptoXorResponse,
  FindingItem,
  MaskedFlag,
  NoteItem,
} from "../../types/api";

export const CLASSICAL_CIPHER_MODES: Record<string, ReadonlyArray<{ id: string; label: string }>> = {
  caesar: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
    { id: "bruteforce", label: "Brute-Force Sweep" },
  ],
  atbash: [
    { id: "transform", label: "Transform (A↔Z)" },
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
  ],
  affine: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
    { id: "bruteforce", label: "Brute-Force Sweep" },
  ],
  vigenere: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
    { id: "break", label: "Auto Break (Vigenère)" },
  ],
  rail_fence: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
    { id: "bruteforce", label: "Brute-Force Sweep" },
  ],
  substitution: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
  ],
  morse: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
  ],
  baconian: [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
  ],
};

export function getAllowedClassicalModes(
  cipher: string,
): ReadonlyArray<{ id: string; label: string }> {
  return CLASSICAL_CIPHER_MODES[cipher.trim().toLowerCase()] ?? [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
  ];
}

export function coerceClassicalMode(cipher: string, currentMode: string): string {
  const allowed = getAllowedClassicalModes(cipher);
  const norm = currentMode.trim().toLowerCase();
  if (allowed.some((item) => item.id === norm)) {
    return norm;
  }
  return allowed[0]?.id ?? "decrypt";
}

export function getAllowedSymmetricOperations(
  algorithm: string,
): ReadonlyArray<{ id: string; label: string }> {
  const alg = algorithm.trim().toLowerCase();
  if (alg === "chacha20") {
    return [
      { id: "decrypt", label: "Decrypt" },
      { id: "encrypt", label: "Encrypt" },
    ];
  }
  return [
    { id: "decrypt", label: "Decrypt" },
    { id: "encrypt", label: "Encrypt" },
    { id: "inspect_ecb", label: "Inspect ECB Blocks" },
  ];
}

export function coerceSymmetricOperation(algorithm: string, currentOp: string): string {
  const allowed = getAllowedSymmetricOperations(algorithm);
  const norm = currentOp.trim().toLowerCase();
  if (allowed.some((item) => item.id === norm)) {
    return norm;
  }
  return allowed[0]?.id ?? "decrypt";
}

export type CryptoSolverSlot =
  | "load_artifact"
  | "autosolve"
  | "recipe"
  | "classical"
  | "frequency"
  | "xor"
  | "symmetric"
  | "rsa"
  | "padding_oracle"
  | "hash";

export interface CryptoResultOrigin {
  challengeId: string | null;
  fileId: string | null;
  filename: string | null;
  slot: CryptoSolverSlot;
  requestId: number;
}

export interface ScopedCryptoResult<T> {
  origin: CryptoResultOrigin;
  data: T;
}

export function normalizeCryptoSelection(
  challengeId: string | null | undefined,
  fileId: string | null | undefined,
): { challengeId: string | null; fileId: string | null } {
  const cleanCid = challengeId && challengeId.trim() ? challengeId.trim() : null;
  const cleanFid = cleanCid && fileId && fileId.trim() ? fileId.trim() : null;
  return { challengeId: cleanCid, fileId: cleanFid };
}

export function matchesCryptoSelection(
  origin: Pick<CryptoResultOrigin, "challengeId" | "fileId">,
  selectedChallengeId: string,
  selectedFileId: string,
): boolean {
  const norm = normalizeCryptoSelection(selectedChallengeId, selectedFileId);
  return origin.challengeId === norm.challengeId && origin.fileId === norm.fileId;
}

export function unwrapScopedCryptoResult<T>(
  scoped: ScopedCryptoResult<T> | null,
  selectedChallengeId: string,
  selectedFileId: string,
): ScopedCryptoResult<T> | null {
  if (!scoped) {
    return null;
  }
  if (!matchesCryptoSelection(scoped.origin, selectedChallengeId, selectedFileId)) {
    return null;
  }
  return scoped;
}

export function canSaveCryptoResult(
  origin: Pick<CryptoResultOrigin, "challengeId" | "fileId"> | null | undefined,
  selectedChallengeId: string,
  selectedFileId: string,
): boolean {
  if (!origin || !origin.challengeId) {
    return false;
  }
  return matchesCryptoSelection(origin, selectedChallengeId, selectedFileId);
}

const DEFAULT_FLAG_TOKEN_RE =
  /(?:CTF|FLAG|HTB|THM|picoCTF|21F|DUCTF|CSAW|UIUCTF|flag)\{[^{}\r\n]{3,160}\}/i;
const MAX_FLAG_SCAN_CHARS = 65_536;

function _validateFlagToken(tok: string, excludeLiteral?: string): string | null {
  const trimmed = tok.trim();
  if (trimmed.length < 3 || trimmed.length > 512) {
    return null;
  }
  if (excludeLiteral && trimmed === excludeLiteral) {
    return null;
  }
  if (trimmed.includes("\u0000") || trimmed.includes("\r") || trimmed.includes("\n")) {
    return null;
  }
  let printableChars = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code === 0xfffd) {
      continue;
    }
    if (code === 9 || (code >= 32 && code !== 127)) {
      printableChars += 1;
    } else {
      return null;
    }
  }
  if (printableChars < 3 || printableChars / trimmed.length < 0.8) {
    return null;
  }
  return trimmed;
}

/**
 * Extract strictly a regex-matched flag token from server-validated ``matchedFlags`` or bounded
 * output text (scanning beyond 512 chars while never returning surrounding prose).
 */
export function extractPlausibleFlagCandidate(
  raw: string | null | undefined,
  options?: { excludeLiteral?: string; matchedFlags?: readonly string[] },
): string | null {
  if (options?.matchedFlags) {
    for (const candidate of options.matchedFlags) {
      const valid = _validateFlagToken(candidate, options.excludeLiteral);
      if (valid) {
        return valid;
      }
    }
  }
  if (!raw) {
    return null;
  }
  const bounded = raw.length > MAX_FLAG_SCAN_CHARS ? raw.slice(0, MAX_FLAG_SCAN_CHARS) : raw;
  const match = DEFAULT_FLAG_TOKEN_RE.exec(bounded);
  if (!match) {
    return null;
  }
  return _validateFlagToken(match[0], options?.excludeLiteral);
}

export function redactKnownMatchedFlags(text: string, matchedFlags: string[] = []): string {
  let cleaned = text;
  for (const fl of matchedFlags) {
    if (fl) {
      cleaned = cleaned
        .split(fl)
        .join("[FLAG REDACTED — use 'Save Flag Candidate' to store in encrypted vault]");
    }
  }
  return cleaned;
}

export function formatCryptoNoteMarkdown(params: {
  heading: string;
  origin: Pick<CryptoResultOrigin, "fileId" | "filename" | "slot">;
  summaryLines: string[];
  outputText?: string | null;
  matchedFlags?: string[];
  isTruncated?: boolean;
  fullLength?: number | null;
}): string {
  const lines: string[] = [`## ${params.heading}`, ""];
  lines.push(`- **Solver Module:** \`${params.origin.slot}\``);
  if (params.origin.fileId) {
    const label = params.origin.filename
      ? `\`${params.origin.filename}\` (\`${params.origin.fileId}\`)`
      : `\`${params.origin.fileId}\``;
    lines.push(`- **Source Artifact:** ${label}`);
  }
  if (params.isTruncated) {
    const lenDetail = params.fullLength
      ? ` (showing ${params.outputText?.length ?? 0} of ${params.fullLength} chars)`
      : "";
    lines.push(`- **Truncation Warning:** Output is preview-truncated${lenDetail}; saved text is incomplete.`);
  }
  for (const ln of params.summaryLines) {
    if (ln.trim()) {
      lines.push(`- ${redactKnownMatchedFlags(ln, params.matchedFlags)}`);
    }
  }
  if (params.outputText && params.outputText.trim()) {
    const safeOut = redactKnownMatchedFlags(params.outputText, params.matchedFlags);
    lines.push("", "### Output", "```text", safeOut, "```");
  }
  return lines.join("\n");
}

/**
 * Tracks active (challengeId, fileId) selection, per-slot request identities, and
 * mount lifecycle so stale Crypto Lab solver or file-list responses cannot overwrite
 * state or save against a different challenge/artifact.
 */
export class CryptoLabAsyncTracker {
  private mounted = true;
  private initialized = false;
  private activeChallengeId: string | null = null;
  private activeFileId: string | null = null;
  private selectionEpoch = 0;
  private challengeEpoch = 0;
  private filesReqEpoch = 0;
  private nextRequestId = 0;
  private slotRequestIds: Partial<Record<CryptoSolverSlot, number>> = {};

  mount(): void {
    this.mounted = true;
  }

  unmount(): void {
    this.mounted = false;
    this.selectionEpoch += 1;
    this.challengeEpoch += 1;
    this.filesReqEpoch += 1;
    this.slotRequestIds = {};
  }

  resetSlots(): void {
    this.selectionEpoch += 1;
    this.slotRequestIds = {};
  }

  getActiveSelection(): { challengeId: string | null; fileId: string | null } {
    return {
      challengeId: this.activeChallengeId,
      fileId: this.activeFileId,
    };
  }

  syncSelection(
    selectedChallengeId: string,
    selectedFileId: string,
  ): { selectionChanged: boolean; challengeChanged: boolean } {
    const norm = normalizeCryptoSelection(selectedChallengeId, selectedFileId);
    if (!this.initialized) {
      this.initialized = true;
      this.activeChallengeId = norm.challengeId;
      this.activeFileId = norm.fileId;
      this.selectionEpoch += 1;
      this.challengeEpoch += 1;
      return { selectionChanged: false, challengeChanged: false };
    }

    const challengeChanged = this.activeChallengeId !== norm.challengeId;
    const fileChanged = this.activeFileId !== norm.fileId;
    if (!challengeChanged && !fileChanged) {
      return { selectionChanged: false, challengeChanged: false };
    }

    this.activeChallengeId = norm.challengeId;
    this.activeFileId = norm.fileId;
    this.selectionEpoch += 1;
    this.slotRequestIds = {};
    if (challengeChanged) {
      this.challengeEpoch += 1;
      this.filesReqEpoch += 1;
    }
    return { selectionChanged: true, challengeChanged };
  }

  beginFilesLoad(challengeId: string): { isCurrent: () => boolean } {
    const normCid = challengeId.trim() || null;
    const capChEpoch = this.challengeEpoch;
    const capFilesEpoch = ++this.filesReqEpoch;
    return {
      isCurrent: () =>
        this.mounted &&
        this.activeChallengeId === normCid &&
        this.challengeEpoch === capChEpoch &&
        this.filesReqEpoch === capFilesEpoch,
    };
  }

  beginSolverRequest(
    slot: CryptoSolverSlot,
    selectedChallengeId: string,
    selectedFileId: string,
    filename: string | null = null,
  ): { origin: CryptoResultOrigin; isCurrent: () => boolean } {
    const norm = normalizeCryptoSelection(selectedChallengeId, selectedFileId);
    const reqId = ++this.nextRequestId;
    const capSelectionEpoch = this.selectionEpoch;
    this.slotRequestIds[slot] = reqId;

    const origin: CryptoResultOrigin = {
      challengeId: norm.challengeId,
      fileId: norm.fileId,
      filename: norm.fileId ? filename : null,
      slot,
      requestId: reqId,
    };

    return {
      origin,
      isCurrent: () =>
        this.mounted &&
        this.selectionEpoch === capSelectionEpoch &&
        this.activeChallengeId === origin.challengeId &&
        this.activeFileId === origin.fileId &&
        this.slotRequestIds[slot] === reqId,
    };
  }

  beginSaveForOrigin(
    origin: CryptoResultOrigin,
    currentChallengeId: string,
    currentFileId: string,
  ): {
    challengeId: string;
    fileId: string | null;
    filename: string | null;
    isCurrent: () => boolean;
  } | null {
    if (
      !this.mounted ||
      !origin.challengeId ||
      !canSaveCryptoResult(origin, currentChallengeId, currentFileId) ||
      this.activeChallengeId !== origin.challengeId ||
      this.activeFileId !== origin.fileId
    ) {
      return null;
    }
    const capSelectionEpoch = this.selectionEpoch;
    return {
      challengeId: origin.challengeId,
      fileId: origin.fileId,
      filename: origin.filename,
      isCurrent: () =>
        this.mounted &&
        this.selectionEpoch === capSelectionEpoch &&
        this.activeChallengeId === origin.challengeId &&
        this.activeFileId === origin.fileId,
    };
  }
}

/**
 * Keyed in-flight action guard preventing duplicate concurrent Save clicks while allowing
 * retry on error and clean reset across challenge/file switches.
 */
export class CryptoActionGuard {
  private generation = 0;
  private inFlightKeys = new Set<string>();

  isBusy(key: string): boolean {
    return this.inFlightKeys.has(key);
  }

  hasAnyBusy(): boolean {
    return this.inFlightKeys.size > 0;
  }

  tryAcquire(key: string): { release: () => void; ownsLock: () => boolean } | null {
    if (this.inFlightKeys.has(key)) {
      return null;
    }
    const capGen = this.generation;
    this.inFlightKeys.add(key);
    return {
      ownsLock: () => this.generation === capGen && this.inFlightKeys.has(key),
      release: () => {
        if (this.generation === capGen) {
          this.inFlightKeys.delete(key);
        }
      },
    };
  }

  reset(): void {
    this.generation += 1;
    this.inFlightKeys.clear();
  }
}

export interface CryptoSaveApiDeps {
  createFinding: (
    challengeId: string,
    payload: {
      title: string;
      category: string;
      severity: string;
      confidence: string;
      content: string;
      file_id?: string | null;
      evidence_json?: Record<string, unknown> | unknown[] | null;
    },
  ) => Promise<FindingItem>;
  createNote: (
    challengeId: string,
    payload: { title: string; content_markdown: string; pinned?: boolean },
  ) => Promise<NoteItem>;
  createFlag: (
    challengeId: string,
    payload: {
      value: string;
      status: string;
      mark_challenge_solved: boolean;
      source_type?: "manual" | "analyzer" | "job" | "lab";
      source_ref_id?: string | null;
    },
  ) => Promise<MaskedFlag>;
  extractErrorMessage: (err: unknown, fallback: string) => string;
}

export interface CryptoSaveUiCallbacks {
  onActiveKeyChange: (key: string | null) => void;
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}

export type CryptoSaveOutcome =
  | { status: "rejected_origin" }
  | { status: "duplicate_busy" }
  | { status: "invalid_input" }
  | { status: "stale" }
  | { status: "failed"; error: string }
  | { status: "saved" };

export async function executeCryptoSaveFinding(params: {
  origin: CryptoResultOrigin;
  currentChallengeId: string;
  currentFileId: string;
  actionKey: string;
  title: string;
  content: string;
  confidence?: "confirmed" | "hypothesis" | "info";
  severity?: "info" | "low" | "medium" | "high" | "critical";
  matchedFlags?: string[];
  evidence?: Record<string, unknown> | null;
  isTruncated?: boolean;
  fullLength?: number | null;
  tracker: CryptoLabAsyncTracker;
  guard: CryptoActionGuard;
  deps: Pick<CryptoSaveApiDeps, "createFinding" | "extractErrorMessage">;
  ui: CryptoSaveUiCallbacks;
}): Promise<CryptoSaveOutcome> {
  const {
    origin,
    currentChallengeId,
    currentFileId,
    actionKey,
    title,
    content,
    confidence = "hypothesis",
    severity = "info",
    matchedFlags = [],
    evidence = null,
    isTruncated = false,
    fullLength = null,
    tracker,
    guard,
    deps,
    ui,
  } = params;

  const op = tracker.beginSaveForOrigin(origin, currentChallengeId, currentFileId);
  if (!op) {
    ui.onError(
      currentChallengeId
        ? "Active challenge or artifact changed; re-run analysis before saving a finding."
        : "Select a bound challenge first to save a finding.",
    );
    return { status: "rejected_origin" };
  }

  const lock = guard.tryAcquire(actionKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  ui.onActiveKeyChange(actionKey);
  const mergedEvidence: Record<string, unknown> = {
    solver: origin.slot,
    ...(op.filename ? { source_filename: op.filename } : {}),
    ...(isTruncated
      ? {
          output_truncated: true,
          ...(fullLength !== null && fullLength !== undefined
            ? { full_output_length: fullLength }
            : {}),
        }
      : {}),
    ...(evidence ?? {}),
  };
  const bodyContent = isTruncated
    ? `[WARNING: Saved from truncated preview${
        fullLength !== null && fullLength !== undefined ? ` (${fullLength} total chars)` : ""
      }]\n\n${content}`
    : content;

  try {
    await deps.createFinding(op.challengeId, {
      title: redactKnownMatchedFlags(title, matchedFlags).slice(0, 190),
      category: "crypto",
      severity,
      confidence,
      content: redactKnownMatchedFlags(bodyContent, matchedFlags),
      file_id: op.fileId,
      evidence_json: mergedEvidence,
    });
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    ui.onNotice(
      `Saved Crypto Lab finding${isTruncated ? " (truncated preview)" : ""} to challenge${
        op.filename ? ` (${op.filename})` : ""
      }.`,
    );
    return { status: "saved" };
  } catch (err) {
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    const msg = deps.extractErrorMessage(err, "Failed to save finding");
    ui.onError(msg);
    return { status: "failed", error: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (op.isCurrent()) {
        ui.onActiveKeyChange(null);
      }
    }
  }
}

export async function executeCryptoSaveNote(params: {
  origin: CryptoResultOrigin;
  currentChallengeId: string;
  currentFileId: string;
  actionKey: string;
  title: string;
  summaryLines: string[];
  outputText?: string | null;
  matchedFlags?: string[];
  isTruncated?: boolean;
  fullLength?: number | null;
  tracker: CryptoLabAsyncTracker;
  guard: CryptoActionGuard;
  deps: Pick<CryptoSaveApiDeps, "createNote" | "extractErrorMessage">;
  ui: CryptoSaveUiCallbacks;
}): Promise<CryptoSaveOutcome> {
  const {
    origin,
    currentChallengeId,
    currentFileId,
    actionKey,
    title,
    summaryLines,
    outputText = null,
    matchedFlags = [],
    isTruncated = false,
    fullLength = null,
    tracker,
    guard,
    deps,
    ui,
  } = params;

  const op = tracker.beginSaveForOrigin(origin, currentChallengeId, currentFileId);
  if (!op) {
    ui.onError(
      currentChallengeId
        ? "Active challenge or artifact changed; re-run analysis before saving a note."
        : "Select a bound challenge first to save a note.",
    );
    return { status: "rejected_origin" };
  }

  const lock = guard.tryAcquire(actionKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  ui.onActiveKeyChange(actionKey);
  const safeTitle = redactKnownMatchedFlags(title, matchedFlags).slice(0, 190);
  const markdown = formatCryptoNoteMarkdown({
    heading: safeTitle,
    origin,
    summaryLines,
    outputText,
    matchedFlags,
    isTruncated,
    fullLength,
  });

  try {
    await deps.createNote(op.challengeId, {
      title: safeTitle,
      content_markdown: markdown,
    });
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    ui.onNotice(
      `Saved Crypto Lab note${isTruncated ? " (truncated preview)" : ""} to challenge${
        op.filename ? ` (${op.filename})` : ""
      }.`,
    );
    return { status: "saved" };
  } catch (err) {
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    const msg = deps.extractErrorMessage(err, "Failed to save note");
    ui.onError(msg);
    return { status: "failed", error: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (op.isCurrent()) {
        ui.onActiveKeyChange(null);
      }
    }
  }
}

export async function executeCryptoSaveFlagCandidate(params: {
  origin: CryptoResultOrigin;
  currentChallengeId: string;
  currentFileId: string;
  actionKey: string;
  candidateValue: string | null | undefined;
  matchedFlags?: readonly string[];
  excludeLiteral?: string;
  tracker: CryptoLabAsyncTracker;
  guard: CryptoActionGuard;
  deps: Pick<CryptoSaveApiDeps, "createFlag" | "extractErrorMessage">;
  ui: CryptoSaveUiCallbacks;
}): Promise<CryptoSaveOutcome> {
  const {
    origin,
    currentChallengeId,
    currentFileId,
    actionKey,
    candidateValue,
    matchedFlags,
    excludeLiteral,
    tracker,
    guard,
    deps,
    ui,
  } = params;

  const plausible = extractPlausibleFlagCandidate(candidateValue, {
    matchedFlags,
    excludeLiteral,
  });
  if (!plausible) {
    return { status: "invalid_input" };
  }

  const op = tracker.beginSaveForOrigin(origin, currentChallengeId, currentFileId);
  if (!op) {
    ui.onError(
      currentChallengeId
        ? "Active challenge or artifact changed; re-run analysis before saving a flag candidate."
        : "Select a bound challenge first to save a flag candidate.",
    );
    return { status: "rejected_origin" };
  }

  const lock = guard.tryAcquire(actionKey);
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  ui.onActiveKeyChange(actionKey);
  try {
    const saved = await deps.createFlag(op.challengeId, {
      value: plausible,
      status: "candidate",
      mark_challenge_solved: false,
      source_type: "lab",
      source_ref_id: op.fileId,
    });
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    ui.onNotice(
      `Saved encrypted flag candidate (${saved.value_masked}) via MultiFernet vault.`,
    );
    return { status: "saved" };
  } catch (err) {
    if (!op.isCurrent()) {
      return { status: "stale" };
    }
    const msg = deps.extractErrorMessage(err, "Failed to save candidate flag");
    ui.onError(msg);
    return { status: "failed", error: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (op.isCurrent()) {
        ui.onActiveKeyChange(null);
      }
    }
  }
}


export function executeCryptoUseAsInput<TTab extends string>(params: {
  origin: CryptoResultOrigin;
  currentChallengeId: string;
  currentFileId: string;
  currentTab: TTab;
  tabsHidingInput?: readonly TTab[];
  fallbackInputTab?: TTab;
  value: string;
  sourceLabel: string;
  isTruncated?: boolean;
  fullLength?: number | null;
  tracker: CryptoLabAsyncTracker;
  onSetInput: (
    nextValue: string,
    sourceOrigin: { challengeId: string | null; fileId: string | null },
  ) => void;
  onSelectTab?: (tab: TTab) => void;
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}): boolean {
  const {
    origin,
    currentChallengeId,
    currentFileId,
    currentTab,
    tabsHidingInput = [],
    fallbackInputTab,
    value,
    sourceLabel,
    isTruncated = false,
    fullLength = null,
    tracker,
    onSetInput,
    onSelectTab,
    onNotice,
    onError,
  } = params;

  const active = tracker.getActiveSelection();
  if (
    !matchesCryptoSelection(origin, currentChallengeId, currentFileId) ||
    origin.challengeId !== active.challengeId ||
    origin.fileId !== active.fileId
  ) {
    onError("Selection changed since this result was computed; re-run the operation first.");
    return false;
  }

  onSetInput(value, { challengeId: origin.challengeId, fileId: origin.fileId });
  if (fallbackInputTab && onSelectTab && tabsHidingInput.includes(currentTab)) {
    onSelectTab(fallbackInputTab);
  }
  if (isTruncated) {
    const lenSummary = fullLength ? `${value.length} of ${fullLength}` : `${value.length}`;
    onNotice(
      `WARNING: Loaded truncated preview of ${sourceLabel} (${lenSummary} chars) into Active Input Buffer${
        origin.filename ? ` [${origin.filename}]` : ""
      }. Output is incomplete.`,
    );
  } else {
    onNotice(
      `Loaded ${sourceLabel} (${value.length} chars) into Active Input Buffer${
        origin.filename ? ` [${origin.filename}]` : ""
      }.`,
    );
  }
  return true;
}

export interface CryptoLabResultSlots {
  autosolve: ScopedCryptoResult<CryptoAutoSolveResponse> | null;
  recipe: ScopedCryptoResult<CryptoRecipeResponse> | null;
  classical: ScopedCryptoResult<CryptoClassicalResponse> | null;
  frequency: ScopedCryptoResult<CryptoFrequencyResponse> | null;
  xor: ScopedCryptoResult<CryptoXorResponse> | null;
  symmetric: ScopedCryptoResult<CryptoSymmetricResponse> | null;
  rsa: ScopedCryptoResult<CryptoRsaResponse> | null;
  padding_oracle: ScopedCryptoResult<CryptoPaddingOracleResponse> | null;
  hash: ScopedCryptoResult<CryptoHashResponse> | null;
  error: string | null;
  notice: string | null;
  activeActionKey: string | null;
  busy: boolean;
}

export function createEmptyCryptoResultSlots(): CryptoLabResultSlots {
  return {
    autosolve: null,
    recipe: null,
    classical: null,
    frequency: null,
    xor: null,
    symmetric: null,
    rsa: null,
    padding_oracle: null,
    hash: null,
    error: null,
    notice: null,
    activeActionKey: null,
    busy: false,
  };
}

export interface CryptoLabChallengeInputs {
  sharedInput: string;
  vigenereKey: string;
  vigenereKeyLen: string;
  subAlphabet: string;
  xorKey: string;
  xorCrib: string;
  xorSecondCt: string;
  symKey: string;
  symIv: string;
  symAad: string;
  symTag: string;
  rsaN: string;
  rsaE: string;
  rsaC: string;
  rsaP: string;
  rsaQ: string;
  rsaD: string;
  rsaM: string;
  rsaE2: string;
  rsaC2: string;
  rsaBroadcastJson: string;
  poPlaintext: string;
  poCtHex: string;
  poIvHex: string;
  poKeyHex: string;
}

export function createDefaultCryptoChallengeInputs(): CryptoLabChallengeInputs {
  return {
    sharedInput: "",
    vigenereKey: "SECRET",
    vigenereKeyLen: "",
    subAlphabet: "ZYXWVUTSRQPONMLKJIHGFEDCBA",
    xorKey: "",
    xorCrib: "flag{",
    xorSecondCt: "",
    symKey: "",
    symIv: "",
    symAad: "",
    symTag: "",
    rsaN: "",
    rsaE: "65537",
    rsaC: "",
    rsaP: "",
    rsaQ: "",
    rsaD: "",
    rsaM: "",
    rsaE2: "",
    rsaC2: "",
    rsaBroadcastJson: '[\n  {"n": "", "c": ""},\n  {"n": "", "c": ""},\n  {"n": "", "c": ""}\n]',
    poPlaintext: "CTFForge_Padding_Oracle_Sim",
    poCtHex: "",
    poIvHex: "",
    poKeyHex: "",
  };
}

export function resetCryptoLabSession(
  tracker: CryptoLabAsyncTracker,
  guard: CryptoActionGuard,
): { results: CryptoLabResultSlots; inputs: CryptoLabChallengeInputs } {
  tracker.resetSlots();
  guard.reset();
  return {
    results: createEmptyCryptoResultSlots(),
    inputs: createDefaultCryptoChallengeInputs(),
  };
}

export const MAX_RECIPE_STEPS = 12;

export function createDefaultRecipeStep(
  opId: string,
  catalogOps: readonly CryptoRecipeOperation[],
): CryptoRecipeStepSpec {
  const spec = catalogOps.find((o) => o.id === opId);
  const params: Record<string, string | number | boolean> = {};
  for (const p of spec?.params ?? []) {
    params[p.name] = p.default;
  }
  return { op: opId, params };
}

export function moveRecipeStep(
  steps: readonly CryptoRecipeStepSpec[],
  index: number,
  direction: -1 | 1,
): CryptoRecipeStepSpec[] {
  const target = index + direction;
  if (index < 0 || index >= steps.length || target < 0 || target >= steps.length) {
    return [...steps];
  }
  const next = [...steps];
  const current = next[index];
  const swapped = next[target];
  if (current && swapped) {
    next[index] = swapped;
    next[target] = current;
  }
  return next;
}

export function serializeRecipeStepsBundle(
  name: string,
  steps: readonly CryptoRecipeStepSpec[],
): string {
  return JSON.stringify(
    {
      schema: "ctfforge.recipes.v1",
      recipes: [
        {
          name: name.trim() || "Exported Recipe",
          description: "Exported from CTFForge Crypto Lab",
          steps,
          tags: ["ctfforge"],
        },
      ],
    },
    null,
    2,
  );
}

export function formatExecuteRecipeLabel(stepCount: number): string {
  return `Execute Recipe (${stepCount} ${stepCount === 1 ? "step" : "steps"})`;
}

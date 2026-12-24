import type { AnalysisRun, ChallengeFile } from "../../types/api";

export const MAX_ANALYSIS_VALUE_CHARS = 512;
export const MAX_BINWALK_SUMMARY_CHARS = 4096;
export const MAX_IOC_ITEMS_PER_CATEGORY = 50;
export const MAX_METADATA_ENTRIES = 80;
export const MAX_EMBEDDED_SIGS_RENDER = 60;
export const MAX_ARCHIVE_ENTRIES_RENDER = 100;
export const DEFAULT_STRING_ENTRIES_RENDER = 100;
export const MAX_STRING_ENTRIES_RENDER = 200;

const HOST_STORAGE_PATH_RE =
  /(?:^|[\s"'=(])(\/(?:home|root|tmp|var\/folders|private\/tmp)\/[^\s"'):;]+|[A-Za-z]:\\[^\s"'):;]+)/g;

export function scrubHostPaths(raw: string): string {
  return raw.replace(HOST_STORAGE_PATH_RE, (match, group: string | undefined) => {
    if (!group) return "[redacted-path]";
    const prefixLen = match.length - group.length;
    return `${match.slice(0, prefixLen)}[redacted-path]`;
  });
}

export function boundDisplayValue(
  raw: unknown,
  maxChars = MAX_ANALYSIS_VALUE_CHARS,
  scrubPaths = false,
): { text: string; truncated: boolean } {
  const base =
    raw === null || raw === undefined
      ? ""
      : typeof raw === "string"
        ? raw
        : typeof raw === "number" || typeof raw === "boolean"
          ? String(raw)
          : JSON.stringify(raw);
  const cleaned = scrubPaths ? scrubHostPaths(base) : base;
  if (cleaned.length <= maxChars) {
    return { text: cleaned, truncated: false };
  }
  return {
    text: `${cleaned.slice(0, maxChars)} … [truncated in UI, ${cleaned.length} chars total]`,
    truncated: true,
  };
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val !== null && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function asNumber(val: unknown): number | null {
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

function asBoolean(val: unknown): boolean | null {
  return typeof val === "boolean" ? val : null;
}

function asString(val: unknown): string | null {
  return typeof val === "string" ? val : null;
}

export interface NormalizedIdentificationView {
  detectedKind: string;
  libmagicMime: string | null;
  libmagicDescription: string | null;
  extension: string;
  extensionMismatch: boolean;
  mismatchReason: string | null;
  sizeBytes: number | null;
  sha256: string | null;
  sha1: string | null;
  md5: string | null;
}

export interface NormalizedEntropyBlock {
  index: number;
  offset: number;
  offsetHex: string;
  size: number | null;
  entropy: number;
}

export interface NormalizedEntropyView {
  overall: number | null;
  highEntropy: boolean;
  blockSize: number | null;
  blocks: NormalizedEntropyBlock[];
  minBlockEntropy: number | null;
  maxBlockEntropy: number | null;
  analyzerAssessment: string | null;
}

export interface NormalizedIocCategory {
  key: string;
  label: string;
  items: Array<{ text: string; truncated: boolean }>;
  totalCount: number;
  omittedInUiCount: number;
  isFlagCategory: boolean;
}

export interface NormalizedStringsAndIocsView {
  totalExtracted: number;
  scanTruncated: boolean;
  omittedIncompleteRuns: number;
  entries: Array<{
    encoding: string;
    offset: number | null;
    offsetHex: string;
    value: string;
    valueTruncated: boolean;
  }>;
  iocCategories: NormalizedIocCategory[];
  totalIocCount: number;
  vaultedFlagCandidateCount: number;
  iocsTruncated: boolean;
  iocsTruncationDetails: string[];
}

export interface NormalizedKeyValueRow {
  key: string;
  value: string;
  truncated: boolean;
  redactedOrWithheld: boolean;
}

export interface NormalizedMetadataView {
  hasSection: boolean;
  pillowWarning: string | null;
  pillowSummary: {
    format: string | null;
    mode: string | null;
    width: number | null;
    height: number | null;
    frames: number | null;
    infoRows: NormalizedKeyValueRow[];
    omittedInfoCount: number;
  } | null;
  exiftoolRows: NormalizedKeyValueRow[];
  omittedExiftoolCount: number;
  binwalkSummary: { text: string; truncated: boolean } | null;
}

export interface NormalizedEmbeddedView {
  hasSection: boolean;
  trailingData: {
    format: string;
    eofOffset: number;
    eofOffsetHex: string;
    trailingBytes: number;
  } | null;
  signatures: Array<{
    offset: number;
    offsetHex: string;
    signature: string;
  }>;
  omittedSignaturesCount: number;
}

export interface NormalizedArchiveView {
  format: string;
  error: string | null;
  entryCount: number;
  totalEntryCount: number;
  excessiveEntries: boolean;
  totalUncompressedBytes: number | null;
  totalCompressedBytes: number | null;
  encryptedEntries: number;
  zipBombIndicator: boolean;
  warnings: string[];
  nestedArchives: string[];
  zipSlipPaths: string[];
  symlinkPaths: string[];
  entries: Array<{
    name: string;
    sizeBytes: number;
    compressedBytes: number | null;
    encrypted: boolean;
    isSymlink: boolean;
    isTraversal: boolean;
  }>;
  omittedEntriesCount: number;
}

export interface NormalizedNotableItem {
  id: string;
  severity: string;
  message: string;
}

export interface NormalizedCategorySuggestion {
  category: string;
  score: number;
  reasons: string[];
  nextSteps: string[];
}

export interface CompleteAnalysisView {
  runId: string;
  challengeId: string;
  fileId: string;
  fileName: string;
  status: string;
  notableCount: number;
  createdAt: string;
  identification: NormalizedIdentificationView;
  entropy: NormalizedEntropyView;
  notables: NormalizedNotableItem[];
  suggestions: NormalizedCategorySuggestion[];
  stringsAndIocs: NormalizedStringsAndIocsView;
  metadata: NormalizedMetadataView;
  embedded: NormalizedEmbeddedView;
  archive: NormalizedArchiveView | null;
}

const IOC_CATEGORY_SPECS: ReadonlyArray<{
  key: string;
  label: string;
  isFlagCategory?: boolean;
}> = [
  { key: "urls", label: "URLs" },
  { key: "ipv4", label: "IPv4 Addresses" },
  { key: "emails", label: "Email Addresses" },
  { key: "jwts", label: "JWT-like Strings" },
  { key: "pem_headers", label: "PEM / Key Headers" },
  { key: "paths", label: "Embedded File Paths" },
  { key: "base64_candidates", label: "Base64 Candidates" },
  { key: "hex_candidates", label: "Hex Candidates" },
  { key: "flag_candidates", label: "Flag Candidates (Masked — Vaulted)", isFlagCategory: true },
];

function isRedactedOrWithheldMarker(text: string): boolean {
  const lower = text.toLowerCase();
  return (
    text.includes("***REDACTED***") ||
    text.includes("[REDACTED_METADATA_KEY]") ||
    lower.includes("withheld") ||
    lower.includes("omitted:")
  );
}

function normalizeMetadataRows(
  obj: Record<string, unknown>,
  maxRows = MAX_METADATA_ENTRIES,
): { rows: NormalizedKeyValueRow[]; omitted: number } {
  const allEntries = Object.entries(obj);
  const rows: NormalizedKeyValueRow[] = allEntries.slice(0, maxRows).map(([rawKey, rawVal]) => {
    const keyBounded = boundDisplayValue(rawKey, 128, true);
    const valBounded = boundDisplayValue(rawVal, MAX_ANALYSIS_VALUE_CHARS, true);
    return {
      key: keyBounded.text,
      value: valBounded.text,
      truncated: keyBounded.truncated || valBounded.truncated,
      redactedOrWithheld:
        isRedactedOrWithheldMarker(keyBounded.text) || isRedactedOrWithheldMarker(valBounded.text),
    };
  });
  return {
    rows,
    omitted: Math.max(0, allEntries.length - rows.length),
  };
}

export function deriveCompleteAnalysisView(
  run: AnalysisRun | null | undefined,
  challengeId: string,
  selectedFile: ChallengeFile | null | undefined,
): CompleteAnalysisView | null {
  if (!run || !selectedFile) {
    return null;
  }
  // Reject stale or cross-challenge / cross-file results
  if (
    run.challenge_id !== challengeId ||
    selectedFile.challenge_id !== challengeId ||
    run.file_id !== selectedFile.id
  ) {
    return null;
  }

  const bySection = new Map<string, unknown>();
  for (const res of run.results ?? []) {
    if (res && typeof res.section === "string") {
      bySection.set(res.section, res.payload_json);
    }
  }

  const summary = asRecord(run.summary_json) ?? {};
  const hashesRec = asRecord(bySection.get("hashes"));
  const magicRec = asRecord(bySection.get("magic"));
  const entropyRec = asRecord(bySection.get("entropy"));
  const stringsRec = asRecord(bySection.get("strings"));
  const metadataRec = asRecord(bySection.get("metadata"));
  const embeddedRec = asRecord(bySection.get("embedded"));
  const archiveRec = asRecord(bySection.get("archive"));

  // A. File Identification & Cryptographic Hashes
  const detectedKind =
    asString(magicRec?.["detected_kind"]) ?? asString(summary["detected_kind"]) ?? "unknown";
  const libmagicMime =
    asString(magicRec?.["libmagic_mime"]) ??
    asString(summary["libmagic_mime"]) ??
    selectedFile.detected_mime ??
    null;
  const libmagicDescRaw = asString(magicRec?.["libmagic_description"]);
  const libmagicDescription = libmagicDescRaw
    ? boundDisplayValue(libmagicDescRaw, MAX_ANALYSIS_VALUE_CHARS, true).text
    : null;
  const rawExt = asString(magicRec?.["extension"]);
  const extension = rawExt && rawExt.length > 0 ? rawExt : "(none)";
  const extensionMismatch = Boolean(
    asBoolean(magicRec?.["extension_mismatch"]) ?? asBoolean(summary["extension_mismatch"]) ?? false,
  );
  const rawMismatchReason = asString(magicRec?.["mismatch_reason"]);
  const mismatchReason =
    rawMismatchReason && rawMismatchReason.trim().length > 0
      ? boundDisplayValue(rawMismatchReason.trim(), 300, true).text
      : extensionMismatch
        ? `Filename extension does not match detected '${detectedKind}' signature`
        : null;

  const identification: NormalizedIdentificationView = {
    detectedKind,
    libmagicMime,
    libmagicDescription,
    extension,
    extensionMismatch,
    mismatchReason,
    sizeBytes: asNumber(hashesRec?.["size_bytes"]) ?? selectedFile.size_bytes ?? null,
    sha256: asString(hashesRec?.["sha256"]) ?? selectedFile.sha256 ?? null,
    sha1: asString(hashesRec?.["sha1"]) ?? selectedFile.sha1 ?? null,
    md5: asString(hashesRec?.["md5"]) ?? selectedFile.md5 ?? null,
  };

  // B. Entropy
  const overallEntropy =
    asNumber(entropyRec?.["overall"]) ?? asNumber(summary["entropy_overall"]) ?? null;
  const highEntropy = Boolean(
    asBoolean(entropyRec?.["high_entropy"]) ?? asBoolean(summary["high_entropy"]) ?? false,
  );
  const blockSize = asNumber(entropyRec?.["block_size"]);
  const rawBlocks = Array.isArray(entropyRec?.["blocks"]) ? entropyRec["blocks"] : [];
  const blocks: NormalizedEntropyBlock[] = [];
  let minBlk: number | null = null;
  let maxBlk: number | null = null;
  for (const item of rawBlocks.slice(0, 128)) {
    const rec = asRecord(item);
    if (!rec) continue;
    const idx = asNumber(rec["index"]) ?? blocks.length;
    const off = asNumber(rec["offset"]) ?? 0;
    const ent = asNumber(rec["entropy"]) ?? 0;
    const sz = asNumber(rec["size"]);
    minBlk = minBlk === null ? ent : Math.min(minBlk, ent);
    maxBlk = maxBlk === null ? ent : Math.max(maxBlk, ent);
    blocks.push({
      index: idx,
      offset: off,
      offsetHex: `0x${Math.max(0, Math.trunc(off)).toString(16)}`,
      size: sz,
      entropy: ent,
    });
  }

  let analyzerAssessment: string | null = null;
  if (overallEntropy !== null) {
    analyzerAssessment = highEntropy
      ? "Analyzer flagged high entropy (>= 7.2 bits/byte), consistent with compressed, encrypted, or packed data."
      : "Below analyzer high-entropy threshold (< 7.2 bits/byte).";
  }

  const entropy: NormalizedEntropyView = {
    overall: overallEntropy,
    highEntropy,
    blockSize,
    blocks,
    minBlockEntropy: minBlk,
    maxBlockEntropy: maxBlk,
    analyzerAssessment,
  };

  // C. Strings & IOCs
  const totalExtracted =
    asNumber(stringsRec?.["total_extracted"]) ?? asNumber(summary["strings_extracted"]) ?? 0;
  const omittedIncompleteRuns = asNumber(stringsRec?.["omitted_incomplete_runs"]) ?? 0;
  const scanTruncated = Boolean(
    asBoolean(stringsRec?.["scan_truncated"]) ?? omittedIncompleteRuns > 0,
  );

  const rawStringEntries = Array.isArray(stringsRec?.["entries"]) ? stringsRec["entries"] : [];
  const entries = rawStringEntries.slice(0, MAX_STRING_ENTRIES_RENDER).map((rawEnt) => {
    const r = asRecord(rawEnt) ?? {};
    const off = asNumber(r["offset"]);
    const offHex =
      asString(r["offset_hex"]) ??
      (off !== null ? `0x${Math.max(0, Math.trunc(off)).toString(16)}` : "0x0");
    const bounded = boundDisplayValue(r["value"] ?? "", MAX_ANALYSIS_VALUE_CHARS, false);
    return {
      encoding: asString(r["encoding"]) ?? "ascii",
      offset: off,
      offsetHex: offHex,
      value: bounded.text,
      valueTruncated: bounded.truncated,
    };
  });

  const iocsObj = asRecord(stringsRec?.["iocs"]) ?? {};
  const iocsMeta = asRecord(stringsRec?.["iocs_meta"]) ?? {};
  let totalIocCount = 0;
  const iocCategories: NormalizedIocCategory[] = IOC_CATEGORY_SPECS.map((spec) => {
    const rawVal = iocsObj[spec.key];
    const rawList: unknown[] = Array.isArray(rawVal) ? rawVal : [];
    const stringItems = rawList.filter((x): x is string => typeof x === "string");
    totalIocCount += stringItems.length;
    const boundedItems = stringItems
      .slice(0, MAX_IOC_ITEMS_PER_CATEGORY)
      .map((item) => boundDisplayValue(item, MAX_ANALYSIS_VALUE_CHARS, false));
    return {
      key: spec.key,
      label: spec.label,
      items: boundedItems,
      totalCount: stringItems.length,
      omittedInUiCount: Math.max(0, stringItems.length - boundedItems.length),
      isFlagCategory: Boolean(spec.isFlagCategory),
    };
  });

  const iocsTruncated = Boolean(asBoolean(iocsMeta["truncated"]) ?? false);
  const omittedOversized = asNumber(iocsMeta["omitted_oversized_count"]) ?? 0;
  const omittedBudget = asNumber(iocsMeta["omitted_budget_count"]) ?? 0;
  const emailCapReached = Boolean(asBoolean(iocsMeta["email_candidate_cap_reached"]) ?? false);
  const iocsTruncationDetails: string[] = [];
  if (omittedOversized > 0) {
    iocsTruncationDetails.push(`${omittedOversized} oversized IOC token(s) omitted`);
  }
  if (omittedBudget > 0) {
    iocsTruncationDetails.push(`${omittedBudget} IOC(s) omitted after aggregate character budget`);
  }
  if (emailCapReached) {
    iocsTruncationDetails.push("Email @-candidate inspection safety cap reached");
  }
  if (iocsTruncated && iocsTruncationDetails.length === 0) {
    iocsTruncationDetails.push("IOC extraction output was bounded by analyzer safety limits");
  }

  const stringsAndIocs: NormalizedStringsAndIocsView = {
    totalExtracted,
    scanTruncated,
    omittedIncompleteRuns,
    entries,
    iocCategories,
    totalIocCount,
    vaultedFlagCandidateCount: asNumber(summary["flag_candidate_count"]) ?? 0,
    iocsTruncated,
    iocsTruncationDetails,
  };

  // D. Metadata (Pillow, ExifTool allowlisted JSON, Binwalk summary)
  const pillowWarnRaw = asString(metadataRec?.["pillow_warning"]);
  const pillowWarning =
    pillowWarnRaw && pillowWarnRaw.trim()
      ? boundDisplayValue(pillowWarnRaw.trim(), 300, true).text
      : null;

  const pillowObj = asRecord(metadataRec?.["pillow"]);
  let pillowSummary: NormalizedMetadataView["pillowSummary"] = null;
  if (pillowObj) {
    const infoObj = asRecord(pillowObj["info"]) ?? {};
    const normInfo = normalizeMetadataRows(infoObj, MAX_METADATA_ENTRIES);
    pillowSummary = {
      format: asString(pillowObj["format"]),
      mode: asString(pillowObj["mode"]),
      width: asNumber(pillowObj["width"]),
      height: asNumber(pillowObj["height"]),
      frames: asNumber(pillowObj["frames"]),
      infoRows: normInfo.rows,
      omittedInfoCount: normInfo.omitted,
    };
  }

  const rawExif = metadataRec?.["exiftool"];
  let exiftoolRows: NormalizedKeyValueRow[] = [];
  let omittedExiftoolCount = 0;
  if (Array.isArray(rawExif) && rawExif.length > 0) {
    const merged: Record<string, unknown> = {};
    rawExif.forEach((entry, idx) => {
      const rec = asRecord(entry);
      if (!rec) return;
      for (const [k, v] of Object.entries(rec)) {
        const keyLabel = rawExif.length > 1 ? `[${idx}] ${k}` : k;
        merged[keyLabel] = v;
      }
    });
    const norm = normalizeMetadataRows(merged, MAX_METADATA_ENTRIES);
    exiftoolRows = norm.rows;
    omittedExiftoolCount = norm.omitted;
  } else {
    const rec = asRecord(rawExif);
    if (rec) {
      const norm = normalizeMetadataRows(rec, MAX_METADATA_ENTRIES);
      exiftoolRows = norm.rows;
      omittedExiftoolCount = norm.omitted;
    }
  }

  const rawBinwalk = asString(metadataRec?.["binwalk_summary"]);
  const binwalkSummary =
    rawBinwalk && rawBinwalk.trim().length > 0
      ? boundDisplayValue(rawBinwalk.trim(), MAX_BINWALK_SUMMARY_CHARS, true)
      : null;

  const metadata: NormalizedMetadataView = {
    hasSection: metadataRec !== null,
    pillowWarning,
    pillowSummary,
    exiftoolRows,
    omittedExiftoolCount,
    binwalkSummary,
  };

  // E. Embedded Payloads & Trailing EOF Data
  const trailingObj = asRecord(embeddedRec?.["trailing_data"]);
  let trailingData: NormalizedEmbeddedView["trailingData"] = null;
  if (trailingObj) {
    const eofOff = asNumber(trailingObj["eof_offset"]) ?? 0;
    const tBytes = asNumber(trailingObj["trailing_bytes"]) ?? 0;
    trailingData = {
      format: (asString(trailingObj["format"]) ?? "unknown").toUpperCase(),
      eofOffset: eofOff,
      eofOffsetHex: `0x${Math.max(0, Math.trunc(eofOff)).toString(16)}`,
      trailingBytes: tBytes,
    };
  }

  const rawSigs = Array.isArray(embeddedRec?.["embedded_signatures"])
    ? embeddedRec["embedded_signatures"]
    : [];
  const signatures = rawSigs.slice(0, MAX_EMBEDDED_SIGS_RENDER).map((s) => {
    const r = asRecord(s) ?? {};
    const off = asNumber(r["offset"]) ?? 0;
    return {
      offset: off,
      offsetHex: asString(r["offset_hex"]) ?? `0x${Math.max(0, Math.trunc(off)).toString(16)}`,
      signature: boundDisplayValue(r["signature"] ?? "signature", 200, true).text,
    };
  });

  const embedded: NormalizedEmbeddedView = {
    hasSection: embeddedRec !== null,
    trailingData,
    signatures,
    omittedSignaturesCount: Math.max(0, rawSigs.length - signatures.length),
  };

  // F. Archive Information
  let archive: NormalizedArchiveView | null = null;
  if (archiveRec) {
    const rawEntries = Array.isArray(archiveRec["entries"]) ? archiveRec["entries"] : [];
    const normEntries = rawEntries.slice(0, MAX_ARCHIVE_ENTRIES_RENDER).map((ent) => {
      const r = asRecord(ent) ?? {};
      return {
        name: boundDisplayValue(r["name"] ?? "(unnamed)", 240, false).text,
        sizeBytes: asNumber(r["size_bytes"]) ?? 0,
        compressedBytes: asNumber(r["compressed_bytes"]),
        encrypted: Boolean(asBoolean(r["encrypted"]) ?? false),
        isSymlink: Boolean(asBoolean(r["is_symlink"]) ?? false),
        isTraversal: Boolean(asBoolean(r["is_traversal"]) ?? false),
      };
    });

    const toStringList = (val: unknown, scrub = false): string[] =>
      Array.isArray(val)
        ? val
            .filter((v): v is string => typeof v === "string")
            .slice(0, 50)
            .map((s) => boundDisplayValue(s, 300, scrub).text)
        : [];

    const rawArchError = asString(archiveRec["error"]);
    archive = {
      format: (asString(archiveRec["format"]) ?? "archive").toUpperCase(),
      error: rawArchError ? boundDisplayValue(rawArchError, 300, true).text : null,
      entryCount: asNumber(archiveRec["entry_count"]) ?? normEntries.length,
      totalEntryCount:
        asNumber(archiveRec["total_entry_count"]) ??
        asNumber(archiveRec["entry_count"]) ??
        normEntries.length,
      excessiveEntries: Boolean(asBoolean(archiveRec["excessive_entries"]) ?? false),
      totalUncompressedBytes: asNumber(archiveRec["total_uncompressed_bytes"]),
      totalCompressedBytes: asNumber(archiveRec["total_compressed_bytes"]),
      encryptedEntries: asNumber(archiveRec["encrypted_entries"]) ?? 0,
      zipBombIndicator: Boolean(asBoolean(archiveRec["zip_bomb_indicator"]) ?? false),
      warnings: toStringList(archiveRec["warnings"], true),
      nestedArchives: toStringList(archiveRec["nested_archives"], false),
      zipSlipPaths: toStringList(archiveRec["zip_slip_paths"], false),
      symlinkPaths: toStringList(archiveRec["symlink_paths"], false),
      entries: normEntries,
      omittedEntriesCount: Math.max(0, rawEntries.length - normEntries.length),
    };
  }

  // G. Notables & Deterministic Suggestions
  const rawNotables = Array.isArray(bySection.get("notable")) ? (bySection.get("notable") as unknown[]) : [];
  const notables: NormalizedNotableItem[] = rawNotables.slice(0, 60).map((item, i) => {
    const r = asRecord(item) ?? {};
    return {
      id: asString(r["id"]) ?? `notable-${i}`,
      severity: asString(r["severity"]) ?? "info",
      message: boundDisplayValue(r["message"] ?? "", 320, true).text,
    };
  });

  const rawSuggestions = Array.isArray(run.suggested_categories_json)
    ? run.suggested_categories_json
    : Array.isArray(bySection.get("suggestions"))
      ? (bySection.get("suggestions") as unknown[])
      : [];
  const suggestions: NormalizedCategorySuggestion[] = rawSuggestions.slice(0, 12).map((item) => {
    const r = asRecord(item) ?? {};
    return {
      category: asString(r["category"]) ?? "misc",
      score: asNumber(r["score"]) ?? 0,
      reasons: Array.isArray(r["reasons"])
        ? r["reasons"]
            .filter((x): x is string => typeof x === "string")
            .slice(0, 12)
            .map((s) => boundDisplayValue(s, 280, true).text)
        : [],
      nextSteps: Array.isArray(r["next_steps"])
        ? r["next_steps"]
            .filter((x): x is string => typeof x === "string")
            .slice(0, 12)
            .map((s) => boundDisplayValue(s, 280, true).text)
        : [],
    };
  });

  return {
    runId: run.id,
    challengeId: run.challenge_id,
    fileId: run.file_id,
    fileName: selectedFile.original_filename,
    status: run.status,
    notableCount: run.notable_count,
    createdAt: run.created_at,
    identification,
    entropy,
    notables,
    suggestions,
    stringsAndIocs,
    metadata,
    embedded,
    archive,
  };
}

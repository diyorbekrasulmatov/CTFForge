import type { AnalysisResultSection, AnalysisRun, ChallengeFile } from "../../types/api";
import {
  MAX_ANALYSIS_VALUE_CHARS,
  MAX_ARCHIVE_ENTRIES_RENDER,
  boundDisplayValue,
  deriveCompleteAnalysisView,
  scrubHostPaths,
} from "./analysisPanelState";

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

function makeFile(overrides: Partial<ChallengeFile> = {}): ChallengeFile {
  return {
    id: "file-1",
    challenge_id: "ch-1",
    parent_file_id: null,
    original_filename: "disguised.jpg",
    sha256: "0123456789abcdef".repeat(4),
    md5: "0123456789abcdef".repeat(2),
    sha1: "0123456789abcdef".repeat(2) + "01234567",
    size_bytes: 4096,
    detected_mime: "image/png",
    magic_description: "PNG image data, 128 x 64, 8-bit/color RGBA",
    is_extracted_child: false,
    is_notable: true,
    has_analysis: true,
    created_at: "2026-11-29T00:00:00Z",
    ...overrides,
  };
}

function makeSection(
  section: string,
  payload_json: Record<string, unknown> | unknown[] | null,
  severity = "info",
): AnalysisResultSection {
  return {
    id: `sec-${section}`,
    section,
    severity,
    title: section,
    payload_json,
    created_at: "2026-11-29T00:00:02Z",
  };
}

function makeRun(overrides: Partial<AnalysisRun> = {}): AnalysisRun {
  return {
    id: "run-1",
    challenge_id: "ch-1",
    file_id: "file-1",
    status: "completed",
    notable_count: 0,
    started_at: "2026-11-29T00:00:01Z",
    finished_at: "2026-11-29T00:00:02Z",
    created_at: "2026-11-29T00:00:02Z",
    summary_json: {},
    suggested_categories_json: [],
    results: [],
    ...overrides,
  };
}

export function runAnalysisPanelTests(): number {
  let passed = 0;

  // 26, 28, 29, 30: Real analyzer response fields normalized accurately
  {
    const file = makeFile();
    const run = makeRun({
      notable_count: 4,
      summary_json: {
        detected_kind: "png",
        libmagic_mime: "image/png",
        extension_mismatch: true,
        entropy_overall: 7.51,
        high_entropy: true,
        strings_extracted: 42,
        flag_candidate_count: 2,
        has_trailing_data: true,
        embedded_count: 1,
        archive_warnings: 1,
      },
      suggested_categories_json: [
        {
          category: "forensics",
          score: 85,
          reasons: ["Filename extension '.jpg' does not match detected format 'png'"],
          next_steps: ["Inspect trailing offset with Hex Viewer or Binwalk."],
        },
      ],
      results: [
        makeSection("hashes", {
          md5: file.md5,
          sha1: file.sha1,
          sha256: file.sha256,
          size_bytes: 4096,
        }),
        makeSection(
          "magic",
          {
            detected_kind: "png",
            libmagic_mime: "image/png",
            libmagic_description: "PNG image data, 128 x 64",
            extension: ".jpg",
            extension_mismatch: true,
            mismatch_reason: "Filename extension '.jpg' does not match detected format 'png'",
          },
          "warning",
        ),
        makeSection(
          "entropy",
          {
            overall: 7.51,
            high_entropy: true,
            block_size: 2048,
            blocks: [
              { index: 0, offset: 0, size: 2048, entropy: 7.12 },
              { index: 1, offset: 2048, size: 2048, entropy: 7.9 },
            ],
          },
          "notable",
        ),
        makeSection("strings", {
          total_extracted: 42,
          scan_truncated: true,
          omitted_incomplete_runs: 3,
          entries: [
            { encoding: "ascii", offset: 16, offset_hex: "0x10", value: "https://c2.example.test/beacon" },
            { encoding: "utf-16le", offset: 128, offset_hex: "0x80", value: "CTF{***REDACTED***}" },
          ],
          iocs: {
            urls: ["https://c2.example.test/beacon"],
            ipv4: ["10.13.37.42"],
            emails: ["ops@example.test"],
            paths: ["/etc/shadow"],
            pem_headers: ["-----BEGIN RSA PRIVATE KEY-----"],
            jwts: ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.sig"],
            base64_candidates: ["U2VjcmV0UGF5bG9hZDEyMzQ1"],
            hex_candidates: ["deadbeefcafebabe0123456789abcdef"],
            flag_candidates: ["CTF{***REDACTED***}"],
          },
          iocs_meta: {
            truncated: true,
            omitted_oversized_count: 2,
            omitted_budget_count: 1,
            email_candidate_cap_reached: false,
          },
        }),
        makeSection("metadata", {
          pillow: {
            format: "PNG",
            mode: "RGBA",
            width: 128,
            height: 64,
            frames: 1,
            info: {
              Comment: "Author hint: CTF{***REDACTED***}",
              "[REDACTED_METADATA_KEY]": "suspicious",
            },
          },
          pillow_warning: null,
          exiftool: [{ SourceFile: "./target_artifact", ImageSize: "128x64", Author: "alice" }],
          binwalk_summary: "DECIMAL   HEXADECIMAL   DESCRIPTION\n2048      0x800         Zip archive data",
        }),
        makeSection(
          "embedded",
          {
            embedded_signatures: [{ offset: 2048, offset_hex: "0x800", signature: "ZIP archive (PK)" }],
            trailing_data: { format: "png", eof_offset: 2048, trailing_bytes: 2048 },
          },
          "notable",
        ),
        makeSection(
          "archive",
          {
            format: "zip",
            entry_count: 2,
            total_entry_count: 2,
            excessive_entries: false,
            total_uncompressed_bytes: 1024,
            total_compressed_bytes: 512,
            encrypted_entries: 1,
            nested_archives: ["inner.tar.gz"],
            zip_slip_paths: ["../escape.txt"],
            symlink_paths: [],
            zip_bomb_indicator: false,
            warnings: ["Zip-slip traversal path detected: ['../escape.txt']"],
            entries: [
              {
                name: "../escape.txt",
                size_bytes: 512,
                compressed_bytes: 256,
                encrypted: false,
                is_symlink: false,
                is_traversal: true,
              },
              {
                name: "inner.tar.gz",
                size_bytes: 512,
                compressed_bytes: 256,
                encrypted: true,
                is_symlink: false,
                is_traversal: false,
              },
            ],
          },
          "warning",
        ),
        makeSection(
          "notable",
          [
            {
              id: "type_mismatch",
              severity: "warning",
              message: "Filename extension '.jpg' does not match detected format 'png'",
            },
          ],
          "warning",
        ),
      ],
    });

    const view = deriveCompleteAnalysisView(run, "ch-1", file);
    assert(view !== null, "valid scoped run produces view");
    assertEqual(view!.identification.extensionMismatch, true, "extension mismatch exposed");
    assert(
      view!.identification.mismatchReason?.includes("does not match") === true,
      "mismatch reason exposed",
    );
    assertEqual(view!.entropy.overall, 7.51, "overall entropy exposed");
    assertEqual(view!.entropy.blockSize, 2048, "entropy block size exposed");
    assertEqual(view!.entropy.blocks.length, 2, "entropy blocks exposed");
    assertEqual(view!.stringsAndIocs.totalIocCount, 9, "all 9 IOC categories populated");
    assertEqual(view!.stringsAndIocs.scanTruncated, true, "strings scan truncation exposed");
    assertEqual(view!.stringsAndIocs.omittedIncompleteRuns, 3, "omitted incomplete runs exposed");
    assertEqual(view!.stringsAndIocs.iocsTruncated, true, "IOCs truncation exposed");
    assert(view!.metadata.pillowSummary !== null, "Pillow metadata exposed");
    assertEqual(view!.metadata.exiftoolRows.length, 3, "ExifTool rows exposed");
    assert(view!.metadata.binwalkSummary !== null, "Binwalk summary exposed");
    assertEqual(view!.embedded.signatures.length, 1, "embedded signature exposed");
    assertEqual(view!.embedded.trailingData?.eofOffsetHex, "0x800", "EOF hex offset exposed");
    assertEqual(view!.embedded.trailingData?.trailingBytes, 2048, "trailing bytes exposed");
    assertEqual(view!.archive?.zipSlipPaths.length, 1, "archive zip-slip indicator exposed");
    assertEqual(view!.suggestions.length, 1, "category suggestions exposed");
  }
  passed += 1;

  // 27: Missing / null sections handled gracefully without inventing values
  {
    const file = makeFile({ detected_mime: "application/octet-stream", is_notable: false });
    const sparseRun = makeRun({
      id: "run-sparse",
      summary_json: null,
      suggested_categories_json: null,
      results: [],
    });
    const sparseView = deriveCompleteAnalysisView(sparseRun, "ch-1", file);
    assert(sparseView !== null, "sparse run handled without throwing");
    assertEqual(sparseView!.identification.detectedKind, "unknown", "unknown kind when missing");
    assertEqual(sparseView!.identification.extensionMismatch, false, "no invented mismatch");
    assertEqual(sparseView!.entropy.overall, null, "null entropy when missing");
    assertEqual(sparseView!.archive, null, "null archive when non-archive");
    assertEqual(sparseView!.metadata.pillowSummary, null, "null Pillow when absent");
    assertEqual(sparseView!.embedded.trailingData, null, "null trailing data when absent");
    assertEqual(sparseView!.stringsAndIocs.totalIocCount, 0, "zero IOCs when absent");
  }
  passed += 1;

  // 31: Oversized values, large archive entry lists, and host storage paths bounded/scrubbed
  {
    const huge = "X".repeat(MAX_ANALYSIS_VALUE_CHARS + 300);
    const bounded = boundDisplayValue(huge);
    assertEqual(bounded.truncated, true, "oversized value marked truncated");
    assert(bounded.text.includes("truncated in UI"), "truncation label appended");

    const pathScrubbed = scrubHostPaths(
      "Failed reading /home/user/CTFForge/data/blobs/ab/secret or /tmp/work/part",
    );
    assert(!pathScrubbed.includes("/home/user"), "Linux host path scrubbed");
    assert(!pathScrubbed.includes("/tmp/work"), "/tmp host path scrubbed");

    const file = makeFile();
    const manyEntries = Array.from({ length: MAX_ARCHIVE_ENTRIES_RENDER + 25 }, (_, i) => ({
      name: `member_${i}.bin`,
      size_bytes: 16,
      compressed_bytes: 12,
      encrypted: false,
      is_symlink: false,
      is_traversal: false,
    }));
    const bigArchiveRun = makeRun({
      id: "run-big-arch",
      results: [
        makeSection(
          "archive",
          {
            format: "zip",
            entry_count: manyEntries.length,
            total_entry_count: manyEntries.length,
            entries: manyEntries,
            warnings: [],
          },
          "warning",
        ),
      ],
    });
    const bigView = deriveCompleteAnalysisView(bigArchiveRun, "ch-1", file);
    assertEqual(
      bigView!.archive?.entries.length,
      MAX_ARCHIVE_ENTRIES_RENDER,
      "archive entries bounded in UI",
    );
    assertEqual(bigView!.archive?.omittedEntriesCount, 25, "omitted archive entry count tracked");
  }
  passed += 1;

  // 32: Challenge/file switching rejects stale AnalysisRun results
  {
    const file2 = makeFile({ id: "file-2", challenge_id: "ch-1" });
    const otherChallengeFile = makeFile({ id: "file-1", challenge_id: "ch-2" });
    const runForFile1 = makeRun({
      id: "run-1",
      challenge_id: "ch-1",
      file_id: "file-1",
      summary_json: { detected_kind: "png" },
    });
    assertEqual(
      deriveCompleteAnalysisView(runForFile1, "ch-1", file2),
      null,
      "stale AnalysisRun from previous file rejected on file switch",
    );
    assertEqual(
      deriveCompleteAnalysisView(runForFile1, "ch-2", otherChallengeFile),
      null,
      "stale AnalysisRun from previous challenge rejected on challenge switch",
    );
  }
  passed += 1;

  return passed;
}

const passedAnalysis = runAnalysisPanelTests();
if (typeof console !== "undefined") {
  console.log(`analysisPanelState unit tests passed: ${passedAnalysis}/4`);
}

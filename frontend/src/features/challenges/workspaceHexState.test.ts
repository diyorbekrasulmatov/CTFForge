import type { HexPage, ReportExportResponse } from "../../types/api";
import {
  WORKSPACE_HEX_DEFAULT_LIMIT,
  WORKSPACE_HEX_MAX_LIMIT,
  WORKSPACE_HEX_MAX_OFFSET,
  WORKSPACE_HEX_MIN_LIMIT,
  WorkspaceAsyncTracker,
  clampHexOffsetToBounds,
  clampHexWindowLimit,
  computeHexPaginationState,
  createResetWorkspaceStateSnapshot,
  formatHexOffset,
  padAsciiColumn,
  padHexBytesColumn,
  parseHexJumpOffset,
  unwrapScopedArtifactData,
  unwrapScopedChallengeData,
} from "./workspaceHexState";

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

export function runWorkspaceHexUnitTests(): number {
  let passed = 0;

  // 1. Window limit & offset formatting
  assertEqual(clampHexWindowLimit(16), WORKSPACE_HEX_MIN_LIMIT, "min window clamp");
  assertEqual(clampHexWindowLimit(99999), WORKSPACE_HEX_MAX_LIMIT, "max window clamp");
  assertEqual(clampHexWindowLimit(Number.NaN), WORKSPACE_HEX_DEFAULT_LIMIT, "NaN window default");
  assertEqual(formatHexOffset(0), "0x00000000", "zero hex offset");
  assertEqual(formatHexOffset(512), "0x00000200", "512 hex offset");
  passed += 1;

  // 2. Jump-to-offset parsing (decimal, hex, invalid)
  const dec = parseHexJumpOffset(" 1024 ");
  assert(dec.ok && dec.offset === 1024, "decimal jump offset");
  const hex = parseHexJumpOffset("0x0400");
  assert(hex.ok && hex.offset === 1024, "hex jump offset");
  assert(!parseHexJumpOffset("").ok, "empty offset rejected");
  assert(!parseHexJumpOffset("-16").ok, "negative offset rejected");
  assert(!parseHexJumpOffset("0xZZ").ok, "invalid hex rejected");
  assert(!parseHexJumpOffset("12abc").ok, "mixed garbage rejected");
  passed += 1;

  // 3. File-size and max-offset boundary clamping
  const exactInBounds = clampHexOffsetToBounds(300, 1000);
  assertEqual(exactInBounds.offset, 300, "in-bounds offset untouched");
  assertEqual(exactInBounds.clampedToFileEnd, false, "not clamped to file end");

  const pastEnd = clampHexOffsetToBounds(1000, 1000);
  assertEqual(pastEnd.offset, 992, "offset at EOF clamps to last 16-byte row (992)");
  assertEqual(pastEnd.clampedToFileEnd, true, "marked clampedToFileEnd");

  const emptyFile = clampHexOffsetToBounds(64, 0);
  assertEqual(emptyFile.offset, 0, "empty file clamps to 0");
  assertEqual(emptyFile.clampedToFileEnd, true, "empty file non-zero jump flagged");

  const overMax = clampHexOffsetToBounds(WORKSPACE_HEX_MAX_OFFSET + 4096, null);
  assertEqual(overMax.offset, WORKSPACE_HEX_MAX_OFFSET, "clamped to 50 MiB ceiling");
  assertEqual(overMax.clampedToMaxOffset, true, "marked clampedToMaxOffset");
  passed += 1;

  // 4. Prev / Next pagination controls at start, middle, unaligned, exact multiple, and end
  const startPage = computeHexPaginationState(0, 512, 1500, 512);
  assertEqual(startPage.canPrev, false, "Prev disabled at offset 0");
  assertEqual(startPage.canNext, true, "Next enabled when more bytes follow");
  assertEqual(startPage.nextOffset, 512, "nextOffset advances by window");
  assertEqual(startPage.startByte, 0, "startByte 0");
  assertEqual(startPage.endByteInclusive, 511, "endByteInclusive 511");

  const midPage = computeHexPaginationState(512, 512, 1500, 512);
  assertEqual(midPage.canPrev, true, "Prev enabled at offset 512");
  assertEqual(midPage.prevOffset, 0, "prevOffset steps back to 0");
  assertEqual(midPage.canNext, true, "Next enabled on middle page");
  assertEqual(midPage.nextOffset, 1024, "nextOffset 1024");

  const unalignedPage = computeHexPaginationState(100, 512, 1500, 512);
  assertEqual(unalignedPage.canPrev, true, "Prev enabled at unaligned offset 100");
  assertEqual(unalignedPage.prevOffset, 0, "Prev clamps at 0");

  const endPage = computeHexPaginationState(1024, 512, 1500, 476);
  assertEqual(endPage.canPrev, true, "Prev enabled on final page");
  assertEqual(endPage.canNext, false, "Next disabled on final page");
  assertEqual(endPage.endByteInclusive, 1499, "final byte 1499");

  const exactMultipleEnd = computeHexPaginationState(512, 512, 1024, 512);
  assertEqual(exactMultipleEnd.canNext, false, "Next disabled when offset+limit === totalSize");
  passed += 1;

  // 5. Partial row hex & ASCII column alignment
  assertEqual(padHexBytesColumn("41 42 43").length, 47, "partial hex row padded to 47 chars");
  assertEqual(padAsciiColumn("ABC").length, 16, "partial ascii row padded to 16 chars");
  passed += 1;

  // 6. Challenge selection reset snapshot & scoped unwrapping
  const reset = createResetWorkspaceStateSnapshot();
  assertEqual(reset.selectedFileId, null, "selectedFileId reset");
  assertEqual(reset.hexOffset, 0, "hexOffset reset");
  assertEqual(reset.hexState, null, "hexState reset");
  assertEqual(reset.activeJob, null, "activeJob reset");
  assertEqual(Object.keys(reset.revealedMap).length, 0, "revealedMap reset");
  assertEqual(reset.exportedReportState, null, "exportedReport reset");
  assertEqual(reset.writeupTitle, "", "writeupTitle reset");
  assertEqual(reset.writeupBody, "", "writeupBody reset");
  assertEqual(reset.lessonsLearned, "", "lessonsLearned reset");

  const samplePage: HexPage = {
    offset: 512,
    limit: 512,
    total_size: 2048,
    bytes_returned: 512,
    redacted: true,
    redacted_spans_count: 1,
    lines: [],
  };
  const scopedHex = { challengeId: "ch-1", fileId: "file-1", data: samplePage };
  assert(
    unwrapScopedArtifactData(scopedHex, "ch-1", "file-1") === samplePage,
    "matching challenge+file unwraps hex page across tab changes",
  );
  assertEqual(
    unwrapScopedArtifactData(scopedHex, "ch-2", "file-1"),
    null,
    "switching challenge hides prior hex page immediately",
  );
  assertEqual(
    unwrapScopedArtifactData(scopedHex, "ch-1", "file-2"),
    null,
    "switching file hides prior hex page immediately",
  );

  const sampleReport: ReportExportResponse = {
    filename: "ch1.md",
    included_flag: false,
    markdown: "# Ch1",
  };
  const scopedReport = { challengeId: "ch-1", data: sampleReport };
  assertEqual(
    unwrapScopedChallengeData(scopedReport, "ch-2"),
    null,
    "switching challenge hides prior exported report",
  );
  passed += 1;

  // 7. Stale asynchronous responses rejected across challenge switch, file switch, pagination, and StrictMode remount
  const tracker = new WorkspaceAsyncTracker();
  tracker.mount();
  assertEqual(tracker.setActiveChallenge("ch-A"), false, "initial challenge bind is not a switch");
  tracker.selectFile("file-A1");

  const chAOp = tracker.beginChallengeOp("ch-A");
  const hexAReq1 = tracker.beginHexRequest("ch-A", "file-A1");
  const anAReq1 = tracker.beginAnalysisRequest("ch-A", "file-A1");
  assert(chAOp.isCurrent() && hexAReq1.isCurrent() && anAReq1.isCurrent(), "ch-A ops active");

  // Rapid pagination within ch-A / file-A1 supersedes older hex request WITHOUT invalidating chAOp
  const hexAReq2 = tracker.beginHexRequest("ch-A", "file-A1");
  assertEqual(hexAReq1.isCurrent(), false, "older hex page request superseded");
  assertEqual(hexAReq2.isCurrent(), true, "latest hex page request active");
  assertEqual(chAOp.isCurrent(), true, "ordinary pagination preserves challenge-level ops");

  // File switch within ch-A invalidates file-A1 hex/analysis requests while preserving chAOp
  tracker.selectFile("file-A2");
  assertEqual(hexAReq2.isCurrent(), false, "file switch invalidates prior file hex request");
  assertEqual(anAReq1.isCurrent(), false, "file switch invalidates prior file analysis request");
  assertEqual(chAOp.isCurrent(), true, "file switch preserves challenge-level op");

  // Challenge switch to ch-B invalidates ALL in-flight ch-A operations
  const hexA2Req = tracker.beginHexRequest("ch-A", "file-A2");
  assertEqual(tracker.setActiveChallenge("ch-B"), true, "switching ch-A -> ch-B signals reset");
  assertEqual(chAOp.isCurrent(), false, "stale ch-A challenge op rejected after switch");
  assertEqual(hexA2Req.isCurrent(), false, "stale ch-A hex op rejected after switch");

  // React StrictMode unmount + remount cycle
  const chBOp1 = tracker.beginChallengeOp("ch-B");
  tracker.unmount();
  assertEqual(chBOp1.isCurrent(), false, "unmount invalidates in-flight op");
  tracker.mount();
  const chBOp2 = tracker.beginChallengeOp("ch-B");
  assertEqual(chBOp2.isCurrent(), true, "remounted challenge op succeeds");
  passed += 1;

  // 8 (QA-I-03): createResetWorkspaceStateSnapshot clears toolLaunchError and toolParamFieldErrors
  const resetSnap = createResetWorkspaceStateSnapshot();
  assertEqual(resetSnap.toolLaunchError, null, "reset snapshot clears toolLaunchError");
  assertEqual(
    Object.keys(resetSnap.toolParamFieldErrors).length,
    0,
    "reset snapshot clears toolParamFieldErrors",
  );
  passed += 1;

  return passed;
}

const count = runWorkspaceHexUnitTests();
if (typeof console !== "undefined") {
  console.log(`workspaceHexState unit tests passed: ${count}/8`);
}

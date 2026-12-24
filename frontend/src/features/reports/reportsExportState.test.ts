import type { ReportExportResponse } from "../../types/api";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import {
  createInitialSolvedIncludeFlagOptIn,
  executeSolvedReportsExportFlow,
} from "./reportsExportState";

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

async function runReportsExportStateTests(): Promise<void> {
  let passed = 0;

  // 1. Default redacted -> explicit includeFlag=true resets to false -> next export sends false
  {
    const guard = new SingleFlightOperationGuard();
    let includeFlag = createInitialSolvedIncludeFlagOptIn();
    const sentFlags: boolean[] = [];

    assertEqual(includeFlag, false, "initial solved export opt-in is false");

    // Export 1: default redacted
    await executeSolvedReportsExportFlow({
      includeFlag,
      guard,
      exportSolvedReportsApi: async (flag) => {
        sentFlags.push(flag);
        return { filename: "solved.md", included_flag: flag, markdown: "REDACTED" };
      },
      extractErrorMessage: (_e, fb) => fb,
      onLoadingChange: () => undefined,
      onErrorChange: () => undefined,
      onExported: () => undefined,
      onResetIncludeFlag: () => {
        includeFlag = createInitialSolvedIncludeFlagOptIn();
      },
    });
    assertEqual(sentFlags[0], false, "default solved export sends include_flag=false");

    // Export 2: explicit opt-in
    includeFlag = true;
    await executeSolvedReportsExportFlow({
      includeFlag,
      guard,
      exportSolvedReportsApi: async (flag) => {
        sentFlags.push(flag);
        return { filename: "solved.md", included_flag: flag, markdown: "INCLUDED" };
      },
      extractErrorMessage: (_e, fb) => fb,
      onLoadingChange: () => undefined,
      onErrorChange: () => undefined,
      onExported: () => undefined,
      onResetIncludeFlag: () => {
        includeFlag = createInitialSolvedIncludeFlagOptIn();
      },
    });
    assertEqual(sentFlags[1], true, "explicit opt-in sends include_flag=true");
    assertEqual(includeFlag, false, "opt-in reset immediately after export");

    // Export 3: next export without re-checking sends false
    await executeSolvedReportsExportFlow({
      includeFlag,
      guard,
      exportSolvedReportsApi: async (flag) => {
        sentFlags.push(flag);
        return { filename: "solved.md", included_flag: flag, markdown: "REDACTED_AGAIN" };
      },
      extractErrorMessage: (_e, fb) => fb,
      onLoadingChange: () => undefined,
      onErrorChange: () => undefined,
      onExported: () => undefined,
      onResetIncludeFlag: () => {
        includeFlag = createInitialSolvedIncludeFlagOptIn();
      },
    });
    assertEqual(sentFlags[2], false, "subsequent export sends include_flag=false");
  }
  passed += 1;

  // 2. Failed include-flag export resets opt-in to false & duplicate clicks are blocked
  {
    const guard = new SingleFlightOperationGuard();
    let includeFlag = true;
    let errMsg: string | null = null;

    const failRes = await executeSolvedReportsExportFlow({
      includeFlag,
      guard,
      exportSolvedReportsApi: async () => {
        throw new Error("Server error");
      },
      extractErrorMessage: (e, fb) => (e instanceof Error ? e.message : fb),
      onLoadingChange: () => undefined,
      onErrorChange: (m) => {
        errMsg = m;
      },
      onExported: () => undefined,
      onResetIncludeFlag: () => {
        includeFlag = createInitialSolvedIncludeFlagOptIn();
      },
    });
    assertEqual(failRes.status, "failed", "failed solved export status");
    assertEqual(errMsg, "Server error", "error surfaced");
    assertEqual(includeFlag, false, "failed export resets includeFlag to false");

    // Duplicate concurrent click blocked
    let calls = 0;
    let resolveExport!: (r: ReportExportResponse) => void;
    const p1 = executeSolvedReportsExportFlow({
      includeFlag: false,
      guard,
      exportSolvedReportsApi: () => {
        calls += 1;
        return new Promise<ReportExportResponse>((r) => {
          resolveExport = r;
        });
      },
      extractErrorMessage: (_e, fb) => fb,
      onLoadingChange: () => undefined,
      onErrorChange: () => undefined,
      onExported: () => undefined,
      onResetIncludeFlag: () => undefined,
    });
    const dup = await executeSolvedReportsExportFlow({
      includeFlag: true,
      guard,
      exportSolvedReportsApi: async () => {
        calls += 1;
        return { filename: "dup.md", included_flag: true, markdown: "DUP" };
      },
      extractErrorMessage: (_e, fb) => fb,
      onLoadingChange: () => undefined,
      onErrorChange: () => undefined,
      onExported: () => undefined,
      onResetIncludeFlag: () => undefined,
    });
    assertEqual(dup.status, "duplicate_busy", "duplicate solved export click blocked");
    assertEqual(calls, 1, "only one request sent");
    resolveExport({ filename: "ok.md", included_flag: false, markdown: "OK" });
    const out1 = await p1;
    assert(out1.status === "exported", "primary request completed");
  }
  passed += 1;

  console.log(`reportsExportState unit tests passed: ${passed}/${passed}`);
}

void runReportsExportStateTests();

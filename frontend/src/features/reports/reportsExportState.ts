import type { ReportExportResponse } from "../../types/api";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";

export type SolvedReportExportOutcome =
  | { status: "duplicate_busy" }
  | { status: "failed"; message: string }
  | { status: "exported"; report: ReportExportResponse };

export function createInitialSolvedIncludeFlagOptIn(): boolean {
  return false;
}

export async function executeSolvedReportsExportFlow(params: {
  includeFlag: boolean;
  guard: SingleFlightOperationGuard;
  isMounted?: () => boolean;
  exportSolvedReportsApi: (includeFlag: boolean) => Promise<ReportExportResponse>;
  extractErrorMessage: (err: unknown, fallback: string) => string;
  onLoadingChange: (loading: boolean) => void;
  onErrorChange: (error: string | null) => void;
  onExported: (report: ReportExportResponse) => void;
  onResetIncludeFlag: () => void;
}): Promise<SolvedReportExportOutcome> {
  const {
    includeFlag,
    guard,
    isMounted = () => true,
    exportSolvedReportsApi,
    extractErrorMessage,
    onLoadingChange,
    onErrorChange,
    onExported,
    onResetIncludeFlag,
  } = params;

  const lock = guard.tryAcquire("export-solved-reports");
  if (!lock) {
    return { status: "duplicate_busy" };
  }

  const explicitOptInForThisExport = Boolean(includeFlag);
  onLoadingChange(true);
  onErrorChange(null);

  try {
    const report = await exportSolvedReportsApi(explicitOptInForThisExport);
    if (isMounted() && lock.ownsLock()) {
      onExported(report);
    }
    return { status: "exported", report };
  } catch (err) {
    const msg = extractErrorMessage(err, "Failed to export report");
    if (isMounted() && lock.ownsLock()) {
      onErrorChange(msg);
    }
    return { status: "failed", message: msg };
  } finally {
    if (lock.ownsLock()) {
      lock.release();
      if (isMounted()) {
        onResetIncludeFlag();
        onLoadingChange(false);
      }
    }
  }
}

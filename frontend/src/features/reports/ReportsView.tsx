import { useEffect, useRef, useState } from "react";
import { Download, FileText } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { ReportExportResponse } from "../../types/api";
import { Badge, Button, Panel } from "../../components/ui/Primitives";
import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";
import { SingleFlightOperationGuard } from "../challenges/challengeManagementState";
import {
  createInitialSolvedIncludeFlagOptIn,
  executeSolvedReportsExportFlow,
} from "./reportsExportState";

export function ReportsView() {
  const exportGuardRef = useRef<SingleFlightOperationGuard>(new SingleFlightOperationGuard());
  const mountedRef = useRef(true);
  const [includeFlag, setIncludeFlag] = useState<boolean>(() =>
    createInitialSolvedIncludeFlagOptIn(),
  );
  const [report, setReport] = useState<ReportExportResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    setIncludeFlag(createInitialSolvedIncludeFlagOptIn());
    const guard = exportGuardRef.current;
    return () => {
      mountedRef.current = false;
      guard.reset();
      setIncludeFlag(createInitialSolvedIncludeFlagOptIn());
    };
  }, []);

  async function handleGenerate() {
    await executeSolvedReportsExportFlow({
      includeFlag,
      guard: exportGuardRef.current,
      isMounted: () => mountedRef.current,
      exportSolvedReportsApi: (optIn) => api.exportSolvedReports(optIn),
      extractErrorMessage: (err, fallback) =>
        err instanceof ApiClientError ? err.message : fallback,
      onLoadingChange: setLoading,
      onErrorChange: setError,
      onExported: setReport,
      onResetIncludeFlag: () => setIncludeFlag(createInitialSolvedIncludeFlagOptIn()),
    });
  }

  function handleDownload() {
    if (!report) return;
    const blob = new Blob([report.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = report.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Markdown Writeups &amp; Reports</h1>
          <p className="text-xs text-slate-400">
            Combined export of your solved challenges. Saved writeup narratives are stored
            unredacted in plaintext in the database (owner and admin access only), while Markdown
            exports redact default and custom flags by default unless explicitly selected for a
            single export.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-3 py-1.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={includeFlag}
              disabled={loading}
              onChange={(e) => setIncludeFlag(e.target.checked)}
              className="accent-cyan-400"
            />
            <span>Include confirmed flags in this export only (one-time opt-in)</span>
          </label>
          <Button variant="primary" onClick={() => void handleGenerate()} disabled={loading}>
            <FileText className="h-4 w-4" />
            {loading ? "Generating..." : "Generate Solved Export"}
          </Button>
          {report ? (
            <Button variant="secondary" onClick={handleDownload}>
              <Download className="h-4 w-4" />
              Download .md
            </Button>
          ) : null}
        </div>
      </div>

      {error ? <p className="text-xs text-rose-300">{error}</p> : null}

      {report ? (
        <Panel className="overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-800 bg-[#121A26] px-4 py-2 text-xs">
            <span className="font-mono text-slate-200">{report.filename}</span>
            <Badge tone={report.included_flag ? "warn" : "success"}>
              {report.included_flag ? "FLAGS INCLUDED" : "FLAGS REDACTED"}
            </Badge>
          </div>
          <pre className="max-h-[32rem] overflow-auto bg-[#06090E] p-4 font-mono text-xs leading-6 text-slate-200">
            {toSafePlainTextDisplay(report.markdown)}
          </pre>
        </Panel>
      ) : null}
    </div>
  );
}

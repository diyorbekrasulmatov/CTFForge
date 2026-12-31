import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, RotateCw, Shield } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { AuditEvent } from "../../types/api";
import { Badge, Button, EmptyState, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import { isRbacForbiddenError } from "../auth/sessionExpiryState";
import {
  AUDIT_PAGE_SIZE,
  computeAuditPageSummary,
  createDefaultAuditFilters,
  formatAuditActorDisplay,
  hasActiveAuditFilters,
  toAuditListQueryParams,
  validateAuditFilterDraft,
  type AuditFilterDraft,
} from "./auditLogState";

export function AuditLogView({
  onRbacForbidden,
}: {
  onRbacForbidden?: () => void;
} = {}) {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [pageIndex, setPageIndex] = useState(0);
  const [draftFilters, setDraftFilters] = useState<AuditFilterDraft>(() =>
    createDefaultAuditFilters(),
  );
  const [appliedFilters, setAppliedFilters] = useState<AuditFilterDraft>(() =>
    createDefaultAuditFilters(),
  );
  const [filterError, setFilterError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const mountedRef = useRef(true);

  const loadAudit = useCallback(
    async (targetFilters: AuditFilterDraft, targetPage: number) => {
      const reqId = ++requestSeqRef.current;
      setLoading(true);
      setError(null);
      try {
        const res = await api.listAudit(
          toAuditListQueryParams(targetFilters, targetPage, AUDIT_PAGE_SIZE),
        );
        if (!mountedRef.current || reqId !== requestSeqRef.current) {
          return;
        }
        setEvents(res.items);
        setTotalEvents(res.meta.total);
      } catch (err) {
        if (!mountedRef.current || reqId !== requestSeqRef.current) {
          return;
        }
        if (isRbacForbiddenError(err)) {
          onRbacForbidden?.();
        }
        setError(err instanceof ApiClientError ? err.message : "Failed to load audit log");
      } finally {
        if (mountedRef.current && reqId === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [onRbacForbidden],
  );

  useEffect(() => {
    mountedRef.current = true;
    void loadAudit(appliedFilters, pageIndex);
    return () => {
      mountedRef.current = false;
      requestSeqRef.current += 1;
    };
  }, [appliedFilters, pageIndex, loadAudit]);

  function handleApplyFilters(e: FormEvent) {
    e.preventDefault();
    const validationErr = validateAuditFilterDraft(draftFilters);
    if (validationErr) {
      setFilterError(validationErr);
      return;
    }
    setFilterError(null);
    setPageIndex(0);
    setAppliedFilters({ ...draftFilters });
  }

  function handleResetFilters() {
    const clean = createDefaultAuditFilters();
    setFilterError(null);
    setDraftFilters(clean);
    setAppliedFilters(clean);
    setPageIndex(0);
  }

  const pageSummary = computeAuditPageSummary(totalEvents, events.length, pageIndex, AUDIT_PAGE_SIZE);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Security Audit Log</h1>
          <p className="text-xs text-slate-400">
            Immutable, secret-scrubbed record of authentication and sensitive platform events (
            {totalEvents} total).
          </p>
        </div>
        <Button
          type="button"
          variant="secondary"
          disabled={loading}
          onClick={() => void loadAudit(appliedFilters, pageIndex)}
          className="text-xs"
        >
          <RotateCw className="h-3.5 w-3.5" />
          {loading ? "Refreshing..." : "Refresh"}
        </Button>
      </div>

      <Panel className="p-4">
        <form onSubmit={handleApplyFilters} className="grid grid-cols-1 gap-3 md:grid-cols-6">
          <Input
            aria-label="Filter by action"
            placeholder="Action (e.g. file.downloaded)"
            value={draftFilters.action}
            onChange={(e) => setDraftFilters((prev) => ({ ...prev, action: e.target.value }))}
          />
          <Input
            aria-label="Filter by target type"
            placeholder="Target type (e.g. challenge)"
            value={draftFilters.targetType}
            onChange={(e) => setDraftFilters((prev) => ({ ...prev, targetType: e.target.value }))}
          />
          <Input
            aria-label="Filter by actor UUID"
            placeholder="Actor UUID"
            value={draftFilters.actorUserId}
            onChange={(e) => setDraftFilters((prev) => ({ ...prev, actorUserId: e.target.value }))}
            className="font-mono text-xs"
          />
          <Input
            aria-label="Created after"
            type="datetime-local"
            value={draftFilters.createdAfter}
            onChange={(e) => setDraftFilters((prev) => ({ ...prev, createdAfter: e.target.value }))}
          />
          <Input
            aria-label="Created before"
            type="datetime-local"
            value={draftFilters.createdBefore}
            onChange={(e) =>
              setDraftFilters((prev) => ({ ...prev, createdBefore: e.target.value }))
            }
          />
          <div className="flex items-center gap-2">
            <Button type="submit" variant="primary" disabled={loading} className="text-xs">
              Apply
            </Button>
            {hasActiveAuditFilters(draftFilters) || hasActiveAuditFilters(appliedFilters) ? (
              <Button
                type="button"
                variant="ghost"
                disabled={loading}
                onClick={handleResetFilters}
                className="text-xs"
              >
                Reset
              </Button>
            ) : null}
          </div>
        </form>
        {filterError ? (
          <p role="alert" className="mt-2 text-xs text-rose-300">
            {filterError}
          </p>
        ) : null}
      </Panel>

      {error ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
          <Button
            type="button"
            variant="secondary"
            disabled={loading}
            onClick={() => void loadAudit(appliedFilters, pageIndex)}
            className="px-3 py-1 text-xs"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      <Panel className="overflow-hidden">
        {loading && events.length === 0 ? (
          <div className="space-y-2 p-5">
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-8 w-full" />
          </div>
        ) : events.length === 0 && !error ? (
          <div className="p-4">
            <EmptyState
              icon={<Shield className="h-5 w-5" />}
              title="No audit events match the active query"
              description={
                hasActiveAuditFilters(appliedFilters)
                  ? "Adjust or reset your action, actor, target, or date filters to inspect more events."
                  : "Security and operator events will appear here once recorded."
              }
            />
          </div>
        ) : events.length === 0 ? (
          <div className="p-5 text-xs text-rose-300/80">
            Audit events could not be loaded. Use Retry above.
          </div>
        ) : (
          <>
            <div className="overflow-x-auto" role="region" aria-label="Audit events table" tabIndex={0}>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-[#121A26] text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Timestamp</th>
                    <th className="px-4 py-2.5">Actor</th>
                    <th className="px-4 py-2.5">Action</th>
                    <th className="px-4 py-2.5">Target</th>
                    <th className="px-4 py-2.5">IP</th>
                    <th className="px-4 py-2.5">Metadata</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#121A26]/60">
                      <td className="px-4 py-2 font-mono text-slate-400">
                        {new Date(ev.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-300">
                        {formatAuditActorDisplay(ev)}
                      </td>
                      <td className="px-4 py-2">
                        <Badge
                          tone={
                            ev.action.includes("failed") || ev.action.includes("rate")
                              ? "danger"
                              : "cyan"
                          }
                        >
                          {ev.action}
                        </Badge>
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-300">
                        {ev.target_type ?? "-"}:{ev.target_id ?? "-"}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-400">
                        {ev.ip_address ?? "-"}
                      </td>
                      <td className="px-4 py-2 font-mono text-slate-400">
                        {ev.metadata_json ? JSON.stringify(ev.metadata_json) : "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-4 py-2.5 text-xs text-slate-400">
              <span>
                Showing {pageSummary.startIndex}–{pageSummary.endIndex} of {pageSummary.total} (Page{" "}
                {pageSummary.pageIndex + 1} of {pageSummary.totalPages})
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  disabled={loading || !pageSummary.canPrevious}
                  onClick={() => setPageIndex((prev) => Math.max(0, prev - 1))}
                  className="px-2.5 py-1 text-xs"
                >
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={loading || !pageSummary.canNext}
                  onClick={() => setPageIndex((prev) => prev + 1)}
                  className="px-2.5 py-1 text-xs"
                >
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Panel>
    </div>
  );
}

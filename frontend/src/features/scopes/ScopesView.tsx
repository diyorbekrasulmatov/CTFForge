import { useCallback, useEffect, useRef, useState } from "react";
import { FileSearch, GlobeLock, RotateCw, ShieldCheck } from "lucide-react";
import { api, ApiClientError } from "../../api/client";
import { Badge, Button, Input, Panel } from "../../components/ui/Primitives";
import type { ReviewScope } from "../../types/api";
import { isRbacForbiddenError } from "../auth/sessionExpiryState";
import {
  currentStatus, EMPTY_DRAFT, type ScopeDraft, TOOL_LABELS, validMinutes, validTarget,
} from "./scopeState";

const PAGE_SIZE = 20;
const tools = Object.keys(TOOL_LABELS) as ReviewScope["tools"];
type Page = { offset: number; total: number; items: ReviewScope[] };
type Change = { create: Parameters<typeof api.createScope>[1] } | { revoke: string };

function ScopeHistory({ items, onRevoke }: {
  items: ReviewScope[];
  onRevoke: (id: string) => void;
}) {
  const [now, setNow] = useState(Date.now);

  // Expire the badge and control at the next deadline without polling the API.
  useEffect(() => {
    const next = Math.min(...items
      .filter((item) => currentStatus(item, now) === "active")
      .map((item) => Date.parse(item.expires_at)));
    if (!Number.isFinite(next)) return;
    const delay = Math.min(2_147_483_647, Math.max(0, next - Date.now()));
    const timer = window.setTimeout(() => setNow(Date.now()), delay);
    return () => window.clearTimeout(timer);
  }, [items, now]);

  return (
    <ul className="divide-y divide-slate-800">
      {items.map((item) => {
        const status = currentStatus(item, now);
        return (
          <li key={item.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4">
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="break-all font-mono text-sm text-slate-100">
                  {item.target ?? "Target unavailable"}
                </span>
                <Badge tone={status === "active" ? "cyan" : status === "unavailable" ? "warn" : "neutral"}>
                  {status}
                </Badge>
              </div>
              <p className="text-sm text-slate-300">{item.tools.map((tool) => TOOL_LABELS[tool]).join(" · ")}</p>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
                <span>Confirmed <time dateTime={item.confirmed_at}>{new Date(item.confirmed_at).toLocaleString()}</time></span>
                <span>{status === "expired" ? "Expired" : "Expiry"} <time dateTime={item.expires_at}>{new Date(item.expires_at).toLocaleString()}</time></span>
                {item.revoked_at && <span>Revoked <time dateTime={item.revoked_at}>{new Date(item.revoked_at).toLocaleString()}</time></span>}
              </div>
            </div>
            {(status === "active" || status === "unavailable") && (
              <Button variant="danger" onClick={() => onRevoke(item.id)}>Revoke</Button>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function ScopesView({ actorId, onRbacForbidden, onWeb, onForensics }: {
  actorId: string;
  onRbacForbidden: () => void;
  onWeb: () => void;
  onForensics: () => void;
}) {
  const [draft, setDraft] = useState(EMPTY_DRAFT);
  const [page, setPage] = useState<Page | null>(null);
  const [busy, setBusy] = useState(true);
  const [denied, setDenied] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const pending = useRef<AbortController | null>(null);

  const refresh = useCallback(async (offset: number, change?: Change) => {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    const signal = () => AbortSignal.any([controller.signal, AbortSignal.timeout(15_000)]);
    setBusy(true);
    setError("");
    setNotice("");
    let saved = false;
    try {
      if (change) {
        setDraft((prev) => ({ ...prev, confirmed: false }));
        if ("create" in change) {
          await api.createScope(actorId, change.create, signal());
        } else {
          await api.revokeScope(actorId, change.revoke, signal());
        }
        if (controller.signal.aborted) return;
        saved = true;
        if ("create" in change) setDraft(EMPTY_DRAFT);
        setNotice("create" in change ? "Scope created." : "Scope revoked.");
      }
      const result = await api.listScopes(actorId, offset, signal());
      if (!controller.signal.aborted) setPage({ ...result, offset });
    } catch (err) {
      if (controller.signal.aborted) return;
      const forbidden = isRbacForbiddenError(err);
      if (forbidden || (err instanceof ApiClientError && err.status === 401)) {
        setDenied(true);
        setPage(null);
        setDraft(EMPTY_DRAFT);
        if (forbidden) onRbacForbidden();
      } else if (change && "create" in change && !saved && err instanceof ApiClientError && err.status === 422) {
        setError("The server rejected this scope. Check the address and duration before confirming again.");
      } else {
        // A lost response can follow a successful commit. Require a new read before retry.
        setPage(null);
        setError(change && !saved
          ? "Could not confirm the change. Refresh and check the records before trying again."
          : "Could not load scope records. Refresh to try again.");
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }, [actorId, onRbacForbidden]);

  useEffect(() => {
    void refresh(0);
    return () => {
      pending.current?.abort();
      pending.current = null;
    };
  }, [refresh]);

  useEffect(() => {
    if (denied) return;
    const onVisible = () => {
      if (document.hidden) setDraft(EMPTY_DRAFT);
      else if (page) void refresh(page.offset);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => document.removeEventListener("visibilitychange", onVisible);
  }, [page, refresh, denied]);

  function edit(update: Partial<Omit<ScopeDraft, "confirmed">>) {
    setDraft({ ...draft, ...update, confirmed: false });
    setError("");
    setNotice("");
  }

  const addressOK = validTarget(draft.target);
  const durationOK = validMinutes(draft.minutes);
  const complete = addressOK && durationOK && draft.tools.length > 0;
  const canCreate = complete && draft.confirmed && !!page && !busy;

  if (denied) return <p role="alert">Administrator access is required to view scopes.</p>;

  return (
    <div className="space-y-5 text-sm text-slate-200">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold text-slate-100">Authorization scopes</h1>
        <Badge tone="warn"><GlobeLock className="h-3.5 w-3.5" />Network disabled</Badge>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel className="p-5 xl:col-span-2">
          <h2 className="mb-4 flex items-center gap-2 font-semibold">
            <ShieldCheck className="h-4 w-4 text-cyan-400" />Record authorization
          </h2>
          <form autoComplete="off" onSubmit={(event) => {
            event.preventDefault();
            if (canCreate) void refresh(0, { create: {
              target: draft.target, tools: draft.tools, duration_minutes: Number(draft.minutes), confirmed: true,
            } });
          }}>
            <fieldset disabled={busy || !page} className="min-w-0 space-y-4">
              <div className="grid gap-3 sm:grid-cols-[1fr_10rem]">
                <div>
                  <label htmlFor="scope-target">Target IP address</label>
                  <Input id="scope-target" className="mt-1 font-mono" placeholder="192.0.2.1"
                    spellCheck={false} required maxLength={45} value={draft.target}
                    aria-describedby="scope-target-help" aria-invalid={!!draft.target && !addressOK}
                    onChange={(event) => edit({ target: event.target.value })} />
                  <p id="scope-target-help" className={`mt-1 text-xs ${draft.target && !addressOK ? "text-rose-300" : "text-slate-400"}`}>
                    Enter one public or documentation IPv4 or IPv6 address. No names, URLs or ranges.
                  </p>
                </div>
                <div>
                  <label htmlFor="scope-duration">Duration (minutes)</label>
                  <Input id="scope-duration" className="mt-1" type="number" min={1} max={1440} step={1}
                    required value={draft.minutes} aria-invalid={!durationOK} aria-describedby="scope-duration-help"
                    onChange={(event) => edit({ minutes: event.target.value })} />
                  <p id="scope-duration-help" className={`mt-1 text-xs ${durationOK ? "text-slate-400" : "text-rose-300"}`}>
                    1 to 1440 whole minutes
                  </p>
                </div>
              </div>
              <fieldset className="flex flex-wrap gap-x-5 gap-y-2">
                <legend className="mb-2 text-xs text-slate-400">Select at least one offline review</legend>
                {tools.map((tool) => (
                  <label key={tool} className="flex items-center gap-2">
                    <input id={`scope-${tool}`} type="checkbox" className="accent-cyan-400"
                      checked={draft.tools.includes(tool)}
                      onChange={(event) => edit({ tools: event.target.checked
                        ? [...draft.tools, tool] : draft.tools.filter((item) => item !== tool) })} />
                    {TOOL_LABELS[tool]}
                  </label>
                ))}
              </fieldset>
              <label className="flex items-start gap-2 border-t border-slate-800 pt-4">
                <input id="scope-confirm" type="checkbox" className="mt-1 accent-cyan-400"
                  disabled={!complete} required checked={draft.confirmed}
                  onChange={(event) => setDraft({ ...draft, confirmed: event.target.checked })} />
                I confirm authorization for this target, selection and duration.
              </label>
              <Button type="submit" variant="primary" disabled={!canCreate}>Create scope</Button>
            </fieldset>
          </form>
        </Panel>

        <Panel className="space-y-4 p-5">
          <h2 className="flex items-center gap-2 font-semibold">
            <FileSearch className="h-4 w-4 text-cyan-400" />Offline review
          </h2>
          <p className="text-sm leading-relaxed text-slate-400">
            Scopes record permission only. Creating a scope never contacts the target or enables network tools.
            Open a lab to review existing evidence. The address stays here.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button onClick={onWeb} disabled={busy}>Open Web Lab</Button>
            <Button onClick={onForensics} disabled={busy}>Open Forensics Lab</Button>
          </div>
        </Panel>
      </div>

      {notice && <p role="status" className="text-emerald-300">{notice}</p>}
      {error && <p role="alert" className="text-rose-300">{error}</p>}
      <Panel>
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3">
          <h2 className="font-semibold">Scope records{page && ` (${page.total})`}</h2>
          <Button disabled={busy} onClick={() => void refresh(page?.offset ?? 0)}>
            <RotateCw className="h-3.5 w-3.5" />Refresh
          </Button>
        </div>
        {busy ? <p role="status" className="p-5 text-slate-400">Updating scopes…</p> : page && (
          <>
            {page.items.length ? (
              <ScopeHistory items={page.items}
                onRevoke={(id) => void refresh(page.offset, { revoke: id })} />
            ) : <p className="p-5 text-slate-400">No scope records on this page.</p>}
            {(page.offset > 0 || page.total > PAGE_SIZE) && (
              <div className="flex items-center justify-between gap-2 border-t border-slate-800 px-5 py-3">
                <Button disabled={!page.offset} onClick={() => void refresh(page.offset - PAGE_SIZE)}>Previous</Button>
                <span>Page {page.offset / PAGE_SIZE + 1}</span>
                <Button disabled={page.offset + PAGE_SIZE >= page.total}
                  onClick={() => void refresh(page.offset + PAGE_SIZE)}>Next</Button>
              </div>
            )}
          </>
        )}
      </Panel>
    </div>
  );
}

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { AlertTriangle, Archive, Flag, FolderOpen, Plus, RotateCcw, RotateCw, Search, Tag } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type { Challenge } from "../../types/api";
import { Badge, Button, EmptyState, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import {
  CHALLENGE_CATEGORIES,
  CHALLENGE_DIFFICULTIES,
  CHALLENGES_PAGE_SIZE,
  computeChallengePageSummary,
  createDefaultChallengeFilters,
  createEmptyChallengeDraft,
  hasActiveChallengeFilters,
  mapChallengeApiError,
  parseNormalizedTags,
  toChallengeListApiParams,
  validateChallengeFormDraft,
  type ChallengeFieldErrors,
  type ChallengeFilterState,
  type ChallengeFormDraft,
} from "./challengeManagementState";

const STATUS_TONE: Record<string, "neutral" | "cyan" | "warn" | "success" | "danger"> = {
  new: "cyan",
  investigating: "warn",
  stuck: "danger",
  solved: "success",
  archived: "neutral",
};

export function ChallengesListView({
  onSelectChallenge,
}: {
  onSelectChallenge: (challengeId: string) => void;
}) {
  const [items, setItems] = useState<Challenge[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [knownTags, setKnownTags] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [filters, setFilters] = useState<ChallengeFilterState>(() =>
    createDefaultChallengeFilters(),
  );
  const [pageIndex, setPageIndex] = useState(0);
  const listReqSeqRef = useRef(0);

  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<ChallengeFormDraft>(() => createEmptyChallengeDraft());
  const [createFieldErrors, setCreateFieldErrors] = useState<ChallengeFieldErrors>({});
  const [createError, setCreateError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const creatingGuardRef = useRef(false);

  const updateFilters = useCallback(
    (updater: (prev: ChallengeFilterState) => ChallengeFilterState) => {
      setPageIndex(0);
      setFilters(updater);
    },
    [],
  );

  const load = useCallback(async () => {
    const reqId = ++listReqSeqRef.current;
    setLoading(true);
    try {
      const res = await api.listChallenges(
        toChallengeListApiParams(filters, pageIndex, CHALLENGES_PAGE_SIZE),
      );
      if (reqId !== listReqSeqRef.current) {
        return;
      }
      setItems(res.items);
      setTotalCount(res.meta.total);
      setKnownTags((prev) => {
        const merged = new Set(prev);
        for (const ch of res.items) {
          for (const tg of ch.tags) {
            merged.add(tg);
          }
        }
        return Array.from(merged).sort();
      });
      setError(null);
    } catch (err) {
      if (reqId !== listReqSeqRef.current) {
        return;
      }
      setError(err instanceof ApiClientError ? err.message : "Failed to load challenges");
    } finally {
      if (reqId === listReqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [filters, pageIndex]);

  useEffect(() => {
    void load();
  }, [load]);

  function updateCreateField<K extends keyof ChallengeFormDraft>(
    key: K,
    value: ChallengeFormDraft[K],
  ) {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setCreateError(null);
    setCreateFieldErrors((prev) => {
      if (Object.keys(prev).length === 0) return prev;
      const next = { ...prev };
      if (key === "eventName") delete next.event_name;
      else if (key === "flagFormatRegex") delete next.flag_format_regex;
      else if (key === "remoteInfo") delete next.remote_info;
      else if (key === "tagsInput") delete next.tags;
      else delete next[key as keyof ChallengeFieldErrors];
      return next;
    });
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (creatingGuardRef.current) {
      return;
    }
    const validated = validateChallengeFormDraft(draft);
    if (!validated.ok) {
      setCreateFieldErrors(validated.errors);
      setCreateError("Please resolve the highlighted form errors before creating the challenge.");
      return;
    }

    creatingGuardRef.current = true;
    setCreating(true);
    setCreateError(null);
    setCreateFieldErrors({});
    try {
      const created = await api.createChallenge(validated.payload);
      setCreateOpen(false);
      setDraft(createEmptyChallengeDraft());
      onSelectChallenge(created.id);
    } catch (err) {
      const mapped = mapChallengeApiError(err, "Failed to create challenge");
      setCreateError(mapped.bannerMessage);
      setCreateFieldErrors(mapped.fieldErrors);
    } finally {
      creatingGuardRef.current = false;
      setCreating(false);
    }
  }

  const parsedCreateTags = parseNormalizedTags(draft.tagsInput).tags;
  const pageSummary = computeChallengePageSummary(
    totalCount,
    items.length,
    pageIndex,
    CHALLENGES_PAGE_SIZE,
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Challenges</h1>
          <p className="text-xs text-slate-400">
            Active investigation workspaces, uploaded artifacts, encrypted flags, and timelines.
          </p>
        </div>
        <Button variant="primary" onClick={() => setCreateOpen((v) => !v)}>
          <Plus className="h-4 w-4" />
          New Challenge
        </Button>
      </div>

      {createOpen ? (
        <Panel className="p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Create CTF Challenge</h2>
          {createError ? (
            <div
              role="alert"
              className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
            >
              {createError}
            </div>
          ) : null}
          <form onSubmit={handleCreate} noValidate className="space-y-3">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <div className="md:col-span-2">
                <label
                  htmlFor="create-ch-title"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Title <span className="text-rose-400">*</span>
                </label>
                <Input
                  id="create-ch-title"
                  placeholder="e.g. Broken RSA Broadcast"
                  value={draft.title}
                  disabled={creating}
                  onChange={(e) => updateCreateField("title", e.target.value)}
                  required
                />
                {createFieldErrors.title ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.title}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="create-ch-category"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Category
                </label>
                <select
                  id="create-ch-category"
                  aria-label="Category"
                  value={draft.category}
                  disabled={creating}
                  onChange={(e) => updateCreateField("category", e.target.value)}
                  className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100"
                >
                  {CHALLENGE_CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
                {createFieldErrors.category ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.category}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="create-ch-difficulty"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Difficulty
                </label>
                <select
                  id="create-ch-difficulty"
                  aria-label="Difficulty"
                  value={draft.difficulty}
                  disabled={creating}
                  onChange={(e) => updateCreateField("difficulty", e.target.value)}
                  className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100"
                >
                  {CHALLENGE_DIFFICULTIES.map((d) => (
                    <option key={d} value={d}>
                      {d}
                    </option>
                  ))}
                </select>
                {createFieldErrors.difficulty ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.difficulty}</p>
                ) : null}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div>
                <label
                  htmlFor="create-ch-event"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Event Name
                </label>
                <Input
                  id="create-ch-event"
                  placeholder="e.g. CyberCTF 2026"
                  value={draft.eventName}
                  disabled={creating}
                  onChange={(e) => updateCreateField("eventName", e.target.value)}
                />
                {createFieldErrors.event_name ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.event_name}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="create-ch-points"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Points
                </label>
                <Input
                  id="create-ch-points"
                  placeholder="Optional (0 - 100000)"
                  inputMode="numeric"
                  value={draft.points}
                  disabled={creating}
                  onChange={(e) => updateCreateField("points", e.target.value)}
                />
                {createFieldErrors.points ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.points}</p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="create-ch-tags"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Tags (comma-separated)
                </label>
                <Input
                  id="create-ch-tags"
                  placeholder="e.g. rsa, broadcast, padding"
                  value={draft.tagsInput}
                  disabled={creating}
                  onChange={(e) => updateCreateField("tagsInput", e.target.value)}
                />
                {createFieldErrors.tags ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.tags}</p>
                ) : parsedCreateTags.length > 0 ? (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {parsedCreateTags.map((t) => (
                      <Badge key={t} tone="cyan">
                        #{t}
                      </Badge>
                    ))}
                  </div>
                ) : null}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label
                  htmlFor="create-ch-flag-regex"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Custom Flag Format Regex
                </label>
                <Input
                  id="create-ch-flag-regex"
                  placeholder="Optional, e.g. HTB\{[A-Za-z0-9_]+\}"
                  value={draft.flagFormatRegex}
                  disabled={creating}
                  onChange={(e) => updateCreateField("flagFormatRegex", e.target.value)}
                  className="font-mono text-xs"
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Regex pattern matching this challenge&apos;s actual flag format (leave blank for
                  standard CTF&#123;...&#125;/FLAG&#123;...&#125; patterns). Validated server-side.
                </p>
                {createFieldErrors.flag_format_regex ? (
                  <p className="mt-1 text-[11px] text-rose-300">
                    {createFieldErrors.flag_format_regex}
                  </p>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="create-ch-remote"
                  className="mb-1 block text-xs font-medium text-slate-300"
                >
                  Remote Target / Connection Info
                </label>
                <Input
                  id="create-ch-remote"
                  placeholder="Inert reference only, e.g. nc challenge.local 1337"
                  value={draft.remoteInfo}
                  disabled={creating}
                  onChange={(e) => updateCreateField("remoteInfo", e.target.value)}
                  className="font-mono text-xs"
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Stored as inert reference text; CTFForge never auto-connects to remote targets.
                </p>
                {createFieldErrors.remote_info ? (
                  <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.remote_info}</p>
                ) : null}
              </div>
            </div>

            <div>
              <label
                htmlFor="create-ch-description"
                className="mb-1 block text-xs font-medium text-slate-300"
              >
                Description
              </label>
              <textarea
                id="create-ch-description"
                rows={3}
                placeholder="Challenge prompt, clues, and notes..."
                value={draft.description}
                disabled={creating}
                onChange={(e) => updateCreateField("description", e.target.value)}
                className="w-full rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-400/70 focus:outline-none"
              />
              {createFieldErrors.description ? (
                <p className="mt-1 text-[11px] text-rose-300">{createFieldErrors.description}</p>
              ) : null}
            </div>

            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                disabled={creating}
                onClick={() => {
                  setCreateOpen(false);
                  setCreateError(null);
                  setCreateFieldErrors({});
                }}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={creating}>
                {creating ? "Creating..." : "Create Challenge"}
              </Button>
            </div>
          </form>
        </Panel>
      ) : null}

      <Panel className="space-y-2.5 p-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative min-w-52 flex-1">
            <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
            <Input
              aria-label="Search challenges"
              value={filters.search}
              onChange={(e) => updateFilters((prev) => ({ ...prev, search: e.target.value }))}
              placeholder="Filter by title, event, or description..."
              className="pl-9"
            />
          </div>

          <select
            aria-label="Filter category"
            value={filters.category}
            onChange={(e) => updateFilters((prev) => ({ ...prev, category: e.target.value }))}
            className="rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All categories</option>
            {CHALLENGE_CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter difficulty"
            value={filters.difficulty}
            onChange={(e) => updateFilters((prev) => ({ ...prev, difficulty: e.target.value }))}
            className="rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All difficulties</option>
            {CHALLENGE_DIFFICULTIES.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>

          <div className="relative w-44">
            <Tag className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <Input
              aria-label="Filter tag"
              list="challenges-known-tags"
              value={filters.tag}
              onChange={(e) => updateFilters((prev) => ({ ...prev, tag: e.target.value }))}
              placeholder="Filter by tag..."
              className="py-1.5 pl-8 text-xs"
            />
            <datalist id="challenges-known-tags">
              {knownTags.map((tg) => (
                <option key={tg} value={tg} />
              ))}
            </datalist>
          </div>

          <select
            aria-label="Filter status"
            value={filters.status}
            onChange={(e) => updateFilters((prev) => ({ ...prev, status: e.target.value }))}
            className="rounded-md border border-slate-700/80 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
          >
            <option value="">Active statuses</option>
            <option value="new">new</option>
            <option value="investigating">investigating</option>
            <option value="stuck">stuck</option>
            <option value="solved">solved</option>
            <option value="archived">archived</option>
          </select>

          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={filters.includeArchived}
              onChange={(e) =>
                updateFilters((prev) => ({ ...prev, includeArchived: e.target.checked }))
              }
              className="accent-cyan-400"
            />
            <Archive className="h-3.5 w-3.5" />
            Archived
          </label>

          {hasActiveChallengeFilters(filters) ? (
            <Button
              type="button"
              variant="ghost"
              onClick={() => updateFilters(() => createDefaultChallengeFilters())}
              className="px-2.5 py-1.5 text-xs"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Filters
            </Button>
          ) : null}
        </div>

        {!loading ? (
          <div className="flex items-center justify-between text-[11px] text-slate-500">
            <span>
              Showing {pageSummary.startIndex}–{pageSummary.endIndex} of {totalCount} challenge
              {totalCount === 1 ? "" : "s"}
            </span>
            {hasActiveChallengeFilters(filters) ? (
              <span className="font-mono text-cyan-400/80">Server-side filters active</span>
            ) : null}
          </div>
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
            onClick={() => void load()}
            className="px-3 py-1 text-xs"
          >
            <RotateCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      ) : null}

      {loading ? (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <Skeleton className="h-28 w-full" />
          <Skeleton className="h-28 w-full" />
        </div>
      ) : items.length === 0 && error ? null : items.length === 0 ? (
        <EmptyState
          icon={<Flag className="h-5 w-5" />}
          title="No challenges match your filters"
          description="Create your first challenge workspace to upload artifacts, analyze files, run tools, and track findings."
          action={
            <Button variant="primary" onClick={() => setCreateOpen(true)}>
              <Plus className="h-4 w-4" />
              Create Challenge
            </Button>
          }
        />
      ) : (
        <>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {items.map((ch) => (
            <button
              key={ch.id}
              type="button"
              onClick={() => onSelectChallenge(ch.id)}
              className="flex flex-col justify-between rounded-lg border p-4 text-left transition-colors hover:border-[var(--accent-secondary)] hover:bg-[var(--surface-hover)]"
              style={{
                borderColor: "var(--border-subtle)",
                background: "var(--surface-subtle)",
              }}
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold" style={{ color: "var(--ink-primary)" }}>{ch.title}</span>
                  <Badge tone={STATUS_TONE[ch.status] ?? "neutral"}>{ch.status}</Badge>
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
                  <Badge tone="cyan">{ch.category}</Badge>
                  <Badge tone="neutral">{ch.difficulty}</Badge>
                  {ch.points !== null ? <Badge tone="neutral">{ch.points} pts</Badge> : null}
                  {ch.event_name ? (
                    <span className="font-mono" style={{ color: "var(--ink-muted)" }}>{ch.event_name}</span>
                  ) : null}
                </div>
                {ch.tags.length > 0 ? (
                  <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[11px]">
                    {ch.tags.map((tg) => (
                      <Badge key={tg} tone="violet">
                        #{tg}
                      </Badge>
                    ))}
                  </div>
                ) : null}
                {ch.description ? (
                  <p className="mt-2 line-clamp-2 text-xs" style={{ color: "var(--ink-secondary)" }}>{ch.description}</p>
                ) : null}
              </div>
              <div
                className="mt-3 flex items-center justify-between border-t pt-2.5 font-mono text-[11px]"
                style={{ borderColor: "var(--border-subtle)", color: "var(--ink-muted)" }}
              >
                <span className="flex items-center gap-1">
                  <FolderOpen className="h-3.5 w-3.5" style={{ color: "var(--accent-secondary)" }} />
                  {ch.file_count} files
                </span>
                <span>
                  {ch.confirmed_flag_count > 0
                    ? `${ch.confirmed_flag_count} confirmed flag`
                    : `${ch.flag_count} flags`}
                </span>
              </div>
            </button>
          ))}
          </div>
          {pageSummary.totalPages > 1 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#0D131C] px-4 py-2.5 text-xs text-slate-400">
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
          ) : null}
        </>
      )}
    </div>
  );
}

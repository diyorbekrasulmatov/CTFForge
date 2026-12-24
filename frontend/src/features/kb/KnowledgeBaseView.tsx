import { useCallback, useEffect, useState, type FormEvent } from "react";
import { BookOpen, Plus, Search, Terminal, Trash2 } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type {
  KBSearchResponse,
  KBStatsResponse,
  KBWriteupItem,
  SavedCommand,
  Technique,
  User,
} from "../../types/api";
import { Badge, Button, EmptyState, Input, Panel, Skeleton } from "../../components/ui/Primitives";
import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";
import { buildDefaultPresetParams, parseCsvTokens } from "./kbState";

type KBTab = "search" | "techniques" | "commands" | "writeups";
const CATEGORIES = ["crypto", "forensics", "web", "pwn", "rev", "osint", "network", "stego", "misc"] as const;
const OFFLINE_TOOLS = ["file", "strings", "exiftool", "binwalk", "tshark"] as const;

export function KnowledgeBaseView({
  user,
  onOpenChallenge,
}: {
  user: User;
  onOpenChallenge: (challengeId: string) => void;
}) {
  const [tab, setTab] = useState<KBTab>("search");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [stats, setStats] = useState<KBStatsResponse | null>(null);
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [commands, setCommands] = useState<SavedCommand[]>([]);
  const [writeups, setWriteups] = useState<KBWriteupItem[]>([]);

  const [query, setQuery] = useState("");
  const [scope, setScope] = useState("all");
  const [searching, setSearching] = useState(false);
  const [searchResult, setSearchResult] = useState<KBSearchResponse | null>(null);

  // Create technique form
  const [techName, setTechName] = useState("");
  const [techCategory, setTechCategory] = useState<string>("crypto");
  const [techDesc, setTechDesc] = useState("");
  const [techIndicators, setTechIndicators] = useState("");
  const [techRefs, setTechRefs] = useState("");

  // Create saved command form
  const [cmdTool, setCmdTool] = useState<string>("strings");
  const [cmdName, setCmdName] = useState("");
  const [cmdDesc, setCmdDesc] = useState("");
  const [cmdParamsJson, setCmdParamsJson] = useState(
    JSON.stringify(buildDefaultPresetParams("strings"), null, 2),
  );
  const [cmdTags, setCmdTags] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [st, tc, cm, wu] = await Promise.all([
        api.kbStats(),
        api.listTechniques(),
        api.listSavedCommands(),
        api.listKbWriteups(),
      ]);
      setStats(st);
      setTechniques(tc.items);
      setCommands(cm.items);
      setWriteups(wu.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load knowledge base");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function runSearch(e?: FormEvent) {
    e?.preventDefault();
    if (!query.trim()) {
      setSearchResult(null);
      return;
    }
    setSearching(true);
    setError(null);
    try {
      const res = await api.kbSearch(query.trim(), scope, 30);
      setSearchResult(res);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Search failed");
    } finally {
      setSearching(false);
    }
  }

  async function handleCreateTechnique(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await api.createTechnique({
        name: techName.trim(),
        category: techCategory,
        description: techDesc.trim(),
        indicators: parseCsvTokens(techIndicators, 25),
        references: parseCsvTokens(techRefs, 20),
      });
      setTechName("");
      setTechDesc("");
      setTechIndicators("");
      setTechRefs("");
      setNotice("Technique saved to Knowledge Base.");
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create technique");
    }
  }

  async function handleDeleteTechnique(id: string) {
    setError(null);
    setNotice(null);
    try {
      await api.deleteTechnique(id);
      setNotice("Technique removed.");
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete technique");
    }
  }

  async function handleCreateCommand(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);
    let parsed: Record<string, unknown>;
    try {
      const val: unknown = JSON.parse(cmdParamsJson || "{}");
      if (!val || typeof val !== "object" || Array.isArray(val)) {
        throw new Error("Parameters must be a JSON object");
      }
      parsed = val as Record<string, unknown>;
    } catch {
      setError("Tool parameters must be a valid JSON object matching the allowlisted tool schema.");
      return;
    }
    try {
      await api.createSavedCommand({
        tool_id: cmdTool,
        name: cmdName.trim(),
        description: cmdDesc.trim(),
        params: parsed,
        tags: parseCsvTokens(cmdTags, 15),
      });
      setCmdName("");
      setCmdDesc("");
      setCmdTags("");
      setNotice("Typed offline tool preset saved.");
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to save tool preset");
    }
  }

  async function handleDeleteCommand(id: string) {
    setError(null);
    setNotice(null);
    try {
      await api.deleteSavedCommand(id);
      setNotice("Saved preset deleted.");
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to delete preset");
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col items-start gap-4">
        <div>
          <h1 className="mb-1 text-2xl font-semibold tracking-tight text-slate-100">Knowledge Base</h1>
          <p className="text-xs text-slate-400">
            Full-text search across redacted challenges, writeups, findings, notes, techniques, and
            allowlisted offline tool presets.
          </p>
        </div>
        <div className="flex max-w-full gap-1 overflow-x-auto rounded-lg border border-slate-800 bg-[#0D131C] p-1" role="tablist" aria-label="Knowledge Base sections">
          {(
            [
              ["search", "Search & Stats"],
              ["techniques", `Techniques (${techniques.length})`],
              ["commands", `Tool Presets (${commands.length})`],
              ["writeups", `KB Writeups (${writeups.length})`],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => setTab(id)}
              className={`shrink-0 rounded-md px-3 py-2 text-xs font-medium transition-colors ${
                tab === id
                  ? "border border-cyan-400/30 bg-cyan-500/10 text-cyan-200"
                  : "border border-transparent text-slate-300 hover:bg-[#121A26]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {error ? (
        <div role="alert" className="rounded-md border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div role="status" className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {notice}
        </div>
      ) : null}

      {loading ? (
        <Panel className="space-y-3 p-5">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-20 w-full" />
        </Panel>
      ) : tab === "search" ? (
        <div className="space-y-5">
          <Panel className="p-5">
            <form onSubmit={runSearch} className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-0 basis-full sm:min-w-48 sm:flex-1">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                <Input
                  aria-label="Knowledge Base full-text search"
                  placeholder="Search techniques, writeups, findings, notes, challenges..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="pl-9"
                />
              </div>
              <select
                aria-label="Search scope"
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
              >
                <option value="all">All scopes</option>
                <option value="challenges">Challenges</option>
                <option value="writeups">Writeups</option>
                <option value="findings">Findings</option>
                <option value="notes">Notes</option>
                <option value="techniques">Techniques</option>
                <option value="commands">Tool presets</option>
              </select>
              <Button type="submit" variant="primary" disabled={searching}>
                {searching ? "Searching..." : "Search KB"}
              </Button>
            </form>

            {searchResult ? (
              <div className="mt-4 space-y-2">
                <div className="flex items-center justify-between text-xs text-slate-400">
                  <span>
                    {searchResult.total} hit{searchResult.total === 1 ? "" : "s"} for "{toSafePlainTextDisplay(searchResult.query)}"
                  </span>
                  <Badge tone="neutral">{searchResult.engine}</Badge>
                </div>
                {searchResult.items.length === 0 ? (
                  <p className="py-4 text-xs text-slate-500">
                    No matching redacted records found in your authorized scope.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-800/80 rounded-md border border-slate-800 bg-[#06090E]">
                    {searchResult.items.map((hit) => (
                      <div
                        key={`${hit.entity_type}:${hit.entity_id}`}
                        className="flex items-start justify-between gap-3 px-4 py-3 text-xs"
                      >
                        <div className="min-w-0 space-y-1 break-words">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge tone="cyan">{hit.entity_type}</Badge>
                            {hit.category ? <Badge tone="neutral">{hit.category}</Badge> : null}
                            <span className="font-semibold text-slate-100">
                              {toSafePlainTextDisplay(hit.title)}
                            </span>
                          </div>
                          {hit.snippet ? (
                            <p className="text-slate-400">{toSafePlainTextDisplay(hit.snippet)}</p>
                          ) : null}
                        </div>
                        {hit.challenge_id ? (
                          <Button
                            variant="ghost"
                            className="shrink-0 px-2 py-1 text-xs"
                            onClick={() => onOpenChallenge(hit.challenge_id!)}
                          >
                            Open
                          </Button>
                        ) : null}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : null}
          </Panel>

          {stats ? (
            <div className="grid grid-cols-2 gap-2 sm:gap-3 lg:grid-cols-4">
              <Panel className="min-w-0 p-3 sm:p-4">
                <div className="text-xs text-slate-400">Solved Challenges</div>
                <div className="mt-1 font-mono text-2xl font-semibold text-cyan-300">
                  {stats.solved_challenges}/{stats.total_challenges}
                </div>
                <div className="mt-1 text-[11px] text-slate-500">{stats.total_points_solved} pts</div>
              </Panel>
              <Panel className="min-w-0 p-3 sm:p-4">
                <div className="text-xs text-slate-400">Published KB Writeups</div>
                <div className="mt-1 font-mono text-2xl font-semibold text-slate-100">
                  {stats.published_writeups}
                </div>
              </Panel>
              <Panel className="min-w-0 p-3 sm:p-4">
                <div className="text-xs text-slate-400">Techniques Catalog</div>
                <div className="mt-1 font-mono text-2xl font-semibold text-slate-100">
                  {stats.techniques_count}
                </div>
              </Panel>
              <Panel className="min-w-0 p-3 sm:p-4">
                <div className="text-xs text-slate-400">Presets & Safe Scripts</div>
                <div className="mt-1 font-mono text-2xl font-semibold text-slate-100">
                  {stats.saved_commands_count} / {stats.scripts_count}
                </div>
              </Panel>
            </div>
          ) : null}

          {stats && Object.keys(stats.by_category).length > 0 ? (
            <Panel className="p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">Solve Breakdown by Category</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4">
                {Object.entries(stats.by_category).map(([cat, counts]) => (
                  <div key={cat} className="rounded-md border border-slate-800 bg-[#06090E] p-3 text-xs">
                    <div className="font-mono uppercase text-cyan-300">{cat}</div>
                    <div className="mt-1 text-slate-200">
                      {counts.solved} solved / {counts.total} total
                    </div>
                    <progress
                      aria-hidden="true"
                      value={counts.solved}
                      max={Math.max(1, counts.total)}
                      className="mt-2 h-1 w-full rounded bg-slate-800 accent-cyan-400 [&::-webkit-progress-bar]:rounded [&::-webkit-progress-bar]:bg-slate-800 [&::-webkit-progress-value]:rounded [&::-webkit-progress-value]:bg-cyan-400"
                    />
                  </div>
                ))}
              </div>
            </Panel>
          ) : null}
        </div>
      ) : tab === "techniques" ? (
        <div className="space-y-5">
          <Panel className="p-5">
            <h2 className="mb-3 text-sm font-semibold text-slate-200">Add CTF Technique</h2>
            <form onSubmit={handleCreateTechnique} className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <Input
                placeholder="Technique name (e.g., Wiener RSA Attack)"
                value={techName}
                onChange={(e) => setTechName(e.target.value)}
                required
              />
              <select
                aria-label="Technique category"
                value={techCategory}
                onChange={(e) => setTechCategory(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
              <Input
                placeholder="Indicators (comma-separated, e.g., huge e, small d)"
                value={techIndicators}
                onChange={(e) => setTechIndicators(e.target.value)}
              />
              <Input
                placeholder="References (comma-separated notes or URLs)"
                value={techRefs}
                onChange={(e) => setTechRefs(e.target.value)}
              />
              <textarea
                rows={2}
                placeholder="Description and workflow steps..."
                value={techDesc}
                onChange={(e) => setTechDesc(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] p-2.5 text-xs text-slate-100 md:col-span-2"
              />
              <div>
                <Button type="submit" variant="primary">
                  <Plus className="h-3.5 w-3.5" />
                  Save Technique
                </Button>
              </div>
            </form>
          </Panel>

          {techniques.length === 0 ? (
            <EmptyState
              icon={<BookOpen className="h-5 w-5" />}
              title="No techniques recorded yet"
              description="Document recurring CTF patterns and link them inside challenge Investigation Graphs."
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {techniques.map((t) => (
                <Panel key={t.id} className="space-y-2 p-4 text-xs">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="font-semibold text-slate-100">{toSafePlainTextDisplay(t.name)}</span>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        <Badge tone="cyan">{t.category}</Badge>
                        <Badge tone="neutral">{t.linked_challenges_count} linked</Badge>
                      </div>
                    </div>
                    {user.role === "admin" || t.created_by === user.id ? (
                      <Button
                        variant="ghost"
                        className="px-2 py-1 text-rose-300"
                        aria-label={`Delete technique ${t.name}`}
                        onClick={() => void handleDeleteTechnique(t.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    ) : null}
                  </div>
                  {t.description ? (
                    <p className="text-slate-300">{toSafePlainTextDisplay(t.description)}</p>
                  ) : null}
                  {t.indicators.length > 0 ? (
                    <div className="flex flex-wrap gap-1">
                      {t.indicators.map((ind) => (
                        <span
                          key={ind}
                          className="rounded border border-slate-800 bg-[#06090E] px-2 py-0.5 font-mono text-[10px] text-slate-400"
                        >
                          {toSafePlainTextDisplay(ind)}
                        </span>
                      ))}
                    </div>
                  ) : null}
                  {t.references.length > 0 ? (
                    <div className="space-y-0.5 pt-1 text-[11px] text-slate-400">
                      <span className="font-semibold text-slate-300">References:</span>
                      <ul className="list-disc pl-4">
                        {t.references.map((ref) => (
                          <li key={ref} className="break-all font-mono text-[10px]">
                            {toSafePlainTextDisplay(ref)}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </Panel>
              ))}
            </div>
          )}
        </div>
      ) : tab === "commands" ? (
        <div className="space-y-5">
          <Panel className="p-5">
            <h2 className="mb-1 text-sm font-semibold text-slate-200">Save Typed Offline Tool Preset</h2>
            <p className="mb-3 text-xs text-slate-400">
              Presets are validated strictly against allowlisted offline tool schemas — never arbitrary shell strings.
            </p>
            <form onSubmit={handleCreateCommand} className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <Input
                placeholder="Preset name (e.g., UTF-16LE Long Strings)"
                value={cmdName}
                onChange={(e) => setCmdName(e.target.value)}
                required
              />
              <select
                aria-label="Allowlisted offline tool"
                value={cmdTool}
                onChange={(e) => {
                  setCmdTool(e.target.value);
                  setCmdParamsJson(JSON.stringify(buildDefaultPresetParams(e.target.value), null, 2));
                }}
                className="rounded-md border border-slate-700 bg-[#06090E] px-3 py-2 text-xs text-slate-200"
              >
                {OFFLINE_TOOLS.map((tool) => (
                  <option key={tool} value={tool}>
                    {tool}
                  </option>
                ))}
              </select>
              <Input
                placeholder="Description"
                value={cmdDesc}
                onChange={(e) => setCmdDesc(e.target.value)}
              />
              <Input
                placeholder="Tags (comma-separated)"
                value={cmdTags}
                onChange={(e) => setCmdTags(e.target.value)}
              />
              <textarea
                rows={4}
                aria-label="Typed JSON parameters"
                value={cmdParamsJson}
                onChange={(e) => setCmdParamsJson(e.target.value)}
                className="rounded-md border border-slate-700 bg-[#06090E] p-2.5 font-mono text-xs text-slate-100 md:col-span-2"
              />
              <div>
                <Button type="submit" variant="primary">
                  <Terminal className="h-3.5 w-3.5" />
                  Save Tool Preset
                </Button>
              </div>
            </form>
          </Panel>

          {commands.length === 0 ? (
            <EmptyState
              icon={<Terminal className="h-5 w-5" />}
              title="No saved tool presets yet"
              description="Save validated offline parameter presets for file, strings, exiftool, binwalk, or tshark."
            />
          ) : (
            <div className="space-y-2.5">
              {commands.map((c) => (
                <Panel key={c.id} className="space-y-1.5 p-4 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="cyan">{c.tool_id}</Badge>
                      <span className="font-semibold text-slate-100">{toSafePlainTextDisplay(c.name)}</span>
                    </div>
                    {user.role === "admin" || c.created_by === user.id ? (
                      <Button
                        variant="ghost"
                        className="px-2 py-1 text-rose-300"
                        aria-label={`Delete preset ${c.name}`}
                        onClick={() => void handleDeleteCommand(c.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    ) : null}
                  </div>
                  {c.description ? <p className="text-slate-400">{toSafePlainTextDisplay(c.description)}</p> : null}
                  <pre className="overflow-x-auto rounded border border-slate-800 bg-[#06090E] px-3 py-1.5 font-mono text-[11px] text-cyan-200">
                    {toSafePlainTextDisplay(c.equivalent_cli)}
                  </pre>
                </Panel>
              ))}
            </div>
          )}
        </div>
      ) : writeups.length === 0 ? (
        <EmptyState
          icon={<BookOpen className="h-5 w-5" />}
          title="No published KB writeups yet"
          description="Publish a challenge writeup to the Knowledge Base to browse redacted lessons learned here."
        />
      ) : (
        <div className="space-y-3">
          {writeups.map((wu) => (
            <Panel key={wu.writeup_id} className="space-y-2 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="cyan">{wu.category}</Badge>
                  <Badge tone="neutral">{wu.difficulty}</Badge>
                  <span className="font-semibold text-slate-100">{toSafePlainTextDisplay(wu.title)}</span>
                  <span className="text-slate-500">v{wu.version}</span>
                </div>
                <Button variant="secondary" className="px-2.5 py-1 text-xs" onClick={() => onOpenChallenge(wu.challenge_id)}>
                  Open Challenge
                </Button>
              </div>
              {wu.excerpt ? <p className="text-slate-300">{toSafePlainTextDisplay(wu.excerpt)}</p> : null}
              {wu.lessons_learned ? (
                <div className="rounded border border-slate-800 bg-[#06090E] p-2.5 text-slate-400">
                  <span className="font-semibold text-slate-300">Lessons learned: </span>
                  {toSafePlainTextDisplay(wu.lessons_learned)}
                </div>
              ) : null}
            </Panel>
          ))}
        </div>
      )}
    </div>
  );
}

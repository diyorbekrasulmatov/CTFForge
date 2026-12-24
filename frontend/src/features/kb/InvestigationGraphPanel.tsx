import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { Filter, Link2, RotateCw, Unlink, Upload } from "lucide-react";
import { ApiClientError, api } from "../../api/client";
import type {
  GraphNode,
  InvestigationGraphResponse,
  InvestigationImportResponse,
  Technique,
} from "../../types/api";
import { Badge, Button, Panel, Skeleton } from "../../components/ui/Primitives";
import { toSafePlainTextDisplay } from "../../utils/safeTextRendering";
import {
  GRAPH_NODE_KINDS,
  computeGraphLineage,
  computeInvestigationGraphLayout,
  filterGraphEdges,
} from "./kbState";

const KIND_STYLES: Record<GraphNode["kind"], { stroke: string; fill: string; text: string }> = {
  challenge: { stroke: "#22D3EE", fill: "#0C2230", text: "#CFFAFE" },
  file: { stroke: "#38BDF8", fill: "#0C1D2E", text: "#E0F2FE" },
  analysis: { stroke: "#818CF8", fill: "#171B36", text: "#E0E7FF" },
  job: { stroke: "#60A5FA", fill: "#102038", text: "#DBEAFE" },
  script: { stroke: "#A78BFA", fill: "#1D1633", text: "#EDE9FE" },
  finding: { stroke: "#F59E0B", fill: "#2B1E08", text: "#FEF3C7" },
  note: { stroke: "#94A3B8", fill: "#141C27", text: "#E2E8F0" },
  flag: { stroke: "#34D399", fill: "#09261C", text: "#D1FAE5" },
  technique: { stroke: "#F472B6", fill: "#2B1124", text: "#FCE7F3" },
  writeup: { stroke: "#2DD4BF", fill: "#0B2424", text: "#CCFBF1" },
};

export function InvestigationGraphPanel({
  challengeId,
  archived,
}: {
  challengeId: string;
  archived: boolean;
}) {
  const graphId = useId();
  const [graph, setGraph] = useState<InvestigationGraphResponse | null>(null);
  const [allTechniques, setAllTechniques] = useState<Technique[]>([]);
  const [linkedTechniques, setLinkedTechniques] = useState<Technique[]>([]);
  const [selectedTechId, setSelectedTechId] = useState("");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [visibleKinds, setVisibleKinds] = useState<Set<GraphNode["kind"]>>(() => new Set(GRAPH_NODE_KINDS));
  const [showImportBundle, setShowImportBundle] = useState(false);
  const [bundleJsonText, setBundleJsonText] = useState("");
  const [bundleImportResult, setBundleImportResult] = useState<InvestigationImportResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [g, allT, linkedT] = await Promise.all([
        api.getInvestigationGraph(challengeId),
        api.listTechniques(),
        api.listChallengeTechniques(challengeId),
      ]);
      setGraph(g);
      setAllTechniques(allT.items);
      setLinkedTechniques(linkedT.items);
      const linkedSet = new Set(linkedT.items.map((t) => t.id));
      const firstUnlinked = allT.items.find((t) => !linkedSet.has(t.id));
      setSelectedTechId(firstUnlinked?.id ?? "");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load investigation graph");
    } finally {
      setLoading(false);
    }
  }, [challengeId]);

  useEffect(() => {
    void load();
  }, [load]);

  const layout = useMemo(
    () => computeInvestigationGraphLayout(graph?.nodes ?? [], visibleKinds),
    [graph?.nodes, visibleKinds],
  );
  const visibleEdges = useMemo(
    () => filterGraphEdges(graph?.edges ?? [], layout.nodeMap),
    [graph?.edges, layout.nodeMap],
  );
  const lineage = useMemo(
    () => computeGraphLineage(selectedNodeId, visibleEdges),
    [selectedNodeId, visibleEdges],
  );
  const selectedNode = selectedNodeId ? layout.nodeMap[selectedNodeId] ?? null : null;

  async function handleLink() {
    if (!selectedTechId || archived) return;
    setBusy(true);
    setError(null);
    try {
      await api.linkChallengeTechnique(challengeId, selectedTechId);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to link technique");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlink(techniqueId: string) {
    if (archived) return;
    setBusy(true);
    setError(null);
    try {
      await api.unlinkChallengeTechnique(challengeId, techniqueId);
      await load();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to unlink technique");
    } finally {
      setBusy(false);
    }
  }

  async function handleBundleImport(dryRun: boolean) {
    if (archived || !bundleJsonText.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.importInvestigationBundle(challengeId, {
        bundle_json: bundleJsonText,
        dry_run: dryRun,
      });
      setBundleImportResult(res);
      if (!dryRun) {
        await load();
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to import investigation bundle");
    } finally {
      setBusy(false);
    }
  }

  function toggleKindFilter(kind: GraphNode["kind"]) {
    setVisibleKinds((prev) => {
      const next = new Set(prev);
      if (next.has(kind)) {
        if (next.size > 1) next.delete(kind);
      } else {
        next.add(kind);
      }
      return next;
    });
  }

  if (loading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const linkedIds = new Set(linkedTechniques.map((t) => t.id));
  const availableTechniques = allTechniques.filter((t) => !linkedIds.has(t.id));

  return (
    <div className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Investigation Graph (DAG)</h3>
          <p className="text-xs text-slate-400">
            Evidence provenance linking files, derived artifacts, analyses, jobs, scripts, findings, masked flags, and techniques.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!archived ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => setShowImportBundle((v) => !v)}
              className="px-2.5 py-1 text-xs"
            >
              <Upload className="h-3.5 w-3.5" />
              {showImportBundle ? "Hide Bundle Import" : "Import Bundle"}
            </Button>
          ) : null}
          <Button variant="secondary" disabled={busy} onClick={() => void load()} className="px-2.5 py-1 text-xs">
            <RotateCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      {showImportBundle && !archived ? (
        <Panel className="space-y-2.5 border-cyan-500/30 p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-cyan-300">
              Import Investigation Bundle (JSON, max 2 MiB, DAG cycle-checked &amp; auto-redacted)
            </span>
          </div>
          <textarea
            aria-label="Investigation bundle JSON"
            rows={4}
            value={bundleJsonText}
            onChange={(e) => {
              setBundleJsonText(e.target.value);
              setBundleImportResult(null);
            }}
            placeholder='{"notes":[{"title":"Triage","content_markdown":"..."}],"findings":[],"flags":[],"techniques":[],"graph":{"nodes":[{"id":"n1"}],"edges":[]}}'
            className="w-full rounded border border-slate-700 bg-[#06090E] p-2 font-mono text-[11px] text-slate-100"
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              disabled={busy || !bundleJsonText.trim()}
              onClick={() => void handleBundleImport(true)}
              className="px-2.5 py-1 text-xs"
            >
              Validate &amp; Preview
            </Button>
            <Button
              variant="primary"
              disabled={busy || !bundleJsonText.trim()}
              onClick={() => void handleBundleImport(false)}
              className="px-2.5 py-1 text-xs"
            >
              Commit Import
            </Button>
          </div>
          {bundleImportResult ? (
            <div role="status" className="rounded border border-slate-800 bg-[#06090E] p-2 text-[11px] text-slate-300">
              <span className="font-semibold text-cyan-300">
                {bundleImportResult.dry_run ? "Dry-Run Preview:" : "Imported:"}
              </span>{" "}
              DAG {bundleImportResult.nodes_validated} nodes / {bundleImportResult.edges_validated} edges ·{" "}
              {bundleImportResult.notes_imported} notes · {bundleImportResult.findings_imported} findings ·{" "}
              {bundleImportResult.flags_vaulted} flags vaulted ({bundleImportResult.flags_deduplicated} dedup) ·{" "}
              {bundleImportResult.techniques_linked} techniques
            </div>
          ) : null}
        </Panel>
      ) : null}

      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <span className="inline-flex items-center gap-1 text-slate-400">
          <Filter className="h-3 w-3" />
          Filter:
        </span>
        {GRAPH_NODE_KINDS.map((kind) => {
          const active = visibleKinds.has(kind);
          const count = graph?.counts?.[kind] ?? 0;
          if (count === 0 && active) return null;
          return (
            <button
              key={kind}
              type="button"
              aria-pressed={active}
              onClick={() => toggleKindFilter(kind)}
              className={`rounded border px-2 py-0.5 font-mono transition ${
                active
                  ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"
                  : "border-slate-800 bg-[#06090E] text-slate-500"
              }`}
            >
              {kind} ({count})
            </button>
          );
        })}
        <button
          type="button"
          onClick={() => setVisibleKinds(new Set(GRAPH_NODE_KINDS))}
          className="ml-1 text-slate-400 underline hover:text-slate-200"
        >
          Show all
        </button>
      </div>

      {error ? (
        <div role="alert" className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </div>
      ) : null}

      {graph?.truncated ? (
        <div role="status" className="rounded-md border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          Graph truncated at safety cap (250 nodes / 500 edges).
        </div>
      ) : null}

      <div className="max-h-[32rem] max-w-full overflow-auto rounded-lg border border-slate-700 bg-[#09111b] bg-[radial-gradient(#253447_1px,transparent_1px)] bg-size-[16px_16px]">
        <svg
          role="group"
          aria-label="Challenge investigation directed acyclic graph"
          width={layout.width}
          height={layout.height}
          className="block max-w-none"
        >
          <defs>
            <marker id={`${graphId}-arrow`} viewBox="0 0 8 8" refX="8" refY="4" markerWidth="5" markerHeight="5" orient="auto">
              <path d="M0 0 L8 4 L0 8 Z" fill="context-stroke" />
            </marker>
            <clipPath id={`${graphId}-label`}>
              <rect x={10} width={161} height={56} />
            </clipPath>
          </defs>
          {visibleEdges.map((edge) => {
            const src = layout.nodeMap[edge.source];
            const dst = layout.nodeMap[edge.target];
            if (!src || !dst) return null;
            const x1 = src.x > dst.x ? src.x : src.x + 180;
            const y1 = src.y + 28;
            const x2 = src.x >= dst.x ? dst.x + 180 : dst.x;
            const y2 = dst.y + 28;
            const midX = src.x === dst.x ? x1 + 28 : (x1 + x2) / 2;
            const edgeHighlighted = !selectedNodeId || lineage.relatedEdgeIds.has(edge.id);
            return (
              <path
                key={edge.id}
                d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                fill="none"
                markerEnd={`url(#${graphId}-arrow)`}
                stroke={selectedNodeId && edgeHighlighted ? "#67E8F9" : "#64748B"}
                strokeWidth={selectedNodeId && edgeHighlighted ? 2 : 1.5}
                opacity={edgeHighlighted ? 1 : 0.35}
              >
                <title>{toSafePlainTextDisplay(edge.relation)}</title>
              </path>
            );
          })}

          {layout.nodes.map((node) => {
            const st = KIND_STYLES[node.kind];
            const isSel = selectedNodeId === node.id;
            const nodeHighlighted = !selectedNodeId || lineage.relatedNodeIds.has(node.id);
            const safeLabel = toSafePlainTextDisplay(node.label).slice(0, 24);
            const safeSub = toSafePlainTextDisplay(node.subtitle).slice(0, 26);
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y})`}
                role="button"
                tabIndex={0}
                aria-label={`${node.kind}: ${toSafePlainTextDisplay(node.label)}`}
                aria-pressed={isSel}
                onClick={() => setSelectedNodeId(node.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setSelectedNodeId(node.id);
                  }
                }}
                style={{ cursor: "pointer", opacity: nodeHighlighted ? 1 : 0.25 }}
              >
                <rect
                  width={180}
                  height={56}
                  rx={8}
                  fill={st.fill}
                  stroke={isSel ? "#FFFFFF" : st.stroke}
                  strokeWidth={isSel ? 2 : 1.2}
                />
                <circle cx={13} cy={14} r={2.5} fill={st.stroke} />
                <text x={21} y={17} fill={st.stroke} fontSize={10} letterSpacing={1} fontFamily="monospace">
                  {node.kind.toUpperCase()}
                </text>
                <text x={10} y={34} clipPath={`url(#${graphId}-label)`} fill={st.text} fontSize={12} fontWeight={600}>
                  {safeLabel}
                </text>
                <text x={10} y={49} clipPath={`url(#${graphId}-label)`} fill="#B7C5D4" fontSize={10} fontFamily="monospace">
                  {safeSub}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selectedNode ? (
        <Panel className="space-y-1 break-words border-l-2 border-l-cyan-400 p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Badge tone="cyan">{selectedNode.kind}</Badge>
              {selectedNode.status ? <Badge tone="neutral">{selectedNode.status}</Badge> : null}
              <span className="font-semibold text-slate-100">{toSafePlainTextDisplay(selectedNode.label)}</span>
            </div>
            <div className="flex items-center gap-2 text-[11px] text-slate-400">
              <span>
                Ancestors: {lineage.ancestorsCount} · Descendants: {lineage.descendantsCount}
              </span>
              <button
                type="button"
                onClick={() => setSelectedNodeId(null)}
                className="text-cyan-300 underline hover:text-cyan-200"
              >
                Clear
              </button>
            </div>
          </div>
          {selectedNode.subtitle ? (
            <div className="font-mono text-[11px] text-slate-400">
              {toSafePlainTextDisplay(selectedNode.subtitle)}
            </div>
          ) : null}
        </Panel>
      ) : null}

      <Panel className="space-y-3 p-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-slate-200">Linked Techniques ({linkedTechniques.length})</span>
          {!archived && availableTechniques.length > 0 ? (
            <div className="flex min-w-0 max-w-full items-center gap-2">
              <select
                aria-label="Technique to link"
                value={selectedTechId}
                onChange={(e) => setSelectedTechId(e.target.value)}
                className="min-w-0 max-w-full rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1 text-xs text-slate-200"
              >
                {availableTechniques.map((t) => (
                  <option key={t.id} value={t.id}>
                    [{t.category}] {t.name}
                  </option>
                ))}
              </select>
              <Button variant="secondary" disabled={busy || !selectedTechId} onClick={() => void handleLink()} className="px-2.5 py-1 text-xs">
                <Link2 className="h-3.5 w-3.5" />
                Link
              </Button>
            </div>
          ) : null}
        </div>
        {linkedTechniques.length === 0 ? (
          <p className="text-slate-500">No techniques linked to this challenge yet.</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {linkedTechniques.map((t) => (
              <span
                key={t.id}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#06090E] px-2.5 py-1 text-slate-200"
              >
                <Badge tone="cyan">{t.category}</Badge>
                <span>{toSafePlainTextDisplay(t.name)}</span>
                {!archived ? (
                  <button
                    type="button"
                    aria-label={`Unlink ${t.name}`}
                    disabled={busy}
                    onClick={() => void handleUnlink(t.id)}
                    className="text-slate-400 hover:text-rose-300"
                  >
                    <Unlink className="h-3 w-3" />
                  </button>
                ) : null}
              </span>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

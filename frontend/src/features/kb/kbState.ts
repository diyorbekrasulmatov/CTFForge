/** Pure state & layout helpers for Knowledge Base, Investigation Graph, and Safe Scripts. */

import type { GraphEdge, GraphNode } from "../../types/api";

export interface PositionedGraphNode extends GraphNode {
  x: number;
  y: number;
  column: number;
}

export interface GraphLayout {
  nodes: PositionedGraphNode[];
  nodeMap: Record<string, PositionedGraphNode>;
  width: number;
  height: number;
}

const KIND_COLUMN: Record<GraphNode["kind"], number> = {
  challenge: 0,
  technique: 0,
  file: 1,
  analysis: 2,
  job: 2,
  script: 2,
  finding: 3,
  note: 3,
  flag: 4,
  writeup: 4,
};

export function computeInvestigationGraphLayout(
  nodes: GraphNode[],
  visibleKinds?: ReadonlySet<GraphNode["kind"]>,
): GraphLayout {
  const filtered = visibleKinds ? nodes.filter((n) => visibleKinds.has(n.kind)) : nodes;
  const buckets = new Map<number, GraphNode[]>();
  for (const node of filtered) {
    const col = KIND_COLUMN[node.kind] ?? 2;
    const list = buckets.get(col) ?? [];
    list.push(node);
    buckets.set(col, list);
  }

  const colWidth = 220;
  const rowHeight = 84;
  const padX = 24;
  const padY = 24;
  const positioned: PositionedGraphNode[] = [];
  const nodeMap: Record<string, PositionedGraphNode> = {};
  let maxRows = 1;
  let maxCol = 0;

  for (const [col, items] of [...buckets.entries()].sort((a, b) => a[0] - b[0])) {
    maxCol = Math.max(maxCol, col);
    maxRows = Math.max(maxRows, items.length);
    items.forEach((item, idx) => {
      const p: PositionedGraphNode = {
        ...item,
        column: col,
        x: padX + col * colWidth,
        y: padY + idx * rowHeight,
      };
      positioned.push(p);
      nodeMap[item.id] = p;
    });
  }

  return {
    nodes: positioned,
    nodeMap,
    width: Math.max(680, padX * 2 + (maxCol + 1) * colWidth),
    height: Math.max(260, padY * 2 + maxRows * rowHeight),
  };
}

export function filterGraphEdges(
  edges: GraphEdge[],
  nodeMap: Record<string, PositionedGraphNode>,
): GraphEdge[] {
  return edges.filter((e) => Boolean(nodeMap[e.source] && nodeMap[e.target]));
}

export function parseCsvTokens(raw: string, maxItems = 20): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const clean = part.trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
      if (out.length >= maxItems) break;
    }
  }
  return out;
}

export const GRAPH_NODE_KINDS: readonly GraphNode["kind"][] = [
  "challenge",
  "file",
  "analysis",
  "job",
  "script",
  "finding",
  "note",
  "flag",
  "technique",
  "writeup",
];

export interface GraphLineageResult {
  relatedNodeIds: ReadonlySet<string>;
  relatedEdgeIds: ReadonlySet<string>;
  ancestorsCount: number;
  descendantsCount: number;
}

export function computeGraphLineage(
  selectedNodeId: string | null,
  edges: readonly GraphEdge[],
): GraphLineageResult {
  if (!selectedNodeId) {
    return {
      relatedNodeIds: new Set<string>(),
      relatedEdgeIds: new Set<string>(),
      ancestorsCount: 0,
      descendantsCount: 0,
    };
  }
  const parents = new Map<string, GraphEdge[]>();
  const children = new Map<string, GraphEdge[]>();
  for (const e of edges) {
    const pList = parents.get(e.target) ?? [];
    pList.push(e);
    parents.set(e.target, pList);
    const cList = children.get(e.source) ?? [];
    cList.push(e);
    children.set(e.source, cList);
  }

  const ancestors = new Set<string>();
  const relatedEdgeIds = new Set<string>();
  const upQueue: string[] = [selectedNodeId];
  while (upQueue.length > 0) {
    const cur = upQueue.shift();
    if (!cur) continue;
    for (const e of parents.get(cur) ?? []) {
      relatedEdgeIds.add(e.id);
      if (!ancestors.has(e.source) && e.source !== selectedNodeId) {
        ancestors.add(e.source);
        upQueue.push(e.source);
      }
    }
  }

  const descendants = new Set<string>();
  const downQueue: string[] = [selectedNodeId];
  while (downQueue.length > 0) {
    const cur = downQueue.shift();
    if (!cur) continue;
    for (const e of children.get(cur) ?? []) {
      relatedEdgeIds.add(e.id);
      if (!descendants.has(e.target) && e.target !== selectedNodeId) {
        descendants.add(e.target);
        downQueue.push(e.target);
      }
    }
  }

  const relatedNodeIds = new Set<string>([selectedNodeId, ...ancestors, ...descendants]);
  return {
    relatedNodeIds,
    relatedEdgeIds,
    ancestorsCount: ancestors.size,
    descendantsCount: descendants.size,
  };
}

export function buildDefaultPresetParams(toolId: string): Record<string, unknown> {
  switch (toolId) {
    case "file":
      return { brief: false, mime: false };
    case "strings":
      return { min_len: 6, encoding: "s", offset_radix: "x" };
    case "exiftool":
      return { json_output: false, numeric: false };
    case "binwalk":
      return { search_all: false, verbose: false };
    case "tshark":
      return { mode: "summary", max_packets: 500 };
    case "readelf":
      return { section: "headers", wide: true };
    case "objdump":
      return { mode: "headers", intel_syntax: true };
    case "pdfid":
      return { all_names: false, extra: false };
    case "sevenz":
      return { technical: true };
    case "steghide_info":
      return {};
    case "upx_info":
      return { test_integrity: false };
    default:
      return {};
  }
}

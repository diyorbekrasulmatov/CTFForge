import {
  GRAPH_NODE_KINDS,
  buildDefaultPresetParams,
  computeGraphLineage,
  computeInvestigationGraphLayout,
  filterGraphEdges,
  parseCsvTokens,
} from "./kbState";
import type { GraphEdge, GraphNode } from "../../types/api";

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

const sampleNodes: GraphNode[] = [
  { id: "challenge:1", kind: "challenge", label: "Demo", subtitle: "crypto", status: "investigating", entity_id: "1" },
  { id: "file:2", kind: "file", label: "sample.bin", subtitle: "10 B", status: "file", entity_id: "2" },
  { id: "job:3", kind: "job", label: "Tool: strings", subtitle: "exit=0", status: "succeeded", entity_id: "3" },
  { id: "finding:4", kind: "finding", label: "Leak", subtitle: "crypto", status: "confirmed", entity_id: "4" },
  { id: "flag:5", kind: "flag", label: "CTF{***...***}", subtitle: "manual", status: "confirmed", entity_id: "5" },
];

const sampleEdges: GraphEdge[] = [
  { id: "e1", source: "challenge:1", target: "file:2", relation: "has_file" },
  { id: "e2", source: "file:2", target: "job:3", relation: "executed_on" },
  { id: "e3", source: "job:3", target: "finding:4", relation: "produced_finding" },
  { id: "e4", source: "finding:4", target: "flag:5", relation: "yielded_flag" },
];

const layout = computeInvestigationGraphLayout(sampleNodes);
assert(layout.nodes.length === 5, "all 5 nodes laid out");
assert((layout.nodeMap["challenge:1"]?.x ?? 0) < (layout.nodeMap["file:2"]?.x ?? 0), "challenge before file");
assert((layout.nodeMap["file:2"]?.x ?? 0) < (layout.nodeMap["job:3"]?.x ?? 0), "file before job");
assert((layout.nodeMap["job:3"]?.x ?? 0) < (layout.nodeMap["finding:4"]?.x ?? 0), "job before finding");
assert((layout.nodeMap["finding:4"]?.x ?? 0) < (layout.nodeMap["flag:5"]?.x ?? 0), "finding before flag");

const visible = new Set<GraphNode["kind"]>(["challenge", "file"]);
const filteredLayout = computeInvestigationGraphLayout(sampleNodes, visible);
assert(filteredLayout.nodes.length === 2, "filtered to 2 nodes");
const filteredEdges = filterGraphEdges(sampleEdges, filteredLayout.nodeMap);
assert(filteredEdges.length === 1 && filteredEdges[0]?.id === "e1", "only e1 survives filter");

const tokens = parseCsvTokens("  rsa, wiener, rsa, , crt ");
assert(JSON.stringify(tokens) === JSON.stringify(["rsa", "wiener", "crt"]), "csv deduped");
assert(parseCsvTokens("a,b,c,d", 2).length === 2, "csv capped");

assert(
  JSON.stringify(buildDefaultPresetParams("strings")) ===
    JSON.stringify({ min_len: 6, encoding: "s", offset_radix: "x" }),
  "strings default preset",
);
assert(
  JSON.stringify(buildDefaultPresetParams("tshark")) ===
    JSON.stringify({ mode: "summary", max_packets: 500 }),
  "tshark default preset",
);
assert(
  JSON.stringify(buildDefaultPresetParams("readelf")) ===
    JSON.stringify({ section: "headers", wide: true }),
  "readelf default preset",
);
assert(
  JSON.stringify(buildDefaultPresetParams("steghide_info")) === "{}",
  "steghide_info default preset",
);
assert(JSON.stringify(buildDefaultPresetParams("unknown")) === "{}", "unknown tool default");
assert(GRAPH_NODE_KINDS.length === 10, "10 graph node kinds");

const lineage = computeGraphLineage("job:3", sampleEdges);
assert(lineage.ancestorsCount === 2, "job:3 has 2 ancestors (challenge:1, file:2)");
assert(lineage.descendantsCount === 2, "job:3 has 2 descendants (finding:4, flag:5)");
assert(lineage.relatedNodeIds.size === 5 && lineage.relatedEdgeIds.size === 4, "full lineage linked");

const emptyLineage = computeGraphLineage(null, sampleEdges);
assert(emptyLineage.relatedNodeIds.size === 0 && emptyLineage.relatedEdgeIds.size === 0, "null selection has empty lineage");
console.log("kbState unit tests passed");

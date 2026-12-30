// rea-plus facade: application graph projection over supplied graph facts.
// Input is caller-supplied JSON (analyzer outputs such as a sourcemap
// `sources` list or an explicit nodes/edges graph). This module only
// projects and validates; it never invents nodes or edges.

export const APP_GRAPH_MAX_NODES = 10000;
export const APP_GRAPH_MAX_EDGES = 50000;

export interface AppGraphNode {
  id: string;
  kind: string | null;
}

export interface AppGraphEdge {
  from: string;
  to: string;
  kind: string | null;
}

export interface AppGraphProjection {
  nodes: AppGraphNode[];
  edges: AppGraphEdge[];
  node_count: number;
  edge_count: number;
  dangling_edges: number;
  routes: string[];
  components: number;
  top_hubs: Array<{ id: string; degree: number }>;
}

type GraphInput = {
  nodes?: unknown;
  edges?: unknown;
  sources?: unknown;
};

function readNodes(input: GraphInput): AppGraphNode[] {
  if (Array.isArray(input.sources) && !Array.isArray(input.nodes)) {
    const out: AppGraphNode[] = [];
    const seen = new Set<string>();
    for (const s of input.sources) {
      if (typeof s !== "string" || s.length === 0) throw new Error("sources girdisi string dizisi olmalı");
      if (!seen.has(s)) {
        seen.add(s);
        out.push({ id: s, kind: "source" });
      }
    }
    return out;
  }
  if (!Array.isArray(input.nodes)) throw new Error("nodes dizisi gerekli");
  const out: AppGraphNode[] = [];
  const seen = new Set<string>();
  for (const raw of input.nodes) {
    if (!raw || typeof raw !== "object") throw new Error("node nesnesi olmalı");
    const n = raw as Record<string, unknown>;
    if (typeof n.id !== "string" || n.id.length === 0) throw new Error("node id gerekli");
    if (!seen.has(n.id)) {
      seen.add(n.id);
      out.push({ id: n.id, kind: typeof n.kind === "string" ? n.kind : null });
    }
  }
  return out;
}

function readEdges(input: GraphInput): AppGraphEdge[] {
  if (input.edges === undefined) return [];
  if (!Array.isArray(input.edges)) throw new Error("edges dizisi olmalı");
  const out: AppGraphEdge[] = [];
  for (const raw of input.edges) {
    if (!raw || typeof raw !== "object") throw new Error("edge nesnesi olmalı");
    const e = raw as Record<string, unknown>;
    if (typeof e.from !== "string" || typeof e.to !== "string") throw new Error("edge from/to gerekli");
    out.push({ from: e.from, to: e.to, kind: typeof e.kind === "string" ? e.kind : null });
  }
  return out;
}

export function projectApplicationGraph(input: unknown): { ok: true; tool: "reaplus_app_graph"; summary: string; details: AppGraphProjection } {
  if (!input || typeof input !== "object") throw new Error("graph girdisi nesne olmalı");
  const nodes = readNodes(input as GraphInput);
  const edges = readEdges(input as GraphInput);
  if (nodes.length > APP_GRAPH_MAX_NODES) {
    throw new Error(`graph node limit aşıldı: ${nodes.length} > ${APP_GRAPH_MAX_NODES}`);
  }
  if (edges.length > APP_GRAPH_MAX_EDGES) {
    throw new Error(`graph edge limit aşıldı: ${edges.length}`);
  }
  const ids = new Set(nodes.map((n) => n.id));
  const keptEdges = edges.filter((e) => ids.has(e.from) && ids.has(e.to));
  const dangling = edges.length - keptEdges.length;

  // Undirected connectivity over kept edges.
  const adj = new Map<string, Set<string>>(nodes.map((n) => [n.id, new Set<string>()]));
  for (const e of keptEdges) {
    adj.get(e.from)?.add(e.to);
    adj.get(e.to)?.add(e.from);
  }
  const seen = new Set<string>();
  let components = 0;
  for (const n of nodes) {
    if (seen.has(n.id)) continue;
    components++;
    const stack = [n.id];
    seen.add(n.id);
    while (stack.length > 0) {
      const cur = stack.pop() as string;
      for (const next of adj.get(cur) ?? []) {
        if (!seen.has(next)) {
          seen.add(next);
          stack.push(next);
        }
      }
    }
  }
  const top_hubs = nodes
    .map((n) => ({ id: n.id, degree: adj.get(n.id)?.size ?? 0 }))
    .sort((a, b) => b.degree - a.degree || (a.id < b.id ? -1 : 1))
    .slice(0, 10);
  const routes = nodes.filter((n) => n.kind === "route").map((n) => n.id).sort();

  return {
    ok: true,
    tool: "reaplus_app_graph",
    summary: `nodes=${nodes.length} edges=${keptEdges.length} dangling=${dangling} components=${components}`,
    details: {
      nodes,
      edges: keptEdges,
      node_count: nodes.length,
      edge_count: keptEdges.length,
      dangling_edges: dangling,
      routes,
      components,
      top_hubs,
    },
  };
}

// WP-31-D: application graph projection + obligation ledger summary (offline).
// Run: npm run build && node --test tests/application-graph.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { projectApplicationGraph } from "../dist/facade/appGraph.js";
import {
  build_reconstruction_obligation_ledger,
  advanceObligation,
  summarizeObligationLedger,
  verifyObligationChain,
} from "../dist/facade/obligationLedger.js";

describe("application graph projection", () => {
  it("dedupes nodes, counts dangling edges and components", () => {
    const r = projectApplicationGraph({
      nodes: [
        { id: "a", kind: "module" },
        { id: "a", kind: "module" },
        { id: "/home", kind: "route" },
        { id: "b", kind: "module" },
      ],
      edges: [
        { from: "a", to: "b", kind: "import" },
        { from: "a", to: "hayalet", kind: "import" },
        { from: "/home", to: "a" },
      ],
    });
    assert.equal(r.ok, true);
    assert.equal(r.details.node_count, 3);
    assert.equal(r.details.edge_count, 2); // kept edges; dangling counted separately
    assert.equal(r.details.dangling_edges, 1);
    assert.deepEqual(r.details.routes, ["/home"]);
    assert.ok(r.details.components >= 1);
    assert.ok(r.details.top_hubs.length >= 1);
  });

  it("builds source nodes from a sourcemap-style sources list", () => {
    const r = projectApplicationGraph({ sources: ["src/a.ts", "src/b.ts"] });
    assert.equal(r.ok, true);
    assert.equal(r.details.node_count, 2);
    assert.equal(r.details.edge_count, 0);
  });

  it("rejects malformed shapes and oversized graphs", () => {
    assert.throws(() => projectApplicationGraph({ nodes: "nope" }));
    assert.throws(() => projectApplicationGraph(null));
    const big = { nodes: Array.from({ length: 10001 }, (_, i) => ({ id: `n${i}` })), edges: [] };
    assert.throws(() => projectApplicationGraph(big), /limit|10000/);
  });
});

describe("obligation ledger summary", () => {
  it("counts states and lists open findings without changing verify", () => {
    let ledger = build_reconstruction_obligation_ledger(["OB-1", "OB-2", "OB-3"], {
      tools_sha256: "x".repeat(64), evidence_digest: "y".repeat(64),
    });
    ledger = advanceObligation(ledger, "OB-1", "src/a.ts:10", "tests/a.test.mjs::t1");
    ledger = advanceObligation(ledger, "OB-2", "src/b.ts:20");
    const s = summarizeObligationLedger(ledger);
    assert.equal(s.total, 3);
    assert.ok(s.coverage_percent >= 33 && s.coverage_percent <= 34);
    assert.deepEqual(s.acik_bulgular, ["OB-3"]);
    const v = verifyObligationChain(ledger);
    assert.equal(v.ok, false);
    assert.deepEqual(v.eksik, ["OB-3"]);
  });
});

// WP-29-D: typed failure envelope — ajan nedeni, retry ve alan seviyesi
// bilgilerle kurtarabilir; sade saf birim testi, canlı arac yok.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { typedFailureEnvelope } from "../dist/server/registerReaTools.js";

describe("WP-29-D typed failure envelope", () => {
  it("invalid_request carries field-level issues and a retry hint", () => {
    const r = typedFailureEnvelope("invalid_request", {
      reason: "wrong-kind",
      issues: [{ field: "items", reason: "array-required" }],
      retry: "Send an evidence bundle object with items and retained arrays.",
    });
    assert.equal(r.ok, false);
    assert.equal(r.code, "invalid_request");
    assert.equal(r.failure_kind, "invalid_request");
    assert.deepEqual(r.details.issues, [{ field: "items", reason: "array-required" }]);
    assert.match(r.retry, /evidence bundle/);
  });

  it("unknown_tool offers suggestions instead of a bare tool_error", () => {
    const r = typedFailureEnvelope("unknown_tool", {
      reason: "bilinmeyen arac",
      suggestions: ["reaplus_ghidra_decompile"],
    });
    assert.equal(r.failure_kind, "unknown_tool");
    assert.deepEqual(r.details.suggestions, ["reaplus_ghidra_decompile"]);
    assert.match(r.retry, /tools\/list|suggestions/i);
  });

  it("cancelled keeps its provenance and is not reported as a clean exit", () => {
    const r = typedFailureEnvelope("cancelled", { reason: "user-request" });
    assert.equal(r.failure_kind, "cancelled");
    assert.equal(r.details.reason, "user-request");
    assert.equal(r.code, "cancelled");
  });

  it("failure kinds are a closed set", () => {
    assert.throws(() => typedFailureEnvelope("bogus", {}), /invalid failure kind/);
  });
});

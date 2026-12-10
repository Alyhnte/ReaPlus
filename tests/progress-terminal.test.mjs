// WP-29-C: terminal progress bildirimi ve iptal kökeni (cancel provenance).
// Koş: node --test tests/progress-terminal.test.mjs (npm run build sonrası).
// Sahte saat kullanılır; gerçek Frida/debugger/cihaz etkileşimi yoktur.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  cancelProvenance,
  createPacedProgress,
  onAbort,
} from "../dist/server/progress.js";

describe("WP-29-C terminal progress notification", () => {
  it("final progress equal to total is sent even inside the pacing interval", async () => {
    let tick = 0;
    const sent = [];
    const report = createPacedProgress(
      (n) => { sent.push(n.params); },
      "token-1",
      { intervalMs: 50, now: () => [0, 10][tick++] ?? 10 },
    );
    await report({ progress: 1, total: 2 });
    await report({ progress: 2, total: 2, message: "done" });
    assert.equal(sent.length, 2);
    assert.deepEqual(sent.map((p) => p.progress), [1, 2]);
    assert.equal(sent[1].total, 2);
    assert.equal(sent[1].message, "done");
  });

  it("non-terminal updates are still paced away inside the interval", async () => {
    let tick = 0;
    const sent = [];
    const report = createPacedProgress(
      (n) => { sent.push(n.params); },
      "token-2",
      { intervalMs: 50, now: () => [0, 10][tick++] ?? 10 },
    );
    await report({ progress: 1, total: 4 });
    await report({ progress: 2, total: 4 });
    assert.deepEqual(sent.map((p) => p.progress), [1]);
  });

  it("terminal notification is emitted once and progress stays monotonic", async () => {
    let tick = 0;
    const sent = [];
    const report = createPacedProgress(
      (n) => { sent.push(n.params); },
      "token-3",
      { intervalMs: 50, now: () => tick++ * 100 },
    );
    await report({ progress: 2, total: 2 });
    await report({ progress: 2, total: 2 });
    await report({ progress: 1, total: 2 });
    assert.deepEqual(sent.map((p) => p.progress), [2]);
  });
});

describe("WP-29-C cancel provenance", () => {
  it("abort reason reaches cleanup and is reported as cancelled, not a fake exit", () => {
    const controller = new AbortController();
    const seen = [];
    const unsubscribe = onAbort(controller.signal, (reason) => seen.push(reason));
    controller.abort("user-request");
    unsubscribe();
    const result = cancelProvenance(controller.signal);
    assert.equal(result.code, "cancelled");
    assert.equal(result.reason, "user-request");
    assert.equal(result.cancelled, true);
    assert.deepEqual(seen, ["user-request"]);
  });

  it("an already aborted signal runs cleanup immediately with its reason", () => {
    const controller = new AbortController();
    controller.abort(new Error("deadline"));
    let reason;
    const unsubscribe = onAbort(controller.signal, (r) => { reason = r; });
    unsubscribe();
    const result = cancelProvenance(controller.signal);
    assert.equal(result.code, "cancelled");
    assert.match(result.message, /deadline/);
    assert.ok(reason instanceof Error);
  });

  it("a live signal has no cancel provenance; missing signal is safe", () => {
    const controller = new AbortController();
    assert.deepEqual(cancelProvenance(controller.signal), null);
    assert.deepEqual(cancelProvenance(undefined), null);
  });
});

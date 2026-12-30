// WP-25-A: process-wide async job registry and honest lifecycle classification.
// Run: npm run build && node --test tests/async-jobs-registry.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { getSharedAsyncJobManager } from "../dist/server/asyncJobs.js";
import { SessionRegistry, SessionExpiredError } from "../dist/conduit-core/registry.js";

describe("shared async job registry", () => {
  it("returns one process-wide manager", () => {
    assert.strictEqual(getSharedAsyncJobManager(), getSharedAsyncJobManager());
  });

  it("a job started through one handle is visible through another", () => {
    const a = getSharedAsyncJobManager();
    const b = getSharedAsyncJobManager();
    const snap = a.start("reaplus_scan_repo", async () => ({ ok: true, tool: "reaplus_scan_repo" }));
    assert.ok(b.status(snap.id), "the second handle must see the job");
    assert.equal(b.status(snap.id).tool, "reaplus_scan_repo");
  });

  it("a real failure during abort stays failed and keeps the physical error", async () => {
    const manager = getSharedAsyncJobManager();
    let release;
    const gate = new Promise((r) => { release = r; });
    const snap = manager.start("reaplus_scan_repo", async () => {
      await gate;
      throw new Error("host_io_failed");
    });
    manager.cancel(snap.id);
    release();
    const done = await manager.wait(snap.id);
    assert.equal(done.status, "failed", "physical failure must not be demoted to cancelled");
    assert.equal(done.error, "host_io_failed");
    assert.equal(done.cancellation, "requested", "cancellation is recorded separately");
  });

  it("a completed ok:true result is not discarded by a late abort", async () => {
    const manager = getSharedAsyncJobManager();
    let release;
    const gate = new Promise((r) => { release = r; });
    const snap = manager.start("reaplus_behavior_run", async () => {
      await gate;
      return { ok: true, tool: "reaplus_behavior_run", summary: "done" };
    });
    manager.cancel(snap.id);
    release();
    const done = await manager.wait(snap.id);
    assert.equal(done.status, "succeeded");
    const r = manager.result(snap.id);
    assert.equal(r.ready, true);
    assert.equal(r.result.summary, "done", "completed result must be retained");
  });
});

describe("session TTL is wired into the registry", () => {
  it("expired require throws session_expired and removes the session", () => {
    const registry = new SessionRegistry();
    registry.configureTtl(50);
    const first = registry.open("radare2");
    first.createdAt = new Date(Date.now() - 1000).toISOString();
    assert.throws(() => registry.require(first.id), (e) =>
      e instanceof SessionExpiredError && e.code === "session_expired");
    assert.equal(registry.get(first.id), undefined);
    const second = registry.open("radare2");
    assert.notEqual(second.id, first.id, "a freed id must not be reused");
  });

  it("TTL=0 keeps the previous behavior", () => {
    const registry = new SessionRegistry();
    registry.configureTtl(0);
    const s = registry.open("radare2");
    s.createdAt = new Date(0).toISOString();
    assert.equal(registry.require(s.id).id, s.id);
  });
});

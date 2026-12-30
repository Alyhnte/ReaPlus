// session-snapshot.test.mjs: WP-33-A — oturum olay tamponu için sequence sınırlı
// snapshot + cleanup sırası. Gerçek debuggee/engine YOK.
// Koş: node --test tests/session-snapshot.test.mjs tests/evidence.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { EventBuffer, sessionSnapshot } from "../dist/conduit-core/registry.js";
import { __toolsTestHooks, closeSessionWithCleanup } from "../dist/conduit-core/tools.js";

afterEach(() => {
  delete __toolsTestHooks.registry;
  delete __toolsTestHooks.radare2Close;
  delete __toolsTestHooks.debugEnginesClose;
  delete __toolsTestHooks.clearCheckpoints;
});

describe("EventBuffer sequence-bounded snapshot", () => {
  function tampon() {
    const b = new EventBuffer(5);
    for (let i = 0; i < 8; i++) b.push(`e${i}`, { i });
    return b;
  }

  it("retainedFrom/latestSeq ve kuyruk penceresi doğru raporlanır", () => {
    const s = tampon().snapshot({ after: 3, limit: 3, tail: true });
    assert.equal(s.retainedFrom, 4);
    assert.equal(s.latestSeq, 8);
    assert.deepEqual(s.events.map((e) => e.seq), [6, 7, 8]);
    assert.equal(s.total_after, 5); // seq 4..8
    assert.equal(s.gap, false);
  });

  it("after eşikli ileri sayfa ve next_offset", () => {
    const s = tampon().snapshot({ after: 4, limit: 2 });
    assert.deepEqual(s.events.map((e) => e.seq), [5, 6]);
    assert.equal(s.next_after, 6);
    assert.equal(s.truncated, true);
    assert.equal(s.total_after, 4);
  });

  it("after < retainedFrom ise kayıp aralık açıkça gap", () => {
    const s = tampon().snapshot({ after: 1, limit: 2 });
    assert.equal(s.gap, true);
    assert.equal(s.retainedFrom, 4);
  });

  it("geçersiz sınır sessizce kırpılmaz", () => {
    assert.throws(() => tampon().snapshot({ after: -1 }), /after/);
    assert.throws(() => tampon().snapshot({ limit: 0 }), /limit/);
  });

  it("sessionSnapshot metadata + olay penceresi taşır", () => {
    const oturum = { id: "s-1", engine: "radare2", createdAt: "2026-01-01T00:00:00.000Z", events: tampon() };
    const r = sessionSnapshot(oturum, { after: 7, limit: 1 });
    assert.equal(r.session_id, "s-1");
    assert.equal(r.engine, "radare2");
    assert.equal(r.event.latestSeq, 8);
    assert.deepEqual(r.event.events.map((e) => e.seq), [8]);
  });
});

// Not: reaplus_session_snapshot MCP kaydı entegrasyon dalgasında yapılır (234 araç
// sözleşmesi sahiplik dışı testlerde sabit); bu iş yalnızca domain katmanını
// (EventBuffer.snapshot + sessionSnapshot) teslim eder.

describe("WP-33-A: cleanup sırası ve checkpoint hatası", () => {
  it("checkpoint temizliği başarısızsa sahiplik bırakılmaz, fırlatmaz", async () => {
    let kapandi = 0;
    const sirasi = [];
    __toolsTestHooks.registry = { get: () => ({ id: "s-order" }), close: () => { kapandi++; return true; } };
    __toolsTestHooks.radare2Close = async () => { sirasi.push("r2"); };
    __toolsTestHooks.debugEnginesClose = async () => { sirasi.push("debug"); return []; };
    __toolsTestHooks.clearCheckpoints = () => { sirasi.push("checkpoints"); throw new Error("checkpoint cleanup failed"); };
    let r, thrown;
    try { r = await closeSessionWithCleanup("s-order"); } catch (e) { thrown = e; }
    assert.equal(thrown, undefined, "checkpoint hatası fırlatılmamalı");
    assert.equal(r.closed, false);
    assert.equal(r.cleanup_incomplete, true);
    assert.deepEqual(r.secondary_failures.map((f) => f.owner), ["checkpoints"]);
    assert.equal(kapandi, 0, "checkpoint başarısızken registry sahipliği bırakılmaz");
    assert.deepEqual(sirasi, ["r2", "debug", "checkpoints"]);
  });

  it("tüm adımlar başarılıysa checkpoint temizliği registry close'dan önce gelir", async () => {
    const sirasi = [];
    __toolsTestHooks.registry = { get: () => ({ id: "s-ok" }), close: () => { sirasi.push("registry"); return true; } };
    __toolsTestHooks.radare2Close = async () => { sirasi.push("r2"); };
    __toolsTestHooks.debugEnginesClose = async () => { sirasi.push("debug"); return []; };
    __toolsTestHooks.clearCheckpoints = () => { sirasi.push("checkpoints"); };
    const r = await closeSessionWithCleanup("s-ok");
    assert.equal(r.closed, true);
    assert.deepEqual(sirasi, ["r2", "debug", "checkpoints", "registry"]);
  });
});

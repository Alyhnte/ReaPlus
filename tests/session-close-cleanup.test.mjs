// session-close-cleanup.test.mjs: RP-SESS-01 — session_close sahipliği ve
// tüm cleanup hatalarının toplanması. Gerçek debugger/taskkill yok.
// Koş: node --test tests/session-close-cleanup.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { __toolsTestHooks, closeSessionWithCleanup } from "../dist/conduit-core/tools.js";
import { closeRegisteredDebugEngines } from "../dist/conduit-core/engines/registry.js";

afterEach(() => {
  delete __toolsTestHooks.registry;
  delete __toolsTestHooks.radare2Close;
  delete __toolsTestHooks.debugEnginesClose;
  delete __toolsTestHooks.clearCheckpoints;
});

describe("RP-SESS-01: cleanup sahipliği ve hata toplama", () => {
  it("engine cleanup tüm hataları toplar, ilk hatayı değil", async () => {
    const engines = {
      x64dbg: { close: async () => { throw new Error("x64dbg detach failed"); } },
      cdb: { close: async () => { throw new Error("cdb detach failed"); } },
      frida: { close: async () => {} },
    };
    const failures = await closeRegisteredDebugEngines("s-agg", engines);
    assert.equal(failures.length, 2);
    assert.deepEqual(failures.map((f) => f.owner).sort(), ["cdb", "x64dbg"]);
    assert.ok(failures.some((f) => /cdb detach failed/.test(f.cause)));
    assert.ok(failures.some((f) => /x64dbg detach failed/.test(f.cause)));
  });

  it("cleanup başarısızsa registry girişi korunur, closed:true dönmez", async () => {
    const durum = { closedCalls: 0 };
    __toolsTestHooks.registry = {
      get: () => ({ id: "s-1" }),
      close: () => { durum.closedCalls++; return true; },
    };
    __toolsTestHooks.radare2Close = async () => { throw new Error("r2 pipe close failed"); };
    __toolsTestHooks.debugEnginesClose = async () => [
      { owner: "cdb", cause: "cdb detach failed" },
      { owner: "frida", cause: "frida detach failed" },
    ];
    __toolsTestHooks.clearCheckpoints = () => {};
    const r = await closeSessionWithCleanup("s-1");
    assert.equal(r.closed, false);
    assert.equal(r.cleanup_incomplete, true);
    assert.deepEqual(r.secondary_failures.map((f) => f.owner).sort(), ["cdb", "frida", "radare2"]);
    assert.equal(durum.closedCalls, 0, "sahiplik başarılı cleanup'a kadar bırakılmaz");
  });

  it("tüm cleanup başarılıysa registry kaldırılır ve closed:true döner", async () => {
    const durum = { closedCalls: 0 };
    __toolsTestHooks.registry = {
      get: () => ({ id: "s-2" }),
      close: () => { durum.closedCalls++; return true; },
    };
    __toolsTestHooks.radare2Close = async () => {};
    __toolsTestHooks.debugEnginesClose = async () => [];
    __toolsTestHooks.clearCheckpoints = () => {};
    const r = await closeSessionWithCleanup("s-2");
    assert.equal(r.closed, true);
    assert.equal(r.cleanup_incomplete, undefined);
    assert.equal(durum.closedCalls, 1);
  });
});

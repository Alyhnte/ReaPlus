// fridaplus-timeout-cleanup.test.mjs: RP-FRIDAPLUS-02 — RPC timeout'ta
// betik.unload() bir kez çağrılır, hata engine_timeout olarak korunur ve
// detach hatası cleanup_error alanında raporlanır. Gerçek frida/PID yok.
// Koş: node --test tests/fridaplus-timeout-cleanup.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  __fridaPlusTestHooks, reaplus_frida_step, reaplus_frida_cond, reaplus_frida_stalker,
} from "../dist/rea-domains/frida-plus/FridaPlus.js";

afterEach(() => {
  delete __fridaPlusTestHooks.getDevice;
  delete __fridaPlusTestHooks.attachTimeoutMs;
  delete __fridaPlusTestHooks.rpcTimeoutMs;
  delete __fridaPlusTestHooks.retryDelayMs;
});

function sahteOturum(exportlar, durum, detachHata = null) {
  const betik = {
    load: async () => {},
    unload: async () => { durum.unloadCalls++; },
    exports: exportlar,
  };
  return {
    createScript: async () => { durum.createCalls++; return betik; },
    detach: async () => {
      durum.detachCalls++;
      if (detachHata) throw detachHata;
    },
  };
}

function kancala(oturum) {
  __fridaPlusTestHooks.getDevice = async () => ({ attach: async () => oturum });
  __fridaPlusTestHooks.attachTimeoutMs = 1000;
  __fridaPlusTestHooks.rpcTimeoutMs = 30;
  __fridaPlusTestHooks.retryDelayMs = 0;
}

describe("RP-FRIDAPLUS-02: timeout ve temizlik", () => {
  it("step: engine_timeout, unload tam bir kez, zamanlayıcı temiz", async () => {
    const durum = { unloadCalls: 0, detachCalls: 0, createCalls: 0 };
    kancala(sahteOturum({ adim: () => new Promise(() => {}) }, durum));
    const gercekSet = globalThis.setTimeout;
    const gercekClear = globalThis.clearTimeout;
    let armed = 0, cleared = 0;
    globalThis.setTimeout = (...a) => { armed++; return gercekSet(...a); };
    globalThis.clearTimeout = (t) => { cleared++; return gercekClear(t); };
    let r;
    try {
      r = await reaplus_frida_step(101);
    } finally {
      globalThis.setTimeout = gercekSet;
      globalThis.clearTimeout = gercekClear;
    }
    assert.equal(r.ok, false);
    assert.equal(r.code, "engine_timeout");
    assert.notEqual(r.code, "capability_unsupported");
    assert.equal(durum.unloadCalls, 1);
    assert.equal(durum.detachCalls, 1);
    assert.equal(armed, cleared, "yarış zamanlayıcısı temizlenmeli");
  });

  it("cond ve stalker aynı timeout sözleşmesini korur", async () => {
    for (const [ad, cagr] of [
      ["kosul", () => reaplus_frida_cond(102, "0x1000", "true", 2)],
      ["izle", () => reaplus_frida_stalker(103, undefined, 300)],
    ]) {
      const durum = { unloadCalls: 0, detachCalls: 0, createCalls: 0 };
      kancala(sahteOturum({ [ad]: () => new Promise(() => {}) }, durum));
      const r = await cagr();
      assert.equal(r.ok, false, `${ad} ok:false olmalı`);
      assert.equal(r.code, "engine_timeout", `${ad} engine_timeout olmalı`);
      assert.equal(durum.unloadCalls, 1, `${ad} unload bir kez`);
      assert.equal(durum.detachCalls, 1, `${ad} detach bir kez`);
    }
  });

  it("detach hatası cleanup_error olarak raporlanır", async () => {
    const durum = { unloadCalls: 0, detachCalls: 0, createCalls: 0 };
    kancala(sahteOturum({ adim: () => new Promise(() => {}) }, durum, new Error("detach failed")));
    const r = await reaplus_frida_step(104);
    assert.equal(r.code, "engine_timeout");
    assert.match(r.cleanup_error, /session\.detach: detach failed/);
    assert.equal(durum.unloadCalls, 1);
  });
});

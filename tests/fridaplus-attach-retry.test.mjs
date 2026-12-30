// fridaplus-attach-retry.test.mjs: RP-FRIDAPLUS-01 — attach timeout sonrası
// yeniden denemede geç gelen ilk oturum sızmaz. Gerçek frida/PID kullanılmaz.
// Koş: node --test tests/fridaplus-attach-retry.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { __fridaPlusTestHooks, reaplus_frida_step } from "../dist/rea-domains/frida-plus/FridaPlus.js";

const bekle = (ms) => new Promise((r) => setTimeout(r, ms));

afterEach(() => {
  delete __fridaPlusTestHooks.getDevice;
  delete __fridaPlusTestHooks.attachTimeoutMs;
  delete __fridaPlusTestHooks.rpcTimeoutMs;
  delete __fridaPlusTestHooks.retryDelayMs;
});

function sahteBetik() {
  return {
    load: async () => {},
    unload: async () => {},
    exports: { adim: async () => ({ slot: true, adres: "0x1000", sonraki: "0x1001", vurdu: true }) },
  };
}

describe("RP-FRIDAPLUS-01: attach retry sahipliği", () => {
  it("ilk attach geç çözülürse ikinci oturum canlı kalır, geç oturum detach edilir", async () => {
    const durum = { attachCalls: 0, detachCalls: 0, live: 0 };
    let ilkCoz;
    const ilkSöz = new Promise((r) => { ilkCoz = r; });
    const ikinci = {
      createScript: async () => sahteBetik(),
      detach: async () => { durum.detachCalls++; durum.live--; },
    };
    const dev = {
      attach: () => {
        durum.attachCalls++;
        durum.live++;
        return durum.attachCalls === 1 ? ilkSöz : Promise.resolve(ikinci);
      },
    };
    __fridaPlusTestHooks.getDevice = async () => dev;
    __fridaPlusTestHooks.attachTimeoutMs = 40;
    __fridaPlusTestHooks.rpcTimeoutMs = 2000;
    __fridaPlusTestHooks.retryDelayMs = 0;

    const r = await reaplus_frida_step(4242, "0x1000");
    assert.equal(r.ok, true);
    assert.equal(durum.attachCalls, 2);
    assert.equal(durum.live, 1, "yalnız ikinci oturum canlı kalmalı");

    // Geç gelen ilk oturum sahiplik bırakmalı (attempt-1 attach sözü).
    const gecOturum = { detach: async () => { durum.detachCalls++; durum.live--; } };
    ilkCoz(gecOturum);
    await bekle(30);
    assert.equal(durum.detachCalls, 2, "ikinci + geç gelen ilk oturum detach edilmeli");
    assert.equal(durum.live, 0);
  });
});

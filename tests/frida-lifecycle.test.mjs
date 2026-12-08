// frida-lifecycle.test.mjs: RP-FRIDA-01..05 — zamanlayıcı, temizlik sahipliği,
// iptal önceliği, stale oturum ve geciken script sızıntısı.
// CANLI TEST DEĞİL: gerçek Frida/PID/spawn/attach YOK; yalnız sahte Session/Script.
// Koş: node --test tests/frida-lifecycle.test.mjs tests/frida-api-script.test.mjs
import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { SessionDetachReason } from "frida";
import * as fridaMod from "../dist/conduit-core/engines/frida.js";

const ENV_ADLARI = [
  "DBG_BRIDGE_FRIDA_TIMEOUT_MS",
  "REA_FRIDA_ATTACH_TIMEOUT_MS",
  "REA_FRIDA_SCRIPT_TIMEOUT_MS",
  "REA_FRIDA_LOAD_TIMEOUT_MS",
];
const uyu = (ms) => new Promise((r) => setTimeout(r, ms));

let yedekEnv;
beforeEach(() => {
  yedekEnv = {};
  for (const ad of ENV_ADLARI) yedekEnv[ad] = process.env[ad];
  for (const ad of ENV_ADLARI) delete process.env[ad];
  process.env.DBG_BRIDGE_FRIDA_TIMEOUT_MS = "5000";
});
afterEach(() => {
  for (const ad of ENV_ADLARI) {
    if (yedekEnv[ad] === undefined) delete process.env[ad];
    else process.env[ad] = yedekEnv[ad];
  }
});

const BILGI = {
  arch: "x64", moduleBase: "0x400000", entry: "0x401000", module: "fake.exe", path: "",
};

function sahteBetik({ unloadHata = null, arayuz = {} } = {}) {
  const durum = { unloadCalls: 0, loadCalls: 0, unloadHata };
  return {
    __durum: durum,
    message: { connect() {} },
    post() {},
    exports: { describe: async () => BILGI, ...arayuz },
    load: async () => { durum.loadCalls++; },
    unload: async () => {
      durum.unloadCalls++;
      if (durum.unloadHata) throw durum.unloadHata;
    },
  };
}

function sahteOturum({ betik = null, create = null, detachHata = null } = {}) {
  const durum = { detachCalls: 0, createCalls: 0, detachHata };
  const emitter = {
    fn: null,
    connect(fn) { this.fn = fn; },
    emit(reason) { if (this.fn) this.fn(reason); },
  };
  const oturum = {
    __durum: durum,
    detached: emitter,
    createScript: create ?? (async () => {
      durum.createCalls++;
      return betik ?? sahteBetik();
    }),
    detach: async () => {
      durum.detachCalls++;
      if (durum.detachHata) throw durum.detachHata;
    },
  };
  return { oturum, emitter };
}

describe("RP-FRIDA-01: yarış zamanlayıcıları temizlenir", () => {
  it("describe + callAgent sonrası armed == cleared, asili timer yok", async () => {
    const betik = sahteBetik({ arayuz: { ping: async () => ({ pong: true }) } });
    const { oturum } = sahteOturum({ betik });
    const gercekSet = globalThis.setTimeout;
    const gercekClear = globalThis.clearTimeout;
    let armed = 0, cleared = 0;
    globalThis.setTimeout = (...a) => { armed++; return gercekSet(...a); };
    globalThis.clearTimeout = (t) => { cleared++; return gercekClear(t); };
    try {
      const motor = new fridaMod.FridaEngine();
      await motor.inject("timer-01", 4242, "fake.exe", true, "running", null, oturum);
      const r = await motor.callAgent("timer-01", "ping");
      assert.deepEqual(r, { pong: true });
      await motor.close("timer-01");
    } finally {
      globalThis.setTimeout = gercekSet;
      globalThis.clearTimeout = gercekClear;
    }
    assert.equal(armed, cleared, `her timer temizlenmeli: ${armed} armed / ${cleared} cleared`);
    assert.ok(armed >= 4, "createScript/load/describe/ping timer'ları kurulmalı");
  });
});

describe("RP-FRIDA-02: temizlik sahipliği ve ikincil hatalar", () => {
  it("unload+detach hataları raporlanır, sahiplik korunur", async () => {
    const betik = sahteBetik({ unloadHata: new Error("unload failed") });
    const { oturum } = sahteOturum({ betik, detachHata: new Error("detach failed") });
    const motor = new fridaMod.FridaEngine();
    const id = "cleanup-02";
    await motor.inject(id, 4242, "fake.exe", true, "running", null, oturum);

    const rapor = await motor.closeWithReport(id);
    assert.equal(rapor.cleanup_incomplete, true);
    assert.equal(rapor.closed, false);
    assert.deepEqual(rapor.secondary_failures.map((f) => f.owner).sort(), ["detach", "unload"]);
    assert.match(rapor.secondary_failures.find((f) => f.owner === "unload").cause, /unload failed/);
    assert.equal(motor.isOpen(id), true, "başarılı release'e kadar sahiplik korunur");

    await assert.rejects(motor.close(id), (e) => e.code === "cleanup_incomplete");
    assert.equal(motor.isOpen(id), true);

    betik.__durum.unloadHata = null;
    oturum.__durum.detachHata = null;
    const ikinci = await motor.closeWithReport(id);
    assert.equal(ikinci.closed, true);
    assert.deepEqual(ikinci.secondary_failures, []);
    assert.equal(motor.isOpen(id), false);
  });
});

describe("RP-FRIDA-03: iptal birincil hata olarak kalır", () => {
  it("close cancelled reason pending continue_'ı exited ile sonlandırmaz", async () => {
    const { oturum } = sahteOturum({ betik: sahteBetik() });
    const motor = new fridaMod.FridaEngine();
    const id = "cancel-03";
    await motor.inject(id, 4242, "fake.exe", true, "running", null, oturum);
    let sonuc, hata;
    const pending = motor.continue_(id, 5000);
    pending.then((v) => { sonuc = v; }, (e) => { hata = e; });

    const cause = new Error("operator abort");
    const rapor = await motor.closeWithReport(id, { reason: "cancelled", cause });
    assert.equal(rapor.cleanup_incomplete, false);
    await uyu(0); // promise callbacks
    assert.ok(hata instanceof fridaMod.FridaError, "waiter reject edilmeli");
    assert.equal(hata.code, "cancelled");
    assert.equal(hata.data.cause, cause);
    assert.equal(sonuc, undefined, "sahte {reason:'exited'} asla dönmemeli");
  });
});

describe("RP-FRIDA-04: stale oturum yeniden kullanılmaz", () => {
  it("DeviceLost detach pending waiter'ı stale_session ile reddeder", async () => {
    const { oturum, emitter } = sahteOturum({ betik: sahteBetik() });
    const motor = new fridaMod.FridaEngine();
    const id = "stale-04";
    await motor.inject(id, 4242, "fake.exe", true, "running", null, oturum);
    let hata, sonuc;
    const pending = motor.continue_(id, 5000);
    pending.then((v) => { sonuc = v; }, (e) => { hata = e; });

    emitter.emit(SessionDetachReason.DeviceLost);
    await uyu(0);
    assert.equal(motor.isOpen(id), false, "detach sonrası oturum sahiplikten çıkarılır");
    assert.ok(hata instanceof fridaMod.FridaError);
    assert.equal(hata.code, "stale_session", "engine_timeout değil");
    assert.equal(sonuc, undefined);
    await assert.rejects(motor.continue_(id, 100), (e) =>
      e.code === "stale_session" || e.code === "target_not_open");
  });
});

describe("RP-FRIDA-05: geciken createScript sızmaz", () => {
  it("timeout sonrası çözülen script tam bir kez unload edilir", async () => {
    process.env.REA_FRIDA_SCRIPT_TIMEOUT_MS = "40";
    let coz;
    const geciken = new Promise((resolve) => { coz = resolve; });
    const betik = sahteBetik();
    const { oturum } = sahteOturum({ create: () => geciken });
    const motor = new fridaMod.FridaEngine();
    const id = "late-05";
    await assert.rejects(
      motor.inject(id, 4242, "fake.exe", true, "running", null, oturum),
      (e) => e.code === "engine_timeout" && /createScript/.test(e.message),
    );
    assert.equal(motor.isOpen(id), false);
    coz(betik);
    await uyu(120);
    assert.equal(betik.__durum.unloadCalls, 1, "geç çözülen script tam bir kez unload edilmeli");
    assert.equal(motor.isOpen(id), false);
  });
});

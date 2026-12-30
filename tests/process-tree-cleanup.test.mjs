// process-tree-cleanup.test.mjs: RP-PROC-01 — ağaç temizliği sonuç zarfından
// önce beklenir ve ikincil hatalar kaybedilmez. Gerçek taskkill/SIGKILL kullanılmaz;
// __procTestHooks.treeKill sahte temizlik sağlar.
// Koş: node --test tests/process-tree-cleanup.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { __procTestHooks, reaplus_process_run_async } from "../dist/rea-domains/firmware-browser/ProcessCapture.js";

const uyu = (ms) => new Promise((r) => setTimeout(r, ms));

afterEach(() => {
  delete __procTestHooks.treeKill;
});

async function beklenenCagri(alindi) {
  for (let i = 0; i < 200; i++) {
    if (alindi()) return;
    await uyu(10);
  }
  assert.fail("temizlik kancası çağrılmadı");
}

describe("RP-PROC-01: temizlik sahipliği ve await", () => {
  it("iptal: cleanup bitmeden sonuç dönmez, taskkill hatası secondary_failures içinde", async () => {
    let serbest;
    const kapi = new Promise((r) => { serbest = r; });
    let cagri = null;
    __procTestHooks.treeKill = async (pid, child) => {
      cagri = { pid };
      await kapi;
      try { child.kill("SIGKILL"); } catch { /* zaten ölü */ }
      return {
        owner: "taskkill",
        completed: false,
        failures: [{ owner: "taskkill", cause: "taskkill failed (exit 1)" }],
      };
    };
    const ac = new AbortController();
    const kosu = reaplus_process_run_async(process.execPath, {
      args: ["-e", "setTimeout(()=>{},10000)"],
      signal: ac.signal,
    });
    let settled = false;
    void kosu.then(() => { settled = true; }, () => { settled = true; });
    await uyu(40);
    ac.abort();
    await beklenenCagri(() => cagri !== null);
    assert.ok(cagri.pid > 0, "çocuk pid kancaya geçmeli");
    await uyu(60);
    assert.equal(settled, false, "cleanup çözülmeden promise settle olmamalı");

    serbest();
    const r = await kosu;
    assert.equal(r.ok, false);
    assert.equal(r.code, "cancelled");
    assert.deepEqual(r.secondary_failures, [{ owner: "taskkill", cause: "taskkill failed (exit 1)" }]);
  });

  it("temizlik başarılıysa secondary_failures yok, cancelled korunur", async () => {
    __procTestHooks.treeKill = async (_pid, child) => {
      try { child.kill("SIGKILL"); } catch { /* zaten ölü */ }
      return { owner: "group", completed: true, failures: [] };
    };
    const ac = new AbortController();
    const kosu = reaplus_process_run_async(process.execPath, {
      args: ["-e", "setTimeout(()=>{},10000)"],
      signal: ac.signal,
    });
    await uyu(40);
    ac.abort();
    const r = await kosu;
    assert.equal(r.ok, false);
    assert.equal(r.code, "cancelled");
    assert.equal(r.secondary_failures, undefined);
  });

  it("zaman aşımı da cleanup sonucunu bekler", async () => {
    let serbest;
    const kapi = new Promise((r) => { serbest = r; });
    let cagri = null;
    __procTestHooks.treeKill = async (_pid, child) => {
      cagri = true;
      await kapi;
      try { child.kill("SIGKILL"); } catch { /* zaten ölü */ }
      return { owner: "taskkill", completed: true, failures: [] };
    };
    const kosu = reaplus_process_run_async(process.execPath, {
      args: ["-e", "setTimeout(()=>{},10000)"],
      zaman_aşımı_ms: 100,
    });
    let settled = false;
    void kosu.then(() => { settled = true; }, () => { settled = true; });
    await beklenenCagri(() => cagri !== null);
    await uyu(40);
    assert.equal(settled, false, "zaman aşımında da cleanup beklenmeli");
    serbest();
    const r = await kosu;
    assert.equal(r.ok, true);
    assert.equal(r.kayıt.çıkış_kodu, null);
    assert.equal(r.kayıt.neden, "timeout");
  });
});

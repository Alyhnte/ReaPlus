// process-outcome-tags.test.mjs: RP-PROC-02 — timeout / ENOBUFS / sinyal
// sonuçları artık ayrı etiketler taşır; temiz null çıkış etiketsiz kalır.
// Koş: node --test tests/process-outcome-tags.test.mjs
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  procCleanupPlan,
  procSonuçNedeni,
  reaplus_process_run_async,
} from "../dist/rea-domains/firmware-browser/ProcessCapture.js";

describe("RP-PROC-02: sonuç etiketleri", () => {
  it("zaman aşımı timeout etiketi taşır", async () => {
    const r = await reaplus_process_run_async(process.execPath, {
      args: ["-e", "setTimeout(()=>{},10000)"],
      zaman_aşımı_ms: 150,
    });
    assert.equal(r.ok, true);
    assert.equal(r.kayıt.çıkış_kodu, null);
    assert.equal(r.kayıt.neden, "timeout");
  });

  it("1 MiB taşması output_limit etiketi taşır", async () => {
    const r = await reaplus_process_run_async(process.execPath, {
      args: ["-e", "process.stdout.write('x'.repeat(2*1024*1024))"],
      zaman_aşımı_ms: 10000,
    });
    assert.equal(r.ok, true);
    assert.equal(r.kayıt.çıkış_kodu, null);
    assert.equal(r.kayıt.neden, "output_limit");
  });

  it("normal çıkış etiketsizdir, spawn hatası ok:false döner", async () => {
    const iyi = await reaplus_process_run_async(process.execPath, { args: ["--version"] });
    assert.equal(iyi.kayıt.neden, undefined);
    const yok = await reaplus_process_run_async("kesinlikle-yok-12345.exe");
    assert.equal(yok.ok, false);
    assert.equal(yok.code, "spawn_failed");
    assert.equal(yok.kayıt.çıkış_kodu, null);
    assert.equal(yok.kayıt.neden, undefined);
  });

  it("saf etiket önceliği: iptal > timeout > output_limit > sinyal", () => {
    assert.equal(procSonuçNedeni({ zamanAşıldı: true, tamponAşıldı: true, sinyalli: true }), "timeout");
    assert.equal(procSonuçNedeni({ zamanAşıldı: false, tamponAşıldı: true, sinyalli: true }), "output_limit");
    assert.equal(procSonuçNedeni({ zamanAşıldı: false, tamponAşıldı: false, sinyalli: true }), "signal");
    assert.equal(procSonuçNedeni({ zamanAşıldı: false, tamponAşıldı: false, sinyalli: false }), undefined);
  });

  it("temizlik planı platforma göre belirlenir", () => {
    assert.equal(procCleanupPlan("win32", true), "taskkill");
    assert.equal(procCleanupPlan("linux", true), "group");
    assert.equal(procCleanupPlan("linux", false), "direct");
  });
});

describe("Rust/TS supervisor parity (REA_SUPERVISE_BIN)", () => {
  const bin = process.env.REA_SUPERVISE_BIN;
  it("TAG ve PLAN komutları TS ile birebir", { skip: !bin || !existsSync(bin) }, () => {
    const dene = (komut) => {
      const r = spawnSync(bin, { input: `${komut}\n`, encoding: "utf8" });
      assert.equal(r.status, 0, String(r.stderr));
      return JSON.parse(r.stdout.trim());
    };
    const durumlar = [
      ["1 0 0", "timeout"], ["0 1 0", "output_limit"], ["0 0 1", "signal"],
      ["0 0 0", null], ["1 1 1", "timeout"],
    ];
    for (const [arg, beklenen] of durumlar) {
      const rust = dene(`TAG ${arg}`);
      assert.equal(rust.neden, beklenen);
      // Rust JSON'da null, TS tarafında undefined (alan eklenmez) — ikisi aynı "etiket yok".
      assert.equal(procSonuçNedeni({
        zamanAşıldı: arg[0] === "1", tamponAşıldı: arg[2] === "1", sinyalli: arg[4] === "1",
      }), beklenen ?? undefined);
    }
    for (const [komut, beklenen] of [
      ["PLAN win32 1", "taskkill"],
      ["PLAN linux 1", "group"],
      ["PLAN linux 0", "direct"],
    ]) {
      assert.equal(dene(komut).sahip, beklenen);
      const [ops, platform, detached] = komut.split(" ");
      void ops;
      assert.equal(procCleanupPlan(platform, detached === "1"), beklenen);
    }
  });
});

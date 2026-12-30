// Denetim-2 regresyonu: PE import sayfalama, export/PDB/fonksiyon/kaynak araçları.
// Fikstür: fixtures/static/sym.dll + sym.pdb (clang + lld-link ile üretilmiş).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { reaplus_pe_imports, reaplus_pe_sections } from "../dist/rea-domains/winpe/PeReader.js";
import { pdbButunlukKontrol } from "../dist/rea-domains/typedef/PdbReader.js";
import * as P from "../dist/rea-domains/static-plus/PeAraclari.js";

const kok = dirname(fileURLToPath(import.meta.url));
const dll = join(kok, "fixtures", "static", "sym.dll");
const pdb = join(kok, "fixtures", "static", "sym.pdb");
const k32 = "C:/Windows/System32/kernel32.dll";
const win = process.platform === "win32" && existsSync(k32);

describe("pe_exports / pe_functions / pdb_symbols", () => {
  it("export adları ve ordinaller", () => {
    const r = P.reaplus_pe_exports(dll);
    assert.deepEqual(r.exports.map((e) => [e.ordinal, e.ad]), [[1, "exported_add"], [2, "exported_mul"]]);
  });
  it("fonksiyon sınırları pdata + PDB adlarıyla", () => {
    const r = P.reaplus_pe_functions(dll);
    const m = r.fonksiyonlar.find((f) => f.ad === "local_mul");
    assert.ok(m && m.boyut > 0, JSON.stringify(r.fonksiyonlar));
  });
  it("PDB GUID doğrulanır, adres->ad çözülür", () => {
    const r = P.reaplus_pdb_symbols(dll, { filter: "local_mul" });
    assert.equal(r.pe_eslesmesi_dogrulandi, true);
    const a = P.reaplus_pdb_symbols(pdb, { address: "0x1032" });
    assert.equal(a.eslesme.ad, "local_mul");
    assert.equal(a.eslesme.ofset, 2);
  });
  it("yanlış GUID bütünlükten geçmez", () => {
    assert.equal(pdbButunlukKontrol(readFileSync(pdb), "00000000-0000-0000-0000-000000000000", 1), false);
  });
  it("kaynakları listeler ve çıkarır", () => {
    const out = mkdtempSync(join(tmpdir(), "rea-res-"));
    try {
      const r = P.reaplus_pe_resources_extract(dll, { out });
      assert.equal(r.yazilan, 1);
      assert.ok(readFileSync(r.kaynaklar[0].dosya).toString("latin1").startsWith("hello-resource"));
    } finally { rmSync(out, { recursive: true, force: true }); }
  });
  it("PE olmayan girdi reddedilir", () => {
    for (const fn of [P.reaplus_pe_exports, P.reaplus_pe_functions, P.reaplus_pe_resources_extract]) assert.equal(fn(pdb).ok, false);
  });
  it("uzun ad ve bayraklar bölüm tablosunda", () => {
    const s = reaplus_pe_sections(dll).bolumler.find((x) => x.ad === ".text");
    assert.ok(s.calisir && s.raw_boyut > 0 && s.entropi > 0);
  });
});

describe("gerçek sistem DLL'i", { skip: !win }, () => {
  it("kernel32: 200 sınırı bayrakla bildirilir, tüm DLL adları gelir", () => {
    const r = reaplus_pe_imports(k32);
    assert.equal(r.truncated, true);
    assert.ok(r.toplam > 200 && r.dlls.length > 10, `${r.toplam} ${r.dlls.length}`);
    const r2 = reaplus_pe_imports(k32, { offset: 200, limit: 5 });
    assert.equal(r2.fonksiyonlar.length, 5);
    assert.notEqual(r2.fonksiyonlar[0], r.fonksiyonlar[0]);
  });
  it("forwarder export", () => {
    const r = P.reaplus_pe_exports(k32, { filter: "AcquireSRWLockExclusive" });
    assert.match(r.exports[0].forwarder, /^NTDLL\./);
  });
  it("katalog imzalı dosya geçerli görünür", { timeout: 80_000 }, () => {
    const r = P.reaplus_authenticode_verify("C:/Windows/System32/notepad.exe");
    assert.equal(r.gecerli, true, JSON.stringify(r).slice(0, 300));
  });
});

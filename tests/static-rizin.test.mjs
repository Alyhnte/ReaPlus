// Denetim-2 regresyonu: cutter strings/disasm/decompile ve r2 callgraph/esil.
// rizin/radare2 yoksa ilgili blok atlanır.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as C from "../dist/rea-domains/cutter/CutterBridge.js";
import * as R from "../dist/rea-domains/r2plus/R2Plus.js";

const pe = join(dirname(fileURLToPath(import.meta.url)), "corpus", "real_tiny.exe");

describe("cutter", { skip: !C.cutterTamam(), timeout: 80_000 }, () => {
  it("strings boş dönmez", () => {
    const r = C.reaplus_cutter_strings(pe);
    assert.ok(r.ok && r.toplam > 0 && r.strings.length > 0, JSON.stringify(r).slice(0, 300));
  });
  it("decompile renk kodu içermez ve kaynağını söyler", () => {
    const f = C.reaplus_cutter_funcs(pe);
    const a = "0x" + f.fonksiyonlar[0].offset.toString(16);
    const r = C.reaplus_cutter_decompile(pe, a);
    assert.equal(r.ok, true, r.neden);
    assert.ok(!r.kod.includes("\x1b["));
    assert.ok(["pdg", "pdc", "r2-pdc", "pdf"].includes(r.kaynak));
    assert.equal(C.reaplus_cutter_caps().pdc, r.kaynak !== "pdf");
  });
  it("bilinmeyen ad anlamlı hata verir", () => {
    const r = C.reaplus_cutter_disasm(pe, "boyle_bir_fonksiyon_yok");
    assert.equal(r.ok, false);
    assert.match(r.neden, /bulunamadı/);
  });
});

describe("r2", { skip: !R.r2Tamam(), timeout: 80_000 }, () => {
  it("callgraph kenar üretir", () => {
    const r = R.reaplus_r2_callgraph(pe);
    assert.ok(r.ok && r.kenar_sayisi > 0, JSON.stringify(r).slice(0, 300));
  });
  it("esil yığın kurar (rsp/esp sıfır değil)", () => {
    const f = R.reaplus_r2_callgraph(pe).fonksiyonlar[0];
    const r = R.reaplus_r2_esil(pe, "0x" + f.addr.toString(16), 3);
    assert.equal(r.ok, true, r.neden);
    assert.ok((r.regs.rsp ?? r.regs.esp) > 0, JSON.stringify(r.regs));
  });
});

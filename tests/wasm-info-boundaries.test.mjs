// wasm-info-boundaries.test.mjs: P-09 / U-03 — kaydedilen boş koleksiyon vs
// bilinmeyen/kesik veri ayrımı. Deterministik bayt vektörleri (harici araç yok).
// Koş: node --test tests/wasm-info-boundaries.test.mjs tests/wasm-evm2.test.mjs tests/wasm.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_wasm_sections, reaplus_wasm_imports } from "../dist/rea-domains/wasm-evm/WasmInfo.js";
import { reaplus_evm_disasm } from "../dist/rea-domains/wasm-evm/EvmTools.js";
import { reaplus_evm_stats, reaplus_evm_selectors } from "../dist/rea-domains/wasm-evm/EvmInfo.js";
import { reaplus_wasm_exports } from "../dist/rea-domains/wasm-evm/WasmEvmBridge.js";

const b64 = (hex) => Buffer.from(hex, "hex").toString("base64");
// Geçerli v1 modül: tek type bölümü, SIFIR import.
const TEK_TIP_SIZ = b64("0061736d01000000010401600000");
// Bilinmeyen section id 13 (boş gövde): kimlik bilinmeli, sessizce atlanmamalı.
const BILINMEYEN_BOLUM = b64("0061736d010000000d00");

describe("P-09: kaydedilen boş koleksiyon başarılı sonuçtur", () => {
  it("importsuz geçerli modül ok:true, imports:[] döner", () => {
    const r = reaplus_wasm_imports(TEK_TIP_SIZ);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.details.imports, []);
    assert.equal(r.details.bolumSayisi, 1);
    assert.equal(r.details.recorded, true);
  });

  it("aynı modülün section listesi hâlâ ok:true", () => {
    const r = reaplus_wasm_sections(TEK_TIP_SIZ);
    assert.equal(r.ok, true);
    assert.equal(r.details.sections.length, 1);
    assert.deepEqual(r.details.exports, []);
  });

  it("bölümsüz başlık: import envanteri kaydedilmemiş, capability_unsupported", () => {
    const r = reaplus_wasm_imports(b64("0061736d01000000"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
    assert.match(r.reason, /envanter|bölüm/i);
  });
});

describe("U-03: bilinmeyen WASM bölümü açık unknown işareti taşır", () => {
  it("id 13 bilinmeyen olarak işaretlenir, listeden düşmez", () => {
    const r = reaplus_wasm_sections(BILINMEYEN_BOLUM);
    assert.equal(r.ok, true);
    assert.equal(r.details.sections.length, 1);
    assert.equal(r.details.sections[0].id, 13);
    assert.equal(r.details.sections[0].unknown, true);
    assert.deepEqual(r.details.bilinmeyenBolumler, [13]);
  });
});

describe("U-03: kesik PUSH operandı truncated işareti taşır", () => {
  it("PUSH1 verisiz: operand kısa ama truncated:true", () => {
    const r = reaplus_evm_disasm("0x60");
    assert.equal(r.ok, true);
    assert.equal(r.detay.ops.length, 1);
    assert.equal(r.detay.ops[0].ad, "PUSH1");
    assert.equal(r.detay.ops[0].operand, "0x");
    assert.equal(r.detay.ops[0].truncated, true);
    assert.equal(r.detay.truncatedOps, 1);
  });

  it("PUSH2 eksik veri: truncated:true", () => {
    const r = reaplus_evm_disasm("0x6161"); // PUSH2, yalnız 1 veri baytı
    assert.equal(r.detay.ops[0].ad, "PUSH2");
    assert.equal(r.detay.ops[0].operand, "0x61");
    assert.equal(r.detay.ops[0].truncated, true);
  });

  it("tam PUSH: truncated yok, sayaç 0", () => {
    const r = reaplus_evm_disasm("0x6000");
    assert.equal(r.detay.ops[0].truncated, undefined);
    assert.equal(r.detay.truncatedOps, 0);
  });

  it("reaplus_evm_stats kesik operand sayısını raporlar", () => {
    const r = reaplus_evm_stats("0x60");
    assert.equal(r.ok, true);
    assert.equal(r.details.pushSayisi, 1);
    assert.equal(r.details.truncatedOps, 1);
  });

  it("kesik operand seçici adayı olmaz", () => {
    const r = reaplus_evm_selectors("0x5b60");
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.adaylar, []);
    assert.equal(r.details.truncatedOps, 1);
    assert.equal(r.details.blokSayisi, 1);
  });
});

describe("P-09: boş ama geçerli WAT modülü", () => {
  it("(module) exportsuz ok:true, names:[]", () => {
    const r = reaplus_wasm_exports("(module)");
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.names, []);
  });
  it("boş metin hâlâ capability_unsupported", () => {
    const r = reaplus_wasm_exports("");
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

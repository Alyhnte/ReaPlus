// kuna-selection.test.mjs: WP-33-D - Kuna motor secimi (karar mantigi; analiz kosusu yok).
// Kos: node --test tests/kuna-selection.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_kuna_selection } from "../dist/rea-domains/providers/KunaProvider.js";

let DIR, FAKE_KUNA, PE, ELF;
before(() => {
  DIR = mkdtempSync(join(tmpdir(), "rea-kuna-sel-"));
  FAKE_KUNA = join(DIR, "kuna");
  writeFileSync(FAKE_KUNA, "fake kuna (varlik kontrolu icin)\n");
  PE = join(DIR, "hedef.exe");
  writeFileSync(PE, Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.alloc(126)]));
  ELF = join(DIR, "hedef.elf");
  writeFileSync(ELF, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(60)]));
});
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

describe("reaplus_kuna_selection", () => {
  it("PE hedef + kurulu Kuna => secilen kuna", () => {
    const r = reaplus_kuna_selection(PE, { REA_KUNA_BIN: FAKE_KUNA });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.kurulu, true);
    assert.equal(r.hedef_turu, "pe");
    assert.equal(r.secilen, "kuna");
  });

  it("PE hedef + Kuna yok => secilen fallback, motor ghidra", () => {
    const r = reaplus_kuna_selection(PE, { REA_KUNA_BIN: join(DIR, "yok-kuna") });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.kurulu, false);
    assert.equal(r.hedef_turu, "pe");
    assert.equal(r.secilen, "fallback");
    assert.equal(r.fallback_engine, "ghidra");
  });

  it("PE disi hedef + kurulu Kuna => undecided (format destegi iddia edilmez)", () => {
    const r = reaplus_kuna_selection(ELF, { REA_KUNA_BIN: FAKE_KUNA });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.hedef_turu, "elf");
    assert.equal(r.secilen, "undecided");
  });

  it("olmayan dosya => hedef_turu unknown + undecided (sahte karar yok)", () => {
    const r = reaplus_kuna_selection(join(DIR, "yok.exe"), { REA_KUNA_BIN: FAKE_KUNA });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.hedef_turu, "unknown");
    assert.equal(r.secilen, "undecided");
  });
});

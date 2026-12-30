// Denetim-2 regresyonu: Ghidra betik yolu cwd'den bağımsız, VT gövde özetiyle eşler.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { betikDizini, betikHataSatiri, ghidraFonksiyonFarki } from "../dist/rea-domains/ghidra/GhidraBridge.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

describe("ghidra betik yolu", () => {
  it("cwd depo dışındayken de betikleri bulur", () => {
    const onceki = process.cwd();
    process.chdir(tmpdir());
    try {
      for (const f of ["DumpFuncs.py", "RenameComment.py"]) assert.ok(existsSync(join(betikDizini(), f)), f);
    } finally { process.chdir(onceki); }
  });
  it("DefineType var olan DataTypeConflictHandler sabitini kullanır", () => {
    const t = readFileSync(join(root, "src/rea-domains/ghidra/scripts/DefineType.py"), "utf8");
    assert.ok(t.includes("DEFAULT_HANDLER") && !t.includes("DEFAULT_CONFLICT_HANDLER"));
  });
  it("ApplySignature imzayı argümandan değil JSON dosyasından okur", () => {
    const t = readFileSync(join(root, "src/rea-domains/ghidra/scripts/ApplySignature.py"), "utf8");
    assert.match(t, /girdi\["signature"\]/);
  });
  it("betik hata satırı log'dan çıkarılır", () => {
    assert.match(betikHataSatiri("INFO x\nException: Adreste fonksiyon yok: 0x10\n  at y"), /Adreste fonksiyon yok/);
  });
});

describe("ghidra_vt eşleme", () => {
  const f = (name, entry, size, hash) => ({ name, entry, size, hash });
  it("stripped ikilide aynı gövdeyi taşınmış sayar, ekle/sil üretmez", () => {
    const r = ghidraFonksiyonFarki([f("FUN_00401000", "00401000", 30, "aa")], [f("FUN_00401100", "00401100", 30, "aa")]);
    assert.deepEqual(r.ozet, { eklenen: 0, silinen: 0, degisen: 0, tasinan: 1 });
  });
  it("aynı adlı fonksiyonda gövde değişimi değişen sayılır", () => {
    const r = ghidraFonksiyonFarki([f("main", "1", 30, "aa")], [f("main", "1", 30, "bb")]);
    assert.equal(r.ozet.degisen, 1);
  });
});

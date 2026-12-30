// Denetim-2 regresyonu: Go pclntab/buildinfo, go.mod require, goresym (sahte araç),
// ROP gadget taraması, DWARF5 strx adları.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { reaplus_go_buildinfo, reaplus_go_funclines, reaplus_go_goresym, reaplus_go_module, reaplus_go_version, reaplus_pwn_gadgets } from "../dist/rea-domains/wasm-evm/GoPwnBridge.js";
import { reaplus_binary_gadgets, x86Coz } from "../dist/rea-domains/wasm-evm/Gadget.js";
import { reaplus_dwarf_ozet } from "../dist/rea-domains/typedef/DwarfReader.js";

const fx = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "static");
const d = mkdtempSync(join(tmpdir(), "rea-go-"));
const goBin = join(d, "ornek");
writeFileSync(goBin, gunzipSync(readFileSync(join(fx, "go_ornek.elf.gz"))));
after(() => rmSync(d, { recursive: true, force: true }));

describe("go", () => {
  it("funclines pclntab'dan ad, dosya, satır verir", () => {
    const r = reaplus_go_funclines(goBin, { filtre: "main.topla" });
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.esleme.map((e) => [e.fonksiyon, e.dosya, e.satir]), [["main.topla", "ornek/deneme/main.go", 7]]);
    assert.match(r.details.esleme[0].adres, /^0x4[0-9a-f]+$/);
  });
  it("buildinfo path satırını ve ayarları okur", () => {
    const r = reaplus_go_buildinfo(goBin);
    assert.equal(r.details.modul, "ornek/deneme");
    assert.equal(r.details.anaModul.yol, "ornek/deneme");
    assert.equal(r.details.ayarlar["-trimpath"], "true");
  });
  it("version dosya yolundan okunur", () => {
    assert.match(reaplus_go_version("", goBin).details.version, /^go1\.\d+/);
  });
  it("go.mod require ve replace", () => {
    const r = reaplus_go_module("module a/b\ngo 1.22\nrequire (\n\tx/y v1.0.0\n\tz/w v0.2.0 // indirect\n)\nreplace x/y => ../y\n");
    assert.deepEqual(r.details.require, [{ yol: "x/y", surum: "v1.0.0", dolayli: false }, { yol: "z/w", surum: "v0.2.0", dolayli: true }]);
    assert.deepEqual(r.details.replace, [{ eski: "x/y", yeni: "../y" }]);
  });
  it("goresym: -f yok, JSON ayrıştırılır", () => {
    const sahte = join(d, "goresym.mjs");
    writeFileSync(sahte, `const a=process.argv.slice(2); if(a.includes("-f"))process.exit(2);
console.log(JSON.stringify({Version:"1.22",UserFunctions:[{FullName:"main.main",Start:1,End:2}],StdFunctions:[]}));`);
    process.env.REA_GORESYM_BIN = sahte;
    try {
      const r = reaplus_go_goresym(goBin);
      assert.equal(r.ok, true, r.reason);
      assert.deepEqual(r.details.kullanici_fonksiyonlari, [{ ad: "main.main", start: 1, end: 2 }]);
    } finally { delete process.env.REA_GORESYM_BIN; }
  });
});

describe("gadget ve dwarf", () => {
  it("komut çözücü", () => {
    assert.equal(x86Coz(Buffer.from([0x41, 0x5f]), 0, true).metin, "pop r15");
    assert.equal(x86Coz(Buffer.from([0x48, 0x89, 0x44, 0x24, 0x08]), 0, true).metin, "mov [rsp + 0x8], rax");
    assert.equal(x86Coz(Buffer.from([0xff, 0xe0]), 0, true).metin, "jmp rax");
  });
  it("ELF'ten gadget tarar (binary_gadgets ve pwn_gadgets path)", () => {
    const r = reaplus_binary_gadgets(goBin, { filtre: "pop rax; ret" });
    assert.ok(r.details.gadgets.some((g) => g.text === "pop rax; ret"));
    assert.ok(reaplus_pwn_gadgets("", goBin).details.n > 10);
  });
  for (const v of [4, 5]) {
    it(`DWARF${v} fonksiyon adları`, () => {
      const r = reaplus_dwarf_ozet(join(fx, `dw${v}.elf`));
      assert.deepEqual([...r.fonksiyonAdlari].sort(), ["_start", "helper2", "main"]);
    });
  }
});

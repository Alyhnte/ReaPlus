// elf-phdr-bounds.test.mjs: P-07 — program header tablosunun ELF başlığı içine
// işaret etmesi durumunda uydurma PT_LOAD/NX/RELRO üretilmemesi (deterministik).
// Koş: node --test tests/elf-phdr-bounds.test.mjs tests/elf-layout.test.mjs
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_pwn_elf_layout } from "../dist/rea-domains/wasm-evm/GoPwnBridge.js";

const dir = mkdtempSync(join(tmpdir(), "elf-phdr-bounds-"));
after(() => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* temizlik */ } });

const PT_LOAD = 1, PF_R = 4;

function elf64({ phoff, phnum = 1, phentsize = 56, ehsize = 64, size = 128, gercekPhdr = false }) {
  const b = Buffer.alloc(size);
  b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46;
  b[4] = 2; b[5] = 1; b[6] = 1;
  b[8] = 1; // başlık içinden okunursa type@0 = PT_LOAD (uydurma satır)
  b.writeUInt16LE(2, 16);   // ET_EXEC
  b.writeUInt16LE(62, 18);
  b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(BigInt(phoff), 32);
  b.writeUInt16LE(ehsize, 52);
  b.writeUInt16LE(phentsize, 54);
  b.writeUInt16LE(phnum, 56);
  if (gercekPhdr) {
    b.writeUInt32LE(PT_LOAD, phoff);
    b.writeUInt32LE(PF_R, phoff + 4);
    b.writeBigUInt64LE(0n, phoff + 8);
    b.writeBigUInt64LE(0n, phoff + 32);
  }
  return b;
}

function elf32({ phoff, phnum = 1, phentsize = 32, ehsize = 52, size = 96 }) {
  const b = Buffer.alloc(size);
  b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46;
  b[4] = 1; b[5] = 1; b[6] = 1;
  b[8] = 1; // PT_LOAD baytı (e_ident alanı)
  b.writeUInt16LE(2, 16);
  b.writeUInt16LE(3, 18);
  b.writeUInt32LE(1, 20);
  b.writeUInt32LE(phoff, 28);
  b.writeUInt16LE(ehsize, 40);
  b.writeUInt16LE(phentsize, 42);
  b.writeUInt16LE(phnum, 44);
  return b;
}

const yaz = (ad, buf) => {
  const p = join(dir, ad);
  writeFileSync(p, buf);
  return p;
};

describe("P-07: program header tablosu ELF başlığının dışında olmalı", () => {
  it("ELF64 e_phoff=8 başlık içine işaret ederse ok:false", () => {
    // Eski davranış: tablo 8..64, dosya 128 bayt => sınır kontrolü geçer,
    // e_ident[8]=1 PT_LOAD olarak okunur ve loads=1 uydurulur.
    const r = reaplus_pwn_elf_layout(yaz("iceride64.elf", elf64({ phoff: 8 })));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
    assert.match(r.reason, /header/i);
  });

  it("ELF64 e_phoff=63 (ehsize-1) reddedilir", () => {
    const r = reaplus_pwn_elf_layout(yaz("sonda64.elf", elf64({ phoff: 63 })));
    assert.equal(r.ok, false);
    assert.match(r.reason, /header/i);
  });

  it("ELF64 e_phoff=64 (ehsize) hâlâ kabul edilir", () => {
    const r = reaplus_pwn_elf_layout(yaz("sinir64.elf", elf64({ phoff: 64, gercekPhdr: true })));
    assert.equal(r.ok, true);
    assert.equal(r.details.loads, 1);
  });

  it("ELF32 e_phoff=8 başlık içine işaret ederse ok:false", () => {
    const r = reaplus_pwn_elf_layout(yaz("iceride32.elf", elf32({ phoff: 8 })));
    assert.equal(r.ok, false);
    assert.match(r.reason, /header/i);
  });

  it("phnum=0 ve e_phoff=0 (program başlığı yok) dürüstçe kabul edilir", () => {
    const r = reaplus_pwn_elf_layout(yaz("phsiz.elf", elf64({ phoff: 0, phnum: 0, size: 64 })));
    assert.equal(r.ok, true);
    assert.equal(r.details.loads, 0);
  });
});

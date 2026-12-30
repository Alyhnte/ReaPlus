// WP-31-A: PE overlay/certificate/load-config, ELF notes/deps/unwind,
// Mach-O LC_FUNCTION_STARTS (deterministic byte fixtures; offline only).
// Run: npm run build && node --test tests/native-readers.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_pe_overlay } from "../dist/rea-domains/winpe/PeReader.js";
import { reaplus_pwn_elf_layout } from "../dist/rea-domains/wasm-evm/GoPwnBridge.js";
import { reaplus_macho_function_starts } from "../dist/rea-domains/apple/MachoBridge.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-native-readers-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });
const yaz = (name, buf) => { const p = join(dir, name); writeFileSync(p, buf); return p; };

// --- PE32+ fixture: 1 section (.text VA 0x1000 raw 0x200 size 0x100),
// overlay 32 bytes, certificate table (file offset) 16 bytes at EOF,
// load config dir at VA 0x1010 (file 0x210) with TimeDateStamp.
function peFixture() {
  const fileSize = 0x200 + 0x100 + 32 + 16;
  const b = Buffer.alloc(fileSize);
  b[0] = 0x4d; b[1] = 0x5a;
  b.writeUInt32LE(0x40, 0x3c);
  const pe = 0x40, coff = pe + 4, opt = coff + 20, sec = opt + 240;
  b.write("PE\0\0", pe, "ascii");
  b.writeUInt16LE(0x8664, coff);
  b.writeUInt16LE(1, coff + 2);
  b.writeUInt16LE(240, coff + 16);
  b.writeUInt16LE(0x20b, opt);
  // data directories (PE32+): cert index 4 at opt+112+32, loadcfg index 10 at +112+80
  b.writeUInt32LE(0x320, opt + 112 + 32); // cert file offset
  b.writeUInt32LE(16, opt + 112 + 36);
  b.writeUInt32LE(0x1010, opt + 112 + 80); // load config RVA
  b.writeUInt32LE(16, opt + 112 + 84);
  b.write(".text", sec, "ascii");
  b.writeUInt32LE(0x100, sec + 8);   // virtual size
  b.writeUInt32LE(0x1000, sec + 12); // virtual address
  b.writeUInt32LE(0x100, sec + 16);  // raw size
  b.writeUInt32LE(0x200, sec + 20);  // raw ptr
  // load config TimeDateStamp at VA 0x1010 -> file 0x210, +4
  b.writeUInt32LE(0x66000000, 0x210 + 4);
  // overlay bytes 0x300..0x320 = 'OVLY'...
  b.write("OVLY", 0x300, "ascii");
  // certificate at 0x320, size 16 -> ends exactly at EOF (0x330)
  b.writeUInt32LE(16, 0x320);       // dwLength
  b.writeUInt16LE(0x0200, 0x324);   // wRevision
  b.writeUInt16LE(0x0002, 0x326);   // wCertificateType PKCS7
  return b;
}

// --- ELF64 fixture: PT_LOAD whole file, PT_NOTE, PT_DYNAMIC (DT_NEEDED),
// PT_GNU_EH_FRAME with a minimal eh_frame_hdr (enc pcrel-sdata4/udata4/datarel-sdata4).
function elfFixture() {
  const eh = Buffer.alloc(4 + 4 + 4 + 2 * 8);
  eh[0] = 1; eh[1] = 0x1b; eh[2] = 0x03; eh[3] = 0x3b;
  eh.writeInt32LE(0x100, 4);    // eh_frame_ptr (pcrel, value not validated)
  eh.writeUInt32LE(2, 8);       // fde_count
  eh.writeInt32LE(0x1000, 12); eh.writeInt32LE(0x200, 16);
  eh.writeInt32LE(0x1010, 20); eh.writeInt32LE(0x210, 24);
  const noteName = Buffer.from("GNU\0", "ascii");
  const note = Buffer.alloc(12 + 8 + 4);
  note.writeUInt32LE(4, 0); note.writeUInt32LE(4, 4); note.writeUInt32LE(3, 8); // NT_GNU_BUILD_ID=3
  noteName.copy(note, 12);
  note.write("abcd", 20, "ascii");
  const strtab = Buffer.from("\0libfoo.so\0", "ascii");
  const dyn = Buffer.alloc(16 * 4);
  const setDyn = (i, tag, val) => { dyn.writeBigInt64LE(BigInt(tag), i * 16); dyn.writeBigUInt64LE(BigInt(val), i * 16 + 8); };
  setDyn(0, 1, 1);        // DT_NEEDED -> strtab offset 1
  setDyn(1, 5, 0x4000);   // DT_STRTAB (patched below)
  setDyn(2, 10, strtab.length); // DT_STRSZ
  setDyn(3, 0, 0);
  const headerSize = 64, phSize = 56, phnum = 4;
  const phoff = headerSize;
  const noteOff = phoff + phnum * phSize;
  const dynOff = noteOff + note.length;
  const ehOff = dynOff + dyn.length;
  const strOff = ehOff + eh.length;
  const total = strOff + strtab.length;
  const b = Buffer.alloc(total);
  b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46; b[4] = 2; b[5] = 1; b[6] = 1;
  b.writeUInt16LE(2, 16); b.writeUInt16LE(0x3e, 18);
  b.writeBigUInt64LE(BigInt(phoff), 32);
  b.writeUInt16LE(headerSize, 52); b.writeUInt16LE(phSize, 54); b.writeUInt16LE(phnum, 56);
  const ph = (i, type, off, va, filesz) => {
    const o = phoff + i * phSize;
    b.writeUInt32LE(type, o);
    b.writeBigUInt64LE(BigInt(off), o + 8);
    b.writeBigUInt64LE(BigInt(va), o + 16);
    b.writeBigUInt64LE(BigInt(va), o + 24);
    b.writeBigUInt64LE(BigInt(filesz), o + 32);
    b.writeBigUInt64LE(BigInt(filesz), o + 40);
  };
  ph(0, 1, 0, 0, total);            // PT_LOAD whole file, VA=file offset
  ph(1, 4, noteOff, noteOff, note.length); // PT_NOTE
  ph(2, 2, dynOff, dynOff, dyn.length);    // PT_DYNAMIC
  ph(3, 0x6474e550, ehOff, ehOff, eh.length); // PT_GNU_EH_FRAME
  note.copy(b, noteOff);
  dyn.copy(b, dynOff);
  eh.copy(b, ehOff);
  strtab.copy(b, strOff);
  // patch DT_STRTAB to actual strtab VA (= file offset under PT_LOAD identity)
  dyn.writeBigUInt64LE(BigInt(strOff), 1 * 16 + 8);
  dyn.copy(b, dynOff);
  return b;
}

function machoFixture() {
  // Thin 64-bit LE Mach-O, 1 load command LC_FUNCTION_STARTS (0x26) -> ULEB deltas
  const headerSize = 32;
  const cmdsize = 16;
  const dataOff = headerSize + cmdsize;
  const uleb = Buffer.from([0x40, 0x10, 0x05]);
  const total = dataOff + uleb.length;
  const b = Buffer.alloc(total);
  Buffer.from("cffaedfe", "hex").copy(b, 0);
  b.writeUInt32LE(0x0100000c, 4); // arm64
  b.writeUInt32LE(0, 8);
  b.writeUInt32LE(2, 12);
  b.writeUInt32LE(1, 16); // ncmds
  b.writeUInt32LE(cmdsize, 20);
  const c = headerSize;
  b.writeUInt32LE(0x26, c);
  b.writeUInt32LE(cmdsize, c + 4);
  b.writeUInt32LE(dataOff, c + 8);
  b.writeUInt32LE(uleb.length, c + 12);
  uleb.copy(b, dataOff);
  return b;
}

describe("PE overlay / certificate / load config", () => {
  it("reports overlay excluding the certificate table", () => {
    const r = reaplus_pe_overlay(yaz("a.exe", peFixture()));
    assert.equal(r.ok, true);
    assert.equal(r.details.overlay_offset, 0x300);
    assert.equal(r.details.certificate.present, true);
    assert.equal(r.details.certificate.type, 0x0002);
    assert.equal(r.details.load_config.present, true);
    assert.equal(r.details.load_config.timedatestamp, 0x66000000);
  });
  it("rejects a non-PE file", () => {
    assert.equal(reaplus_pe_overlay(yaz("x.bin", Buffer.from("nope"))).ok, false);
  });
});

describe("ELF notes, dependencies and unwind header", () => {
  it("layout carries notes, needed libraries and eh_frame_hdr facts", () => {
    const r = reaplus_pwn_elf_layout(yaz("a.elf", elfFixture()));
    assert.equal(r.ok, true);
    assert.ok(Array.isArray(r.details.notes), "notes list present");
    const gn = r.details.notes.find((n) => n.name === "GNU");
    assert.ok(gn, "GNU note present");
    assert.equal(gn.type, 3);
    assert.ok(r.details.needed.includes("libfoo.so"), `needed=${JSON.stringify(r.details.needed)}`);
    assert.equal(r.details.unwind.present, true);
    assert.equal(r.details.unwind.fde_count, 2);
  });
});

describe("Mach-O function starts", () => {
  it("decodes ULEB128 cumulative addresses", () => {
    const r = reaplus_macho_function_starts(yaz("a.macho", machoFixture()));
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.addresses, [0x40, 0x50, 0x55]);
    assert.equal(r.details.count, 3);
  });
  it("rejects a truncated function-starts stream honestly", () => {
    const bad = machoFixture();
    bad.writeUInt32LE(99, 32 + 12); // datasize beyond file
    const r = reaplus_macho_function_starts(yaz("b.macho", bad));
    assert.equal(r.ok, false);
  });
});

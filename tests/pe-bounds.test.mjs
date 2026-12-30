// pe-bounds.test.mjs: P-01/P-02/P-03 sınır hataları için deterministik bayt fixture'ları.
// Koş: node --test tests/pe-bounds.test.mjs tests/winpe.test.mjs
// Rust/TS birebir parity: REA_BOUNDS_BIN=<rea-bounds binary> env'i verilirse
// rust/rea-bounds stdio köprüsü çağrılır ve sonuçlar TS ile karşılaştırılır.
// Env yoksa TS golden iddiaları yine çalışır; köprü sessizce taklit edilmez.
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { peCstr, peImportSinir, peRvaCev, reaplus_pe_imports } from "../dist/rea-domains/winpe/PeReader.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CORPUS = join(ROOT, "tests", "corpus", "mini_pe_x64.exe");
let DIR;

// rust/rea-bounds/src/lib.rs::tests::fixture ile BİREBİR aynı düzen.
function makePe(size, impRva, nullessName = false) {
  const b = Buffer.alloc(0x800);
  b.write("MZ", 0, "latin1");
  b.writeUInt32LE(0x80, 0x3c);
  b.write("PE\0\0", 0x80, "latin1");
  b.writeUInt16LE(0x8664, 0x84); // machine
  b.writeUInt16LE(2, 0x86); // nsec
  b.writeUInt16LE(240, 0x84 + 16); // SizeOfOptionalHeader (gerçek)
  const opt = 0x98;
  b.writeUInt16LE(0x20b, opt); // PE32+
  b.writeUInt32LE(impRva, opt + 120);
  b.writeUInt32LE(size, opt + 124);
  const sec = opt + 240;
  for (const [i, va, rp] of [[0, 0x1000, 0x200], [1, 0x2000, 0x400]]) {
    const o = sec + i * 40;
    b.write(i === 0 ? ".text\0" : ".rdata", o, "latin1");
    b.writeUInt32LE(0x1000, o + 8); // VirtualSize 0x1000
    b.writeUInt32LE(va, o + 12);
    b.writeUInt32LE(0x200, o + 16); // SizeOfRawData 0x200
    b.writeUInt32LE(rp, o + 20);
  }
  // Descriptor #1 @0x200 -> "a.dll" @RVA 0x2100, thunk @RVA 0x1040.
  b.writeUInt32LE(0x1040, 0x200);
  b.writeUInt32LE(0x2100, 0x200 + 12);
  b.writeUInt32LE(0x1040, 0x200 + 16);
  // Descriptor #2 @0x214 -> "b.dll" @RVA 0x2110. @0x228 null descriptor.
  b.writeUInt32LE(0x2110, 0x214 + 12);
  b.writeBigUInt64LE(0x1060n, 0x240); // thunk -> hint/name @RVA 0x1060
  b.writeBigUInt64LE(0n, 0x248);
  b.writeUInt16LE(0, 0x260); // hint
  b.write("ExitProcess\0", 0x262, "latin1");
  if (nullessName) b.fill(0x41, 0x500, 0x800); // NUL'suz, sonlandırılmamış adlar
  else {
    b.write("a.dll\0", 0x500, "latin1");
    b.write("b.dll\0", 0x510, "latin1");
  }
  b.writeUInt32LE(0x2050, 0x400 + 12); // decoy descriptor -> "evil.dll" @0x450
  b.write("evil.dll\0", 0x450, "latin1");
  return b;
}

// peRvaCev doğrudan çağrısı için yalnızca bölüm tablosu dolu tampon.
function sectionTable() {
  const b = Buffer.alloc(0x800);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  for (const [i, va, rp] of [[0, 0x1000, 0x200], [1, 0x2000, 0x400]]) {
    const o = 0x188 + i * 40;
    dv.setUint32(o + 8, 0x1000, true);
    dv.setUint32(o + 12, va, true);
    dv.setUint32(o + 16, 0x200, true);
    dv.setUint32(o + 20, rp, true);
  }
  return { b, dv };
}

const dosya = (ad, buf) => {
  const p = join(DIR, ad);
  writeFileSync(p, buf);
  return p;
};

before(() => {
  DIR = mkdtempSync(join(tmpdir(), "pe-bounds-"));
});

describe("P-02: RVA yalnızca ham bölüm baytlarına çözülür", () => {
  const baslik = { nsec: 2, secOff: 0x188 };
  it("0x1013 -> 0x213; sanal kuyruk 0x1200 -> -1", () => {
    const { b, dv } = sectionTable();
    assert.equal(peRvaCev(b, dv, baslik, 0x1013), 0x213);
    assert.equal(peRvaCev(b, dv, baslik, 0x1200), -1);
    assert.equal(peRvaCev(b, dv, baslik, 0x1fff), -1);
    assert.equal(peRvaCev(b, dv, baslik, 0x2050), 0x450);
  });
  it("sanal kuyruktaki import RVA decoy DLL okutmaz", () => {
    const p = dosya("tail.exe", makePe(40, 0x1200));
    const r = reaplus_pe_imports(p);
    assert.equal(r.ok, true);
    assert.deepEqual(r.dlls, []);
    assert.equal(r.sayi, 0);
  });
});

describe("P-01: import dizini Size yürüyüşü sınırlar", () => {
  it("Size/descriptor sınırı bildirilen boyuttan gelir", () => {
    assert.equal(peImportSinir(10), 1);
    assert.equal(peImportSinir(20), 1);
    assert.equal(peImportSinir(40), 2);
    assert.equal(peImportSinir(4294967295), 64);
  });
  it("Size=20 iken ikinci descriptor DLL olarak okunmaz", () => {
    const p = dosya("size20.exe", makePe(20, 0x1000));
    const r = reaplus_pe_imports(p);
    assert.equal(r.ok, true);
    assert.deepEqual(r.dlls, ["a.dll"]);
    assert.ok(r.fonksiyonlar.includes("a.dll!ExitProcess"));
  });
  it("Size=60 iken null descriptor yürüyüşü durdurur", () => {
    const p = dosya("size60.exe", makePe(60, 0x1000));
    const r = reaplus_pe_imports(p);
    assert.deepEqual(r.dlls, ["a.dll", "b.dll"]); // k=2 null -> break
  });
  it("gerçek corpus PE (Size=40) hâlâ kernel32!ExitProcess verir", () => {
    const r = reaplus_pe_imports(CORPUS);
    assert.equal(r.ok, true);
    assert.ok(r.dlls.includes("kernel32.dll"));
    assert.ok(r.fonksiyonlar.includes("kernel32.dll!ExitProcess"));
  });
});

describe("P-03: CSTR NUL ve uzunluk sınırı", () => {
  it("NUL'da durur; NUL'suz 1 MiB ad boş döner", () => {
    const kucuk = Buffer.alloc(64, 0x41);
    kucuk[16] = 0;
    assert.equal(peCstr(kucuk, 0), "A".repeat(16));
    const buyuk = Buffer.alloc(1024 * 1024 + 512, 0x41);
    assert.equal(peCstr(buyuk, 0), "");
    assert.equal(peCstr(buyuk, buyuk.length), "");
  });
  it("NUL'suz DLL adı listeye girmez", () => {
    const p = dosya("nonul.exe", makePe(40, 0x1000, true));
    const r = reaplus_pe_imports(p);
    assert.equal(r.ok, true);
    assert.deepEqual(r.dlls, []);
    assert.deepEqual(r.fonksiyonlar, []);
    assert.equal(r.sayi, 0);
  });
});

describe("Rust/TS bridge parity (REA_BOUNDS_BIN)", () => {
  it("aynı fixture için Rust ve TS sonuçları eşleşir", (t) => {
    const bin = process.env.REA_BOUNDS_BIN;
    if (!bin) {
      t.diagnostic("REA_BOUNDS_BIN tanımlı değil: stdio köprüsü çalıştırılmadı; TS golden iddiaları geçerli.");
      return;
    }
    assert.ok(existsSync(bin), `REA_BOUNDS_BIN bulunamadı: ${bin}`);
    const rust = (cmd) => {
      const out = execFileSync(bin, { input: `${cmd}\n`, encoding: "utf8", timeout: 15_000 });
      return JSON.parse(out.trim().split(/\r?\n/).pop());
    };
    for (const [ad, buf] of [["size20.exe", makePe(20, 0x1000)], ["tail.exe", makePe(40, 0x1200)], ["nonul.exe", makePe(40, 0x1000, true)]]) {
      const p = dosya(`parity-${ad}`, buf);
      const r = rust(`IMP ${p}`);
      const ts = reaplus_pe_imports(p);
      assert.deepEqual(r.dlls, ts.dlls, `${ad} dlls`);
      assert.deepEqual(r.functions, ts.fonksiyonlar, `${ad} functions`);
      assert.equal(r.sayi, ts.sayi, `${ad} sayi`);
    }
    const p = dosya("parity-rva.exe", makePe(40, 0x1000));
    const { b, dv } = sectionTable();
    assert.equal(rust(`RVA ${p} 4115`).rva, peRvaCev(b, dv, { nsec: 2, secOff: 0x188 }, 0x1013));
    assert.equal(rust(`RVA ${p} 4608`).rva, -1); // 0x1200 sanal kuyruk
    for (const size of [10, 20, 40, 4294967295]) {
      assert.equal(rust(`LIMIT ${size}`).value, peImportSinir(size), `LIMIT ${size}`);
    }
  });
});

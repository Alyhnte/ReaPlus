// reaplus_pyinstaller_extract: sentetik CArchive + PYZ (gerçek PyInstaller düzeni).
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";
import { guvenliAd, reaplus_pyinstaller_extract } from "../dist/rea-domains/static-plus/PyInstaller.js";

const d = mkdtempSync(join(tmpdir(), "rea-pyi-"));
after(() => rmSync(d, { recursive: true, force: true }));
const be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32LE(n); return Buffer.concat([Buffer.from("i"), b]); };

function arsiv() {
  const magic = Buffer.from("cb0d0d0a", "hex");
  const modul = deflateSync(Buffer.from("MODULKODU"));
  // TOC: [("paket", (1, 12, len))]
  const toc = Buffer.concat([Buffer.from("["), Buffer.from([1, 0, 0, 0]), Buffer.from(")\x02z\x05paket"), Buffer.from(")\x03"), i32(1), i32(12), i32(modul.length)]);
  const pyz = Buffer.concat([Buffer.from("PYZ\0"), magic, be(12 + modul.length), modul, toc]);
  const girdiler = [["PYZ.pyz", "z", pyz], ["betik", "s", Buffer.from("BETIKKODU")], ["../../kacak", "b", Buffer.from("x")]];
  const veriler = [], kayitlar = [];
  let ofs = 0;
  for (const [ad, tur, ham] of girdiler) {
    const v = deflateSync(ham);
    const adB = Buffer.from(`${ad}\0`);
    kayitlar.push(Buffer.concat([be(18 + adB.length), be(ofs), be(v.length), be(ham.length), Buffer.from([1, tur.charCodeAt(0)]), adB]));
    veriler.push(v);
    ofs += v.length;
  }
  const govde = Buffer.concat(veriler), tablo = Buffer.concat(kayitlar);
  const lib = Buffer.alloc(64); lib.write("python312.dll");
  const cookie = Buffer.concat([Buffer.from("4d45490c0b0a0b0e", "hex"), be(govde.length + tablo.length + 88), be(govde.length), be(tablo.length), be(312), lib]);
  return Buffer.concat([Buffer.from("MZ onyukleyici"), govde, tablo, cookie]);
}

describe("pyinstaller_extract", () => {
  const exe = join(d, "a.exe");
  writeFileSync(exe, arsiv());
  it("listeler; out yokken yazmaz", () => {
    const r = reaplus_pyinstaller_extract(exe);
    assert.equal(r.python, "3.12");
    assert.equal(r.yazilan, 0);
    assert.deepEqual(r.girdiler.map((g) => g.ad), ["PYZ.pyz", "betik.pyc", "../../kacak", "PYZ/paket/__init__.pyc"]);
  });
  it("çıkarır: pyc başlığı eklenir, dizin kaçışı engellenir", () => {
    const out = join(d, "cikti");
    const r = reaplus_pyinstaller_extract(exe, { out });
    assert.equal(r.yazilan, 4, r.uyarilar.join());
    const pyc = readFileSync(join(out, "PYZ", "paket", "__init__.pyc"));
    assert.equal(pyc.subarray(0, 4).toString("hex"), "cb0d0d0a");
    assert.equal(pyc.subarray(16).toString(), "MODULKODU");
    assert.equal(readFileSync(join(out, "betik.pyc")).subarray(16).toString(), "BETIKKODU");
    assert.ok(existsSync(join(out, "kacak")));
    assert.equal(guvenliAd("C:\\x\\..\\con.txt"), "C_/x/_con.txt");
  });
  it("cookie yoksa dürüst hata", () => {
    const p = join(d, "b.exe");
    writeFileSync(p, "MZ duz");
    assert.equal(reaplus_pyinstaller_extract(p).ok, false);
  });
});

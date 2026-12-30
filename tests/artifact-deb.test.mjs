// artifact-deb.test.mjs: WP-30-A — .deb(ar+tar) ve macOS flat .pkg(xar)
// çevrimdışı envanteri. Fixture'lar test içinde üretilir; gerçek paket/kurulum yok.
// Koş: node --test tests/artifact-deb.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_deb_inspect, reaplus_pkg_inspect } from "../dist/rea-domains/artifact/DebPkgTools.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-artifact-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

const alan = (v, n) => { const b = Buffer.alloc(n, 0x20); Buffer.from(v).copy(b, 0); return b; };
function arUye(ad, veri) {
  const h = Buffer.concat([
    alan(ad, 16), alan("0", 12), alan("0", 6), alan("0", 6),
    alan("100644", 8), alan(String(veri.length), 10), Buffer.from("`\n"),
  ]);
  const pad = veri.length % 2 ? Buffer.from([0]) : Buffer.alloc(0);
  return Buffer.concat([h, veri, pad]);
}
function tarGirdi(ad, veri) {
  const h = Buffer.alloc(512);
  Buffer.from(ad).copy(h, 0);
  h.write("0000644\0", 100);
  h.write("0000000\0", 108);
  h.write("0000000\0", 116);
  h.write(`${veri.length.toString(8).padStart(11, "0")}\0`, 124);
  h.write("        ", 148);
  h[156] = 0x30;
  h.write("ustar\0", 257);
  h.write("00", 263);
  const pad = Buffer.alloc((512 - (veri.length % 512)) % 512);
  return Buffer.concat([h, veri, pad]);
}
const TOC_XML = Buffer.from(
  '<?xml version="1.0"?><xar><toc><checksum style="none"></checksum>' +
  '<file id="1"><name>Payload</name><type>file</type><length>12</length></file>' +
  '<file id="2"><name>Scripts</name><type>directory</type></file>' +
  '<file id="3"><name>PackageInfo</name><type>file</type><length>34</length></file></toc></xar>',
);
function deb() {
  const control = Buffer.concat([
    tarGirdi("./control", Buffer.from("Package: ornek\nVersion: 1.0\n")),
    tarGirdi("./preinst", Buffer.from("#!/bin/sh\n")),
  ]);
  return Buffer.concat([
    Buffer.from("!<arch>\n"),
    arUye("debian-binary", Buffer.from("2.0\n")),
    arUye("control.tar", control),
    arUye("data.tar", tarGirdi("./usr/bin/ornek", Buffer.from("binary"))),
  ]);
}
function pkg() {
  const toc = deflateSync(TOC_XML);
  const h = Buffer.alloc(28);
  h.write("xar!", 0, "ascii");
  h.writeUInt16BE(28, 4);
  h.writeUInt16BE(1, 6);
  h.writeBigUInt64BE(BigInt(toc.length), 8);
  h.writeBigUInt64BE(BigInt(TOC_XML.length), 16);
  h.writeUInt32BE(0, 24);
  return Buffer.concat([h, toc, Buffer.from("heap-data")]);
}
function pkgHam(xmlBuf, uncompressedOverride) {
  const toc = deflateSync(xmlBuf);
  const h = Buffer.alloc(28);
  h.write("xar!", 0, "ascii");
  h.writeUInt16BE(28, 4);
  h.writeUInt16BE(1, 6);
  h.writeBigUInt64BE(BigInt(toc.length), 8);
  h.writeBigUInt64BE(BigInt(uncompressedOverride ?? xmlBuf.length), 16);
  h.writeUInt32BE(0, 24);
  return Buffer.concat([h, toc, Buffer.from("heap-data")]);
}
const yaz = (ad, buf) => { const p = join(DIR, ad); writeFileSync(p, buf); return p; };

describe("reaplus_deb_inspect (ar + control.tar)", () => {
  it("geçerli deb üyeleri ve kontrol dosyalarını raporlar", () => {
    const r = reaplus_deb_inspect(yaz("gecerli.deb", deb()));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_deb_inspect");
    assert.equal(r.details.magic, "!<arch>\n");
    assert.equal(r.details.debian_binary, "2.0\n");
    assert.equal(r.details.control, "control.tar");
    assert.equal(r.details.data, "data.tar");
    assert.equal(r.details.members.length, 3);
    assert.equal(r.details.members[0].name, "debian-binary");
    assert.equal(r.details.members[0].size, 4);
    assert.equal(r.details.members[0].offset, 8);
    assert.deepEqual(r.details.control_files, ["./control", "./preinst"]);
  });

  it("kesik arşiv ve yanlış magic capability_unsupported döner", () => {
    const kesik = reaplus_deb_inspect(yaz("kesik.deb", deb().subarray(0, 20)));
    assert.equal(kesik.ok, false);
    assert.equal(kesik.code, "capability_unsupported");
    const yanlis = reaplus_deb_inspect(yaz("yanlis.deb", Buffer.from("bu bir deb degil")));
    assert.equal(yanlis.ok, false);
    assert.equal(yanlis.code, "capability_unsupported");
  });
});

describe("reaplus_pkg_inspect (xar)", () => {
  it("geçerli xar başlığı ve TOC üyeleri okunur", () => {
    const r = reaplus_pkg_inspect(yaz("gecerli.pkg", pkg()));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_pkg_inspect");
    assert.equal(r.details.magic, "xar!");
    assert.equal(r.details.header_size, 28);
    assert.equal(r.details.version, 1);
    assert.equal(r.details.checksum_algorithm, 0);
    assert.equal(r.details.toc_offset, 28);
    assert.equal(r.details.members.length, 3);
    assert.deepEqual(r.details.members.map((m) => m.name), ["Payload", "Scripts", "PackageInfo"]);
    assert.equal(r.details.members[0].kind, "file");
    assert.equal(r.details.members[0].length, 12);
  });

  it("TOC XML varliklari cozulur (&amp;)", () => {
    const xml = Buffer.from('<?xml version="1.0"?><xar><toc><file id="1"><name>A &amp; B</name><type>file</type><length>3</length></file></toc></xar>');
    const r = reaplus_pkg_inspect(yaz("varlik.pkg", pkgHam(xml)));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.members[0].name, "A & B");
  });

  it("asiri buyuk uncompressed TOC boyutu sinirsiz inflate edilmez", () => {
    const r = reaplus_pkg_inspect(yaz("sisme.pkg", pkgHam(TOC_XML, 200 * 1024 * 1024)));
    assert.equal(r.ok, false, JSON.stringify(r));
    assert.equal(r.code, "capability_unsupported");
  });

  it("kesik başlık ve yanlış magic capability_unsupported döner", () => {
    const kesik = reaplus_pkg_inspect(yaz("kesik.pkg", pkg().subarray(0, 10)));
    assert.equal(kesik.ok, false);
    assert.equal(kesik.code, "capability_unsupported");
    const yanlis = reaplus_pkg_inspect(yaz("yanlis.pkg", Buffer.from("XAR! degil")));
    assert.equal(yanlis.ok, false);
    assert.equal(yanlis.code, "capability_unsupported");
  });
});

describe("Rust ↔ TS parity (REA_FORMATS_BIN)", () => {
  it("aynı fixture için Rust ve TS envanteri eşleşir", (t) => {
    const bin = process.env.REA_FORMATS_BIN;
    if (!bin) {
      t.diagnostic("REA_FORMATS_BIN yok: Rust parity köprüsü çalıştırılmadı; TS golden testleri geçerli.");
      return;
    }
    assert.ok(existsSync(bin), `REA_FORMATS_BIN bulunamadı: ${bin}`);
    const rust = (komut) => JSON.parse(execFileSync(bin, { input: `${komut}\n`, encoding: "utf8", timeout: 15_000 }));

    const debYol = yaz("parity.deb", deb());
    assert.deepEqual(rust(`DEB ${debYol}`).details, reaplus_deb_inspect(debYol).details);

    const pkgYol = yaz("parity.pkg", pkg());
    const tocYol = yaz("parity.toc", TOC_XML); // TS zlib ile açılmış TOC
    assert.deepEqual(rust(`XARTOC ${pkgYol} ${tocYol}`).details, reaplus_pkg_inspect(pkgYol).details);
  });
});

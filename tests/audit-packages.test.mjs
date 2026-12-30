// Denetim regresyonları (firmware/paket): fixtures/firmware gerçek mksquashfs ve
// dpkg-deb çıktılarıdır (WSL Ubuntu'da üretildi).
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { gzipSync, crc32 } from "node:zlib";
import { mcpBaglan } from "./helpers/mcp.mjs";

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "firmware");
const xz = spawnSync("xz", ["--version"]).status === 0;
const sha = (b) => createHash("sha256").update(b).digest("hex");
const BIG = Buffer.from(Array.from({ length: 300000 }, (_, i) => (i * 7) % 251));

let dir, mcp;
before(async () => { dir = mkdtempSync(join(tmpdir(), "rea-audit-pkg-")); mcp = await mcpBaglan(); });
after(async () => { await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });
const cagir = async (ad, args) => { const r = await mcp.cagir(ad, args); assert.equal(r.isError, false, r.metin); return r.govde; };

function zip(girdiler) {
  const yerel = [], merkez = [];
  let off = 0;
  for (const [ad, veri] of girdiler) {
    const n = Buffer.from(ad), d = Buffer.from(veri);
    const l = Buffer.alloc(30); l.writeUInt32LE(0x04034b50, 0); l.writeUInt32LE(crc32(d) >>> 0, 14); l.writeUInt32LE(d.length, 18); l.writeUInt32LE(d.length, 22); l.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt32LE(crc32(d) >>> 0, 16); c.writeUInt32LE(d.length, 20); c.writeUInt32LE(d.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(off, 42);
    yerel.push(l, n, d); merkez.push(c, n); off += 30 + n.length + d.length;
  }
  const cd = Buffer.concat(merkez);
  const e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(girdiler.length, 8); e.writeUInt16LE(girdiler.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
  return Buffer.concat([...yerel, cd, e]);
}

describe("firmware", () => {
  for (const c of ["gzip", "zstd", "xz"]) {
    it(`squashfs ${c}: ağaç listesi ve blok+fragment çıkarma`, { skip: c === "xz" && !xz && "xz yok" }, async () => {
      const g = await cagir("reaplus_firmware_fs_inspect", { path: join(FIX, `${c}.sqsh`), extract_path: "/bin/big" });
      const sq = g.details.parsers.find((p) => p.format === "squashfs");
      assert.deepEqual(sq.entries.map((e) => e.path), ["bin", "bin/big", "bin/pw", "etc", "etc/passwd"], sq.listing_error);
      assert.equal(sq.entries[2].link_target, "../etc/passwd");
      assert.equal(sq.entries[1].mode, "04755");
      // İlk 256 KiB: iki tam 128 KiB blok; küçük dosya fragment'tan gelir.
      assert.equal(sq.extracted_member.sha256, sha(BIG.subarray(0, 262144)));
      const p = await cagir("reaplus_firmware_fs_inspect", { path: join(FIX, `${c}.sqsh`), extract_path: "etc/passwd" });
      assert.equal(p.details.parsers[0].extracted_member.utf8_preview, "root:x:0:0\n");
    });
  }
  it("cpio üyesi çıkarılır, bulunamayan üye bildirilir", async () => {
    const kayit = (ad, veri, mode = 0o100644) => {
      const h = "070701" + [1, mode, 0, 0, 1, 0, veri.length, 0, 0, 0, 0, ad.length + 1, 0].map((x) => x.toString(16).padStart(8, "0")).join("");
      const bas = Buffer.from(`${h}${ad}\0`);
      return Buffer.concat([bas, Buffer.alloc((4 - (bas.length % 4)) % 4), veri, Buffer.alloc((4 - (veri.length % 4)) % 4)]);
    };
    const f = join(dir, "i.cpio.gz");
    writeFileSync(f, gzipSync(Buffer.concat([kayit("etc/x", Buffer.from("merhaba")), kayit("TRAILER!!!", Buffer.alloc(0), 0)])));
    const g = await cagir("reaplus_firmware_fs_inspect", { path: f, extract_path: "etc/x" });
    assert.equal(g.details.parsers[0].extracted_member.utf8_preview, "merhaba");
    const yok = await cagir("reaplus_firmware_fs_inspect", { path: f, extract_path: "etc/yok" });
    assert.match(yok.details.extract_error, /bulunamadı/);
  });
  it("handoff dosyayı doğrular; caps her platformda rapor döner", async () => {
    const f = join(FIX, "gzip.sqsh");
    const h = await cagir("reaplus_firmware_handoff", { path: f, neden: "linux gerekir" });
    assert.ok(h.details.detected_formats.includes("squashfs") && h.details.sha256.length === 64);
    assert.equal((await mcp.cagir("reaplus_firmware_handoff", { path: join(dir, "yok.bin"), neden: "x" })).isError, true);
    const caps = await cagir("reaplus_firmware_caps", {});
    assert.equal(caps.details.platform, process.platform);
    assert.equal(typeof caps.details.extraction_available, "boolean");
  });
});

describe("paketler", () => {
  for (const c of ["gzip", "zstd", "xz"]) {
    it(`deb ${c}: control alanları ve betikler`, { skip: c === "xz" && !xz && "xz yok" }, async () => {
      const g = await cagir("reaplus_deb_inspect", { path: join(FIX, `${c}.deb`) });
      assert.equal(g.details.control_fields?.Package, "rea-fix", g.details.note);
      assert.deepEqual(g.details.maintainer_scripts, ["postinst"]);
    });
  }
  it("vsix: package.json giriş noktaları ve katkılar", async () => {
    const f = join(dir, "e.vsix");
    writeFileSync(f, zip([
      ["extension.vsixmanifest", '<PackageManifest><Metadata><Identity Id="e" Version="1.0.0" Publisher="p"/></Metadata></PackageManifest>'],
      ["extension/package.json", JSON.stringify({ name: "e", main: "./out/ext.js", activationEvents: ["*"], contributes: { commands: [{ command: "e.run" }] } })],
    ]));
    const g = await cagir("reaplus_vsix_inspect", { path: f });
    assert.deepEqual(g.details.entrypoints, ["./out/ext.js"]);
    assert.deepEqual(g.details.package_json.activation_events, ["*"]);
    assert.deepEqual(g.details.package_json.commands, ["e.run"]);
  });
  it("oci: bozuk katman verified=false yapar", async () => {
    const d = join(dir, "oci"), blobs = join(d, "blobs", "sha256");
    mkdirSync(blobs, { recursive: true });
    const koy = (veri, mediaType) => { writeFileSync(join(blobs, sha(veri)), veri); return { mediaType, digest: `sha256:${sha(veri)}`, size: veri.length }; };
    const config = koy(Buffer.from("{}"), "c"), layer = koy(Buffer.from("katman"), "l");
    const manifest = koy(Buffer.from(JSON.stringify({ config, layers: [layer] })), "m");
    writeFileSync(join(d, "oci-layout"), '{"imageLayoutVersion":"1.0.0"}');
    writeFileSync(join(d, "index.json"), JSON.stringify({ manifests: [manifest] }));
    const iyi = await cagir("reaplus_oci_inspect", { path: d });
    assert.equal(iyi.details.verified_all, true);
    assert.equal(iyi.details.blobs.length, 3);
    writeFileSync(join(blobs, layer.digest.slice(7)), "bozuk!");
    const kotu = await cagir("reaplus_oci_inspect", { path: d });
    assert.equal(kotu.details.manifests[0].verified, false);
    assert.equal(kotu.details.blobs.find((b) => b.role === "layer").verified, false);
  });
});

// WP-30-B: VSIX and OCI layout offline inventory (deterministic fixtures).
// Run: npm run build && node --test tests/artifact-vsix-oci.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { reaplus_vsix_inspect, reaplus_oci_inspect } from "../dist/rea-domains/artifact/VsixOciTools.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-vsix-oci-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

// Minimal deterministic ZIP writer (stored + optional deflate entry).
function zipOlustur(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    const data = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, "utf8");
    const method = e.deflate ? 8 : 0;
    const stored = e.deflate ? deflateRawSync(data) : data;
    const crcTable = [];
    let crc = 0xffffffff;
    // small CRC32
    for (const byte of data) {
      crc ^= byte;
      for (let k = 0; k < 8; k++) crc = (crc & 1) ? (0xedb88320 ^ (crc >>> 1)) : (crc >>> 1);
    }
    crc = (crc ^ 0xffffffff) >>> 0;
    void crcTable;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x800, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(stored.length, 18);
    lh.writeUInt32LE(data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    locals.push(lh, name, stored);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x800, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(stored.length, 20);
    ch.writeUInt32LE(data.length, 24);
    ch.writeUInt16LE(name.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, name);
    offset += lh.length + name.length + stored.length;
  }
  const cdStart = offset;
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(cdStart, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

const MANIFEST = `<?xml version="1.0" encoding="utf-8"?>
<PackageManifest xmlns="http://schemas.microsoft.com/vsx/manifest">
  <Metadata>
    <Identity Id="acme.demo" Version="1.2.3" Publisher="Acme" />
  </Metadata>
  <Installation>
    <InstallationTarget Id="Microsoft.VisualStudio.Community" Version="[17.0,18.0)" />
  </Installation>
  <Assets>
    <Asset Type="Microsoft.ComponentModel.Composition" Path="catalog.json" />
    <Asset Type="native-binary" Path="bin/native.dll" />
  </Assets>
  <Entrypoints>
    <Entrypoint Id="main" />
  </Entrypoints>
</PackageManifest>`;

describe("VSIX offline inventory", () => {
  it("reads manifest identity, targets and entries", () => {
    const p = join(dir, "demo.vsix");
    writeFileSync(p, zipOlustur([
      { name: "extension.vsixmanifest", data: MANIFEST },
      { name: "extension/package.json", data: "{}" },
      { name: "bin/native.dll", data: Buffer.from([0x4d, 0x5a]) },
    ]));
    const r = reaplus_vsix_inspect(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.identity.id, "acme.demo");
    assert.equal(r.details.identity.version, "1.2.3");
    assert.equal(r.details.identity.publisher, "Acme");
    assert.equal(r.details.entries.length, 3);
    assert.ok(r.details.native_members.includes("bin/native.dll"));
  });

  it("handles a prefixed manifest namespace", () => {
    const ns = MANIFEST.replace("<PackageManifest", '<vs:PackageManifest xmlns:vs="http://schemas.microsoft.com/vsx/manifest"')
      .replace(/<\/(PackageManifest|Metadata|Installation|Assets|Entrypoints)>/g, (m) => `</vs:${m.slice(2)}`);
    const p = join(dir, "prefixed.vsix");
    writeFileSync(p, zipOlustur([{ name: "extension.vsixmanifest", data: ns }]));
    const r = reaplus_vsix_inspect(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.identity.id, "acme.demo");
  });

  it("rejects a zip without a manifest honestly", () => {
    const p = join(dir, "nomanifest.vsix");
    writeFileSync(p, zipOlustur([{ name: "readme.txt", data: "hi" }]));
    const r = reaplus_vsix_inspect(p);
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });

  it("rejects non-zip bytes", () => {
    const p = join(dir, "fake.vsix");
    writeFileSync(p, Buffer.from("PK yok"));
    assert.equal(reaplus_vsix_inspect(p).ok, false);
  });
});

describe("OCI layout offline inventory", () => {
  function layout(ad, { tamper = false } = {}) {
    const root = join(dir, ad);
    mkdirSync(join(root, "blobs", "sha256"), { recursive: true });
    const config = Buffer.from(JSON.stringify({ architecture: "amd64", os: "linux" }));
    const configDigest = sha256(config);
    writeFileSync(join(root, "blobs", "sha256", configDigest), config);
    writeFileSync(join(root, "oci-layout"), JSON.stringify({ imageLayoutVersion: "1.0.0" }));
    const index = {
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.index.v1+json",
      manifests: [{
        mediaType: "application/vnd.oci.image.manifest.v1+json",
        digest: `sha256:${configDigest}`,
        size: config.length,
      }],
    };
    writeFileSync(join(root, "index.json"), JSON.stringify(index));
    return { root, configDigest, config };
  }

  it("reads layout version and verifies blob digests", () => {
    const { root, configDigest } = layout("layout-ok");
    const r = reaplus_oci_inspect(root);
    assert.equal(r.ok, true);
    assert.equal(r.details.layout_version, "1.0.0");
    assert.equal(r.details.manifests.length, 1);
    assert.equal(r.details.manifests[0].digest, `sha256:${configDigest}`);
    assert.equal(r.details.manifests[0].verified, true);
  });

  it("reports a digest mismatch without faking success facts", () => {
    const { root, configDigest } = layout("layout-bad");
    writeFileSync(join(root, "blobs", "sha256", configDigest), Buffer.from("tampered"));
    const r = reaplus_oci_inspect(root);
    assert.equal(r.ok, true);
    assert.equal(r.details.manifests[0].verified, false);
  });

  it("rejects a directory without oci-layout", () => {
    const r = reaplus_oci_inspect(dir);
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

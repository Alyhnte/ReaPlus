// WP-30-D: GPU header / BEAM / pyc / V8 code-cache offline readers.
// Run: npm run build && node --test tests/format-headers.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Script } from "node:vm";
import { reaplus_gpu_header_inspect, reaplus_beam_inspect, reaplus_pyc_inspect, reaplus_v8cache_inspect } from "../dist/rea-domains/artifact/HeaderTools.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-fmt-headers-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });
const yaz = (name, buf) => { const p = join(dir, name); writeFileSync(p, buf); return p; };

function dds(w = 64, h = 32) {
  const b = Buffer.alloc(128);
  b.write("DDS ", 0, "ascii");
  b.writeUInt32LE(124, 4);
  b.writeUInt32LE(0x1007, 8);
  b.writeUInt32LE(h, 12);
  b.writeUInt32LE(w, 16);
  b.writeUInt32LE(w * 4, 20);
  b.writeUInt32LE(0, 24);
  b.writeUInt32LE(1, 28);
  return b;
}
function ktx2() {
  const b = Buffer.alloc(80);
  Buffer.from([0xab, 0x4b, 0x54, 0x58, 0x20, 0x32, 0x30, 0xbb]).copy(b, 0);
  b.writeUInt32LE(0, 12);   // vkFormat
  b.writeUInt32LE(1, 16);   // typeSize
  b.writeUInt32LE(128, 20); // pixelWidth
  b.writeUInt32LE(64, 24);  // pixelHeight
  return b;
}
function glb() {
  const b = Buffer.alloc(64);
  b.write("glTF", 0, "ascii");
  b.writeUInt32LE(2, 4);
  b.writeUInt32LE(64, 8);
  return b;
}

describe("GPU header readers", () => {
  it("DDS: width/height from declared fields", () => {
    const r = reaplus_gpu_header_inspect(yaz("a.dds", dds()));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "dds");
    assert.equal(r.details.width, 64);
    assert.equal(r.details.height, 32);
  });
  it("KTX2: pixel dimensions", () => {
    const r = reaplus_gpu_header_inspect(yaz("a.ktx2", ktx2()));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "ktx2");
    assert.equal(r.details.width, 128);
    assert.equal(r.details.height, 64);
  });
  it("GLB: version and declared length", () => {
    const r = reaplus_gpu_header_inspect(yaz("a.glb", glb()));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "glb");
    assert.equal(r.details.version, 2);
    assert.equal(r.details.declared_length, 64);
  });
  it("unknown magic fails honestly", () => {
    const r = reaplus_gpu_header_inspect(yaz("a.bin", Buffer.from("NOPE........")));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

describe("BEAM chunk table", () => {
  function beam(chunks) {
    const bodyParts = [];
    for (const [id, data] of chunks) {
      const h = Buffer.alloc(8);
      h.write(id, 0, "ascii");
      h.writeUInt32BE(data.length, 4);
      bodyParts.push(h, data);
      const pad = (4 - (data.length % 4)) % 4;
      if (pad) bodyParts.push(Buffer.alloc(pad));
    }
    const body = Buffer.concat(bodyParts);
    const b = Buffer.alloc(12 + body.length);
    b.write("FOR1", 0, "ascii");
    b.writeUInt32BE(4 + body.length, 4);
    b.write("BEAM", 8, "ascii");
    body.copy(b, 12);
    return b;
  }
  it("lists chunk ids and sizes", () => {
    const r = reaplus_beam_inspect(yaz("a.beam", beam([["AtU8", Buffer.from("hi")], ["Code", Buffer.from("12345678")]])));
    assert.equal(r.ok, true);
    assert.deepEqual(r.details.chunks, [
      { id: "AtU8", size: 2 },
      { id: "Code", size: 8 },
    ]);
    assert.equal(r.details.truncated, false);
  });
  it("truncated chunk is flagged, not faked", () => {
    const b = beam([["AtU8", Buffer.from("hi")]]);
    const r = reaplus_beam_inspect(yaz("t.beam", b.subarray(0, b.length - 1)));
    assert.equal(r.ok, true);
    assert.equal(r.details.truncated, true);
  });
});

describe("pyc header", () => {
  it("timestamp-based header fields", () => {
    const b = Buffer.alloc(16);
    b.writeUInt32LE(3495, 0); // 3.11 magic low16
    b[2] = 0x0d; b[3] = 0x0a;
    b.writeUInt32LE(0, 4); // flags: timestamp based
    b.writeUInt32LE(1700000000, 8);
    b.writeUInt32LE(0, 12);
    const r = reaplus_pyc_inspect(yaz("a.pyc", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.magic, 3495);
    assert.equal(r.details.timestamp, 1700000000);
    assert.equal(r.details.version_hint, "3.11");
    for (const [magic, version] of [[3425, "3.9"], [3531, "3.12"], [3627, "3.14"]]) {
      b.writeUInt32LE(magic, 0);
      b[2] = 0x0d; b[3] = 0x0a;
      assert.equal(reaplus_pyc_inspect(yaz(`${magic}.pyc`, b)).details.version_hint, version);
    }
  });
  it("short file fails honestly", () => {
    const r = reaplus_pyc_inspect(yaz("s.pyc", Buffer.from([1, 2, 3])));
    assert.equal(r.ok, false);
  });
});

describe("V8 code cache", () => {
  it("reports unknown coverage instead of inventing a parse", () => {
    const gercek = new Script("1+1").createCachedData();
    const g = reaplus_v8cache_inspect(yaz("g.jsc", gercek)).details;
    assert.deepEqual([g.recognized, g.source_length, g.same_v8_as_server, g.payload_length], [true, 3, true, gercek.length - 32]);
    const r = reaplus_v8cache_inspect(yaz("a.blob", Buffer.from("v8cache-blob-bytes")));
    assert.equal(r.ok, true);
    assert.equal(r.details.recognized, false);
    assert.equal(r.details.coverage, "unknown");
    assert.equal(r.details.size, 18);
  });
  it("empty file fails honestly", () => {
    const r = reaplus_v8cache_inspect(yaz("e.blob", Buffer.alloc(0)));
    assert.equal(r.ok, false);
  });
});

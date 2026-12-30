// WP-26-B: FAT/JVM admission and slice bounds (offline, deterministic fixtures).
// Run: npm run build && node --test tests/fat-admission.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sniffBytes } from "../dist/facade/sniff.js";
import { reaplus_apple_macho } from "../dist/rea-domains/apple/Apple.js";
import { reaplus_macho_info } from "../dist/rea-domains/apple/MachoBridge.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-fat-admission-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });

function fixture(name, buf) {
  const path = join(dir, name);
  writeFileSync(path, buf);
  return path;
}

function fatHeader(nfat, entries) {
  const buf = Buffer.alloc(8 + entries.length * 20);
  Buffer.from("cafebabe", "hex").copy(buf, 0); // Big-endian FAT magic
  buf.writeUInt32BE(nfat, 4);
  entries.forEach(([cputype, cpusubtype, offset, size], i) => {
    const o = 8 + i * 20;
    buf.writeUInt32BE(cputype, o);
    buf.writeUInt32BE(cpusubtype, o + 4);
    buf.writeUInt32BE(offset, o + 8);
    buf.writeUInt32BE(size, o + 12);
  });
  return buf;
}

describe("JVM class is not a Mach-O FAT", () => {
  it("sniff keeps Java class bytes out of the Mach-O route", () => {
    const java = Buffer.from("cafebabe00000034", "hex");
    assert.deepEqual(sniffBytes(java), { tip: "bilinmiyor", motor: "radare2" });
    // The existing magic-only expectation stays valid when major is not Java.
    assert.deepEqual(sniffBytes(Buffer.from("cafebabe00000000", "hex")), { tip: "macho", motor: "hopper" });
  });

  it("apple gate refuses a Java class before dyld scanning", () => {
    const p = fixture("Example.class", Buffer.from("cafebabe00000034", "hex"));
    const r = reaplus_apple_macho(p);
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
    assert.match(r.reason, /JVM|Java|class/i);
  });
});

describe("FAT table and slice extents", () => {
  it("rejects a truncated FAT table", () => {
    const p = fixture("truncated-fat", fatHeader(2, [[0x0100000c, 0, 4096, 128]]));
    const r = reaplus_apple_macho(p);
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });

  it("rejects a slice beyond the file", () => {
    const p = fixture("slice-out-of-file", fatHeader(1, [[0x0100000c, 0, 1000, 100]]));
    const r = reaplus_macho_info(p);
    assert.equal(r.ok, false);
    assert.match(r.reason, /kesik|snır|sinir|bounds/i);
  });
});

describe("thin CPU identity", () => {
  it("recognizes arm64_32", () => {
    const buf = Buffer.alloc(32);
    Buffer.from("cffaedfe", "hex").copy(buf, 0);
    buf.writeUInt32LE(0x0200000c, 4);
    buf.writeUInt32LE(0, 8);
    buf.writeUInt32LE(2, 12);
    buf.writeUInt32LE(0, 16);
    buf.writeUInt32LE(0, 20);
    buf.writeUInt32LE(0, 24);
    buf.writeUInt32LE(0, 28);
    const p = fixture("arm64_32.bin", buf);
    const r = reaplus_macho_info(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.arch, "arm64_32");
  });
});

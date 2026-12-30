// WP-30-C: UEFI firmware volume + EDK2 variable store offline inventory.
// Run: npm run build && node --test tests/artifact-uefi.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_uefi_inspect, reaplus_uefi_extract, reaplus_uefi_nvram_inspect } from "../dist/rea-domains/artifact/UefiTools.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-uefi-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });

// Minimal FV: header 56 bytes (signature at 40, header_length u16 at 48,
// fv_length u64 at 32), then FFS files at 8-byte alignment from 56.
function ffsFile(guidText, type, data) {
  const size = 24 + data.length;
  const b = Buffer.alloc(Math.ceil(size / 8) * 8, 0xff);
  Buffer.from(guidText, "ascii").copy(b, 0);
  b[18] = type;
  b[20] = size & 0xff; b[21] = (size >> 8) & 0xff; b[22] = (size >> 16) & 0xff;
  Buffer.from(data).copy(b, 24);
  return b;
}
function fvImage(files) {
  const body = Buffer.concat(files);
  const total = 56 + body.length;
  const b = Buffer.alloc(total, 0xff);
  b.writeBigUInt64LE(BigInt(total), 32);
  b.write("_FVH", 40, "ascii");
  b.writeUInt16LE(56, 48);
  body.copy(b, 56);
  return b;
}

const DATA1 = Buffer.from("hello-uefi");
const GUID1 = "testfile-guid-01"; // 16 ascii bytes

describe("UEFI FV inspect", () => {
  it("lists volumes and FFS files", () => {
    const p = join(dir, "fw.uefi");
    writeFileSync(p, fvImage([ffsFile(GUID1, 0x02, DATA1)]));
    const r = reaplus_uefi_inspect(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.volumes.length, 1);
    assert.equal(r.details.volumes[0].signature, "_FVH");
    assert.equal(r.details.files.length, 1);
    assert.equal(r.details.files[0].type, 0x02);
    assert.equal(r.details.files[0].size, 24 + DATA1.length);
  });

  it("rejects non-UEFI bytes honestly", () => {
    const p = join(dir, "fake.bin");
    writeFileSync(p, Buffer.from("bu bir firmware degil"));
    const r = reaplus_uefi_inspect(p);
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });

  it("extracts a file payload to a new path only", () => {
    const p = join(dir, "fw2.uefi");
    writeFileSync(p, fvImage([ffsFile(GUID1, 0x02, DATA1)]));
    const out = join(dir, "out.bin");
    const r = reaplus_uefi_extract(p, out);
    assert.equal(r.ok, true);
    assert.equal(r.details.extracted_bytes, DATA1.length);
    assert.deepEqual(readFileSync(out), DATA1);
    const again = reaplus_uefi_extract(p, out);
    assert.equal(again.ok, false, "existing output must not be overwritten");
  });
});

describe("EDK2 variable store inspect", () => {
  function varsImage(entries) {
    const head = Buffer.alloc(48);
    head.write("VARS", 0, "ascii");
    const body = Buffer.concat(entries);
    head.writeUInt32LE(48 + body.length, 4);
    head.writeUInt32LE(1, 8);
    head.writeUInt32LE(0x5a, 12);
    return Buffer.concat([head, body]);
  }
  function variable(name, data) {
    const nameU = Buffer.from(name, "utf16le");
    const b = Buffer.alloc(16 + nameU.length + data.length);
    b.writeUInt16LE(0x55aa, 0);
    b[2] = 0x3f;
    b.writeUInt32LE(0x07, 4);
    b.writeUInt32LE(nameU.length, 8);
    b.writeUInt32LE(data.length, 12);
    nameU.copy(b, 16);
    Buffer.from(data).copy(b, 16 + nameU.length);
    return b;
  }

  it("reads VARS header and variable names", () => {
    const p = join(dir, "vars.bin");
    writeFileSync(p, varsImage([variable("BootOrder", Buffer.from([1, 2, 3]))]));
    const r = reaplus_uefi_nvram_inspect(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.signature, "VARS");
    assert.equal(r.details.variables.length, 1);
    assert.equal(r.details.variables[0].name, "BootOrder");
    assert.equal(r.details.variables[0].data_size, 3);
  });

  it("rejects a file without VARS signature", () => {
    const p = join(dir, "nope.bin");
    writeFileSync(p, Buffer.from("NVAR-ish ama degil................"));
    assert.equal(reaplus_uefi_nvram_inspect(p).ok, false);
  });

  it("existsSync sanity", () => { assert.ok(existsSync(dir)); });
});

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
  // MdeModulePkg VariableFormat.h: VARIABLE_STORE_HEADER + VARIABLE_HEADER (ve authenticated biçimi).
  const guid = (text) => {
    const b = Buffer.from(text.replace(/-/g, ""), "hex");
    b.subarray(0, 4).reverse(); b.subarray(4, 6).reverse(); b.subarray(6, 8).reverse();
    return b;
  };
  const GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
  function variable(name, data, { auth = false, state = 0x3f } = {}) {
    const nameU = Buffer.from(`${name}\0`, "utf16le");
    const head = auth ? 60 : 32;
    const b = Buffer.alloc(Math.ceil((head + nameU.length + data.length) / 4) * 4, 0xff);
    b.fill(0, 0, head);
    b.writeUInt16LE(0x55aa, 0);
    b[2] = state;
    b.writeUInt32LE(0x07, 4);
    b.writeUInt32LE(nameU.length, head - 24);
    b.writeUInt32LE(data.length, head - 20);
    guid(GLOBAL).copy(b, head - 16);
    nameU.copy(b, head);
    Buffer.from(data).copy(b, head + nameU.length);
    return b;
  }
  function store(signature, entries) {
    const head = Buffer.alloc(28);
    guid(signature).copy(head, 0);
    head.writeUInt32LE(0x1000, 16);
    head[20] = 0x5a; head[21] = 0xfe;
    const body = Buffer.concat(entries);
    // Gerçek imajdaki gibi: önünde FV başlığı kadar veri, ardında silinmiş flash.
    return Buffer.concat([Buffer.alloc(0x48), head, body, Buffer.alloc(0x1000 - 28 - body.length, 0xff)]);
  }

  for (const [tur, signature, auth] of [["standard", "ddcf3616-3275-4164-98b6-fe85707ffe7d", false], ["authenticated", "aaf32c78-947b-439a-a180-2e144ec37792", true]]) {
    it(`${tur} depo: ad, vendor GUID, durum`, () => {
      const p = join(dir, `${tur}.fd`);
      writeFileSync(p, store(signature, [variable("BootOrder", Buffer.from([1, 0, 2]), { auth }), variable("Old", Buffer.from([9]), { auth, state: 0x3c })]));
      const r = reaplus_uefi_nvram_inspect(p);
      assert.equal(r.ok, true, JSON.stringify(r));
      assert.equal(r.details.store_type, tur);
      assert.equal(r.details.store_offset, 0x48);
      assert.deepEqual(r.details.variables.map((v) => [v.name, v.data_size, v.state, v.vendor_guid]), [["BootOrder", 3, "active", GLOBAL], ["Old", 1, "deleted", GLOBAL]]);
      assert.equal(r.details.unknown_records, 0);
    });
  }

  it("uydurma VARS başlığı reddedilir", () => {
    const p = join(dir, "nope.bin");
    writeFileSync(p, Buffer.concat([Buffer.from("VARS"), Buffer.alloc(64)]));
    assert.equal(reaplus_uefi_nvram_inspect(p).ok, false);
  });

  it("existsSync sanity", () => { assert.ok(existsSync(dir)); });
});

describe("UEFI bölümleri", () => {
  const section = (type, body) => {
    const h = Buffer.alloc(4); h.writeUIntLE(4 + body.length, 0, 3); h[3] = type;
    const out = Buffer.concat([h, body]);
    return Buffer.concat([out, Buffer.alloc((4 - (out.length % 4)) % 4)]);
  };
  const file = (guidByte, type, data) => {
    const b = Buffer.alloc(Math.ceil((24 + data.length) / 8) * 8, 0xff);
    b.fill(guidByte, 0, 16); b.fill(0, 16, 24); b[18] = type; b.writeUIntLE(24 + data.length, 20, 3);
    data.copy(b, 24);
    return b;
  };
  const PE = Buffer.from("MZfake-pe-body");
  const uiName = section(0x15, Buffer.from("SetupDxe\0", "utf16le"));
  const driver = file(0x11, 0x07, Buffer.concat([section(0x10, PE), uiName]));

  it("UI adı, bölüm listesi ve Brotli ile sarılmış iç FV", async () => {
    const { brotliCompressSync } = await import("node:zlib");
    const inner = fvImage([driver]);
    const paket = section(0x17, inner);
    const guidDefined = Buffer.alloc(20);
    Buffer.from("5020533dda5cd04f879e0f7f630d5afb", "hex").copy(guidDefined);
    guidDefined.writeUInt16LE(24, 16);
    const govde = section(0x02, Buffer.concat([guidDefined, Buffer.alloc(16), brotliCompressSync(paket)]));
    const p = join(dir, "nested.fd");
    writeFileSync(p, fvImage([file(0x22, 0x0b, govde)]));
    const r = reaplus_uefi_inspect(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    const d = r.details.files.find((f) => f.ui_name === "SetupDxe");
    assert.ok(d, JSON.stringify(r.details));
    assert.equal(d.container, "brotli");
    assert.equal(d.guid, "11111111-1111-1111-1111-111111111111");
    assert.deepEqual(d.sections.map((s) => s.type_name), ["pe32", "user_interface"]);
    const out = join(dir, "pe.efi");
    const x = reaplus_uefi_extract(p, out, "setupdxe");
    assert.equal(x.ok, true, JSON.stringify(x));
    assert.equal(x.details.extracted_section, "pe32");
    assert.deepEqual(readFileSync(out), PE);
  });
});

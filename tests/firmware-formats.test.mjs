// WP-31-B: console ROM, audit log, devicetree and firmware image headers.
// Run: npm run build && node --test tests/firmware-formats.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_rom_inspect, reaplus_auditlog_inspect, reaplus_devicetree_inspect, reaplus_fwimage_inspect } from "../dist/rea-domains/artifact/FirmwareImageTools.js";

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), "rea-fw-formats-")); });
after(() => { rmSync(dir, { recursive: true, force: true }); });
const yaz = (name, buf) => { const p = join(dir, name); writeFileSync(p, buf); return p; };

describe("console ROM headers", () => {
  it("iNES: PRG/CHR counts from header bytes", () => {
    const b = Buffer.alloc(16);
    b.write("NES\x1a", 0, "latin1");
    b[4] = 2; b[5] = 1; b[6] = 0; b[7] = 0;
    const r = reaplus_rom_inspect(yaz("a.nes", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "ines");
    assert.equal(r.details.prg_rom_16k, 2);
    assert.equal(r.details.chr_rom_8k, 1);
  });
  it("Genesis: console and domestic title fields", () => {
    const b = Buffer.alloc(0x200);
    b.write("SEGA GENESIS    ", 0x100, "ascii");
    b.write("TEST GAME", 0x120, "ascii");
    const r = reaplus_rom_inspect(yaz("a.md", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "genesis");
    assert.match(r.details.console_name, /SEGA/);
    assert.equal(r.details.title_domestic, "TEST GAME");
  });
  it("GBA: fixed byte 0x96 gate, title and game code", () => {
    const b = Buffer.alloc(0xc0);
    b.write("TEST", 0xa0, "ascii");
    b.write("ATST", 0xac, "ascii");
    b[0xb2] = 0x96;
    b[0xbc] = 3;
    const r = reaplus_rom_inspect(yaz("a.gba", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "gba");
    assert.equal(r.details.title, "TEST");
    assert.equal(r.details.game_code, "ATST");
  });
  it("unknown bytes fail honestly", () => {
    assert.equal(reaplus_rom_inspect(yaz("x.bin", Buffer.from("hello world"))).ok, false);
  });
});

describe("auditd text log", () => {
  it("counts records and types with timestamps", () => {
    const text = [
      "node=test msg=audit(1700000000.111:1): arch=c000003e syscall=2 type=SYSCALL",
      "node=test msg=audit(1700000001.222:2): type=USER_CMD",
      "node=test msg=audit(1700000002.333:3): type=SYSCALL",
      "garbage line without audit",
    ].join("\n");
    const r = reaplus_auditlog_inspect(yaz("audit.log", Buffer.from(text)));
    assert.equal(r.ok, true);
    assert.equal(r.details.record_count, 3);
    assert.deepEqual(r.details.types, ["SYSCALL", "USER_CMD"]);
    assert.equal(r.details.first_timestamp, 1700000000.111);
    assert.equal(r.details.last_timestamp, 1700000002.333);
    assert.equal(r.details.coverage, "auditd-text");
  });
  it("non-audit text fails honestly", () => {
    assert.equal(reaplus_auditlog_inspect(yaz("x.log", Buffer.from("just some text\n"))).ok, false);
  });
});

function dtbFixture() {
  // strings: "model\0device_type\0"
  const strings = Buffer.from("model\0device_type\0", "ascii");
  const modelOff = 0, devOff = 6;
  const parts = [];
  const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
  const begin = (name) => {
    const nb = Buffer.concat([Buffer.from(name, "ascii"), Buffer.from([0])]);
    const pad = (4 - (nb.length % 4)) % 4;
    return Buffer.concat([u32(1), nb, Buffer.alloc(pad)]);
  };
  const prop = (value, nameOff) => {
    const v = Buffer.isBuffer(value) ? value : Buffer.from(value, "ascii");
    const pad = (4 - (v.length % 4)) % 4;
    return Buffer.concat([u32(3), u32(v.length), u32(nameOff), v, Buffer.alloc(pad)]);
  };
  const struct = Buffer.concat([
    begin(""),
    prop(Buffer.from("TestBoard\0", "ascii"), modelOff),
    begin("memory"),
    prop(Buffer.from("memory\0", "ascii"), devOff),
    u32(2),
    u32(2),
    u32(9),
  ]);
  const headerSize = 40;
  const structOff = headerSize;
  const stringsOff = structOff + struct.length;
  const total = stringsOff + strings.length;
  const h = Buffer.alloc(headerSize);
  h.writeUInt32BE(0xd00dfeed, 0);
  h.writeUInt32BE(total, 4);
  h.writeUInt32BE(structOff, 8);
  h.writeUInt32BE(stringsOff, 12);
  h.writeUInt32BE(headerSize, 16);
  h.writeUInt32BE(17, 20);
  h.writeUInt32BE(16, 24);
  h.writeUInt32BE(0, 28);
  h.writeUInt32BE(strings.length, 32);
  h.writeUInt32BE(struct.length, 36);
  return Buffer.concat([h, struct, strings]);
}

describe("devicetree (DTB)", () => {
  it("walks node names and properties", () => {
    const r = reaplus_devicetree_inspect(yaz("a.dtb", dtbFixture()));
    assert.equal(r.ok, true);
    assert.ok(r.details.nodes.includes(""));
    assert.ok(r.details.nodes.includes("memory"));
    const root = r.details.properties.find((p) => p.node === "" && p.name === "model");
    assert.ok(root);
    assert.equal(Buffer.from(root.value_hex, "hex").toString("ascii").replace(/\0.*$/, ""), "TestBoard");
  });
  it("truncated DTB fails honestly", () => {
    const full = dtbFixture();
    const r = reaplus_devicetree_inspect(yaz("t.dtb", full.subarray(0, full.length - 10)));
    assert.equal(r.ok, false);
  });
});

describe("UBI volumes and DTBO entries", () => {
  it("lists volume names from the layout volume", () => {
    const peb = 16384;
    const b = Buffer.alloc(peb * 2);
    for (const [i, volume] of [[0, 0x7fffefff], [1, 0]]) {
      const at = i * peb;
      b.write("UBI#", at, "ascii");
      b.writeUInt32BE(2048, at + 16);
      b.writeUInt32BE(4096, at + 20);
      b.write("UBI!", at + 2048, "ascii");
      b.writeUInt32BE(volume, at + 2048 + 8);
    }
    b.writeUInt32BE(10, 4096);
    b[4096 + 12] = 1;
    b.writeUInt16BE(6, 4096 + 14);
    b.write("rootfs", 4096 + 16, "ascii");
    const d = reaplus_fwimage_inspect(yaz("v.ubi", b)).details;
    assert.deepEqual([d.peb_size, d.peb_count], [peb, 2]);
    assert.deepEqual(d.volumes, [{ id: 0, name: "rootfs", type: "dynamic", reserved_pebs: 10, mapped_lebs: 1 }]);
  });
  it("lists DTBO entries", () => {
    const b = Buffer.alloc(96);
    for (const [i, v] of [0xd7b7ab1e, 96, 32, 32, 1, 32].entries()) b.writeUInt32BE(v, i * 4);
    b.writeUInt32BE(8, 32);
    b.writeUInt32BE(64, 36);
    b.writeUInt32BE(5, 40);
    b.writeUInt32BE(0xd00dfeed, 64);
    assert.deepEqual(reaplus_fwimage_inspect(yaz("e.dtbo", b)).details.entries, [{ dt_size: 8, dt_offset: 64, id: 5, rev: 0, dtb: true }]);
  });
});

describe("firmware image headers (UBI / DTBO / Image4)", () => {
  it("UBI EC header", () => {
    const b = Buffer.alloc(64);
    b.write("UBI#", 0, "ascii");
    b[4] = 1;
    const r = reaplus_fwimage_inspect(yaz("a.ubi", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "ubi-ec");
    assert.equal(r.details.version, 1);
  });
  it("DTBO partition header", () => {
    const b = Buffer.alloc(64);
    b.writeUInt32BE(0xd7b7ab1e, 0);
    b.writeUInt32BE(64, 4);   // total_size
    b.writeUInt32BE(32, 8);   // header_size
    b.writeUInt32BE(32, 12);  // dt_entry_size
    b.writeUInt32BE(1, 16);   // dt_entry_count
    b.writeUInt32BE(32, 20);  // dt_entries_offset
    b.writeUInt32BE(2048, 24); // page_size
    b.writeUInt32BE(32, 28);  // dt_total_size
    const r = reaplus_fwimage_inspect(yaz("a.dtbo", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "dtbo");
    assert.equal(r.details.total_count, 1);
  });
  it("Image4 DER sequence is header-only", () => {
    const b = Buffer.concat([Buffer.from([0x30, 0x0c]), Buffer.from("IMG4testdata")]);
    const r = reaplus_fwimage_inspect(yaz("a.img4", b));
    assert.equal(r.ok, true);
    assert.equal(r.details.format, "image4");
    assert.equal(r.details.coverage, "der-header-only");
  });
  it("unknown bytes fail honestly", () => {
    assert.equal(reaplus_fwimage_inspect(yaz("z.bin", Buffer.from("random-random-bytes"))).ok, false);
  });
});

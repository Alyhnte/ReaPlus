import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";

import {
  reaplus_minidump_inspect,
  reaplus_packer_identify,
  reaplus_legacy_native_inspect,
  reaplus_raw_bytes_inspect,
} from "../dist/rea-domains/nextgen/WindowsNativeNext.js";
import {
  reaplus_android_axml_inspect,
  reaplus_android_forensics_inspect,
  reaplus_evidence_markdown,
} from "../dist/rea-domains/nextgen/AndroidMobileNext.js";
import {
  reaFirmwareFsInspect,
  reaFirmwareMmioScan,
} from "../dist/rea-domains/nextgen/FirmwareHardwareNext.js";
import {
  reaWeb3DeepInspect,
  reaGameArchiveInspect,
  reaProBridgesCaps,
} from "../dist/rea-domains/nextgen/Web3GameProvidersNext.js";
import { reaplus_pe_deep } from "../dist/rea-domains/binary-intel/BinaryIntel.js";
import { reaplus_model_inspect, reaplus_wheel_inspect, reaplus_apk_signature } from "../dist/rea-domains/forensics/ForensicsIntel.js";
import { reaplus_release_exposure } from "../dist/rea-domains/application/ReleaseExposure.js";
import { reaplus_beam_inspect } from "../dist/rea-domains/artifact/HeaderTools.js";
import { reaplus_ghidra_analyze } from "../dist/rea-domains/ghidra/GhidraBridge.js";
import { buildEvidenceBundle } from "../dist/facade/evidenceBundle.js";
import { reaplus_investigate } from "../dist/facade/investigate.js";
import { hasMalformedPercentEncoding } from "../dist/server.js";

// Minimal stored-ZIP builder helper for synthetic APK/wheel fixtures
function buildStoredZip(entries, trailingBytes = Buffer.alloc(0)) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const dataBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const lh = Buffer.alloc(30 + nameBuf.length);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 8); // stored
    lh.writeUInt32LE(dataBuf.length, 18);
    lh.writeUInt32LE(dataBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(lh, 30);
    locals.push(lh, dataBuf);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(dataBuf.length, 20);
    cd.writeUInt32LE(dataBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);
    centrals.push(cd);

    offset += lh.length + dataBuf.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd, trailingBytes]);
}

// Synthetic PE32+ builder with optional Rich header, custom section names & payload
function buildSyntheticPe({ sections = [{ name: ".text", data: Buffer.alloc(512, 0x90) }], richEntries = [] } = {}) {
  const peOff = 0x100;
  const optSize = 240;
  const secTableOff = peOff + 24 + optSize;
  const hdrEnd = Math.ceil((secTableOff + sections.length * 40) / 0x200) * 0x200;
  let totalSize = hdrEnd;
  const secOffsets = [];
  for (const s of sections) {
    secOffsets.push(totalSize);
    totalSize += Math.ceil(Math.max(s.data.length, 0x200) / 0x200) * 0x200;
  }
  const buf = Buffer.alloc(totalSize, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOff, 0x3c);

  // Optional Rich Header between 0x80 and peOff
  if (richEntries.length > 0) {
    const xorKey = 0x12345678;
    const clearLen = 16 + richEntries.length * 8;
    const clear = Buffer.alloc(clearLen, 0);
    clear.write("DanS", 0, "ascii");
    for (let i = 0; i < richEntries.length; i++) {
      const { prodId, buildId, count } = richEntries[i];
      clear.writeUInt32LE(((prodId & 0xffff) << 16) | (buildId & 0xffff), 16 + i * 8);
      clear.writeUInt32LE(count, 20 + i * 8);
    }
    const start = 0x80;
    for (let i = 0; i < clearLen; i += 4) {
      buf.writeUInt32LE((clear.readUInt32LE(i) ^ xorKey) >>> 0, start + i);
    }
    buf.write("Rich", start + clearLen, "ascii");
    buf.writeUInt32LE(xorKey, start + clearLen + 4);
  }

  buf.write("PE\0\0", peOff, "ascii");
  buf.writeUInt16LE(0x8664, peOff + 4); // AMD64
  buf.writeUInt16LE(sections.length, peOff + 6);
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x22, peOff + 22);
  buf.writeUInt16LE(0x20b, peOff + 24); // PE32+
  buf.writeUInt32LE(0x1000, peOff + 24 + 16); // EntryPoint
  buf.writeUInt32LE(16, peOff + 24 + 108); // NumberOfRvaAndSizes

  let rva = 0x1000;
  for (let i = 0; i < sections.length; i++) {
    const s = sections[i];
    const so = secTableOff + i * 40;
    Buffer.from(s.name.slice(0, 8), "ascii").copy(buf, so);
    buf.writeUInt32LE(s.data.length, so + 8);
    buf.writeUInt32LE(rva, so + 12);
    buf.writeUInt32LE(s.data.length, so + 16);
    buf.writeUInt32LE(secOffsets[i], so + 20);
    buf.writeUInt32LE(0x60000020, so + 36);
    s.data.copy(buf, secOffsets[i]);
    rva += 0x10000;
  }
  return buf;
}

describe("NextGen Tier 1 + Tier 2 + Tier 3 comprehensive suite", () => {
  let tmpDir;

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reaplus-tier123-"));
  });

  after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // =========================================================================
  // TIER 1 & 2 — MODULE 1: WindowsNativeNext
  // =========================================================================

  it("reaplus_minidump_inspect parses MDMP streams, SystemInfo, Modules & resolves crash faulting module+RVA", () => {
    const p = path.join(tmpDir, "crash.dmp");
    const buf = Buffer.alloc(1024, 0);
    buf.write("MDMP", 0, "ascii");
    buf.writeUInt16LE(0xa793, 4);
    buf.writeUInt32LE(3, 8); // 3 streams
    buf.writeUInt32LE(32, 12); // stream directory RVA

    // Stream directory (3 * 12 bytes = 36 bytes at offset 32..68)
    // 0: SystemInfoStream (7) at offset 80, size 56
    buf.writeUInt32LE(7, 32);
    buf.writeUInt32LE(56, 36);
    buf.writeUInt32LE(80, 40);
    // 1: ModuleListStream (4) at offset 160, size 4 + 108
    buf.writeUInt32LE(4, 44);
    buf.writeUInt32LE(112, 48);
    buf.writeUInt32LE(160, 52);
    // 2: ExceptionStream (6) at offset 320, size 168
    buf.writeUInt32LE(6, 56);
    buf.writeUInt32LE(168, 60);
    buf.writeUInt32LE(320, 64);

    // SystemInfoStream at 80
    buf.writeUInt16LE(9, 80); // x64
    buf.writeUInt8(8, 86); // 8 cores
    buf.writeUInt32LE(10, 88); // major
    buf.writeUInt32LE(0, 92); // minor
    buf.writeUInt32LE(22631, 96); // build

    // Module name MINIDUMP_STRING at 520
    const modName = Buffer.from("C:\\App\\target.exe", "utf16le");
    buf.writeUInt32LE(modName.length, 520);
    modName.copy(buf, 524);

    // ModuleListStream at 160
    buf.writeUInt32LE(1, 160);
    buf.writeBigUInt64LE(0x00007ff600000000n, 164); // BaseOfImage
    buf.writeUInt32LE(0x40000, 172); // SizeOfImage
    buf.writeUInt32LE(520, 184); // ModuleNameRva

    // ExceptionStream at 320
    buf.writeUInt32LE(0x1234, 320); // ThreadId
    buf.writeUInt32LE(0xc0000005, 328); // STATUS_ACCESS_VIOLATION
    buf.writeBigUInt64LE(0x00007ff600001234n, 344); // ExceptionAddress inside target.exe

    fs.writeFileSync(p, buf);
    const res = reaplus_minidump_inspect(p);
    assert.equal(res.ok, true);
    assert.equal(res.details.system_info.architecture, "x64");
    assert.equal(res.details.system_info.os_version, "10.0.22631");
    assert.equal(res.details.modules.length, 1);
    assert.equal(res.details.exception.code_name, "STATUS_ACCESS_VIOLATION");
    assert.match(res.details.exception.faulting_module.name, /target\.exe/i);
    assert.equal(res.details.exception.faulting_module.rva, "0x1234");
  });

  it("reaplus_packer_identify detects UPX/Themida/VMProtect markers and high-entropy sections", () => {
    const p = path.join(tmpDir, "packed.exe");
    const highEnt = crypto.randomBytes(2048);
    Buffer.from("UPX!").copy(highEnt, 0);
    const pe = buildSyntheticPe({
      sections: [
        { name: "UPX0", data: Buffer.alloc(512, 0) },
        { name: "UPX1", data: highEnt },
        { name: ".vmp0", data: crypto.randomBytes(1024) },
      ],
    });
    fs.writeFileSync(p, pe);
    const res = reaplus_packer_identify(p);
    assert.equal(res.ok, true);
    assert.equal(res.details.likely_packed, true);
    const names = res.details.detections.map((d) => d.name);
    assert.ok(names.includes("UPX"), `expected UPX in ${names}`);
    assert.ok(names.includes("VMProtect"), `expected VMProtect in ${names}`);
  });

  it("reaplus_legacy_native_inspect identifies AutoIt, Delphi TPF0 DFM, Classic VB6, Nuitka, and Squirrel RELEASES", () => {
    const autoitPath = path.join(tmpDir, "autoit.bin");
    const vbHdr = Buffer.alloc(112, 0);
    vbHdr.write("VB5!", 0, "ascii");
    vbHdr.writeUInt32LE(1, 44); // native code
    vbHdr.writeUInt16LE(3, 76); // 3 forms
    fs.writeFileSync(autoitPath, Buffer.concat([
      Buffer.from("MZ\x90\x00"),
      Buffer.from("AU3!EA06__AutoItScript__TPF0\x08MainForm__nuitka_version__MSVBVM60.DLL"),
      vbHdr,
    ]));
    const res = reaplus_legacy_native_inspect(autoitPath);
    assert.equal(res.ok, true);
    const fams = res.details.families;
    assert.ok(fams.includes("autoit"), `expected autoit in ${fams}`);
    assert.ok(fams.includes("delphi-cppbuilder"), `expected delphi-cppbuilder in ${fams}`);
    assert.ok(fams.includes("visual-basic-5-6"), `expected visual-basic-5-6 in ${fams}`);
    assert.ok(fams.includes("nuitka"), `expected nuitka in ${fams}`);
    assert.equal(res.details.findings.visual_basic.compilation_mode, "native-code");
    assert.equal(res.details.findings.visual_basic.form_count, 3);

    const sqPath = path.join(tmpDir, "RELEASES");
    fs.writeFileSync(sqPath, "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2 App-1.2.3-full.nupkg 1048576\n");
    const sqRes = reaplus_legacy_native_inspect(sqPath);
    assert.equal(sqRes.ok, true);
    assert.ok(sqRes.details.families.includes("squirrel-windows"));
  });

  it("reaplus_raw_bytes_inspect performs offset hex+ASCII dump and hex wildcard search", () => {
    const p = path.join(tmpDir, "raw.bin");
    fs.writeFileSync(p, Buffer.from([0x00, 0x01, 0x4d, 0x5a, 0x90, 0x00, 0x41, 0x42, 0x43, 0x44]));
    const res = reaplus_raw_bytes_inspect(p, { offset: 2, length: 8, hex_pattern: "4D 5A ?? 00" });
    assert.equal(res.ok, true);
    assert.ok(res.details.hexdump.includes("4d 5a 90 00") && res.details.hexdump.includes("ABCD"));
    assert.deepEqual(res.details.matches_hex, ["0x2"]);
  });

  // =========================================================================
  // TIER 1 & 2 — MODULE 2: AndroidMobileNext
  // =========================================================================

  it("reaplus_android_axml_inspect decodes zero-Java AXML manifest and resources.arsc inside an APK", () => {
    // Build minimal AXML with UTF-8 string pool + START_ELEMENT(manifest, application, uses-permission)
    const strings = ["manifest", "package", "com.example.demo", "application", "debuggable", "allowBackup", "uses-permission", "name", "android.permission.INTERNET"];
    const encodedStrs = [];
    const offsets = [];
    let cursor = 0;
    for (const s of strings) {
      offsets.push(cursor);
      const b = Buffer.from(s, "utf8");
      const entry = Buffer.concat([Buffer.from([s.length, b.length]), b, Buffer.from([0])]);
      encodedStrs.push(entry);
      cursor += entry.length;
    }
    const strData = Buffer.concat(encodedStrs);
    const padLen = (4 - (strData.length % 4)) % 4;
    const spHeaderSize = 28;
    const spOffsetsSize = strings.length * 4;
    const spStringsStart = spHeaderSize + spOffsetsSize;
    const spSize = spStringsStart + strData.length + padLen;
    const sp = Buffer.alloc(spSize, 0);
    sp.writeUInt16LE(0x0001, 0); // RES_STRING_POOL_TYPE
    sp.writeUInt16LE(spHeaderSize, 2);
    sp.writeUInt32LE(spSize, 4);
    sp.writeUInt32LE(strings.length, 8);
    sp.writeUInt32LE(0x00000100, 16); // UTF-8 flag
    sp.writeUInt32LE(spStringsStart, 20);
    offsets.forEach((o, i) => sp.writeUInt32LE(o, spHeaderSize + i * 4));
    strData.copy(sp, spStringsStart);

    const makeStartEl = (nameIdx, attrs) => {
      const el = Buffer.alloc(36 + attrs.length * 20, 0);
      el.writeUInt16LE(0x0102, 0); // START_ELEMENT
      el.writeUInt16LE(16, 2);
      el.writeUInt32LE(el.length, 4);
      el.writeInt32LE(-1, 16); // ns
      el.writeInt32LE(nameIdx, 20);
      el.writeUInt16LE(20, 24); // attrStart
      el.writeUInt16LE(20, 26); // attrSize
      el.writeUInt16LE(attrs.length, 28);
      attrs.forEach((a, idx) => {
        const ao = 36 + idx * 20;
        el.writeInt32LE(-1, ao);
        el.writeInt32LE(a.nameIdx, ao + 4);
        el.writeInt32LE(a.rawValIdx ?? -1, ao + 8);
        el.writeUInt16LE(8, ao + 12);
        el.writeUInt8(a.type, ao + 15);
        el.writeUInt32LE(a.data, ao + 16);
      });
      return el;
    };

    const elManifest = makeStartEl(0, [{ nameIdx: 1, rawValIdx: 2, type: 0x03, data: 2 }]);
    const elApp = makeStartEl(3, [
      { nameIdx: 4, type: 0x12, data: 1 }, // debuggable=true
      { nameIdx: 5, type: 0x12, data: 1 }, // allowBackup=true
    ]);
    const elPerm = makeStartEl(6, [{ nameIdx: 7, rawValIdx: 8, type: 0x03, data: 8 }]);
    const body = Buffer.concat([sp, elManifest, elApp, elPerm]);
    const axml = Buffer.alloc(8 + body.length);
    axml.writeUInt16LE(0x0003, 0); // RES_XML_TYPE
    axml.writeUInt16LE(8, 2);
    axml.writeUInt32LE(axml.length, 4);
    body.copy(axml, 8);

    // Minimal resources.arsc (RES_TABLE_TYPE + RES_STRING_POOL_TYPE + RES_TABLE_PACKAGE_TYPE)
    const pkgChunk = Buffer.alloc(288, 0);
    pkgChunk.writeUInt16LE(0x0200, 0);
    pkgChunk.writeUInt16LE(288, 2);
    pkgChunk.writeUInt32LE(288, 4);
    pkgChunk.writeUInt32LE(0x7f, 8);
    Buffer.from("com.example.demo", "utf16le").copy(pkgChunk, 12);
    const arsc = Buffer.alloc(12 + sp.length + pkgChunk.length);
    arsc.writeUInt16LE(0x0002, 0); // RES_TABLE_TYPE
    arsc.writeUInt16LE(12, 2);
    arsc.writeUInt32LE(arsc.length, 4);
    arsc.writeUInt32LE(1, 8); // packageCount
    sp.copy(arsc, 12);
    pkgChunk.copy(arsc, 12 + sp.length);

    const apkPath = path.join(tmpDir, "app.apk");
    fs.writeFileSync(apkPath, buildStoredZip([
      { name: "AndroidManifest.xml", data: axml },
      { name: "resources.arsc", data: arsc },
    ]));

    const res = reaplus_android_axml_inspect(apkPath);
    assert.equal(res.ok, true);
    assert.equal(res.details.manifest.package, "com.example.demo");
    assert.equal(res.details.manifest.security_flags.debuggable, true);
    assert.equal(res.details.manifest.security_flags.allowBackup, true);
    assert.ok(res.details.manifest.permissions.includes("android.permission.INTERNET"));
    assert.equal(res.details.resources.packages[0].name, "com.example.demo");
  });

  it("reaplus_android_forensics_inspect inspects Android .ab backup and offline bugreport", () => {
    // 1) Synthetic Android .ab backup (unencrypted, zlib-compressed TAR)
    const tarHeader = Buffer.alloc(512, 0);
    tarHeader.write("apps/com.example.demo/db/main.db", 0, "utf8");
    tarHeader.write("0000644\0", 100, "ascii");
    tarHeader.write("00000000010\0", 124, "ascii"); // 8 bytes
    tarHeader.write("ustar", 257, "ascii");
    const tarData = Buffer.alloc(512, 0);
    tarData.write("SQLite!!", 0, "ascii");
    const tarBuf = Buffer.concat([tarHeader, tarData, Buffer.alloc(1024, 0)]);
    const abHeader = Buffer.from("ANDROID BACKUP\n5\n1\nnone\n", "ascii");
    const abPath = path.join(tmpDir, "device.ab");
    fs.writeFileSync(abPath, Buffer.concat([abHeader, zlib.deflateSync(tarBuf)]));

    const abRes = reaplus_android_forensics_inspect(abPath);
    assert.equal(abRes.ok, true);
    assert.equal(abRes.details.format, "android-backup");
    assert.equal(abRes.details.encryption, "none");
    assert.ok(abRes.details.files.some((e) => e.path.includes("com.example.demo/db/main.db")));

    // 2) Offline Android Bugreport
    const brPath = path.join(tmpDir, "bugreport.txt");
    fs.writeFileSync(brPath, [
      "========================================================",
      "== dumpstate: 2026-12-16 12:00:00",
      "========================================================",
      "Build fingerprint: 'google/pixel/pixel:15/AP3A/123:user/release-keys'",
      "------ SYSTEM LOG (logcat -v threadtime) ------",
      "12-16 12:00:01 E AndroidRuntime: FATAL EXCEPTION: main",
      "------ DUMPSYS ------",
      "DUMP OF SERVICE activity:",
      "DUMP OF SERVICE package:",
    ].join("\n"));
    const brRes = reaplus_android_forensics_inspect(brPath);
    assert.equal(brRes.ok, true);
    assert.equal(brRes.details.format, "android-bugreport");
    assert.ok(brRes.details.sections.some((s) => s.kind === "service" && s.name === "activity"));
    assert.ok(brRes.details.crash_highlights.length >= 1);
  });

  it("reaplus_evidence_markdown verifies a reaplus_evidence_bundle and generates redacted Markdown report", () => {
    const bundle = buildEvidenceBundle(
      [{ ad: "reaplus_pe_deep", ozet: "Rich header decoded at C:\\Users\\alice\\sample.exe" }],
      [],
    );
    const mdRes = reaplus_evidence_markdown(JSON.stringify(bundle), "Sample Triage");
    assert.equal(mdRes.ok, true);
    assert.equal(mdRes.details.verified, true);
    assert.match(mdRes.details.markdown, /# Sample Triage/);
    assert.match(mdRes.details.markdown, /VERIFIED/);
    assert.doesNotMatch(mdRes.details.markdown, /alice/i);
  });

  // =========================================================================
  // TIER 1 & 2 — MODULE 3: FirmwareHardwareNext
  // =========================================================================

  it("reaplus_firmware_fs_inspect parses SquashFS 4.0, cpio/initramfs, Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak", () => {
    // 1) SquashFS 4.0 LE (zstd)
    const sqPath = path.join(tmpDir, "root.sqsh");
    const sq = Buffer.alloc(128, 0);
    sq.write("hsqs", 0, "ascii");
    sq.writeUInt32LE(42, 4); // inodes
    sq.writeUInt32LE(131072, 12); // block size
    sq.writeUInt16LE(6, 20); // zstd
    sq.writeUInt16LE(4, 28); // major
    sq.writeUInt16LE(0, 30); // minor
    sq.writeBigUInt64LE(65536n, 40);
    fs.writeFileSync(sqPath, sq);
    const sqRes = reaFirmwareFsInspect(sqPath);
    assert.equal(sqRes.ok, true);
    assert.equal(sqRes.details.primary_format, "squashfs");
    assert.equal(sqRes.details.parsers[0].compression, "zstd");

    // 2) gzipped initramfs cpio newc with SUID file
    const mkCpio = (name, mode, body) => {
      const nameZ = Buffer.from(name + "\0", "utf8");
      const hex8 = (n) => n.toString(16).padStart(8, "0");
      const hdr =
        "070701" + hex8(1) + hex8(mode) + hex8(0) + hex8(0) + hex8(1) + hex8(0) +
        hex8(body.length) + hex8(0) + hex8(0) + hex8(0) + hex8(0) + hex8(nameZ.length) + hex8(0);
      const pad4 = (len) => Buffer.alloc((4 - (len % 4)) % 4, 0);
      return Buffer.concat([Buffer.from(hdr, "ascii"), nameZ, pad4(110 + nameZ.length), body, pad4(body.length)]);
    };
    const initramfsPath = path.join(tmpDir, "initramfs.cpio.gz");
    const cpioRaw = Buffer.concat([
      mkCpio("bin/su", 0o104755, Buffer.from("ELF!")),
      mkCpio("TRAILER!!!", 0, Buffer.alloc(0)),
    ]);
    fs.writeFileSync(initramfsPath, zlib.gzipSync(cpioRaw));
    const cpioRes = reaFirmwareFsInspect(initramfsPath);
    assert.equal(cpioRes.ok, true);
    assert.equal(cpioRes.details.primary_format, "initramfs_cpio_gzip");
    assert.equal(cpioRes.details.parsers[0].suid_count, 1);

    // 3) Intel SPI IFD with unlocked Host/BIOS write to ME & Descriptor
    const ifdPath = path.join(tmpDir, "spi.bin");
    const ifd = Buffer.alloc(0x200, 0xff);
    ifd.writeUInt32LE(0x0ff0a55a, 0x10);
    ifd.writeUInt32LE((2 << 24) | (0x04 << 16), 0x14); // NR=3 (0..2), FRBA=0x40
    ifd.writeUInt32LE((1 << 8) | 0x08, 0x18); // NM=2, FMBA=0x80
    ifd.writeUInt32LE((0x0000 << 16) | 0x0000, 0x40); // Descriptor 0..0xfff
    ifd.writeUInt32LE((0x01ff << 16) | 0x0100, 0x44); // BIOS
    ifd.writeUInt32LE((0x00ff << 16) | 0x0001, 0x48); // ME
    ifd.writeUInt32LE(0x05ff0000, 0x80); // Host master writeMask=0x05 (Descriptor + ME unlocked!)
    fs.writeFileSync(ifdPath, ifd);
    const ifdRes = reaFirmwareFsInspect(ifdPath);
    assert.equal(ifdRes.ok, true);
    assert.equal(ifdRes.details.primary_format, "intel_ifd");
    assert.ok(ifdRes.details.parsers[0].security_findings.length >= 2);

    // 4) Coreboot FMAP + CBFS
    const cbPath = path.join(tmpDir, "coreboot.rom");
    const cb = Buffer.alloc(512, 0);
    cb.write("__FMAP__", 0, "ascii");
    cb.writeUInt8(1, 8);
    cb.writeUInt8(1, 9);
    cb.write("FLASH", 22, "ascii");
    cb.writeUInt16LE(1, 54);
    cb.writeUInt32LE(0x100, 56);
    cb.writeUInt32LE(0x100, 60);
    cb.write("COREBOOT", 64, "ascii");
    cb.write("LARCHIVE", 256, "ascii");
    cb.writeUInt32BE(16, 264);
    cb.writeUInt32BE(0x50, 268);
    cb.writeUInt32BE(48, 276);
    cb.write("fallback/romstage", 280, "utf8");
    fs.writeFileSync(cbPath, cb);
    const cbRes = reaFirmwareFsInspect(cbPath);
    assert.equal(cbRes.ok, true);
    assert.equal(cbRes.details.primary_format, "coreboot_fmap_cbfs");
    assert.equal(cbRes.details.parsers[0].cbfs_files[0].name, "fallback/romstage");

    // 5) Broadcom TRX
    const trxPath = path.join(tmpDir, "router.trx");
    const trx = Buffer.alloc(64, 0);
    trx.write("HDR0", 0, "ascii");
    trx.writeUInt32LE(64, 4);
    trx.writeUInt32LE(0xdeadbeef, 8);
    trx.writeUInt32LE(0x00010000, 12);
    trx.writeUInt32LE(28, 16);
    fs.writeFileSync(trxPath, trx);
    assert.equal(reaFirmwareFsInspect(trxPath).details.primary_format, "broadcom_trx");

    // 6) Zigbee OTA
    const otaPath = path.join(tmpDir, "sensor.ota");
    const ota = Buffer.alloc(80, 0);
    ota.writeUInt32LE(0x0beef11e, 0);
    ota.writeUInt16LE(0x0100, 4);
    ota.writeUInt16LE(56, 6);
    ota.writeUInt16LE(0x115f, 10);
    ota.write("SensorFW-v2", 20, "utf8");
    ota.writeUInt32LE(80, 52);
    fs.writeFileSync(otaPath, ota);
    const otaRes = reaFirmwareFsInspect(otaPath);
    assert.equal(otaRes.details.primary_format, "zigbee_ota");
    assert.equal(otaRes.details.parsers[0].header_string, "SensorFW-v2");

    // 7) Xilinx 7-Series FPGA .bit
    const fpgaPath = path.join(tmpDir, "design.bit");
    const xHdr = Buffer.concat([
      Buffer.from([0x00, 0x09, 0x0f, 0xf0, 0x0f, 0xf0, 0x0f, 0xf0, 0x0f, 0xf0, 0x00, 0x00, 0x01]),
      Buffer.from("a"), Buffer.from([0x00, 0x05]), Buffer.from("top\0\0"),
      Buffer.from("b"), Buffer.from([0x00, 0x07]), Buffer.from("7a35t\0\0"),
      Buffer.from([0xff, 0xff, 0xaa, 0x99, 0x55, 0x66, 0x00, 0x00]),
    ]);
    fs.writeFileSync(fpgaPath, xHdr);
    const fpgaRes = reaFirmwareFsInspect(fpgaPath);
    assert.equal(fpgaRes.details.primary_format, "fpga_xilinx_7series");
    assert.equal(fpgaRes.details.parsers[0].metadata.part, "7a35t");

    // 8) Chromium .pak v5
    const pakPath = path.join(tmpDir, "resources.pak");
    const pak = Buffer.alloc(64, 0);
    pak.writeUInt32LE(5, 0); // version 5
    pak.writeUInt8(1, 4); // utf8
    pak.writeUInt16LE(1, 8); // 1 resource
    pak.writeUInt16LE(0, 10); // 0 aliases
    // table at 12: 2 entries * 6 = 12 bytes -> data starts at 24
    pak.writeUInt16LE(101, 12);
    pak.writeUInt32LE(24, 14);
    pak.writeUInt16LE(0, 18);
    pak.writeUInt32LE(34, 20);
    pak.write("helloworld", 24, "utf8");
    fs.writeFileSync(pakPath, pak);
    const pakRes = reaFirmwareFsInspect(pakPath);
    assert.equal(pakRes.details.primary_format, "chromium_pak");
    assert.equal(pakRes.details.parsers[0].resources[0].id, 101);
    assert.equal(pakRes.details.parsers[0].resources[0].size, 10);
  });

  it("reaplus_firmware_mmio_scan detects ARM64 MOVZ/MOVK & literal MMIO addresses and maps CMSIS-SVD registers", () => {
    const fwPath = path.join(tmpDir, "mcu.bin");
    const fw = Buffer.alloc(64, 0);
    // ARM64: MOVZ W0, #0x1004  (0x52800000 | (0x1004 << 5) | 0)
    fw.writeUInt32LE((0x52800000 | (0x1004 << 5)) >>> 0, 0);
    // ARM64: MOVK W0, #0x4001, LSL #16  (0x72A00000 | (0x4001 << 5) | 0)
    fw.writeUInt32LE((0x72a00000 | (0x4001 << 5)) >>> 0, 4);
    // Literal pool 32-bit LE: 0x40020000
    fw.writeUInt32LE(0x40020000, 16);
    fs.writeFileSync(fwPath, fw);

    const svdXml = `
      <device><peripherals>
        <peripheral>
          <name>USART1</name>
          <baseAddress>0x40011000</baseAddress>
          <registers>
            <register>
              <name>DR</name>
              <addressOffset>0x04</addressOffset>
              <description>Data register</description>
              <fields><field><name>DATA</name></field></fields>
            </register>
          </registers>
        </peripheral>
      </peripherals></device>`;

    const res = reaFirmwareMmioScan(fwPath, svdXml);
    assert.equal(res.ok, true);
    assert.equal(res.details.svd_match_count, 1);
    assert.equal(res.details.svd_matches[0].address, "0x40011004");
    assert.equal(res.details.svd_matches[0].svd.peripheral, "USART1");
    assert.equal(res.details.svd_matches[0].svd.register, "DR");
  });

  // =========================================================================
  // TIER 1 & 2 — MODULE 4: Web3GameProvidersNext
  // =========================================================================

  it("reaplus_web3_deep_inspect analyzes Solana sBPF ELF and EVM EIP-1167/ERC-1967/CBOR bytecode", () => {
    // 1) Solana sBPF ELF
    const solPath = path.join(tmpDir, "program.so");
    const elf = Buffer.alloc(256, 0);
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(elf, 0);
    elf.writeUInt16LE(263, 18); // EM_SBPF
    Buffer.from("sol_invoke_signed_c\0anchor_lang\0TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA\0").copy(elf, 80);
    fs.writeFileSync(solPath, elf);
    const solRes = reaWeb3DeepInspect(solPath);
    assert.equal(solRes.ok, true);
    assert.equal(solRes.details.ecosystem, "solana_sbpf");
    assert.equal(solRes.details.is_anchor_program, true);
    assert.ok(solRes.details.syscalls.includes("sol_invoke_signed_c"));

    // 2) EVM EIP-1167 minimal proxy clone
    const impl = "deadbeefcafebabedeadbeefcafebabe12345678";
    const proxyHex = `0x363d3d373d3d3d363d73${impl}5af43d82803e903d91602b57fd5bf3`;
    const proxyRes = reaWeb3DeepInspect(proxyHex);
    assert.equal(proxyRes.ok, true);
    assert.equal(proxyRes.details.eip1167_minimal_proxy.detected, true);
    assert.equal(proxyRes.details.eip1167_minimal_proxy.implementation, `0x${impl}`);

    // 3) EVM bytecode with ERC-1967 implementation slot + PUSH4 selector + Solidity CBOR metadata
    // CBOR map { "solc": bytes(0,8,24) } = a1 64 736f6c63 43 000818 (11 bytes) + 000b
    const evmHex =
      "0x63a9059cbb" + // PUSH4 transfer(address,uint256)
      "7f360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" + // ERC-1967 impl slot
      "a164736f6c6343000818000a"; // CBOR length = 10 bytes (a1 + 64 + 4 + 43 + 3 = 10)
    const evmRes = reaWeb3DeepInspect(evmHex);
    assert.equal(evmRes.ok, true);
    assert.equal(evmRes.details.erc1967_slots[0].slot_name, "implementation");
    assert.equal(evmRes.details.cbor_metadata.fields.solc, "0.8.24");
    assert.ok(evmRes.details.push4_selectors.includes("0xa9059cbb"));
  });

  it("reaplus_game_archive_inspect parses Unreal .pak, UnityFS/Addressables, and Sony PSP PBP/PARAM.SFO", () => {
    // 1) Unreal Engine .pak v11
    const pakPath = path.join(tmpDir, "game.pak");
    const upak = Buffer.alloc(128, 0);
    const fOff = 128 - 44;
    upak.writeUInt32LE(0x5a6f12e1, fOff);
    upak.writeUInt32LE(11, fOff + 4); // version 11
    upak.writeBigUInt64LE(64n, fOff + 8);
    upak.writeBigUInt64LE(20n, fOff + 16);
    fs.writeFileSync(pakPath, upak);
    const upakRes = reaGameArchiveInspect(pakPath);
    assert.equal(upakRes.ok, true);
    assert.equal(upakRes.details.format, "unreal_pak");
    assert.equal(upakRes.details.pak_version, 11);

    // 2) Unity Addressables catalog.json
    const catPath = path.join(tmpDir, "catalog.json");
    fs.writeFileSync(catPath, JSON.stringify({
      m_LocatorId: "AddressablesMainContentCatalog",
      m_ProviderIds: ["UnityEngine.ResourceManagement.ResourceProviders.AssetBundleProvider"],
      m_InternalIds: ["assets/hero.prefab", "assets/level1.scene"],
    }));
    const catRes = reaGameArchiveInspect(catPath);
    assert.equal(catRes.ok, true);
    assert.equal(catRes.details.format, "unity_addressables_catalog");
    assert.equal(catRes.details.internal_id_count, 2);

    // 3) Sony PSP PBP with embedded PARAM.SFO
    const sfo = Buffer.alloc(64, 0);
    sfo[0] = 0x00; sfo.write("PSF", 1, "ascii");
    sfo[4] = 1; sfo[5] = 1;
    sfo.writeUInt32LE(36, 8); // keyTableStart
    sfo.writeUInt32LE(48, 12); // dataTableStart
    sfo.writeUInt32LE(1, 16); // entryCount
    sfo.writeUInt16LE(0, 20); // keyOffset
    sfo.writeUInt16LE(0x0204, 22); // utf8
    sfo.writeUInt32LE(10, 24); // dataLen
    sfo.writeUInt32LE(0, 32); // dataOffset
    sfo.write("TITLE\0", 36, "utf8");
    sfo.write("ReaPlusPSP", 48, "utf8");

    const pbp = Buffer.alloc(40 + sfo.length, 0);
    pbp[0] = 0x00; pbp.write("PBP", 1, "ascii");
    pbp.writeUInt32LE(0x00010000, 4);
    pbp.writeUInt32LE(40, 8); // PARAM.SFO offset
    for (let i = 1; i < 8; i++) pbp.writeUInt32LE(40 + sfo.length, 8 + i * 4);
    sfo.copy(pbp, 40);
    const pbpPath = path.join(tmpDir, "EBOOT.PBP");
    fs.writeFileSync(pbpPath, pbp);
    const pbpRes = reaGameArchiveInspect(pbpPath);
    assert.equal(pbpRes.ok, true);
    assert.equal(pbpRes.details.format, "sony_psp_pbp");
    assert.equal(pbpRes.details.param_sfo.TITLE, "ReaPlusPSP");
  });

  it("reaplus_pro_bridges_caps probes bridges cleanly and reports FindTypeRefs.py availability", () => {
    const res = reaProBridgesCaps(undefined, "probe");
    assert.equal(res.ok, true);
    assert.equal(res.details.ghidra_advanced.find_type_refs_script, true);
    assert.equal(res.details.ghidra_advanced.raw_processor_override, true);
    assert.equal(res.details.ghidra_advanced.windows_macho_admitted, true);
  });

  // =========================================================================
  // TIER 3 UPGRADES
  // =========================================================================

  it("Tier 3: reaplus_pe_deep decodes PE Rich Header XOR entries and computes MD5/SHA-256 Rich Hash", () => {
    const p = path.join(tmpDir, "rich.exe");
    const pe = buildSyntheticPe({
      richEntries: [
        { prodId: 0x0105, buildId: 33217, count: 12 }, // Utc1900_CPP
        { prodId: 0x0102, buildId: 33217, count: 1 },  // Linker1400
      ],
    });
    fs.writeFileSync(p, pe);
    const res = reaplus_pe_deep(p);
    assert.equal(res.ok, true);
    assert.ok(res.details.rich_header, "rich_header should be decoded");
    assert.equal(res.details.rich_header.entry_count, 2);
    assert.equal(res.details.rich_header.entries[0].tool_name, "Utc1900_CPP");
    assert.equal(res.details.rich_header.entries[1].tool_name, "Linker1400");
    assert.equal(res.details.rich_header.rich_hash_md5.length, 32);
    assert.equal(res.details.rich_header.rich_hash_sha256.length, 64);
  });

  it("Tier 3: reaplus_model_inspect parses ONNX (.onnx) protobuf ModelProto and ORT (.ort ORTM)", () => {
    // ONNX ModelProto: field 1 varint ir_version=9, field 2 string "pytorch", field 7 GraphProto (field 1 node, field 2 name "main", field 5 init)
    const onnxGraph = Buffer.concat([
      Buffer.from([0x0a, 0x02, 0x08, 0x01]), // node #1
      Buffer.from([0x12, 0x04]), Buffer.from("main"), // graph name
      Buffer.from([0x2a, 0x02, 0x08, 0x01]), // initializer #1
    ]);
    const onnx = Buffer.concat([
      Buffer.from([0x08, 0x09]), // ir_version = 9
      Buffer.from([0x12, 0x07]), Buffer.from("pytorch"), // producer_name
      Buffer.from([0x3a, onnxGraph.length]), onnxGraph,
    ]);
    const onnxPath = path.join(tmpDir, "net.onnx");
    fs.writeFileSync(onnxPath, onnx);
    const oRes = reaplus_model_inspect(onnxPath);
    assert.equal(oRes.ok, true);
    assert.equal(oRes.details.format, "onnx");
    assert.equal(oRes.details.ir_version, 9);
    assert.equal(oRes.details.producer_name, "pytorch");
    assert.equal(oRes.details.graph_node_count, 1);
    assert.equal(oRes.details.graph_initializer_count, 1);

    const ortPath = path.join(tmpDir, "net.ort");
    const ort = Buffer.alloc(32, 0);
    ort.write("ORTM", 4, "ascii");
    fs.writeFileSync(ortPath, ort);
    const ortRes = reaplus_model_inspect(ortPath);
    assert.equal(ortRes.ok, true);
    assert.equal(ortRes.details.format, "onnx-runtime-ort");
  });

  it("Tier 3: reaplus_wheel_inspect catches RECORD declared size mismatches & ZIP trailing bytes; reaplus_apk_signature flags trailing ZIP bytes", () => {
    const modData = Buffer.from("print('hi')\n");
    const sha = crypto.createHash("sha256").update(modData).digest("base64url");
    // Declared size 999 != actual 12
    const record = `pkg/a.py,sha256=${sha},999\npkg-1.0.dist-info/RECORD,,\n`;
    const whlBuf = buildStoredZip([
      { name: "pkg/a.py", data: modData },
      { name: "pkg-1.0.dist-info/METADATA", data: "Name: pkg\nVersion: 1.0\n" },
      { name: "pkg-1.0.dist-info/WHEEL", data: "Wheel-Version: 1.0\nTag: py3-none-any\n" },
      { name: "pkg-1.0.dist-info/RECORD", data: record },
    ], Buffer.from("EXTRA_TRAILING_BYTES"));
    const whlPath = path.join(tmpDir, "pkg-1.0-py3-none-any.whl");
    fs.writeFileSync(whlPath, whlBuf);

    const wRes = reaplus_wheel_inspect(whlPath);
    assert.equal(wRes.ok, true);
    assert.equal(wRes.details.unaccounted_zip_bytes, 20);
    assert.equal(wRes.details.record_verification.size_mismatches.length, 1);
    assert.equal(wRes.details.record_verification.size_mismatches[0].declared_size, 999);

    const apkRes = reaplus_apk_signature(whlPath);
    assert.equal(apkRes.ok, true);
    assert.equal(apkRes.details.unaccounted_zip_bytes, 20);
    assert.ok(apkRes.details.anomalies.some((a) => /trailing/i.test(a)));
  });

  it("Tier 3: reaplus_release_exposure detects DSA, encrypted PKCS#8, OpenSSH, and PGP private key headers", () => {
    const sample = [
      "-----BEGIN DSA PRIVATE KEY-----",
      "-----BEGIN ENCRYPTED PRIVATE KEY-----",
      "-----BEGIN OPENSSH PRIVATE KEY-----",
      "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ].join("\n");
    const res = reaplus_release_exposure({ text: sample });
    assert.equal(res.ok, true);
    const names = res.details.findings.map((f) => f.name);
    assert.ok(names.includes("DSA PRIVATE KEY"));
    assert.ok(names.includes("ENCRYPTED PRIVATE KEY"));
    assert.ok(names.includes("OPENSSH PRIVATE KEY"));
    assert.ok(names.includes("PGP PRIVATE KEY BLOCK"));
  });

  it("Tier 3: reaplus_beam_inspect decodes AtU8 atom table and LocT local functions", () => {
    const p = path.join(tmpDir, "demo.beam");
    // AtU8 chunk: count=2, "demo" (len 4), "hello" (len 5)
    const atu8Body = Buffer.concat([Buffer.from([0, 0, 0, 2, 4]), Buffer.from("demo"), Buffer.from([5]), Buffer.from("hello")]);
    const atu8Pad = Buffer.alloc((4 - (atu8Body.length % 4)) % 4, 0);
    const atu8Hdr = Buffer.alloc(8);
    atu8Hdr.write("AtU8", 0, "ascii");
    atu8Hdr.writeUInt32BE(atu8Body.length, 4);

    // LocT chunk: count=1, atomIdx=2 ("hello"), arity=1, label=42
    const loctBody = Buffer.alloc(16);
    loctBody.writeUInt32BE(1, 0);
    loctBody.writeUInt32BE(2, 4);
    loctBody.writeUInt32BE(1, 8);
    loctBody.writeUInt32BE(42, 12);
    const loctHdr = Buffer.alloc(8);
    loctHdr.write("LocT", 0, "ascii");
    loctHdr.writeUInt32BE(loctBody.length, 4);

    const payload = Buffer.concat([Buffer.from("BEAM"), atu8Hdr, atu8Body, atu8Pad, loctHdr, loctBody]);
    const formHdr = Buffer.alloc(8);
    formHdr.write("FOR1", 0, "ascii");
    formHdr.writeUInt32BE(payload.length, 4);
    fs.writeFileSync(p, Buffer.concat([formHdr, payload]));

    const res = reaplus_beam_inspect(p);
    assert.equal(res.ok, true);
    assert.equal(res.details.atom_count, 2);
    assert.deepEqual(res.details.local_functions, [{ name: "hello", arity: 1, label: 42 }]);
  });

  it("Tier 3: Ghidra processor validation, malformed percent-encoding guard, and reaplus_investigate packer enrichment", () => {
    // 1) Invalid Ghidra -processor rejected cleanly
    const gBad = reaplus_ghidra_analyze(path.join(tmpDir, "raw.bin"), "x86;whoami");
    assert.equal(gBad.ok, false);
    assert.match(gBad.neden, /processor/i);

    // 2) Malformed percent-encoding guard
    assert.equal(hasMalformedPercentEncoding("/mcp%ZZ"), true);
    assert.equal(hasMalformedPercentEncoding("/mcp%2"), true);
    assert.equal(hasMalformedPercentEncoding("/mcp%"), true);
    assert.equal(hasMalformedPercentEncoding("/mcp"), false);
    assert.equal(hasMalformedPercentEncoding("/mcp?a=%20&b=%2F"), false);

    // 3) reaplus_investigate enriches packed PE with packers[] & reaplus_packer_identify recommendation
    const p = path.join(tmpDir, "packed.exe");
    const inv = reaplus_investigate(p);
    assert.equal(inv.ok, true);
    assert.ok(inv.intelligence?.packers?.includes("UPX"));
    assert.ok(inv.intelligence?.recommended_tools?.includes("reaplus_packer_identify"));
  });
});

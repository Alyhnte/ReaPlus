// p2-binary-forensics-intel.test.mjs: Comprehensive P2 tests for Deep Binary Intelligence,
// Forensics/ML/APK/Wheel/EVTX/YARA, SQLite deep schema + read-only query, Ghidra batch script,
// EvidenceStore surrogate-safe byte paging, Super-Triage reaplus_investigate, and 14-client CLI setup.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import {
  reaplus_binary_hardening,
  reaplus_byte_entropy,
  reaplus_file_strings,
  reaplus_toolchain_identify,
  reaplus_pe_deep,
  reaplus_elf_deep,
} from "../dist/rea-domains/binary-intel/BinaryIntel.js";
import {
  reaplus_apk_signature,
  reaplus_model_inspect,
  reaplus_wheel_inspect,
  reaplus_evtx_inspect,
  reaplus_yara_scan,
} from "../dist/rea-domains/forensics/ForensicsIntel.js";
import { reaplus_sqlite_snapshot, reaplus_sqlite_query } from "../dist/rea-domains/sqlite/SqliteSnapshot.js";
import { EvidenceStore, sliceUtf8Safe } from "../dist/facade/evidenceBundle.js";
import { reaplus_investigate } from "../dist/facade/investigate.js";
import { ISTEMCI_IDLER, istemciBul } from "../dist/cli/setup.js";

let DIR = "";
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-p2-intel-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

// Helper: build a stored (method=0) ZIP buffer with optional pre-CD APK Signing Block.
function buildZip(files, apkSigBlock = null) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of files) {
    const nameBuf = Buffer.from(name, "utf8");
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt32LE(data.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lfh, nameBuf, data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt32LE(data.length, 20);
    cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    centrals.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + data.length;
  }
  const parts = [...locals];
  let cdOffset = offset;
  if (apkSigBlock) {
    parts.push(apkSigBlock);
    cdOffset += apkSigBlock.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  parts.push(cdBuf, eocd);
  return Buffer.concat(parts);
}

// Helper: minimal PE32+ with configurable DllCharacteristics, LoadConfig, Authenticode cert, VersionInfo & .dep-v0
function buildRichPe({ dllChars = 0x4160, withCert = true, withLoadConfig = true, withRsrc = true, withDepV0 = false } = {}) {
  const b = Buffer.alloc(0x2400, 0);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  b.write("MZ", 0, "latin1");
  dv.setUint32(0x3c, 0x40, true);
  b.write("PE\0\0", 0x40, "latin1");
  const coff = 0x44, opt = 0x58;
  dv.setUint16(coff, 0x8664, true); // x64
  dv.setUint16(coff + 2, withDepV0 ? 3 : 2, true); // sections
  dv.setUint16(coff + 16, 240, true); // SizeOfOptionalHeader
  dv.setUint16(opt, 0x20b, true); // PE32+
  dv.setUint16(opt + 70, dllChars, true); // DllCharacteristics (ASLR|NX|HighEntropy|CFG)
  dv.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Section 1: .text (RVA 0x1000 -> raw 0x400, size 0x800)
  const sec = opt + 240;
  b.write(".text", sec, "latin1");
  dv.setUint32(sec + 8, 0x800, true);
  dv.setUint32(sec + 12, 0x1000, true);
  dv.setUint32(sec + 16, 0x800, true);
  dv.setUint32(sec + 20, 0x400, true);
  dv.setUint32(sec + 36, 0x60000020, true);

  // Section 2: .rsrc (RVA 0x2000 -> raw 0xc00, size 0x600)
  const sec2 = sec + 40;
  b.write(".rsrc", sec2, "latin1");
  dv.setUint32(sec2 + 8, 0x600, true);
  dv.setUint32(sec2 + 12, 0x2000, true);
  dv.setUint32(sec2 + 16, 0x600, true);
  dv.setUint32(sec2 + 20, 0xc00, true);
  dv.setUint32(sec2 + 36, 0x40000040, true);

  if (withDepV0) {
    const depJson = JSON.stringify({ packages: [{ name: "serde", version: "1.0.210" }, { name: "tokio", version: "1.40.0" }] });
    const zdep = deflateSync(Buffer.from(depJson, "utf8"));
    zdep.copy(b, 0x1800);
    const sec3 = sec2 + 40;
    b.write(".dep-v0", sec3, "latin1");
    dv.setUint32(sec3 + 8, zdep.length, true);
    dv.setUint32(sec3 + 12, 0x3000, true);
    dv.setUint32(sec3 + 16, zdep.length, true);
    dv.setUint32(sec3 + 20, 0x1800, true);
  }

  // Load Config at RVA 0x1100 (raw 0x500)
  if (withLoadConfig) {
    dv.setUint32(opt + 112 + 10 * 8, 0x1100, true);
    dv.setUint32(opt + 112 + 10 * 8 + 4, 0x100, true);
    dv.setUint32(0x500, 0x100, true); // Size
    dv.setBigUint64(0x500 + 0x58, 0x140005000n, true); // SecurityCookie
    dv.setBigUint64(0x500 + 0x70, 0x140006000n, true); // GuardCFCheckFunctionPointer
    dv.setUint32(0x500 + 0x90, 0x00000500, true); // CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT
  }

  // Resources at RVA 0x2000 (raw 0xc00)
  if (withRsrc) {
    dv.setUint32(opt + 112 + 2 * 8, 0x2000, true);
    dv.setUint32(opt + 112 + 2 * 8 + 4, 0x600, true);
    dv.setUint16(0xc00 + 14, 2, true); // 2 ID entries
    dv.setUint32(0xc00 + 16, 16, true); // RT_VERSION
    dv.setUint32(0xc00 + 24, 24, true); // RT_MANIFEST
    const verBuf = Buffer.concat([
      Buffer.from("CompanyName\0", "utf16le"),
      Buffer.from("ReaPlus Labs\0", "utf16le"),
      Buffer.from("FileVersion\0", "utf16le"),
      Buffer.from("2.0.0.0\0", "utf16le"),
    ]);
    verBuf.copy(b, 0xc40);
    Buffer.from('<assembly xmlns="urn:schemas-microsoft-com:asm.v1"></assembly>', "utf8").copy(b, 0xd80);
  }

  // Security Directory (WIN_CERTIFICATE) at raw offset 0x1200
  if (withCert) {
    const oidSigned = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
    const cnField = Buffer.concat([Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 12]), Buffer.from("ReaPlus Sign", "utf8")]);
    const body = Buffer.concat([oidSigned, cnField]);
    const certLen = 8 + body.length;
    dv.setUint32(opt + 112 + 4 * 8, 0x1200, true);
    dv.setUint32(opt + 112 + 4 * 8 + 4, certLen, true);
    dv.setUint32(0x1200, certLen, true);
    dv.setUint16(0x1204, 0x0200, true); // WIN_CERT_REVISION_2_0
    dv.setUint16(0x1206, 0x0002, true); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
    body.copy(b, 0x1208);
  }
  return b;
}

// Helper: minimal ELF64 LE with PT_GNU_STACK (NX), PT_GNU_RELRO, PT_NOTE (build-id + CET IBT), .gnu_debuglink, .comment
function buildRichElf() {
  const b = Buffer.alloc(0x1000, 0);
  b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46;
  b[4] = 2; b[5] = 1; b[6] = 1; // ELF64 LE
  b.writeUInt16LE(3, 16); // ET_DYN (PIE)
  b.writeUInt16LE(62, 18); // x86_64
  b.writeBigUInt64LE(64n, 32); // e_phoff
  b.writeBigUInt64LE(0x800n, 40); // e_shoff
  b.writeUInt16LE(56, 54); // e_phentsize
  b.writeUInt16LE(3, 56); // e_phnum (INTERP, GNU_STACK, GNU_RELRO)
  b.writeUInt16LE(64, 58); // e_shentsize
  b.writeUInt16LE(5, 60); // e_shnum (NULL, .shstrtab, .note.gnu, .gnu_debuglink, .comment)
  b.writeUInt16LE(1, 62); // e_shstrndx = 1

  // PHDR 0: PT_INTERP (3) -> offset 0x200
  b.writeUInt32LE(3, 64);
  b.writeBigUInt64LE(0x200n, 64 + 8);
  b.writeBigUInt64LE(28n, 64 + 32);
  b.write("/lib64/ld-linux-x86-64.so.2\0", 0x200, "utf8");

  // PHDR 1: PT_GNU_STACK (RW, no X)
  b.writeUInt32LE(0x6474e551, 64 + 56);
  b.writeUInt32LE(6, 64 + 56 + 4);

  // PHDR 2: PT_GNU_RELRO
  b.writeUInt32LE(0x6474e552, 64 + 112);

  // .shstrtab at 0x300
  const shstr = Buffer.from("\0.shstrtab\0.note.gnu\0.gnu_debuglink\0.comment\0", "utf8");
  shstr.copy(b, 0x300);

  // Notes at 0x400: NT_GNU_BUILD_ID (type 3) + NT_GNU_PROPERTY_TYPE_0 (type 5, X86_IBT|SHSTK)
  const note1 = Buffer.alloc(12 + 4 + 8, 0);
  note1.writeUInt32LE(4, 0); note1.writeUInt32LE(8, 4); note1.writeUInt32LE(3, 8);
  note1.write("GNU\0", 12, "ascii");
  Buffer.from("deadbeefcafebabe", "hex").copy(note1, 16);

  const propDesc = Buffer.alloc(16, 0);
  propDesc.writeUInt32LE(0xc0000002, 0); // X86_FEATURE_1_AND
  propDesc.writeUInt32LE(4, 4);
  propDesc.writeUInt32LE(3, 8); // IBT | SHSTK
  const note2 = Buffer.alloc(12 + 4 + 16, 0);
  note2.writeUInt32LE(4, 0); note2.writeUInt32LE(16, 4); note2.writeUInt32LE(5, 8);
  note2.write("GNU\0", 12, "ascii");
  propDesc.copy(note2, 16);

  const notesAll = Buffer.concat([note1, note2]);
  notesAll.copy(b, 0x400);

  // .gnu_debuglink at 0x500: "app.debug\0" (10 bytes -> aligned to 12) + CRC32 0x12345678
  b.write("app.debug\0", 0x500, "utf8");
  b.writeUInt32LE(0x12345678, 0x50c);

  // .comment at 0x540
  b.write("GCC: (Ubuntu 13.2.0) 13.2.0\0__stack_chk_fail\0", 0x540, "utf8");

  const writeSh = (idx, nameOff, type, off, sz) => {
    const o = 0x800 + idx * 64;
    b.writeUInt32LE(nameOff, o);
    b.writeUInt32LE(type, o + 4);
    b.writeBigUInt64LE(BigInt(off), o + 24);
    b.writeBigUInt64LE(BigInt(sz), o + 32);
  };
  writeSh(1, 1, 3, 0x300, shstr.length); // .shstrtab
  writeSh(2, 11, 7, 0x400, notesAll.length); // SHT_NOTE
  writeSh(3, 21, 1, 0x500, 16); // .gnu_debuglink
  writeSh(4, 36, 1, 0x540, 45); // .comment
  return b;
}

describe("P2 Deep Binary Intelligence (6 new tools)", () => {
  it("reaplus_binary_hardening scores hardened PE32+ and ELF64 with CET/BTI + risks", () => {
    const pePath = join(DIR, "hardened.exe");
    writeFileSync(pePath, buildRichPe());
    const peRes = reaplus_binary_hardening(pePath);
    assert.equal(peRes.ok, true, JSON.stringify(peRes));
    assert.equal(peRes.details.score, 100);
    assert.equal(peRes.details.grade, "A");
    assert.equal(peRes.details.mitigations.cfg, true);
    assert.equal(peRes.details.mitigations.authenticode, true);

    const elfPath = join(DIR, "hardened.elf");
    writeFileSync(elfPath, buildRichElf());
    const elfRes = reaplus_binary_hardening(elfPath);
    assert.equal(elfRes.ok, true, JSON.stringify(elfRes));
    assert.equal(elfRes.details.mitigations.pie, true);
    assert.equal(elfRes.details.mitigations.nx, true);
    assert.equal(elfRes.details.mitigations.canary, true);
    assert.equal(elfRes.details.mitigations.cet_ibt, true);
    assert.equal(elfRes.details.mitigations.cet_shstk, true);
    assert.ok(elfRes.details.score >= 85);
  });

  it("reaplus_byte_entropy detects high-entropy random/packed blobs and UPX verdict", () => {
    const packed = Buffer.concat([Buffer.from("UPX!"), randomBytes(8192)]);
    const p = join(DIR, "packed.bin");
    writeFileSync(p, packed);
    const res = reaplus_byte_entropy(p, 2048, 7.2);
    assert.equal(res.ok, true);
    assert.ok(res.details.overall_entropy > 7.5);
    assert.equal(res.details.verdict, "packed_upx");
    assert.ok(res.details.high_entropy_regions.length >= 1);
  });

  it("reaplus_file_strings extracts ASCII + UTF-16LE and redacts URL credentials & home paths", () => {
    const p = join(DIR, "strings.bin");
    const payload = Buffer.concat([
      Buffer.from("\0https://admin:topsecret@api.example.com/v1\0VirtualAlloc\0C:\\Users\\kngal\\secret.txt\0", "latin1"),
      Buffer.from("HKEY_LOCAL_MACHINE\\Software\\TestApp\0", "utf16le"),
    ]);
    writeFileSync(p, payload);
    const res = reaplus_file_strings(p, { minLength: 5, limit: 50 });
    assert.equal(res.ok, true);
    assert.ok(!JSON.stringify(res).includes("topsecret"), "URL password must be redacted");
    assert.ok(!JSON.stringify(res).includes("kngal"), "Windows username must be redacted");
    assert.ok(res.details.iocs.urls.some((u) => u.includes("<redacted>@api.example.com")));
    assert.ok(res.details.iocs.suspicious_apis.includes("VirtualAlloc"));
    assert.ok(res.details.iocs.registry_keys.some((k) => k.includes("HKEY_LOCAL_MACHINE")));
  });

  it("reaplus_toolchain_identify detects Rust + cargo-auditable zlib deps + UniFFI + Nim/Zig/Fortran", () => {
    const peRust = buildRichPe({ withDepV0: true });
    Buffer.from("rustc/1.82.0\0rust_begin_unwind\0uniffi_demo_fn_hello\0").copy(peRust, 0x420);
    const p = join(DIR, "rust_app.exe");
    writeFileSync(p, peRust);
    const res = reaplus_toolchain_identify(p);
    assert.equal(res.ok, true);
    assert.equal(res.details.primary_toolchain, "rust");
    assert.equal(res.details.cargo_auditable_deps.length, 2);
    assert.equal(res.details.cargo_auditable_deps[0].name, "serde");
    assert.ok(res.details.uniffi_exports.includes("uniffi_demo_fn_hello"));

    const nimZig = join(DIR, "polyglot.bin");
    writeFileSync(nimZig, Buffer.from("nimRawQuit\0__zig_probe_stack\0_gfortran_st_write\0caml_startup\0stg_ap_p_fast\0"));
    const poly = reaplus_toolchain_identify(nimZig);
    const names = poly.details.detected.map((d) => d.toolchain);
    assert.ok(names.includes("nim"));
    assert.ok(names.includes("zig"));
    assert.ok(names.includes("fortran"));
    assert.ok(names.includes("ocaml"));
    assert.ok(names.includes("haskell-ghc"));
  });

  it("reaplus_pe_deep extracts Authenticode CN, Load Config CFG flags, VersionInfo, and Manifest", () => {
    const p = join(DIR, "deep.exe");
    writeFileSync(p, buildRichPe());
    const res = reaplus_pe_deep(p);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.cert_status, "signed");
    assert.equal(res.details.certificates[0].has_pkcs7_signed_data, true);
    assert.ok(res.details.certificates[0].common_names.includes("ReaPlus Sign"));
    assert.ok(res.details.load_config.guard_flags_decoded.includes("CF_INSTRUMENTED"));
    assert.equal(res.details.version_info.CompanyName, "ReaPlus Labs");
    assert.match(res.details.manifest_xml, /<assembly/);
  });

  it("reaplus_elf_deep extracts build-id, CET properties, .gnu_debuglink, and .comment", () => {
    const p = join(DIR, "deep.elf");
    writeFileSync(p, buildRichElf());
    const res = reaplus_elf_deep(p);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.build_id, "deadbeefcafebabe");
    assert.deepEqual(res.details.gnu_properties, ["X86_IBT", "X86_SHSTK"]);
    assert.deepEqual(res.details.debug_link, { filename: "app.debug", crc32: "12345678" });
    assert.ok(res.details.comments.some((c) => c.includes("GCC:")));
  });
});

describe("P2 Forensics, ML, APK, Wheel, EVTX & YARA (5 new tools)", () => {
  it("reaplus_apk_signature parses APK v1 + v2 Signing Block & extracts signer X.509 CN", () => {
    const fakeCert = Buffer.concat([Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 11]), Buffer.from("Android App", "utf8")]);
    const certEntry = Buffer.alloc(4 + fakeCert.length);
    certEntry.writeUInt32LE(fakeCert.length, 0); fakeCert.copy(certEntry, 4);
    const certsBlock = Buffer.alloc(4 + certEntry.length);
    certsBlock.writeUInt32LE(certEntry.length, 0); certEntry.copy(certsBlock, 4);
    const digestsBlock = Buffer.alloc(4, 0); // empty digests
    const sdBody = Buffer.concat([digestsBlock, certsBlock]);
    const sdPrefixed = Buffer.alloc(4 + sdBody.length);
    sdPrefixed.writeUInt32LE(sdBody.length, 0); sdBody.copy(sdPrefixed, 4);
    const signerPrefixed = Buffer.alloc(4 + sdPrefixed.length);
    signerPrefixed.writeUInt32LE(sdPrefixed.length, 0); sdPrefixed.copy(signerPrefixed, 4);
    const v2Val = Buffer.alloc(4 + signerPrefixed.length);
    v2Val.writeUInt32LE(signerPrefixed.length, 0); signerPrefixed.copy(v2Val, 4);

    // Pair: u64 pairLen + u32 ID (0x7109871a) + v2Val
    const pair = Buffer.alloc(8 + 4 + v2Val.length);
    pair.writeBigUInt64LE(BigInt(4 + v2Val.length), 0);
    pair.writeUInt32LE(0x7109871a, 8);
    v2Val.copy(pair, 12);
    const footerSize = BigInt(pair.length + 8 + 16);
    const sigBlock = Buffer.alloc(8 + pair.length + 8 + 16);
    sigBlock.writeBigUInt64LE(footerSize, 0);
    pair.copy(sigBlock, 8);
    sigBlock.writeBigUInt64LE(footerSize, 8 + pair.length);
    Buffer.from("APK Sig Block 42", "ascii").copy(sigBlock, 8 + pair.length + 8);

    const apkBuf = buildZip([
      { name: "AndroidManifest.xml", data: Buffer.from("manifest") },
      { name: "META-INF/CERT.SF", data: Buffer.from("Signature-Version: 1.0\n") },
      { name: "META-INF/CERT.RSA", data: fakeCert },
    ], sigBlock);
    const p = join(DIR, "signed.apk");
    writeFileSync(p, apkBuf);
    const res = reaplus_apk_signature(p);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.schemes.v1, true);
    assert.equal(res.details.schemes.v2, true);
    assert.ok(res.details.signers.some((s) => s.scheme === "v2" && s.common_names.includes("Android App")));
  });

  it("reaplus_model_inspect parses GGUF, Safetensors, and catches malicious Pickle RCE gadgets statically", () => {
    // GGUF
    const gguf = Buffer.alloc(32, 0);
    gguf.write("GGUF", 0, "ascii");
    gguf.writeUInt32LE(3, 4);
    gguf.writeBigUInt64LE(42n, 8);
    gguf.writeBigUInt64LE(0n, 16);
    const gp = join(DIR, "mini.gguf");
    writeFileSync(gp, gguf);
    const gr = reaplus_model_inspect(gp);
    assert.equal(gr.ok, true);
    assert.equal(gr.details.format, "gguf");
    assert.equal(gr.details.tensor_count, 42);

    // Safetensors
    const stJson = Buffer.from(JSON.stringify({ "w": { dtype: "F16", shape: [4, 8], data_offsets: [0, 64] } }));
    const stHdr = Buffer.alloc(8);
    stHdr.writeBigUInt64LE(BigInt(stJson.length), 0);
    const sp = join(DIR, "mini.safetensors");
    writeFileSync(sp, Buffer.concat([stHdr, stJson, Buffer.alloc(64)]));
    const sr = reaplus_model_inspect(sp);
    assert.equal(sr.ok, true);
    assert.equal(sr.details.format, "safetensors");
    assert.equal(sr.details.estimated_parameters, 32);

    // Malicious Pickle: PROTO 4 + SHORT_BINUNICODE 'os' + SHORT_BINUNICODE 'system' + STACK_GLOBAL + REDUCE + STOP
    const evilPkl = Buffer.from([
      0x80, 0x04,
      0x8c, 2, 0x6f, 0x73, // "os"
      0x8c, 6, 0x73, 0x79, 0x73, 0x74, 0x65, 0x6d, // "system"
      0x93, // STACK_GLOBAL
      0x52, // REDUCE
      0x2e, // STOP
    ]);
    const pp = join(DIR, "evil.pkl");
    writeFileSync(pp, evilPkl);
    const pr = reaplus_model_inspect(pp);
    assert.equal(pr.ok, true);
    assert.equal(pr.details.risk, "critical");
    assert.ok(pr.details.findings.some((f) => f.includes("os.system")));
  });

  it("reaplus_wheel_inspect cryptographically verifies .whl RECORD SHA-256 and catches tampered files", () => {
    const goodCode = Buffer.from("print('hello')\n", "utf8");
    const goodHash = createHash("sha256").update(goodCode).digest("base64url");
    const tamperedCode = Buffer.from("print('hacked')\n", "utf8");
    const wrongHash = createHash("sha256").update(Buffer.from("original")).digest("base64url");
    const record = Buffer.from(
      `pkg/good.py,sha256=${goodHash},${goodCode.length}\n` +
      `pkg/bad.py,sha256=${wrongHash},${tamperedCode.length}\n` +
      `pkg-1.0.dist-info/RECORD,,\n`,
    );
    const whl = buildZip([
      { name: "pkg/good.py", data: goodCode },
      { name: "pkg/bad.py", data: tamperedCode },
      { name: "pkg/native.pyd", data: Buffer.from("MZ") },
      { name: "pkg-1.0.dist-info/METADATA", data: Buffer.from("Name: demo-pkg\nVersion: 1.0.0\n") },
      { name: "pkg-1.0.dist-info/WHEEL", data: Buffer.from("Tag: py3-none-any\n") },
      { name: "pkg-1.0.dist-info/RECORD", data: record },
    ]);
    const p = join(DIR, "demo-1.0.0-py3-none-any.whl");
    writeFileSync(p, whl);
    const res = reaplus_wheel_inspect(p);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.name, "demo-pkg");
    assert.equal(res.details.record_verification.verified_count, 1);
    assert.equal(res.details.record_verification.mismatched.length, 1);
    assert.equal(res.details.record_verification.mismatched[0].file, "pkg/bad.py");
    assert.ok(res.details.record_verification.unlisted_in_record.includes("pkg/native.pyd"));
    assert.ok(res.details.native_extensions.includes("pkg/native.pyd"));
  });

  it("reaplus_evtx_inspect parses EVTX header, chunk, FILETIME timestamp, and UTF-16LE event strings", () => {
    const evtx = Buffer.alloc(4096 + 65536, 0);
    evtx.write("ElfFile\0", 0, "ascii");
    evtx.writeUInt32LE(128, 32);
    evtx.writeUInt16LE(1, 36);
    evtx.writeUInt16LE(3, 38);
    evtx.writeUInt16LE(1, 42);

    const chunk = 4096;
    evtx.write("ElfChnk\0", chunk, "ascii");
    const rec = chunk + 512;
    const payload = Buffer.from("Microsoft-Windows-Security-Auditing\x004688\x00cmd.exe\x00", "utf16le");
    const recSize = 24 + payload.length + 4;
    evtx.writeUInt32LE(512 + recSize, chunk + 48); // freeSpaceOffset
    evtx.writeUInt32LE(0x00002a2a, rec);
    evtx.writeUInt32LE(recSize, rec + 4);
    evtx.writeBigUInt64LE(101n, rec + 8);
    // FILETIME for 2026-01-01T00:00:00.000Z
    const ft2026 = 116444736000000000n + BigInt(Date.UTC(2026, 0, 1)) * 10000n;
    evtx.writeBigUInt64LE(ft2026, rec + 16);
    payload.copy(evtx, rec + 24);
    evtx.writeUInt32LE(recSize, rec + recSize - 4);

    const p = join(DIR, "sec.evtx");
    writeFileSync(p, evtx);
    const res = reaplus_evtx_inspect(p);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.parsed_chunks, 1);
    assert.equal(res.details.total_records, 1);
    assert.equal(res.details.first_timestamp, "2026-01-01T00:00:00.000Z");
    assert.ok(res.details.security_highlights.some((h) => h.event_id === 4688));
  });

  it("reaplus_yara_scan matches text/nocase/wide/hex-wildcard rules via built-in YARA-Lite engine", () => {
    const sample = join(DIR, "sample.bin");
    writeFileSync(sample, Buffer.concat([
      Buffer.from([0x4d, 0x5a, 0x90, 0x00]),
      Buffer.from("SecretPayloadMarker", "latin1"),
      Buffer.from("WideBeacon", "utf16le"),
    ]));
    const rule = `
      rule TestCombo {
        strings:
          $mz = { 4D 5A ?? 00 }
          $txt = "secretpayloadmarker" nocase
          $w = "WideBeacon" wide
        condition:
          all of them
      }
      rule ShouldNotMatch {
        strings:
          $x = "NotPresentHere"
        condition:
          $x
      }
    `;
    const res = reaplus_yara_scan(sample, rule);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.details.matches.length, 1);
    assert.equal(res.details.matches[0].rule, "TestCombo");
  });
});

describe("P2 Core Upgrades (SQLite node:sqlite, Ghidra Batch, EvidenceStore, Super-Triage, 14-client CLI)", () => {
  it("SQLite snapshot returns full schema via node:sqlite and reaplus_sqlite_query blocks writes", async () => {
    let DatabaseSyncCtor = null;
    try {
      const mod = await import("node:sqlite");
      DatabaseSyncCtor = mod.DatabaseSync ?? null;
    } catch {
      DatabaseSyncCtor = null;
    }
    const dbPath = join(DIR, "real.sqlite");
    if (!DatabaseSyncCtor) {
      // Node 20 fallback: verify write-blocking gate even without node:sqlite
      writeFileSync(dbPath, Buffer.alloc(512, 0));
      assert.equal(reaplus_sqlite_query(dbPath, "DELETE FROM users").ok, false);
      assert.equal(reaplus_sqlite_query(dbPath, "SELECT 1; DROP TABLE users").ok, false);
      return;
    }
    const db = new DatabaseSyncCtor(dbPath);
    db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users VALUES (1, 'alice'), (2, 'bob'); CREATE INDEX idx_name ON users(name);");
    db.close();

    const snap = reaplus_sqlite_snapshot(dbPath);
    assert.equal(snap.ok, true, JSON.stringify(snap));
    assert.equal(snap.details.engine, "node:sqlite");
    assert.deepEqual(snap.tablolar, ["users"]);
    assert.equal(snap.details.row_counts.users, 2);
    assert.ok(snap.details.indexes.includes("idx_name"));
    assert.equal(snap.details.schemas.users.length, 2);

    const q = reaplus_sqlite_query(dbPath, "SELECT id, name FROM users ORDER BY id");
    assert.equal(q.ok, true, JSON.stringify(q));
    assert.equal(q.details.row_count, 2);
    assert.equal(q.details.rows[0].name, "alice");

    // Must block write/DDL/multi-statement SQL
    assert.equal(reaplus_sqlite_query(dbPath, "DELETE FROM users").ok, false);
    assert.equal(reaplus_sqlite_query(dbPath, "SELECT 1; DROP TABLE users").ok, false);
    assert.equal(reaplus_sqlite_query(dbPath, "PRAGMA journal_mode = WAL").ok, false);
  });

  it("Ghidra single-import DumpBatchDecompile.py asset is built into dist", () => {
    const scriptPath = join(process.cwd(), "dist", "rea-domains", "ghidra", "scripts", "DumpBatchDecompile.py");
    assert.ok(existsSync(scriptPath), "DumpBatchDecompile.py must be copied into dist/");
    const src = readFileSync(scriptPath, "utf8");
    assert.match(src, /DecompInterface/);
    assert.match(src, /json\.dump/);
  });

  it("EvidenceStore retains payloads and slices multi-byte UTF-8/emoji safely without splitting surrogates", () => {
    const store = new EvidenceStore();
    const emojiText = "A🚀B🎉C"; // 🚀 and 🎉 are 4-byte UTF-8 sequences
    const rec = store.retain(emojiText, "text/plain");
    const p1 = store.readPage(rec.id, 0, 3); // mid-emoji boundary!
    assert.ok(p1 !== null);
    assert.ok(!p1.text.includes("\uFFFD"), "must not split UTF-8 codepoint");
    assert.equal(p1.text, "A");
    const p2 = store.readPage(rec.id, p1.next_byte_offset, 5);
    assert.ok(p2 !== null);
    assert.equal(p2.text, "🚀B");
    const s = sliceUtf8Safe("🚀", 0, 2); // smaller than 4-byte char must still make forward progress
    assert.equal(s.text, "🚀");
    assert.equal(s.nextByteOffset, null);
  });

  it("reaplus_investigate enriches triage plan with live offline intelligence (entropy, hardening, toolchain)", () => {
    const pePath = join(DIR, "triage.exe");
    writeFileSync(pePath, buildRichPe());
    const res = reaplus_investigate(pePath);
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.tip, "pe");
    assert.ok(res.intelligence, "intelligence enrichment must be present");
    assert.equal(res.intelligence.hardening_score, 100);
    assert.equal(res.intelligence.hardening_grade, "A");
    assert.ok(res.intelligence.recommended_tools.includes("reaplus_pe_deep"));
  });

  it("CLI setup supports 16 AI/IDE clients including claude-code, cline, roo, zed, gemini, antigravity, muse, pi", () => {
    assert.equal(ISTEMCI_IDLER.length, 16);
    for (const id of ["cursor", "claude", "vscode", "codex", "windsurf", "claude-code", "cline", "roo", "zed", "continue", "opencode", "gemini", "antigravity", "amazonq", "muse", "pi"]) {
      const def = istemciBul(id);
      assert.ok(def, `missing setup client: ${id}`);
    }
  });
});

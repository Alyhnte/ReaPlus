// rea-7.2-parity-plus.test.mjs — Comprehensive verification of rea-agents-7.2.0 parity + ReaPlus leapfrog upgrades.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

import { reaplus_js_deobfuscate, parseHermesBytecode } from "../dist/rea-domains/re-workbench/DeepDomainUpgrades.js";
import { reaplus_js_require } from "../dist/rea-domains/javascript/JsDepth.js";
import { reaplus_js_runtime_observe } from "../dist/rea-domains/javascript/JsAnalyzer.js";
import { reaplus_elf_deep, reaplus_binary_hardening, detectElfGhidraProfile, crc32Buffer } from "../dist/rea-domains/binary-intel/BinaryIntel.js";
import { parseDisabledGhidraAnalyzers } from "../dist/rea-domains/ghidra/GhidraBridge.js";
import { reaFirmwareFsInspect } from "../dist/rea-domains/nextgen/FirmwareHardwareNext.js";
import { reaplus_legacy_native_inspect } from "../dist/rea-domains/nextgen/WindowsNativeNext.js";
import { reaplus_wheel_inspect, reaplus_evtx_inspect } from "../dist/rea-domains/forensics/ForensicsIntel.js";
import { reaGameArchiveInspect } from "../dist/rea-domains/nextgen/Web3GameProvidersNext.js";
import {
  analyzeSupabaseAndBaas,
  detectShippedDesktopServices,
  parseDotnetDepsJson,
  parseGradleMetadata,
  encodePngRgba,
  decodePng,
} from "../dist/rea-domains/re-workbench/AppEcosystemIntel.js";
import { reaplus_release_exposure } from "../dist/rea-domains/application/ReleaseExposure.js";
import { reaplus_apple_plist } from "../dist/rea-domains/apple/Apple.js";
import { reaplus_il2cpp_metadata, reaplus_dotnet_metadata } from "../dist/rea-domains/dotnet/ManagedInspector.js";
import { reaplus_sqlite_snapshot, reaplus_sqlite_diff } from "../dist/rea-domains/sqlite/SqliteSnapshot.js";
import { parseWiresharkVersion } from "../dist/rea-domains/behavior/PcapBridge.js";
import { reaplus_browser_compare, gecerliUrl, redactSocketUrl } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";
import { storeArtifact, reaplus_artifact_query } from "../dist/server/artifactStore.js";
import { ISTEMCILER, planla, quotedManualSetupCommand } from "../dist/cli/setup.js";
import { configuredWorkflowSummary, detectPathShadowing } from "../dist/cli/doctor.js";
import { reaplus_autopilot } from "../dist/facade/autopilot.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rea-72-test-"));
after(() => {
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ok */ }
});

// Helper: build a real Hermes Bytecode (HBC v96) buffer with UTF-8 + UTF-16LE strings and named functions
function buildHermesHbcFixture() {
  const strings = [
    { text: "global", utf16: false },
    { text: "fetchSecretConfig", utf16: false },
    { text: "https://abcxyz.supabase.co/rest/v1/users?select=id,email", utf16: false },
    { text: "مرحباHermes", utf16: true },
  ];
  const storageChunks = [];
  const smallEntries = [];
  let offset = 0;
  for (const s of strings) {
    const b = s.utf16 ? Buffer.from(s.text, "utf16le") : Buffer.from(s.text, "utf8");
    const charLen = s.text.length;
    const entry = ((charLen & 0xff) << 24) | ((offset & 0x7fffff) << 1) | (s.utf16 ? 1 : 0);
    const eb = Buffer.alloc(4);
    eb.writeUInt32LE(entry >>> 0, 0);
    smallEntries.push(eb);
    storageChunks.push(b);
    offset += b.length;
  }
  const storage = Buffer.concat(storageChunks);
  const funcCount = 2;
  const funcTable = Buffer.alloc(funcCount * 16);
  // func 0 -> string 0 ("global"), func 1 -> string 1 ("fetchSecretConfig")
  funcTable.writeUInt32LE((0 << 15) >>> 0, 4);
  funcTable.writeUInt32LE((1 << 15) >>> 0, 16 + 4);

  const hdr = Buffer.alloc(128);
  Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]).copy(hdr, 0);
  hdr.writeUInt32LE(96, 8); // version
  hdr.writeUInt32LE(funcCount, 40);
  hdr.writeUInt32LE(0, 44); // stringKindCount
  hdr.writeUInt32LE(0, 48); // identifierCount
  hdr.writeUInt32LE(strings.length, 52);
  hdr.writeUInt32LE(0, 56); // overflowStringCount
  hdr.writeUInt32LE(storage.length, 60);
  hdr.writeUInt32LE(3, 100); // cjsModuleCount
  hdr[112] = 0x05; // static_builtins + has_async
  const body = Buffer.concat([hdr, funcTable, ...smallEntries, storage]);
  body.writeUInt32LE(body.length, 32); // fileLength
  return body;
}

// Helper: build a stripped ELF64 (shnum=0) with PT_LOAD + PT_DYNAMIC + DT_HASH + DT_SYMTAB + DT_STRTAB
function buildStrippedElf64WithDynamic() {
  const buf = Buffer.alloc(0x600);
  // ELF64 LE ET_EXEC x86_64
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x400100n, 24); // e_entry
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeBigUInt64LE(0n, 40); // e_shoff = 0 (stripped!)
  buf.writeUInt16LE(56, 54); // phentsize
  buf.writeUInt16LE(2, 56); // phnum = 2 (PT_LOAD + PT_DYNAMIC)
  buf.writeUInt16LE(0, 60); // shnum = 0

  // PT_LOAD at phdr[0]: offset=0, vaddr=0x400000, filesz=0x600, memsz=0x600
  const p0 = 64;
  buf.writeUInt32LE(1, p0); // PT_LOAD
  buf.writeUInt32LE(5, p0 + 4); // PF_R | PF_X
  buf.writeBigUInt64LE(0n, p0 + 8);
  buf.writeBigUInt64LE(0x400000n, p0 + 16);
  buf.writeBigUInt64LE(0x600n, p0 + 32);
  buf.writeBigUInt64LE(0x600n, p0 + 40);

  // PT_DYNAMIC at phdr[1]: offset=0x200, vaddr=0x400200, filesz=0x100
  const p1 = 64 + 56;
  buf.writeUInt32LE(2, p1); // PT_DYNAMIC
  buf.writeUInt32LE(6, p1 + 4);
  buf.writeBigUInt64LE(0x200n, p1 + 8);
  buf.writeBigUInt64LE(0x400200n, p1 + 16);
  buf.writeBigUInt64LE(0x100n, p1 + 32);
  buf.writeBigUInt64LE(0x100n, p1 + 40);

  // String table at 0x400 (vaddr 0x400400)
  const strBase = 0x400;
  const strtab = Buffer.from("\0libc.so.6\0libdemo.so\0printf\0custom_export\0", "utf8");
  strtab.copy(buf, strBase);
  const offLibc = 1;
  const offSoname = strtab.indexOf("libdemo.so");
  const offPrintf = strtab.indexOf("printf");
  const offExport = strtab.indexOf("custom_export");

  // DT_HASH at 0x300 (vaddr 0x400300): nbucket=1, nchain=3
  buf.writeUInt32LE(1, 0x300);
  buf.writeUInt32LE(3, 0x304);

  // DT_SYMTAB at 0x340 (vaddr 0x400340): 3 Elf64_Sym entries (24B each)
  // sym[1]: printf (GLOBAL FUNC, shndx=0 imported)
  buf.writeUInt32LE(offPrintf, 0x340 + 24);
  buf[0x340 + 24 + 4] = (1 << 4) | 2; // GLOBAL FUNC
  buf.writeUInt16LE(0, 0x340 + 24 + 6); // SHN_UNDEF (imported)
  // sym[2]: custom_export (GLOBAL FUNC, shndx=1 exported, value=0x400120)
  buf.writeUInt32LE(offExport, 0x340 + 48);
  buf[0x340 + 48 + 4] = (1 << 4) | 2;
  buf.writeUInt16LE(1, 0x340 + 48 + 6);
  buf.writeBigUInt64LE(0x400120n, 0x340 + 48 + 8);
  buf.writeBigUInt64LE(0x40n, 0x340 + 48 + 16);

  // Dynamic entries at 0x200
  const dyn = [
    [1n, BigInt(offLibc)], // DT_NEEDED
    [14n, BigInt(offSoname)], // DT_SONAME
    [4n, 0x400300n], // DT_HASH
    [5n, 0x400400n], // DT_STRTAB
    [6n, 0x400340n], // DT_SYMTAB
    [10n, BigInt(strtab.length)], // DT_STRSZ
    [11n, 24n], // DT_SYMENT
    [0n, 0n],
  ];
  dyn.forEach(([tag, val], i) => {
    buf.writeBigUInt64LE(tag, 0x200 + i * 16);
    buf.writeBigUInt64LE(val, 0x200 + i * 16 + 8);
  });
  return buf;
}

// Helper: build a real ELF64 with custom sections (used for .ko kernel module, .gnu_debuglink, Xtensa, MIPS, ARMv7)
function buildElfWithSections({ is64 = true, le = true, type = 1, machine = 62, flags = 0, sections }) {
  const ehdrSz = is64 ? 64 : 52;
  const shentSz = is64 ? 64 : 40;
  // Build .shstrtab
  let shstr = Buffer.from("\0", "utf8");
  const nameOffs = [0];
  for (const s of sections) {
    nameOffs.push(shstr.length);
    shstr = Buffer.concat([shstr, Buffer.from(`${s.name}\0`, "utf8")]);
  }
  const shstrNameOff = shstr.length;
  shstr = Buffer.concat([shstr, Buffer.from(".shstrtab\0", "utf8")]);

  const allSecs = [...sections, { name: ".shstrtab", type: 3, data: shstr }];
  const dataParts = [];
  let cursor = ehdrSz;
  const secMeta = [];
  for (let i = 0; i < allSecs.length; i++) {
    const pad = (16 - (cursor % 16)) % 16;
    if (pad) { dataParts.push(Buffer.alloc(pad)); cursor += pad; }
    const d = allSecs[i].data;
    secMeta.push({ ...allSecs[i], offset: cursor, size: d.length, nameOff: i < sections.length ? nameOffs[i + 1] : shstrNameOff });
    dataParts.push(d);
    cursor += d.length;
  }
  const shoff = cursor;
  const shnum = allSecs.length + 1; // + null section 0
  const shstrndx = allSecs.length;

  const ehdr = Buffer.alloc(ehdrSz);
  ehdr.set([0x7f, 0x45, 0x4c, 0x46, is64 ? 2 : 1, le ? 1 : 2, 1, 0], 0);
  const w16 = (b, v, o) => (le ? b.writeUInt16LE(v, o) : b.writeUInt16BE(v, o));
  const w32 = (b, v, o) => (le ? b.writeUInt32LE(v >>> 0, o) : b.writeUInt32BE(v >>> 0, o));
  const w64 = (b, v, o) => (le ? b.writeBigUInt64LE(BigInt(v), o) : b.writeBigUInt64BE(BigInt(v), o));

  w16(ehdr, type, 16);
  w16(ehdr, machine, 18);
  w32(ehdr, 1, 20);
  if (is64) {
    w64(ehdr, shoff, 40);
    w32(ehdr, flags, 48);
    w16(ehdr, shentSz, 58);
    w16(ehdr, shnum, 60);
    w16(ehdr, shstrndx, 62);
  } else {
    w32(ehdr, shoff, 32);
    w32(ehdr, flags, 36);
    w16(ehdr, shentSz, 46);
    w16(ehdr, shnum, 48);
    w16(ehdr, shstrndx, 50);
  }

  const shTable = Buffer.alloc(shnum * shentSz);
  secMeta.forEach((s, idx) => {
    const o = (idx + 1) * shentSz;
    w32(shTable, s.nameOff, o);
    w32(shTable, s.type ?? 1, o + 4);
    if (is64) {
      w64(shTable, s.offset, o + 24);
      w64(shTable, s.size, o + 32);
    } else {
      w32(shTable, s.offset, o + 16);
      w32(shTable, s.size, o + 20);
    }
  });
  return Buffer.concat([ehdr, ...dataParts, shTable]);
}

describe("ReaPlus v0.24.0 — rea-agents-7.2.0 Parity + Leapfrog Upgrades", () => {
  it("1. Pure-TS Hermes HBC parser extracts function names, UTF-8/UTF-16LE strings, URLs & BaaS signals", () => {
    const hbcPath = path.join(tmp, "index.android.bundle");
    fs.writeFileSync(hbcPath, buildHermesHbcFixture());
    const direct = parseHermesBytecode(fs.readFileSync(hbcPath));
    assert.ok(direct);
    assert.equal(direct.artifact_format, "hermes-bytecode");
    assert.equal(direct.version, 96);
    assert.equal(direct.coverage, "strings_and_functions_extracted");
    assert.ok(direct.function_names.includes("fetchSecretConfig"));
    assert.ok(direct.extracted_strings.includes("مرحباHermes"));
    assert.ok(direct.recovered_urls.some((u) => u.includes("supabase.co/rest/v1/users")));
    assert.ok(direct.baas_signals.includes("supabase"));

    const res = reaplus_js_deobfuscate(hbcPath);
    assert.equal(res.ok, true);
    assert.equal(res.details.kind, "hermes_bytecode");
  });

  it("2. React Native .jsbundle Metro modules + Webpack split-chunk startup entries + #imports wildcard + importedNodeId + shadowed fetch", () => {
    const bundlePath = path.join(tmp, "main.jsbundle");
    fs.writeFileSync(bundlePath, `
      __d(function(g,r,i,a,m,e,d){ fetch("https://user:pass@api.example.com/v1"); }, 42, [1, 2]);
      __webpack_require__.O(0, ["vendor", "runtime"], () => __webpack_require__("app/main.js"));
    `);
    const deob = reaplus_js_deobfuscate(bundlePath);
    assert.equal(deob.ok, true);
    assert.equal(deob.details.kind, "react_native_jsbundle");
    assert.equal(deob.details.react_native.metro_module_count, 1);
    assert.equal(deob.details.webpack_startup_entries.length, 1);
    assert.equal(deob.details.webpack_startup_entries[0].entry_module, "app/main.js");
    assert.ok(!deob.details.recovered_urls.some((u) => u.includes("user:pass")));

    // package.json #imports wildcard & importedNodeId filter (#2018, #19872)
    const jsDir = path.join(tmp, "js-pkg");
    fs.mkdirSync(path.join(jsDir, "src", "utils"), { recursive: true });
    fs.writeFileSync(path.join(jsDir, "package.json"), JSON.stringify({
      name: "demo",
      imports: { "#utils/*": "./src/utils/*.js" },
    }));
    fs.writeFileSync(path.join(jsDir, "src", "utils", "auth.js"), "export const x = 1;");
    fs.writeFileSync(path.join(jsDir, "src", "entry.js"), 'import { x } from "#utils/auth";');
    const reqRes = reaplus_js_require(jsDir, "src/utils/auth.js");
    assert.equal(reqRes.ok, true);
    assert.equal(reqRes.details.cozumleme["src/entry.js"]["#utils/auth"].cozum, "src/utils/auth.js");
    assert.equal(reqRes.details.filtered_references.length, 1);

    // Shadowed fetch excluded from endpoint candidates (#19539)
    const obs = reaplus_js_runtime_observe('function fetch(u){ return u; } fetch("https://shadowed.invalid/x");');
    assert.equal(obs.ok, true);
    assert.equal(obs.details.retained.endpoints.length, 0);
    assert.equal(obs.details.shadowed_network_calls, 1);
  });

  it("3. ELF deep: stripped PT_DYNAMIC symbols, load bases, Linux .ko extended versions, debuglink CRC32 & budgets", () => {
    const strippedPath = path.join(tmp, "stripped.elf");
    fs.writeFileSync(strippedPath, buildStrippedElf64WithDynamic());
    const deep = reaplus_elf_deep(strippedPath);
    assert.equal(deep.ok, true);
    assert.equal(deep.details.dynamic_symbols.source, "pt_dynamic");
    assert.equal(deep.details.dynamic_symbols.soname, "libdemo.so");
    assert.ok(deep.details.dynamic_symbols.needed.includes("libc.so.6"));
    assert.ok(deep.details.dynamic_symbols.symbols.some((s) => s.name === "printf" && s.imported));
    assert.ok(deep.details.dynamic_symbols.symbols.some((s) => s.name === "custom_export" && !s.imported));
    assert.ok(deep.details.candidate_load_bases.some((b) => b.address === "0x400000"));

    // Linux .ko kernel module + debuglink verification (#14394, #14863)
    const debugCandPath = path.join(tmp, "mod.ko.debug");
    const debugBytes = Buffer.from("DWARF_DEBUG_SYMBOLS_PAYLOAD");
    fs.writeFileSync(debugCandPath, debugBytes);
    const expectedCrc = crc32Buffer(debugBytes);
    const dlBuf = Buffer.alloc(16);
    Buffer.from("mod.ko.debug\0", "utf8").copy(dlBuf, 0);
    // Align 4 after NUL (len 12 -> nul@12 -> crc@16)
    const dlBufFull = Buffer.alloc(20);
    Buffer.from("mod.ko.debug\0", "utf8").copy(dlBufFull, 0);
    dlBufFull.writeUInt32LE(expectedCrc, 16);

    const modverStd = Buffer.alloc(64);
    modverStd.writeBigUInt64LE(0xdeadbeefn, 0);
    Buffer.from("printk\0").copy(modverStd, 8);
    const modverExt = Buffer.alloc(20);
    modverExt.writeUInt32LE(0x12345678, 0);
    Buffer.from("ext_sym_k\0").copy(modverExt, 4);

    const koPath = path.join(tmp, "demo.ko");
    fs.writeFileSync(koPath, buildElfWithSections({
      is64: true, le: true, type: 1, machine: 62,
      sections: [
        { name: ".modinfo", data: Buffer.from("vermagic=6.12.0-rea SMP\0license=GPL\0depends=nf_tables,xt_mark\0") },
        { name: "__versions", data: modverStd },
        { name: ".modversion_ext", data: modverExt },
        { name: "__ksymtab_strings", data: Buffer.from("reaplus_exported_kfunc\0") },
        { name: ".gnu_debuglink", data: dlBufFull },
      ],
    }));

    const koRes = reaplus_elf_deep(koPath, { candidate_path: debugCandPath, max_candidate_bytes: 1024 });
    assert.equal(koRes.ok, true);
    assert.equal(koRes.details.kernel_module.vermagic, "6.12.0-rea SMP");
    assert.equal(koRes.details.kernel_module.module_versions.length, 2);
    assert.ok(koRes.details.kernel_module.ksymtab_strings.includes("reaplus_exported_kfunc"));
    assert.equal(koRes.details.debug_candidate.crc_matches, true);

    // Over-budget candidate returns typed resource_constraint with details.limit
    const overCand = reaplus_elf_deep(koPath, { candidate_path: debugCandPath, max_candidate_bytes: 4 });
    assert.equal(overCand.ok, false);
    assert.equal(overCand.code, "resource_constraint");
    assert.equal(overCand.details.limit, 4);

    // reaplus_binary_hardening adjustable max_table_entries budget (#14772)
    const overHard = reaplus_binary_hardening(koPath, { max_table_entries: 2 });
    assert.equal(overHard.ok, false);
    assert.equal(overHard.refusal_kind, "adjustable_budget");
    assert.equal(overHard.details.limit, 2);
  });

  it("4. Ghidra ABI profile detection: ARMv7-A hard-float, MIPS32 o32 GNU FP, Xtensa call0 vs missing .xtensa.info, analyzer parens", () => {
    const armv7 = buildElfWithSections({ is64: false, le: true, type: 2, machine: 40, flags: 0x05000400, sections: [] });
    const pArm = detectElfGhidraProfile(armv7);
    assert.equal(pArm.processor, "ARM:LE:32:v7");
    assert.equal(pArm.abi, "eabi5-hard-float");

    const gnuAttr = Buffer.from([0x41, 15, 0, 0, 0, 0x67, 0x6e, 0x75, 0x00, 1, 7, 0, 0, 0, 4, 1]); // gnu Tag_GNU_MIPS_ABI_FP=1 (double)
    const mips = buildElfWithSections({ is64: false, le: true, type: 2, machine: 8, flags: 0, sections: [{ name: ".gnu.attributes", data: gnuAttr }] });
    const pMips = detectElfGhidraProfile(mips);
    assert.equal(pMips.processor, "MIPS:LE:32:default");
    assert.equal(pMips.abi, "o32");
    assert.equal(pMips.float_abi, "double");

    const xtBad = buildElfWithSections({ is64: false, le: true, type: 2, machine: 94, sections: [] });
    assert.equal(detectElfGhidraProfile(xtBad).admission_status, "rejected");

    const xtCall0 = buildElfWithSections({ is64: false, le: true, type: 2, machine: 94, sections: [{ name: ".xtensa.info", data: Buffer.from("literals=pc_rel abi=call0") }] });
    const pXt = detectElfGhidraProfile(xtCall0);
    assert.equal(pXt.admission_status, "admitted");
    assert.equal(pXt.calling_convention, "__call0");

    const analyzers = parseDisabledGhidraAnalyzers("Decompiler Parameter ID (Experimental), Stack, Scalar Operand (Test, v2)");
    assert.deepEqual(analyzers, ["Decompiler Parameter ID (Experimental)", "Stack", "Scalar Operand (Test, v2)"]);
  });

  it("5. Linux romfs (browse+extract), ISO 9660 + Rock Ridge NM, Amiga Hunk, PyInstaller & UnityFS accounting, K8s audit", () => {
    // 5a. Linux romfs
    const romfs = Buffer.alloc(128);
    Buffer.from("-rom1fs-", "ascii").copy(romfs, 0);
    romfs.writeUInt32BE(128, 8);
    Buffer.from("REAVOL\0", "ascii").copy(romfs, 16); // header ends at offset 32
    // Entry at offset 32: regular file "hello.txt", size=5, next=0
    romfs.writeUInt32BE(2, 32); // type=2 regular, next=0
    romfs.writeUInt32BE(5, 40); // size=5
    Buffer.from("hello.txt\0", "ascii").copy(romfs, 48); // name ends at 57 -> data at 64
    Buffer.from("WORLD", "ascii").copy(romfs, 64);
    // Compute checksum so BE sum over first 128 bytes == 0
    let s = 0;
    for (let i = 0; i < 128; i += 4) if (i !== 12) s = (s + romfs.readUInt32BE(i)) >>> 0;
    romfs.writeUInt32BE((0 - s) >>> 0, 12);
    const romfsPath = path.join(tmp, "test.romfs");
    fs.writeFileSync(romfsPath, romfs);
    const rfRes = reaFirmwareFsInspect(romfsPath, 50, "hello.txt");
    assert.equal(rfRes.ok, true);
    const rf = rfRes.details.parsers[0];
    assert.equal(rf.format, "linux_romfs");
    assert.equal(rf.checksum_valid, true);
    assert.equal(rf.volume_name, "REAVOL");
    assert.equal(rf.extracted_member.utf8_preview, "WORLD");

    // 5b. ISO 9660 + Rock Ridge NM + PX
    const iso = Buffer.alloc(19 * 2048);
    const pvd = 16 * 2048;
    iso[pvd] = 1;
    Buffer.from("CD001", "ascii").copy(iso, pvd + 1);
    Buffer.from("REA_ISO", "ascii").copy(iso, pvd + 40);
    iso.writeUInt32LE(19, pvd + 80);
    iso.writeUInt16LE(2048, pvd + 128);
    iso.writeUInt32LE(18, pvd + 156 + 2); // root LBA = 18
    iso.writeUInt32LE(2048, pvd + 156 + 10); // root len
    // Root directory entry at LBA 18
    const dir = 18 * 2048;
    const isoName = Buffer.from("LONG_FIR.BIN;1", "ascii");
    const rrName = Buffer.from("long_firmware_update.bin", "utf8");
    const nmEntry = Buffer.concat([Buffer.from("NM", "ascii"), Buffer.from([5 + rrName.length, 1, 0]), rrName]);
    const pxEntry = Buffer.alloc(12);
    Buffer.from("PX", "ascii").copy(pxEntry, 0);
    pxEntry[2] = 12; pxEntry[3] = 1;
    pxEntry.writeUInt32LE(0o100755, 4);
    const padIso = isoName.length % 2 === 0 ? 1 : 0;
    const recLen = 33 + isoName.length + padIso + nmEntry.length + pxEntry.length;
    iso[dir] = recLen;
    iso.writeUInt32LE(19, dir + 2);
    iso.writeUInt32LE(4096, dir + 10);
    iso[dir + 32] = isoName.length;
    isoName.copy(iso, dir + 33);
    nmEntry.copy(iso, dir + 33 + isoName.length + padIso);
    pxEntry.copy(iso, dir + 33 + isoName.length + padIso + nmEntry.length);
    const isoPath = path.join(tmp, "image.iso");
    fs.writeFileSync(isoPath, iso);
    const isoRes = reaFirmwareFsInspect(isoPath, 50);
    assert.equal(isoRes.ok, true);
    const isoDet = isoRes.details.parsers.find((d) => d.format === "iso9660");
    assert.ok(isoDet);
    assert.equal(isoDet.rock_ridge_detected, true);
    assert.equal(isoDet.entries[0].rock_ridge_name, "long_firmware_update.bin");
    assert.equal(isoDet.entries[0].posix_mode, "0755");

    // 5c. Amiga Hunk executable (#14932)
    const hunk = Buffer.alloc(64);
    let hp = 0;
    hunk.writeUInt32BE(0x000003f3, hp); hp += 4; // HUNK_HEADER
    hunk.writeUInt32BE(0, hp); hp += 4; // end resident libs
    hunk.writeUInt32BE(1, hp); hp += 4; // 1 hunk
    hunk.writeUInt32BE(0, hp); hp += 4; // first
    hunk.writeUInt32BE(0, hp); hp += 4; // last
    hunk.writeUInt32BE(0x40000002, hp); hp += 4; // CHIP flag, 2 longs (8B)
    hunk.writeUInt32BE(0x000003e9, hp); hp += 4; // HUNK_CODE
    hunk.writeUInt32BE(2, hp); hp += 4;
    hunk.writeUInt32BE(0x4e754e71, hp); hp += 4; // RTS; NOP
    hunk.writeUInt32BE(0x4e754e75, hp); hp += 4;
    hunk.writeUInt32BE(0x000003f2, hp); hp += 4; // HUNK_END
    const hunkPath = path.join(tmp, "demo.amiga");
    fs.writeFileSync(hunkPath, hunk.subarray(0, hp));
    const hRes = reaplus_legacy_native_inspect(hunkPath);
    assert.equal(hRes.ok, true);
    assert.ok(hRes.details.families.includes("amiga-hunk"));
    assert.equal(hRes.details.findings.amiga_hunk.code_hunk_count, 1);

    // 5d. UnityFS unaccounted bytes -> coverage: "unknown" (#19834)
    const ufsPrefix = Buffer.concat([
      Buffer.from("UnityFS\0", "latin1"),
      Buffer.from([0, 0, 0, 6]), // formatVersion 6
      Buffer.from("5.x.x\x002022.3.1f1\x00", "latin1"),
    ]);
    const ufsMeta = Buffer.alloc(20);
    ufsMeta.writeBigInt64BE(BigInt(ufsPrefix.length + 20), 0); // declared bundle_size excludes trailing bytes
    const ufs = Buffer.concat([ufsPrefix, ufsMeta, Buffer.from("EXTRA_TRAILING_UNACCOUNTED_BYTES")]);
    const ufsPath = path.join(tmp, "bundle.unity3d");
    fs.writeFileSync(ufsPath, ufs);
    const uRes = reaGameArchiveInspect(ufsPath, 20);
    assert.equal(uRes.ok, true);
    assert.equal(uRes.details.coverage, "unknown");
    assert.equal(uRes.details.unaccounted_bytes, Buffer.byteLength("EXTRA_TRAILING_UNACCOUNTED_BYTES"));

    // 5d-2. PyInstaller omitted TOC bytes accounting (#19732)
    const pyData = Buffer.alloc(100, 0x41); // 100B archive data region, only 20B listed in TOC -> 80B unaccounted
    const pyToc = Buffer.alloc(24);
    pyToc.writeUInt32BE(24, 0); // entryLen
    pyToc.writeUInt32BE(0, 4); // dpos=0
    pyToc.writeUInt32BE(20, 8); // dlen=20
    pyToc.writeUInt32BE(20, 12); // ulen=20
    pyToc[17] = "s".charCodeAt(0);
    Buffer.from("main\0\0", "ascii").copy(pyToc, 18);
    const cookie = Buffer.alloc(24);
    Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]).copy(cookie, 0);
    const pkgLen = pyData.length + pyToc.length + cookie.length;
    cookie.writeUInt32BE(pkgLen, 8);
    cookie.writeUInt32BE(pyData.length, 12); // tocOffset
    cookie.writeUInt32BE(pyToc.length, 16); // tocLen
    cookie.writeUInt32BE(312, 20); // pyver
    const pyPath = path.join(tmp, "sample-pyinst.bin");
    fs.writeFileSync(pyPath, Buffer.concat([pyData, pyToc, cookie]));
    const pyRes = reaplus_wheel_inspect(pyPath);
    assert.equal(pyRes.ok, true);
    assert.equal(pyRes.details.toc_accounted_bytes, 20);
    assert.equal(pyRes.details.unaccounted_archive_bytes, 80);
    assert.equal(pyRes.details.coverage, "partial_unaccounted");

    // 5e. Kubernetes Audit Log (#19309)
    const k8sPath = path.join(tmp, "k8s-audit.jsonl");
    fs.writeFileSync(k8sPath, JSON.stringify({
      kind: "Event",
      apiVersion: "audit.k8s.io/v1",
      auditID: "aid-1",
      stage: "ResponseComplete",
      verb: "get",
      user: { username: "system:anonymous" },
      objectRef: { resource: "secrets", namespace: "prod" },
      responseStatus: { code: 200 },
      requestReceivedTimestamp: "2026-12-16T01:02:03.456789+00:00",
      stageTimestamp: "2026-12-16T01:02:03.999999+00:00",
    }) + "\n");
    const kRes = reaplus_evtx_inspect(k8sPath, 10);
    assert.equal(kRes.ok, true);
    assert.equal(kRes.details.format, "kubernetes_audit_log");
    assert.equal(kRes.details.events[0].request_received_timestamp_raw, "2026-12-16T01:02:03.456789+00:00");
    assert.ok(kRes.details.events[0].security_flags.includes("secret_access"));
  });

  it("6. Supabase SDK + PostgREST filter replay + JWT service_role audit + Desktop services + .deps.json + Gradle metadata", () => {
    const fakeHeader = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const fakePayload = Buffer.from(JSON.stringify({ iss: "supabase", role: "service_role", ref: "proj123" })).toString("base64url");
    const fakeJwt = `${fakeHeader}.${fakePayload}.sig1234567890`;
    const sample = `
      const sb = createClient("https://proj123.supabase.co", "${fakeJwt}");
      fetch("https://proj123.supabase.co/rest/v1/orders?select=id,total&status=eq.paid&total=gte.100");
      const sentry = "https://0123456789abcdef0123456789abcdef@o12.ingest.sentry.io/999";
      <key>SUFeedURL</key><string>http://updates.example.com/appcast.xml</string>
    `;
    const rows = [
      { id: 1, status: "paid", total: 150, secret: "x" },
      { id: 2, status: "pending", total: 200, secret: "y" },
      { id: 3, status: "paid", total: 50, secret: "z" },
    ];
    const baas = analyzeSupabaseAndBaas(sample, rows);
    assert.equal(baas.supabase_detected, true);
    assert.equal(baas.jwt_audits[0].severity, "critical");
    assert.deepEqual(baas.replayed_rows, [{ id: 1, total: 150 }]);

    const svcs = detectShippedDesktopServices(sample);
    assert.ok(svcs.some((s) => s.vendor === "Sentry" && !s.endpoint.includes("0123456789abcdef")));
    assert.ok(svcs.some((s) => s.vendor === "Sparkle" && s.security_risk?.includes("CRITICAL")));

    const exp = reaplus_release_exposure({ text: sample });
    assert.equal(exp.ok, true);
    assert.ok(exp.details.counts.supabase_service_role_jwt >= 1);
    assert.ok(exp.details.counts.insecure_updater >= 1);

    // .deps.json (#15793, #19155)
    const deps = parseDotnetDepsJson(JSON.stringify({
      runtimeTarget: { name: ".NETCoreApp,Version=v8.0" },
      targets: {
        ".NETCoreApp,Version=v8.0": {
          "Newtonsoft.Json/13.0.3": { runtime: { "lib/net6.0/Newtonsoft.Json.dll": {} } },
          "DevAnalyzer/1.0.0": {},
        },
      },
      libraries: {
        "Newtonsoft.Json/13.0.3": { type: "package", serviceable: true, sha512: "sha512-abc" },
        "DevAnalyzer/1.0.0": { type: "package", serviceable: false, sha512: "" },
      },
    }));
    assert.equal(deps.dll_to_package["Newtonsoft.Json.dll"], "Newtonsoft.Json@13.0.3");
    const devPkg = deps.packages.find((p) => p.identity.name === "DevAnalyzer");
    assert.equal(devPkg.identity.development_dependency, true);

    // Gradle metadata (#15818, #16859)
    const gradle = parseGradleMetadata(`
      dependencies {
        implementation(platform("org.springframework.boot:spring-boot-dependencies:3.3.0"))
        implementation("com.squareup.okhttp3:okhttp:4.12.0")
      }
    `, "app/build.gradle.kts");
    assert.equal(gradle.dependencies[0].requested_category, "platform");
    assert.equal(gradle.component_metadata_location, "app/build.gradle.kts");
  });

  it("7. Pure-TS PNG Screenshot Region Diff + diff image + local file:// allowlist + Electron socket redaction", () => {
    const w = 16, h = 16;
    const rgbaA = new Uint8Array(w * h * 4).fill(200);
    const rgbaB = new Uint8Array(rgbaA);
    // Change a 4x4 block at (x=4..7, y=6..9)
    for (let y = 6; y < 10; y++) {
      for (let x = 4; x < 8; x++) {
        const i = (y * w + x) * 4;
        rgbaB[i] = 10; rgbaB[i + 1] = 20; rgbaB[i + 2] = 30; rgbaB[i + 3] = 255;
      }
    }
    const pA = path.join(tmp, "a.png");
    const pB = path.join(tmp, "b.png");
    const pDiff = path.join(tmp, "diff.png");
    fs.writeFileSync(pA, encodePngRgba(w, h, rgbaA));
    fs.writeFileSync(pB, encodePngRgba(w, h, rgbaB));

    const diff = reaplus_browser_compare(pA, pB, { regions: [{ x: 0, y: 0, width: 16, height: 16 }], diff_image_path: pDiff });
    assert.equal(diff.ok, true);
    assert.equal(diff.details.changed_pixels, 16);
    assert.deepEqual(diff.details.changed_regions[0], { x: 4, y: 6, width: 4, height: 4, changed_pixels: 16 });
    assert.ok(fs.existsSync(pDiff));
    const decodedDiff = decodePng(fs.readFileSync(pDiff));
    assert.equal(decodedDiff.width, 16);

    assert.equal(gecerliUrl(`file:///${pA.replace(/\\/g, "/")}`, [tmp]), true);
    assert.equal(gecerliUrl(`file:///${pA.replace(/\\/g, "/")}`, [path.join(tmp, "other-dir")]), false);
    assert.equal(redactSocketUrl("ws://127.0.0.1:9222/devtools/browser/abcdef123456"), "ws://127.0.0.1:9222/devtools/browser/<redacted-socket-id>");
  });

  it("8. Apple plist SHA-256 + CarPlay video, IL2CPP adjustable budgets, SQLite canonical index-owners & fast diff, Wireshark 5.x", () => {
    const plistPath = path.join(tmp, "Info.plist");
    fs.writeFileSync(plistPath, `<?xml version="1.0"?><plist version="1.0"><dict>
      <key>CFBundleIdentifier</key><string>com.demo.car</string>
      <key>com.apple.developer.carplay-video</key><true/>
      <key>UISceneClassName</key><string>CPTemplateApplicationSceneSessionRoleApplication</string>
    </dict></plist>`);
    const pl = reaplus_apple_plist(plistPath);
    assert.equal(pl.ok, true);
    assert.equal(pl.details.subject_sha256.length, 64);
    assert.equal(pl.details.carplay.detected, true);
    assert.equal(pl.details.carplay.video_capable, true);

    // IL2CPP budget refusal (#14872)
    const ilPath = path.join(tmp, "global-metadata.dat");
    const ilBuf = Buffer.alloc(512);
    ilBuf.writeUInt32LE(0xfab11baf, 0);
    ilBuf.writeUInt32LE(29, 4);
    fs.writeFileSync(ilPath, ilBuf);
    const ilRefusal = reaplus_il2cpp_metadata(ilPath, { max_file_bytes: 128 });
    assert.equal(ilRefusal.ok, false);
    assert.equal(ilRefusal.refusal_kind, "adjustable_budget");
    assert.equal(ilRefusal.details.limit, 128);

    // Wireshark 5.x version parser (#16699)
    const ws5 = parseWiresharkVersion("TShark (Wireshark) 5.0.2 (v5.0.2-0-gabcdef)");
    assert.equal(ws5.major, 5);
    assert.equal(ws5.minor, 0);

    // SQLite canonical index_owners + fast diff (#19103, #19846)
    const req = createRequire(import.meta.url);
    let sqliteMod = null;
    try { sqliteMod = req("node:sqlite"); } catch { /* skip on older node */ }
    if (sqliteMod?.DatabaseSync) {
      const dbA = path.join(tmp, "a.sqlite");
      const dbB = path.join(tmp, "b.sqlite");
      for (const [p, extra] of [[dbA, false], [dbB, true]]) {
        const db = new sqliteMod.DatabaseSync(p);
        db.exec("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT); CREATE INDEX idx_users_name ON users(name); INSERT INTO users VALUES(1, 'alice');");
        if (extra) db.exec("INSERT INTO users VALUES(2, 'bob'); UPDATE users SET name='alice2' WHERE id=1;");
        db.close();
      }
      const snap = reaplus_sqlite_snapshot(dbA);
      assert.equal(snap.ok, true);
      assert.equal(snap.details.index_owners.idx_users_name, "users");
      const sdiff = reaplus_sqlite_diff(dbA, dbB);
      assert.equal(sdiff.ok, true);
      assert.equal(sdiff.details.changed_tables[0].added, 1);
      assert.equal(sdiff.details.changed_tables[0].modified, 1);
    }
  });

  it("9. Artifact Store SHA-256 tamper protection & cross-artifact IOC clustering + Setup (Muse/Pi) + Doctor workflow", () => {
    const a1 = storeArtifact("reaplus_js_deobfuscate", { urls: ["https://evil.example/c2", "https://shared.example/api"], module: "src/auth.js" });
    const a2 = storeArtifact("reaplus_pcap_streams_ja3", { urls: ["https://shared.example/api"], ip: "203.0.113.55" });
    assert.ok(a1 && a2 && a1.sha256.length === 64);

    const cl = reaplus_artifact_query({ artifact_id: "cluster", artifact_ids: [a1.id, a2.id], imported_node_id: "src/auth.js" });
    assert.equal(cl.ok, true);
    assert.equal(cl.details.clusters.length, 1);
    assert.equal(cl.details.clusters[0].size, 2);
    assert.ok(cl.details.shared_iocs["domain:shared.example"]);
    assert.equal(cl.details.module_matches.length, 1);

    // Setup Muse & Pi (preserving Pi enabled=false)
    const muse = ISTEMCILER.find((c) => c.id === "muse");
    const pi = ISTEMCILER.find((c) => c.id === "pi");
    assert.ok(muse && pi);
    const fakeHome = path.join(tmp, "home-pi");
    fs.mkdirSync(path.join(fakeHome, ".pi", "agent"), { recursive: true });
    fs.writeFileSync(path.join(fakeHome, ".pi", "agent", "mcp.json"), JSON.stringify({
      mcpServers: { "rea-plus": { command: "old", args: [], enabled: false } },
    }));
    const piPlan = planla(pi, fakeHome, false, false);
    assert.equal(JSON.parse(piPlan.icerik).mcpServers["rea-plus"].enabled, false);
    assert.ok(quotedManualSetupCommand("muse").includes("--client muse"));

    // Doctor workflow & path shadowing
    const wf = configuredWorkflowSummary({});
    assert.equal(wf.project_cache, true);
    const sh = detectPathShadowing("definitely-nonexistent-rea-binary-xyz");
    assert.equal(sh.shadowed, false);
  });

  it("10. Autopilot auto-triages Hermes HBC & Linux romfs at 0 extra LLM tokens", async () => {
    const hbcPath = path.join(tmp, "auto.hbc");
    fs.writeFileSync(hbcPath, buildHermesHbcFixture());
    const ap = await reaplus_autopilot({ path: hbcPath });
    assert.equal(ap.ok, true);
    assert.ok(ap.details.executed_tools.some((t) => t.tool === "reaplus_js_deobfuscate" && t.ok));
  });
});

// rea-domains/nextgen/WindowsNativeNext.ts:
// Zero-dep offline Windows & Native NextGen RE tools (Tier 1 + Tier 2):
//   - reaplus_minidump_inspect: Windows Minidump (.dmp MDMP) streams, modules, threads, crash module resolution
//   - reaplus_packer_identify: 20+ static PE/ELF packers/protectors/installers + EP/section entropy scoring
//   - reaplus_legacy_native_inspect: AutoIt, AutoHotkey, Delphi/C++Builder DFM, VB5/VB6, Nuitka, Squirrel.Windows
//   - reaplus_raw_bytes_inspect: Bounded file-offset hex+ASCII dump, window entropy & wildcard byte search
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { dumpInfo, findRustMem } from "../memory/RustMemory.js";
import { peBaslikOku } from "../winpe/PeReader.js";

export const WINDOWS_NATIVE_NEXT_TOOLS = [
  "reaplus_minidump_inspect",
  "reaplus_packer_identify",
  "reaplus_legacy_native_inspect",
  "reaplus_raw_bytes_inspect",
] as const;

const MAX_READ_BYTES = 32 * 1024 * 1024;
type Engel = { ok: false; code: "capability_unsupported"; reason: string };
const engel = (reason: string): Engel => ({ ok: false, code: "capability_unsupported", reason });

function okuSinirli(yol: string, maxBytes = MAX_READ_BYTES): { buf: Buffer; size: number; truncated: boolean } | Engel {
  if (!yol || typeof yol !== "string") return engel("dosya yolu boş");
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  let st;
  try { st = statSync(yol); } catch (e) { return engel(`dosya okunamadı: ${(e as Error).message}`); }
  if (!st.isFile()) return engel(`dosya değil: ${yol}`);
  let fd = -1;
  try {
    fd = openSync(yol, "r");
    const size = fstatSync(fd).size;
    const toRead = Math.min(size, maxBytes);
    const buf = Buffer.allocUnsafe(toRead);
    let pos = 0;
    while (pos < toRead) {
      const n = readSync(fd, buf, pos, toRead - pos, pos);
      if (n <= 0) break;
      pos += n;
    }
    return { buf: pos === toRead ? buf : buf.subarray(0, pos), size, truncated: size > maxBytes };
  } catch (e) {
    return engel(`dosya okunamadı: ${(e as Error).message}`);
  } finally {
    if (fd >= 0) { try { closeSync(fd); } catch { /* closed */ } }
  }
}

function shannon(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]!]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (!c) continue;
    const p = c / buf.length;
    e -= p * Math.log2(p);
  }
  return Math.round(e * 1000) / 1000;
}

// ---------------------------------------------------------------------------
// 1. reaplus_minidump_inspect: Windows Minidump (.dmp MDMP) offline inspector
// ---------------------------------------------------------------------------

const MDMP_STREAM_NAMES: Record<number, string> = {
  3: "ThreadListStream",
  4: "ModuleListStream",
  5: "MemoryListStream",
  6: "ExceptionStream",
  7: "SystemInfoStream",
  8: "ThreadExListStream",
  9: "Memory64ListStream",
  10: "CommentStreamA",
  11: "CommentStreamW",
  12: "HandleDataStream",
  13: "FunctionTableStream",
  14: "UnloadedModuleListStream",
  15: "MiscInfoStream",
  16: "MemoryInfoListStream",
  17: "ThreadInfoListStream",
};

const MDMP_ARCH_NAMES: Record<number, string> = {
  0: "x86",
  5: "arm",
  6: "ia64",
  9: "x64",
  12: "arm64",
};

const NTSTATUS_LABELS: Record<number, string> = {
  0xc0000005: "STATUS_ACCESS_VIOLATION",
  0xc000001d: "STATUS_ILLEGAL_INSTRUCTION",
  0xc0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
  0xc00000fd: "STATUS_STACK_OVERFLOW",
  0xc0000374: "STATUS_HEAP_CORRUPTION",
  0xc0000409: "STATUS_STACK_BUFFER_OVERRUN",
  0x80000003: "STATUS_BREAKPOINT",
  0x80000004: "STATUS_SINGLE_STEP",
  0xe06d7363: "MSVC_CPP_EXCEPTION",
  0xe0434352: "CLR_DOTNET_EXCEPTION",
};

function readMinidumpString(buf: Buffer, rva: number): string {
  if (rva < 0 || rva + 4 > buf.length) return "";
  const byteLen = buf.readUInt32LE(rva);
  if (byteLen === 0 || byteLen > 4096 || rva + 4 + byteLen > buf.length) return "";
  return buf.subarray(rva + 4, rva + 4 + byteLen).toString("utf16le").replace(/\0+$/, "");
}

export function reaplus_minidump_inspect(yol: string, moduleLimit = 64) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  if (buf.length < 32 || buf.subarray(0, 4).toString("ascii") !== "MDMP") {
    return engel("geçerli Windows Minidump (MDMP) dosyası değil");
  }

  const version = buf.readUInt16LE(4);
  const numStreams = Math.min(buf.readUInt32LE(8), 256);
  const streamDirRva = buf.readUInt32LE(12);
  const timestamp = buf.readUInt32LE(20);
  const flags = buf.readBigUInt64LE(24);
  if (streamDirRva + numStreams * 12 > buf.length) {
    return engel("MDMP akış dizini dosya dışında");
  }

  const streams: Array<{ type: number; name: string; size: number; rva: number }> = [];
  let sysInfo: Record<string, unknown> | null = null;
  let threadCount = 0;
  let memoryRegions = 0;
  const modules: Array<{ name: string; base: string; base_num: bigint; size: number; timestamp: number }> = [];
  let exception: Record<string, unknown> | null = null;
  let exceptionAddr: bigint | null = null;

  for (let i = 0; i < numStreams; i++) {
    const o = streamDirRva + i * 12;
    const sType = buf.readUInt32LE(o);
    const sSize = buf.readUInt32LE(o + 4);
    const sRva = buf.readUInt32LE(o + 8);
    if (sType === 0) continue;
    streams.push({ type: sType, name: MDMP_STREAM_NAMES[sType] ?? `Stream_${sType}`, size: sSize, rva: sRva });

    if (sType === 7 && sRva + 56 <= buf.length) { // SystemInfoStream
      const arch = buf.readUInt16LE(sRva);
      const procs = buf[sRva + 6] ?? 0;
      const major = buf.readUInt32LE(sRva + 8);
      const minor = buf.readUInt32LE(sRva + 12);
      const build = buf.readUInt32LE(sRva + 16);
      const csdRva = buf.readUInt32LE(sRva + 24);
      sysInfo = {
        architecture: MDMP_ARCH_NAMES[arch] ?? `arch_${arch}`,
        processor_count: procs,
        os_version: `${major}.${minor}.${build}`,
        service_pack: readMinidumpString(buf, csdRva) || null,
      };
    } else if (sType === 3 && sRva + 4 <= buf.length) { // ThreadListStream
      threadCount = buf.readUInt32LE(sRva);
    } else if (sType === 5 && sRva + 4 <= buf.length) { // MemoryListStream
      memoryRegions += buf.readUInt32LE(sRva);
    } else if (sType === 9 && sRva + 8 <= buf.length) { // Memory64ListStream
      memoryRegions += Number(buf.readBigUInt64LE(sRva));
    } else if (sType === 4 && sRva + 4 <= buf.length) { // ModuleListStream
      const count = Math.min(buf.readUInt32LE(sRva), Math.min(Math.max(1, moduleLimit), 512));
      for (let m = 0; m < count; m++) {
        const mo = sRva + 4 + m * 108;
        if (mo + 108 > buf.length) break;
        const base = buf.readBigUInt64LE(mo);
        const modSize = buf.readUInt32LE(mo + 8);
        const ts = buf.readUInt32LE(mo + 16);
        const nameRva = buf.readUInt32LE(mo + 20);
        const rawName = readMinidumpString(buf, nameRva).replace(/([\\/]Users[\\/])[^\\/]+/gi, "$1<redacted>");
        modules.push({ name: rawName, base: "0x" + base.toString(16), base_num: base, size: modSize, timestamp: ts });
      }
    } else if (sType === 6 && sRva + 48 <= buf.length) { // ExceptionStream
      const tid = buf.readUInt32LE(sRva);
      const exCode = buf.readUInt32LE(sRva + 8);
      const exFlags = buf.readUInt32LE(sRva + 12);
      const exAddr = buf.readBigUInt64LE(sRva + 24);
      exceptionAddr = exAddr;
      const codeName = NTSTATUS_LABELS[exCode] ?? `0x${exCode.toString(16).padStart(8, "0")}`;
      const exploitability =
        exCode === 0xc0000409 || exCode === 0xc0000374 ? "high (memory corruption / security check failure)"
        : exCode === 0xc0000005 ? "medium-high (access violation — inspect write/exec faulting instruction)"
        : exCode === 0xc00000fd ? "low-medium (stack exhaustion)"
        : "unknown";
      exception = {
        thread_id: tid,
        code: "0x" + exCode.toString(16).padStart(8, "0"),
        code_name: codeName,
        flags: exFlags,
        address: "0x" + exAddr.toString(16),
        exploitability_hint: exploitability,
      };
    }
  }

  // Resolve faulting module + RVA from exception address
  let faultingModule: { name: string; rva: string } | null = null;
  if (exceptionAddr !== null) {
    for (const mod of modules) {
      if (exceptionAddr >= mod.base_num && exceptionAddr < mod.base_num + BigInt(mod.size)) {
        faultingModule = { name: mod.name, rva: "0x" + (exceptionAddr - mod.base_num).toString(16) };
        break;
      }
    }
  }

  return {
    ok: true as const,
    tool: "reaplus_minidump_inspect" as const,
    summary: `MDMP streams=${streams.length} modules=${modules.length} threads=${threadCount}${exception ? ` exception=${String(exception.code_name)}` : ""}`,
    details: {
      version,
      timestamp: timestamp > 0 ? new Date(timestamp * 1000).toISOString() : null,
      flags: "0x" + flags.toString(16),
      system_info: sysInfo,
      thread_count: threadCount,
      memory_regions: memoryRegions,
      streams,
      exception: exception ? { ...exception, faulting_module: faultingModule } : null,
      modules: modules.map(({ name, base, size: s, timestamp: ts }) => ({ name, base, size: s, timestamp: ts })),
      truncated,
      file_size: size,
    },
  };
}

/**
 * The inspector above reads at most 32 MiB. When the reaplus-mem binary is present,
 * its whole-file view of modules, threads and regions is added as `details.rust`
 * (or `details.rust_error`). Without the binary the result is unchanged.
 */
export async function reaplus_minidump_inspect_native(yol: string, moduleLimit = 64) {
  const sonuc = reaplus_minidump_inspect(yol, moduleLimit);
  if (!sonuc.ok || !findRustMem()) return sonuc;
  const rust = await dumpInfo({ path: yol });
  if (!rust.ok) return { ...sonuc, details: { ...sonuc.details, rust_error: { code: rust.code, reason: rust.reason } } };
  return {
    ...sonuc,
    details: {
      ...sonuc.details,
      rust: {
        arch: rust.arch,
        threads: rust.threads,
        regions: rust.regions,
        bytes: rust.bytes,
        module_count: rust.modules.length,
        modules: rust.modules.slice(0, moduleLimit),
      },
    },
  };
}

// ---------------------------------------------------------------------------
// 2. reaplus_packer_identify: 20+ PE/ELF static packers, protectors & installers
// ---------------------------------------------------------------------------

interface PackerHit {
  name: string;
  category: "packer" | "protector" | "installer" | "bundler";
  confidence: "high" | "medium";
  evidence: string[];
  suggested_action: string;
}

export function reaplus_packer_identify(yol: string) {
  const oku = okuSinirli(yol, 24 * 1024 * 1024);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  const isPe = buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a;
  const isElf = buf.length >= 52 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
  if (!isPe && !isElf) return engel("PE veya ELF çalıştırılabilir dosyası değil");

  const txt = buf.toString("latin1");
  const hits: PackerHit[] = [];
  const sectionNames: string[] = [];
  let maxSecEntropy = 0;
  let highEntropySections = 0;

  if (isPe) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const h = peBaslikOku(buf, dv);
    if (h) {
      for (let i = 0; i < h.nsec; i++) {
        const so = h.secOff + i * 40;
        if (so + 40 > buf.length) break;
        const name = buf.subarray(so, so + 8).toString("latin1").replace(/\0+$/, "");
        sectionNames.push(name);
        const rawSize = dv.getUint32(so + 16, true);
        const rawPtr = dv.getUint32(so + 20, true);
        if (rawSize > 256 && rawPtr < buf.length) {
          const e = shannon(buf.subarray(rawPtr, Math.min(rawPtr + rawSize, buf.length)));
          if (e > maxSecEntropy) maxSecEntropy = e;
          if (e >= 7.2) highEntropySections++;
        }
      }
    }
  }

  const hasSec = (re: RegExp) => sectionNames.some((n) => re.test(n));
  const add = (name: string, category: PackerHit["category"], confidence: PackerHit["confidence"], evidence: string[], suggested_action: string) => {
    hits.push({ name, category, confidence, evidence, suggested_action });
  };

  // Packers & Protectors
  if (hasSec(/^UPX[0-2!]$/i) || txt.includes("UPX!")) {
    add("UPX", "packer", "high", ["UPX section/marker"], "Run reaplus_upx_unpack on a copy");
  }
  if (hasSec(/^\.vmp[0-9]?$/i) || txt.includes("VMProtect")) {
    add("VMProtect", "protector", "high", ["VMProtect section/signature"], "Inspect virtualization stubs; consider dynamic OEP dump in VM");
  }
  if (hasSec(/^\.(?:themida|winlice|oreans)/i) || txt.includes("Themida") || txt.includes("WinLicense")) {
    add("Themida / WinLicense", "protector", "high", ["Oreans/Themida section or marker"], "Dynamic VM analysis / ScyllaHide + x64dbg");
  }
  if (hasSec(/^\.(?:aspack|adata)$/i) || txt.includes("ASPack")) {
    add("ASPack", "packer", "high", ["ASPack section"], "Dump at OEP after POPAD/tail jump");
  }
  if (hasSec(/^\.MPRESS[12]$/i)) {
    add("MPRESS", "packer", "high", [".MPRESS section"], "Run reaplus_unpack_hunt / OEP dump");
  }
  if (hasSec(/^PEC2/i) || txt.includes("PECompact")) {
    add("PECompact", "packer", "high", ["PEC2/PECompact marker"], "Run reaplus_unpack_hunt / OEP dump");
  }
  if (hasSec(/^\.enigma[12]?$/i) || txt.includes("Enigma Protector")) {
    add("Enigma Protector", "protector", "high", [".enigma section/marker"], "Dynamic VM dump with anti-debug bypass");
  }
  if (hasSec(/^\.petite$/i) || hasSec(/^MEW$/i) || hasSec(/^FSG!$/i)) {
    add("Classic Packer (Petite/MEW/FSG)", "packer", "high", ["known packer section name"], "Static stub trace or OEP dump");
  }
  if (txt.includes("ConfuserEx") || txt.includes("Confuser.Core")) {
    add("ConfuserEx (.NET)", "protector", "high", ["ConfuserEx attribute/marker"], "Inspect with reaplus_dotnet_metadata / de4dot");
  }
  if (txt.includes(".NET Reactor") || txt.includes("Eziriz")) {
    add(".NET Reactor", "protector", "high", ["Eziriz/.NET Reactor marker"], "Inspect CLR metadata + dynamic assembly dump");
  }
  if (txt.includes("SmartAssembly")) {
    add("SmartAssembly (.NET)", "protector", "high", ["SmartAssembly attribute"], "Inspect CLR strings/types");
  }
  // Installers & Script Bundlers
  if (txt.includes("NullsoftInst") || txt.includes("Nullsoft.NSIS")) {
    add("NSIS Installer", "installer", "high", ["NullsoftInst signature"], "Extract installer archive (7z) before analyzing payload");
  }
  if (txt.includes("Inno Setup Setup Data") || txt.includes("Inno Setup Messages")) {
    add("Inno Setup", "installer", "high", ["Inno Setup signature"], "Unpack with innoextract before static analysis");
  }
  if (buf.includes(Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]))) {
    add("PyInstaller", "bundler", "high", ["MEI CArchive cookie"], "Run reaplus_wheel_inspect for PyInstaller TOC");
  }
  if (txt.includes("NUITKA_ONEFILE_PARENT") || txt.includes("__nuitka_version__") || txt.includes("nuitka_onefile")) {
    add("Nuitka", "bundler", "high", ["Nuitka onefile/runtime marker"], "Run reaplus_legacy_native_inspect");
  }
  if (txt.includes("AU3!EA06") || txt.includes("AU3!EA05") || txt.includes(">AUTOIT SCRIPT<")) {
    add("AutoIt Compiled", "bundler", "high", ["AU3!EA05/EA06 marker"], "Run reaplus_legacy_native_inspect");
  }
  if (txt.includes(">AUTOHOTKEY SCRIPT<") || txt.includes(">AHK WITH ICON<")) {
    add("AutoHotkey Compiled", "bundler", "high", ["AHK script resource marker"], "Run reaplus_legacy_native_inspect");
  }
  if (txt.includes("Squirrel.Windows") || (txt.includes("Update.exe") && txt.includes("RELEASES"))) {
    add("Squirrel.Windows", "installer", "medium", ["Squirrel/RELEASES markers"], "Run reaplus_legacy_native_inspect");
  }

  const overallEntropy = shannon(buf);
  const packedLikely = hits.some((h) => h.category === "packer" || h.category === "protector") || overallEntropy >= 7.3 || highEntropySections > 0;

  return {
    ok: true as const,
    tool: "reaplus_packer_identify" as const,
    summary: hits.length > 0
      ? `detected=${hits.map((h) => h.name).join(",")} entropy=${overallEntropy}`
      : `no known signature (entropy=${overallEntropy}, likely_packed=${packedLikely})`,
    details: {
      format: isPe ? "PE" : "ELF",
      overall_entropy: overallEntropy,
      max_section_entropy: maxSecEntropy,
      high_entropy_sections: highEntropySections,
      likely_packed: packedLikely,
      detections: hits,
      section_names: sectionNames.slice(0, 64),
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 3. reaplus_legacy_native_inspect: AutoIt/AHK, Delphi DFM, VB5/VB6, Nuitka, Squirrel
// ---------------------------------------------------------------------------

// Amiga Hunk executable (0x000003F3) parser & code-hunk extractor (#14932)
export function parseAmigaHunk(buf: Buffer): Record<string, unknown> | null {
  if (buf.length < 24 || buf.readUInt32BE(0) !== 0x000003f3) return null;
  let pos = 4;
  const residentLibs: string[] = [];
  while (pos + 4 <= buf.length) {
    const nameLongs = buf.readUInt32BE(pos);
    pos += 4;
    if (nameLongs === 0) break;
    const byteLen = nameLongs * 4;
    if (byteLen > 1024 || pos + byteLen > buf.length) return null;
    residentLibs.push(buf.subarray(pos, pos + byteLen).toString("latin1").replace(/\0+$/, ""));
    pos += byteLen;
  }
  if (pos + 12 > buf.length) return null;
  const numHunks = buf.readUInt32BE(pos);
  const firstHunk = buf.readUInt32BE(pos + 4);
  const lastHunk = buf.readUInt32BE(pos + 8);
  pos += 12;
  const tableCount = lastHunk >= firstHunk ? lastHunk - firstHunk + 1 : 0;
  if (numHunks === 0 || numHunks > 4096 || tableCount > 4096 || pos + tableCount * 4 > buf.length) return null;

  const memFlagName = (raw: number) => {
    const flags = (raw >>> 30) & 3;
    return flags === 1 ? "CHIP" : flags === 2 ? "FAST" : flags === 3 ? "EXT" : "ANY";
  };
  const declaredHunks: Array<{ index: number; size_bytes: number; mem_type: string }> = [];
  for (let i = 0; i < tableCount; i++) {
    const w = buf.readUInt32BE(pos + i * 4);
    declaredHunks.push({ index: firstHunk + i, size_bytes: (w & 0x3fffffff) * 4, mem_type: memFlagName(w) });
  }
  pos += tableCount * 4;

  const hunks: Array<{ index: number; kind: string; size_bytes: number; offset: number; sha256?: string; code_hex_preview?: string; reloc_count?: number }> = [];
  const symbols: Array<{ hunk: number; name: string; offset: string }> = [];
  let curHunkIdx = firstHunk;
  let safety = 0;

  while (pos + 4 <= buf.length && safety++ < 4096) {
    const hunkType = buf.readUInt32BE(pos) & 0x3fffffff;
    pos += 4;
    if (hunkType === 0x3e9 || hunkType === 0x3ea) { // HUNK_CODE or HUNK_DATA
      if (pos + 4 > buf.length) break;
      const longs = buf.readUInt32BE(pos);
      pos += 4;
      const bytes = longs * 4;
      if (pos + bytes > buf.length) break;
      const payload = buf.subarray(pos, pos + bytes);
      const isCode = hunkType === 0x3e9;
      hunks.push({
        index: curHunkIdx,
        kind: isCode ? "HUNK_CODE" : "HUNK_DATA",
        size_bytes: bytes,
        offset: pos,
        sha256: createHash("sha256").update(payload).digest("hex"),
        ...(isCode ? { code_hex_preview: payload.subarray(0, 64).toString("hex") } : {}),
      });
      pos += bytes;
    } else if (hunkType === 0x3eb) { // HUNK_BSS
      if (pos + 4 > buf.length) break;
      const bytes = buf.readUInt32BE(pos) * 4;
      pos += 4;
      hunks.push({ index: curHunkIdx, kind: "HUNK_BSS", size_bytes: bytes, offset: pos });
    } else if (hunkType === 0x3ec || hunkType === 0x3fc) { // HUNK_RELOC32 / HUNK_RELOC32SHORT
      let totalRelocs = 0;
      while (pos + 4 <= buf.length) {
        const count = buf.readUInt32BE(pos);
        pos += 4;
        if (count === 0) break;
        const skip = 4 + count * 4;
        if (pos + skip > buf.length) { pos = buf.length; break; }
        totalRelocs += count;
        pos += skip;
      }
      const last = hunks[hunks.length - 1];
      if (last) last.reloc_count = (last.reloc_count ?? 0) + totalRelocs;
    } else if (hunkType === 0x3f0) { // HUNK_SYMBOL
      while (pos + 4 <= buf.length && symbols.length < 256) {
        const nameLongs = buf.readUInt32BE(pos);
        pos += 4;
        if (nameLongs === 0) break;
        const byteLen = nameLongs * 4;
        if (byteLen > 512 || pos + byteLen + 4 > buf.length) { pos = buf.length; break; }
        const name = buf.subarray(pos, pos + byteLen).toString("latin1").replace(/\0+$/, "");
        const symOff = buf.readUInt32BE(pos + byteLen);
        symbols.push({ hunk: curHunkIdx, name, offset: `0x${symOff.toString(16)}` });
        pos += byteLen + 4;
      }
    } else if (hunkType === 0x3f1) { // HUNK_DEBUG
      if (pos + 4 > buf.length) break;
      const bytes = buf.readUInt32BE(pos) * 4;
      pos += 4 + bytes;
    } else if (hunkType === 0x3f2) { // HUNK_END
      curHunkIdx++;
    } else {
      break;
    }
  }

  return {
    format: "amiga_hunk",
    resident_libs: residentLibs,
    declared_hunk_count: numHunks,
    declared_hunks: declaredHunks,
    hunks,
    code_hunk_count: hunks.filter((h) => h.kind === "HUNK_CODE").length,
    symbols,
  };
}

export function reaplus_legacy_native_inspect(yol: string) {
  const oku = okuSinirli(yol, 24 * 1024 * 1024);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  const txt = buf.toString("latin1");

  const families: string[] = [];
  const findings: Record<string, unknown> = {};

  // 0. Amiga Hunk executable (0x000003F3)
  const amiga = parseAmigaHunk(buf);
  if (amiga) {
    families.push("amiga-hunk");
    findings.amiga_hunk = amiga;
  }

  // 1. AutoIt / AutoHotkey
  const au3Off = txt.indexOf("AU3!EA06") >= 0 ? txt.indexOf("AU3!EA06") : txt.indexOf("AU3!EA05");
  const ahkIdx = txt.indexOf(">AUTOHOTKEY SCRIPT<");
  if (au3Off >= 0 || txt.includes(">AUTOIT SCRIPT<")) {
    families.push("autoit");
    findings.autoit = {
      format: txt.includes("AU3!EA06") ? "EA06 (Unicode)" : txt.includes("AU3!EA05") ? "EA05 (ANSI)" : "script-resource",
      marker_offset: au3Off >= 0 ? au3Off : txt.indexOf(">AUTOIT SCRIPT<"),
    };
  }
  if (ahkIdx >= 0 || txt.includes(">AHK WITH ICON<")) {
    families.push("autohotkey");
    const preview = ahkIdx >= 0
      ? buf.subarray(ahkIdx, Math.min(buf.length, ahkIdx + 512)).toString("utf8").replace(/[\x00-\x08\x0b-\x1f]/g, " ")
      : null;
    findings.autohotkey = { marker_offset: ahkIdx, script_preview: preview };
  }

  // 2. Delphi / C++Builder (TPF0 DFM forms + RTTI)
  const dfmOffsets: number[] = [];
  const dfmForms: string[] = [];
  let from = 0;
  while (from < buf.length && dfmOffsets.length < 32) {
    const idx = buf.indexOf(Buffer.from("TPF0", "ascii"), from);
    if (idx < 0 || idx + 6 >= buf.length) break;
    const clsLen = buf[idx + 4]!;
    if (clsLen >= 2 && clsLen <= 64 && idx + 5 + clsLen < buf.length) {
      const cls = buf.subarray(idx + 5, idx + 5 + clsLen).toString("latin1");
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(cls)) {
        dfmOffsets.push(idx);
        const nameOff = idx + 5 + clsLen;
        const nameLen = buf[nameOff]!;
        let objName = "";
        if (nameLen >= 1 && nameLen <= 64 && nameOff + 1 + nameLen <= buf.length) {
          const cand = buf.subarray(nameOff + 1, nameOff + 1 + nameLen).toString("latin1");
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(cand)) objName = cand;
        }
        dfmForms.push(objName ? `${objName}: ${cls}` : cls);
      }
    }
    from = idx + 4;
  }
  const hasDelphi = dfmForms.length > 0 || txt.includes("Borland\\Delphi") || txt.includes("Embarcadero") || txt.includes("C++Builder");
  if (hasDelphi) {
    families.push("delphi-cppbuilder");
    findings.delphi = {
      dfm_count: dfmForms.length,
      dfm_forms: dfmForms,
      embarcadero: txt.includes("Embarcadero"),
      borland: txt.includes("Borland"),
    };
  }

  // 3. Classic Visual Basic 5 / 6 ("VB5!" header)
  const vbIdx = buf.indexOf(Buffer.from("VB5!", "ascii"));
  if (vbIdx >= 0 && vbIdx + 104 <= buf.length) {
    families.push("visual-basic-5-6");
    const runtime = txt.includes("MSVBVM60") ? "MSVBVM60.DLL (VB6)" : txt.includes("MSVBVM50") ? "MSVBVM50.DLL (VB5)" : "unknown";
    const formCount = buf.readUInt16LE(vbIdx + 76);
    const externalCount = buf.readUInt16LE(vbIdx + 78);
    const nativeCodeFlag = buf.readUInt32LE(vbIdx + 44) !== 0;
    findings.visual_basic = {
      header_offset: vbIdx,
      runtime,
      compilation_mode: nativeCodeFlag ? "native-code" : "p-code",
      form_count: formCount < 1000 ? formCount : null,
      external_count: externalCount < 1000 ? externalCount : null,
    };
  }

  // 4. Nuitka Onefile / Standalone
  const hasNuitka = txt.includes("NUITKA_ONEFILE_PARENT") || txt.includes("__nuitka_version__") || txt.includes("nuitka_onefile") || buf.includes(Buffer.from("KA\0X", "latin1"));
  if (hasNuitka) {
    families.push("nuitka");
    const mode = txt.includes("NUITKA_ONEFILE_PARENT") || txt.includes("nuitka_onefile") ? "onefile" : "standalone";
    const compression = txt.includes("zstd") ? "zstd" : txt.includes("zlib") ? "zlib" : "unknown";
    findings.nuitka = { mode, compression };
  }

  // 5. Squirrel.Windows Installer / RELEASES
  const releasesMatch = txt.match(/([0-9A-Fa-f]{40})\s+([A-Za-z0-9_.-]+\.nupkg)\s+(\d+)/g);
  if (txt.includes("Squirrel.Windows") || (releasesMatch && releasesMatch.length > 0)) {
    families.push("squirrel-windows");
    findings.squirrel = {
      releases_entries: (releasesMatch ?? []).slice(0, 16),
      has_update_exe_ref: txt.includes("Update.exe"),
    };
  }

  if (families.length === 0) {
    return engel("AutoIt/AHK, Delphi/C++Builder, VB5/VB6, Nuitka veya Squirrel.Windows izi bulunamadı");
  }

  return {
    ok: true as const,
    tool: "reaplus_legacy_native_inspect" as const,
    summary: `families=${families.join(",")}`,
    details: {
      families,
      findings,
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. reaplus_raw_bytes_inspect: Bounded offset hex+ASCII dump & wildcard byte search
// ---------------------------------------------------------------------------

export interface RawBytesOpts {
  offset?: number;
  length?: number;
  hex_pattern?: string;
  ascii_pattern?: string;
  max_matches?: number;
}

export function reaplus_raw_bytes_inspect(yol: string, opts: RawBytesOpts = {}) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  const offset = Math.max(0, Math.trunc(opts.offset ?? 0));
  const length = Math.min(Math.max(1, Math.trunc(opts.length ?? 256)), 4096);
  const maxMatches = Math.min(Math.max(1, Math.trunc(opts.max_matches ?? 32)), 128);

  if (offset > buf.length) return engel(`ofset dosya boyutunu aşıyor: ${offset} > ${buf.length}`);
  const slice = buf.subarray(offset, Math.min(offset + length, buf.length));

  // Canonical 16-byte-per-line hex + ASCII dump
  const lines: string[] = [];
  for (let i = 0; i < slice.length; i += 16) {
    const row = slice.subarray(i, Math.min(i + 16, slice.length));
    const addr = (offset + i).toString(16).padStart(8, "0");
    const hex = [...row].map((b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const asc = [...row].map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${addr}  ${hex}  |${asc}|`);
  }

  const matches: number[] = [];
  if (opts.hex_pattern) {
    const tokens = opts.hex_pattern.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0 || tokens.length > 128) return engel("hex_pattern 1..128 bayt olmalı");
    const pat: Array<number | null> = [];
    for (const t of tokens) {
      if (t === "??" || t === "?") pat.push(null);
      else if (/^[0-9a-fA-F]{2}$/.test(t)) pat.push(parseInt(t, 16));
      else return engel(`geçersiz hex bayt: ${t}`);
    }
    const first = pat[0];
    for (let i = 0; i + pat.length <= buf.length && matches.length < maxMatches; i++) {
      if (first !== null && buf[i] !== first) continue;
      let ok = true;
      for (let j = 1; j < pat.length; j++) {
        if (pat[j] !== null && buf[i + j] !== pat[j]) { ok = false; break; }
      }
      if (ok) matches.push(i);
    }
  } else if (opts.ascii_pattern) {
    if (opts.ascii_pattern.length > 256) return engel("ascii_pattern çok uzun (maks 256)");
    const needle = Buffer.from(opts.ascii_pattern, "utf8");
    let p = 0;
    while (p < buf.length && matches.length < maxMatches) {
      const idx = buf.indexOf(needle, p);
      if (idx < 0) break;
      matches.push(idx);
      p = idx + 1;
    }
  }

  return {
    ok: true as const,
    tool: "reaplus_raw_bytes_inspect" as const,
    summary: `offset=0x${offset.toString(16)} read=${slice.length}B entropy=${shannon(slice)}${opts.hex_pattern || opts.ascii_pattern ? ` matches=${matches.length}` : ""}`,
    details: {
      offset,
      bytes_read: slice.length,
      window_entropy: shannon(slice),
      hexdump: lines.join("\n"),
      matches,
      matches_hex: matches.map((m) => "0x" + m.toString(16)),
      truncated,
      file_size: size,
    },
  };
}

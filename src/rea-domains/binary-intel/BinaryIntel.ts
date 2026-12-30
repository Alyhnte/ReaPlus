// rea-domains/binary-intel: Deep offline binary intelligence (zero external deps, bounded reads).
// Tools:
//   - reaplus_binary_hardening: Cross-format (PE/ELF/Mach-O) mitigations + 0-100 security score + risk notes
//   - reaplus_byte_entropy: Sliding-window Shannon entropy + chi-square + per-section + packed region detection
//   - reaplus_file_strings: Bounded ASCII/UTF-8 + UTF-16LE extractor with IOC categorization & URL redaction
//   - reaplus_toolchain_identify: 16+ language/runtime fingerprinter + Rust cargo-auditable zlib JSON + UniFFI
//   - reaplus_pe_deep: PE Authenticode/PKCS#7 signer check, Load Config (CFG/CET/SafeSEH), Resource/VersionInfo
//   - reaplus_elf_deep: ELF Notes (build-id, ABI, CET/BTI/PAC properties), debuglink/altlink, .comment, RPATH
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { peBaslikOku, peCstr, peRvaCev } from "../winpe/PeReader.js";

export const BINARY_INTEL_TOOLS = [
  "reaplus_binary_hardening",
  "reaplus_byte_entropy",
  "reaplus_file_strings",
  "reaplus_toolchain_identify",
  "reaplus_pe_deep",
  "reaplus_elf_deep",
] as const;

const MAX_READ_BYTES = 32 * 1024 * 1024; // 32 MiB hard ceiling to avoid OOM
const MAX_ZLIB_DECOMPRESS = 8 * 1024 * 1024; // 8 MiB ceiling for cargo-auditable dep JSON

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

// ---------------------------------------------------------------------------
// Shared binary helpers (ELF / Mach-O / PE / ASN.1)
// ---------------------------------------------------------------------------

interface ElfSection {
  name: string;
  type: number;
  flags: bigint;
  addr: bigint;
  offset: number;
  size: number;
  link: number;
  entsize: number;
}

interface ElfPhdr {
  type: number;
  flags: number;
  offset: number;
  vaddr: bigint;
  filesz: number;
  memsz: number;
}

interface ParsedElf {
  is64: boolean;
  le: boolean;
  type: number; // ET_EXEC=2, ET_DYN=3, ET_REL=1
  machine: number;
  entry: bigint;
  flags: number;
  rawPhnum: number;
  rawShnum: number;
  phdrs: ElfPhdr[];
  sections: ElfSection[];
}

// IEEE 802.3 CRC32 (matches GNU .gnu_debuglink CRC32 specification)
const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = (c & 1) !== 0 ? (0xedb88320 ^ (c >>> 1)) >>> 0 : (c >>> 1) >>> 0;
    t[i] = c;
  }
  return t;
})();

export function crc32Buffer(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = (CRC32_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8)) >>> 0;
  }
  return (c ^ 0xffffffff) >>> 0;
}

function u16(b: Buffer, o: number, le: boolean): number { return le ? b.readUInt16LE(o) : b.readUInt16BE(o); }
function u32(b: Buffer, o: number, le: boolean): number { return le ? b.readUInt32LE(o) : b.readUInt32BE(o); }
function u64(b: Buffer, o: number, le: boolean): bigint { return le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o); }

function parseElf(b: Buffer): ParsedElf | null {
  if (b.length < 52 || b[0] !== 0x7f || b[1] !== 0x45 || b[2] !== 0x4c || b[3] !== 0x46) return null;
  const cls = b[4];
  const data = b[5];
  if ((cls !== 1 && cls !== 2) || (data !== 1 && data !== 2)) return null;
  const is64 = cls === 2;
  const le = data === 1;
  if (is64 && b.length < 64) return null;

  const type = u16(b, 16, le);
  const machine = u16(b, 18, le);
  const entry = is64 ? u64(b, 24, le) : BigInt(u32(b, 24, le));
  const phoff = Number(is64 ? u64(b, 32, le) : BigInt(u32(b, 28, le)));
  const shoff = Number(is64 ? u64(b, 40, le) : BigInt(u32(b, 32, le)));
  const flags = u32(b, is64 ? 48 : 36, le);
  const phentsize = u16(b, is64 ? 54 : 42, le);
  let phnum = u16(b, is64 ? 56 : 44, le);
  const shentsize = u16(b, is64 ? 58 : 46, le);
  let shnum = u16(b, is64 ? 60 : 48, le);
  let shstrndx = u16(b, is64 ? 62 : 50, le);

  // Extended ELF numbering (PN_XNUM / SHN_XINDEX) from section header 0
  if (shoff > 0 && shentsize >= (is64 ? 64 : 40) && shoff + shentsize <= b.length) {
    if (shnum === 0) {
      shnum = Number(is64 ? u64(b, shoff + 32, le) : BigInt(u32(b, shoff + 20, le)));
    }
    if (phnum === 0xffff) {
      phnum = u32(b, shoff + (is64 ? 44 : 28), le);
    }
    if (shstrndx === 0xffff) {
      shstrndx = u32(b, shoff + (is64 ? 40 : 24), le);
    }
  }
  const rawPhnum = phnum;
  const rawShnum = shnum;

  const phdrs: ElfPhdr[] = [];
  const maxPh = Math.min(phnum, 512);
  if (phoff > 0 && phentsize >= (is64 ? 56 : 32)) {
    for (let i = 0; i < maxPh; i++) {
      const o = phoff + i * phentsize;
      if (o < 0 || o + phentsize > b.length) break;
      if (is64) {
        phdrs.push({
          type: u32(b, o, le),
          flags: u32(b, o + 4, le),
          offset: Number(u64(b, o + 8, le)),
          vaddr: u64(b, o + 16, le),
          filesz: Number(u64(b, o + 32, le)),
          memsz: Number(u64(b, o + 40, le)),
        });
      } else {
        phdrs.push({
          type: u32(b, o, le),
          offset: u32(b, o + 4, le),
          vaddr: BigInt(u32(b, o + 8, le)),
          filesz: u32(b, o + 16, le),
          memsz: u32(b, o + 20, le),
          flags: u32(b, o + 24, le),
        });
      }
    }
  }

  const rawSecs: Array<Omit<ElfSection, "name"> & { nameOff: number }> = [];
  const maxSh = Math.min(shnum, 2048);
  if (shoff > 0 && shentsize >= (is64 ? 64 : 40)) {
    for (let i = 0; i < maxSh; i++) {
      const o = shoff + i * shentsize;
      if (o < 0 || o + shentsize > b.length) break;
      if (is64) {
        rawSecs.push({
          nameOff: u32(b, o, le),
          type: u32(b, o + 4, le),
          flags: u64(b, o + 8, le),
          addr: u64(b, o + 16, le),
          offset: Number(u64(b, o + 24, le)),
          size: Number(u64(b, o + 32, le)),
          link: u32(b, o + 40, le),
          entsize: Number(u64(b, o + 56, le)),
        });
      } else {
        rawSecs.push({
          nameOff: u32(b, o, le),
          type: u32(b, o + 4, le),
          flags: BigInt(u32(b, o + 8, le)),
          addr: BigInt(u32(b, o + 12, le)),
          offset: u32(b, o + 16, le),
          size: u32(b, o + 20, le),
          link: u32(b, o + 24, le),
          entsize: u32(b, o + 36, le),
        });
      }
    }
  }

  const strSec = shstrndx < rawSecs.length ? rawSecs[shstrndx] : undefined;
  const sections: ElfSection[] = rawSecs.map((s) => {
    let name = "";
    if (strSec && strSec.offset >= 0 && strSec.offset + s.nameOff < b.length) {
      const start = strSec.offset + s.nameOff;
      const limit = Math.min(b.length, strSec.offset + strSec.size);
      const end = b.indexOf(0, start);
      if (end >= start && end <= limit) {
        name = b.subarray(start, end).toString("utf8");
      }
    }
    return { name, type: s.type, flags: s.flags, addr: s.addr, offset: s.offset, size: s.size, link: s.link, entsize: s.entsize };
  });

  return { is64, le, type, machine, entry, flags, rawPhnum, rawShnum, phdrs, sections };
}

interface MachoHeader {
  is64: boolean;
  le: boolean;
  cputype: number;
  cpusubtype: number;
  filetype: number;
  ncmds: number;
  sizeofcmds: number;
  flags: number;
  sliceOffset: number;
  sliceSize: number;
}

function parseMachoFirstSlice(b: Buffer): MachoHeader | null {
  if (b.length < 28) return null;
  const m = b.readUInt32BE(0);
  let sliceOffset = 0;
  let sliceSize = b.length;
  if (m === 0xcafebabe || m === 0xbebafeca || m === 0xcafebabf || m === 0xbfbafeca) {
    const isFat64 = m === 0xcafebabf || m === 0xbfbafeca;
    const nfat = m === 0xbebafeca || m === 0xbfbafeca ? b.readUInt32LE(4) : b.readUInt32BE(4);
    // Distinguish Java class file (major >= 45 in bytes 6..8 when nfat > 32)
    if (m === 0xcafebabe && nfat > 32) return null;
    const entrySize = isFat64 ? 32 : 20;
    if (nfat === 0 || 8 + entrySize > b.length) return null;
    const leFat = m === 0xbebafeca || m === 0xbfbafeca;
    sliceOffset = isFat64 ? Number(u64(b, 16, leFat)) : u32(b, 16, leFat);
    sliceSize = isFat64 ? Number(u64(b, 24, leFat)) : u32(b, 20, leFat);
    if (sliceOffset < 8 || sliceOffset + 28 > b.length) return null;
    sliceSize = Math.min(sliceSize, b.length - sliceOffset);
  }
  if (sliceOffset + 28 > b.length) return null;
  const sm = b.readUInt32BE(sliceOffset);
  const info =
    sm === 0xcffaedfe ? { le: true, is64: true }
    : sm === 0xfeedfacf ? { le: false, is64: true }
    : sm === 0xcefaedfe ? { le: true, is64: false }
    : sm === 0xfeedface ? { le: false, is64: false }
    : null;
  if (!info) return null;
  if (info.is64 && sliceOffset + 32 > b.length) return null;
  return {
    ...info,
    cputype: u32(b, sliceOffset + 4, info.le),
    cpusubtype: u32(b, sliceOffset + 8, info.le),
    filetype: u32(b, sliceOffset + 12, info.le),
    ncmds: u32(b, sliceOffset + 16, info.le),
    sizeofcmds: u32(b, sliceOffset + 20, info.le),
    flags: u32(b, sliceOffset + 24, info.le),
    sliceOffset,
    sliceSize,
  };
}

function shannonEntropy(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]!]++;
  let ent = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i]!;
    if (c === 0) continue;
    const p = c / len;
    ent -= p * Math.log2(p);
  }
  return Math.round(ent * 10000) / 10000;
}

function chiSquareUniform(buf: Buffer): number {
  if (buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]!]++;
  const expected = buf.length / 256;
  let chi = 0;
  for (let i = 0; i < 256; i++) {
    const diff = counts[i]! - expected;
    chi += (diff * diff) / expected;
  }
  return Math.round(chi * 100) / 100;
}

function redactUrlUserinfo(url: string): string {
  return url.replace(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/|\/\/)([^/@\s]+)@/, "$1<redacted>@");
}

function redactSensitiveString(s: string): string {
  return redactUrlUserinfo(s).replace(/([\\/]Users[\\/]|\/home\/)[^\\/\s"']+/gi, "$1<redacted>");
}

function gradeFromScore(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 85) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

// ---------------------------------------------------------------------------
// 1. reaplus_binary_hardening: Cross-format security mitigations + score + risks
// ---------------------------------------------------------------------------

export interface HardeningOpts {
  max_table_entries?: number;
}

export function reaplus_binary_hardening(yol: string, opts: HardeningOpts = {}) {
  const maxTableEntries = opts.max_table_entries ?? 65536;
  if (!Number.isSafeInteger(maxTableEntries) || maxTableEntries < 1) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: "max_table_entries pozitif tamsayı olmalı",
    };
  }
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  // --- PE ---
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const h = peBaslikOku(buf, dv);
    if (h) {
      if (h.nsec > maxTableEntries) {
        return {
          ok: false as const,
          code: "resource_constraint" as const,
          refusal_kind: "adjustable_budget" as const,
          reason: `PE section table (${h.nsec}) exceeds max_table_entries (${maxTableEntries})`,
          details: {
            limit: maxTableEntries,
            observed: h.nsec,
            table: "pe_sections",
            partial_findings: { format: h.is64 ? "PE32+" : "PE32", section_count: h.nsec, file_size: size },
          },
        };
      }
      const peOff = dv.getUint32(0x3c, true);
      const coffOff = peOff + 4;
      const optOff = coffOff + 20;
      const characteristics = dv.getUint16(coffOff + 18, true);
      const dllChars = optOff + 72 <= buf.length ? dv.getUint16(optOff + 70, true) : 0;
      const aslr = (dllChars & 0x0040) !== 0;
      const highEntropyVa = (dllChars & 0x0020) !== 0;
      const nx = (dllChars & 0x0100) !== 0;
      const noSeh = (dllChars & 0x0400) !== 0;
      const cfg = (dllChars & 0x4000) !== 0;
      const forceIntegrity = (dllChars & 0x0080) !== 0;
      const appContainer = (dllChars & 0x1000) !== 0;
      const relocsStripped = (characteristics & 0x0001) !== 0;

      // Security directory (DataDirectory[4])
      const ddBase = optOff + (h.is64 ? 112 : 96);
      const numDirs = optOff + (h.is64 ? 112 : 96) <= buf.length ? dv.getUint32(ddBase - 4, true) : 0;
      let authenticode = false;
      if (numDirs > 4 && ddBase + 40 <= buf.length) {
        const secOff = dv.getUint32(ddBase + 32, true);
        const secSize = dv.getUint32(ddBase + 36, true);
        authenticode = secOff > 0 && secSize >= 8 && secOff + secSize <= buf.length;
      }

      // Check RWX sections
      const rwxSections: string[] = [];
      for (let i = 0; i < h.nsec; i++) {
        const so = h.secOff + i * 40;
        if (so + 40 > buf.length) break;
        const sc = dv.getUint32(so + 36, true);
        if ((sc & 0x20000000) && (sc & 0x80000000)) {
          const name = buf.subarray(so, so + 8).toString("latin1").replace(/\0+$/, "");
          rwxSections.push(name);
        }
      }

      let score = 0;
      const risks: string[] = [];
      if (aslr && !relocsStripped) score += 25; else risks.push("ASLR disabled or relocations stripped");
      if (nx) score += 25; else risks.push("DEP/NX disabled (executable stack/heap)");
      if (cfg) score += 20; else risks.push("Control Flow Guard (CFG) not enabled");
      if (h.is64 ? highEntropyVa : (noSeh || cfg)) score += 15; else risks.push(h.is64 ? "High-Entropy 64-bit ASLR not enabled" : "NO_SEH/SafeSEH absent on 32-bit PE");
      if (authenticode) score += 15; else risks.push("No embedded Authenticode signature (catalog-signed Windows files also report this; verify with reaplus_authenticode_verify)");
      if (rwxSections.length > 0) {
        score = Math.max(0, score - 20);
        risks.push(`Writable+Executable (RWX) sections detected: ${rwxSections.join(", ")}`);
      }
      const grade = gradeFromScore(score);
      return {
        ok: true as const,
        tool: "reaplus_binary_hardening" as const,
        summary: `PE${h.is64 ? "32+" : "32"} hardening score=${score}/100 (${grade}) ASLR=${aslr} NX=${nx} CFG=${cfg} signed=${authenticode}`,
        details: {
          format: h.is64 ? "PE32+" : "PE32",
          score,
          grade,
          mitigations: {
            aslr: aslr && !relocsStripped,
            high_entropy_va: highEntropyVa,
            nx,
            cfg,
            no_seh: noSeh,
            force_integrity: forceIntegrity,
            app_container: appContainer,
            authenticode,
            relocs_stripped: relocsStripped,
            rwx_sections: rwxSections,
          },
          risks,
          truncated,
          file_size: size,
        },
      };
    }
  }

  // --- ELF ---
  const elf = parseElf(buf);
  if (elf) {
    const observedTableEntries = Math.max(elf.rawPhnum, elf.rawShnum);
    if (observedTableEntries > maxTableEntries) {
      return {
        ok: false as const,
        code: "resource_constraint" as const,
        refusal_kind: "adjustable_budget" as const,
        reason: `ELF table entries (${observedTableEntries}) exceed max_table_entries (${maxTableEntries})`,
        details: {
          limit: maxTableEntries,
          observed: observedTableEntries,
          table: elf.rawShnum >= elf.rawPhnum ? "elf_section_headers" : "elf_program_headers",
          partial_findings: {
            format: elf.is64 ? "ELF64" : "ELF32",
            endian: elf.le ? "little" : "big",
            type: elf.type,
            machine: elf.machine,
            file_size: size,
          },
        },
      };
    }
    const PT_INTERP = 3, PT_DYNAMIC = 2, PT_GNU_STACK = 0x6474e551, PT_GNU_RELRO = 0x6474e552;
    const hasInterp = elf.phdrs.some((p) => p.type === PT_INTERP);
    const gnuStack = elf.phdrs.find((p) => p.type === PT_GNU_STACK);
    const nx = gnuStack ? (gnuStack.flags & 1) === 0 : true;
    const hasRelro = elf.phdrs.some((p) => p.type === PT_GNU_RELRO);

    let bindNow = false;
    let df1Pie = false;
    let rpath: string[] = [];
    const dynPh = elf.phdrs.find((p) => p.type === PT_DYNAMIC);
    const dynStrSec = elf.sections.find((s) => s.name === ".dynstr");
    if (dynPh && dynPh.offset >= 0 && dynPh.offset + dynPh.filesz <= buf.length) {
      const entsz = elf.is64 ? 16 : 8;
      const limit = Math.min(dynPh.offset + dynPh.filesz, buf.length);
      const rpathOffs: number[] = [];
      for (let o = dynPh.offset; o + entsz <= limit; o += entsz) {
        const tag = elf.is64 ? Number(u64(buf, o, elf.le)) : u32(buf, o, elf.le);
        const val = elf.is64 ? Number(u64(buf, o + 8, elf.le)) : u32(buf, o + 4, elf.le);
        if (tag === 0) break;
        if (tag === 24) bindNow = true; // DT_BIND_NOW
        if (tag === 30 && (val & 0x8) !== 0) bindNow = true; // DT_FLAGS DF_BIND_NOW
        if (tag === 0x6ffffffb) { // DT_FLAGS_1
          if ((val & 0x1) !== 0) bindNow = true; // DF_1_NOW
          if ((val & 0x08000000) !== 0) df1Pie = true; // DF_1_PIE
        }
        if (tag === 15 || tag === 29) rpathOffs.push(val); // DT_RPATH / DT_RUNPATH
      }
      if (dynStrSec && dynStrSec.offset + dynStrSec.size <= buf.length) {
        for (const ro of rpathOffs) {
          const s = dynStrSec.offset + ro;
          const e = buf.indexOf(0, s);
          if (e > s && e <= dynStrSec.offset + dynStrSec.size) {
            rpath.push(buf.subarray(s, e).toString("utf8"));
          }
        }
      }
    }

    const pie = elf.type === 3 && (df1Pie || hasInterp);
    const relro: "full" | "partial" | "none" = hasRelro ? (bindNow ? "full" : "partial") : "none";
    const latin = buf.toString("latin1");
    const canary = latin.includes("__stack_chk_fail") || latin.includes("__stack_chk_guard");
    const fortify = /__(?:memcpy|strcpy|strncpy|sprintf|snprintf|printf|fprintf|memmove|memset|read|fgets)_chk\0/.test(latin);
    const rwxSegments = elf.phdrs.filter((p) => p.type === 1 && (p.flags & 7) === 7).length;

    // Check GNU properties for CET (IBT/SHSTK) / ARM BTI+PAC
    const notesInfo = parseElfNotes(buf, elf);
    const cetIbt = notesInfo.gnu_properties.includes("X86_IBT");
    const cetShstk = notesInfo.gnu_properties.includes("X86_SHSTK");
    const armBti = notesInfo.gnu_properties.includes("AARCH64_BTI");
    const armPac = notesInfo.gnu_properties.includes("AARCH64_PAC");

    let score = 0;
    const risks: string[] = [];
    if (nx) score += 25; else risks.push("Executable stack (PT_GNU_STACK has PF_X)");
    if (pie || elf.type === 3) score += 25; else risks.push("No PIE (fixed load address ET_EXEC)");
    if (relro === "full") score += 20;
    else if (relro === "partial") { score += 10; risks.push("Partial RELRO only (GOT entries writable at runtime)"); }
    else risks.push("No RELRO (GOT/dynamic structures writable)");
    if (canary) score += 15; else risks.push("No stack canary symbol (__stack_chk_fail) detected");
    if (fortify || cetIbt || armBti || armPac) score += 15; else risks.push("No FORTIFY_SOURCE or hardware CFI (CET/BTI/PAC) detected");
    if (rwxSegments > 0) {
      score = Math.max(0, score - 20);
      risks.push(`${rwxSegments} PT_LOAD segment(s) mapped RWX`);
    }
    const unsafeRpath = rpath.filter((p) => p.includes("..") || p.startsWith(".") || p.startsWith("/tmp") || p === "");
    if (unsafeRpath.length > 0) {
      score = Math.max(0, score - 15);
      risks.push(`Potential RPATH/RUNPATH hijack vector: ${unsafeRpath.join(", ")}`);
    }

    const grade = gradeFromScore(score);
    return {
      ok: true as const,
      tool: "reaplus_binary_hardening" as const,
      summary: `ELF${elf.is64 ? "64" : "32"} hardening score=${score}/100 (${grade}) PIE=${pie} NX=${nx} RELRO=${relro} canary=${canary}`,
      details: {
        format: elf.is64 ? "ELF64" : "ELF32",
        score,
        grade,
        mitigations: {
          pie,
          nx,
          relro,
          canary,
          fortify,
          cet_ibt: cetIbt,
          cet_shstk: cetShstk,
          arm_bti: armBti,
          arm_pac: armPac,
          rwx_segments: rwxSegments,
          rpath,
        },
        risks,
        truncated,
        file_size: size,
      },
    };
  }

  // --- Mach-O ---
  const macho = parseMachoFirstSlice(buf);
  if (macho) {
    const MH_PIE = 0x200000;
    const MH_ALLOW_STACK_EXECUTION = 0x20000;
    const MH_NO_HEAP_EXECUTION = 0x1000000;
    const pie = (macho.flags & MH_PIE) !== 0;
    const stackExec = (macho.flags & MH_ALLOW_STACK_EXECUTION) !== 0;
    const noHeapExec = (macho.flags & MH_NO_HEAP_EXECUTION) !== 0;
    const arm64ePac = macho.cputype === 0x0100000c && (macho.cpusubtype & 0x00ffffff) === 2;

    let codeSignature = false;
    let encrypted = false;
    let hasRestrict = false;
    const rpaths: string[] = [];
    let pos = macho.sliceOffset + (macho.is64 ? 32 : 28);
    const cmdEnd = Math.min(pos + macho.sizeofcmds, macho.sliceOffset + macho.sliceSize);
    for (let i = 0; i < Math.min(macho.ncmds, 512) && pos + 8 <= cmdEnd; i++) {
      const cmd = u32(buf, pos, macho.le);
      const cmdsize = u32(buf, pos + 4, macho.le);
      if (cmdsize < 8 || pos + cmdsize > cmdEnd) break;
      if (cmd === 0x1d) codeSignature = true; // LC_CODE_SIGNATURE
      if ((cmd === 0x21 || cmd === 0x2c) && pos + 20 <= cmdEnd) {
        if (u32(buf, pos + 16, macho.le) !== 0) encrypted = true;
      }
      if (cmd === 0x8000001c && pos + 12 <= cmdEnd) { // LC_RPATH
        const strOff = u32(buf, pos + 8, macho.le);
        if (strOff >= 12 && strOff < cmdsize) {
          const s = buf.subarray(pos + strOff, pos + cmdsize).toString("utf8").replace(/\0.*$/, "");
          if (s) rpaths.push(s);
        }
      }
      if ((cmd === 0x19 || cmd === 0x1) && pos + 24 <= cmdEnd) {
        const seg = buf.subarray(pos + 8, pos + 24).toString("latin1").replace(/\0+$/, "");
        if (seg === "__RESTRICT") hasRestrict = true;
      }
      pos += cmdsize;
    }

    const latin = buf.toString("latin1");
    const canary = latin.includes("___stack_chk_fail") || latin.includes("__stack_chk_guard");
    const arc = latin.includes("_objc_release") || latin.includes("_objc_retain");

    let score = 0;
    const risks: string[] = [];
    if (pie) score += 25; else risks.push("MH_PIE not set");
    if (!stackExec) score += 20; else risks.push("MH_ALLOW_STACK_EXECUTION enabled");
    if (noHeapExec || macho.is64) score += 15; else risks.push("MH_NO_HEAP_EXECUTION not set");
    if (codeSignature) score += 20; else risks.push("No LC_CODE_SIGNATURE load command");
    if (canary) score += 10; else risks.push("No stack canary symbol detected");
    if (arm64ePac || hasRestrict || arc) score += 10;
    const grade = gradeFromScore(score);

    return {
      ok: true as const,
      tool: "reaplus_binary_hardening" as const,
      summary: `Mach-O${macho.is64 ? "64" : "32"} hardening score=${score}/100 (${grade}) PIE=${pie} signed=${codeSignature} PAC=${arm64ePac}`,
      details: {
        format: macho.is64 ? "Mach-O64" : "Mach-O32",
        score,
        grade,
        mitigations: {
          pie,
          nx_stack: !stackExec,
          no_heap_exec: noHeapExec,
          code_signature: codeSignature,
          encrypted,
          canary,
          arc,
          arm64e_pac: arm64ePac,
          restrict_segment: hasRestrict,
          rpaths,
        },
        risks,
        truncated,
        file_size: size,
      },
    };
  }

  return engel("tanınan çalıştırılabilir biçim değil (PE / ELF / Mach-O beklenir)");
}

// ---------------------------------------------------------------------------
// 2. reaplus_byte_entropy: Overall + per-section + sliding-window packed regions
// ---------------------------------------------------------------------------

export function reaplus_byte_entropy(yol: string, windowSize = 4096, highThreshold = 7.2) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  if (buf.length === 0) return engel("dosya boş");

  const win = Math.min(Math.max(256, Math.trunc(windowSize) || 4096), 65536);
  const thr = Number.isFinite(highThreshold) ? Math.min(Math.max(highThreshold, 4.0), 8.0) : 7.2;

  const overall = shannonEntropy(buf);
  const chiSq = chiSquareUniform(buf);

  // Sliding window high-entropy intervals
  const regions: Array<{ start: number; end: number; size: number; max_entropy: number }> = [];
  let cur: { start: number; end: number; max_entropy: number } | null = null;
  const step = win;
  for (let off = 0; off < buf.length; off += step) {
    const slice = buf.subarray(off, Math.min(off + win, buf.length));
    if (slice.length < 128) continue;
    const e = shannonEntropy(slice);
    if (e >= thr) {
      if (cur && cur.end === off) {
        cur.end = off + slice.length;
        if (e > cur.max_entropy) cur.max_entropy = e;
      } else {
        if (cur) regions.push({ start: cur.start, end: cur.end, size: cur.end - cur.start, max_entropy: cur.max_entropy });
        cur = { start: off, end: off + slice.length, max_entropy: e };
      }
    } else if (cur) {
      regions.push({ start: cur.start, end: cur.end, size: cur.end - cur.start, max_entropy: cur.max_entropy });
      cur = null;
    }
  }
  if (cur) regions.push({ start: cur.start, end: cur.end, size: cur.end - cur.start, max_entropy: cur.max_entropy });

  // Per-section entropy for PE or ELF
  const sections: Array<{ name: string; offset: number; size: number; entropy: number; suspicious: boolean }> = [];
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const h = peBaslikOku(buf, dv);
    if (h) {
      for (let i = 0; i < h.nsec; i++) {
        const so = h.secOff + i * 40;
        if (so + 40 > buf.length) break;
        const name = buf.subarray(so, so + 8).toString("latin1").replace(/\0+$/, "");
        const rawSize = dv.getUint32(so + 16, true);
        const rawPtr = dv.getUint32(so + 20, true);
        if (rawSize > 0 && rawPtr < buf.length) {
          const s = buf.subarray(rawPtr, Math.min(rawPtr + rawSize, buf.length));
          const e = shannonEntropy(s);
          sections.push({ name, offset: rawPtr, size: s.length, entropy: e, suspicious: e >= thr });
        }
      }
    }
  } else {
    const elf = parseElf(buf);
    if (elf) {
      for (const s of elf.sections) {
        if (s.type === 8 || s.size === 0 || s.offset < 0 || s.offset >= buf.length) continue; // skip SHT_NOBITS
        const slice = buf.subarray(s.offset, Math.min(s.offset + s.size, buf.length));
        const e = shannonEntropy(slice);
        sections.push({ name: s.name || "(unnamed)", offset: s.offset, size: slice.length, entropy: e, suspicious: e >= thr });
      }
    }
  }

  const hasUpx = buf.includes(Buffer.from("UPX0")) || buf.includes(Buffer.from("UPX1")) || buf.includes(Buffer.from("UPX!"));
  const verdict = hasUpx
    ? "packed_upx"
    : overall >= 7.35 || sections.some((s) => s.entropy >= 7.5 && s.size >= 4096)
      ? "likely_packed_or_encrypted"
      : regions.length > 0
        ? "contains_high_entropy_blobs"
        : "normal_code_or_data";

  const recommendation =
    verdict === "packed_upx"
      ? "Run reaplus_upx_info / reaplus_upx_unpack before static disassembly"
      : verdict === "likely_packed_or_encrypted"
        ? "Run reaplus_unpack_hunt or dynamic dump before static analysis"
        : "Proceed directly to static disassembly / decompilation";

  return {
    ok: true as const,
    tool: "reaplus_byte_entropy" as const,
    summary: `entropy=${overall.toFixed(3)}/8.0 chi2=${chiSq} verdict=${verdict} high_regions=${regions.length}`,
    details: {
      overall_entropy: overall,
      chi_square: chiSq,
      verdict,
      recommendation,
      window_size: win,
      threshold: thr,
      high_entropy_regions: regions.slice(0, 64),
      sections: sections.slice(0, 64),
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 3. reaplus_file_strings: Bounded ASCII + UTF-16LE extractor with IOC categories
// ---------------------------------------------------------------------------

export interface FileStringsOpts {
  minLength?: number;
  limit?: number;
  offset?: number;
  pattern?: string;
  includeUtf16?: boolean;
}

export function reaplus_file_strings(yol: string, opts: FileStringsOpts = {}) {
  const oku = okuSinirli(yol, 16 * 1024 * 1024);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  const minLen = Math.min(Math.max(3, Math.trunc(opts.minLength ?? 5)), 64);
  const limit = Math.min(Math.max(1, Math.trunc(opts.limit ?? 200)), 2000);
  const offset = Math.max(0, Math.trunc(opts.offset ?? 0));
  const includeUtf16 = opts.includeUtf16 !== false;

  let filterRe: RegExp | null = null;
  if (opts.pattern) {
    if (opts.pattern.length > 128) return engel("pattern çok uzun (maks 128 karakter)");
    try { filterRe = new RegExp(opts.pattern, "i"); } catch (e) { return engel(`geçersiz regex: ${(e as Error).message}`); }
  }

  const MAX_COLLECT = 10_000;
  type StrEntry = { offset: number; encoding: "ascii" | "utf16le"; value: string };
  const all: StrEntry[] = [];

  // ASCII scan
  let runStart = -1;
  for (let i = 0; i <= buf.length && all.length < MAX_COLLECT; i++) {
    const c = i < buf.length ? buf[i]! : 0;
    const printable = (c >= 0x20 && c <= 0x7e) || c === 0x09;
    if (printable) {
      if (runStart < 0) runStart = i;
    } else if (runStart >= 0) {
      const len = i - runStart;
      if (len >= minLen) {
        const val = buf.subarray(runStart, Math.min(i, runStart + 256)).toString("latin1");
        all.push({ offset: runStart, encoding: "ascii", value: redactSensitiveString(val) });
      }
      runStart = -1;
    }
  }

  // UTF-16LE scan (Windows binaries / .NET / PE resources — both even and odd alignments)
  if (includeUtf16 && all.length < MAX_COLLECT) {
    for (const phase of [0, 1]) {
      let start = -1;
      const chars: number[] = [];
      const flushUtf16 = () => {
        if (start >= 0 && start > 0 && buf[start - 1]! >= 0x20 && buf[start - 1]! <= 0x7e && chars.length > 0) {
          start += 2;
          chars.shift();
        }
        if (start >= 0 && chars.length >= minLen && all.length < MAX_COLLECT) {
          all.push({ offset: start, encoding: "utf16le", value: redactSensitiveString(String.fromCharCode(...chars)) });
        }
        start = -1;
        chars.length = 0;
      };
      for (let i = phase; i + 1 < buf.length && all.length < MAX_COLLECT; i += 2) {
        const lo = buf[i]!;
        const hi = buf[i + 1]!;
        if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
          if (start < 0) start = i;
          if (chars.length < 256) chars.push(lo);
        } else {
          flushUtf16();
        }
      }
      flushUtf16();
    }
  }

  // Categorize IOCs across extracted strings
  const iocs = {
    urls: [] as string[],
    ips: [] as string[],
    paths: [] as string[],
    registry_keys: [] as string[],
    suspicious_apis: [] as string[],
  };
  const seen = new Set<string>();
  const addIoc = (arr: string[], v: string, cap = 50) => {
    if (arr.length >= cap || seen.has(v)) return;
    seen.add(v);
    arr.push(v);
  };
  const API_RE = /\b(VirtualAlloc|VirtualProtect|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|LoadLibrary|GetProcAddress|WinExec|ShellExecute|URLDownloadToFile|InternetOpen|WinHttpOpen|CryptEncrypt|CryptDecrypt|BCryptEncrypt|SetWindowsHookEx|OpenProcess|CreateProcess|ptrace|dlopen|mprotect|execve|system|popen)\w*\b/;

  for (const entry of all) {
    const v = entry.value;
    if (/https?:\/\/(?:<redacted>@)?[^\s"'<>]{4,}/i.test(v)) {
      const m = v.match(/https?:\/\/(?:<redacted>@)?[^\s"'<>]{4,160}/i);
      if (m) addIoc(iocs.urls, redactSensitiveString(m[0]));
    }
    const ipm = v.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/);
    if (ipm && !ipm[0].startsWith("0.")) addIoc(iocs.ips, ipm[0]);
    const regm = v.match(/(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM\\|HKCU\\|Software\\Microsoft\\Windows\\CurrentVersion\\Run)[^\r\n"']*/i);
    if (regm) {
      addIoc(iocs.registry_keys, regm[0].slice(0, 160));
    }
    if (/(?:[A-Za-z]:\\[\w .\\-]{4,}|\/(?:etc|usr|var|tmp|proc|Library|System)\/[\w ./-]{2,})/.test(v)) {
      addIoc(iocs.paths, v.replace(/([\\/]Users[\\/]|\/home\/)[^\\/]+/gi, "$1<redacted>").slice(0, 160));
    }
    const apim = v.match(API_RE);
    if (apim) addIoc(iocs.suspicious_apis, apim[0]);
  }

  const filtered = filterRe ? all.filter((e) => filterRe!.test(e.value)) : all;
  const pageItems = filtered.slice(offset, offset + limit);

  return {
    ok: true as const,
    tool: "reaplus_file_strings" as const,
    summary: `${filtered.length} strings (urls=${iocs.urls.length}, ips=${iocs.ips.length}, apis=${iocs.suspicious_apis.length})`,
    details: {
      total: filtered.length,
      items: pageItems,
      iocs,
      page: {
        offset,
        limit,
        total: filtered.length,
        next_offset: offset + limit < filtered.length ? offset + limit : null,
      },
      truncated: truncated || all.length >= MAX_COLLECT,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. reaplus_toolchain_identify: 16+ toolchains + cargo-auditable + UniFFI
// ---------------------------------------------------------------------------

export interface CargoAuditableDep {
  name: string;
  version: string;
  kind?: string;
}

function extractCargoAuditable(buf: Buffer, elf: ParsedElf | null): CargoAuditableDep[] | null {
  const candidates: Buffer[] = [];
  if (elf) {
    const depSec = elf.sections.find((s) => s.name === ".dep-v0");
    if (depSec && depSec.offset >= 0 && depSec.offset + depSec.size <= buf.length && depSec.size > 2 && depSec.size <= MAX_ZLIB_DECOMPRESS) {
      candidates.push(buf.subarray(depSec.offset, depSec.offset + depSec.size));
    }
  }
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const h = peBaslikOku(buf, dv);
    if (h) {
      for (let i = 0; i < h.nsec; i++) {
        const so = h.secOff + i * 40;
        if (so + 40 > buf.length) break;
        const name = buf.subarray(so, so + 8).toString("latin1").replace(/\0+$/, "");
        if (name === ".dep-v0") {
          const rawSize = dv.getUint32(so + 16, true);
          const rawPtr = dv.getUint32(so + 20, true);
          if (rawSize > 2 && rawSize <= MAX_ZLIB_DECOMPRESS && rawPtr + rawSize <= buf.length) {
            candidates.push(buf.subarray(rawPtr, rawPtr + rawSize));
          }
        }
      }
    }
  }
  for (const raw of candidates) {
    try {
      const inflated = inflateSync(raw, { maxOutputLength: MAX_ZLIB_DECOMPRESS });
      const parsed = JSON.parse(inflated.toString("utf8")) as { packages?: Array<{ name?: string; version?: string; kind?: string }> };
      if (Array.isArray(parsed?.packages)) {
        return parsed.packages
          .filter((p) => typeof p?.name === "string" && typeof p?.version === "string")
          .slice(0, 500)
          .map((p) => ({ name: p.name!, version: p.version!, ...(p.kind ? { kind: p.kind } : {}) }));
      }
    } catch { /* invalid zlib or JSON */ }
  }
  return null;
}

export function reaplus_toolchain_identify(yol: string) {
  const oku = okuSinirli(yol, 24 * 1024 * 1024);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  const txt = buf.toString("latin1");
  const elf = parseElf(buf);

  const detected: Array<{ toolchain: string; confidence: "high" | "medium"; version?: string | null; evidence: string[] }> = [];

  // 1. Rust (+ cargo-auditable + UniFFI)
  const rustEv: string[] = [];
  const rustcMatch = txt.match(/rustc\/([0-9a-f]{40}|[0-9]+\.[0-9]+\.[0-9]+)/);
  if (rustcMatch) rustEv.push(`rustc:${rustcMatch[1]}`);
  if (txt.includes("rust_begin_unwind") || txt.includes("core::panicking::")) rustEv.push("rust_runtime_panic");
  if (txt.includes("/.cargo/registry/") || txt.includes("\\.cargo\\registry\\")) rustEv.push("cargo_registry_path");
  const cargoDeps = extractCargoAuditable(buf, elf);
  if (cargoDeps && cargoDeps.length > 0) rustEv.push(`cargo-auditable:${cargoDeps.length}_crates`);
  const uniffiMatches = [...new Set(txt.match(/\b(?:uniffi_[a-zA-Z0-9_]{3,80}|ffi_[a-zA-Z0-9_]{3,60}_rustbuffer_[a-z]+)\b/g) ?? [])].slice(0, 100);
  if (uniffiMatches.length > 0) rustEv.push(`uniffi_exports:${uniffiMatches.length}`);
  if (rustEv.length > 0) {
    detected.push({ toolchain: "rust", confidence: rustEv.length >= 2 || !!rustcMatch || !!cargoDeps ? "high" : "medium", version: rustcMatch?.[1] ?? null, evidence: rustEv });
  }

  // 2. Go
  const goEv: string[] = [];
  const goVer = txt.match(/go1\.\d+(?:\.\d+)?/);
  if (txt.includes("\xff Go buildinf:")) goEv.push("go_buildinfo_magic");
  if (txt.includes(".gopclntab") || txt.includes("runtime.main") || txt.includes("runtime.gopanic")) goEv.push("go_runtime");
  if (goVer && goEv.length > 0) goEv.push(goVer[0]);
  if (goEv.length > 0) detected.push({ toolchain: "go", confidence: "high", version: goVer?.[0] ?? null, evidence: goEv });

  // 3. Nim
  const nimEv: string[] = [];
  if (txt.includes("nimRawQuit") || txt.includes("nimFrame") || txt.includes("NimMain")) nimEv.push("nim_runtime_symbol");
  if (txt.includes("nim_program_result") || txt.includes("system.nim")) nimEv.push("nim_stdlib");
  if (nimEv.length > 0) detected.push({ toolchain: "nim", confidence: "high", evidence: nimEv });

  // 4. Zig
  const zigEv: string[] = [];
  if (txt.includes("__zig_probe_stack") || txt.includes("std.builtin.default_panic") || txt.includes("zig-cache")) zigEv.push("zig_runtime");
  if (zigEv.length > 0) detected.push({ toolchain: "zig", confidence: "high", evidence: zigEv });

  // 5. Haskell (GHC)
  const ghcEv: string[] = [];
  const ghcVer = txt.match(/GHC ([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
  if (txt.includes("stg_ap_p_fast") || txt.includes("hs_init_with_rtsopts") || txt.includes("base_GHCzi")) ghcEv.push("ghc_rts");
  if (ghcVer) ghcEv.push(ghcVer[0]);
  if (ghcEv.length > 0) detected.push({ toolchain: "haskell-ghc", confidence: "high", version: ghcVer?.[1] ?? null, evidence: ghcEv });

  // 6. OCaml
  const ocamlEv: string[] = [];
  if (txt.includes("caml_startup") || txt.includes("caml_c_call") || txt.includes("Caml1999X")) ocamlEv.push("ocaml_runtime");
  if (ocamlEv.length > 0) detected.push({ toolchain: "ocaml", confidence: "high", evidence: ocamlEv });

  // 7. D (DMD / LDC / GDC)
  const dEv: string[] = [];
  if (txt.includes("_d_dso_registry") || txt.includes("_d_throwc") || txt.includes("rt.dmain2")) dEv.push("d_runtime");
  if (dEv.length > 0) detected.push({ toolchain: "dlang", confidence: "high", evidence: dEv });

  // 8. Fortran
  const fortEv: string[] = [];
  if (txt.includes("_gfortran_st_write") || txt.includes("libgfortran") || txt.includes("for_write_seq_lis")) fortEv.push("fortran_runtime");
  if (fortEv.length > 0) detected.push({ toolchain: "fortran", confidence: "high", evidence: fortEv });

  // 9. Swift
  const swiftEv: string[] = [];
  if (txt.includes("swift_allocObject") || txt.includes("$s") && txt.includes("libswiftCore")) swiftEv.push("swift_runtime");
  if (swiftEv.length > 0) detected.push({ toolchain: "swift", confidence: "high", evidence: swiftEv });

  // 10. .NET / NativeAOT
  const dnEv: string[] = [];
  if (txt.includes("mscoree.dll") || txt.includes("_CorExeMain") || txt.includes("BSJB")) dnEv.push("clr_metadata");
  if (txt.includes("RhpNewFast") || txt.includes("System.Private.CoreLib")) dnEv.push("dotnet_nativeaot");
  if (dnEv.length > 0) detected.push({ toolchain: dnEv.includes("dotnet_nativeaot") ? "dotnet-nativeaot" : "dotnet-clr", confidence: "high", evidence: dnEv });

  // 11. Flutter / Dart
  if (txt.includes("kDartVmSnapshotData") || buf.includes(Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]))) {
    detected.push({ toolchain: "flutter-dart", confidence: "high", evidence: ["dart_aot_snapshot"] });
  }

  // 12. Electron
  if (txt.includes("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX") || txt.includes("Electron Framework")) {
    detected.push({ toolchain: "electron", confidence: "high", evidence: ["electron_fuse_or_framework"] });
  }

  // 13. PyInstaller
  if (buf.includes(Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]))) {
    detected.push({ toolchain: "pyinstaller", confidence: "high", evidence: ["MEI_cookie"] });
  }

  // 14. Delphi / Lazarus
  if (txt.includes("Borland\\Delphi") || txt.includes("Embarcadero") || txt.includes("FPC 3.")) {
    detected.push({ toolchain: txt.includes("FPC 3.") ? "freepascal" : "delphi", confidence: "high", evidence: ["pascal_rtti"] });
  }

  // 15. C/C++ compilers (GCC / Clang / MSVC)
  const gccVer = txt.match(/GCC: \([^)]+\) ([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
  if (gccVer) detected.push({ toolchain: "gcc", confidence: "high", version: gccVer[1], evidence: [gccVer[0]] });
  const clangVer = txt.match(/clang version ([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
  if (clangVer) detected.push({ toolchain: "clang", confidence: "high", version: clangVer[1], evidence: [clangVer[0]] });
  if (txt.includes("Rich") && (txt.includes("VCRUNTIME140") || txt.includes("MSVCP140") || txt.includes("__security_cookie"))) {
    detected.push({ toolchain: "msvc", confidence: "high", evidence: ["msvc_crt_or_rich"] });
  }

  // 16. Packers (UPX)
  if (txt.includes("UPX!") || txt.includes("UPX0")) {
    detected.push({ toolchain: "upx-packer", confidence: "high", evidence: ["UPX_marker"] });
  }

  const primary = detected[0]?.toolchain ?? "unknown";
  return {
    ok: true as const,
    tool: "reaplus_toolchain_identify" as const,
    summary: `primary=${primary} detected=${detected.length}${cargoDeps ? ` cargo_crates=${cargoDeps.length}` : ""}${uniffiMatches.length ? ` uniffi=${uniffiMatches.length}` : ""}`,
    details: {
      primary_toolchain: primary,
      detected,
      cargo_auditable_deps: cargoDeps ?? [],
      uniffi_exports: uniffiMatches,
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 5. reaplus_pe_deep: Authenticode/PKCS#7 + Load Config (CFG/CET) + Resources
// ---------------------------------------------------------------------------

// Minimal ASN.1 DER scanner for X.509 CN (2.5.4.3) and O (2.5.4.10) + SignedData OID (1.2.840.113549.1.7.2)
const OID_SIGNED_DATA = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
const OID_CN = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x03]);
const OID_ORG = Buffer.from([0x06, 0x03, 0x55, 0x04, 0x0a]);

export function extractX509Names(der: Buffer): { common_names: string[]; organizations: string[]; has_signed_data_oid: boolean } {
  const cns: string[] = [];
  const orgs: string[] = [];
  const hasSignedData = der.includes(OID_SIGNED_DATA);

  const scanOid = (oid: Buffer, target: string[]) => {
    let from = 0;
    while (from < der.length && target.length < 16) {
      const idx = der.indexOf(oid, from);
      if (idx < 0) break;
      const valOff = idx + oid.length;
      if (valOff + 2 <= der.length) {
        const tag = der[valOff]!;
        // PrintableString (0x13), UTF8String (0x0c), IA5String (0x16), T61String (0x14), BMPString (0x1e)
        if (tag === 0x13 || tag === 0x0c || tag === 0x16 || tag === 0x14) {
          let len = der[valOff + 1]!;
          let strStart = valOff + 2;
          if (len === 0x81 && valOff + 3 <= der.length) { len = der[valOff + 2]!; strStart = valOff + 3; }
          if (len > 0 && len <= 128 && strStart + len <= der.length) {
            const val = der.subarray(strStart, strStart + len).toString("utf8").trim();
            if (val && !target.includes(val)) target.push(val);
          }
        }
      }
      from = idx + oid.length;
    }
  };
  scanOid(OID_CN, cns);
  scanOid(OID_ORG, orgs);
  return { common_names: cns, organizations: orgs, has_signed_data_oid: hasSignedData };
}

const RICH_PROD_NAMES: Record<number, string> = {
  0x0001: "Import0",
  0x0002: "Linker510",
  0x0004: "Cvtomf510",
  0x000a: "Masm613",
  0x000b: "Utc12_Basic",
  0x000c: "Utc12_C",
  0x000d: "Utc12_CPP",
  0x0019: "AliasObj60",
  0x001c: "VisualBasic60",
  0x005d: "Export",
  0x005e: "Implib",
  0x005f: "Linker",
  0x0060: "Masm",
  0x0083: "Utc1500_C",
  0x0084: "Utc1500_CPP",
  0x0093: "Linker900",
  0x009d: "Masm900",
  0x00aa: "Utc1600_C",
  0x00ab: "Utc1600_CPP",
  0x00c9: "Masm1000",
  0x00cb: "Linker1000",
  0x00d9: "Utc1700_C",
  0x00da: "Utc1700_CPP",
  0x00e0: "Linker1100",
  0x00e7: "Utc1800_C",
  0x00e8: "Utc1800_CPP",
  0x00ff: "Res",
  0x0101: "Export1400",
  0x0102: "Linker1400",
  0x0103: "Masm1400",
  0x0104: "Utc1900_C",
  0x0105: "Utc1900_CPP",
  0x0106: "Utc1900_LTCG_C",
  0x0107: "Utc1900_LTCG_CPP",
  0x0108: "Utc1900_POGO_I_C",
  0x0109: "Utc1900_POGO_I_CPP",
  0x010a: "Utc1900_POGO_O_C",
  0x010b: "Utc1900_POGO_O_CPP",
};

function parsePeRichHeader(buf: Buffer, peOff: number): Record<string, unknown> | null {
  const limit = Math.min(peOff, buf.length, 4096);
  if (limit < 0x80) return null;
  const stub = buf.subarray(0x40, limit);
  const richRel = stub.indexOf(Buffer.from("Rich", "ascii"));
  if (richRel < 16 || 0x40 + richRel + 8 > limit) return null;
  const richOff = 0x40 + richRel;
  const xorKey = buf.readUInt32LE(richOff + 4);
  const dansTag = (0x536e6144 ^ xorKey) >>> 0; // "DanS" LE

  let dansOff = -1;
  for (let p = richOff - 4; p >= 0x40; p -= 4) {
    if (buf.readUInt32LE(p) === dansTag) {
      dansOff = p;
      break;
    }
  }
  if (dansOff < 0 || richOff - dansOff < 16) return null;

  const clearLen = richOff - dansOff;
  const clearBuf = Buffer.alloc(clearLen);
  for (let i = 0; i < clearLen; i += 4) {
    clearBuf.writeUInt32LE((buf.readUInt32LE(dansOff + i) ^ xorKey) >>> 0, i);
  }
  const entries: Array<{ prod_id: number; build_id: number; count: number; tool_name: string }> = [];
  for (let i = 16; i + 8 <= clearLen && entries.length < 64; i += 8) {
    const compId = clearBuf.readUInt32LE(i);
    const count = clearBuf.readUInt32LE(i + 4);
    const buildId = compId & 0xffff;
    const prodId = (compId >>> 16) & 0xffff;
    if (compId === 0 && count === 0) continue;
    entries.push({
      prod_id: prodId,
      build_id: buildId,
      count,
      tool_name: RICH_PROD_NAMES[prodId] ?? `ProdId_0x${prodId.toString(16)}`,
    });
  }
  return {
    offset: dansOff,
    xor_key: "0x" + xorKey.toString(16).padStart(8, "0"),
    rich_hash_md5: createHash("md5").update(clearBuf).digest("hex"),
    rich_hash_sha256: createHash("sha256").update(clearBuf).digest("hex"),
    entry_count: entries.length,
    entries,
  };
}

export function reaplus_pe_deep(yol: string) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  if (buf.length < 64 || buf[0] !== 0x4d || buf[1] !== 0x5a) return engel("PE dosyası değil (MZ yok)");

  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const h = peBaslikOku(buf, dv);
  if (!h) return engel("PE başlığı geçersiz");

  const peOff = dv.getUint32(0x3c, true);
  const optOff = peOff + 24;
  const ddBase = optOff + (h.is64 ? 112 : 96);
  const numDirs = ddBase <= buf.length ? Math.min(dv.getUint32(ddBase - 4, true), 16) : 0;
  const dir = (idx: number): { rva: number; size: number } => {
    if (idx >= numDirs || ddBase + (idx + 1) * 8 > buf.length) return { rva: 0, size: 0 };
    return { rva: dv.getUint32(ddBase + idx * 8, true), size: dv.getUint32(ddBase + idx * 8 + 4, true) };
  };

  // 1. Authenticode / Security Directory (DataDirectory[4] — file offset, NOT RVA!)
  const secDir = dir(4);
  const certificates: Array<{
    revision: number;
    cert_type: number;
    length: number;
    has_pkcs7_signed_data: boolean;
    common_names: string[];
    organizations: string[];
  }> = [];
  let certStatus: "signed" | "unsigned" | "truncated_security_dir" = "unsigned";
  if (secDir.rva > 0 && secDir.size > 0) {
    if (secDir.rva + secDir.size > buf.length) {
      certStatus = "truncated_security_dir";
    } else {
      let off = secDir.rva;
      const end = secDir.rva + secDir.size;
      while (off + 8 <= end && certificates.length < 8) {
        const dwLen = dv.getUint32(off, true);
        const wRev = dv.getUint16(off + 4, true);
        const wType = dv.getUint16(off + 6, true);
        if (dwLen < 8 || off + dwLen > end) break;
        const body = buf.subarray(off + 8, off + dwLen);
        const x509 = extractX509Names(body);
        certificates.push({
          revision: wRev,
          cert_type: wType,
          length: dwLen,
          has_pkcs7_signed_data: x509.has_signed_data_oid,
          common_names: x509.common_names,
          organizations: x509.organizations,
        });
        off += (dwLen + 7) & ~7;
      }
      certStatus = certificates.length > 0 ? "signed" : "truncated_security_dir";
    }
  }

  // 2. Load Config Directory (DataDirectory[10])
  const lcDir = dir(10);
  let loadConfig: Record<string, unknown> | null = null;
  if (lcDir.rva > 0 && lcDir.size >= 40) {
    const lcOff = peRvaCev(buf, dv, h, lcDir.rva);
    if (lcOff >= 0 && lcOff + 64 <= buf.length) {
      const structSize = dv.getUint32(lcOff, true);
      const maxReadable = Math.min(structSize, buf.length - lcOff);
      const readHexPtr = (rel: number): string | null => {
        if (rel + (h.is64 ? 8 : 4) > maxReadable) return null;
        return h.is64
          ? "0x" + dv.getBigUint64(lcOff + rel, true).toString(16)
          : "0x" + dv.getUint32(lcOff + rel, true).toString(16);
      };
      const securityCookie = readHexPtr(h.is64 ? 0x58 : 0x3c);
      const seHandlerTable = readHexPtr(h.is64 ? 0x60 : 0x40);
      const seHandlerCount = (h.is64 ? 0x68 + 8 : 0x44 + 4) <= maxReadable
        ? Number(h.is64 ? dv.getBigUint64(lcOff + 0x68, true) : BigInt(dv.getUint32(lcOff + 0x44, true)))
        : null;
      const guardCfCheck = readHexPtr(h.is64 ? 0x70 : 0x48);
      const guardFlagsOff = h.is64 ? 0x90 : 0x58;
      const guardFlags = guardFlagsOff + 4 <= maxReadable ? dv.getUint32(lcOff + guardFlagsOff, true) : null;
      const decodedFlags: string[] = [];
      if (guardFlags !== null) {
        if (guardFlags & 0x00000100) decodedFlags.push("CF_INSTRUMENTED");
        if (guardFlags & 0x00000200) decodedFlags.push("CFW_INSTRUMENTED");
        if (guardFlags & 0x00000400) decodedFlags.push("CF_FUNCTION_TABLE_PRESENT");
        if (guardFlags & 0x00001000) decodedFlags.push("PROTECT_DELAYLOAD_IAT");
        if (guardFlags & 0x00004000) decodedFlags.push("CF_EXPORT_SUPPRESSION_INFO_PRESENT");
        if (guardFlags & 0x00008000) decodedFlags.push("CF_ENABLE_EXPORT_SUPPRESSION");
        if (guardFlags & 0x00100000) decodedFlags.push("RETPOLINE_PRESENT");
        if (guardFlags & 0x00400000) decodedFlags.push("EH_CONTINUATION_TABLE_PRESENT");
      }
      loadConfig = {
        size: structSize,
        security_cookie: securityCookie,
        se_handler_table: seHandlerTable,
        se_handler_count: seHandlerCount,
        guard_cf_check_fn: guardCfCheck,
        guard_flags: guardFlags !== null ? "0x" + guardFlags.toString(16) : null,
        guard_flags_decoded: decodedFlags,
      };
    }
  }

  // 3. Resource Directory (DataDirectory[2]) — type inventory + VersionInfo + Manifest
  const rsrcDir = dir(2);
  const resourceTypes: Record<string, number> = {};
  const versionInfo: Record<string, string> = {};
  let manifestSnippet: string | null = null;
  if (rsrcDir.rva > 0 && rsrcDir.size >= 16) {
    const rsrcOff = peRvaCev(buf, dv, h, rsrcDir.rva);
    if (rsrcOff >= 0 && rsrcOff + 16 <= buf.length) {
      const RT_NAMES: Record<number, string> = {
        1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU", 5: "RT_DIALOG",
        6: "RT_STRING", 10: "RT_RCDATA", 12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON",
        16: "RT_VERSION", 24: "RT_MANIFEST",
      };
      const nNamed = dv.getUint16(rsrcOff + 12, true);
      const nId = dv.getUint16(rsrcOff + 14, true);
      const total = Math.min(nNamed + nId, 64);
      for (let i = 0; i < total; i++) {
        const eo = rsrcOff + 16 + i * 8;
        if (eo + 8 > buf.length) break;
        const idOrName = dv.getUint32(eo, true);
        const typeName = (idOrName & 0x80000000) !== 0 ? "NAMED" : (RT_NAMES[idOrName] ?? `TYPE_${idOrName}`);
        resourceTypes[typeName] = (resourceTypes[typeName] ?? 0) + 1;
      }
      // Bounded scan inside resource region for RT_VERSION StringFileInfo & RT_MANIFEST XML
      const rsrcEnd = Math.min(rsrcOff + rsrcDir.size, buf.length);
      const rsrcSlice = buf.subarray(rsrcOff, rsrcEnd);
      const manifestIdx = rsrcSlice.indexOf(Buffer.from("<assembly"));
      if (manifestIdx >= 0) {
        const endTag = rsrcSlice.indexOf(Buffer.from("</assembly>"), manifestIdx);
        const sliceEnd = endTag > manifestIdx ? Math.min(endTag + 11, manifestIdx + 2048) : Math.min(rsrcSlice.length, manifestIdx + 1024);
        manifestSnippet = rsrcSlice.subarray(manifestIdx, sliceEnd).toString("utf8");
      }
      for (const key of ["CompanyName", "FileDescription", "FileVersion", "ProductName", "ProductVersion", "OriginalFilename", "InternalName"]) {
        const needle = Buffer.from(key + "\0", "utf16le");
        const kIdx = rsrcSlice.indexOf(needle);
        if (kIdx < 0) continue;
        // Skip alignment padding (4-byte aligned UTF-16LE value)
        let vStart = kIdx + needle.length;
        while (vStart + 1 < rsrcSlice.length && rsrcSlice[vStart] === 0 && rsrcSlice[vStart + 1] === 0 && vStart < kIdx + needle.length + 8) {
          vStart += 2;
        }
        let vEnd = vStart;
        while (vEnd + 1 < rsrcSlice.length && !(rsrcSlice[vEnd] === 0 && rsrcSlice[vEnd + 1] === 0) && vEnd - vStart < 256) {
          vEnd += 2;
        }
        if (vEnd > vStart) {
          const val = rsrcSlice.subarray(vStart, vEnd).toString("utf16le").replace(/[\x00-\x1f]/g, "").trim();
          if (val) versionInfo[key] = val;
        }
      }
    }
  }

  const richHeader = parsePeRichHeader(buf, peOff);

  return {
    ok: true as const,
    tool: "reaplus_pe_deep" as const,
    summary: `PE${h.is64 ? "32+" : "32"} cert=${certStatus} (${certificates.length}) loadConfig=${loadConfig ? "yes" : "no"} rich=${richHeader ? "yes" : "no"} rsrcTypes=${Object.keys(resourceTypes).length}`,
    details: {
      format: h.is64 ? "PE32+" : "PE32",
      cert_status: certStatus,
      certificates,
      load_config: loadConfig,
      rich_header: richHeader,
      resource_types: resourceTypes,
      version_info: versionInfo,
      manifest_xml: manifestSnippet,
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 6. reaplus_elf_deep: ELF Notes (build-id, ABI, CET/BTI/PAC), debuglink, comment
// ---------------------------------------------------------------------------

interface ElfNotesSummary {
  build_id: string | null;
  abi_tag: string | null;
  go_build_id: string | null;
  gnu_properties: string[];
  notes: Array<{ name: string; type: number; desc_size: number }>;
}

function parseElfNotes(buf: Buffer, elf: ParsedElf): ElfNotesSummary {
  const res: ElfNotesSummary = { build_id: null, abi_tag: null, go_build_id: null, gnu_properties: [], notes: [] };
  const regions: Array<{ offset: number; size: number }> = [];
  for (const s of elf.sections) {
    if (s.type === 7 && s.size > 0 && s.offset >= 0 && s.offset + s.size <= buf.length) { // SHT_NOTE
      regions.push({ offset: s.offset, size: s.size });
    }
  }
  if (regions.length === 0) {
    for (const p of elf.phdrs) {
      if (p.type === 4 && p.filesz > 0 && p.offset >= 0 && p.offset + p.filesz <= buf.length) { // PT_NOTE
        regions.push({ offset: p.offset, size: p.filesz });
      }
    }
  }
  const align4 = (n: number) => (n + 3) & ~3;
  for (const r of regions) {
    let off = r.offset;
    const end = r.offset + r.size;
    while (off + 12 <= end && res.notes.length < 64) {
      const namesz = u32(buf, off, elf.le);
      const descsz = u32(buf, off + 4, elf.le);
      const ntype = u32(buf, off + 8, elf.le);
      const nameStart = off + 12;
      const descStart = nameStart + align4(namesz);
      const next = descStart + align4(descsz);
      if (namesz > 256 || descsz > 65536 || next > end || next <= off) break;
      const name = buf.subarray(nameStart, nameStart + namesz).toString("utf8").replace(/\0+$/, "");
      const desc = buf.subarray(descStart, descStart + descsz);
      res.notes.push({ name, type: ntype, desc_size: descsz });

      if (name === "GNU" && ntype === 3 && desc.length >= 4) { // NT_GNU_BUILD_ID
        res.build_id = desc.toString("hex");
      } else if (name === "GNU" && ntype === 1 && desc.length >= 16) { // NT_GNU_ABI_TAG
        const osMap: Record<number, string> = { 0: "Linux", 1: "Hurd", 2: "Solaris", 3: "FreeBSD", 4: "NetBSD" };
        const os = osMap[u32(desc, 0, elf.le)] ?? `OS_${u32(desc, 0, elf.le)}`;
        res.abi_tag = `${os} ${u32(desc, 4, elf.le)}.${u32(desc, 8, elf.le)}.${u32(desc, 12, elf.le)}`;
      } else if (name === "GNU" && ntype === 5) { // NT_GNU_PROPERTY_TYPE_0
        const pAlign = elf.is64 ? 8 : 4;
        let po = 0;
        while (po + 8 <= desc.length) {
          const prType = u32(desc, po, elf.le);
          const prDataSz = u32(desc, po + 4, elf.le);
          const dOff = po + 8;
          if (dOff + prDataSz > desc.length) break;
          if (prType === 0xc0000002 && prDataSz >= 4) { // GNU_PROPERTY_X86_FEATURE_1_AND
            const bits = u32(desc, dOff, elf.le);
            if (bits & 1) res.gnu_properties.push("X86_IBT");
            if (bits & 2) res.gnu_properties.push("X86_SHSTK");
          } else if (prType === 0xc0000000 && prDataSz >= 4) { // GNU_PROPERTY_AARCH64_FEATURE_1_AND
            const bits = u32(desc, dOff, elf.le);
            if (bits & 1) res.gnu_properties.push("AARCH64_BTI");
            if (bits & 2) res.gnu_properties.push("AARCH64_PAC");
          }
          po = dOff + ((prDataSz + pAlign - 1) & ~(pAlign - 1));
        }
      } else if (name === "Go" && ntype === 4) {
        res.go_build_id = desc.toString("utf8").replace(/\0+$/, "");
      }
      off = next;
    }
  }
  res.gnu_properties = [...new Set(res.gnu_properties)];
  return res;
}

export interface ElfGhidraProfile {
  machine_name: string;
  processor: string | null;
  cspec: string | null;
  abi: string | null;
  float_abi: "hard" | "soft" | "double" | "single" | "unknown";
  calling_convention?: string;
  pc_relative_literals?: boolean;
  profile_key: string;
  admission_status: "admitted" | "rejected";
  admission_reason?: string;
}

function readUleb128Elf(b: Buffer, off: number, end: number): { value: number; next: number } | null {
  let result = 0;
  let shift = 0;
  let p = off;
  while (p < end && shift < 35) {
    const byte = b[p++]!;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return { value: result >>> 0, next: p };
    shift += 7;
  }
  return null;
}

/** Parse EABI `.ARM.attributes` or `.gnu.attributes` tag values (section format 'A'). */
function parseElfAttributes(buf: Buffer, sec: ElfSection, le: boolean): Map<number, number> {
  const tags = new Map<number, number>();
  if (sec.offset < 0 || sec.offset + sec.size > buf.length || sec.size < 10) return tags;
  const slice = buf.subarray(sec.offset, sec.offset + sec.size);
  if (slice[0] !== 0x41) return tags; // 'A' format version
  let pos = 1;
  while (pos + 4 <= slice.length) {
    const subLen = u32(slice, pos, le);
    if (subLen < 5 || pos + subLen > slice.length) break;
    const subEnd = pos + subLen;
    const vendorEnd = slice.indexOf(0, pos + 4);
    if (vendorEnd < 0 || vendorEnd >= subEnd) break;
    let p = vendorEnd + 1;
    while (p + 5 <= subEnd) {
      const subTag = slice[p]!;
      const blockLen = u32(slice, p + 1, le);
      if (blockLen < 5 || p + blockLen > subEnd) break;
      const bEnd = p + blockLen;
      if (subTag === 1) { // Tag_File
        let q = p + 5;
        while (q < bEnd) {
          const t = readUleb128Elf(slice, q, bEnd);
          if (!t) break;
          q = t.next;
          // In ARM/MIPS attributes: tags 4,5,32,65,67 are NTBS strings; most others are ULEB128
          const isStr = t.value === 4 || t.value === 5 || t.value === 32 || t.value === 65 || t.value === 67;
          if (isStr) {
            const z = slice.indexOf(0, q);
            if (z < 0 || z >= bEnd) break;
            q = z + 1;
          } else {
            const v = readUleb128Elf(slice, q, bEnd);
            if (!v) break;
            tags.set(t.value, v.value);
            q = v.next;
          }
        }
      }
      p = bEnd;
    }
    pos = subEnd;
  }
  return tags;
}

/**
 * Inspect ELF machine, flags, `.ARM.attributes`, `.MIPS.abiflags`, `.gnu.attributes`,
 * and `.xtensa.info` to produce an exact Ghidra processor/ABI profile (#1922, #18760, #19544, #16940).
 */
export function detectElfGhidraProfile(buf: Buffer): ElfGhidraProfile | null {
  const elf = parseElf(buf);
  if (!elf) return null;
  const endTag = elf.le ? "LE" : "BE";

  // ARM 32-bit (EM_ARM = 40): ARMv7-A EABI5 hard-float ET_EXEC / ET_DYN (#1922)
  if (elf.machine === 40 && !elf.is64) {
    const eabiVer = (elf.flags >>> 24) & 0xff;
    const efHard = (elf.flags & 0x00000400) !== 0;
    const efSoft = (elf.flags & 0x00000200) !== 0;
    const armAttrSec = elf.sections.find((s) => s.name === ".ARM.attributes" || s.type === 0x70000003);
    const attrs = armAttrSec ? parseElfAttributes(buf, armAttrSec, elf.le) : new Map<number, number>();
    const vfpArgs = attrs.get(28); // Tag_ABI_VFP_args: 1 = VFP registers (hard-float)
    const cpuArch = attrs.get(6); // Tag_CPU_arch: 10 = ARMv7
    const isHard = efHard || vfpArgs === 1;
    const isSoft = !isHard && (efSoft || vfpArgs === 0);
    const abi = eabiVer >= 5 ? (isHard ? "eabi5-hard-float" : "eabi5-soft-float") : `eabi${eabiVer || 0}`;
    const variant = cpuArch === 10 || isHard ? "v7" : "v7";
    return {
      machine_name: "ARM",
      processor: `ARM:${endTag}:32:${variant}`,
      cspec: "default",
      abi,
      float_abi: isHard ? "hard" : isSoft ? "soft" : "unknown",
      profile_key: `arm32-${endTag.toLowerCase()}-${variant}-${abi}`,
      admission_status: "admitted",
    };
  }

  // MIPS32 o32 (EM_MIPS = 8): use .MIPS.abiflags or fallback to .gnu.attributes Tag_GNU_MIPS_ABI_FP (#18760, #19544)
  if (elf.machine === 8 && !elf.is64) {
    const isO32Flag = (elf.flags & 0x00001000) !== 0; // EF_MIPS_ABI_O32
    const abiFlagsSec = elf.sections.find((s) => s.name === ".MIPS.abiflags" || s.type === 0x7000002a);
    let fpAbiCode: number | null = null;
    if (abiFlagsSec && abiFlagsSec.offset >= 0 && abiFlagsSec.offset + 24 <= buf.length && abiFlagsSec.size >= 24) {
      fpAbiCode = buf[abiFlagsSec.offset + 7] ?? null; // fp_abi byte in Elf_MIPS_ABIFlags_v0
    } else {
      const gnuAttrSec = elf.sections.find((s) => s.name === ".gnu.attributes" || s.type === 0x6ffffff5);
      if (gnuAttrSec) {
        const attrs = parseElfAttributes(buf, gnuAttrSec, elf.le);
        if (attrs.has(4)) fpAbiCode = attrs.get(4)!; // Tag_GNU_MIPS_ABI_FP = 4 (note: numeric in GNU MIPS)
        // Also scan directly for Tag_GNU_MIPS_ABI_FP (0x04 <val>) in small .gnu.attributes sections
        if (fpAbiCode === null && gnuAttrSec.offset >= 0 && gnuAttrSec.offset + gnuAttrSec.size <= buf.length) {
          const sl = buf.subarray(gnuAttrSec.offset, gnuAttrSec.offset + gnuAttrSec.size);
          const gnuIdx = sl.indexOf(Buffer.from("gnu\0", "ascii"));
          if (gnuIdx >= 0 && gnuIdx + 11 <= sl.length && sl[gnuIdx + 4] === 1 && sl[gnuIdx + 9] === 4) {
            fpAbiCode = sl[gnuIdx + 10] ?? null;
          }
        }
      }
    }
    const fpMap: Record<number, ElfGhidraProfile["float_abi"]> = { 1: "double", 2: "single", 3: "soft", 5: "double", 6: "double", 7: "double" };
    const floatAbi = fpAbiCode !== null ? (fpMap[fpAbiCode] ?? "unknown") : "unknown";
    const abi = isO32Flag || fpAbiCode !== null ? "o32" : "mips32";
    return {
      machine_name: "MIPS32",
      processor: `MIPS:${endTag}:32:default`,
      cspec: "default",
      abi,
      float_abi: floatAbi,
      profile_key: `mips32-${endTag.toLowerCase()}-${abi}-${floatAbi}`,
      admission_status: "admitted",
    };
  }

  // Xtensa (EM_XTENSA = 94): require .xtensa.info declaring PC-relative literals + windowed or call0 ABI (#16940)
  if (elf.machine === 94) {
    const xSec = elf.sections.find((s) => s.name === ".xtensa.info" || s.name === ".xt.prop" || s.name === ".xt.lit");
    const infoSec = elf.sections.find((s) => s.name === ".xtensa.info");
    if (!infoSec || infoSec.offset < 0 || infoSec.offset + infoSec.size > buf.length || infoSec.size === 0) {
      return {
        machine_name: "Xtensa",
        processor: `Xtensa:${endTag}:32:default`,
        cspec: null,
        abi: null,
        float_abi: "unknown",
        pc_relative_literals: false,
        profile_key: `xtensa-${endTag.toLowerCase()}-unadmitted`,
        admission_status: "rejected",
        admission_reason: `Xtensa ELF requires .xtensa.info declaring PC-relative literals and windowed/call0 ABI${xSec ? "" : " (.xtensa.info missing)"}`,
      };
    }
    const rawInfo = buf.subarray(infoSec.offset, infoSec.offset + Math.min(infoSec.size, 4096));
    const txt = rawInfo.toString("latin1");
    // Check both textual property records and binary Xtensa property flags (XCHAL_HAVE_CONST16 / ABI call0 vs windowed)
    const hasPcRel = /pc[-_]?rel|pcrel|const16=0|literals=pc_rel/i.test(txt) || (rawInfo.length >= 4 && (rawInfo[0]! & 0x01) !== 0);
    const isCall0 = /\bcall0\b|abi=call0/i.test(txt) || (rawInfo.length >= 4 && (rawInfo[0]! & 0x04) !== 0);
    const isWindowed = /\bwindowed\b|abi=windowed/i.test(txt) || (rawInfo.length >= 4 && (rawInfo[0]! & 0x02) !== 0);
    if (!hasPcRel || (!isCall0 && !isWindowed)) {
      return {
        machine_name: "Xtensa",
        processor: `Xtensa:${endTag}:32:default`,
        cspec: null,
        abi: null,
        float_abi: "unknown",
        pc_relative_literals: hasPcRel,
        profile_key: `xtensa-${endTag.toLowerCase()}-incomplete`,
        admission_status: "rejected",
        admission_reason: "Xtensa .xtensa.info must declare both PC-relative literals and windowed or call0 ABI",
      };
    }
    const abi = isCall0 ? "call0" : "windowed";
    return {
      machine_name: "Xtensa",
      processor: `Xtensa:${endTag}:32:default`,
      cspec: isCall0 ? "call0" : "default",
      abi,
      float_abi: "unknown",
      calling_convention: isCall0 ? "__call0" : "__windowed",
      pc_relative_literals: true,
      profile_key: `xtensa-${endTag.toLowerCase()}-${abi}-v2`,
      admission_status: "admitted",
    };
  }

  const mNames: Record<number, { name: string; proc: string }> = {
    3: { name: "x86", proc: "x86:LE:32:default" },
    62: { name: "x86_64", proc: "x86:LE:64:default" },
    183: { name: "AArch64", proc: `AARCH64:${endTag}:64:v8A` },
    243: { name: "RISC-V", proc: `RISCV:${endTag}:${elf.is64 ? 64 : 32}:default` },
    20: { name: "PowerPC", proc: `PowerPC:${endTag}:32:default` },
    21: { name: "PowerPC64", proc: `PowerPC:${endTag}:64:default` },
  };
  const mapped = mNames[elf.machine];
  return {
    machine_name: mapped?.name ?? `EM_${elf.machine}`,
    processor: mapped?.proc ?? null,
    cspec: "default",
    abi: elf.is64 ? "sysv64" : "sysv32",
    float_abi: "unknown",
    profile_key: `${(mapped?.name ?? `em${elf.machine}`).toLowerCase()}-${endTag.toLowerCase()}-${elf.is64 ? 64 : 32}`,
    admission_status: "admitted",
  };
}

function elfVaddrToOffset(elf: ParsedElf, vaddr: bigint): number | null {
  for (const p of elf.phdrs) {
    if (p.type !== 1 || p.filesz <= 0) continue; // PT_LOAD
    const end = p.vaddr + BigInt(p.filesz);
    if (vaddr >= p.vaddr && vaddr < end) {
      return p.offset + Number(vaddr - p.vaddr);
    }
  }
  return null;
}

export interface ElfDynSymbol {
  name: string;
  value: string;
  size: number;
  bind: string;
  type: string;
  imported: boolean;
}

/**
 * List dynamic symbols from SHT_DYNSYM or directly from PT_DYNAMIC tables
 * (works even on completely section-header-stripped ELFs, #17026).
 */
export function extractElfDynamicSymbols(buf: Buffer, elf: ParsedElf, maxSymbols = 256): {
  source: "sht_dynsym" | "pt_dynamic" | "none";
  soname: string | null;
  needed: string[];
  symbols: ElfDynSymbol[];
  total_scanned: number;
  truncated: boolean;
} {
  const bindNames = ["LOCAL", "GLOBAL", "WEAK"];
  const typeNames = ["NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE", "COMMON", "TLS"];
  const needed: string[] = [];
  let soname: string | null = null;

  // Parse PT_DYNAMIC entries first (works even with stripped section headers)
  let dtSymtab: bigint | null = null;
  let dtStrtab: bigint | null = null;
  let dtStrsz = 0;
  let dtSyment = elf.is64 ? 24 : 16;
  let dtHash: bigint | null = null;
  let dtGnuHash: bigint | null = null;
  const neededOffs: number[] = [];
  let sonameOff: number | null = null;

  const dynPh = elf.phdrs.find((p) => p.type === 2);
  if (dynPh && dynPh.offset >= 0 && dynPh.offset + dynPh.filesz <= buf.length) {
    const entSz = elf.is64 ? 16 : 8;
    const count = Math.min(Math.floor(dynPh.filesz / entSz), 4096);
    for (let i = 0; i < count; i++) {
      const o = dynPh.offset + i * entSz;
      const tag = Number(elf.is64 ? u64(buf, o, elf.le) : BigInt(u32(buf, o, elf.le)));
      const val = elf.is64 ? u64(buf, o + 8, elf.le) : BigInt(u32(buf, o + 4, elf.le));
      if (tag === 0) break;
      if (tag === 1) neededOffs.push(Number(val)); // DT_NEEDED
      else if (tag === 14) sonameOff = Number(val); // DT_SONAME
      else if (tag === 4) dtHash = val; // DT_HASH
      else if (tag === 0x6ffffef5) dtGnuHash = val; // DT_GNU_HASH
      else if (tag === 5) dtStrtab = val; // DT_STRTAB
      else if (tag === 6) dtSymtab = val; // DT_SYMTAB
      else if (tag === 10) dtStrsz = Number(val); // DT_STRSZ
      else if (tag === 11 && Number(val) >= (elf.is64 ? 24 : 16)) dtSyment = Number(val); // DT_SYMENT
    }
  }

  // Resolve DT_NEEDED / DT_SONAME strings via section or PT_LOAD vaddr mapping
  const dynStrSec = elf.sections.find((s) => s.name === ".dynstr" || (s.type === 3 && s.name.includes("dyn")));
  const strOff = dynStrSec?.offset ?? (dtStrtab !== null ? elfVaddrToOffset(elf, dtStrtab) : null);
  const strSize = dynStrSec?.size ?? (dtStrsz > 0 ? dtStrsz : (strOff !== null ? Math.min(buf.length - strOff, 1024 * 1024) : 0));

  const readDynStr = (idx: number): string => {
    if (strOff === null || idx < 0 || idx >= strSize || strOff + idx >= buf.length) return "";
    const start = strOff + idx;
    const limit = Math.min(buf.length, strOff + strSize);
    const end = buf.indexOf(0, start);
    if (end < start || end > limit) return "";
    return buf.subarray(start, end).toString("utf8");
  };

  for (const no of neededOffs) {
    const s = readDynStr(no);
    if (s && !needed.includes(s)) needed.push(s);
  }
  if (sonameOff !== null) soname = readDynStr(sonameOff) || null;

  const symbols: ElfDynSymbol[] = [];
  const parseSymTable = (symOff: number, symCount: number, entsize: number) => {
    const safeCount = Math.min(symCount, 65536);
    for (let i = 1; i < safeCount && symbols.length < maxSymbols; i++) {
      const o = symOff + i * entsize;
      if (o + (elf.is64 ? 24 : 16) > buf.length) break;
      const stName = u32(buf, o, elf.le);
      const stInfo = elf.is64 ? buf[o + 4]! : buf[o + 12]!;
      const stShndx = elf.is64 ? u16(buf, o + 6, elf.le) : u16(buf, o + 14, elf.le);
      const stValue = elf.is64 ? u64(buf, o + 8, elf.le) : BigInt(u32(buf, o + 4, elf.le));
      const stSize = elf.is64 ? Number(u64(buf, o + 16, elf.le)) : u32(buf, o + 8, elf.le);
      const name = readDynStr(stName);
      if (!name) continue;
      const bind = bindNames[(stInfo >>> 4) & 0xf] ?? `BIND_${(stInfo >>> 4) & 0xf}`;
      const type = typeNames[stInfo & 0xf] ?? `TYPE_${stInfo & 0xf}`;
      symbols.push({
        name,
        value: `0x${stValue.toString(16)}`,
        size: stSize,
        bind,
        type,
        imported: stShndx === 0,
      });
    }
    return safeCount;
  };

  // Prefer SHT_DYNSYM if present
  const dynsymSec = elf.sections.find((s) => s.type === 11); // SHT_DYNSYM
  if (dynsymSec && dynsymSec.offset >= 0 && dynsymSec.size > 0 && dynsymSec.offset + dynsymSec.size <= buf.length) {
    const esz = dynsymSec.entsize >= (elf.is64 ? 24 : 16) ? dynsymSec.entsize : (elf.is64 ? 24 : 16);
    const total = Math.floor(dynsymSec.size / esz);
    parseSymTable(dynsymSec.offset, total, esz);
    return { source: "sht_dynsym", soname, needed, symbols, total_scanned: total, truncated: total > maxSymbols };
  }

  // Fallback to PT_DYNAMIC DT_SYMTAB + DT_HASH / DT_GNU_HASH (stripped section headers!)
  if (dtSymtab !== null && strOff !== null) {
    const symOff = elfVaddrToOffset(elf, dtSymtab);
    if (symOff !== null && symOff >= 0 && symOff < buf.length) {
      let symCount = 0;
      if (dtHash !== null) {
        const hOff = elfVaddrToOffset(elf, dtHash);
        if (hOff !== null && hOff + 8 <= buf.length) {
          symCount = u32(buf, hOff + 4, elf.le); // nchain
        }
      }
      if (symCount === 0 && dtGnuHash !== null) {
        const gOff = elfVaddrToOffset(elf, dtGnuHash);
        if (gOff !== null && gOff + 16 <= buf.length) {
          const nbuckets = u32(buf, gOff, elf.le);
          const symoffset = u32(buf, gOff + 4, elf.le);
          const bloomSize = u32(buf, gOff + 8, elf.le);
          const bloomWord = elf.is64 ? 8 : 4;
          const bucketsOff = gOff + 16 + bloomSize * bloomWord;
          if (nbuckets > 0 && nbuckets < 65536 && bucketsOff + nbuckets * 4 <= buf.length) {
            let maxSym = symoffset;
            for (let b = 0; b < nbuckets; b++) {
              const idx = u32(buf, bucketsOff + b * 4, elf.le);
              if (idx > maxSym) maxSym = idx;
            }
            if (maxSym >= symoffset) {
              const chainOff = bucketsOff + nbuckets * 4;
              let cur = maxSym;
              for (let step = 0; step < 65536; step++) {
                const cOff = chainOff + (cur - symoffset) * 4;
                if (cOff + 4 > buf.length) break;
                const val = u32(buf, cOff, elf.le);
                cur++;
                if ((val & 1) !== 0) break;
              }
              symCount = cur;
            }
          }
        }
      }
      // If neither hash table was available, derive safe upper bound up to strOff
      if (symCount === 0 && strOff > symOff) {
        symCount = Math.min(Math.floor((strOff - symOff) / dtSyment), 4096);
      }
      if (symCount > 0) {
        const scanned = parseSymTable(symOff, symCount, dtSyment);
        return { source: "pt_dynamic", soname, needed, symbols, total_scanned: scanned, truncated: scanned > maxSymbols };
      }
    }
  }

  return { source: "none", soname, needed, symbols: [], total_scanned: 0, truncated: false };
}

/** Derive ranked candidate load bases from PT_LOAD, e_entry and ELF type (#17026). */
export function deriveElfLoadBases(elf: ParsedElf): Array<{ address: string; confidence: "high" | "medium" | "low"; source: string }> {
  const candidates: Array<{ address: string; confidence: "high" | "medium" | "low"; source: string }> = [];
  const seen = new Set<string>();
  const add = (addr: bigint, confidence: "high" | "medium" | "low", source: string) => {
    const hex = `0x${(addr < 0n ? 0n : addr).toString(16)}`;
    if (!seen.has(hex)) {
      seen.add(hex);
      candidates.push({ address: hex, confidence, source });
    }
  };

  const loads = elf.phdrs.filter((p) => p.type === 1).sort((a, b) => (a.vaddr < b.vaddr ? -1 : a.vaddr > b.vaddr ? 1 : 0));
  if (loads.length > 0) {
    const first = loads[0]!;
    const derived = first.vaddr - BigInt(first.offset);
    if (elf.type === 2 && derived > 0n) {
      add(derived, "high", "PT_LOAD[0] (ET_EXEC fixed image base)");
    } else if (elf.type === 3) {
      if (derived === 0n) {
        add(elf.is64 ? 0x00100000n : 0x00010000n, "medium", "PIE/ET_DYN default relocatable base");
        add(0n, "high", "PT_LOAD[0] (relocatable base 0x0)");
      } else {
        add(derived, "high", "PT_LOAD[0] non-zero ET_DYN base");
      }
    } else {
      add(derived, "medium", "PT_LOAD[0] vaddr - offset");
    }
  }

  if (elf.entry > 0n) {
    const pageAligned = elf.entry & ~0xfffn;
    add(pageAligned, "low", "e_entry 4KiB page-aligned base");
  }
  return candidates;
}

/** Linux kernel module (.ko) & vmlinux inspection: .modinfo, __versions (incl. extended records), __ksymtab_strings (#14394). */
export function parseLinuxKernelModule(buf: Buffer, elf: ParsedElf): Record<string, unknown> | null {
  const modinfoSec = elf.sections.find((s) => s.name === ".modinfo");
  const versionsSec = elf.sections.find((s) => s.name === "__versions");
  const versionsExtSec = elf.sections.find((s) => s.name === "__versions_ext" || s.name === ".modversion_ext");
  const ksymStrSec = elf.sections.find((s) => s.name === "__ksymtab_strings" || s.name === "__ksymtab_gpl");

  if (!modinfoSec && !versionsSec && !versionsExtSec && !ksymStrSec) return null;

  const modinfo: Record<string, string[]> = {};
  if (modinfoSec && modinfoSec.offset >= 0 && modinfoSec.offset + modinfoSec.size <= buf.length) {
    const raw = buf.subarray(modinfoSec.offset, Math.min(modinfoSec.offset + modinfoSec.size, modinfoSec.offset + 65536)).toString("utf8");
    for (const part of raw.split("\0")) {
      const eq = part.indexOf("=");
      if (eq > 0) {
        const k = part.slice(0, eq).trim();
        const v = part.slice(eq + 1).trim();
        if (k) (modinfo[k] ??= []).push(v);
      }
    }
  }

  // Standard __versions: array of 64-byte struct modversion_info { u32/u64 crc; char name[56|60]; }
  const modVersions: Array<{ symbol: string; crc: string; record_kind: "standard" | "extended" }> = [];
  if (versionsSec && versionsSec.offset >= 0 && versionsSec.offset + versionsSec.size <= buf.length) {
    const entrySize = 64;
    const crcSize = elf.is64 ? 8 : 4;
    const count = Math.min(Math.floor(versionsSec.size / entrySize), 512);
    for (let i = 0; i < count; i++) {
      const o = versionsSec.offset + i * entrySize;
      const crcVal = crcSize === 8 ? u64(buf, o, elf.le) : BigInt(u32(buf, o, elf.le));
      const nameSlice = buf.subarray(o + crcSize, o + entrySize);
      const nul = nameSlice.indexOf(0);
      const sym = (nul >= 0 ? nameSlice.subarray(0, nul) : nameSlice).toString("utf8").trim();
      if (sym && /^[A-Za-z0-9_.$@]+$/.test(sym)) {
        modVersions.push({ symbol: sym, crc: `0x${(crcVal & 0xffffffffn).toString(16).padStart(8, "0")}`, record_kind: "standard" });
      }
    }
  }

  // Extended module version records (null-terminated symbol + 4-byte CRC or vice-versa, Linux 6.13+ extended modversions)
  if (versionsExtSec && versionsExtSec.offset >= 0 && versionsExtSec.offset + versionsExtSec.size <= buf.length) {
    const slice = buf.subarray(versionsExtSec.offset, Math.min(versionsExtSec.offset + versionsExtSec.size, versionsExtSec.offset + 65536));
    let p = 0;
    while (p + 6 <= slice.length && modVersions.length < 512) {
      const crc = u32(slice, p, elf.le);
      const nul = slice.indexOf(0, p + 4);
      if (nul <= p + 4) break;
      const sym = slice.subarray(p + 4, nul).toString("utf8").trim();
      if (sym && /^[A-Za-z0-9_.$@]+$/.test(sym)) {
        modVersions.push({ symbol: sym, crc: `0x${crc.toString(16).padStart(8, "0")}`, record_kind: "extended" });
      }
      p = (nul + 4) & ~3;
    }
  }

  // __ksymtab_strings exported kernel symbol strings
  const ksymStrings: string[] = [];
  if (ksymStrSec && ksymStrSec.name === "__ksymtab_strings" && ksymStrSec.offset >= 0 && ksymStrSec.offset + ksymStrSec.size <= buf.length) {
    const raw = buf.subarray(ksymStrSec.offset, Math.min(ksymStrSec.offset + ksymStrSec.size, ksymStrSec.offset + 65536)).toString("utf8");
    for (const s of raw.split("\0")) {
      const t = s.trim();
      if (t && ksymStrings.length < 256) ksymStrings.push(t);
    }
  }

  return {
    is_kernel_module: true,
    vermagic: modinfo.vermagic?.[0] ?? null,
    license: modinfo.license?.[0] ?? null,
    depends: modinfo.depends?.[0] ? modinfo.depends[0].split(",").filter(Boolean) : [],
    srcversion: modinfo.srcversion?.[0] ?? null,
    modinfo,
    module_versions_count: modVersions.length,
    module_versions: modVersions.slice(0, 128),
    ksymtab_strings_count: ksymStrings.length,
    ksymtab_strings: ksymStrings.slice(0, 128),
  };
}

export interface ElfDeepOpts {
  candidate_path?: string;
  max_candidate_bytes?: number;
  max_symbols?: number;
}

export function reaplus_elf_deep(yol: string, opts: ElfDeepOpts = {}) {
  if (opts.max_candidate_bytes !== undefined && !opts.candidate_path) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: "max_candidate_bytes requires candidate_path",
    };
  }
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  const elf = parseElf(buf);
  if (!elf) return engel("ELF dosyası değil");

  const notes = parseElfNotes(buf, elf);
  const ghidraProfile = detectElfGhidraProfile(buf);
  const dynSyms = extractElfDynamicSymbols(buf, elf, Math.min(opts.max_symbols ?? 200, 1000));
  const loadBases = deriveElfLoadBases(elf);
  const kernelModule = parseLinuxKernelModule(buf, elf);

  // .gnu_debuglink: NUL-terminated filename, 4-byte aligned, followed by 4-byte CRC32
  let debugLink: { filename: string; crc32: string } | null = null;
  const dlSec = elf.sections.find((s) => s.name === ".gnu_debuglink");
  if (dlSec && dlSec.offset >= 0 && dlSec.offset + dlSec.size <= buf.length && dlSec.size >= 8) {
    const slice = buf.subarray(dlSec.offset, dlSec.offset + dlSec.size);
    const nul = slice.indexOf(0);
    if (nul > 0) {
      const crcOff = (nul + 4) & ~3;
      const filename = slice.subarray(0, nul).toString("utf8");
      const crc = crcOff + 4 <= slice.length ? u32(slice, crcOff, elf.le).toString(16).padStart(8, "0") : "";
      debugLink = { filename, crc32: crc };
    }
  }

  // Optional debuglink candidate verification with max_candidate_bytes budget (#14863)
  let debugCandidate: Record<string, unknown> | null = null;
  if (opts.candidate_path) {
    const maxCand = opts.max_candidate_bytes ?? 64 * 1024 * 1024;
    if (!Number.isSafeInteger(maxCand) || maxCand < 1) {
      return { ok: false as const, code: "invalid_argument" as const, reason: "max_candidate_bytes pozitif safe integer olmalı" };
    }
    if (!existsSync(opts.candidate_path)) {
      return { ok: false as const, code: "capability_unsupported" as const, reason: `candidate_path yok: ${opts.candidate_path}` };
    }
    const cst = statSync(opts.candidate_path);
    if (cst.size > maxCand) {
      return {
        ok: false as const,
        code: "resource_constraint" as const,
        refusal_kind: "adjustable_budget" as const,
        reason: `Debug candidate (${cst.size} B) exceeds max_candidate_bytes (${maxCand} B)`,
        details: {
          limit: maxCand,
          candidate: { path: opts.candidate_path, bytes: cst.size },
          image_linkage: { build_id: notes.build_id, debug_link: debugLink },
        },
      };
    }
    const candOku = okuSinirli(opts.candidate_path, maxCand);
    if ("ok" in candOku) return candOku;
    const actualCrc = crc32Buffer(candOku.buf).toString(16).padStart(8, "0");
    debugCandidate = {
      path: opts.candidate_path,
      bytes: cst.size,
      actual_crc32: actualCrc,
      expected_crc32: debugLink?.crc32 ?? null,
      crc_matches: debugLink ? actualCrc === debugLink.crc32 : null,
    };
  }

  // .gnu_debugaltlink: NUL-terminated filename + build-id bytes
  let debugAltLink: { filename: string; build_id: string } | null = null;
  const dalSec = elf.sections.find((s) => s.name === ".gnu_debugaltlink");
  if (dalSec && dalSec.offset >= 0 && dalSec.offset + dalSec.size <= buf.length && dalSec.size >= 4) {
    const slice = buf.subarray(dalSec.offset, dalSec.offset + dalSec.size);
    const nul = slice.indexOf(0);
    if (nul > 0 && nul + 1 < slice.length) {
      debugAltLink = {
        filename: slice.subarray(0, nul).toString("utf8"),
        build_id: slice.subarray(nul + 1).toString("hex"),
      };
    }
  }

  // .comment compiler strings
  const comments: string[] = [];
  const comSec = elf.sections.find((s) => s.name === ".comment");
  if (comSec && comSec.offset >= 0 && comSec.offset + comSec.size <= buf.length && comSec.size > 0) {
    const raw = buf.subarray(comSec.offset, Math.min(comSec.offset + comSec.size, comSec.offset + 4096)).toString("utf8");
    for (const part of raw.split("\0")) {
      const t = part.trim();
      if (t && !comments.includes(t)) comments.push(t);
    }
  }

  const hasEhFrame = elf.sections.some((s) => s.name === ".eh_frame" || s.name === ".eh_frame_hdr");
  const interpreter = (() => {
    const interpPh = elf.phdrs.find((p) => p.type === 3);
    if (!interpPh || interpPh.offset < 0 || interpPh.offset + interpPh.filesz > buf.length) return null;
    return peCstr(buf, interpPh.offset) || null;
  })();

  return {
    ok: true as const,
    tool: "reaplus_elf_deep" as const,
    summary: `ELF${elf.is64 ? "64" : "32"} ${ghidraProfile?.machine_name ?? ""} build_id=${notes.build_id ?? "none"} dynsyms=${dynSyms.symbols.length}(${dynSyms.source}) load_bases=${loadBases.length}${kernelModule ? " [kernel_module]" : ""}`,
    details: {
      format: elf.is64 ? "ELF64" : "ELF32",
      endian: elf.le ? "little" : "big",
      interpreter,
      build_id: notes.build_id,
      abi_tag: notes.abi_tag,
      go_build_id: notes.go_build_id,
      gnu_properties: notes.gnu_properties,
      notes: notes.notes,
      debug_link: debugLink,
      debug_alt_link: debugAltLink,
      ...(debugCandidate ? { debug_candidate: debugCandidate } : {}),
      ghidra_profile: ghidraProfile,
      candidate_load_bases: loadBases,
      dynamic_symbols: dynSyms,
      ...(kernelModule ? { kernel_module: kernelModule } : {}),
      comments: comments.slice(0, 32),
      has_eh_frame: hasEhFrame,
      section_count: elf.sections.length,
      truncated,
      file_size: size,
    },
  };
}

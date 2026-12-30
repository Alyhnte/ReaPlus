// DeepDomainUpgrades.ts — Pillar 4: Elevating the 4 shallowest RE domains into pure-TS deep engines.
// Tools:
//   1. reaplus_dotnet_cil_inspect — Pure-TS ECMA-335 CLI metadata + CIL opcode disassembler + obfuscator/IL2CPP
//   2. reaplus_js_deobfuscate     — Pure-TS JS deobfuscator, VLQ SourceMap decoder, Electron ASAR & IPC grapher
//   3. reaplus_android_jni_map    — Zero-Java APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper
//   4. reaplus_pcap_streams_ja3   — Pure-TS PCAP/PCAPNG TCP stream reassembly + TLS ClientHello SNI/ALPN/JA3 + DNS DGA
import { basOku } from "../basOku.js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { decodeProtobufBuffer } from "./CoreReIntel.js";

export const DEEP_DOMAIN_TOOLS = [
  "reaplus_dotnet_cil_inspect",
  "reaplus_js_deobfuscate",
  "reaplus_android_jni_map",
  "reaplus_pcap_streams_ja3",
] as const;

// ===========================================================================
// 1. reaplus_dotnet_cil_inspect (ECMA-335 Metadata + CIL Disassembler + IL2CPP)
// ===========================================================================

interface PeSec { va: number; vSize: number; rawPtr: number; rawSize: number; }

function parsePeForClr(buf: Buffer): { sections: PeSec[]; clrRva: number; clrSize: number } | null {
  if (buf.length < 0x100 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 24 >= buf.length || buf.toString("ascii", peOff, peOff + 4) !== "PE\0\0") return null;
  const numSec = buf.readUInt16LE(peOff + 6);
  const optSize = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  if (optOff + optSize > buf.length) return null;
  const magic = buf.readUInt16LE(optOff);
  const ddOff = magic === 0x20b ? optOff + 112 : magic === 0x10b ? optOff + 96 : -1;
  if (ddOff < 0 || ddOff + 15 * 8 > buf.length) return null;
  const clrRva = buf.readUInt32LE(ddOff + 14 * 8);
  const clrSize = buf.readUInt32LE(ddOff + 14 * 8 + 4);
  const secOff = optOff + optSize;
  const sections: PeSec[] = [];
  for (let i = 0; i < numSec && secOff + (i + 1) * 40 <= buf.length; i++) {
    const o = secOff + i * 40;
    sections.push({
      vSize: buf.readUInt32LE(o + 8),
      va: buf.readUInt32LE(o + 12),
      rawSize: buf.readUInt32LE(o + 16),
      rawPtr: buf.readUInt32LE(o + 20),
    });
  }
  return { sections, clrRva, clrSize };
}

function rvaToOff(secs: PeSec[], rva: number): number {
  for (const s of secs) {
    const span = Math.max(s.rawSize, s.vSize);
    if (rva >= s.va && rva < s.va + span) {
      const rel = rva - s.va;
      return rel < s.rawSize ? s.rawPtr + rel : -1;
    }
  }
  return -1;
}

function readCompressedUInt(buf: Buffer, pos: number): { val: number; next: number } | null {
  if (pos >= buf.length) return null;
  const b0 = buf[pos]!;
  if ((b0 & 0x80) === 0) return { val: b0, next: pos + 1 };
  if ((b0 & 0xc0) === 0x80 && pos + 2 <= buf.length) return { val: ((b0 & 0x3f) << 8) | buf[pos + 1]!, next: pos + 2 };
  if ((b0 & 0xe0) === 0xc0 && pos + 4 <= buf.length) {
    return { val: ((b0 & 0x1f) << 24) | (buf[pos + 1]! << 16) | (buf[pos + 2]! << 8) | buf[pos + 3]!, next: pos + 4 };
  }
  return null;
}

function readCString(buf: Buffer, off: number, limit = 160): string {
  if (off < 0 || off >= buf.length) return "";
  let end = off;
  const max = Math.min(buf.length, off + limit);
  while (end < max && buf[end] !== 0) end++;
  return buf.toString("utf8", off, end);
}

// Essential ECMA-335 single-byte CIL opcodes: [mnemonic, operandType]
// operandType: 0=none, 1=i8/u8, 2=u16, 4=i32, 8=i64, T=token(4), S=stringToken(4), B1=br8, B4=br32, F4=r4, F8=r8
const CIL_OPS: Record<number, [string, string]> = {
  0x00: ["nop", "0"], 0x01: ["break", "0"], 0x02: ["ldarg.0", "0"], 0x03: ["ldarg.1", "0"],
  0x04: ["ldarg.2", "0"], 0x05: ["ldarg.3", "0"], 0x06: ["ldloc.0", "0"], 0x07: ["ldloc.1", "0"],
  0x08: ["ldloc.2", "0"], 0x09: ["ldloc.3", "0"], 0x0a: ["stloc.0", "0"], 0x0b: ["stloc.1", "0"],
  0x0c: ["stloc.2", "0"], 0x0d: ["stloc.3", "0"], 0x0e: ["ldarg.s", "1"], 0x0f: ["ldarga.s", "1"],
  0x10: ["starg.s", "1"], 0x11: ["ldloc.s", "1"], 0x12: ["ldloca.s", "1"], 0x13: ["stloc.s", "1"],
  0x14: ["ldnull", "0"], 0x15: ["ldc.i4.m1", "0"], 0x16: ["ldc.i4.0", "0"], 0x17: ["ldc.i4.1", "0"],
  0x18: ["ldc.i4.2", "0"], 0x19: ["ldc.i4.3", "0"], 0x1a: ["ldc.i4.4", "0"], 0x1b: ["ldc.i4.5", "0"],
  0x1c: ["ldc.i4.6", "0"], 0x1d: ["ldc.i4.7", "0"], 0x1e: ["ldc.i4.8", "0"], 0x1f: ["ldc.i4.s", "1"],
  0x20: ["ldc.i4", "4"], 0x21: ["ldc.i8", "8"], 0x22: ["ldc.r4", "F4"], 0x23: ["ldc.r8", "F8"],
  0x25: ["dup", "0"], 0x26: ["pop", "0"], 0x28: ["call", "T"], 0x29: ["calli", "T"],
  0x2a: ["ret", "0"], 0x2b: ["br.s", "B1"], 0x2c: ["brfalse.s", "B1"], 0x2d: ["brtrue.s", "B1"],
  0x2e: ["beq.s", "B1"], 0x2f: ["bge.s", "B1"], 0x30: ["bgt.s", "B1"], 0x31: ["ble.s", "B1"],
  0x32: ["blt.s", "B1"], 0x33: ["bne.un.s", "B1"], 0x38: ["br", "B4"], 0x39: ["brfalse", "B4"],
  0x3a: ["brtrue", "B4"], 0x58: ["add", "0"], 0x59: ["sub", "0"], 0x5a: ["mul", "0"],
  0x5b: ["div", "0"], 0x5f: ["and", "0"], 0x60: ["or", "0"], 0x61: ["xor", "0"],
  0x62: ["shl", "0"], 0x63: ["shr", "0"], 0x66: ["not", "0"], 0x6f: ["callvirt", "T"],
  0x72: ["ldstr", "S"], 0x73: ["newobj", "T"], 0x74: ["castclass", "T"], 0x75: ["isinst", "T"],
  0x7a: ["throw", "0"], 0x7b: ["ldfld", "T"], 0x7c: ["ldflda", "T"], 0x7d: ["stfld", "T"],
  0x7e: ["ldsfld", "T"], 0x80: ["stsfld", "T"], 0x8c: ["box", "T"], 0x8d: ["newarr", "T"],
  0x8e: ["ldlen", "0"], 0x91: ["ldelem.u1", "0"], 0x9c: ["stelem.i1", "0"], 0xd0: ["ldtoken", "T"],
  0xdd: ["leave", "B4"], 0xde: ["leave.s", "B1"],
};

const CIL_FE_OPS: Record<number, [string, string]> = {
  0x01: ["ceq", "0"], 0x02: ["cgt", "0"], 0x03: ["cgt.un", "0"], 0x04: ["clt", "0"],
  0x05: ["clt.un", "0"], 0x06: ["ldftn", "T"], 0x09: ["ldarg", "2"], 0x0c: ["ldloc", "2"],
  0x0e: ["stloc", "2"], 0x15: ["initobj", "T"], 0x16: ["constrained.", "T"], 0x1c: ["sizeof", "T"],
};

function readUserStringAt(usBuf: Buffer | null, tokenOffset: number): string | null {
  if (!usBuf || tokenOffset <= 0 || tokenOffset >= usBuf.length) return null;
  const len = readCompressedUInt(usBuf, tokenOffset);
  if (!len || len.val <= 1 || len.next + len.val > usBuf.length) return null;
  const strBytes = len.val - 1;
  return usBuf.toString("utf16le", len.next, len.next + strBytes);
}

export function disassembleCil(code: Buffer, usHeap: Buffer | null, maxInsns = 48): string[] {
  const out: string[] = [];
  let pc = 0;
  while (pc < code.length && out.length < maxInsns) {
    const start = pc;
    const op = code[pc++]!;
    let entry: [string, string] | undefined;
    if (op === 0xfe && pc < code.length) {
      const op2 = code[pc++]!;
      entry = CIL_FE_OPS[op2] ?? [`fe_${op2.toString(16).padStart(2, "0")}`, "0"];
    } else if (op === 0x45 && pc + 4 <= code.length) {
      const cnt = code.readUInt32LE(pc);
      pc += 4 + Math.min(cnt, 256) * 4;
      out.push(`IL_${start.toString(16).padStart(4, "0")}: switch (${cnt} targets)`);
      continue;
    } else {
      entry = CIL_OPS[op];
    }
    if (!entry) {
      out.push(`IL_${start.toString(16).padStart(4, "0")}: db 0x${op.toString(16).padStart(2, "0")}`);
      continue;
    }
    const [mnem, kind] = entry;
    let arg = "";
    if (kind === "1" && pc + 1 <= code.length) { arg = ` ${code.readInt8(pc)}`; pc += 1; }
    else if (kind === "2" && pc + 2 <= code.length) { arg = ` ${code.readUInt16LE(pc)}`; pc += 2; }
    else if (kind === "4" && pc + 4 <= code.length) { arg = ` 0x${code.readUInt32LE(pc).toString(16)}`; pc += 4; }
    else if (kind === "8" && pc + 8 <= code.length) { arg = ` 0x${code.readBigUInt64LE(pc).toString(16)}`; pc += 8; }
    else if (kind === "F4" && pc + 4 <= code.length) { arg = ` ${code.readFloatLE(pc).toPrecision(5)}`; pc += 4; }
    else if (kind === "F8" && pc + 8 <= code.length) { arg = ` ${code.readDoubleLE(pc).toPrecision(6)}`; pc += 8; }
    else if (kind === "B1" && pc + 1 <= code.length) { const rel = code.readInt8(pc); pc += 1; arg = ` IL_${(pc + rel).toString(16).padStart(4, "0")}`; }
    else if (kind === "B4" && pc + 4 <= code.length) { const rel = code.readInt32LE(pc); pc += 4; arg = ` IL_${(pc + rel).toString(16).padStart(4, "0")}`; }
    else if (kind === "T" && pc + 4 <= code.length) { arg = ` token(0x${code.readUInt32LE(pc).toString(16).padStart(8, "0")})`; pc += 4; }
    else if (kind === "S" && pc + 4 <= code.length) {
      const tok = code.readUInt32LE(pc);
      pc += 4;
      const us = (tok >>> 24) === 0x70 ? readUserStringAt(usHeap, tok & 0x00ffffff) : null;
      arg = us !== null ? ` ${JSON.stringify(us.slice(0, 80))}` : ` token(0x${tok.toString(16).padStart(8, "0")})`;
    }
    out.push(`IL_${start.toString(16).padStart(4, "0")}: ${mnem}${arg}`);
  }
  return out;
}

const DOTNET_OBFUSCATORS: Array<[string, string]> = [
  ["ConfuserEx", "ConfuserEx"],
  ["Dotfuscator", "DotfuscatorAttribute"],
  ["SmartAssembly", "PoweredByAttribute"],
  [".NET Reactor", "NineRays.Obfuscator"],
  ["Babel Obfuscator", "BabelObfuscatorAttribute"],
  ["Costura.Fody", "costura."],
  ["ILProtector", "Protect32.dll"],
  ["Agile.NET", "SecureTeam.Attributes"],
  ["Obfuscar", "Obfuscar"],
];

export function reaplus_dotnet_cil_inspect(
  inputPath: string,
  opts: { method_filter?: string; max_methods?: number; max_us_strings?: number } = {},
) {
  if (!inputPath || !fs.existsSync(inputPath)) return { ok: false as const, code: "invalid_target", reason: `File not found: ${inputPath}` };
  const st = fs.statSync(inputPath);
  if (!st.isFile()) return { ok: false as const, code: "invalid_target", reason: `Not a file: ${inputPath}` };
  const buf = basOku(inputPath, 24 * 1024 * 1024);

  // Branch A: Unity IL2CPP global-metadata.dat (magic 0xFAB11BAF)
  if (buf.length >= 64 && buf.readUInt32LE(0) === 0xfab11baf) {
    const version = buf.readInt32LE(4);
    const litOff = buf.readUInt32LE(8);
    const litSize = buf.readUInt32LE(12);
    const litDataOff = buf.readUInt32LE(16);
    const litDataSize = buf.readUInt32LE(20);
    const literals: string[] = [];
    const maxStr = Math.min(opts.max_us_strings ?? 80, 200);
    if (litOff > 0 && litOff + litSize <= buf.length && litDataOff + litDataSize <= buf.length) {
      const count = Math.min(Math.floor(litSize / 8), 2000);
      for (let i = 0; i < count && literals.length < maxStr; i++) {
        const len = buf.readUInt32LE(litOff + i * 8);
        const idx = buf.readUInt32LE(litOff + i * 8 + 4);
        if (len >= 3 && len <= 240 && litDataOff + idx + len <= buf.length) {
          const s = buf.toString("utf8", litDataOff + idx, litDataOff + idx + len);
          if (/^[\x20-\x7e]+$/.test(s)) literals.push(s);
        }
      }
    }
    return {
      ok: true as const,
      tool: "reaplus_dotnet_cil_inspect",
      path: path.resolve(inputPath),
      summary: `Unity IL2CPP global-metadata.dat v${version}: extracted ${literals.length} string literal(s).`,
      details: { kind: "unity_il2cpp_metadata", il2cpp_version: version, string_literal_table_bytes: litSize, sample_literals: literals },
    };
  }

  // Branch B: ECMA-335 .NET PE Assembly
  const pe = parsePeForClr(buf);
  if (!pe || pe.clrRva === 0) {
    return { ok: false as const, code: "unsupported", reason: "Not a .NET CLR PE assembly or Unity IL2CPP global-metadata.dat" };
  }
  const clrOff = rvaToOff(pe.sections, pe.clrRva);
  if (clrOff < 0 || clrOff + 72 > buf.length) return { ok: false as const, code: "parse_error", reason: "CLR header RVA outside raw PE sections" };

  const majorRuntime = buf.readUInt16LE(clrOff + 4);
  const minorRuntime = buf.readUInt16LE(clrOff + 6);
  const metaRva = buf.readUInt32LE(clrOff + 8);
  const metaSize = buf.readUInt32LE(clrOff + 12);
  const clrFlags = buf.readUInt32LE(clrOff + 16);
  const entryToken = buf.readUInt32LE(clrOff + 20);

  const metaOff = rvaToOff(pe.sections, metaRva);
  if (metaOff < 0 || metaOff + 24 > buf.length || buf.readUInt32LE(metaOff) !== 0x424a5342) {
    return { ok: false as const, code: "parse_error", reason: "ECMA-335 BSJB metadata signature not found" };
  }

  const verLen = buf.readUInt32LE(metaOff + 12);
  const runtimeVersion = buf.toString("utf8", metaOff + 16, Math.min(buf.length, metaOff + 16 + verLen)).replace(/\0+$/, "");
  let cursor = metaOff + 16 + verLen;
  cursor = (cursor + 3) & ~3; // 4-byte align
  if (cursor + 4 > buf.length) return { ok: false as const, code: "parse_error", reason: "Truncated BSJB stream header" };
  const streamCount = buf.readUInt16LE(cursor + 2);
  cursor += 4;

  const streams: Record<string, { offset: number; size: number }> = {};
  for (let i = 0; i < streamCount && cursor + 8 < buf.length; i++) {
    const sOff = buf.readUInt32LE(cursor);
    const sSize = buf.readUInt32LE(cursor + 4);
    cursor += 8;
    let nameEnd = cursor;
    while (nameEnd < buf.length && buf[nameEnd] !== 0 && nameEnd - cursor < 32) nameEnd++;
    const sName = buf.toString("ascii", cursor, nameEnd);
    cursor = ((nameEnd + 1) + 3) & ~3;
    if (metaOff + sOff + sSize <= buf.length) {
      streams[sName] = { offset: metaOff + sOff, size: sSize };
    }
  }

  // Extract #US (User Strings) UTF-16LE literals
  const userStrings: Array<{ offset: string; value: string }> = [];
  const usInfo = streams["#US"];
  const usBuf = usInfo ? buf.subarray(usInfo.offset, usInfo.offset + usInfo.size) : null;
  const maxUs = Math.min(opts.max_us_strings ?? 60, 200);
  if (usBuf && usBuf.length > 1) {
    let p = 1;
    while (p < usBuf.length && userStrings.length < maxUs) {
      const len = readCompressedUInt(usBuf, p);
      if (!len || len.val === 0) { p += 1; continue; }
      if (len.next + len.val > usBuf.length) break;
      const val = usBuf.toString("utf16le", len.next, len.next + Math.max(0, len.val - 1));
      if (val.trim().length > 0) userStrings.push({ offset: `0x${p.toString(16)}`, value: val.slice(0, 160) });
      p = len.next + len.val;
    }
  }

  // Parse #~ / #- Metadata Tables header + extract MethodDef (table 6) & CIL disassembly
  const tilde = streams["#~"] ?? streams["#-"];
  const strInfo = streams["#Strings"];
  const strBuf = strInfo ? buf.subarray(strInfo.offset, strInfo.offset + strInfo.size) : null;
  const tableRows: Record<string, number> = {};
  const methods: Array<{ name: string; rva: string; code_size: number; cil: string[] }> = [];
  const TABLE_NAMES: Record<number, string> = {
    0: "Module", 1: "TypeRef", 2: "TypeDef", 4: "Field", 6: "MethodDef",
    8: "Param", 9: "InterfaceImpl", 10: "MemberRef", 11: "Constant", 12: "CustomAttribute",
    17: "StandAloneSig", 23: "Property", 32: "Assembly", 35: "AssemblyRef",
  };

  if (tilde && tilde.size >= 24) {
    const tOff = tilde.offset;
    const heapSizes = buf[tOff + 6]!;
    const strIdxSize = (heapSizes & 0x01) ? 4 : 2;
    const guidIdxSize = (heapSizes & 0x02) ? 4 : 2;
    const blobIdxSize = (heapSizes & 0x04) ? 4 : 2;
    const validMask = buf.readBigUInt64LE(tOff + 8);
    let p = tOff + 24;
    const rowCounts = new Map<number, number>();
    for (let tid = 0; tid < 64; tid++) {
      if ((validMask & (1n << BigInt(tid))) !== 0n) {
        if (p + 4 > buf.length) break;
        const cnt = buf.readUInt32LE(p);
        p += 4;
        rowCounts.set(tid, cnt);
        if (TABLE_NAMES[tid]) tableRows[TABLE_NAMES[tid]!] = cnt;
      }
    }

    // Walk tables 0..5 to reach MethodDef (table 6) accurately when sizes are standard
    const idx2or4 = (tid: number) => ((rowCounts.get(tid) ?? 0) >= 65536 ? 4 : 2);
    const coded2or4 = (tids: number[], tagBits: number) => {
      const maxRows = Math.max(...tids.map((t) => rowCounts.get(t) ?? 0));
      return maxRows >= (1 << (16 - tagBits)) ? 4 : 2;
    };
    const rowSize: Record<number, number> = {
      0: 2 + strIdxSize + guidIdxSize * 3, // Module
      1: coded2or4([0, 26, 35, 1], 2) + strIdxSize * 2, // TypeRef
      2: 4 + strIdxSize * 2 + coded2or4([2, 1, 27], 2) + idx2or4(4) + idx2or4(6), // TypeDef
      3: idx2or4(4), // FieldPtr
      4: 2 + strIdxSize + blobIdxSize, // Field
      5: idx2or4(6), // MethodPtr
      6: 4 + 2 + 2 + strIdxSize + blobIdxSize + idx2or4(8), // MethodDef
    };

    let tablePos = p;
    let canWalk = true;
    for (let tid = 0; tid < 6; tid++) {
      const cnt = rowCounts.get(tid) ?? 0;
      if (cnt > 0) {
        if (rowSize[tid] === undefined) { canWalk = false; break; }
        tablePos += cnt * rowSize[tid]!;
      }
    }

    const mdCount = rowCounts.get(6) ?? 0;
    const mdRowSize = rowSize[6]!;
    const maxMethods = Math.min(opts.max_methods ?? 25, 100);
    const filterRe = opts.method_filter ? new RegExp(opts.method_filter, "i") : null;

    if (canWalk && mdCount > 0 && tablePos + mdCount * mdRowSize <= tilde.offset + tilde.size) {
      for (let i = 0; i < mdCount && methods.length < maxMethods; i++) {
        const ro = tablePos + i * mdRowSize;
        const mRva = buf.readUInt32LE(ro);
        const nameIdx = strIdxSize === 4 ? buf.readUInt32LE(ro + 8) : buf.readUInt16LE(ro + 8);
        const name = strBuf ? readCString(strBuf, nameIdx) : `method_${i}`;
        if (filterRe && !filterRe.test(name)) continue;
        let codeSize = 0;
        let cil: string[] = [];
        if (mRva > 0) {
          const mOff = rvaToOff(pe.sections, mRva);
          if (mOff >= 0 && mOff < buf.length) {
            const b0 = buf[mOff]!;
            const hdrType = b0 & 0x03;
            if (hdrType === 0x02) {
              // Tiny CIL header: upper 6 bits = code size
              codeSize = b0 >> 2;
              if (mOff + 1 + codeSize <= buf.length) {
                cil = disassembleCil(buf.subarray(mOff + 1, mOff + 1 + codeSize), usBuf, 32);
              }
            } else if (hdrType === 0x03 && mOff + 12 <= buf.length) {
              // Fat CIL header
              const flagsAndSize = buf.readUInt16LE(mOff);
              const hdrDwords = flagsAndSize >> 12;
              const hdrBytes = hdrDwords * 4;
              codeSize = buf.readUInt32LE(mOff + 4);
              if (hdrBytes >= 12 && mOff + hdrBytes + codeSize <= buf.length && codeSize <= 65536) {
                cil = disassembleCil(buf.subarray(mOff + hdrBytes, mOff + hdrBytes + codeSize), usBuf, 32);
              }
            }
          }
        }
        methods.push({ name: name || `method_${i}`, rva: `0x${mRva.toString(16)}`, code_size: codeSize, cil });
      }
    }
  }

  // Obfuscator signatures
  const latin = buf.toString("latin1");
  const obfuscators = DOTNET_OBFUSCATORS.filter(([, sig]) => latin.includes(sig)).map(([name]) => name);

  return {
    ok: true as const,
    tool: "reaplus_dotnet_cil_inspect",
    path: path.resolve(inputPath),
    summary: `.NET ${runtimeVersion} (${majorRuntime}.${minorRuntime}): ${tableRows.MethodDef ?? 0} MethodDef(s), ${methods.length} disassembled, ${userStrings.length} #US string(s)${obfuscators.length ? `, obfuscator=${obfuscators.join(",")}` : ""}.`,
    details: {
      kind: "ecma335_dotnet_assembly",
      runtime_version: runtimeVersion,
      clr_flags: `0x${clrFlags.toString(16)}`,
      entry_point_token: `0x${entryToken.toString(16).padStart(8, "0")}`,
      metadata_size: metaSize,
      streams: Object.keys(streams),
      table_rows: tableRows,
      obfuscators,
      user_strings: userStrings,
      methods,
    },
  };
}

// ===========================================================================
// 2. reaplus_js_deobfuscate (JS Deobfuscator + VLQ SourceMap + Electron ASAR/IPC)
// ===========================================================================

const VLQ_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const VLQ_MAP = new Map<string, number>(VLQ_CHARS.split("").map((c, i) => [c, i]));

export function decodeVlqMappings(mappings: string, sources: string[], names: string[], limit = 80) {
  const entries: Array<{ gen_line: number; gen_col: number; source?: string; orig_line?: number; orig_col?: number; name?: string }> = [];
  let srcIdx = 0, origLine = 0, origCol = 0, nameIdx = 0;
  const lines = mappings.split(";");
  for (let genLine = 0; genLine < lines.length && entries.length < limit; genLine++) {
    let genCol = 0;
    const line = lines[genLine]!;
    if (!line) continue;
    for (const seg of line.split(",")) {
      if (!seg || entries.length >= limit) continue;
      const vals: number[] = [];
      let p = 0;
      while (p < seg.length) {
        let result = 0, shift = 0, cont = true;
        while (cont && p < seg.length) {
          const digit = VLQ_MAP.get(seg[p++]!);
          if (digit === undefined) break;
          cont = (digit & 32) !== 0;
          result += (digit & 31) << shift;
          shift += 5;
        }
        const neg = (result & 1) === 1;
        vals.push(neg ? -(result >> 1) : result >> 1);
      }
      if (vals.length === 0) continue;
      genCol += vals[0]!;
      if (vals.length >= 4) {
        srcIdx += vals[1]!;
        origLine += vals[2]!;
        origCol += vals[3]!;
        if (vals.length >= 5) nameIdx += vals[4]!;
        entries.push({
          gen_line: genLine + 1,
          gen_col: genCol,
          source: sources[srcIdx],
          orig_line: origLine + 1,
          orig_col: origCol,
          ...(vals.length >= 5 ? { name: names[nameIdx] } : {}),
        });
      }
    }
  }
  return entries;
}

function parseElectronAsar(buf: Buffer) {
  // Chromium Pickle ASAR header: [payloadSize:u32, headerSize:u32, innerSize:u32, jsonLen:u32, jsonBytes...]
  if (buf.length < 20) return null;
  const jsonLen = buf.readUInt32LE(12);
  if (jsonLen < 2 || jsonLen > 16 * 1024 * 1024 || 16 + jsonLen > buf.length) return null;
  try {
    const header = JSON.parse(buf.toString("utf8", 16, 16 + jsonLen)) as { files?: Record<string, unknown> };
    if (!header || typeof header !== "object" || !header.files) return null;
    const files: Array<{ path: string; size?: number; unpacked?: boolean }> = [];
    const walk = (node: Record<string, unknown>, prefix: string) => {
      for (const [k, v] of Object.entries(node)) {
        if (files.length >= 300) return;
        const full = prefix ? `${prefix}/${k}` : k;
        const obj = v as { files?: Record<string, unknown>; size?: number; unpacked?: boolean };
        if (obj && typeof obj === "object" && obj.files) walk(obj.files, full);
        else files.push({ path: full, size: obj?.size, ...(obj?.unpacked ? { unpacked: true } : {}) });
      }
    };
    walk(header.files, "");
    return { header_bytes: jsonLen, total_entries: files.length, files };
  } catch {
    return null;
  }
}

// Hermes Bytecode (HBC) magic: LE uint64 0x1f1903c103bc1fc6
const HERMES_MAGIC = Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]);

export interface HermesParseResult {
  artifact_format: "hermes-bytecode";
  version: number;
  source_hash_sha1: string;
  declared_file_length: number;
  actual_file_length: number;
  global_code_index: number;
  function_count: number;
  string_kind_count: number;
  identifier_count: number;
  string_count: number;
  overflow_string_count: number;
  string_storage_size: number;
  cjs_module_count: number | null;
  flags: {
    static_builtins: boolean;
    cjs_modules_statically_resolved: boolean;
    has_async: boolean;
  };
  extracted_strings: string[];
  function_names: string[];
  recovered_urls: string[];
  baas_signals: string[];
  coverage: "strings_and_functions_extracted" | "header_only";
}

function align4(n: number): number {
  return (n + 3) & ~3;
}

export function isHermesBytecode(buf: Buffer): boolean {
  return buf.length >= 64 && buf.subarray(0, 8).equals(HERMES_MAGIC);
}

/**
 * Pure-TS Hermes Bytecode (HBC v74-v96+) deep parser.
 * Unlike shallow inventory-only scanners, parses HBC header, FunctionHeaderTable,
 * SmallStringTableEntry/OverflowStringTableEntry and UTF-8/UTF-16LE StringStorage
 * to recover function names, string literals, API URLs, and BaaS signals offline.
 */
export function parseHermesBytecode(buf: Buffer, maxStrings = 300, maxFuncs = 150): HermesParseResult | null {
  if (!isHermesBytecode(buf)) return null;
  const version = buf.readUInt32LE(8);
  const sourceHash = buf.subarray(12, 32).toString("hex");
  const fileLength = buf.readUInt32LE(32);
  const globalCodeIndex = buf.readUInt32LE(36);
  const functionCount = buf.readUInt32LE(40);
  const stringKindCount = buf.readUInt32LE(44);
  const identifierCount = buf.readUInt32LE(48);
  const stringCount = buf.readUInt32LE(52);
  const overflowStringCount = buf.readUInt32LE(56);
  const stringStorageSize = buf.readUInt32LE(60);

  let cjsModuleCount: number | null = null;
  let optionsByte = 0;
  let headerSize = 128;
  if (version >= 95 && buf.length >= 128) {
    // v95+ adds objShapeTableCount (4B) after objValueBufferSize while keeping 128B header
    cjsModuleCount = buf.readUInt32LE(100);
    optionsByte = buf[112] ?? 0;
    headerSize = 128;
  } else if (version >= 87 && buf.length >= 128) {
    cjsModuleCount = buf.readUInt32LE(96);
    optionsByte = buf[108] ?? 0;
    headerSize = 128;
  } else if (version >= 84 && buf.length >= 120) {
    cjsModuleCount = buf.readUInt32LE(88);
    optionsByte = buf[100] ?? 0;
    headerSize = 120;
  } else if (buf.length >= 112) {
    cjsModuleCount = buf.readUInt32LE(88);
    optionsByte = buf[96] ?? 0;
    headerSize = 112;
  }

  const flags = {
    static_builtins: Boolean(optionsByte & 0x01),
    cjs_modules_statically_resolved: Boolean(optionsByte & 0x02),
    has_async: Boolean(optionsByte & 0x04),
  };

  const extractedStrings: string[] = [];
  const allStringsById = new Map<number, string>();
  const functionNames: string[] = [];
  let coverage: "strings_and_functions_extracted" | "header_only" = "header_only";

  // Try canonical header sizes starting with expected one for this version
  const candidateHeaders = [...new Set([headerSize, 128, 120, 112, 108, 100])];
  for (const hdr of candidateHeaders) {
    if (functionCount > 2_000_000 || stringCount > 5_000_000 || overflowStringCount > 1_000_000) break;
    const funcTableOff = align4(hdr);
    const funcTableBytes = functionCount * 16;
    const kindTableOff = align4(funcTableOff + funcTableBytes);
    const kindTableBytes = stringKindCount * 4;
    const identHashOff = align4(kindTableOff + kindTableBytes);
    const identHashBytes = identifierCount * 4;
    const smallStrOff = align4(identHashOff + identHashBytes);
    const smallStrBytes = stringCount * 4;
    const overflowStrOff = align4(smallStrOff + smallStrBytes);
    const overflowStrBytes = overflowStringCount * 8;
    const storageOff = align4(overflowStrOff + overflowStrBytes);
    const storageEnd = storageOff + stringStorageSize;

    if (storageOff < hdr || storageEnd > buf.length) continue;

    // Decode string table entries (bounded)
    const decodeCount = Math.min(stringCount, Math.max(maxStrings * 4, 2000));
    let validPrintable = 0;
    let sampled = 0;
    const tempStrings = new Map<number, string>();

    for (let i = 0; i < decodeCount; i++) {
      const entry = buf.readUInt32LE(smallStrOff + i * 4);
      const isUtf16 = (entry & 1) === 1;
      let strOffset = (entry >>> 1) & 0x7fffff;
      let strLen = (entry >>> 24) & 0xff;
      if (strLen === 0xff) {
        if (strOffset >= overflowStringCount) continue;
        const ovOff = overflowStrOff + strOffset * 8;
        strOffset = buf.readUInt32LE(ovOff);
        strLen = buf.readUInt32LE(ovOff + 4);
      }
      const byteLen = isUtf16 ? strLen * 2 : strLen;
      if (strLen === 0 || byteLen > 65536 || storageOff + strOffset + byteLen > storageEnd) continue;
      const slice = buf.subarray(storageOff + strOffset, storageOff + strOffset + byteLen);
      const decoded = isUtf16 ? slice.toString("utf16le") : slice.toString("utf8");
      sampled++;
      if (/^[\x20-\x7e\t\r\n]+$/.test(decoded.slice(0, 64))) validPrintable++;
      tempStrings.set(i, decoded);
    }

    if (sampled === 0 || validPrintable / sampled >= 0.45) {
      for (const [id, s] of tempStrings) {
        allStringsById.set(id, s);
        if (extractedStrings.length < maxStrings && s.length >= 2) {
          extractedStrings.push(s.length > 240 ? `${s.slice(0, 240)}…` : s);
        }
      }
      // Decode SmallFuncHeader function names (word1 bits 15..31 = 17-bit functionName stringID)
      const fnLimit = Math.min(functionCount, maxFuncs * 2);
      for (let f = 0; f < fnLimit && functionNames.length < maxFuncs; f++) {
        const w1 = buf.readUInt32LE(funcTableOff + f * 16 + 4);
        const nameId = (w1 >>> 15) & 0x1ffff;
        const name = allStringsById.get(nameId);
        if (name && name.trim() && !functionNames.includes(name)) {
          functionNames.push(name);
        }
      }
      coverage = "strings_and_functions_extracted";
      break;
    }
  }

  const allText = extractedStrings.join("\n");
  const recoveredUrls = [...new Set([...allText.matchAll(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,180}/g)].map((m) => m[0]))].slice(0, 60);
  const baasSignals: string[] = [];
  if (/supabase\.co|\/rest\/v1\/|createClient/i.test(allText)) baasSignals.push("supabase");
  if (/firebaseio\.com|firestore\.googleapis\.com|firebaseapp\.com/i.test(allText)) baasSignals.push("firebase");
  if (/sentry\.io|ingest\.sentry\.io/i.test(allText)) baasSignals.push("sentry");
  if (/api\.mixpanel\.com|api\.amplitude\.com|posthog\.com/i.test(allText)) baasSignals.push("analytics");

  return {
    artifact_format: "hermes-bytecode",
    version,
    source_hash_sha1: sourceHash,
    declared_file_length: fileLength,
    actual_file_length: buf.length,
    global_code_index: globalCodeIndex,
    function_count: functionCount,
    string_kind_count: stringKindCount,
    identifier_count: identifierCount,
    string_count: stringCount,
    overflow_string_count: overflowStringCount,
    string_storage_size: stringStorageSize,
    cjs_module_count: cjsModuleCount,
    flags,
    extracted_strings: extractedStrings,
    function_names: functionNames,
    recovered_urls: recoveredUrls,
    baas_signals: baasSignals,
    coverage,
  };
}

export function reaplus_js_deobfuscate(inputPath: string, opts: { max_bytes?: number; sourcemap_path?: string } = {}) {
  if (!inputPath || !fs.existsSync(inputPath)) return { ok: false as const, code: "invalid_target", reason: `File not found: ${inputPath}` };
  const cap = Math.min(opts.max_bytes ?? 4 * 1024 * 1024, 16 * 1024 * 1024);
  const rawBuf = basOku(inputPath, cap);

  // Branch A: Electron .asar archive
  if (inputPath.toLowerCase().endsWith(".asar")) {
    const asar = parseElectronAsar(rawBuf);
    if (!asar) return { ok: false as const, code: "parse_error", reason: "Invalid Electron ASAR Pickle header" };
    return {
      ok: true as const,
      tool: "reaplus_js_deobfuscate",
      path: path.resolve(inputPath),
      summary: `Electron ASAR archive parsed: ${asar.total_entries} file entries (${asar.header_bytes} B header).`,
      details: { kind: "electron_asar", ...asar },
    };
  }

  // Branch A2: Hermes Bytecode (React Native compiled HBC .hbc / .bundle / .jsbundle)
  if (isHermesBytecode(rawBuf)) {
    const hbc = parseHermesBytecode(rawBuf);
    if (hbc) {
      return {
        ok: true as const,
        tool: "reaplus_js_deobfuscate",
        path: path.resolve(inputPath),
        summary: `Hermes HBC v${hbc.version}: ${hbc.function_count} funcs, ${hbc.string_count} strings (${hbc.extracted_strings.length} extracted), ${hbc.recovered_urls.length} URL(s).`,
        details: { kind: "hermes_bytecode", ...hbc },
      };
    }
  }

  const text = rawBuf.toString("utf8");

  // Branch B: Standalone SourceMap .map JSON
  if (inputPath.toLowerCase().endsWith(".map")) {
    try {
      const sm = JSON.parse(text) as { version?: number; sources?: string[]; names?: string[]; mappings?: string };
      const decoded = decodeVlqMappings(sm.mappings ?? "", sm.sources ?? [], sm.names ?? [], 100);
      return {
        ok: true as const,
        tool: "reaplus_js_deobfuscate",
        path: path.resolve(inputPath),
        summary: `Decoded VLQ SourceMap v${sm.version ?? "?"}: ${(sm.sources ?? []).length} source(s), ${decoded.length} sample mapping(s).`,
        details: { kind: "sourcemap_vlq", version: sm.version, sources: (sm.sources ?? []).slice(0, 60), names_count: (sm.names ?? []).length, decoded_mappings: decoded },
      };
    } catch (e) {
      return { ok: false as const, code: "parse_error", reason: `Invalid sourcemap JSON: ${e instanceof Error ? e.message : String(e)}` };
    }
  }

  // Branch C: JS Deobfuscation + React Native .jsbundle Metro + Webpack Split-Chunk + Electron IPC + SourceMap
  let transformed = text;
  let hexEscapesDecoded = 0;
  let unicodeEscapesDecoded = 0;
  let concatFolded = 0;
  let propsNormalized = 0;

  // 1. Decode \xNN and \uNNNN inside string literals
  transformed = transformed.replace(/\\x([0-9a-fA-F]{2})/g, (_, h: string) => {
    const code = parseInt(h, 16);
    if (code >= 0x20 && code <= 0x7e && code !== 0x22 && code !== 0x27 && code !== 0x5c) {
      hexEscapesDecoded++;
      return String.fromCharCode(code);
    }
    return `\\x${h}`;
  });
  transformed = transformed.replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => {
    const code = parseInt(h, 16);
    if (code >= 0x20 && code <= 0x7e && code !== 0x22 && code !== 0x27 && code !== 0x5c) {
      unicodeEscapesDecoded++;
      return String.fromCharCode(code);
    }
    return `\\u${h}`;
  });

  // 2. Fold static string concatenations ("a" + "b" -> "ab")
  for (let pass = 0; pass < 4; pass++) {
    const before = transformed;
    transformed = transformed.replace(/"([^"\\\n]{1,80})"\s*\+\s*"([^"\\\n]{1,80})"/g, (_, a: string, b: string) => { concatFolded++; return `"${a}${b}"`; });
    transformed = transformed.replace(/'([^'\\\n]{1,80})'\s*\+\s*'([^'\\\n]{1,80})'/g, (_, a: string, b: string) => { concatFolded++; return `'${a}${b}'`; });
    if (transformed === before) break;
  }

  // 3. Normalize bracket property access (obj["fetch"] -> obj.fetch)
  transformed = transformed.replace(/([A-Za-z_$][A-Za-z0-9_$]*)\s*\[\s*["']([A-Za-z_$][A-Za-z0-9_$]{1,40})["']\s*\]/g, (_, obj: string, prop: string) => {
    propsNormalized++;
    return `${obj}.${prop}`;
  });

  // 4. Obfuscator.io / control-flow flattening / string-array detection
  const obfuscationSignals: string[] = [];
  const hexIdentCount = (text.match(/\b_0x[0-9a-fA-F]{4,8}\b/g) ?? []).length;
  if (hexIdentCount >= 5) obfuscationSignals.push(`obfuscator.io _0x identifiers (${hexIdentCount})`);
  if (/while\s*\(\s*(?:!!\[\]|true|!0)\s*\)\s*\{\s*switch\s*\(/.test(text)) obfuscationSignals.push("control-flow flattening (while/switch dispatcher)");
  if (/debugger\s*;/.test(text)) obfuscationSignals.push("anti-devtools debugger trap");

  // Extract string-array declarations like const _0x1234 = ['a', 'b', ...]
  const stringArrays: Array<{ name: string; count: number; sample: string[] }> = [];
  const arrRe = /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[((?:\s*["'][^"'\n]{1,100}["']\s*,?){4,})\]/g;
  let am: RegExpExecArray | null;
  while ((am = arrRe.exec(transformed)) !== null && stringArrays.length < 10) {
    const vals = [...am[2]!.matchAll(/["']([^"'\n]+)["']/g)].map((x) => x[1]!);
    stringArrays.push({ name: am[1]!, count: vals.length, sample: vals.slice(0, 15) });
  }

  // 4b. React Native Metro .jsbundle module recovery (__d(fn, moduleId, [deps])) & Webpack split-chunk startup entries (#15135, #19383)
  const metroModules: Array<{ id: number | string; deps: number[] }> = [];
  for (const mm of transformed.matchAll(/\b__d\s*\(\s*function\b[\s\S]{0,120}?,\s*(\d+|"[^"]+"|'[^']+')\s*,\s*\[([0-9,\s]*)\]/g)) {
    if (metroModules.length >= 200) break;
    const rawId = mm[1]!.replace(/^["']|["']$/g, "");
    const id = /^\d+$/.test(rawId) ? Number(rawId) : rawId;
    const deps = mm[2]!.split(",").map((s) => s.trim()).filter(Boolean).map(Number).filter(Number.isFinite);
    metroModules.push({ id, deps });
  }
  const isReactNativeBundle = inputPath.toLowerCase().endsWith(".jsbundle") || metroModules.length > 0 || /__BUNDLE_START_TIME__|__metroRequire/.test(text);

  const webpackStartupEntries: Array<{ chunk_ids: string[]; entry_module: string }> = [];
  for (const wm of transformed.matchAll(/__webpack_require__\.O\s*\([^,]*,\s*\[([^\]]*)\]\s*,\s*(?:function\s*\(\)\s*\{[^}]*?|\(\)\s*=>\s*)__webpack_require__\(\s*["']?([^"')]+)["']?\s*\)/g)) {
    if (webpackStartupEntries.length >= 64) break;
    const chunks = wm[1]!.split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
    webpackStartupEntries.push({ chunk_ids: chunks, entry_module: wm[2]!.trim() });
  }
  for (const wm of transformed.matchAll(/webpackChunk[\w$]*\.push\s*\(\s*\[\s*\[([^\]]+)\]\s*,\s*\{[\s\S]{0,400}?\}\s*,\s*function\s*\([^)]*\)\s*\{[^}]{0,240}?__webpack_require__\.(?:s|O)\s*\([^)]*?(\d+|"[^"]+")/g)) {
    if (webpackStartupEntries.length >= 64) break;
    const chunks = wm[1]!.split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
    webpackStartupEntries.push({ chunk_ids: chunks, entry_module: wm[2]!.replace(/^["']|["']$/g, "") });
  }

  // 5. Dynamic sinks & recovered URLs (credentials redacted)
  const dynamicSinks = [...new Set([...transformed.matchAll(/\b(eval|Function|atob|fromCharCode|child_process|execSync|spawn|WebAssembly\.instantiate)\b/g)].map((m) => m[1]!))];
  const urls = [...new Set([...transformed.matchAll(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,160}/g)].map((m) => {
    try {
      const u = new URL(m[0]);
      if (u.username || u.password) { u.username = ""; u.password = ""; return u.toString(); }
      return m[0];
    } catch { return m[0]; }
  }))].slice(0, 50);

  // 6. Electron IPC channel graph (redact renderer URL credentials)
  const ipcHandlers = [...new Set([...transformed.matchAll(/ipcMain\.(?:handle|on|once)\s*\(\s*["']([^"']+)["']/g)].map((m) => m[1]!))];
  const ipcInvokers = [...new Set([...transformed.matchAll(/ipcRenderer\.(?:invoke|send|sendSync|on)\s*\(\s*["']([^"']+)["']/g)].map((m) => m[1]!))];
  const bridgeApis = [...new Set([...transformed.matchAll(/contextBridge\.exposeInMainWorld\s*\(\s*["']([^"']+)["']/g)].map((m) => m[1]!))];

  // 7. Inline or external VLQ sourcemap
  let sourcemapSummary: Record<string, unknown> | null = null;
  const inlineSm = /\/\/# sourceMappingURL=data:application\/json[^,]*;base64,([A-Za-z0-9+/=]+)/.exec(text);
  const smSource = inlineSm
    ? Buffer.from(inlineSm[1]!, "base64").toString("utf8")
    : opts.sourcemap_path && fs.existsSync(opts.sourcemap_path)
      ? fs.readFileSync(opts.sourcemap_path, "utf8")
      : null;
  if (smSource) {
    try {
      const sm = JSON.parse(smSource) as { sources?: string[]; names?: string[]; mappings?: string };
      sourcemapSummary = {
        sources: (sm.sources ?? []).slice(0, 40),
        decoded_mappings: decodeVlqMappings(sm.mappings ?? "", sm.sources ?? [], sm.names ?? [], 30),
      };
    } catch { /* ignore bad sm */ }
  }

  return {
    ok: true as const,
    tool: "reaplus_js_deobfuscate",
    path: path.resolve(inputPath),
    summary: `Deobfuscated JS (${hexEscapesDecoded + unicodeEscapesDecoded} escapes, ${concatFolded} concats, ${propsNormalized} props): ${obfuscationSignals.length} obfuscation signal(s), ${urls.length} URL(s), ${ipcHandlers.length + ipcInvokers.length} Electron IPC channel(s)${isReactNativeBundle ? `, RN bundle (${metroModules.length} Metro modules)` : ""}${webpackStartupEntries.length ? `, ${webpackStartupEntries.length} Webpack startup entry` : ""}.`,
    details: {
      kind: isReactNativeBundle ? "react_native_jsbundle" : "javascript_deobfuscate",
      stats: { hex_escapes_decoded: hexEscapesDecoded, unicode_escapes_decoded: unicodeEscapesDecoded, concats_folded: concatFolded, props_normalized: propsNormalized },
      obfuscation_signals: obfuscationSignals,
      string_arrays: stringArrays,
      dynamic_sinks: dynamicSinks,
      recovered_urls: urls,
      electron_ipc: { ipc_main_handlers: ipcHandlers, ipc_renderer_calls: ipcInvokers, context_bridge_apis: bridgeApis },
      ...(isReactNativeBundle ? { react_native: { is_jsbundle: true, metro_module_count: metroModules.length, metro_modules: metroModules.slice(0, 50) } } : {}),
      ...(webpackStartupEntries.length > 0 ? { webpack_startup_entries: webpackStartupEntries } : {}),
      ...(sourcemapSummary ? { sourcemap: sourcemapSummary } : {}),
      deobfuscated_preview: transformed.slice(0, 3500),
    },
  };
}

// ===========================================================================
// 3. reaplus_android_jni_map (Zero-Java DEX ACC_NATIVE <-> .so ELF JNI Mapper)
// ===========================================================================

function readUleb128(buf: Buffer, pos: number): { val: number; next: number } {
  let result = 0, shift = 0, p = pos;
  for (let i = 0; i < 5 && p < buf.length; i++) {
    const b = buf[p++]!;
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { val: result >>> 0, next: p };
}

function jniMangle(s: string): string {
  return s.replace(/_/g, "_1").replace(/;/g, "_2").replace(/\[/g, "_3").replace(/\//g, "_").replace(/\$/g, "_00024");
}

function parseDexNativeMethods(dex: Buffer, maxClasses = 4000): {
  nativeMethods: Array<{ class_name: string; method_name: string; expected_jni: string }>;
  securityClasses: string[];
} {
  const nativeMethods: Array<{ class_name: string; method_name: string; expected_jni: string }> = [];
  const securityClasses: string[] = [];
  if (dex.length < 0x70 || dex.toString("ascii", 0, 4) !== "dex\n") return { nativeMethods, securityClasses };

  const stringCount = dex.readUInt32LE(56);
  const stringOff = dex.readUInt32LE(60);
  const typeCount = dex.readUInt32LE(64);
  const typeOff = dex.readUInt32LE(68);
  const methodCount = dex.readUInt32LE(88);
  const methodOff = dex.readUInt32LE(92);
  const classCount = Math.min(dex.readUInt32LE(96), maxClasses);
  const classOff = dex.readUInt32LE(100);

  const getStr = (idx: number): string => {
    if (idx >= stringCount || stringOff + (idx + 1) * 4 > dex.length) return "";
    const dataOff = dex.readUInt32LE(stringOff + idx * 4);
    if (dataOff >= dex.length) return "";
    const { next } = readUleb128(dex, dataOff);
    let end = next;
    while (end < dex.length && dex[end] !== 0 && end - next < 256) end++;
    return dex.toString("utf8", next, end);
  };

  const getType = (idx: number): string => {
    if (idx >= typeCount || typeOff + (idx + 1) * 4 > dex.length) return "";
    return getStr(dex.readUInt32LE(typeOff + idx * 4));
  };

  const getMethodName = (idx: number): string => {
    if (idx >= methodCount || methodOff + (idx + 1) * 8 > dex.length) return "";
    return getStr(dex.readUInt32LE(methodOff + idx * 8 + 4));
  };

  const secRe = /(CertificatePinner|TrustManager|SSLSocketFactory|RootBeer|SafetyNet|PlayIntegrity|Frida|Magisk|Xposed)/i;

  for (let i = 0; i < classCount && classOff + (i + 1) * 32 <= dex.length; i++) {
    const co = classOff + i * 32;
    const typeIdx = dex.readUInt32LE(co);
    const classDataOff = dex.readUInt32LE(co + 24);
    const rawCls = getType(typeIdx); // e.g. Lcom/app/NativeBridge;
    if (!rawCls.startsWith("L") || !rawCls.endsWith(";")) continue;
    const clsInternal = rawCls.slice(1, -1);
    const clsDot = clsInternal.replace(/\//g, ".");
    if (secRe.test(clsDot) && securityClasses.length < 40) securityClasses.push(clsDot);
    if (classDataOff === 0 || classDataOff >= dex.length) continue;

    let p = classDataOff;
    const sf = readUleb128(dex, p); p = sf.next;
    const inf = readUleb128(dex, p); p = inf.next;
    const dm = readUleb128(dex, p); p = dm.next;
    const vm = readUleb128(dex, p); p = vm.next;

    // Skip static & instance fields (2 ULEB128 each)
    for (let f = 0; f < sf.val + inf.val && p < dex.length; f++) {
      p = readUleb128(dex, p).next;
      p = readUleb128(dex, p).next;
    }

    // Walk direct + virtual methods (3 ULEB128 each: method_idx_diff, access_flags, code_off)
    for (const mCount of [dm.val, vm.val]) {
      let mid = 0;
      for (let m = 0; m < mCount && p < dex.length; m++) {
        const d = readUleb128(dex, p); p = d.next; mid += d.val;
        const fl = readUleb128(dex, p); p = fl.next;
        const codeOff = readUleb128(dex, p); p = codeOff.next;
        if ((fl.val & 0x0100) !== 0 && nativeMethods.length < 300) {
          const mName = getMethodName(mid);
          if (mName) {
            nativeMethods.push({
              class_name: clsDot,
              method_name: mName,
              expected_jni: `Java_${jniMangle(clsInternal)}_${jniMangle(mName)}`,
            });
          }
        }
      }
    }
  }
  return { nativeMethods, securityClasses };
}

function parseElfJniExports(elf: Buffer): { jniExports: string[]; hasJniOnLoad: boolean; hasJniOnUnload: boolean; arch: string } {
  if (elf.length < 64 || elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) {
    return { jniExports: [], hasJniOnLoad: false, hasJniOnUnload: false, arch: "unknown" };
  }
  const is64 = elf[4] === 2;
  const le = elf[5] === 1;
  const u16 = (o: number) => (le ? elf.readUInt16LE(o) : elf.readUInt16BE(o));
  const u32 = (o: number) => (le ? elf.readUInt32LE(o) : elf.readUInt32BE(o));
  const u64 = (o: number) => Number(le ? elf.readBigUInt64LE(o) : elf.readBigUInt64BE(o));
  const machine = u16(18);
  const archMap: Record<number, string> = { 183: "arm64", 40: "arm32", 62: "x86_64", 3: "x86" };
  const arch = archMap[machine] ?? `e_machine_${machine}`;

  const shOff = is64 ? u64(40) : u32(32);
  const shEntSize = is64 ? u16(58) : u16(46);
  const shNum = is64 ? u16(60) : u16(48);
  const exports: string[] = [];
  let hasOnLoad = false;
  let hasOnUnload = false;

  if (shOff > 0 && shEntSize >= (is64 ? 64 : 40) && shNum > 0 && shNum <= 256) {
    for (let i = 0; i < shNum && shOff + (i + 1) * shEntSize <= elf.length; i++) {
      const s = shOff + i * shEntSize;
      const shType = u32(s + 4);
      if (shType !== 11 && shType !== 2) continue; // SHT_DYNSYM (11) or SHT_SYMTAB (2)
      const symOff = is64 ? u64(s + 24) : u32(s + 16);
      const symSize = is64 ? u64(s + 32) : u32(s + 20);
      const linkIdx = u32(s + (is64 ? 40 : 24));
      const symEntSize = (is64 ? u64(s + 56) : u32(s + 36)) || (is64 ? 24 : 16);
      if (linkIdx >= shNum) continue;
      const ls = shOff + linkIdx * shEntSize;
      const strOff = is64 ? u64(ls + 24) : u32(ls + 16);
      const strSize = is64 ? u64(ls + 32) : u32(ls + 20);
      if (strOff + strSize > elf.length || symOff + symSize > elf.length) continue;

      const count = Math.min(Math.floor(symSize / symEntSize), 20000);
      for (let j = 0; j < count; j++) {
        const so = symOff + j * symEntSize;
        const nameIdx = u32(so);
        const shndx = is64 ? u16(so + 6) : u16(so + 14);
        if (shndx === 0 || nameIdx === 0 || nameIdx >= strSize) continue;
        const name = readCString(elf, strOff + nameIdx, 200);
        if (name === "JNI_OnLoad") hasOnLoad = true;
        else if (name === "JNI_OnUnload") hasOnUnload = true;
        else if (name.startsWith("Java_") && exports.length < 300) exports.push(name);
      }
    }
  }
  return { jniExports: [...new Set(exports)], hasJniOnLoad: hasOnLoad, hasJniOnUnload: hasOnUnload, arch };
}

function extractZipEntries(zipBuf: Buffer, filter: (name: string) => boolean, maxEntries = 32): Array<{ name: string; data: Buffer }> {
  const out: Array<{ name: string; data: Buffer }> = [];
  // Find End of Central Directory (0x06054b50)
  let eocd = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65558); i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return out;
  const cdCount = zipBuf.readUInt16LE(eocd + 10);
  const cdOff = zipBuf.readUInt32LE(eocd + 16);
  let p = cdOff;
  for (let i = 0; i < cdCount && p + 46 <= zipBuf.length && out.length < maxEntries; i++) {
    if (zipBuf.readUInt32LE(p) !== 0x02014b50) break;
    const method = zipBuf.readUInt16LE(p + 10);
    const compSize = zipBuf.readUInt32LE(p + 20);
    const uncompSize = zipBuf.readUInt32LE(p + 24);
    const nameLen = zipBuf.readUInt16LE(p + 28);
    const extraLen = zipBuf.readUInt16LE(p + 30);
    const cmtLen = zipBuf.readUInt16LE(p + 32);
    const lfhOff = zipBuf.readUInt32LE(p + 42);
    const name = zipBuf.toString("utf8", p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + cmtLen;
    if (!filter(name) || uncompSize > 24 * 1024 * 1024) continue;
    if (lfhOff + 30 > zipBuf.length || zipBuf.readUInt32LE(lfhOff) !== 0x04034b50) continue;
    const lNameLen = zipBuf.readUInt16LE(lfhOff + 26);
    const lExtraLen = zipBuf.readUInt16LE(lfhOff + 28);
    const dataStart = lfhOff + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > zipBuf.length) continue;
    const raw = zipBuf.subarray(dataStart, dataStart + compSize);
    try {
      const data = method === 0 ? raw : method === 8 ? zlib.inflateRawSync(raw) : null;
      if (data) out.push({ name, data });
    } catch { /* skip corrupt entry */ }
  }
  return out;
}

export function reaplus_android_jni_map(inputPath: string, opts: { max_dex_classes?: number } = {}) {
  if (!inputPath || !fs.existsSync(inputPath)) return { ok: false as const, code: "invalid_target", reason: `File not found: ${inputPath}` };
  const buf = fs.readFileSync(inputPath);
  const allNative: Array<{ dex: string; class_name: string; method_name: string; expected_jni: string }> = [];
  const securityClasses = new Set<string>();
  const libs: Array<{ lib: string; arch: string; has_jni_onload: boolean; has_jni_onunload: boolean; jni_export_count: number; jni_exports: string[] }> = [];

  if (buf.length >= 4 && buf.toString("ascii", 0, 4) === "dex\n") {
    const r = parseDexNativeMethods(buf, opts.max_dex_classes);
    for (const m of r.nativeMethods) allNative.push({ dex: path.basename(inputPath), ...m });
    for (const s of r.securityClasses) securityClasses.add(s);
  } else if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    const e = parseElfJniExports(buf);
    libs.push({ lib: path.basename(inputPath), arch: e.arch, has_jni_onload: e.hasJniOnLoad, has_jni_onunload: e.hasJniOnUnload, jni_export_count: e.jniExports.length, jni_exports: e.jniExports });
  } else if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) {
    const dexEntries = extractZipEntries(buf, (n) => /^classes\d*\.dex$/i.test(n), 16);
    for (const d of dexEntries) {
      const r = parseDexNativeMethods(d.data, opts.max_dex_classes);
      for (const m of r.nativeMethods) allNative.push({ dex: d.name, ...m });
      for (const s of r.securityClasses) securityClasses.add(s);
    }
    const soEntries = extractZipEntries(buf, (n) => /^lib\/[^/]+\/[^/]+\.so$/i.test(n), 32);
    for (const s of soEntries) {
      const e = parseElfJniExports(s.data);
      libs.push({ lib: s.name, arch: e.arch, has_jni_onload: e.hasJniOnLoad, has_jni_onunload: e.hasJniOnUnload, jni_export_count: e.jniExports.length, jni_exports: e.jniExports });
    }
  } else {
    return { ok: false as const, code: "unsupported", reason: "Expected an Android APK (ZIP), standalone DEX, or native .so ELF" };
  }

  // Cross-link DEX native declarations <-> .so Java_* exports
  const exportToLibs = new Map<string, string[]>();
  for (const l of libs) {
    for (const sym of l.jni_exports) {
      const arr = exportToLibs.get(sym) ?? [];
      arr.push(l.lib);
      exportToLibs.set(sym, arr);
    }
  }

  const matched: Array<{ class_name: string; method_name: string; jni_symbol: string; libs: string[] }> = [];
  const unresolved: Array<{ class_name: string; method_name: string; expected_jni: string }> = [];
  const matchedSyms = new Set<string>();

  for (const nm of allNative) {
    // Match exact or overloaded Java_pkg_cls_method__...
    let foundKey: string | undefined = exportToLibs.has(nm.expected_jni) ? nm.expected_jni : undefined;
    if (!foundKey) {
      for (const k of exportToLibs.keys()) {
        if (k.startsWith(`${nm.expected_jni}__`)) { foundKey = k; break; }
      }
    }
    if (foundKey) {
      matchedSyms.add(foundKey);
      matched.push({ class_name: nm.class_name, method_name: nm.method_name, jni_symbol: foundKey, libs: exportToLibs.get(foundKey)! });
    } else {
      unresolved.push({ class_name: nm.class_name, method_name: nm.method_name, expected_jni: nm.expected_jni });
    }
  }

  const orphanExports = [...exportToLibs.entries()]
    .filter(([k]) => !matchedSyms.has(k))
    .map(([symbol, foundIn]) => ({ symbol, libs: foundIn }));
  const dynamicRegisterLibs = libs.filter((l) => l.has_jni_onload).map((l) => l.lib);

  return {
    ok: true as const,
    tool: "reaplus_android_jni_map",
    path: path.resolve(inputPath),
    summary: `JNI map: ${allNative.length} DEX native method(s), ${libs.length} .so lib(s), ${matched.length} matched static bridge(s), ${dynamicRegisterLibs.length} JNI_OnLoad dynamic lib(s), ${orphanExports.length} orphan export(s).`,
    details: {
      dex_native_count: allNative.length,
      so_lib_count: libs.length,
      matched_bridges: matched.slice(0, 100),
      dynamic_register_natives_libs: dynamicRegisterLibs,
      unresolved_dex_natives: unresolved.slice(0, 80),
      orphan_so_exports: orphanExports.slice(0, 80),
      native_libs: libs.map((l) => ({ lib: l.lib, arch: l.arch, has_jni_onload: l.has_jni_onload, jni_export_count: l.jni_export_count })),
      security_posture_classes: [...securityClasses],
    },
  };
}

// ===========================================================================
// 4. reaplus_pcap_streams_ja3 (PCAP/PCAPNG + TCP Reassembly + TLS JA3 + DNS DGA)
// ===========================================================================

const GREASE_VALUES = new Set([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
  0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
]);

export function parseTlsClientHelloJa3(payload: Buffer): {
  tls_version: number;
  sni: string | null;
  alpn: string[];
  ja3_string: string;
  ja3_hash: string;
  cipher_count: number;
} | null {
  // TLS record: 0x16 (Handshake), 0x03 0x00..0x04, len(2), HandshakeType 0x01 (ClientHello)
  if (payload.length < 44 || payload[0] !== 0x16 || payload[1] !== 0x03 || payload[5] !== 0x01) return null;
  const chVersion = payload.readUInt16BE(9);
  let p = 9 + 2 + 32; // version + random
  if (p >= payload.length) return null;
  const sidLen = payload[p++]!;
  p += sidLen;
  if (p + 2 > payload.length) return null;
  const csLen = payload.readUInt16BE(p);
  p += 2;
  if (p + csLen > payload.length) return null;
  const ciphers: number[] = [];
  for (let i = 0; i + 1 < csLen; i += 2) {
    const cs = payload.readUInt16BE(p + i);
    if (!GREASE_VALUES.has(cs)) ciphers.push(cs);
  }
  p += csLen;
  if (p >= payload.length) return null;
  const compLen = payload[p++]!;
  p += compLen;
  if (p + 2 > payload.length) {
    const ja3String = `${chVersion},${ciphers.join("-")},,,`;
    return { tls_version: chVersion, sni: null, alpn: [], ja3_string: ja3String, ja3_hash: crypto.createHash("md5").update(ja3String).digest("hex"), cipher_count: ciphers.length };
  }
  const extTotalLen = payload.readUInt16BE(p);
  p += 2;
  const extEnd = Math.min(payload.length, p + extTotalLen);
  const exts: number[] = [];
  const curves: number[] = [];
  const ecFormats: number[] = [];
  let sni: string | null = null;
  const alpn: string[] = [];

  while (p + 4 <= extEnd) {
    const extType = payload.readUInt16BE(p);
    const extLen = payload.readUInt16BE(p + 2);
    p += 4;
    if (p + extLen > extEnd) break;
    if (!GREASE_VALUES.has(extType)) exts.push(extType);
    const eb = payload.subarray(p, p + extLen);

    if (extType === 0 && eb.length >= 5) {
      // SNI extension
      const nameType = eb[2];
      const nameLen = eb.readUInt16BE(3);
      if (nameType === 0 && 5 + nameLen <= eb.length) sni = eb.toString("ascii", 5, 5 + nameLen);
    } else if (extType === 10 && eb.length >= 2) {
      // supported_groups (elliptic curves)
      const gl = eb.readUInt16BE(0);
      for (let i = 2; i + 1 < Math.min(eb.length, 2 + gl); i += 2) {
        const g = eb.readUInt16BE(i);
        if (!GREASE_VALUES.has(g)) curves.push(g);
      }
    } else if (extType === 11 && eb.length >= 1) {
      // ec_point_formats
      const fl = eb[0]!;
      for (let i = 1; i < Math.min(eb.length, 1 + fl); i++) ecFormats.push(eb[i]!);
    } else if (extType === 16 && eb.length >= 2) {
      // ALPN
      let ap = 2;
      while (ap < eb.length) {
        const l = eb[ap++]!;
        if (ap + l > eb.length) break;
        alpn.push(eb.toString("ascii", ap, ap + l));
        ap += l;
      }
    }
    p += extLen;
  }

  const ja3String = `${chVersion},${ciphers.join("-")},${exts.join("-")},${curves.join("-")},${ecFormats.join("-")}`;
  const ja3Hash = crypto.createHash("md5").update(ja3String).digest("hex");
  return { tls_version: chVersion, sni, alpn, ja3_string: ja3String, ja3_hash: ja3Hash, cipher_count: ciphers.length };
}

function shannonEntropyStr(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let ent = 0;
  for (const c of freq.values()) { const p = c / s.length; ent -= p * Math.log2(p); }
  return Number(ent.toFixed(2));
}

function parseDnsQueryName(udpPayload: Buffer): string | null {
  if (udpPayload.length < 13) return null;
  const qdCount = udpPayload.readUInt16BE(4);
  if (qdCount === 0 || qdCount > 16) return null;
  let p = 12;
  const labels: string[] = [];
  while (p < udpPayload.length && labels.length < 20) {
    const l = udpPayload[p++]!;
    if (l === 0) break;
    if (l > 63 || p + l > udpPayload.length) return null;
    labels.push(udpPayload.toString("ascii", p, p + l));
    p += l;
  }
  return labels.length >= 2 ? labels.join(".") : null;
}

function extractPacketsFromPcapOrPcapng(buf: Buffer, maxPackets: number): { format: "pcap" | "pcapng"; linkType: number; packets: Buffer[] } | null {
  if (buf.length < 24) return null;
  const magic = buf.readUInt32LE(0);

  // Classic PCAP (LE or BE, micro or nano)
  if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 || magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
    const le = magic === 0xa1b2c3d4 || magic === 0xa1b23c4d;
    const u32 = (o: number) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
    const linkType = u32(20);
    const packets: Buffer[] = [];
    let p = 24;
    while (p + 16 <= buf.length && packets.length < maxPackets) {
      const inclLen = u32(p + 8);
      p += 16;
      if (inclLen > 65535 || p + inclLen > buf.length) break;
      packets.push(buf.subarray(p, p + inclLen));
      p += inclLen;
    }
    return { format: "pcap", linkType, packets };
  }

  // PCAPNG Section Header Block (0x0A0D0D0A)
  if (magic === 0x0a0d0d0a) {
    let linkType = 1;
    const packets: Buffer[] = [];
    let p = 0;
    while (p + 12 <= buf.length && packets.length < maxPackets) {
      const blockType = buf.readUInt32LE(p);
      const blockLen = buf.readUInt32LE(p + 4);
      if (blockLen < 12 || p + blockLen > buf.length) break;
      if (blockType === 0x00000001 && blockLen >= 20) {
        linkType = buf.readUInt16LE(p + 8);
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        // Enhanced Packet Block
        const capLen = buf.readUInt32LE(p + 20);
        if (28 + capLen <= blockLen) packets.push(buf.subarray(p + 28, p + 28 + capLen));
      }
      p += blockLen;
    }
    return { format: "pcapng", linkType, packets };
  }
  return null;
}

export function reaplus_pcap_streams_ja3(inputPath: string, opts: { max_packets?: number; max_streams?: number } = {}) {
  if (!inputPath || !fs.existsSync(inputPath)) return { ok: false as const, code: "invalid_target", reason: `File not found: ${inputPath}` };
  const buf = basOku(inputPath, 32 * 1024 * 1024);
  const parsed = extractPacketsFromPcapOrPcapng(buf, Math.min(opts.max_packets ?? 5000, 20000));
  if (!parsed) return { ok: false as const, code: "unsupported", reason: "Not a valid PCAP or PCAPNG capture file" };

  interface TcpSeg { seq: number; data: Buffer; }
  const streams = new Map<string, { src: string; dst: string; segs: TcpSeg[] }>();
  const tlsFingerprints: Array<{ flow: string; sni: string | null; alpn: string[]; tls_version: string; ja3_hash: string; ja3_string: string }> = [];
  const dnsQueries = new Map<string, { domain: string; count: number; entropy: number; suspicious_dga_or_tunnel: boolean }>();

  for (const pkt of parsed.packets) {
    let ipOff = 0;
    let ethType = 0x0800;
    if (parsed.linkType === 1) {
      if (pkt.length < 14) continue;
      ethType = pkt.readUInt16BE(12);
      ipOff = 14;
      if (ethType === 0x8100 && pkt.length >= 18) { ethType = pkt.readUInt16BE(16); ipOff = 18; }
    } else if (parsed.linkType === 113) {
      if (pkt.length < 16) continue;
      ethType = pkt.readUInt16BE(14);
      ipOff = 16;
    } else if (parsed.linkType === 101) {
      ipOff = 0;
      ethType = (pkt[0]! >> 4) === 6 ? 0x86dd : 0x0800;
    }

    if (ethType !== 0x0800 || ipOff + 20 > pkt.length) continue;
    const ihl = (pkt[ipOff]! & 0x0f) * 4;
    if (ihl < 20 || ipOff + ihl > pkt.length) continue;
    const proto = pkt[ipOff + 9]!;
    const srcIp = `${pkt[ipOff + 12]}.${pkt[ipOff + 13]}.${pkt[ipOff + 14]}.${pkt[ipOff + 15]}`;
    const dstIp = `${pkt[ipOff + 16]}.${pkt[ipOff + 17]}.${pkt[ipOff + 18]}.${pkt[ipOff + 19]}`;
    const l4Off = ipOff + ihl;

    if (proto === 6 && l4Off + 20 <= pkt.length) {
      // TCP
      const sPort = pkt.readUInt16BE(l4Off);
      const dPort = pkt.readUInt16BE(l4Off + 2);
      const seq = pkt.readUInt32BE(l4Off + 4);
      const dataOff = ((pkt[l4Off + 12]! >> 4) & 0x0f) * 4;
      if (dataOff < 20 || l4Off + dataOff >= pkt.length) continue;
      const payload = pkt.subarray(l4Off + dataOff);
      if (payload.length === 0) continue;

      const flowKey = `${srcIp}:${sPort}->${dstIp}:${dPort}`;
      let st = streams.get(flowKey);
      if (!st) { st = { src: `${srcIp}:${sPort}`, dst: `${dstIp}:${dPort}`, segs: [] }; streams.set(flowKey, st); }
      if (st.segs.length < 128) st.segs.push({ seq, data: payload });

      const ja3 = parseTlsClientHelloJa3(payload);
      if (ja3 && tlsFingerprints.length < 60) {
        tlsFingerprints.push({
          flow: flowKey,
          sni: ja3.sni,
          alpn: ja3.alpn,
          tls_version: `0x${ja3.tls_version.toString(16)}`,
          ja3_hash: ja3.ja3_hash,
          ja3_string: ja3.ja3_string,
        });
      }
    } else if (proto === 17 && l4Off + 8 <= pkt.length) {
      // UDP
      const sPort = pkt.readUInt16BE(l4Off);
      const dPort = pkt.readUInt16BE(l4Off + 2);
      if (dPort === 53 || sPort === 53) {
        const domain = parseDnsQueryName(pkt.subarray(l4Off + 8));
        if (domain) {
          const prev = dnsQueries.get(domain);
          if (prev) prev.count++;
          else {
            const leftLabel = domain.split(".")[0] ?? domain;
            const ent = shannonEntropyStr(leftLabel);
            dnsQueries.set(domain, {
              domain,
              count: 1,
              entropy: ent,
              suspicious_dga_or_tunnel: leftLabel.length >= 24 || (leftLabel.length >= 14 && ent >= 3.8),
            });
          }
        }
      }
    }
  }

  // Reassemble top TCP streams
  const maxStreams = Math.min(opts.max_streams ?? 25, 100);
  const reassembled: Array<{
    flow: string;
    bytes: number;
    protocol_hint: string;
    http_request?: string;
    http_host?: string;
    protobuf_fields?: number;
    preview: string;
  }> = [];

  for (const [flow, st] of [...streams.entries()].slice(0, maxStreams)) {
    st.segs.sort((a, b) => a.seq - b.seq);
    const merged = Buffer.concat(st.segs.map((s) => s.data)).subarray(0, 64 * 1024);
    const ascii = merged.toString("latin1");
    let protoHint = "tcp_raw";
    let httpReq: string | undefined;
    let httpHost: string | undefined;
    let protoFields: number | undefined;

    const httpM = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP\/1\.[01]/m.exec(ascii);
    if (httpM) {
      protoHint = ascii.includes("Upgrade: websocket") ? "websocket" : "http";
      httpReq = `${httpM[1]} ${httpM[2]}`;
      httpHost = /^Host:\s*([^\r\n]+)/im.exec(ascii)?.[1]?.trim();
    } else if (/^HTTP\/1\.[01]\s+\d{3}/.test(ascii)) {
      protoHint = "http_response";
    } else if (merged[0] === 0x16 && merged[1] === 0x03) {
      protoHint = "tls";
    } else {
      const pb = decodeProtobufBuffer(merged.subarray(0, Math.min(merged.length, 4096)), 0, 3);
      if (pb.ok && pb.fields.length >= 2) {
        protoHint = "protobuf_wire";
        protoFields = pb.fields.length;
      }
    }

    reassembled.push({
      flow,
      bytes: merged.length,
      protocol_hint: protoHint,
      ...(httpReq ? { http_request: httpReq } : {}),
      ...(httpHost ? { http_host: httpHost } : {}),
      ...(protoFields !== undefined ? { protobuf_fields: protoFields } : {}),
      preview: ascii.replace(/[^\x20-\x7e\r\n]/g, ".").slice(0, 220),
    });
  }

  const dnsList = [...dnsQueries.values()].slice(0, 80);
  const suspiciousDns = dnsList.filter((d) => d.suspicious_dga_or_tunnel);

  return {
    ok: true as const,
    tool: "reaplus_pcap_streams_ja3",
    path: path.resolve(inputPath),
    summary: `Parsed ${parsed.format.toUpperCase()} (${parsed.packets.length} packets): ${reassembled.length} TCP stream(s), ${tlsFingerprints.length} TLS JA3 fingerprint(s), ${dnsList.length} DNS query(s) (${suspiciousDns.length} DGA/tunnel suspect).`,
    details: {
      capture_format: parsed.format,
      packet_count: parsed.packets.length,
      tcp_stream_count: streams.size,
      tcp_streams: reassembled,
      tls_ja3: tlsFingerprints,
      dns_queries: dnsList,
      suspicious_dns: suspiciousDns,
    },
  };
}

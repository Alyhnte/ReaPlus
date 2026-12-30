// apex-re/PatchDiff.ts — Zero-Ghidra Opcode-Normalized Binary Patch & N-Day Differ.
// Masks relocation-sensitive call/jump/RIP-relative offsets so moved identical functions
// match 100%, pairs genuinely modified functions by normalized 4-gram Jaccard similarity,
// detects newly added bounds-check branches, security string diffs, import/symbol diffs,
// and mitigation regressions in milliseconds.
import { basOku } from "../basOku.js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { reaplus_binary_hardening, reaplus_elf_deep } from "../binary-intel/BinaryIntel.js";
import { peBaslikOku, peRvaCev, reaplus_pe_imports } from "../winpe/PeReader.js";
import { peAc, pePdata } from "../winpe/PeTablolar.js";
import { elfBolumleri, elfFonksiyonlari } from "../binary-intel/ElfTablolar.js";

export const PATCH_DIFF_TOOLS = ["reaplus_patch_diff"] as const;

const MAX_DIFF_BYTES = 24 * 1024 * 1024;
const SECURITY_STRING_RE = /\b(overflow|underflow|out[-_ ]?of[-_ ]?bounds|oob|invalid\s+(?:len|length|size|index|offset|header|packet|token|sig)|bounds|truncat|sanitiz|cve-\d{4}-\d+|null\s+ptr|null\s+pointer|use[- ]after[- ]free|double[- ]free|too\s+large|too\s+long|exceeds?\s+max|unauthorized|forbidden|signature\s+verif|integer\s+overflow)\b/i;
const SAFE_API_RE = /(_s$|_chk$|^safe_|^checked_|securezero|strlcpy|strlcat|snprintf|vsnprintf|bounds|verify|stack_chk)/i;
const RISKY_API_RE = /^(strcpy|strcat|sprintf|vsprintf|gets|scanf|memcpy|memmove|system|popen|winexec|shellexecute)/i;

interface ExtractedFunc {
  id: string;
  offset: number;
  size: number;
  rawSha256: string;
  normSha256: string;
  branchCount: number;
  callCount: number;
  grams: Set<number>;
}

/**
 * Normalize x86/x64 & ARM64 machine code by zeroing relocation-sensitive relative offsets
 * (x86 CALL/JMP/Jcc rel32, RIP-relative disp32; ARM64 B/BL 26-bit imm) so identical
 * functions relocated to new addresses hash identically.
 */
export function normalizeMachineCode(code: Buffer, arch: "x86" | "arm64"): { normalized: Buffer; branches: number; calls: number } {
  const out = Buffer.from(code);
  let branches = 0;
  let calls = 0;

  if (arch === "arm64") {
    for (let i = 0; i + 4 <= out.length; i += 4) {
      const insn = out.readUInt32LE(i);
      const top6 = (insn >>> 26) & 0x3f;
      if (top6 === 0x25) { // BL imm26
        calls++;
        out.writeUInt32LE(insn & 0xfc000000, i);
      } else if (top6 === 0x05) { // B imm26
        branches++;
        out.writeUInt32LE(insn & 0xfc000000, i);
      } else if ((insn & 0xff000010) === 0x54000000 || (insn & 0x7e000000) === 0x34000000) { // B.cond / CBZ / CBNZ
        branches++;
        out.writeUInt32LE(insn & 0xff00001f, i);
      }
    }
    return { normalized: out, branches, calls };
  }

  // x86 / x86-64 normalization pass
  for (let i = 0; i < out.length; i++) {
    const b = out[i]!;
    if ((b === 0xe8 || b === 0xe9) && i + 5 <= out.length) {
      if (b === 0xe8) calls++;
      else branches++;
      out[i + 1] = 0; out[i + 2] = 0; out[i + 3] = 0; out[i + 4] = 0;
      i += 4;
      continue;
    }
    if (b === 0x0f && i + 6 <= out.length) {
      const b2 = out[i + 1]!;
      if (b2 >= 0x80 && b2 <= 0x8f) { // Jcc rel32
        branches++;
        out[i + 2] = 0; out[i + 3] = 0; out[i + 4] = 0; out[i + 5] = 0;
        i += 5;
        continue;
      }
    }
    if (b >= 0x70 && b <= 0x7f && i + 2 <= out.length) { // Jcc rel8
      branches++;
      out[i + 1] = 0;
      i += 1;
      continue;
    }
    // RIP-relative ModRM (mod=00, rm=101 -> (modrm & 0xc7) === 0x05) after REX + common opcodes (MOV/LEA/CMP/CALL/JMP)
    if ((b === 0x48 || b === 0x4c || b === 0x44) && i + 7 <= out.length) {
      const op = out[i + 1]!;
      const modrm = out[i + 2]!;
      if ((op === 0x8b || op === 0x89 || op === 0x8d || op === 0x3b || op === 0x39) && (modrm & 0xc7) === 0x05) {
        out[i + 3] = 0; out[i + 4] = 0; out[i + 5] = 0; out[i + 6] = 0;
        i += 6;
      }
    }
  }
  return { normalized: out, branches, calls };
}

function make4Grams(buf: Buffer): Set<number> {
  const s = new Set<number>();
  const lim = Math.min(buf.length - 3, 2048);
  for (let i = 0; i < lim; i++) {
    s.add(buf.readUInt32LE(i));
  }
  return s;
}

function jaccard(a: Set<number>, b: Set<number>): number {
  if (a.size === 0 && b.size === 0) return 1;
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  const [small, big] = a.size <= b.size ? [a, b] : [b, a];
  for (const x of small) if (big.has(x)) inter++;
  return inter / (a.size + b.size - inter);
}

function locateCodeRegion(buf: Buffer): { code: Buffer; baseOffset: number; arch: "x86" | "arm64"; format: string } {
  // PE: locate .text or executable section directly from PE section headers
  if (buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const peOff = buf.readUInt32LE(0x3c);
    const machine = peOff + 6 <= buf.length ? buf.readUInt16LE(peOff + 4) : 0x8664;
    const arch: "x86" | "arm64" = machine === 0xaa64 ? "arm64" : "x86";
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const hdr = peBaslikOku(buf, dv);
    if (hdr) {
      let best: { off: number; sz: number } | null = null;
      for (let i = 0; i < hdr.nsec; i++) {
        const so = hdr.secOff + i * 40;
        if (so + 40 > buf.length) break;
        const name = buf.subarray(so, so + 8).toString("latin1").replace(/\0+$/, "").toLowerCase();
        const rawSz = dv.getUint32(so + 16, true);
        const rawOff = dv.getUint32(so + 20, true);
        const chars = dv.getUint32(so + 36, true);
        if (rawSz > 0 && rawOff + rawSz <= buf.length) {
          if (name === ".text") { best = { off: rawOff, sz: rawSz }; break; }
          if (!best && (chars & 0x20000000) !== 0) best = { off: rawOff, sz: rawSz };
        }
      }
      if (best) {
        return { code: buf.subarray(best.off, best.off + Math.min(best.sz, 4 * 1024 * 1024)), baseOffset: best.off, arch, format: "PE" };
      }
    }
    return { code: buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)), baseOffset: 0, arch, format: "PE" };
  }

  // ELF: detect arch + executable PT_LOAD
  if (buf.length >= 64 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    const is64 = buf[4] === 2;
    const le = buf[5] === 1;
    const machine = le ? buf.readUInt16LE(18) : buf.readUInt16BE(18);
    const arch: "x86" | "arm64" = machine === 183 ? "arm64" : "x86";
    const format = is64 ? "ELF64" : "ELF32";
    const metin = elfBolumleri(buf).find((s) => s.ad === ".text" && s.ofset + s.boyut <= buf.length && s.boyut > 0);
    if (metin) return { code: buf.subarray(metin.ofset, metin.ofset + Math.min(metin.boyut, 4 * 1024 * 1024)), baseOffset: metin.ofset, arch, format };
    return { code: buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)), baseOffset: 0, arch, format };
  }

  return { code: buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)), baseOffset: 0, arch: "x86", format: "RAW" };
}

interface Aralik { ofset: number; son: number }

/** Kesin fonksiyon sınırları: PE .pdata, ELF .symtab/.dynsym STT_FUNC (dosya ofseti). */
function bilinenSinirlar(buf: Buffer, format: string): Aralik[] {
  if (format === "PE") {
    const g = peAc(buf);
    if (!g) return [];
    const out: Aralik[] = [];
    for (const f of pePdata(g)) {
      const o = peRvaCev(g.b, g.dv, g.h, f.basla);
      if (o >= 0) out.push({ ofset: o, son: o + (f.bitis - f.basla) });
    }
    return out;
  }
  if (format.startsWith("ELF")) return elfFonksiyonlari(buf).map((f) => ({ ofset: f.ofset, son: f.ofset + f.boyut }));
  return [];
}

function discoverFunctions(code: Buffer, baseOffset: number, arch: "x86" | "arm64", sinirlar: Aralik[] = [], maxFuncs = 4096): ExtractedFunc[] {
  const starts: number[] = [];
  const bitisler = new Map<number, number>();
  for (const a of sinirlar) {
    const i = a.ofset - baseOffset;
    if (i >= 0 && i < code.length && starts.length < maxFuncs && !bitisler.has(i)) {
      starts.push(i);
      bitisler.set(i, Math.min(a.son - baseOffset, code.length));
    }
  }
  starts.sort((a, b) => a - b);
  if (starts.length > 0) {
    // Sınır listesi yeterli; sezgiye gerek yok.
  } else if (arch === "arm64") {
    for (let i = 0; i + 4 <= code.length && starts.length < maxFuncs; i += 4) {
      const w = code.readUInt32LE(i);
      const isPaciasp = w === 0xd503233f;
      const isStpFpLr = (w & 0xffc07fff) === 0xa9807bfd || (w & 0xffc07fff) === 0xa9007bfd;
      if (isPaciasp || isStpFpLr) {
        if (starts.length === 0 || i - starts[starts.length - 1]! >= 16) starts.push(i);
      }
    }
  } else {
    for (let i = 0; i + 4 <= code.length && starts.length < maxFuncs; i++) {
      const b0 = code[i]!, b1 = code[i + 1]!, b2 = code[i + 2]!, b3 = code[i + 3]!;
      const isEndbr64 = b0 === 0xf3 && b1 === 0x0f && b2 === 0x1e && b3 === 0xfa;
      const isPushRbpMov = b0 === 0x55 && b1 === 0x48 && b2 === 0x89 && b3 === 0xe5;
      const isPushEbpMov = b0 === 0x55 && b1 === 0x89 && b2 === 0xe5;
      const isSubRsp = b0 === 0x48 && b1 === 0x83 && b2 === 0xec && b3 >= 0x18 && b3 <= 0x78 && (i === 0 || code[i - 1] === 0xcc || code[i - 1] === 0xc3 || code[i - 1] === 0x90);
      if (isEndbr64 || isPushRbpMov || isPushEbpMov || isSubRsp) {
        if (starts.length === 0 || i - starts[starts.length - 1]! >= 12) {
          starts.push(i);
          i += 3;
        }
      }
    }
  }

  const funcs: ExtractedFunc[] = [];
  for (let idx = 0; idx < starts.length; idx++) {
    const start = starts[idx]!;
    const rawEnd = bitisler.get(start) ?? (idx + 1 < starts.length ? starts[idx + 1]! : code.length);
    // Trim trailing 0xCC / 0x90 alignment padding
    let end = Math.min(rawEnd, start + 16384);
    while (end > start + 8 && (code[end - 1] === 0xcc || code[end - 1] === 0x90 || code[end - 1] === 0x00)) {
      end--;
    }
    const slice = code.subarray(start, end);
    if (slice.length < 8) continue;
    const norm = normalizeMachineCode(slice, arch);
    funcs.push({
      id: `sub_${(baseOffset + start).toString(16)}`,
      offset: baseOffset + start,
      size: slice.length,
      rawSha256: crypto.createHash("sha256").update(slice).digest("hex"),
      normSha256: crypto.createHash("sha256").update(norm.normalized).digest("hex"),
      branchCount: norm.branches,
      callCount: norm.calls,
      grams: make4Grams(norm.normalized),
    });
  }
  return funcs;
}

function extractAsciiStrings(buf: Buffer, maxCount = 3000): Set<string> {
  const out = new Set<string>();
  let cur = "";
  const lim = Math.min(buf.length, 8 * 1024 * 1024);
  for (let i = 0; i < lim && out.size < maxCount; i++) {
    const c = buf[i]!;
    if (c >= 0x20 && c <= 0x7e) {
      cur += String.fromCharCode(c);
    } else {
      if (cur.length >= 6 && cur.length <= 200) out.add(cur);
      cur = "";
    }
  }
  if (cur.length >= 6 && cur.length <= 200) out.add(cur);
  return out;
}

function collectSymbolSet(targetPath: string, format: string): Set<string> {
  const syms = new Set<string>();
  if (format === "PE") {
    const imp = reaplus_pe_imports(targetPath, { limit: 50_000 });
    if (imp.ok && Array.isArray(imp.fonksiyonlar)) {
      for (const fn of imp.fonksiyonlar) syms.add(fn);
    }
  } else if (format.startsWith("ELF")) {
    const ed = reaplus_elf_deep(targetPath);
    if (ed.ok && ed.details.dynamic_symbols) {
      for (const s of ed.details.dynamic_symbols.symbols) syms.add(s.name);
    }
  }
  return syms;
}

export function reaplus_patch_diff(oldPath: string, newPath: string, opts: { max_candidates?: number } = {}) {
  if (!oldPath || !fs.existsSync(oldPath)) return { ok: false as const, code: "capability_unsupported" as const, reason: `old_path not found: ${oldPath}` };
  if (!newPath || !fs.existsSync(newPath)) return { ok: false as const, code: "capability_unsupported" as const, reason: `new_path not found: ${newPath}` };

  const bufA = basOku(oldPath, MAX_DIFF_BYTES);
  const bufB = basOku(newPath, MAX_DIFF_BYTES);

  const regA = locateCodeRegion(bufA);
  const regB = locateCodeRegion(bufB);

  // 1. Hardening / mitigation regression delta
  const hardA = reaplus_binary_hardening(oldPath);
  const hardB = reaplus_binary_hardening(newPath);
  let hardeningDelta: Record<string, unknown> | null = null;
  if (hardA.ok && hardB.ok) {
    const mA = (hardA.details.mitigations ?? {}) as Record<string, unknown>;
    const mB = (hardB.details.mitigations ?? {}) as Record<string, unknown>;
    const regressions: string[] = [];
    const improvements: string[] = [];
    for (const k of new Set([...Object.keys(mA), ...Object.keys(mB)])) {
      if (mA[k] === true && mB[k] === false) regressions.push(k);
      else if (mA[k] === false && mB[k] === true) improvements.push(k);
    }
    hardeningDelta = {
      old_score: hardA.details.score,
      new_score: hardB.details.score,
      score_delta: Number(hardB.details.score) - Number(hardA.details.score),
      regressions,
      improvements,
    };
  }

  // 2. Import / dynamic symbol delta
  const symsA = collectSymbolSet(oldPath, regA.format);
  const symsB = collectSymbolSet(newPath, regB.format);
  const addedSymbols = [...symsB].filter((s) => !symsA.has(s)).sort();
  const removedSymbols = [...symsA].filter((s) => !symsB.has(s)).sort();
  const securityApiSignals: string[] = [];
  for (const s of addedSymbols) {
    const base = s.includes("!") ? s.split("!")[1]! : s;
    if (SAFE_API_RE.test(base)) securityApiSignals.push(`added_safe_api:${s}`);
  }
  for (const s of removedSymbols) {
    const base = s.includes("!") ? s.split("!")[1]! : s;
    if (RISKY_API_RE.test(base)) securityApiSignals.push(`removed_risky_api:${s}`);
  }

  // 3. String delta + security/patch clue ranking
  const strsA = extractAsciiStrings(bufA);
  const strsB = extractAsciiStrings(bufB);
  const addedStrings = [...strsB].filter((s) => !strsA.has(s));
  const removedStrings = [...strsA].filter((s) => !strsB.has(s));
  const securityStringsAdded = addedStrings.filter((s) => SECURITY_STRING_RE.test(s)).slice(0, 40);

  // 4. Opcode-normalized function matching (relocation-invariant!)
  const funcsA = discoverFunctions(regA.code, regA.baseOffset, regA.arch, bilinenSinirlar(bufA, regA.format));
  const funcsB = discoverFunctions(regB.code, regB.baseOffset, regB.arch, bilinenSinirlar(bufB, regB.format));

  const byNormB = new Map<string, ExtractedFunc[]>();
  for (const fb of funcsB) (byNormB.get(fb.normSha256) ?? byNormB.set(fb.normSha256, []).get(fb.normSha256)!).push(fb);

  let identicalCount = 0;
  let relocatedIdenticalCount = 0;
  const unmatchedA: ExtractedFunc[] = [];
  const usedB = new Set<ExtractedFunc>();

  for (const fa of funcsA) {
    const bucket = byNormB.get(fa.normSha256);
    const match = bucket?.find((fb) => !usedB.has(fb));
    if (match) {
      usedB.add(match);
      identicalCount++;
      if (fa.rawSha256 !== match.rawSha256 || fa.offset !== match.offset) relocatedIdenticalCount++;
    } else {
      unmatchedA.push(fa);
    }
  }
  const unmatchedB = funcsB.filter((fb) => !usedB.has(fb));

  // Pair genuinely modified functions by normalized 4-gram Jaccard similarity
  const modifiedFunctions: Array<{
    old_id: string;
    new_id: string;
    old_offset: string;
    new_offset: string;
    old_size: number;
    new_size: number;
    size_delta: number;
    similarity: number;
    branch_delta: number;
    call_delta: number;
    patch_relevance_score: number;
    signals: string[];
  }> = [];

  const pairedB = new Set<ExtractedFunc>();
  for (const fa of unmatchedA.slice(0, 200)) {
    let best: ExtractedFunc | null = null;
    let bestSim = 0.25;
    for (const fb of unmatchedB.slice(0, 200)) {
      if (pairedB.has(fb)) continue;
      const sim = jaccard(fa.grams, fb.grams);
      if (sim > bestSim) {
        bestSim = sim;
        best = fb;
      }
    }
    if (best) {
      pairedB.add(best);
      const branchDelta = best.branchCount - fa.branchCount;
      const callDelta = best.callCount - fa.callCount;
      const sizeDelta = best.size - fa.size;
      const signals: string[] = [];
      let relScore = Math.round((1 - bestSim) * 40);
      if (branchDelta > 0) {
        signals.push(`+${branchDelta} conditional branch(es) (possible bounds/validation guard)`);
        relScore += Math.min(40, branchDelta * 15);
      }
      if (callDelta > 0) {
        signals.push(`+${callDelta} call(s) added`);
        relScore += Math.min(20, callDelta * 8);
      }
      if (sizeDelta > 0 && sizeDelta <= 128) {
        signals.push(`surgical size growth (+${sizeDelta}B — typical security patch)`);
        relScore += 15;
      }
      modifiedFunctions.push({
        old_id: fa.id,
        new_id: best.id,
        old_offset: `0x${fa.offset.toString(16)}`,
        new_offset: `0x${best.offset.toString(16)}`,
        old_size: fa.size,
        new_size: best.size,
        size_delta: sizeDelta,
        similarity: Math.round(bestSim * 1000) / 1000,
        branch_delta: branchDelta,
        call_delta: callDelta,
        patch_relevance_score: Math.min(100, relScore),
        signals,
      });
    }
  }

  modifiedFunctions.sort((a, b) => b.patch_relevance_score - a.patch_relevance_score || a.similarity - b.similarity);
  const maxCands = Math.min(Math.max(5, opts.max_candidates ?? 25), 100);
  const newOnlyFuncs = unmatchedB.filter((f) => !pairedB.has(f)).slice(0, 25).map((f) => ({ id: f.id, offset: `0x${f.offset.toString(16)}`, size: f.size }));

  return {
    ok: true as const,
    tool: "reaplus_patch_diff" as const,
    old_path: path.resolve(oldPath),
    new_path: path.resolve(newPath),
    summary: `Patch diff (${regA.format}/${regA.arch}): ${identicalCount} identical (${relocatedIdenticalCount} relocation-matched), ${modifiedFunctions.length} modified, ${newOnlyFuncs.length} added func(s), ${securityStringsAdded.length} security-clue string(s).`,
    details: {
      format: regA.format,
      arch: regA.arch,
      size_delta_bytes: bufB.length - bufA.length,
      hardening_delta: hardeningDelta,
      symbols: {
        added_count: addedSymbols.length,
        removed_count: removedSymbols.length,
        added: addedSymbols.slice(0, 60),
        removed: removedSymbols.slice(0, 60),
        security_api_signals: securityApiSignals,
      },
      strings: {
        added_count: addedStrings.length,
        removed_count: removedStrings.length,
        security_clues_added: securityStringsAdded,
        sample_added: addedStrings.slice(0, 30),
      },
      functions: {
        old_total: funcsA.length,
        new_total: funcsB.length,
        identical: identicalCount,
        relocated_identical: relocatedIdenticalCount,
        modified_count: modifiedFunctions.length,
        top_patch_candidates: modifiedFunctions.slice(0, maxCands),
        added_functions: newOnlyFuncs,
      },
    },
  };
}

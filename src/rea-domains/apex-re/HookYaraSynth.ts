// apex-re/HookYaraSynth.ts — Binary Fingerprinter (Canonical ImpHash, RichHash, 256-bit SimHash Fuzzy Similarity)
// + Self-Verified YARA-X Rule Synthesizer + Target-Tailored Defensive Observation Scripts (Frida Trace & x64dbg BP).
import { basOku } from "../basOku.js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { reaplus_pe_imports } from "../winpe/PeReader.js";
import { reaplus_pe_deep, reaplus_elf_deep, reaplus_file_strings } from "../binary-intel/BinaryIntel.js";
import { reaplus_yara_scan } from "../forensics/ForensicsIntel.js";
import { reaplus_crypto_constants } from "../re-workbench/CoreReIntel.js";
import { reaplus_android_jni_map } from "../re-workbench/DeepDomainUpgrades.js";

export const HOOK_YARA_SYNTH_TOOLS = ["reaplus_hook_yara_synth"] as const;

// Canonical ws2_32/wsock32 ordinals (Mandiant/pefile ImpHash standard)
const WS2_ORDINALS: Readonly<Record<number, string>> = {
  1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername", 6: "getsockname",
  7: "getsockopt", 8: "htonl", 9: "htons", 10: "ioctlsocket", 11: "inet_addr", 12: "inet_ntoa",
  13: "listen", 14: "ntohl", 15: "ntohs", 16: "recv", 17: "recvfrom", 18: "select", 19: "send",
  20: "sendto", 21: "setsockopt", 22: "shutdown", 23: "socket", 51: "gethostbyaddr", 52: "gethostbyname",
  115: "wsastartup", 116: "wsacleanup",
};

/** Compute Mandiant/pefile canonical ImpHash (MD5 over normalized `dll.func` CSV). */
export function computePeImphash(targetPath: string): { imphash: string | null; import_count: number; normalized_sample: string[] } {
  const imp = reaplus_pe_imports(targetPath);
  if (!imp.ok || !Array.isArray(imp.fonksiyonlar) || imp.fonksiyonlar.length === 0) {
    return { imphash: null, import_count: 0, normalized_sample: [] };
  }
  const defaultStem = (imp.dlls?.[0] ?? "unknown").toLowerCase().replace(/\.(dll|ocx|sys)$/i, "");
  const tokens: string[] = [];
  for (const entry of imp.fonksiyonlar) {
    const bang = entry.indexOf("!");
    const stem = bang > 0
      ? entry.slice(0, bang).toLowerCase().replace(/\.(dll|ocx|sys)$/i, "")
      : defaultStem;
    let fn = (bang > 0 ? entry.slice(bang + 1) : entry).toLowerCase();
    const ordM = /^(?:ord|ordinal)[#_:]?(\d+)$/i.exec(fn);
    if (ordM) {
      const ord = Number(ordM[1]);
      if ((stem === "ws2_32" || stem === "wsock32") && WS2_ORDINALS[ord]) fn = WS2_ORDINALS[ord]!;
      else fn = `ord${ord}`;
    }
    if (stem && fn) tokens.push(`${stem}.${fn}`);
  }
  if (tokens.length === 0) return { imphash: null, import_count: 0, normalized_sample: [] };
  const imphash = crypto.createHash("md5").update(tokens.join(","), "ascii").digest("hex");
  return { imphash, import_count: tokens.length, normalized_sample: tokens.slice(0, 20) };
}

/**
 * Pure-TS 256-bit Locality-Sensitive Fuzzy Hash (SimHash over sliding byte 3-grams).
 * Tolerates minor patches/relocations and compares structural similarity (0-100%).
 */
export function computeFuzzyHash(buf: Buffer): string {
  const acc = new Int32Array(256);
  const lim = Math.min(buf.length, 4 * 1024 * 1024);
  const stride = lim > 512 * 1024 ? Math.max(1, Math.floor(lim / (256 * 1024))) : 1;

  for (let i = 0; i + 3 <= lim; i += stride) {
    const b0 = buf[i]!, b1 = buf[i + 1]!, b2 = buf[i + 2]!;
    // Skip uniform zero/padding runs so alignment padding doesn't dominate similarity
    if (b0 === b1 && b1 === b2 && (b0 === 0x00 || b0 === 0x90 || b0 === 0xcc || b0 === 0xff)) continue;
    let h = 0x811c9dc5;
    h = Math.imul(h ^ b0, 0x01000193) >>> 0;
    h = Math.imul(h ^ b1, 0x01000193) >>> 0;
    h = Math.imul(h ^ b2, 0x01000193) >>> 0;
    // Project into 8 x 32-bit lanes via Weyl-step mixing (fast & well-distributed)
    for (let lane = 0; lane < 8; lane++) {
      h = Math.imul(h ^ (h >>> 15) ^ (lane * 0x9e3779b9), 0x85ebca6b) >>> 0;
      const base = lane * 32;
      for (let bit = 0; bit < 32; bit++) {
        if ((h & (1 << bit)) !== 0) acc[base + bit]!++;
        else acc[base + bit]!--;
      }
    }
  }

  const out = Buffer.alloc(32);
  for (let i = 0; i < 256; i++) {
    if (acc[i]! > 0) out[i >>> 3]! |= (1 << (i & 7));
  }
  return `sim256:${out.toString("hex")}`;
}

export function compareFuzzyHash(hashA: string, hashB: string): number {
  const a = hashA.replace(/^sim256:/, "");
  const b = hashB.replace(/^sim256:/, "");
  if (a.length !== 64 || b.length !== 64) return 0;
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  let sameBits = 0;
  for (let i = 0; i < 32; i++) {
    let x = (~(ba[i]! ^ bb[i]!)) & 0xff;
    while (x) { sameBits += x & 1; x >>>= 1; }
  }
  return Math.round((sameBits / 256) * 1000) / 10;
}

// Toolchain runtime text and import names occur in every program built the same way.
const TOOLCHAIN_STR_RE = /api-ms-win-|\.dll$|\.so(\.\d+)*$|mingw|pseudo relocation|virtual(query|protect) failed|image-section|gcc: \(|libgcc|libwinpthread|_relocator|runtime error|@(glibc|gcc)_|^_{1,2}[a-z]|^\.[a-z_]+$/i;
const WATCHED_APIS: ReadonlySet<string> = new Set([
  "CreateFileA", "CreateFileW", "WriteFile", "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt",
  "InternetOpenUrlA", "HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest", "connect", "send", "recv",
  "VirtualAlloc", "VirtualProtect", "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "RegSetValueExA", "RegSetValueExW",
  "CreateProcessA", "CreateProcessW",
]);

const BOILERPLATE_STR_RE = /^(this program cannot be run|kernel32|ntdll|user32|advapi32|msvcrt|ucrtbase|\.text|\.rdata|\.data|\.rsrc|\.reloc|microsoft|windows|copyright|all rights reserved|std::|__cxa|glibc_|libc\.so|libstdc\+\+|padding)$/i;

function escapeYaraString(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r/g, "\\r").replace(/\n/g, "\\n").replace(/\t/g, "\\t");
}

export function computeBinaryFingerprint(targetPath: string, compareWithPath?: string) {
  const buf = basOku(targetPath, 16 * 1024 * 1024);
  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  const md5 = crypto.createHash("md5").update(buf).digest("hex");
  const fuzzy = computeFuzzyHash(buf);
  const isPe = buf.length >= 64 && buf[0] === 0x4d && buf[1] === 0x5a;
  const isElf = buf.length >= 52 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
  const isApk = buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04;

  const imp = isPe ? computePeImphash(targetPath) : { imphash: null, import_count: 0, normalized_sample: [] };
  let richHash: string | null = null;
  if (isPe) {
    const peDeep = reaplus_pe_deep(targetPath);
    if (peDeep.ok && peDeep.details.rich_header && typeof peDeep.details.rich_header["rich_hash_md5"] === "string") {
      richHash = peDeep.details.rich_header["rich_hash_md5"] as string;
    }
  }

  let similarityPct: number | null = null;
  if (compareWithPath && fs.existsSync(compareWithPath)) {
    const otherBuf = basOku(compareWithPath, 16 * 1024 * 1024);
    similarityPct = compareFuzzyHash(fuzzy, computeFuzzyHash(otherBuf));
  }

  return {
    format: isPe ? "PE" : isElf ? "ELF" : isApk ? "APK/ZIP" : "RAW",
    file_size: fs.statSync(targetPath).size,
    sha256,
    md5,
    imphash: imp.imphash,
    imphash_import_count: imp.import_count,
    rich_hash_md5: richHash,
    fuzzy_hash: fuzzy,
    ...(similarityPct !== null ? { similarity_with_compare_pct: similarityPct } : {}),
  };
}

export function reaplus_hook_yara_synth(
  targetPath: string,
  opts: {
    outputs?: Array<"fingerprint" | "yara" | "frida" | "x64dbg">;
    compare_with?: string;
    rule_name?: string;
  } = {},
) {
  if (!targetPath || !fs.existsSync(targetPath)) {
    return { ok: false as const, code: "capability_unsupported" as const, reason: `File not found: ${targetPath}` };
  }
  const want = new Set(opts.outputs && opts.outputs.length > 0 ? opts.outputs : ["fingerprint", "yara", "frida", "x64dbg"]);
  const fp = computeBinaryFingerprint(targetPath, opts.compare_with);
  const baseName = path.basename(targetPath);
  const safeRuleName = (opts.rule_name ?? `ReaPlus_${baseName.replace(/[^A-Za-z0-9_]/g, "_")}_${fp.sha256.slice(0, 8)}`).replace(/^[^A-Za-z_]/, "R_");

  // Gather real offline indicators for high-precision synthesis
  const strRes = reaplus_file_strings(targetPath, { minLength: 8, limit: 200 });
  const rawStrings: string[] = strRes.ok && Array.isArray(strRes.details.items)
    ? strRes.details.items.map((x) => x.value)
    : [];
  const imports = fp.format === "PE" ? reaplus_pe_imports(targetPath) : null;
  const importNames = new Set((imports?.ok ? imports.fonksiyonlar : []).flatMap((e) => [e, e.slice(e.indexOf("!") + 1)]));
  if (fp.format === "ELF") {
    const elf = reaplus_elf_deep(targetPath);
    if (elf.ok) for (const sym of elf.details.dynamic_symbols?.symbols ?? []) importNames.add(sym.name);
  }
  const highSignalStrings = rawStrings
    .filter((s) => !importNames.has(s) && !TOOLCHAIN_STR_RE.test(s.trim()))
    .filter((s) => s.length >= 8 && s.length <= 96 && /^[\x20-\x7e]+$/.test(s) && !BOILERPLATE_STR_RE.test(s.trim()))
    .sort((a, b) => {
      const score = (x: string) => (/https?:\/\/|[\\/]|mutex|pipe|crypt|aes|token|api|key|cmd|exec/i.test(x) ? 50 : 0) + Math.min(x.length, 40);
      return score(b) - score(a);
    })
    .filter((v, i, a) => a.indexOf(v) === i)
    .slice(0, 8);

  const cryptoRes = reaplus_crypto_constants(targetPath);
  const cryptoHits: Array<{ algorithm: string; offset: string; rva?: string }> = cryptoRes.ok && Array.isArray((cryptoRes.details as { hits?: unknown[] }).hits)
    ? (cryptoRes.details as { hits: Array<{ algorithm: string; offset: string; rva?: string }> }).hits.slice(0, 8)
    : [];

  // 1. Self-Verified YARA-X Rule
  let yaraOut: Record<string, unknown> | undefined;
  if (want.has("yara")) {
    const strLines = highSignalStrings.map((s, idx) => `        $s${idx} = "${escapeYaraString(s)}" ascii`);
    if (strLines.length === 0) {
      // A rule built from header bytes would match every file of this format.
      yaraOut = { rule_name: safeRuleName, self_test_verified: false, string_count: 0, rule: null, reason: "no string distinctive enough for a rule (only import names and toolchain text)" };
    } else {
    const minNeeded = Math.max(1, Math.min(strLines.length, Math.ceil(strLines.length * 0.6)));
    const condition = strLines.length === 1 ? "$s0" : `${minNeeded} of them`;
    const ruleText = [
      `rule ${safeRuleName} {`,
      `    meta:`,
      `        generator = "ReaPlus Apex RE Engine"`,
      `        target_sha256 = "${fp.sha256}"`,
      ...(fp.imphash ? [`        imphash = "${fp.imphash}"`] : []),
      ...(fp.rich_hash_md5 ? [`        rich_hash = "${fp.rich_hash_md5}"`] : []),
      `        fuzzy_hash = "${fp.fuzzy_hash}"`,
      `    strings:`,
      ...strLines,
      `    condition:`,
      `        ${condition}`,
      `}`,
    ].join("\n");

    // Self-verify the synthesized rule directly on the target file!
    const verify = reaplus_yara_scan(targetPath, ruleText);
    const verifiedMatch = Boolean(verify.ok && Array.isArray(verify.details.matches) && verify.details.matches.length > 0);
    yaraOut = {
      rule_name: safeRuleName,
      self_test_verified: verifiedMatch,
      string_count: strLines.length,
      rule: ruleText,
    };
    }
  }

  // 2. Defensive Frida Observation & Instrumentation Script (.js)
  let fridaOut: Record<string, unknown> | undefined;
  if (want.has("frida")) {
    const lines: string[] = [
      `// Auto-synthesized ReaPlus Frida Observation Script for ${baseName}`,
      `// Target SHA-256: ${fp.sha256} | Format: ${fp.format}`,
      `"use strict";`,
      `function traceExport(mod, name) {`,
      `  const addr = Module.findExportByName(mod, name);`,
      `  if (!addr) return;`,
      `  Interceptor.attach(addr, {`,
      `    onEnter(args) { console.log("[TRACE] " + (mod || "*") + "!" + name + " a0=" + args[0] + " a1=" + args[1]); },`,
      `    onLeave(ret) { console.log("[RET]   " + name + " -> " + ret); }`,
      `  });`,
      `}`,
    ];

    const hookedTargets: string[] = [];
    if (fp.format === "PE") {
      if (imports?.ok) {
        for (const entry of imports.fonksiyonlar) {
          const bang = entry.indexOf("!");
          const dll = bang > 0 ? entry.slice(0, bang) : null;
          const fn = bang > 0 ? entry.slice(bang + 1) : entry;
          if (WATCHED_APIS.has(fn) && hookedTargets.length < 20) {
            hookedTargets.push(dll ? `${dll}!${fn}` : fn);
            lines.push(`traceExport(${JSON.stringify(dll)}, ${JSON.stringify(fn)});`);
          }
        }
      }
    } else if (fp.format === "ELF") {
      const ed = reaplus_elf_deep(targetPath);
      const interesting = new Set(["connect", "send", "recv", "SSL_write", "SSL_read", "open", "open64", "execve", "dlopen", "EVP_EncryptUpdate", "EVP_DecryptUpdate"]);
      if (ed.ok && ed.details.dynamic_symbols) {
        for (const sym of ed.details.dynamic_symbols.symbols) {
          if (interesting.has(sym.name) && hookedTargets.length < 20) {
            hookedTargets.push(sym.name);
            lines.push(`traceExport(null, ${JSON.stringify(sym.name)});`);
          }
        }
      }
    } else if (fp.format === "APK/ZIP") {
      const jni = reaplus_android_jni_map(targetPath);
      if (jni.ok && Array.isArray(jni.details.matched_bridges)) {
        for (const b of jni.details.matched_bridges.slice(0, 15)) {
          const libName = b.libs[0] ? path.basename(b.libs[0]) : null;
          if (b.jni_symbol) {
            hookedTargets.push(`${libName ?? "*"}!${b.jni_symbol}`);
            lines.push(`traceExport(${JSON.stringify(libName)}, ${JSON.stringify(b.jni_symbol)});`);
          }
        }
      }
    }

    if (cryptoHits.length > 0) {
      lines.push(`// Observed crypto constants (${cryptoHits.map((c) => `${c.algorithm}@${c.rva ?? c.offset}`).join(", ")})`);
    }
    fridaOut = { hooked_count: hookedTargets.length, hooked_targets: hookedTargets, script: lines.join("\n") };
  }

  // 3. x64dbg Breakpoint & Label Script (.txt)
  let x64dbgOut: Record<string, unknown> | undefined;
  if (want.has("x64dbg")) {
    const lines: string[] = [
      `// Auto-synthesized ReaPlus x64dbg Analysis Script for ${baseName}`,
      `// Target SHA-256: ${fp.sha256}`,
      `log "ReaPlus analysis script loaded for ${baseName}"`,
    ];
    for (const c of cryptoHits.slice(0, 10)) {
      if (c.rva) {
        lines.push(`lblset mod.base()+${c.rva}, "reaplus_crypto_${c.algorithm.replace(/[^A-Za-z0-9_]/g, "_")}"`);
        lines.push(`bphws mod.base()+${c.rva}, r, 4`);
      }
    }
    if (fp.format === "PE") {
      // Only functions this binary really imports: a bp on anything else never resolves.
      for (const fn of [...new Set([...importNames].filter((n) => WATCHED_APIS.has(n)))].slice(0, 20)) lines.push(`bp ${fn}`);
    }
    x64dbgOut = { line_count: lines.length, script: lines.join("\n") };
  }

  return {
    ok: true as const,
    tool: "reaplus_hook_yara_synth" as const,
    path: path.resolve(targetPath),
    summary: `Synthesized fingerprint (imphash=${fp.imphash ?? "n/a"}, fuzzy=${fp.fuzzy_hash.slice(0, 20)}…)${yaraOut ? `, YARA(verified=${yaraOut.self_test_verified})` : ""}${fridaOut ? `, Frida(${fridaOut.hooked_count} hooks)` : ""}${x64dbgOut ? `, x64dbg(${x64dbgOut.line_count} lines)` : ""}.`,
    details: {
      fingerprint: fp,
      ...(yaraOut ? { yara: yaraOut } : {}),
      ...(fridaOut ? { frida: fridaOut } : {}),
      ...(x64dbgOut ? { x64dbg: x64dbgOut } : {}),
    },
  };
}

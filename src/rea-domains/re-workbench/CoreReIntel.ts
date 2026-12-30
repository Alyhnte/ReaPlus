// CoreReIntel.ts — Pillar 1: Zero-dependency Pure-TS Reverse Engineering Arsenal.
// Tools:
//   1. reaplus_crypto_constants     — findcrypt-style scanner for 20+ cryptographic tables/IVs/constants
//   2. reaplus_anti_analysis_scan   — static Anti-Debug, Anti-VM/Sandbox, Anti-Frida & Anti-Root detector
//   3. reaplus_string_deobfuscate   — stack-string reconstructor, XOR sweep/key decode, ROT/ADD & Base64/Hex extractor
//   4. reaplus_protobuf_wire_decode — schemaless Protobuf wire-format recursive decoder + inferred .proto skeleton
import { peAc, peImportlar } from "../winpe/PeTablolar.js";
import fs from "node:fs";
import path from "node:path";

export const CORE_RE_INTEL_TOOLS = [
  "reaplus_crypto_constants",
  "reaplus_anti_analysis_scan",
  "reaplus_string_deobfuscate",
  "reaplus_protobuf_wire_decode",
] as const;

const MAX_READ_CAP = 32 * 1024 * 1024;
const DEFAULT_SCAN_BYTES = 8 * 1024 * 1024;

function readBounded(filePath: string, maxBytes: number): { buf: Buffer; totalSize: number; truncated: boolean } | { error: string } {
  try {
    if (!filePath || !fs.existsSync(filePath)) return { error: `File not found: ${filePath}` };
    const st = fs.statSync(filePath);
    if (!st.isFile()) return { error: `Not a regular file: ${filePath}` };
    const cap = Math.min(Math.max(1024, maxBytes), MAX_READ_CAP);
    const toRead = Math.min(st.size, cap);
    const fd = fs.openSync(filePath, "r");
    try {
      const buf = Buffer.allocUnsafe(toRead);
      const n = fs.readSync(fd, buf, 0, toRead, 0);
      return { buf: buf.subarray(0, n), totalSize: st.size, truncated: st.size > n };
    } finally {
      fs.closeSync(fd);
    }
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

interface PeSectionInfo {
  name: string;
  rawPtr: number;
  rawSize: number;
  va: number;
}

function quickPeSections(buf: Buffer): { imageBase: bigint; sections: PeSectionInfo[] } | null {
  if (buf.length < 0x100 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff + 0x18 >= buf.length || buf.toString("ascii", peOff, peOff + 4) !== "PE\0\0") return null;
  const numSec = buf.readUInt16LE(peOff + 6);
  const optSize = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  if (optOff + optSize > buf.length || numSec > 96) return null;
  const magic = buf.readUInt16LE(optOff);
  const imageBase =
    magic === 0x20b && optOff + 32 <= buf.length
      ? buf.readBigUInt64LE(optOff + 24)
      : magic === 0x10b && optOff + 32 <= buf.length
        ? BigInt(buf.readUInt32LE(optOff + 28))
        : 0n;
  const secOff = optOff + optSize;
  const sections: PeSectionInfo[] = [];
  for (let i = 0; i < numSec && secOff + (i + 1) * 40 <= buf.length; i++) {
    const o = secOff + i * 40;
    const name = buf.toString("ascii", o, o + 8).replace(/\0+$/, "");
    const va = buf.readUInt32LE(o + 12);
    const rawSize = buf.readUInt32LE(o + 16);
    const rawPtr = buf.readUInt32LE(o + 20);
    sections.push({ name, rawPtr, rawSize, va });
  }
  return { imageBase, sections };
}

function locateInPe(pe: { imageBase: bigint; sections: PeSectionInfo[] } | null, fileOffset: number): { section?: string; rva?: string; va?: string } {
  if (!pe) return {};
  for (const s of pe.sections) {
    if (fileOffset >= s.rawPtr && fileOffset < s.rawPtr + s.rawSize) {
      const rva = s.va + (fileOffset - s.rawPtr);
      return {
        section: s.name || "(unnamed)",
        rva: `0x${rva.toString(16)}`,
        va: `0x${(pe.imageBase + BigInt(rva)).toString(16)}`,
      };
    }
  }
  return {};
}

function hexBuf(hex: string): Buffer {
  return Buffer.from(hex.replace(/\s+/g, ""), "hex");
}

// ---------------------------------------------------------------------------
// 1. reaplus_crypto_constants (findcrypt-style zero-dep scanner)
// ---------------------------------------------------------------------------

interface CryptoSig {
  algorithm: string;
  constant: string;
  endian: "byte" | "le" | "be" | "ascii";
  confidence: "high" | "medium";
  pattern: Buffer;
}

const CRYPTO_SIGNATURES: CryptoSig[] = [
  { algorithm: "AES", constant: "AES Forward S-Box", endian: "byte", confidence: "high", pattern: hexBuf("637c777bf26b6fc53001672bfed7ab76") },
  { algorithm: "AES", constant: "AES Inverse S-Box", endian: "byte", confidence: "high", pattern: hexBuf("52096ad53036a538bf40a39e81f3d7fb") },
  { algorithm: "AES", constant: "AES Rcon (byte)", endian: "byte", confidence: "medium", pattern: hexBuf("01020408102040801b36") },
  { algorithm: "AES", constant: "AES Te0 T-Table (LE)", endian: "le", confidence: "high", pattern: hexBuf("a56363c6847c7cf8997777ee8d7b7bf6") },
  { algorithm: "AES", constant: "AES Te0 T-Table (BE)", endian: "be", confidence: "high", pattern: hexBuf("c66363a5f87c7c84ee777799f67b7b8d") },
  { algorithm: "ChaCha20/Salsa20", constant: "Sigma 256-bit constant", endian: "ascii", confidence: "high", pattern: Buffer.from("expand 32-byte k", "ascii") },
  { algorithm: "ChaCha20/Salsa20", constant: "Tau 128-bit constant", endian: "ascii", confidence: "high", pattern: Buffer.from("expand 16-byte k", "ascii") },
  { algorithm: "SHA-256", constant: "SHA-256 K-table (LE)", endian: "le", confidence: "high", pattern: hexBuf("982f8a4291443771cffbc0b5a5dbb5e9") },
  { algorithm: "SHA-256", constant: "SHA-256 K-table (BE)", endian: "be", confidence: "high", pattern: hexBuf("428a2f9871374491b5c0fbcfe9b5dba5") },
  { algorithm: "SHA-256", constant: "SHA-256 H0-H3 IV (LE)", endian: "le", confidence: "high", pattern: hexBuf("67e6096a85ae67bb72f36e3c3af54fa5") },
  { algorithm: "SHA-256", constant: "SHA-256 H0-H3 IV (BE)", endian: "be", confidence: "high", pattern: hexBuf("6a09e667bb67ae853c6ef372a54ff53a") },
  { algorithm: "SHA-512", constant: "SHA-512 K-table (LE)", endian: "le", confidence: "high", pattern: hexBuf("22ae28d7982f8a42cd65ef2391443771") },
  { algorithm: "SHA-512", constant: "SHA-512 K-table (BE)", endian: "be", confidence: "high", pattern: hexBuf("428a2f98d728ae227137449123ef65cd") },
  { algorithm: "MD5/SHA-1", constant: "MD5/SHA-1 H0-H3 IV (LE)", endian: "le", confidence: "high", pattern: hexBuf("0123456789abcdeffedcba9876543210") },
  { algorithm: "MD5/SHA-1", constant: "MD5/SHA-1 H0-H3 IV (BE)", endian: "be", confidence: "high", pattern: hexBuf("67452301efcdab8998badcfe10325476") },
  { algorithm: "MD5", constant: "MD5 Sine T-Table (LE)", endian: "le", confidence: "high", pattern: hexBuf("78a46ad756b7c7e8db702024eecebdc1") },
  { algorithm: "CRC32", constant: "CRC32 IEEE Table (LE)", endian: "le", confidence: "high", pattern: hexBuf("00000000963007772c610eeeba510999") },
  { algorithm: "CRC32C", constant: "CRC32C Castagnoli Table (LE)", endian: "le", confidence: "high", pattern: hexBuf("00000000c867b8f290cf71e458a8c916") },
  { algorithm: "Blowfish", constant: "Blowfish P-Array (LE)", endian: "le", confidence: "high", pattern: hexBuf("886a3f24d308a3852e8a191370730703") },
  { algorithm: "Blowfish", constant: "Blowfish P-Array (BE)", endian: "be", confidence: "high", pattern: hexBuf("243f6a8885a308d313198a2e03707344") },
  { algorithm: "DES", constant: "DES PC-1 Permutation", endian: "byte", confidence: "high", pattern: hexBuf("39312921191109013a322a221a120a02") },
  { algorithm: "SM4", constant: "SM4 S-Box", endian: "byte", confidence: "high", pattern: hexBuf("d690e9fecce13db716b614c228fb2c05") },
  { algorithm: "Camellia", constant: "Camellia Sigma1 (BE)", endian: "be", confidence: "high", pattern: hexBuf("a09e667f3bcc908bb67ae8584caa73b2") },
  { algorithm: "TEA/XTEA", constant: "Golden Ratio Delta 0x9e3779b9 (LE)", endian: "le", confidence: "medium", pattern: hexBuf("b979379e") },
  { algorithm: "TEA/XTEA", constant: "Golden Ratio Delta 0x9e3779b9 (BE)", endian: "be", confidence: "medium", pattern: hexBuf("9e3779b9") },
  { algorithm: "Curve25519", constant: "Ed25519 Prime 2^255-19 (LE)", endian: "le", confidence: "high", pattern: hexBuf("edffffffffffffffffffffffffffffff") },
  { algorithm: "Base64", constant: "Standard Base64 Alphabet", endian: "ascii", confidence: "high", pattern: Buffer.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "ascii") },
  { algorithm: "Base64", constant: "URL-Safe Base64 Alphabet", endian: "ascii", confidence: "high", pattern: Buffer.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", "ascii") },
];

export function reaplus_crypto_constants(inputPath: string, opts: { max_bytes?: number; max_hits?: number } = {}) {
  const rd = readBounded(inputPath, opts.max_bytes ?? DEFAULT_SCAN_BYTES);
  if ("error" in rd) return { ok: false as const, code: "invalid_target", reason: rd.error };

  const pe = quickPeSections(rd.buf);
  const maxHits = Math.min(Math.max(1, opts.max_hits ?? 120), 500);
  const hits: Array<{
    algorithm: string;
    constant: string;
    endian: string;
    confidence: string;
    offset: string;
    offset_dec: number;
    section?: string;
    rva?: string;
    va?: string;
    preview_hex: string;
  }> = [];

  const algoCounts: Record<string, number> = {};

  for (const sig of CRYPTO_SIGNATURES) {
    let pos = 0;
    let perSig = 0;
    const perSigCap = sig.confidence === "medium" ? 8 : 20;
    while (pos < rd.buf.length && hits.length < maxHits && perSig < perSigCap) {
      const idx = rd.buf.indexOf(sig.pattern, pos);
      if (idx === -1) break;
      const loc = locateInPe(pe, idx);
      hits.push({
        algorithm: sig.algorithm,
        constant: sig.constant,
        endian: sig.endian,
        confidence: sig.confidence,
        offset: `0x${idx.toString(16)}`,
        offset_dec: idx,
        ...loc,
        preview_hex: rd.buf.subarray(idx, Math.min(rd.buf.length, idx + 16)).toString("hex"),
      });
      algoCounts[sig.algorithm] = (algoCounts[sig.algorithm] ?? 0) + 1;
      perSig += 1;
      pos = idx + sig.pattern.length;
    }
  }

  // Detect potential custom Base64 alphabet (64 unique printable URL/B64-like chars in a row)
  const customB64: Array<{ offset: string; alphabet: string }> = [];
  const ascii = rd.buf.toString("latin1");
  const b64Re = /[A-Za-z0-9+/=_\-!@#$%^&*]{64}/g;
  let m: RegExpExecArray | null;
  while ((m = b64Re.exec(ascii)) !== null && customB64.length < 5) {
    const s = m[0];
    if (s === "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" || s === "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") continue;
    const uniq = new Set(s.split(""));
    if (uniq.size === 64 && /[A-Z]/.test(s) && /[a-z]/.test(s) && /[0-9]/.test(s)) {
      customB64.push({ offset: `0x${m.index.toString(16)}`, alphabet: s });
    }
  }

  hits.sort((a, b) => a.offset_dec - b.offset_dec);
  const detectedAlgos = Object.keys(algoCounts).sort();

  return {
    ok: true as const,
    tool: "reaplus_crypto_constants",
    path: path.resolve(inputPath),
    summary:
      detectedAlgos.length > 0
        ? `Detected ${hits.length} crypto constant hit(s) across ${detectedAlgos.length} algorithm(s): ${detectedAlgos.join(", ")}.`
        : "No standard cryptographic lookup tables or constants matched in the scanned byte range.",
    details: {
      scanned_bytes: rd.buf.length,
      total_file_bytes: rd.totalSize,
      truncated: rd.truncated,
      algorithms: detectedAlgos,
      counts_by_algorithm: algoCounts,
      hits,
      custom_base64_candidates: customB64,
    },
  };
}

// ---------------------------------------------------------------------------
// 2. reaplus_anti_analysis_scan (Anti-Debug / Anti-VM / Anti-Frida / Anti-Root)
// ---------------------------------------------------------------------------

interface AntiRule {
  category: "anti_debug" | "anti_frida" | "anti_vm_sandbox" | "anti_root_tamper";
  indicator: string;
  needle: string;
  severity: "high" | "medium" | "low";
  note: string;
}

const ANTI_RULES: AntiRule[] = [
  // Anti-Debug (Windows / Linux / macOS)
  { category: "anti_debug", indicator: "IsDebuggerPresent", needle: "IsDebuggerPresent", severity: "medium", note: "Windows PEB.BeingDebugged API check" },
  { category: "anti_debug", indicator: "CheckRemoteDebuggerPresent", needle: "CheckRemoteDebuggerPresent", severity: "high", note: "Remote/kernel debugger port check" },
  { category: "anti_debug", indicator: "NtQueryInformationProcess", needle: "NtQueryInformationProcess", severity: "high", note: "ProcessDebugPort / DebugObjectHandle / DebugFlags query" },
  { category: "anti_debug", indicator: "NtSetInformationThread", needle: "NtSetInformationThread", severity: "high", note: "ThreadHideFromDebugger (0x11) check" },
  { category: "anti_debug", indicator: "DbgUiRemoteBreakin", needle: "DbgUiRemoteBreakin", severity: "high", note: "Anti-attach hook/patch target" },
  { category: "anti_debug", indicator: "OutputDebugStringA", needle: "OutputDebugString", severity: "low", note: "Classic debug string / GetLastError probe" },
  { category: "anti_debug", indicator: "x64dbg/OllyDbg/IDA window probe", needle: "OLLYDBG", severity: "high", note: "Debugger window class enumeration" },
  { category: "anti_debug", indicator: "x64dbg probe", needle: "x64dbg", severity: "high", note: "Explicit x64dbg string indicator" },
  { category: "anti_debug", indicator: "ptrace anti-debug", needle: "ptrace", severity: "medium", note: "POSIX/Android PTRACE_TRACEME check" },
  { category: "anti_debug", indicator: "Linux TracerPid", needle: "TracerPid", severity: "high", note: "/proc/self/status TracerPid inspection" },
  { category: "anti_debug", indicator: "macOS PT_DENY_ATTACH", needle: "PT_DENY_ATTACH", severity: "high", note: "macOS/iOS debugger deny-attach" },
  // Anti-Frida
  { category: "anti_frida", indicator: "frida-server", needle: "frida-server", severity: "high", note: "Frida server binary/process name check" },
  { category: "anti_frida", indicator: "frida-agent", needle: "frida-agent", severity: "high", note: "Frida injected agent / maps check" },
  { category: "anti_frida", indicator: "frida-gadget", needle: "frida-gadget", severity: "high", note: "Frida gadget library detection" },
  { category: "anti_frida", indicator: "re.frida.server", needle: "re.frida.server", severity: "high", note: "Frida D-Bus / thread identifier" },
  { category: "anti_frida", indicator: "gum-js-loop", needle: "gum-js-loop", severity: "high", note: "Frida GumJS thread name check" },
  { category: "anti_frida", indicator: "Frida default port 27042", needle: "27042", severity: "medium", note: "Frida default TCP listener port probe" },
  // Anti-VM / Sandbox
  { category: "anti_vm_sandbox", indicator: "VMware artifact", needle: "VMware", severity: "medium", note: "VMware hypervisor / device string" },
  { category: "anti_vm_sandbox", indicator: "VirtualBox VBoxGuest", needle: "VBoxGuest", severity: "high", note: "VirtualBox guest additions check" },
  { category: "anti_vm_sandbox", indicator: "VirtualBox VBoxService", needle: "VBoxService", severity: "high", note: "VirtualBox service check" },
  { category: "anti_vm_sandbox", indicator: "QEMU artifact", needle: "QEMU", severity: "medium", note: "QEMU CPU/BIOS artifact check" },
  { category: "anti_vm_sandbox", indicator: "KVM hypervisor signature", needle: "KVMKVMKVM", severity: "high", note: "CPUID KVM hypervisor leaf signature" },
  { category: "anti_vm_sandbox", indicator: "Sandboxie SbieDll", needle: "SbieDll.dll", severity: "high", note: "Sandboxie DLL injection detection" },
  { category: "anti_vm_sandbox", indicator: "Wine detection", needle: "wine_get_unix_file_name", severity: "medium", note: "Wine emulation probe" },
  // Anti-Root / Jailbreak / Tamper
  { category: "anti_root_tamper", indicator: "Magisk detection", needle: "magisk", severity: "high", note: "Android Magisk root/hide check" },
  { category: "anti_root_tamper", indicator: "su binary path", needle: "/system/xbin/su", severity: "high", note: "Android root su binary path probe" },
  { category: "anti_root_tamper", indicator: "Superuser.apk", needle: "Superuser.apk", severity: "high", note: "Android root manager APK check" },
  { category: "anti_root_tamper", indicator: "XposedBridge", needle: "XposedBridge", severity: "high", note: "Android Xposed/LSPosed hook check" },
  { category: "anti_root_tamper", indicator: "MobileSubstrate", needle: "MobileSubstrate", severity: "high", note: "iOS jailbreak substrate dylib check" },
  { category: "anti_root_tamper", indicator: "Cydia.app", needle: "Cydia.app", severity: "high", note: "iOS Cydia jailbreak path check" },
  { category: "anti_root_tamper", indicator: "Android test-keys", needle: "test-keys", severity: "low", note: "Build tags root/custom ROM indicator" },
];

const OPCODE_RULES: Array<{ category: AntiRule["category"]; indicator: string; bytes: Buffer; severity: AntiRule["severity"]; note: string }> = [
  { category: "anti_debug", indicator: "x64 PEB direct read (gs:[0x60])", bytes: hexBuf("65488b042560000000"), severity: "high", note: "Direct TEB/PEB access bypassing IsDebuggerPresent API" },
  { category: "anti_debug", indicator: "x86 PEB direct read (fs:[0x30])", bytes: hexBuf("64a130000000"), severity: "high", note: "Direct x86 PEB access (BeingDebugged / NtGlobalFlag)" },
  { category: "anti_vm_sandbox", indicator: "RDTSC + CPUID timing/hypervisor pair", bytes: hexBuf("0f31"), severity: "low", note: "RDTSC instruction presence (check near CPUID 0F A2)" },
];

export function reaplus_anti_analysis_scan(inputPath: string, opts: { max_bytes?: number } = {}) {
  const rd = readBounded(inputPath, opts.max_bytes ?? DEFAULT_SCAN_BYTES);
  if ("error" in rd) return { ok: false as const, code: "invalid_target", reason: rd.error };

  const pe = quickPeSections(rd.buf);
  const findings: Array<{
    category: AntiRule["category"];
    indicator: string;
    severity: AntiRule["severity"];
    encoding: "ascii" | "utf16le" | "opcode";
    offset: string;
    section?: string;
    count?: number;
    imported?: boolean;
    note: string;
  }> = [];

  // Dize sınırı: iğne harf/rakamla başlıyor/bitiyorsa komşu karakter harf/rakam olamaz.
  const alnum = (x: number | undefined) => x !== undefined && /[A-Za-z0-9]/.test(String.fromCharCode(x));
  const tumu = (needle: Buffer, adim: number): number[] => {
    const out: number[] = [];
    for (let i = rd.buf.indexOf(needle); i !== -1 && out.length < 1000; i = rd.buf.indexOf(needle, i + 1)) {
      const once = i >= adim && alnum(rd.buf[i - adim]) && (adim === 1 || rd.buf[i - 1] === 0) && alnum(needle[0]);
      const sonra = alnum(rd.buf[i + needle.length]) && (adim === 1 || rd.buf[i + needle.length + 1] === 0) && alnum(needle[needle.length - adim]);
      // API adları A/W son ekiyle gelebilir (CreateToolhelp32Snapshot vb.).
      const ek = sonra && /^[AW]$/.test(String.fromCharCode(rd.buf[i + needle.length]!)) && !alnum(rd.buf[i + needle.length + adim]);
      if (!once && (!sonra || ek)) out.push(i);
    }
    return out;
  };
  const importlar = new Set<string>();
  const peImp = peAc(rd.buf);
  if (peImp) {
    const r = peImportlar(peImp);
    for (const d of r.dllers) for (const f of d.fonksiyonlar) importlar.add(f.replace(/^.*!/, ""));
  }
  for (const rule of ANTI_RULES) {
    let encoding: "ascii" | "utf16le" = "ascii";
    let yerler = tumu(Buffer.from(rule.needle, "ascii"), 1);
    if (!yerler.length) { encoding = "utf16le"; yerler = tumu(Buffer.from(rule.needle, "utf16le"), 2); }
    const imported = importlar.has(rule.needle) || importlar.has(`${rule.needle}A`) || importlar.has(`${rule.needle}W`);
    if (!yerler.length) continue;
    const loc = locateInPe(pe, yerler[0]!);
    findings.push({
      category: rule.category,
      indicator: rule.indicator,
      severity: rule.severity,
      encoding,
      offset: `0x${yerler[0]!.toString(16)}`,
      ...(loc.section ? { section: loc.section } : {}),
      count: yerler.length,
      ...(peImp ? { imported } : {}),
      note: rule.note,
    });
  }

  for (const op of OPCODE_RULES) {
    const idx = rd.buf.indexOf(op.bytes);
    if (idx !== -1) {
      // For RDTSC, only report if CPUID (0F A2) is also within ±256 bytes (reduces noise)
      if (op.bytes.equals(hexBuf("0f31"))) {
        const winStart = Math.max(0, idx - 256);
        const winEnd = Math.min(rd.buf.length, idx + 256);
        if (rd.buf.subarray(winStart, winEnd).indexOf(hexBuf("0fa2")) === -1) continue;
      }
      const loc = locateInPe(pe, idx);
      findings.push({
        category: op.category,
        indicator: op.indicator,
        severity: op.severity,
        encoding: "opcode",
        offset: `0x${idx.toString(16)}`,
        ...(loc.section ? { section: loc.section } : {}),
        note: op.note,
      });
    }
  }

  const byCategory: Record<string, number> = { anti_debug: 0, anti_frida: 0, anti_vm_sandbox: 0, anti_root_tamper: 0 };
  let score = 0;
  for (const f of findings) {
    byCategory[f.category] = (byCategory[f.category] ?? 0) + 1;
    score += f.severity === "high" ? 18 : f.severity === "medium" ? 10 : 4;
  }
  score = Math.min(100, score);

  return {
    ok: true as const,
    tool: "reaplus_anti_analysis_scan",
    path: path.resolve(inputPath),
    summary:
      findings.length > 0
        ? `Found ${findings.length} anti-analysis indicator(s) (score=${score}/100): debug=${byCategory.anti_debug}, frida=${byCategory.anti_frida}, vm=${byCategory.anti_vm_sandbox}, root=${byCategory.anti_root_tamper}.`
        : "No static anti-debug, anti-VM, anti-Frida, or anti-root indicators detected.",
    details: {
      scanned_bytes: rd.buf.length,
      anti_analysis_score: score,
      counts_by_category: byCategory,
      findings,
    },
  };
}

// ---------------------------------------------------------------------------
// 3. reaplus_string_deobfuscate (Stack strings + XOR sweep + ROT + Base64/Hex)
// ---------------------------------------------------------------------------

const HIGH_SIGNAL_MOTIFS = [
  "http://", "https://", "cmd.exe", "powershell", "/bin/sh", "kernel32",
  "ntdll.dll", "VirtualAlloc", "LoadLibrary", "CreateProcess", "Software\\",
  "Mozilla/5.0", "Authorization:", "BEGIN PRIVATE", "ws://", "wss://",
];

function isPrintableAscii(b: number): boolean {
  return b >= 0x20 && b <= 0x7e;
}

function extractPrintableRuns(buf: Buffer, minLen: number, maxOut: number): Array<{ offset: number; text: string }> {
  const out: Array<{ offset: number; text: string }> = [];
  let start = -1;
  for (let i = 0; i <= buf.length; i++) {
    const ok = i < buf.length && isPrintableAscii(buf[i]!);
    if (ok && start === -1) start = i;
    else if (!ok && start !== -1) {
      if (i - start >= minLen) {
        out.push({ offset: start, text: buf.toString("ascii", start, i) });
        if (out.length >= maxOut) break;
      }
      start = -1;
    }
  }
  return out;
}

function parseXorKey(raw: string): Buffer {
  const t = raw.trim();
  if (/^0x[0-9a-f]+$/i.test(t)) {
    const hex = t.slice(2);
    return Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, "hex");
  }
  if (/^[0-9a-f]{2,}$/i.test(t) && t.length % 2 === 0 && t.length <= 64) {
    return Buffer.from(t, "hex");
  }
  return Buffer.from(t, "utf8");
}

function extractStackStrings(buf: Buffer, minLen: number, maxOut: number): Array<{ offset: string; text: string; pattern: string }> {
  const results: Array<{ offset: string; text: string; pattern: string }> = [];
  const cap = Math.min(buf.length, 2 * 1024 * 1024);
  let i = 0;
  // mov byte/word/dword [rbp|rsp + disp8/disp32], imm biçimleri.
  const coz = (p: number): { taban: string; disp: number; imm: Buffer; boy: number } | null => {
    let q = p, genis = 4;
    if (buf[q] === 0x66) { genis = 2; q++; }
    const op = buf[q++];
    if (op === 0xc6 && genis === 4) genis = 1;
    else if (op !== 0xc7) return null;
    const modrm = buf[q++];
    if (modrm === undefined) return null;
    const taban = modrm === 0x45 || modrm === 0x85 ? "rbp" : modrm === 0x44 || modrm === 0x84 ? "rsp" : null;
    if (!taban) return null;
    if (taban === "rsp" && buf[q++] !== 0x24) return null;
    const uzun = modrm === 0x85 || modrm === 0x84;
    if (q + (uzun ? 4 : 1) + genis > cap) return null;
    const disp = uzun ? buf.readInt32LE(q) : buf.readInt8(q);
    q += uzun ? 4 : 1;
    return { taban, disp, imm: buf.subarray(q, q + genis), boy: q + genis - p };
  };
  while (i + 4 < cap && results.length < maxOut) {
    const ilk = coz(i);
    if (!ilk || !isPrintableAscii(ilk.imm[0]!)) { i += 1; continue; }
    const chars: Array<{ disp: number; ch: number }> = [];
    let j = i, bitti = false;
    while (!bitti && j < cap) {
      const m = coz(j);
      if (!m || m.taban !== ilk.taban) break;
      let n = 0;
      while (n < m.imm.length && isPrintableAscii(m.imm[n]!)) n++;
      if (n < m.imm.length && m.imm[n] !== 0) break; // yazdırılamaz sabit: dize değil
      for (let k = 0; k < n; k++) chars.push({ disp: m.disp + k, ch: m.imm[k]! });
      bitti = n < m.imm.length;
      j += m.boy;
    }
    if (chars.length >= minLen) {
      chars.sort((a, b) => a.disp - b.disp);
      results.push({ offset: `0x${i.toString(16)}`, text: String.fromCharCode(...chars.map((c) => c.ch)), pattern: `mov [${ilk.taban}+disp], imm` });
      i = j;
      continue;
    }
    i += 1;
  }
  return results;
}

export function reaplus_string_deobfuscate(
  inputPath: string,
  opts: { max_bytes?: number; min_len?: number; xor_key?: string; max_results?: number } = {},
) {
  const rd = readBounded(inputPath, opts.max_bytes ?? 2 * 1024 * 1024);
  if ("error" in rd) return { ok: false as const, code: "invalid_target", reason: rd.error };

  const minLen = Math.min(Math.max(4, opts.min_len ?? 6), 32);
  const maxResults = Math.min(Math.max(5, opts.max_results ?? 60), 200);

  // 1. Stack strings
  const stackStrings = extractStackStrings(rd.buf, minLen, Math.min(30, maxResults));

  // 2. Explicit multi-byte XOR key if provided
  const explicitXor: Array<{ offset: string; text: string }> = [];
  if (opts.xor_key && opts.xor_key.trim().length > 0) {
    const key = parseXorKey(opts.xor_key);
    if (key.length > 0) {
      const decoded = Buffer.allocUnsafe(rd.buf.length);
      for (let i = 0; i < rd.buf.length; i++) decoded[i] = rd.buf[i]! ^ key[i % key.length]!;
      for (const r of extractPrintableRuns(decoded, minLen, maxResults)) {
        explicitXor.push({ offset: `0x${r.offset.toString(16)}`, text: r.text.slice(0, 200) });
      }
    }
  }

  // 3. Single-byte XOR sweep (0x01..0xFF) hunting high-signal motifs on <= 512 KB slice
  const xorHits: Array<{ key: string; offset: string; motif: string; decoded: string }> = [];
  const sweepBuf = rd.buf.subarray(0, Math.min(rd.buf.length, 512 * 1024));
  const motifBufs = HIGH_SIGNAL_MOTIFS.map((m) => ({ motif: m, raw: Buffer.from(m, "ascii") }));

  for (let k = 1; k <= 255 && xorHits.length < maxResults; k++) {
    for (const { motif, raw } of motifBufs) {
      const enc = Buffer.allocUnsafe(raw.length);
      for (let j = 0; j < raw.length; j++) enc[j] = raw[j]! ^ k;
      const idx = sweepBuf.indexOf(enc);
      if (idx !== -1) {
        // Expand around hit to extract full decoded printable string
        let s = idx;
        while (s > 0 && idx - s < 64 && isPrintableAscii(sweepBuf[s - 1]! ^ k)) s--;
        let e = idx + raw.length;
        while (e < sweepBuf.length && e - s < 180 && isPrintableAscii(sweepBuf[e]! ^ k)) e++;
        const out = Buffer.allocUnsafe(e - s);
        for (let p = s; p < e; p++) out[p - s] = sweepBuf[p]! ^ k;
        xorHits.push({
          key: `0x${k.toString(16).padStart(2, "0")}`,
          offset: `0x${s.toString(16)}`,
          motif,
          decoded: out.toString("ascii"),
        });
        if (xorHits.length >= maxResults) break;
      }
    }
  }

  // 4. Byte-shift (ADD/SUB Caesar ±1..±13) probe for high-signal motifs
  const shiftHits: Array<{ shift: number; offset: string; motif: string; decoded: string }> = [];
  for (const delta of [1, -1, 2, -2, 3, -3, 5, -5, 7, -7, 13, -13]) {
    if (shiftHits.length >= 20) break;
    for (const { motif, raw } of motifBufs.slice(0, 8)) {
      const enc = Buffer.allocUnsafe(raw.length);
      for (let j = 0; j < raw.length; j++) enc[j] = (raw[j]! + delta + 256) & 0xff;
      const idx = sweepBuf.indexOf(enc);
      if (idx !== -1) {
        let s = idx;
        while (s > 0 && idx - s < 48 && isPrintableAscii((sweepBuf[s - 1]! - delta + 256) & 0xff)) s--;
        let e = idx + raw.length;
        while (e < sweepBuf.length && e - s < 160 && isPrintableAscii((sweepBuf[e]! - delta + 256) & 0xff)) e++;
        const out = Buffer.allocUnsafe(e - s);
        for (let p = s; p < e; p++) out[p - s] = (sweepBuf[p]! - delta + 256) & 0xff;
        shiftHits.push({ shift: delta, offset: `0x${s.toString(16)}`, motif, decoded: out.toString("ascii") });
        break;
      }
    }
  }

  // 5. Embedded Base64 strings decoding to printable UTF-8
  const base64Decoded: Array<{ offset: string; encoded_preview: string; decoded: string }> = [];
  const latin = sweepBuf.toString("latin1");
  const b64Re = /[A-Za-z0-9+/]{24,256}={0,2}/g;
  let bm: RegExpExecArray | null;
  while ((bm = b64Re.exec(latin)) !== null && base64Decoded.length < 25) {
    const enc = bm[0];
    if (enc.length % 4 !== 0) continue;
    try {
      const dec = Buffer.from(enc, "base64");
      if (dec.length < 12) continue;
      let printable = 0;
      for (const b of dec) if (isPrintableAscii(b) || b === 9 || b === 10 || b === 13) printable++;
      if (printable / dec.length >= 0.92) {
        const text = dec.toString("utf8").trim();
        if (text.length >= minLen && /[a-zA-Z]{3,}/.test(text)) {
          base64Decoded.push({
            offset: `0x${bm.index.toString(16)}`,
            encoded_preview: enc.slice(0, 40) + (enc.length > 40 ? "..." : ""),
            decoded: text.slice(0, 180),
          });
        }
      }
    } catch { /* ignore */ }
  }

  const totalRecovered = stackStrings.length + explicitXor.length + xorHits.length + shiftHits.length + base64Decoded.length;

  return {
    ok: true as const,
    tool: "reaplus_string_deobfuscate",
    path: path.resolve(inputPath),
    summary: `Recovered ${totalRecovered} obfuscated string(s): stack=${stackStrings.length}, xor_sweep=${xorHits.length}, explicit_xor=${explicitXor.length}, shift=${shiftHits.length}, base64=${base64Decoded.length}.`,
    details: {
      scanned_bytes: rd.buf.length,
      stack_strings: stackStrings,
      xor_sweep_hits: xorHits,
      explicit_xor_strings: explicitXor,
      caesar_shift_hits: shiftHits,
      base64_decoded: base64Decoded,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. reaplus_protobuf_wire_decode (Schemaless Protobuf Wire Decoder + .proto gen)
// ---------------------------------------------------------------------------

interface ProtoField {
  field: number;
  wire_type: number;
  wire_name: string;
  value: unknown;
  inferred_type: string;
  alt?: Record<string, unknown>;
}

function readVarint(buf: Buffer, pos: number): { val: bigint; next: number } | null {
  let result = 0n;
  let shift = 0n;
  let p = pos;
  for (let i = 0; i < 10 && p < buf.length; i++) {
    const b = BigInt(buf[p]!);
    p += 1;
    result |= (b & 0x7fn) << shift;
    if ((b & 0x80n) === 0n) return { val: result, next: p };
    shift += 7n;
  }
  return null;
}

function zigzag64(v: bigint): bigint {
  return (v >> 1n) ^ -(v & 1n);
}

function looksPrintableUtf8(buf: Buffer): string | null {
  if (buf.length === 0) return "";
  const str = buf.toString("utf8");
  if (str.includes("\uFFFD")) return null;
  let ctrl = 0;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 && c !== 9 && c !== 10 && c !== 13) ctrl++;
  }
  return ctrl === 0 ? str : null;
}

export function decodeProtobufBuffer(buf: Buffer, depth = 0, maxDepth = 5): { ok: boolean; fields: ProtoField[]; consumed: number } {
  const fields: ProtoField[] = [];
  let pos = 0;
  while (pos < buf.length && fields.length < 256) {
    const tag = readVarint(buf, pos);
    if (!tag || tag.val === 0n) return { ok: false, fields, consumed: pos };
    const wireType = Number(tag.val & 0x7n);
    const fieldNum = Number(tag.val >> 3n);
    if (fieldNum <= 0 || fieldNum > 536_870_911) return { ok: false, fields, consumed: pos };
    pos = tag.next;

    if (wireType === 0) {
      const v = readVarint(buf, pos);
      if (!v) return { ok: false, fields, consumed: pos };
      pos = v.next;
      const numStr = v.val <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v.val) : v.val.toString();
      fields.push({
        field: fieldNum,
        wire_type: 0,
        wire_name: "varint",
        value: numStr,
        inferred_type: "int64",
        alt: { sint64: zigzag64(v.val).toString(), bool: v.val === 0n ? false : v.val === 1n ? true : undefined },
      });
    } else if (wireType === 1) {
      if (pos + 8 > buf.length) return { ok: false, fields, consumed: pos };
      const u64 = buf.readBigUInt64LE(pos);
      const f64 = buf.readDoubleLE(pos);
      pos += 8;
      fields.push({
        field: fieldNum,
        wire_type: 1,
        wire_name: "fixed64",
        value: u64.toString(),
        inferred_type: Number.isFinite(f64) && Math.abs(f64) > 1e-12 && Math.abs(f64) < 1e12 ? "double" : "fixed64",
        alt: { double: f64 },
      });
    } else if (wireType === 2) {
      const lenV = readVarint(buf, pos);
      if (!lenV) return { ok: false, fields, consumed: pos };
      const len = Number(lenV.val);
      pos = lenV.next;
      if (len < 0 || pos + len > buf.length) return { ok: false, fields, consumed: pos };
      const slice = buf.subarray(pos, pos + len);
      pos += len;

      // Classify: nested message vs UTF-8 string vs raw bytes
      let nested: ProtoField[] | null = null;
      if (depth < maxDepth && slice.length >= 2) {
        const sub = decodeProtobufBuffer(slice, depth + 1, maxDepth);
        if (sub.ok && sub.consumed === slice.length && sub.fields.length > 0) {
          nested = sub.fields;
        }
      }
      const utf8 = looksPrintableUtf8(slice);
      if (utf8 !== null && (nested === null || (utf8.length >= 3 && /^[\x20-\x7e\t\r\n]+$/.test(utf8)))) {
        fields.push({ field: fieldNum, wire_type: 2, wire_name: "length_delimited", value: utf8, inferred_type: "string" });
      } else if (nested !== null) {
        fields.push({ field: fieldNum, wire_type: 2, wire_name: "length_delimited", value: nested, inferred_type: `Message_${fieldNum}` });
      } else {
        fields.push({
          field: fieldNum,
          wire_type: 2,
          wire_name: "length_delimited",
          value: slice.subarray(0, 128).toString("hex") + (slice.length > 128 ? `... (${slice.length}B)` : ""),
          inferred_type: "bytes",
        });
      }
    } else if (wireType === 5) {
      if (pos + 4 > buf.length) return { ok: false, fields, consumed: pos };
      const u32 = buf.readUInt32LE(pos);
      const f32 = buf.readFloatLE(pos);
      pos += 4;
      fields.push({
        field: fieldNum,
        wire_type: 5,
        wire_name: "fixed32",
        value: u32,
        inferred_type: Number.isFinite(f32) && Math.abs(f32) > 1e-6 && Math.abs(f32) < 1e9 ? "float" : "fixed32",
        alt: { float: Number(f32.toPrecision(6)) },
      });
    } else {
      return { ok: false, fields, consumed: pos };
    }
  }
  return { ok: pos === buf.length && fields.length > 0, fields, consumed: pos };
}

function buildProtoSkeleton(fields: ProtoField[], msgName = "DecodedMessage", indent = ""): string {
  const seen = new Map<number, { type: string; repeated: boolean; nested?: ProtoField[] }>();
  for (const f of fields) {
    const prev = seen.get(f.field);
    if (prev) prev.repeated = true;
    else seen.set(f.field, { type: f.inferred_type, repeated: false, nested: Array.isArray(f.value) ? (f.value as ProtoField[]) : undefined });
  }
  const lines = [`${indent}message ${msgName} {`];
  for (const [num, info] of [...seen.entries()].sort((a, b) => a[0] - b[0])) {
    if (info.nested) {
      lines.push(buildProtoSkeleton(info.nested, info.type, `${indent}  `));
    }
    const rep = info.repeated ? "repeated " : "";
    lines.push(`${indent}  ${rep}${info.type} field_${num} = ${num};`);
  }
  lines.push(`${indent}}`);
  return lines.join("\n");
}

export function reaplus_protobuf_wire_decode(
  input: string,
  opts: { encoding?: "auto" | "hex" | "base64" | "file"; offset?: number; length?: number; max_depth?: number } = {},
) {
  let buf: Buffer;
  const enc = opts.encoding ?? "auto";
  try {
    if (enc === "file" || (enc === "auto" && fs.existsSync(input) && fs.statSync(input).isFile())) {
      const full = fs.readFileSync(input);
      const off = Math.max(0, opts.offset ?? 0);
      const len = opts.length ? Math.min(opts.length, full.length - off, 1024 * 1024) : Math.min(full.length - off, 1024 * 1024);
      buf = full.subarray(off, off + len);
    } else {
      const cleaned = input.trim().replace(/^0x/i, "").replace(/[\s:_-]+/g, "");
      if (enc === "hex" || (enc === "auto" && /^[0-9a-f]+$/i.test(cleaned) && cleaned.length % 2 === 0)) {
        buf = Buffer.from(cleaned, "hex");
      } else {
        buf = Buffer.from(input.trim(), "base64");
      }
    }
  } catch (e) {
    return { ok: false as const, code: "invalid_input", reason: e instanceof Error ? e.message : String(e) };
  }

  if (buf.length === 0) return { ok: false as const, code: "invalid_input", reason: "Empty protobuf payload" };

  // Strip optional 5-byte gRPC length-prefix framing (0x00 + 4-byte BE length) if exact match
  let grpcFraming = false;
  if (buf.length > 5 && (buf[0] === 0 || buf[0] === 1) && buf.readUInt32BE(1) === buf.length - 5 && buf[0] === 0) {
    grpcFraming = true;
    buf = buf.subarray(5);
  }

  const decoded = decodeProtobufBuffer(buf, 0, Math.min(Math.max(1, opts.max_depth ?? 5), 10));
  if (!decoded.ok) {
    return {
      ok: false as const,
      code: "parse_error",
      reason: `Not a valid Protobuf wire payload (stopped at byte ${decoded.consumed}/${buf.length}).`,
      details: { partial_fields: decoded.fields, bytes_len: buf.length },
    };
  }

  const protoSkeleton = `syntax = "proto3";\n\n${buildProtoSkeleton(decoded.fields)}`;
  return {
    ok: true as const,
    tool: "reaplus_protobuf_wire_decode",
    summary: `Decoded ${decoded.fields.length} Protobuf field(s) from ${buf.length} bytes${grpcFraming ? " (unwrapped gRPC frame)" : ""}.`,
    details: {
      bytes_len: buf.length,
      grpc_frame_unwrapped: grpcFraming,
      field_count: decoded.fields.length,
      fields: decoded.fields,
      inferred_proto: protoSkeleton,
    },
  };
}

// rea-domains/forensics: Offline APK signature (v1/v2/v3/v3.1), ML model/safe Pickle auditor,
// Python wheel (.whl RECORD SHA-256) & PyInstaller, Windows EVTX parser, and hybrid YARA-X/YARA-Lite scanner.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import { extractX509Names } from "../binary-intel/BinaryIntel.js";
import { pkcs7Certificates } from "../mobile/pkcs7.js";

export const FORENSICS_INTEL_TOOLS = [
  "reaplus_apk_signature",
  "reaplus_model_inspect",
  "reaplus_wheel_inspect",
  "reaplus_evtx_inspect",
  "reaplus_yara_scan",
] as const;

const MAX_READ_BYTES = 32 * 1024 * 1024;
const MAX_ZIP_ENTRY_BYTES = 8 * 1024 * 1024;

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
// Minimal bounded ZIP central-directory reader (handles data descriptors cleanly)
// ---------------------------------------------------------------------------

interface ZipEntry {
  name: string;
  method: number;
  compSize: number;
  uncompSize: number;
  localOffset: number;
}

function findZipEocd(buf: Buffer): { eocdOffset: number; cdOffset: number; cdSize: number; entryCount: number; trailingBytes: number; postCdGap: number } | null {
  const minOff = Math.max(0, buf.length - 65557);
  let fallback: { eocdOffset: number; cdOffset: number; cdSize: number; entryCount: number; trailingBytes: number; postCdGap: number } | null = null;
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      const commentLen = buf.readUInt16LE(i + 20);
      const eocdEnd = i + 22 + commentLen;
      if (eocdEnd > buf.length) continue;
      const entryCount = buf.readUInt16LE(i + 10);
      const cdSize = buf.readUInt32LE(i + 12);
      const cdOffset = buf.readUInt32LE(i + 16);
      if (cdOffset + cdSize <= i) {
        const cand = {
          eocdOffset: i,
          cdOffset,
          cdSize,
          entryCount,
          trailingBytes: buf.length - eocdEnd,
          postCdGap: i - (cdOffset + cdSize),
        };
        if (cand.trailingBytes === 0) return cand;
        if (!fallback) fallback = cand;
      }
    }
  }
  return fallback;
}

function parseZipEntries(buf: Buffer, maxEntries = 2048): { eocdOffset: number; cdOffset: number; trailingBytes: number; postCdGap: number; entries: ZipEntry[] } | null {
  const eocd = findZipEocd(buf);
  if (!eocd) return null;
  const entries: ZipEntry[] = [];
  let p = eocd.cdOffset;
  const end = eocd.cdOffset + eocd.cdSize;
  while (p + 46 <= end && entries.length < maxEntries) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const uncompSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localOffset = buf.readUInt32LE(p + 42);
    if (p + 46 + nameLen + extraLen + commentLen > end) break;
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    entries.push({ name, method, compSize, uncompSize, localOffset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { eocdOffset: eocd.eocdOffset, cdOffset: eocd.cdOffset, trailingBytes: eocd.trailingBytes, postCdGap: eocd.postCdGap, entries };
}

function readZipEntryData(buf: Buffer, e: ZipEntry): Buffer | null {
  if (e.localOffset < 0 || e.localOffset + 30 > buf.length) return null;
  if (buf.readUInt32LE(e.localOffset) !== 0x04034b50) return null;
  const lNameLen = buf.readUInt16LE(e.localOffset + 26);
  const lExtraLen = buf.readUInt16LE(e.localOffset + 28);
  const dataStart = e.localOffset + 30 + lNameLen + lExtraLen;
  if (dataStart + e.compSize > buf.length || e.uncompSize > MAX_ZIP_ENTRY_BYTES) return null;
  const comp = buf.subarray(dataStart, dataStart + e.compSize);
  if (e.method === 0) return Buffer.from(comp);
  if (e.method === 8) {
    try { return inflateRawSync(comp, { maxOutputLength: MAX_ZIP_ENTRY_BYTES }); } catch { return null; }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. reaplus_apk_signature: APK Signature Scheme v1 / v2 / v3 / v3.1 + cert info
// ---------------------------------------------------------------------------

const APK_SIG_MAGIC = Buffer.from("APK Sig Block 42", "ascii");
const APK_V2_ID = 0x7109871a;
const APK_V3_ID = 0xf05368c0;
const APK_V31_ID = 0x1b93ad61;

interface ApkSignerInfo {
  scheme: "v1" | "v2" | "v3" | "v3.1";
  sha256: string | null;
  common_names: string[];
  organizations: string[];
  source: string;
}

function extractApkBlockCerts(blockVal: Buffer, scheme: "v2" | "v3" | "v3.1"): ApkSignerInfo[] {
  // APK v2/v3 signer block layout: length-prefixed signers -> length-prefixed signed_data -> digests, certificates
  const out: ApkSignerInfo[] = [];
  if (blockVal.length < 8) return out;
  const signersLen = blockVal.readUInt32LE(0);
  if (signersLen === 0 || 4 + signersLen > blockVal.length) return out;
  let pos = 4;
  const signersEnd = 4 + signersLen;
  while (pos + 4 <= signersEnd && out.length < 8) {
    const signerLen = blockVal.readUInt32LE(pos);
    pos += 4;
    if (signerLen < 8 || pos + signerLen > signersEnd) break;
    const signer = blockVal.subarray(pos, pos + signerLen);
    pos += signerLen;
    // signed_data is the first length-prefixed field inside signer
    const sdLen = signer.readUInt32LE(0);
    if (sdLen < 8 || 4 + sdLen > signer.length) continue;
    const sd = signer.subarray(4, 4 + sdLen);
    // Inside signed_data: digests (len-prefixed) -> certificates (len-prefixed)
    const digestsLen = sd.readUInt32LE(0);
    const certBlockOff = 4 + digestsLen;
    if (certBlockOff + 4 > sd.length) continue;
    const certsLen = sd.readUInt32LE(certBlockOff);
    let cOff = certBlockOff + 4;
    const certsEnd = Math.min(sd.length, cOff + certsLen);
    while (cOff + 4 <= certsEnd && out.length < 8) {
      const certLen = sd.readUInt32LE(cOff);
      cOff += 4;
      if (certLen <= 0 || cOff + certLen > certsEnd) break;
      const certDer = sd.subarray(cOff, cOff + certLen);
      cOff += certLen;
      const x509 = extractX509Names(certDer);
      out.push({
        scheme,
        sha256: createHash("sha256").update(certDer).digest("hex"),
        common_names: x509.common_names,
        organizations: x509.organizations,
        source: `apk-sig-block-${scheme}`,
      });
    }
  }
  return out;
}

export function reaplus_apk_signature(yol: string) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  const zip = parseZipEntries(buf);
  if (!zip) return engel("geçerli ZIP/APK merkez dizini bulunamadı");

  const schemes = { v1: false, v2: false, v3: false, v31: false };
  const signers: ApkSignerInfo[] = [];
  const anomalies: string[] = [];
  const blockIds: string[] = [];

  // Janus vulnerability indicator: non-ZIP prefix bytes before first local file header
  const firstLocal = zip.entries.reduce((m, e) => Math.min(m, e.localOffset), Number.MAX_SAFE_INTEGER);
  if (firstLocal > 0 && firstLocal < buf.length) {
    anomalies.push(`Non-zero ZIP prefix (${firstLocal} bytes before first entry — check for Janus/DEX prepend)`);
  }
  const unaccountedZipBytes = zip.trailingBytes + zip.postCdGap;
  if (zip.trailingBytes > 0) {
    anomalies.push(`Trailing unaccounted bytes after ZIP EOCD (${zip.trailingBytes} bytes)`);
  }
  if (zip.postCdGap > 0) {
    anomalies.push(`Unaccounted post-CD gap before ZIP EOCD (${zip.postCdGap} bytes)`);
  }

  // Scheme v1 (JAR META-INF/*.RSA|DSA|EC + .SF)
  const metaSf = zip.entries.filter((e) => /^META-INF\/[^/]+\.SF$/i.test(e.name));
  const metaSig = zip.entries.filter((e) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.name));
  if (metaSf.length > 0 && metaSig.length > 0) {
    schemes.v1 = true;
    for (const entry of metaSig.slice(0, 4)) {
      const der = readZipEntryData(buf, entry);
      if (!der) { anomalies.push(`v1 signature block unreadable: ${entry.name}`); continue; }
      // Parmak izi PKCS#7 dosyasının değil, içindeki imzacı sertifikasının özetidir.
      const cert = pkcs7Certificates(der)[0];
      if (!cert) anomalies.push(`v1 signature block has no X.509 certificate: ${entry.name}`);
      const x509 = extractX509Names(cert ?? der);
      signers.push({
        scheme: "v1",
        sha256: cert ? createHash("sha256").update(cert).digest("hex") : null,
        common_names: x509.common_names,
        organizations: x509.organizations,
        source: entry.name,
      });
    }
  }

  // Scheme v2 / v3 / v3.1 (APK Signing Block immediately preceding Central Directory)
  if (zip.cdOffset >= 32) {
    const magicOff = zip.cdOffset - 16;
    if (buf.subarray(magicOff, zip.cdOffset).equals(APK_SIG_MAGIC)) {
      const sizeFooter = Number(buf.readBigUInt64LE(magicOff - 8));
      const blockTotal = sizeFooter + 8;
      const blockStart = zip.cdOffset - blockTotal;
      if (blockStart >= 0 && blockStart + 8 <= magicOff - 8) {
        const sizeHeader = Number(buf.readBigUInt64LE(blockStart));
        if (sizeHeader !== sizeFooter) {
          anomalies.push(`APK Signing Block size header (${sizeHeader}) != footer (${sizeFooter})`);
        }
        let pos = blockStart + 8;
        const pairsEnd = magicOff - 8;
        while (pos + 12 <= pairsEnd) {
          const pairLen = Number(buf.readBigUInt64LE(pos));
          pos += 8;
          if (pairLen < 4 || pos + pairLen > pairsEnd) break;
          const id = buf.readUInt32LE(pos);
          const val = buf.subarray(pos + 4, pos + pairLen);
          pos += pairLen;
          blockIds.push("0x" + id.toString(16));
          if (id === APK_V2_ID) {
            schemes.v2 = true;
            signers.push(...extractApkBlockCerts(val, "v2"));
          } else if (id === APK_V3_ID) {
            schemes.v3 = true;
            signers.push(...extractApkBlockCerts(val, "v3"));
          } else if (id === APK_V31_ID) {
            schemes.v31 = true;
            signers.push(...extractApkBlockCerts(val, "v3.1"));
          }
        }
      } else {
        anomalies.push("APK Signing Block magic found but declared size out of bounds");
      }
    }
  }

  const activeSchemes = [
    ...(schemes.v1 ? ["v1"] : []),
    ...(schemes.v2 ? ["v2"] : []),
    ...(schemes.v3 ? ["v3"] : []),
    ...(schemes.v31 ? ["v3.1"] : []),
  ];
  if (schemes.v1 && !schemes.v2 && !schemes.v3 && !schemes.v31) {
    anomalies.push("APK uses v1 (JAR) signing only; vulnerable to Janus on older Android if unhardened");
  }

  const certificates = [...new Set(signers.map((x) => x.sha256).filter((x): x is string => x !== null))];
  return {
    ok: true as const,
    tool: "reaplus_apk_signature" as const,
    summary: `APK signatures=${activeSchemes.length ? activeSchemes.join("+") : "unsigned"} certificates=${certificates.length} anomalies=${anomalies.length}`,
    details: {
      signed: activeSchemes.length > 0,
      schemes,
      active_schemes: activeSchemes,
      signing_block_ids: blockIds,
      signers,
      certificate_sha256: certificates,
      // Yalnız yapı okunur: imza ve özet zinciri kriptografik olarak DOĞRULANMAZ.
      cryptographically_verified: false,
      anomalies,
      unaccounted_zip_bytes: unaccountedZipBytes,
      entry_count: zip.entries.length,
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 2. reaplus_model_inspect: GGUF / Safetensors / Safe Static Pickle Auditor
// ---------------------------------------------------------------------------

const DANGEROUS_PICKLE_MODULES = new Set([
  "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "sys",
  "importlib", "runpy", "pty", "shutil", "socket", "urllib", "http",
  "webbrowser", "ctypes", "marshal", "code", "types", "commands", "popen2",
]);

const DANGEROUS_PICKLE_FUNCS = new Set([
  "system", "popen", "exec", "eval", "compile", "__import__", "Popen",
  "call", "check_call", "check_output", "run", "spawn", "execv", "execve",
  "execl", "fork", "loads", "load", "urlopen", "open",
]);

function walkPickleStatic(data: Buffer): {
  protocol: number | null;
  imports: Array<{ module: string; name: string; dangerous: boolean }>;
  reduce_count: number;
  build_count: number;
  risk: "critical" | "high" | "clean";
  findings: string[];
} {
  let protocol: number | null = null;
  const imports: Array<{ module: string; name: string; dangerous: boolean }> = [];
  const strStack: string[] = [];
  let reduceCount = 0;
  let buildCount = 0;

  const pushStr = (s: string) => {
    strStack.push(s);
    if (strStack.length > 64) strStack.shift();
  };
  const recordImport = (mod: string, name: string) => {
    const dangerous = DANGEROUS_PICKLE_MODULES.has(mod) || DANGEROUS_PICKLE_FUNCS.has(name);
    if (imports.length < 256) imports.push({ module: mod, name, dangerous });
  };
  const readLine = (pos: number): { text: string; next: number } | null => {
    const nl = data.indexOf(0x0a, pos);
    if (nl < 0) return null;
    return { text: data.subarray(pos, nl).toString("utf8").replace(/\r$/, ""), next: nl + 1 };
  };

  let i = 0;
  let ops = 0;
  while (i < data.length && ops < 200_000) {
    ops++;
    const op = data[i++]!;
    if (op === 0x2e) break; // STOP '.'
    if (op === 0x80 && i < data.length) { // PROTO
      protocol = data[i++]!;
    } else if (op === 0x95 && i + 8 <= data.length) { // FRAME
      i += 8;
    } else if (op === 0x63) { // GLOBAL 'c': module\nname\n
      const l1 = readLine(i);
      if (!l1) break;
      const l2 = readLine(l1.next);
      if (!l2) break;
      recordImport(l1.text, l2.text);
      i = l2.next;
    } else if (op === 0x93) { // STACK_GLOBAL
      const name = strStack.pop() ?? "";
      const mod = strStack.pop() ?? "";
      if (mod || name) recordImport(mod, name);
    } else if (op === 0x8c && i < data.length) { // SHORT_BINUNICODE
      const len = data[i++]!;
      if (i + len > data.length) break;
      pushStr(data.subarray(i, i + len).toString("utf8"));
      i += len;
    } else if (op === 0x8d && i + 8 <= data.length) { // BINUNICODE8
      const len = Number(data.readBigUInt64LE(i)); i += 8;
      if (len < 0 || i + len > data.length) break;
      if (len <= 256) pushStr(data.subarray(i, i + len).toString("utf8"));
      i += len;
    } else if (op === 0x58 && i + 4 <= data.length) { // BINUNICODE 'X'
      const len = data.readUInt32LE(i); i += 4;
      if (i + len > data.length) break;
      if (len <= 256) pushStr(data.subarray(i, i + len).toString("utf8"));
      i += len;
    } else if (op === 0x55 && i < data.length) { // SHORT_BINSTRING 'U'
      const len = data[i++]!;
      if (i + len > data.length) break;
      pushStr(data.subarray(i, i + len).toString("latin1"));
      i += len;
    } else if (op === 0x54 && i + 4 <= data.length) { // BINSTRING 'T'
      const len = data.readUInt32LE(i); i += 4;
      if (i + len > data.length) break;
      if (len <= 256) pushStr(data.subarray(i, i + len).toString("latin1"));
      i += len;
    } else if (op === 0x53 || op === 0x56 || op === 0x49 || op === 0x4c || op === 0x46 || op === 0x69 || op === 0x6f) {
      // Text line-terminated opcodes (STRING, UNICODE, INT, LONG, FLOAT, INST, OBJ)
      const l = readLine(i);
      if (!l) break;
      if (op === 0x53 || op === 0x56) pushStr(l.text.replace(/^['"]|['"]$/g, ""));
      if (op === 0x69) { // INST module\nname\n
        const l2 = readLine(l.next);
        if (!l2) break;
        recordImport(l.text, l2.text);
        i = l2.next;
        continue;
      }
      i = l.next;
    } else if (op === 0x52) { // REDUCE 'R'
      reduceCount++;
    } else if (op === 0x62) { // BUILD 'b'
      buildCount++;
    } else if (op === 0x4a || op === 0x72 || op === 0x42) { // BININT, LONG_BINPUT, BINBYTES
      if (op === 0x42) {
        if (i + 4 > data.length) break;
        const len = data.readUInt32LE(i); i += 4 + len;
      } else {
        i += 4;
      }
    } else if (op === 0x4d || op === 0x6a) { // BININT2, LONG_BINGET
      i += 2;
    } else if (op === 0x4b || op === 0x68 || op === 0x71 || op === 0x43) { // BININT1, BINGET, BINPUT, SHORT_BINBYTES
      if (op === 0x43) {
        if (i >= data.length) break;
        const len = data[i++]!;
        i += len;
      } else {
        i += 1;
      }
    } else if (op === 0x47) { // BINFLOAT
      i += 8;
    }
    // Single-byte stack ops (EMPTY_DICT, MARK, TUPLE, TUPLE1/2/3, MEMOIZE, SETITEM, etc.) need no extra advance
  }

  const dangerousImports = imports.filter((imp) => imp.dangerous);
  const findings: string[] = dangerousImports.map((d) => `Dangerous pickle global: ${d.module}.${d.name}`);
  const risk: "critical" | "high" | "clean" =
    dangerousImports.length > 0 && (reduceCount > 0 || buildCount > 0)
      ? "critical"
      : dangerousImports.length > 0
        ? "high"
        : "clean";

  return { protocol, imports, reduce_count: reduceCount, build_count: buildCount, risk, findings };
}

export function reaplus_model_inspect(yol: string) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  // 1. GGUF format ("GGUF" magic)
  if (buf.length >= 24 && buf.subarray(0, 4).toString("ascii") === "GGUF") {
    const version = buf.readUInt32LE(4);
    const tensorCount = Number(buf.readBigUInt64LE(8));
    const kvCount = Number(buf.readBigUInt64LE(16));
    const kvKeys: string[] = [];
    let pos = 24;
    for (let k = 0; k < Math.min(kvCount, 32) && pos + 12 <= buf.length; k++) {
      const kLen = Number(buf.readBigUInt64LE(pos)); pos += 8;
      if (kLen <= 0 || kLen > 256 || pos + kLen + 4 > buf.length) break;
      const key = buf.subarray(pos, pos + kLen).toString("utf8"); pos += kLen;
      const vType = buf.readUInt32LE(pos); pos += 4;
      kvKeys.push(key);
      // Advance over scalar or string value types
      const scalarSizes: Record<number, number> = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 };
      if (vType in scalarSizes) {
        pos += scalarSizes[vType]!;
      } else if (vType === 8 && pos + 8 <= buf.length) {
        const sLen = Number(buf.readBigUInt64LE(pos)); pos += 8 + sLen;
      } else {
        break; // Stop walking after complex array type
      }
    }
    return {
      ok: true as const,
      tool: "reaplus_model_inspect" as const,
      summary: `GGUF v${version} tensors=${tensorCount} kv_pairs=${kvCount} risk=clean`,
      details: {
        format: "gguf",
        version,
        tensor_count: tensorCount,
        kv_count: kvCount,
        metadata_keys: kvKeys,
        risk: "clean" as const,
        findings: [] as string[],
        truncated,
        file_size: size,
      },
    };
  }

  // 2. Safetensors format (8-byte LE header length followed by JSON object starting with '{')
  if (buf.length >= 10) {
    const headerLenBig = buf.readBigUInt64LE(0);
    if (headerLenBig >= 2n && headerLenBig <= BigInt(Math.min(16 * 1024 * 1024, buf.length - 8)) && buf[8] === 0x7b) {
      const headerLen = Number(headerLenBig);
      try {
        const header = JSON.parse(buf.subarray(8, 8 + headerLen).toString("utf8")) as Record<string, unknown>;
        const metadata = (header.__metadata__ && typeof header.__metadata__ === "object") ? header.__metadata__ : null;
        const tensorNames = Object.keys(header).filter((k) => k !== "__metadata__");
        const dtypes = new Set<string>();
        let totalParams = 0;
        for (const name of tensorNames.slice(0, 1000)) {
          const t = header[name] as { dtype?: string; shape?: number[] } | undefined;
          if (typeof t?.dtype === "string") dtypes.add(t.dtype);
          if (Array.isArray(t?.shape)) {
            totalParams += t.shape.reduce((a, b) => a * (typeof b === "number" ? b : 1), 1);
          }
        }
        return {
          ok: true as const,
          tool: "reaplus_model_inspect" as const,
          summary: `Safetensors tensors=${tensorNames.length} dtypes=${[...dtypes].join(",") || "none"} risk=clean`,
          details: {
            format: "safetensors",
            header_bytes: headerLen,
            tensor_count: tensorNames.length,
            dtypes: [...dtypes],
            estimated_parameters: totalParams,
            sample_tensors: tensorNames.slice(0, 20),
            metadata,
            risk: "clean" as const,
            findings: [] as string[],
            truncated,
            file_size: size,
          },
        };
      } catch { /* not safetensors */ }
    }
  }

  // 3. PyTorch ZIP archive (contains data.pkl / *.pkl)
  const zip = parseZipEntries(buf);
  if (zip) {
    const pklEntries = zip.entries.filter((e) => /\.pkl$/i.test(e.name) || e.name.endsWith("data.pkl"));
    if (pklEntries.length > 0) {
      const allImports: Array<{ entry: string; module: string; name: string; dangerous: boolean }> = [];
      const findings: string[] = [];
      let risk: "critical" | "high" | "clean" = "clean";
      for (const e of pklEntries.slice(0, 8)) {
        const pklData = readZipEntryData(buf, e);
        if (!pklData) continue;
        const w = walkPickleStatic(pklData);
        for (const imp of w.imports) allImports.push({ entry: e.name, ...imp });
        for (const f of w.findings) findings.push(`[${e.name}] ${f}`);
        if (w.risk === "critical") risk = "critical";
        else if (w.risk === "high" && risk === "clean") risk = "high";
      }
      return {
        ok: true as const,
        tool: "reaplus_model_inspect" as const,
        summary: `PyTorch ZIP pickle_files=${pklEntries.length} imports=${allImports.length} risk=${risk}`,
        details: {
          format: "pytorch-zip",
          entry_count: zip.entries.length,
          pickle_files: pklEntries.map((e) => e.name),
          imports: allImports.slice(0, 128),
          risk,
          findings,
          truncated,
          file_size: size,
        },
      };
    }
  }

  // 4. Raw Python Pickle stream (Protocol 2-5: 0x80 0x02..0x05, or Protocol 0 starting with 'c'/'('/'}'/']')
  const isProto2Plus = buf.length >= 2 && buf[0] === 0x80 && buf[1]! >= 2 && buf[1]! <= 5;
  const isProto0 = buf.length >= 4 && (buf[0] === 0x63 || buf[0] === 0x28 || buf[0] === 0x7d) && buf.includes(0x2e);
  if (isProto2Plus || isProto0) {
    const w = walkPickleStatic(buf);
    return {
      ok: true as const,
      tool: "reaplus_model_inspect" as const,
      summary: `Raw Pickle proto=${w.protocol ?? 0} imports=${w.imports.length} reduce=${w.reduce_count} risk=${w.risk}`,
      details: {
        format: "pickle",
        protocol: w.protocol ?? 0,
        imports: w.imports.slice(0, 128),
        reduce_count: w.reduce_count,
        build_count: w.build_count,
        risk: w.risk,
        findings: w.findings,
        truncated,
        file_size: size,
      },
    };
  }

  // 5. ONNX Runtime FlatBuffers (.ort: "ORTM" at offset 4)
  if (buf.length >= 16 && buf.subarray(4, 8).toString("ascii") === "ORTM") {
    return {
      ok: true as const,
      tool: "reaplus_model_inspect" as const,
      summary: `ONNX Runtime (.ort FlatBuffers ORTM) size=${size} risk=clean`,
      details: {
        format: "onnx-runtime-ort",
        magic: "ORTM",
        risk: "clean" as const,
        findings: [] as string[],
        truncated,
        file_size: size,
      },
    };
  }

  // 6. ONNX Protobuf ModelProto (.onnx)
  const onnx = parseOnnxModelProto(buf);
  if (onnx) {
    return {
      ok: true as const,
      tool: "reaplus_model_inspect" as const,
      summary: `ONNX ir_version=${onnx.ir_version ?? "?"} producer=${onnx.producer_name ?? "unknown"} nodes=${onnx.graph_node_count} initializers=${onnx.graph_initializer_count} risk=clean`,
      details: {
        format: "onnx",
        ...onnx,
        risk: "clean" as const,
        findings: [] as string[],
        truncated,
        file_size: size,
      },
    };
  }

  return engel("tanınan ML model veya Pickle biçimi değil (GGUF / Safetensors / PyTorch ZIP / Pickle / ONNX / ORT beklenir)");
}

function readProtobufVarint(buf: Buffer, state: { pos: number }, end: number): bigint | null {
  let result = 0n;
  let shift = 0n;
  while (state.pos < end && shift <= 63n) {
    const b = buf[state.pos++]!;
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return result;
    shift += 7n;
  }
  return null;
}

function parseOnnxModelProto(buf: Buffer): {
  ir_version: number | null;
  producer_name: string | null;
  producer_version: string | null;
  domain: string | null;
  model_version: number | null;
  graph_name: string | null;
  graph_node_count: number;
  graph_initializer_count: number;
} | null {
  if (buf.length < 4) return null;
  const state = { pos: 0 };
  const end = Math.min(buf.length, 8 * 1024 * 1024);
  let irVersion: number | null = null;
  let producerName: string | null = null;
  let producerVersion: string | null = null;
  let domain: string | null = null;
  let modelVersion: number | null = null;
  let graphName: string | null = null;
  let graphNodes = 0;
  let graphInitializers = 0;
  let validFields = 0;

  while (state.pos < end && validFields < 64) {
    const tag = readProtobufVarint(buf, state, end);
    if (tag === null || tag === 0n) return null;
    const fieldNum = Number(tag >> 3n);
    const wireType = Number(tag & 7n);
    if (fieldNum < 1 || fieldNum > 32) return null;

    if (wireType === 0) {
      const val = readProtobufVarint(buf, state, end);
      if (val === null) return null;
      if (fieldNum === 1) irVersion = Number(val);
      else if (fieldNum === 5) modelVersion = Number(val);
      validFields++;
    } else if (wireType === 2) {
      const lenBig = readProtobufVarint(buf, state, end);
      if (lenBig === null) return null;
      const len = Number(lenBig);
      if (len < 0 || state.pos + len > buf.length) return null;
      const sliceEnd = state.pos + len;
      if (fieldNum === 2) producerName = buf.subarray(state.pos, sliceEnd).toString("utf8");
      else if (fieldNum === 3) producerVersion = buf.subarray(state.pos, sliceEnd).toString("utf8");
      else if (fieldNum === 4) domain = buf.subarray(state.pos, sliceEnd).toString("utf8");
      else if (fieldNum === 7) {
        // Walk GraphProto shallowly to count nodes (field 1) & initializers (field 5) and read name (field 2)
        const gs = { pos: state.pos };
        const gEnd = Math.min(sliceEnd, state.pos + 2 * 1024 * 1024);
        while (gs.pos < gEnd) {
          const gtag = readProtobufVarint(buf, gs, gEnd);
          if (gtag === null) break;
          const gf = Number(gtag >> 3n);
          const gw = Number(gtag & 7n);
          if (gw === 0) {
            if (readProtobufVarint(buf, gs, gEnd) === null) break;
          } else if (gw === 2) {
            const gl = readProtobufVarint(buf, gs, gEnd);
            if (gl === null) break;
            const glen = Number(gl);
            if (glen < 0 || gs.pos + glen > sliceEnd) break;
            if (gf === 1) graphNodes++;
            else if (gf === 2 && !graphName) graphName = buf.subarray(gs.pos, gs.pos + glen).toString("utf8");
            else if (gf === 5) graphInitializers++;
            gs.pos += glen;
          } else if (gw === 1) {
            gs.pos += 8;
          } else if (gw === 5) {
            gs.pos += 4;
          } else {
            break;
          }
        }
      }
      state.pos = sliceEnd;
      validFields++;
    } else if (wireType === 1) {
      if (state.pos + 8 > end) return null;
      state.pos += 8;
      validFields++;
    } else if (wireType === 5) {
      if (state.pos + 4 > end) return null;
      state.pos += 4;
      validFields++;
    } else {
      return null;
    }
  }

  // Require credible ONNX ModelProto markers (ir_version in 1..20 plus producer or graph)
  if (irVersion === null || irVersion < 1 || irVersion > 20) return null;
  if (!producerName && graphNodes === 0 && graphInitializers === 0 && !graphName) return null;
  return {
    ir_version: irVersion,
    producer_name: producerName,
    producer_version: producerVersion,
    domain,
    model_version: modelVersion,
    graph_name: graphName,
    graph_node_count: graphNodes,
    graph_initializer_count: graphInitializers,
  };
}

// ---------------------------------------------------------------------------
// 3. reaplus_wheel_inspect: Python .whl (RECORD SHA-256 verification) & PyInstaller
// ---------------------------------------------------------------------------

const PYINSTALLER_MAGIC = Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]);

export function reaplus_wheel_inspect(yol: string) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  // Check PyInstaller CArchive cookie (usually near end of binary)
  const meiIdx = buf.lastIndexOf(PYINSTALLER_MAGIC);
  if (meiIdx >= 0 && meiIdx + 24 <= buf.length) {
    const pkgLen = buf.readUInt32BE(meiIdx + 8);
    const tocOffset = buf.readUInt32BE(meiIdx + 12);
    const tocLen = buf.readUInt32BE(meiIdx + 16);
    const pyver = buf.readUInt32BE(meiIdx + 20);
    const cookieSize = meiIdx + 88 <= buf.length && buf[meiIdx + 24] !== 0 ? 88 : 24;
    const pkgStart = meiIdx + cookieSize - pkgLen;
    const entries: Array<{ name: string; typecode: string; size: number; compressed_size: number; offset: number }> = [];
    let accountedBytes = 0;
    if (pkgStart >= 0 && pkgStart + tocOffset + tocLen <= buf.length && tocLen <= 4 * 1024 * 1024) {
      let p = pkgStart + tocOffset;
      const end = p + tocLen;
      const coveredSpans: Array<[number, number]> = [];
      while (p + 18 <= end && entries.length < 512) {
        const entryLen = buf.readUInt32BE(p);
        if (entryLen < 18 || p + entryLen > end) break;
        const dpos = buf.readUInt32BE(p + 4);
        const dlen = buf.readUInt32BE(p + 8);
        const ulen = buf.readUInt32BE(p + 12);
        const typecode = String.fromCharCode(buf[p + 17]!);
        const name = buf.subarray(p + 18, p + entryLen).toString("utf8").replace(/\0+$/, "");
        entries.push({ name, typecode, size: ulen, compressed_size: dlen, offset: dpos });
        if (dlen > 0) coveredSpans.push([dpos, dpos + dlen]);
        p += entryLen;
      }
      // Merge covered archive byte intervals to account for bytes omitted from PyInstaller TOC (#19732)
      coveredSpans.sort((a, b) => a[0] - b[0]);
      let curS = -1, curE = -1;
      for (const [s, e] of coveredSpans) {
        if (s > curE) {
          if (curE > curS) accountedBytes += curE - curS;
          curS = s; curE = e;
        } else if (e > curE) {
          curE = e;
        }
      }
      if (curE > curS) accountedBytes += curE - curS;
    }
    const dataRegionBytes = Math.max(0, pkgLen - tocLen - cookieSize);
    const unaccountedArchiveBytes = Math.max(0, dataRegionBytes - accountedBytes);
    const hasPyz315 = pyver >= 315 || (buf.includes(Buffer.from("PYZ\0", "ascii")) && pyver >= 314);
    return {
      ok: true as const,
      tool: "reaplus_wheel_inspect" as const,
      summary: `PyInstaller pyver=${pyver} entries=${entries.length} unaccounted=${unaccountedArchiveBytes}B${hasPyz315 ? " pyz315_compat=yes" : ""}`,
      details: {
        format: "pyinstaller",
        python_version: pyver,
        pyz_315_detected: hasPyz315,
        archive_length: pkgLen,
        toc_accounted_bytes: accountedBytes,
        unaccounted_archive_bytes: unaccountedArchiveBytes,
        coverage: unaccountedArchiveBytes === 0 ? "complete" : "partial_unaccounted",
        entries,
        truncated,
        file_size: size,
      },
    };
  }

  // Python Wheel (.whl ZIP)
  const zip = parseZipEntries(buf);
  if (!zip) return engel("geçerli Python wheel (.whl) veya PyInstaller arşivi değil");

  const metaEntry = zip.entries.find((e) => /\.dist-info\/METADATA$/i.test(e.name));
  const wheelEntry = zip.entries.find((e) => /\.dist-info\/WHEEL$/i.test(e.name));
  const recordEntry = zip.entries.find((e) => /\.dist-info\/RECORD$/i.test(e.name));
  if (!metaEntry && !wheelEntry && !recordEntry) {
    return engel("ZIP dosyasında .dist-info/METADATA|WHEEL|RECORD bulunamadı (wheel değil)");
  }

  const parseKv = (text: string): Record<string, string[]> => {
    const out: Record<string, string[]> = {};
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim()) break; // stop at body
      const idx = line.indexOf(":");
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      (out[k] ??= []).push(v);
    }
    return out;
  };

  const metadata = metaEntry ? parseKv((readZipEntryData(buf, metaEntry) ?? Buffer.alloc(0)).toString("utf8")) : {};
  const wheelInfo = wheelEntry ? parseKv((readZipEntryData(buf, wheelEntry) ?? Buffer.alloc(0)).toString("utf8")) : {};
  const nativeExtensions = zip.entries
    .map((e) => e.name)
    .filter((n) => /\.(pyd|so|dylib|dll)$/i.test(n));

  // Verify RECORD SHA-256 digests and declared decimal sizes
  const verified: string[] = [];
  const mismatched: Array<{ file: string; expected: string; actual: string }> = [];
  const sizeMismatches: Array<{ file: string; declared_size: number; actual_size: number }> = [];
  const missingInZip: string[] = [];
  const recordListed = new Set<string>();
  const entryMap = new Map(zip.entries.map((e) => [e.name, e]));

  if (recordEntry) {
    const recText = (readZipEntryData(buf, recordEntry) ?? Buffer.alloc(0)).toString("utf8");
    for (const line of recText.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const parts = trimmed.split(",");
      const fname = parts[0] ?? "";
      const hashSpec = parts[1] ?? "";
      const sizeSpec = (parts[2] ?? "").trim();
      if (!fname) continue;
      recordListed.add(fname);
      if (fname === recordEntry.name) continue; // RECORD does not hash itself
      const ze = entryMap.get(fname);
      if (!ze) {
        missingInZip.push(fname);
        continue;
      }
      if (/^\d+$/.test(sizeSpec)) {
        const declaredSize = Number(sizeSpec);
        if (declaredSize !== ze.uncompSize) {
          sizeMismatches.push({ file: fname, declared_size: declaredSize, actual_size: ze.uncompSize });
        }
      }
      if (hashSpec.startsWith("sha256=")) {
        const expected = hashSpec.slice(7);
        const data = readZipEntryData(buf, ze);
        if (data) {
          const actual = createHash("sha256").update(data).digest("base64url");
          if (actual === expected) verified.push(fname);
          else mismatched.push({ file: fname, expected, actual });
        }
      }
    }
  }
  const unlisted = recordEntry
    ? zip.entries.map((e) => e.name).filter((n) => !recordListed.has(n) && n !== recordEntry.name)
    : [];
  const unaccountedZipBytes = zip.trailingBytes + zip.postCdGap;

  return {
    ok: true as const,
    tool: "reaplus_wheel_inspect" as const,
    summary: `wheel ${metadata.Name?.[0] ?? "unknown"}==${metadata.Version?.[0] ?? "?"} verified=${verified.length} mismatched=${mismatched.length} size_mismatches=${sizeMismatches.length} native=${nativeExtensions.length}`,
    details: {
      format: "python-wheel",
      name: metadata.Name?.[0] ?? null,
      version: metadata.Version?.[0] ?? null,
      requires_dist: metadata["Requires-Dist"] ?? [],
      wheel_tags: wheelInfo.Tag ?? [],
      entry_count: zip.entries.length,
      unaccounted_zip_bytes: unaccountedZipBytes,
      native_extensions: nativeExtensions,
      record_verification: {
        has_record: Boolean(recordEntry),
        verified_count: verified.length,
        mismatched,
        size_mismatches: sizeMismatches,
        missing_in_archive: missingInZip,
        unlisted_in_record: unlisted,
      },
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. reaplus_evtx_inspect: Windows Event Log (.evtx) binary inspector
// ---------------------------------------------------------------------------

const EVTX_FILE_MAGIC = Buffer.from("ElfFile\0", "ascii");
const EVTX_CHUNK_MAGIC = Buffer.from("ElfChnk\0", "ascii");
const EVTX_CHUNK_SIZE = 65536;
const FILETIME_EPOCH_DIFF = 116444736000000000n;

function filetimeToIso(ft: bigint): string | null {
  if (ft <= FILETIME_EPOCH_DIFF) return null;
  const ms = Number((ft - FILETIME_EPOCH_DIFF) / 10000n);
  if (!Number.isFinite(ms) || ms < 0 || ms > 8_640_000_000_000_000) return null;
  try { return new Date(ms).toISOString(); } catch { return null; }
}

const SECURITY_EVENT_LABELS: Record<number, string> = {
  1: "Sysmon Process Create",
  1102: "Audit Log Cleared",
  4104: "PowerShell Script Block",
  4624: "Successful Logon",
  4625: "Failed Logon",
  4648: "Explicit Credential Logon",
  4672: "Special Privileges Assigned",
  4688: "New Process Created",
  4697: "Service Installed (Security)",
  4698: "Scheduled Task Created",
  4720: "User Account Created",
  7045: "Service Installed (System)",
};

// Kubernetes audit.k8s.io/v1 Event JSONL/JSON inspector preserving exact source ranges & original timestamp text (#19309)
export function parseK8sAuditLog(text: string, maxEvents = 100): Record<string, unknown> | null {
  const lines = text.split(/\r?\n/);
  const events: Array<{
    audit_id: string | null;
    stage: string | null;
    verb: string | null;
    user: string | null;
    resource: string | null;
    namespace: string | null;
    status_code: number | null;
    request_received_timestamp_raw: string | null;
    stage_timestamp_raw: string | null;
    source_range: { line: number; byte_start: number; byte_end: number };
    security_flags: string[];
  }> = [];

  let byteCursor = 0;
  let parsedK8s = 0;
  const stageCounts: Record<string, number> = {};
  const securityFindings: Array<{ audit_id: string | null; flag: string; line: number }> = [];

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    const lineBytes = Buffer.byteLength(rawLine, "utf8");
    const byteStart = byteCursor;
    const byteEnd = byteStart + lineBytes;
    byteCursor = byteEnd + 1; // +\n

    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("{")) continue;
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }
    const apiVer = typeof obj.apiVersion === "string" ? obj.apiVersion : "";
    const kind = typeof obj.kind === "string" ? obj.kind : "";
    if (!apiVer.startsWith("audit.k8s.io/") && !(kind === "Event" && typeof obj.stage === "string")) continue;

    parsedK8s++;
    const stage = typeof obj.stage === "string" ? obj.stage : null;
    if (stage) stageCounts[stage] = (stageCounts[stage] ?? 0) + 1;
    const auditId = typeof obj.auditID === "string" ? obj.auditID : null;
    const verb = typeof obj.verb === "string" ? obj.verb : null;
    const userObj = (obj.user && typeof obj.user === "object" ? obj.user : null) as Record<string, unknown> | null;
    const username = typeof userObj?.username === "string" ? userObj.username : null;
    const objRef = (obj.objectRef && typeof obj.objectRef === "object" ? obj.objectRef : null) as Record<string, unknown> | null;
    const resource = typeof objRef?.resource === "string" ? objRef.resource : null;
    const namespace = typeof objRef?.namespace === "string" ? objRef.namespace : null;
    const respStatus = (obj.responseStatus && typeof obj.responseStatus === "object" ? obj.responseStatus : null) as Record<string, unknown> | null;
    const statusCode = typeof respStatus?.code === "number" ? respStatus.code : null;
    // Preserve original unnormalized timestamp text verbatim (#19309)
    const reqTsRaw = typeof obj.requestReceivedTimestamp === "string" ? obj.requestReceivedTimestamp : null;
    const stageTsRaw = typeof obj.stageTimestamp === "string" ? obj.stageTimestamp : null;

    const flags: string[] = [];
    if (resource === "secrets" && (verb === "get" || verb === "list" || verb === "watch")) flags.push("secret_access");
    if (resource === "clusterrolebindings" || resource === "rolebindings") flags.push("rbac_modification");
    if (objRef?.subresource === "exec" || objRef?.subresource === "attach") flags.push("pod_exec_or_attach");
    if (username === "system:anonymous") flags.push("anonymous_user");
    for (const f of flags) {
      if (securityFindings.length < 64) securityFindings.push({ audit_id: auditId, flag: f, line: i + 1 });
    }

    if (events.length < maxEvents) {
      events.push({
        audit_id: auditId,
        stage,
        verb,
        user: username,
        resource,
        namespace,
        status_code: statusCode,
        request_received_timestamp_raw: reqTsRaw,
        stage_timestamp_raw: stageTsRaw,
        source_range: { line: i + 1, byte_start: byteStart, byte_end: byteEnd },
        security_flags: flags,
      });
    }
  }

  if (parsedK8s === 0) return null;
  return {
    format: "kubernetes_audit_log",
    total_events: parsedK8s,
    stage_counts: stageCounts,
    security_findings: securityFindings,
    events,
  };
}

export function reaplus_evtx_inspect(yol: string, limit = 100) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  if (buf.length < 4096 || !buf.subarray(0, 8).equals(EVTX_FILE_MAGIC)) {
    // Also support Kubernetes audit.k8s.io/v1 JSONL logs (#19309)
    const trimmed = buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)).toString("utf8");
    const k8s = parseK8sAuditLog(trimmed, Math.min(Math.max(1, Math.trunc(limit) || 100), 1000));
    if (k8s) {
      return {
        ok: true as const,
        tool: "reaplus_evtx_inspect" as const,
        summary: `K8s Audit Log: ${k8s.total_events} event(s), ${(k8s.security_findings as unknown[]).length} security hit(s)`,
        details: { ...k8s, truncated, file_size: size },
      };
    }
    return engel("geçerli Windows EVTX veya Kubernetes audit log dosyası değil");
  }

  const firstChunkNum = Number(buf.readBigUInt64LE(8));
  const lastChunkNum = Number(buf.readBigUInt64LE(16));
  const nextRecordId = Number(buf.readBigUInt64LE(24));
  const headerSize = buf.readUInt32LE(32);
  const minorVer = buf.readUInt16LE(36);
  const majorVer = buf.readUInt16LE(38);
  const chunkCountHeader = buf.readUInt16LE(42);
  const flags = buf.readUInt32LE(120);

  const maxRecords = Math.min(Math.max(1, Math.trunc(limit) || 100), 1000);
  let chunksParsed = 0;
  let totalRecords = 0;
  let firstTs: string | null = null;
  let lastTs: string | null = null;
  const records: Array<{ record_id: number; timestamp: string | null; size: number; strings: string[] }> = [];
  const securityHits: Array<{ event_id: number; label: string; record_id: number }> = [];

  for (let chunkOff = 4096; chunkOff + 512 <= buf.length; chunkOff += EVTX_CHUNK_SIZE) {
    if (!buf.subarray(chunkOff, chunkOff + 8).equals(EVTX_CHUNK_MAGIC)) continue;
    chunksParsed++;
    const freeSpaceOff = Math.min(buf.readUInt32LE(chunkOff + 48), EVTX_CHUNK_SIZE);
    let recOff = chunkOff + 512;
    const chunkEnd = Math.min(chunkOff + freeSpaceOff, buf.length);
    while (recOff + 24 <= chunkEnd) {
      // Event record signature: 0x2a 0x2a 0x00 0x00 ("**\0\0")
      if (buf.readUInt32LE(recOff) !== 0x00002a2a) break;
      const recSize = buf.readUInt32LE(recOff + 4);
      if (recSize < 28 || recOff + recSize > chunkEnd) break;
      const recId = Number(buf.readBigUInt64LE(recOff + 8));
      const ts = filetimeToIso(buf.readBigUInt64LE(recOff + 16));
      if (ts) {
        if (!firstTs || ts < firstTs) firstTs = ts;
        if (!lastTs || ts > lastTs) lastTs = ts;
      }
      totalRecords++;

      // Extract readable UTF-16LE strings from BinXML payload for triage
      const payload = buf.subarray(recOff + 24, recOff + recSize - 4);
      const strs: string[] = [];
      let cur = "";
      for (let i = 0; i + 1 < payload.length && strs.length < 16; i += 2) {
        const lo = payload[i]!;
        const hi = payload[i + 1]!;
        if (hi === 0 && lo >= 0x20 && lo <= 0x7e) {
          cur += String.fromCharCode(lo);
        } else {
          if (cur.length >= 4 && cur.length <= 160) strs.push(cur);
          cur = "";
        }
      }
      if (cur.length >= 4 && cur.length <= 160 && strs.length < 16) strs.push(cur);

      // Scan for known high-signal 16-bit security EventIDs inside BinXML substitution values (best-effort)
      for (const s of strs) {
        const num = Number(s);
        if (Number.isInteger(num) && num in SECURITY_EVENT_LABELS && securityHits.length < 64) {
          securityHits.push({ event_id: num, label: SECURITY_EVENT_LABELS[num]!, record_id: recId });
        }
      }

      if (records.length < maxRecords) {
        records.push({ record_id: recId, timestamp: ts, size: recSize, strings: strs });
      }
      recOff += recSize;
    }
  }

  return {
    ok: true as const,
    tool: "reaplus_evtx_inspect" as const,
    summary: `EVTX v${majorVer}.${minorVer} chunks=${chunksParsed} records=${totalRecords} security_hits=${securityHits.length}`,
    details: {
      version: `${majorVer}.${minorVer}`,
      header_size: headerSize,
      first_chunk_number: firstChunkNum,
      last_chunk_number: lastChunkNum,
      next_record_id: nextRecordId,
      declared_chunks: chunkCountHeader,
      parsed_chunks: chunksParsed,
      dirty: (flags & 1) !== 0,
      full: (flags & 2) !== 0,
      total_records: totalRecords,
      first_timestamp: firstTs,
      last_timestamp: lastTs,
      security_highlights: securityHits,
      records,
      truncated,
      file_size: size,
    },
  };
}

// ---------------------------------------------------------------------------
// 5. reaplus_yara_scan: Native YARA-X (yr) / YARA + Pure-TS YARA-Lite Fallback
// ---------------------------------------------------------------------------

interface YaraLiteRule {
  name: string;
  strings: Array<{ id: string; matcher: (buf: Buffer) => number[] }>;
  condition: string;
}

function compileHexPattern(hexBody: string): (buf: Buffer) => number[] {
  const tokens = hexBody.trim().split(/\s+/).filter(Boolean);
  const bytes: Array<number | null> = [];
  for (const t of tokens) {
    if (t === "??" || t === "?") bytes.push(null);
    else if (/^[0-9a-fA-F]{2}$/.test(t)) bytes.push(parseInt(t, 16));
    else throw new Error(`unsupported hex token: ${t}`);
  }
  if (bytes.length === 0) return () => [];
  return (buf: Buffer) => {
    const hits: number[] = [];
    const first = bytes[0];
    for (let i = 0; i + bytes.length <= buf.length && hits.length < 32; i++) {
      if (first !== null && buf[i] !== first) continue;
      let ok = true;
      for (let j = 1; j < bytes.length; j++) {
        if (bytes[j] !== null && buf[i + j] !== bytes[j]) { ok = false; break; }
      }
      if (ok) hits.push(i);
    }
    return hits;
  };
}

function compileTextPattern(text: string, nocase: boolean, wide: boolean, ascii: boolean): (buf: Buffer) => number[] {
  const needles: Buffer[] = [];
  if (ascii || !wide) needles.push(Buffer.from(nocase ? text.toLowerCase() : text, "latin1"));
  if (wide) needles.push(Buffer.from(nocase ? text.toLowerCase() : text, "utf16le"));
  return (buf: Buffer) => {
    const target = nocase ? Buffer.from(buf.toString("latin1").toLowerCase(), "latin1") : buf;
    const hits: number[] = [];
    for (const needle of needles) {
      if (needle.length === 0) continue;
      let from = 0;
      while (from < target.length && hits.length < 32) {
        const idx = target.indexOf(needle, from);
        if (idx < 0) break;
        hits.push(idx);
        from = idx + 1;
      }
    }
    return [...new Set(hits)].sort((a, b) => a - b);
  };
}

function parseYaraLiteRules(ruleText: string): YaraLiteRule[] {
  const rules: YaraLiteRule[] = [];
  const headRe = /\brule\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{/g;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(ruleText)) !== null) {
    const name = m[1]!;
    let idx = headRe.lastIndex;
    let depth = 1;
    let inStr = false;
    while (idx < ruleText.length && depth > 0) {
      const ch = ruleText[idx]!;
      if (ch === "\\" && inStr) { idx += 2; continue; }
      if (ch === '"') { inStr = !inStr; idx++; continue; }
      if (!inStr) {
        if (ch === "{") depth++;
        else if (ch === "}") depth--;
      }
      idx++;
    }
    if (depth !== 0) break;
    const body = ruleText.slice(headRe.lastIndex, idx - 1);
    headRe.lastIndex = idx;
    const condMatch = body.match(/condition\s*:\s*([\s\S]+)$/);
    if (!condMatch) continue;
    const condition = condMatch[1]!.trim();
    const stringsSection = body.match(/strings\s*:([\s\S]*?)condition\s*:/)?.[1] ?? "";
    const strings: YaraLiteRule["strings"] = [];
    for (const rawLine of stringsSection.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("//")) continue;
      const sm = line.match(/^(\$[A-Za-z0-9_]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"(.*)|\{([^}]+)\})$/);
      if (!sm) continue;
      const id = sm[1]!;
      if (sm[4] !== undefined) {
        strings.push({ id, matcher: compileHexPattern(sm[4]) });
      } else {
        const unescaped = (sm[2] ?? "").replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
        const mods = (sm[3] ?? "").toLowerCase();
        strings.push({
          id,
          matcher: compileTextPattern(unescaped, /\bnocase\b/.test(mods), /\bwide\b/.test(mods), /\bascii\b/.test(mods)),
        });
      }
    }
    rules.push({ name, strings, condition });
  }
  return rules;
}

function evalYaraLiteCondition(cond: string, matchedIds: Set<string>, allIds: string[]): boolean {
  const c = cond.trim();
  if (c === "true") return true;
  if (c === "false") return false;
  if (/^all\s+of\s+them$/i.test(c)) return allIds.length > 0 && allIds.every((id) => matchedIds.has(id));
  if (/^any\s+of\s+them$/i.test(c)) return allIds.some((id) => matchedIds.has(id));
  const nOf = c.match(/^(\d+)\s+of\s+them$/i);
  if (nOf) return matchedIds.size >= Number(nOf[1]);
  // Simple boolean expression over $id with and/or/not/parentheses
  const tokens = c.match(/\(|\)|\b(?:and|or|not)\b|\$[A-Za-z0-9_]+/gi);
  if (!tokens || tokens.length === 0) return false;
  let pos = 0;
  const parseOr = (): boolean => {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos]!.toLowerCase() === "or") {
      pos++;
      const right = parseAnd();
      left = left || right;
    }
    return left;
  };
  const parseAnd = (): boolean => {
    let left = parseNot();
    while (pos < tokens.length && tokens[pos]!.toLowerCase() === "and") {
      pos++;
      const right = parseNot();
      left = left && right;
    }
    return left;
  };
  const parseNot = (): boolean => {
    if (pos < tokens.length && tokens[pos]!.toLowerCase() === "not") {
      pos++;
      return !parseNot();
    }
    if (pos < tokens.length && tokens[pos] === "(") {
      pos++;
      const v = parseOr();
      if (tokens[pos] === ")") pos++;
      return v;
    }
    const tok = tokens[pos++] ?? "";
    return matchedIds.has(tok);
  };
  return parseOr();
}

function findNativeYara(): { bin: string; engine: "yara-x" | "yara" } | null {
  const custom = (process.env.REA_YARA_BIN ?? "").trim();
  const candidates: Array<{ bin: string; engine: "yara-x" | "yara" }> = custom
    ? [{ bin: custom, engine: /\byr(?:\.exe)?$/i.test(custom) ? "yara-x" : "yara" }]
    : [{ bin: "yr", engine: "yara-x" }, { bin: "yara", engine: "yara" }];
  for (const c of candidates) {
    try {
      const r = spawnSync(c.bin, ["--version"], { stdio: "ignore", timeout: 4000, windowsHide: true });
      if (!r.error && r.status === 0) return c;
    } catch { /* next */ }
  }
  return null;
}

export function reaplus_yara_scan(yol: string, ruleTextOrPath: string) {
  if (!yol || !existsSync(yol)) return engel(`hedef dosya yok: ${yol}`);
  if (!ruleTextOrPath || typeof ruleTextOrPath !== "string") return engel("YARA kuralı veya kural dosya yolu boş");

  const isRuleFile = !ruleTextOrPath.includes("\n") && !ruleTextOrPath.includes("{") && existsSync(ruleTextOrPath);
  const native = isRuleFile ? findNativeYara() : null;

  // Prefer native YARA-X / YARA when scanning with a rule file and binary is available
  if (native && isRuleFile) {
    const args = native.engine === "yara-x"
      ? ["scan", ruleTextOrPath, yol]
      : ["-s", ruleTextOrPath, yol];
    try {
      const r = spawnSync(native.bin, args, { encoding: "utf8", timeout: 30_000, maxBuffer: 4 * 1024 * 1024, windowsHide: true });
      if (!r.error && r.status === 0) {
        const lines = String(r.stdout ?? "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const matches = lines
          .filter((l) => !l.startsWith("0x"))
          .map((l) => ({ rule: l.split(/\s+/)[0] ?? l, offsets: [] as number[] }));
        return {
          ok: true as const,
          tool: "reaplus_yara_scan" as const,
          summary: `${native.engine}: ${matches.length} rule match(es)`,
          details: {
            engine: native.engine,
            matches,
            rule_count: matches.length,
            fallback: false,
          },
        };
      }
    } catch { /* fall through to built-in YARA-Lite */ }
  }

  // Built-in pure-TS YARA-Lite engine (works zero-setup on every platform!)
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  let ruleText = ruleTextOrPath;
  if (isRuleFile) {
    const rOku = okuSinirli(ruleTextOrPath, 1024 * 1024);
    if ("ok" in rOku) return rOku;
    ruleText = rOku.buf.toString("utf8");
  }

  let rules: YaraLiteRule[];
  try {
    rules = parseYaraLiteRules(ruleText);
  } catch (e) {
    return engel(`YARA kuralı ayrıştırılamadı: ${(e as Error).message}`);
  }
  if (rules.length === 0) return engel("geçerli YARA kuralı bulunamadı");

  const matches: Array<{ rule: string; strings: Record<string, number[]> }> = [];
  for (const rule of rules) {
    const matchedIds = new Set<string>();
    const stringHits: Record<string, number[]> = {};
    for (const s of rule.strings) {
      const offs = s.matcher(oku.buf);
      if (offs.length > 0) {
        matchedIds.add(s.id);
        stringHits[s.id] = offs;
      }
    }
    if (evalYaraLiteCondition(rule.condition, matchedIds, rule.strings.map((s) => s.id))) {
      matches.push({ rule: rule.name, strings: stringHits });
    }
  }

  return {
    ok: true as const,
    tool: "reaplus_yara_scan" as const,
    summary: `yara-lite: ${matches.length}/${rules.length} rule match(es)`,
    details: {
      engine: "yara-lite-ts" as const,
      matches,
      rule_count: rules.length,
      fallback: true,
      truncated: oku.truncated,
      file_size: oku.size,
    },
  };
}

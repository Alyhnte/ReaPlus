// rea-domains/nextgen/AndroidMobileNext.ts:
// Zero-Java pure-TS Android Binary XML (AXML) + resources.arsc decoder, Android Bugreport & .ab backup inspector,
// and Evidence Bundle -> Markdown triage report generator (Tier 1 + Tier 2).
import { redactSecrets } from "../application/ReleaseExposure.js";
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { inflateRawSync, inflateSync } from "node:zlib";
import { verifyEvidenceBundleDetailed } from "../../facade/evidenceBundle.js";

export const ANDROID_MOBILE_NEXT_TOOLS = [
  "reaplus_android_axml_inspect",
  "reaplus_android_forensics_inspect",
  "reaplus_evidence_markdown",
] as const;

import { parseAxml } from "../mobile/axml.js";
import { intentFilters, deepLinks } from "../mobile/manifestModel.js";
const MAX_READ_BYTES = 32 * 1024 * 1024;
const MAX_ENTRY_BYTES = 8 * 1024 * 1024;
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

function readZipEntryByName(buf: Buffer, targetName: string): Buffer | null {
  const minOff = Math.max(0, buf.length - 65557);
  let cdOff = -1, cdSize = 0;
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
      const cLen = buf.readUInt16LE(i + 20);
      if (i + 22 + cLen !== buf.length) continue;
      cdSize = buf.readUInt32LE(i + 12);
      cdOff = buf.readUInt32LE(i + 16);
      break;
    }
  }
  if (cdOff < 0 || cdOff + cdSize > buf.length) return null;
  let p = cdOff;
  const end = cdOff + cdSize;
  while (p + 46 <= end) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const compSize = buf.readUInt32LE(p + 20);
    const uncompSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commLen = buf.readUInt16LE(p + 32);
    const localOff = buf.readUInt32LE(p + 42);
    if (p + 46 + nameLen + extraLen + commLen > end) break;
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    if (name === targetName || name.endsWith("/" + targetName)) {
      if (localOff + 30 > buf.length || buf.readUInt32LE(localOff) !== 0x04034b50) return null;
      const ln = buf.readUInt16LE(localOff + 26);
      const le = buf.readUInt16LE(localOff + 28);
      const ds = localOff + 30 + ln + le;
      if (ds + compSize > buf.length || uncompSize > MAX_ENTRY_BYTES) return null;
      const raw = buf.subarray(ds, ds + compSize);
      if (method === 0) return Buffer.from(raw);
      if (method === 8) {
        try { return inflateRawSync(raw, { maxOutputLength: MAX_ENTRY_BYTES }); } catch { return null; }
      }
      return null;
    }
    p += 46 + nameLen + extraLen + commLen;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Android ResStringPool decoder (shared by AXML & resources.arsc)
// ---------------------------------------------------------------------------

function parseStringPool(buf: Buffer, chunkOff: number, chunkSize: number, maxStrings = 4096): string[] {
  if (chunkOff + 28 > buf.length || chunkSize < 28) return [];
  const stringCount = Math.min(buf.readUInt32LE(chunkOff + 8), maxStrings);
  const flags = buf.readUInt32LE(chunkOff + 16);
  const stringsStart = buf.readUInt32LE(chunkOff + 20);
  const isUtf8 = (flags & 0x00000100) !== 0;
  const headerSize = buf.readUInt16LE(chunkOff + 2);
  const offsetsBase = chunkOff + headerSize;
  const dataBase = chunkOff + stringsStart;
  const chunkEnd = Math.min(buf.length, chunkOff + chunkSize);

  const out: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    if (offsetsBase + i * 4 + 4 > chunkEnd) break;
    const strRel = buf.readUInt32LE(offsetsBase + i * 4);
    let p = dataBase + strRel;
    if (p >= chunkEnd) { out.push(""); continue; }
    if (isUtf8) {
      // UTF-8 string pool: 1-2 byte char length, 1-2 byte byte length, then UTF-8 bytes
      let cLen = buf[p++]!;
      if (cLen & 0x80) { if (p >= chunkEnd) { out.push(""); continue; } p++; }
      if (p >= chunkEnd) { out.push(""); continue; }
      let bLen = buf[p++]!;
      if (bLen & 0x80) {
        if (p >= chunkEnd) { out.push(""); continue; }
        bLen = ((bLen & 0x7f) << 8) | buf[p++]!;
      }
      if (p + bLen > chunkEnd) { out.push(""); continue; }
      out.push(buf.subarray(p, p + bLen).toString("utf8"));
    } else {
      // UTF-16LE string pool: 2-4 byte char count
      if (p + 2 > chunkEnd) { out.push(""); continue; }
      let u16Len = buf.readUInt16LE(p); p += 2;
      if (u16Len & 0x8000) {
        if (p + 2 > chunkEnd) { out.push(""); continue; }
        u16Len = ((u16Len & 0x7fff) << 16) | buf.readUInt16LE(p); p += 2;
      }
      const byteLen = u16Len * 2;
      if (p + byteLen > chunkEnd) { out.push(""); continue; }
      out.push(buf.subarray(p, p + byteLen).toString("utf16le"));
    }
  }
  return out;
}

// Intent filtreleri ve deeplink'ler ağaç çözücüden gelir.
function intentOzeti(buf: Buffer) {
  const root = parseAxml(buf);
  const app = root?.children.find((c) => c.tag === "application");
  const filtreler = app ? intentFilters(app) : [];
  return { intent_filters: filtreler.slice(0, 200), deep_links: deepLinks(filtreler).slice(0, 200) };
}

function decodeAxml(buf: Buffer) {
  if (buf.length < 8 || buf.readUInt16LE(0) !== 0x0003) return null; // RES_XML_TYPE
  const fileSize = Math.min(buf.readUInt32LE(4), buf.length);
  let pos = buf.readUInt16LE(2); // header size (usually 8)
  let strings: string[] = [];

  let pkgName: string | null = null;
  let versionName: string | null = null;
  let versionCode: number | null = null;
  let minSdk: number | null = null;
  let targetSdk: number | null = null;
  const permissions: string[] = [];
  const exportedComponents: Array<{ type: string; name: string }> = [];
  const securityFlags: Record<string, boolean> = {};
  let elementCount = 0;

  while (pos + 8 <= fileSize) {
    const cType = buf.readUInt16LE(pos);
    const cHdr = buf.readUInt16LE(pos + 2);
    const cSize = buf.readUInt32LE(pos + 4);
    if (cSize < 8 || pos + cSize > fileSize) break;

    if (cType === 0x0001) { // RES_STRING_POOL_TYPE
      strings = parseStringPool(buf, pos, cSize);
    } else if (cType === 0x0102 && pos + cHdr + 20 <= fileSize) { // RES_XML_START_ELEMENT_TYPE
      elementCount++;
      const nameIdx = buf.readUInt32LE(pos + cHdr + 4);
      const attrStart = buf.readUInt16LE(pos + cHdr + 8);
      const attrSize = buf.readUInt16LE(pos + cHdr + 10);
      const attrCount = Math.min(buf.readUInt16LE(pos + cHdr + 12), 64);
      const tagName = strings[nameIdx] ?? "";

      const attrs: Record<string, string | number | boolean> = {};
      const attrBase = pos + cHdr + attrStart;
      for (let a = 0; a < attrCount; a++) {
        const ao = attrBase + a * attrSize;
        if (ao + 20 > pos + cSize) break;
        const aNameIdx = buf.readUInt32LE(ao + 4);
        const rawValIdx = buf.readInt32LE(ao + 8);
        const valType = buf[ao + 15]!;
        const valData = buf.readInt32LE(ao + 16);
        const aName = strings[aNameIdx] ?? "";
        if (!aName) continue;
        if (valType === 0x03 && valData >= 0 && valData < strings.length) {
          attrs[aName] = strings[valData]!;
        } else if (rawValIdx >= 0 && rawValIdx < strings.length) {
          attrs[aName] = strings[rawValIdx]!;
        } else if (valType === 0x12) { // TYPE_INT_BOOLEAN
          attrs[aName] = valData !== 0;
        } else if (valType === 0x10 || valType === 0x11) { // DEC / HEX int
          attrs[aName] = valData;
        }
      }

      if (tagName === "manifest") {
        if (typeof attrs.package === "string") pkgName = attrs.package;
        if (typeof attrs.versionName === "string") versionName = attrs.versionName;
        if (typeof attrs.versionCode === "number") versionCode = attrs.versionCode;
      } else if (tagName === "uses-sdk") {
        if (typeof attrs.minSdkVersion === "number") minSdk = attrs.minSdkVersion;
        if (typeof attrs.targetSdkVersion === "number") targetSdk = attrs.targetSdkVersion;
      } else if (tagName === "uses-permission" && typeof attrs.name === "string") {
        if (!permissions.includes(attrs.name)) permissions.push(attrs.name);
      } else if (tagName === "application") {
        for (const f of ["debuggable", "allowBackup", "usesCleartextTraffic"]) {
          if (typeof attrs[f] === "boolean") securityFlags[f] = attrs[f] as boolean;
        }
      } else if (["activity", "service", "receiver", "provider"].includes(tagName)) {
        if (attrs.exported === true && typeof attrs.name === "string") {
          exportedComponents.push({ type: tagName, name: attrs.name });
        }
      }
    }
    pos += cSize;
  }

  return {
    ...intentOzeti(buf),
    package: pkgName,
    version_name: versionName,
    version_code: versionCode,
    min_sdk: minSdk,
    target_sdk: targetSdk,
    permissions,
    security_flags: securityFlags,
    exported_components: exportedComponents,
    element_count: elementCount,
    string_pool_count: strings.length,
  };
}

function decodeArsc(buf: Buffer) {
  if (buf.length < 12 || buf.readUInt16LE(0) !== 0x0002) return null; // RES_TABLE_TYPE
  const fileSize = Math.min(buf.readUInt32LE(4), buf.length);
  const declaredPackages = buf.readUInt32LE(8);
  let pos = buf.readUInt16LE(2);
  let globalStrings: string[] = [];
  const packages: Array<{ id: number; name: string }> = [];

  while (pos + 8 <= fileSize) {
    const cType = buf.readUInt16LE(pos);
    const cSize = buf.readUInt32LE(pos + 4);
    if (cSize < 8 || pos + cSize > fileSize) break;
    if (cType === 0x0001 && globalStrings.length === 0) {
      globalStrings = parseStringPool(buf, pos, cSize, 2048);
    } else if (cType === 0x0200 && pos + 268 <= fileSize) { // RES_TABLE_PACKAGE_TYPE
      const pkgId = buf.readUInt32LE(pos + 8);
      const pkgName = buf.subarray(pos + 12, pos + 268).toString("utf16le").replace(/\0+$/, "");
      packages.push({ id: pkgId, name: pkgName });
    }
    pos += cSize;
  }

  return {
    declared_packages: declaredPackages,
    packages,
    global_string_count: globalStrings.length,
    sample_strings: globalStrings.filter((s) => s.length >= 3 && s.length <= 120).slice(0, 32),
  };
}

export function reaplus_android_axml_inspect(yol: string) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;

  // Direct AXML binary file
  if (buf.length >= 8 && buf.readUInt16LE(0) === 0x0003) {
    const axml = decodeAxml(buf);
    if (!axml) return engel("AXML ayrıştırılamadı");
    return {
      ok: true as const,
      tool: "reaplus_android_axml_inspect" as const,
      summary: `AXML package=${axml.package ?? "unknown"} perms=${axml.permissions.length} exported=${axml.exported_components.length}`,
      details: { mode: "axml", manifest: axml, resources: null, truncated, file_size: size },
    };
  }

  // Direct resources.arsc file
  if (buf.length >= 12 && buf.readUInt16LE(0) === 0x0002) {
    const arsc = decodeArsc(buf);
    if (!arsc) return engel("resources.arsc ayrıştırılamadı");
    return {
      ok: true as const,
      tool: "reaplus_android_axml_inspect" as const,
      summary: `ARSC packages=${arsc.packages.length} strings=${arsc.global_string_count}`,
      details: { mode: "arsc", manifest: null, resources: arsc, truncated, file_size: size },
    };
  }

  // APK (ZIP) containing AndroidManifest.xml and/or resources.arsc — zero Java required!
  if (buf.length >= 22 && buf[0] === 0x50 && buf[1] === 0x4b) {
    const manifestBuf = readZipEntryByName(buf, "AndroidManifest.xml");
    const arscBuf = readZipEntryByName(buf, "resources.arsc");
    const axml = manifestBuf ? decodeAxml(manifestBuf) : null;
    const arsc = arscBuf ? decodeArsc(arscBuf) : null;
    if (!axml && !arsc) return engel("APK içinde geçerli AXML AndroidManifest.xml veya resources.arsc bulunamadı");
    return {
      ok: true as const,
      tool: "reaplus_android_axml_inspect" as const,
      summary: `APK(zero-java) package=${axml?.package ?? "unknown"} perms=${axml?.permissions.length ?? 0} arsc_strings=${arsc?.global_string_count ?? 0}`,
      details: { mode: "apk", manifest: axml, resources: arsc, truncated, file_size: size },
    };
  }

  return engel("AXML, resources.arsc veya APK dosyası değil");
}

// ---------------------------------------------------------------------------
// 2. reaplus_android_forensics_inspect: Android Bugreport & .ab Backup Inspector
// ---------------------------------------------------------------------------

export function reaplus_android_forensics_inspect(yol: string, limit = 100) {
  const oku = okuSinirli(yol);
  if ("ok" in oku) return oku;
  const { buf, size, truncated } = oku;
  const maxItems = Math.min(Math.max(1, Math.trunc(limit) || 100), 500);

  // 1. Android Backup (.ab): "ANDROID BACKUP\n<ver>\n<compressed>\n<encryption>\n..."
  if (buf.length >= 20 && buf.subarray(0, 15).toString("ascii") === "ANDROID BACKUP\n") {
    const lines: string[] = [];
    let p = 0;
    for (let k = 0; k < 4 && p < buf.length; k++) {
      const nl = buf.indexOf(0x0a, p);
      if (nl < 0) break;
      lines.push(buf.subarray(p, nl).toString("ascii").trim());
      p = nl + 1;
    }
    const formatVer = Number(lines[1] ?? 0);
    const compressed = lines[2] === "1";
    const encryption = lines[3] ?? "unknown";
    const files: Array<{ path: string; size: number }> = [];
    const packages = new Set<string>();
    if (encryption === "none") {
      try {
        const tarBuf = compressed
          ? inflateSync(buf.subarray(p), { maxOutputLength: MAX_ENTRY_BYTES })
          : buf.subarray(p, Math.min(buf.length, p + MAX_ENTRY_BYTES));
        let to = 0;
        while (to + 512 <= tarBuf.length && files.length < maxItems) {
          const name = tarBuf.subarray(to, to + 100).toString("utf8").replace(/\0.*$/, "");
          if (!name) break;
          const szOct = tarBuf.subarray(to + 124, to + 136).toString("ascii").replace(/\0.*$/, "").trim();
          const fSize = parseInt(szOct || "0", 8) || 0;
          files.push({ path: name, size: fSize });
          const pm = name.match(/^apps\/([^/]+)\//);
          if (pm) packages.add(pm[1]!);
          to += 512 + Math.ceil(fSize / 512) * 512;
        }
      } catch { /* truncated/corrupt zlib tar */ }
    }
    return {
      ok: true as const,
      tool: "reaplus_android_forensics_inspect" as const,
      summary: `Android Backup v${formatVer} encrypted=${encryption !== "none"} packages=${packages.size} files=${files.length}`,
      details: {
        format: "android-backup",
        version: formatVer,
        compressed,
        encryption,
        packages: [...packages],
        files,
        truncated,
        file_size: size,
      },
    };
  }

  // 2. Android Bugreport text (direct .txt)
  const text = buf.toString("utf8");
  if (text.includes("== dumpstate:") || text.includes("DUMP OF SERVICE") || text.includes("------ ")) {
    const lines = text.split(/\r?\n/);
    const sections: Array<{ kind: "section" | "service"; name: string; line: number }> = [];
    const crashLines: string[] = [];
    let buildFingerprint: string | null = null;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]!;
      if (!buildFingerprint && l.startsWith("Build fingerprint:")) {
        buildFingerprint = l.slice(18).trim();
      }
      // Bölüm adı parantez ve küçük harf taşıyabilir: "SYSTEM LOG (logcat -v threadtime -d *:v)".
      // Bitiş satırı ("0.1s was the duration of 'X'") bölüm sayılmaz.
      const sm = l.match(/^------\s+(.{3,200}?)\s+------\s*$/);
      if (sm && !/was the duration of/.test(sm[1]!) && sections.length < maxItems) {
        sections.push({ kind: "section", name: sm[1]!.trim(), line: i + 1 });
      }
      const dsm = l.match(/^DUMP OF SERVICE\s+(?:CRITICAL\s+|HIGH\s+)?([^\s:]+):?/);
      if (dsm && sections.length < maxItems) {
        sections.push({ kind: "service", name: dsm[1]!, line: i + 1 });
      }
      if ((l.includes("FATAL EXCEPTION") || l.includes("ANR in ") || l.includes("Fatal signal ")) && crashLines.length < 200) {
        crashLines.push(`L${i + 1}: ${l.slice(0, 200)}`);
        // Ardından gelen istisna/yığın satırları aynı logcat etiketinden toplanır.
        for (let j = i + 1; j < lines.length && j <= i + 40 && crashLines.length < 200; j++) {
          const t = lines[j]!;
          if (!/AndroidRuntime|DEBUG\s*:|\bat [\w$.]+\(|Caused by:|Exception|Error:|Process: |PID: |^\s*#\d{2} pc /.test(t) || t.includes("FATAL EXCEPTION")) break;
          crashLines.push(`L${j + 1}: ${t.slice(0, 200)}`);
          i = j;
        }
      }
    }
    if (sections.length > 0 || buildFingerprint) {
      return {
        ok: true as const,
        tool: "reaplus_android_forensics_inspect" as const,
        summary: `Android Bugreport sections=${sections.length} crashes=${crashLines.length}`,
        details: {
          format: "android-bugreport",
          build_fingerprint: buildFingerprint,
          total_lines: lines.length,
          sections,
          crash_highlights: crashLines,
          truncated,
          file_size: size,
        },
      };
    }
  }

  return engel("tanınan Android backup (.ab) veya bugreport dosyası değil");
}

// ---------------------------------------------------------------------------
// 3. reaplus_evidence_markdown: Evidence Bundle -> Clean Deterministic Markdown Report
// ---------------------------------------------------------------------------

export function reaplus_evidence_markdown(bundleJson: string, title = "ReaPlus Analysis Evidence Report") {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bundleJson);
  } catch (e) {
    return engel(`geçersiz JSON: ${(e as Error).message}`);
  }
  const verify = verifyEvidenceBundleDetailed(parsed);
  const b = (parsed && typeof parsed === "object" ? parsed : {}) as {
    digest?: string;
    tools_sha256?: string;
    items?: Array<{ ad?: string; ref?: string; ozet?: string }>;
    retained?: Array<{ id?: string; sha256?: string; bytes?: number; mime?: string }>;
  };

  const redactPath = (s: string) => s.replace(/([\\/]Users[\\/]|\/home\/)[^\\/\s"']+/gi, "$1<redacted>");
  const items = Array.isArray(b.items) ? b.items : [];
  const retained = Array.isArray(b.retained) ? b.retained : [];
  const statusBadge = verify.ok ? "VERIFIED" : `UNVERIFIED (${verify.code ?? "invalid"})`;

  const md: string[] = [
    `# ${redactPath(title)}`,
    "",
    `- **Integrity:** \`${statusBadge}\``,
    `- **Bundle Digest:** \`${b.digest ?? "missing"}\``,
    `- **Tools Catalog SHA-256:** \`${b.tools_sha256 ?? "missing"}\``,
    `- **Items:** ${items.length} · **Retained Artifacts:** ${retained.length}`,
    "",
    "## Findings & Evidence Items",
    "",
  ];
  if (items.length === 0) {
    md.push("_No evidence items recorded._");
  } else {
    md.push("| # | Item | Reference | Summary |", "|---:|---|---|---|");
    items.slice(0, 200).forEach((it, idx) => {
      const ad = redactPath(String(it?.ad ?? "")).replace(/\|/g, "\\|");
      const ref = String(it?.ref ?? "—").replace(/\|/g, "\\|");
      const inline = (it as { inline?: unknown } | undefined)?.inline;
      const oz = redactSecrets(String(it?.ozet ?? inline ?? "—")).replace(/[\r\n]+/g, " ").replace(/\|/g, "\\|").slice(0, 160);
      md.push(`| ${idx + 1} | \`${ad}\` | \`${ref}\` | ${oz} |`);
    });
  }
  if (retained.length > 0) {
    md.push("", "## Retained Payloads", "", "| ID | MIME | Bytes | SHA-256 |", "|---|---|---:|---|");
    for (const r of retained.slice(0, 100)) {
      md.push(`| \`${r?.id ?? ""}\` | ${r?.mime ?? "text/plain"} | ${r?.bytes ?? 0} | \`${(r?.sha256 ?? "").slice(0, 16)}…\` |`);
    }
  }
  const markdown = md.join("\n") + "\n";

  return {
    ok: true as const,
    tool: "reaplus_evidence_markdown" as const,
    summary: `Markdown report (${markdown.length} chars, status=${statusBadge}, items=${items.length})`,
    details: {
      verified: verify.ok,
      verification_code: verify.code ?? null,
      item_count: items.length,
      retained_count: retained.length,
      markdown,
    },
  };
}

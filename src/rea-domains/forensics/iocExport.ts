// Extracts indicators from evidence (EVTX, auditd, pcap, text, binaries) and
// renders them as a STIX 2.1 bundle or CSV.
import { createHash } from "node:crypto";
import { basename } from "node:path";
import { isIP } from "node:net";
import { fail, readEvidence } from "./evidenceIo.js";
import { loadEvents } from "./eventSources.js";

export type IocType = "ipv4" | "ipv6" | "domain" | "url" | "email" | "md5" | "sha1" | "sha256" | "file_sha256";
export interface Ioc { type: IocType; value: string; sources: string[] }

// Bare names are only domains under a plausible TLD; "kernel32.dll" is not one.
const TLD = "com|net|org|io|ru|cn|info|biz|xyz|top|onion|tk|ml|ga|cf|gq|pw|cc|me|co|uk|de|fr|nl|br|in|ir|kp|su|ws|club|site|online|shop|icu|buzz|live|dev|app|ai|gov|edu|mil|tr|jp|kr|ua|pl|it|es|ca|au|us|eu|ch|se|no|ro|cz|vn|id|hk|tw|sg|za|mx|ar";
const DOMAIN = new RegExp(`(?<![\\w@.\\\\/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLD})(?![\\w.-])`, "gi");
// .NET namespaces and Java packages look like domains but are identifiers.
const NAMESPACE = /^(?:system|microsoft|windows|java|javax|android|androidx|com|org|net)\./i;

function isPublicIp(ip: string): boolean {
  if (isIP(ip) === 4) {
    const [a = 0, b = 0] = ip.split(".").map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }
  return !/^(::1?$|fe[89ab]|f[cd]|ff)/i.test(ip);
}

export function extractIocs(text: string, source: string, into: Map<string, Ioc>, includePrivate = false): void {
  const add = (type: IocType, value: string) => {
    const key = `${type}:${value}`;
    const found = into.get(key);
    if (found) {
      if (found.sources.length < 8 && !found.sources.includes(source)) found.sources.push(source);
    } else if (into.size < 20_000) into.set(key, { type, value, sources: [source] });
  };
  const plain = text.replace(/\[\.\]|\(\.\)/g, ".").replace(/\bhxxp/gi, "http");
  for (const m of plain.matchAll(/\b(?:https?|ftp|wss?):\/\/[^\s"'<>\\^`{}|\x00-\x1f]+/gi)) {
    const url = m[0].replace(/[).,;\]]+$/, "");
    add("url", url);
    const host = /^\w+:\/\/(?:[^@/]*@)?([^/:?#]+)/.exec(url)?.[1]?.toLowerCase();
    if (host && !isIP(host) && host.includes(".")) add("domain", host);
  }
  for (const m of plain.matchAll(/(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g)) {
    if (includePrivate || isPublicIp(m[0])) add("ipv4", m[0]);
  }
  for (const m of plain.matchAll(/(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}(?::?[0-9a-f]{1,4}){0,6}(?![\w:])/gi)) {
    if (isIP(m[0]) === 6 && (includePrivate || isPublicIp(m[0]))) add("ipv6", m[0].toLowerCase());
  }
  for (const m of plain.matchAll(/\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b/gi)) add("email", m[0].toLowerCase());
  for (const m of plain.matchAll(DOMAIN)) {
    if (!NAMESPACE.test(m[0])) add("domain", m[0].toLowerCase());
  }
  for (const m of plain.matchAll(/(?<![\w-])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![\w-])/gi)) {
    add(m[0].length === 64 ? "sha256" : m[0].length === 40 ? "sha1" : "md5", m[0].toLowerCase());
  }
}

function textOf(path: string): string {
  try {
    const { kind, events } = loadEvents(path);
    if (kind !== "fs_snapshot") return events.map((e) => Object.values(e.fields).join("\n")).join("\n");
  } catch {
    /* not an event source: read as text/binary below */
  }
  const buf = readEvidence(path);
  // Printable ASCII runs, plus UTF-16LE runs for Windows binaries.
  return [buf.toString("latin1"), buf.toString("utf16le")].map((s) => s.match(/[\x20-\x7e\r\n\t]{6,}/g)?.join("\n") ?? "").join("\n");
}

const uuid = (seed: string) => {
  const h = createHash("sha256").update(seed).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

function stixPattern(ioc: Ioc): string {
  const v = ioc.value.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  switch (ioc.type) {
    case "ipv4": return `[ipv4-addr:value = '${v}']`;
    case "ipv6": return `[ipv6-addr:value = '${v}']`;
    case "domain": return `[domain-name:value = '${v}']`;
    case "url": return `[url:value = '${v}']`;
    case "email": return `[email-addr:value = '${v}']`;
    case "md5": return `[file:hashes.MD5 = '${v}']`;
    case "sha1": return `[file:hashes.'SHA-1' = '${v}']`;
    default: return `[file:hashes.'SHA-256' = '${v}']`;
  }
}

export function toStix(iocs: Ioc[], now = new Date().toISOString()) {
  return {
    type: "bundle",
    id: `bundle--${uuid(iocs.map((i) => `${i.type}:${i.value}`).join("\n") + now)}`,
    objects: iocs.map((i) => ({
      type: "indicator",
      spec_version: "2.1",
      id: `indicator--${uuid(`${i.type}:${i.value}`)}`,
      created: now,
      modified: now,
      name: `${i.type}: ${i.value}`,
      description: `seen in ${i.sources.join(", ")}`,
      pattern: stixPattern(i),
      pattern_type: "stix",
      valid_from: now,
    })),
  };
}

export function toCsv(iocs: Ioc[]): string {
  // A leading = + - @ would be run as a formula by spreadsheets.
  const cell = (s: string) => `"${(/^[=+\-@\t\r]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`;
  return ["type,value,sources", ...iocs.map((i) => [i.type, i.value, i.sources.join(";")].map(cell).join(","))].join("\n") + "\n";
}

export function reaplus_ioc_export(input: {
  paths?: string[] | undefined;
  text?: string | undefined;
  format?: "stix" | "csv" | undefined;
  include_private?: boolean | undefined;
  include_file_hashes?: boolean | undefined;
  limit?: number | undefined;
}) {
  const format = input.format ?? "stix";
  const limit = Math.min(Math.max(1, Math.trunc(input.limit ?? 500)), 5000);
  if (!input.paths?.length && input.text === undefined) return fail("give paths or text");
  const found = new Map<string, Ioc>();
  if (input.text !== undefined) extractIocs(input.text, "text", found, input.include_private);
  for (const path of input.paths ?? []) {
    try {
      const name = basename(path);
      if (input.include_file_hashes) {
        const value = createHash("sha256").update(readEvidence(path)).digest("hex");
        found.set(`file_sha256:${value}`, { type: "file_sha256", value, sources: [name] });
      }
      extractIocs(textOf(path), name, found, input.include_private);
    } catch (e) {
      return fail(`${path}: ${(e as Error).message}`);
    }
  }
  const all = [...found.values()].sort((a, b) => a.type.localeCompare(b.type) || a.value.localeCompare(b.value));
  const iocs = all.slice(0, limit);
  const counts: Record<string, number> = {};
  for (const i of all) counts[i.type] = (counts[i.type] ?? 0) + 1;
  return {
    ok: true as const,
    tool: "reaplus_ioc_export" as const,
    summary: `${all.length} indicator(s) as ${format}${all.length > iocs.length ? ` (first ${iocs.length})` : ""}`,
    details: {
      format,
      counts,
      truncated: all.length > iocs.length,
      ...(format === "csv" ? { csv: toCsv(iocs) } : { stix: toStix(iocs) }),
    },
  };
}

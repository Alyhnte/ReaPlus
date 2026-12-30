// Turns any evidence file into timestamped events: EVTX, auditd, pcap, fs
// snapshot, crash/behavior event JSON and generic JSON lines.
import { auditRecords } from "../artifact/FirmwareImageTools.js";
import { reaplus_pcap_packets } from "../behavior/PcapBridge.js";
import { readEvidence } from "./evidenceIo.js";
import { evtxRecords } from "./evtxBinXml.js";

export type EventKind = "evtx" | "auditd" | "pcap" | "fs_snapshot" | "events";

export interface SourceEvent {
  /** Epoch milliseconds; null when the source carries no time. */
  time: number | null;
  source: EventKind;
  id: string;
  summary: string;
  fields: Record<string, string>;
}

const MAX_EVENTS = 200_000;
const PCAP_MAGIC = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a];

const clip = (s: string, n = 200) => (s.length > n ? `${s.slice(0, n)}…` : s);

export function parseTime(v: unknown): number | null {
  if (typeof v === "number") return Number.isFinite(v) ? (v < 1e11 ? v * 1000 : v) : null;
  if (typeof v !== "string" || !v.trim()) return null;
  if (/^\d+(\.\d+)?$/.test(v.trim())) return parseTime(Number(v));
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

const flat = (value: unknown, prefix: string, out: Record<string, string>, depth = 0) => {
  if (value === null || value === undefined) return;
  if (typeof value === "object" && depth < 5) {
    for (const [k, v] of Object.entries(value)) flat(v, prefix ? `${prefix}.${k}` : k, out, depth + 1);
  } else out[prefix] = String(value);
};

function fromEvtx(buf: Buffer): SourceEvent[] {
  const out: SourceEvent[] = [];
  for (const r of evtxRecords(buf)) {
    if (out.length >= MAX_EVENTS) break;
    const e = r.event;
    const fields: Record<string, string> = { ...e?.data };
    if (e) {
      if (e.event_id !== null) fields["EventID"] = String(e.event_id);
      if (e.provider) fields["Provider_Name"] = e.provider;
      if (e.channel) fields["Channel"] = e.channel;
      if (e.computer) fields["Computer"] = e.computer;
      if (e.level !== null) fields["Level"] = String(e.level);
    }
    const detail = e ? Object.entries(e.data).slice(0, 4).map(([k, v]) => `${k}=${clip(v, 80)}`).join(" ") : "(undecoded)";
    out.push({ time: r.time, source: "evtx", id: String(r.record_id), summary: clip(`${e?.provider ?? ""} ${e?.event_id ?? "?"} ${detail}`.trim()), fields });
  }
  return out;
}

function fromAuditd(text: string): SourceEvent[] {
  return auditRecords(text).slice(0, MAX_EVENTS).map((r) => {
    const fields = { ...r.fields, type: r.type };
    const detail = ["syscall", "uid", "exe", "comm", "a0", "a1", "name", "res"].flatMap((k) => (r.fields[k] ? [`${k}=${clip(r.fields[k], 80)}`] : [])).join(" ");
    return { time: r.timestamp * 1000, source: "auditd" as const, id: String(r.serial), summary: clip(`${r.type} ${detail}`.trim()), fields };
  });
}

function fromPcap(path: string): SourceEvent[] {
  const r = reaplus_pcap_packets(path, { max_packets: MAX_EVENTS, limit: 1 });
  if (!r.ok) throw new Error(r.reason);
  const perSecond = r.details.header.nanoseconds ? 1e9 : 1e6;
  return r.details.packets.map((p) => {
    const proto = p.protocol === 6 ? "tcp" : p.protocol === 17 ? "udp" : p.protocol === 1 ? "icmp" : String(p.protocol ?? p.family ?? "?");
    const end = (ip: string | null, port: number | null) => `${ip ?? "?"}${port === null ? "" : `:${port}`}`;
    const fields: Record<string, string> = {};
    flat({ src_ip: p.src_ip, dst_ip: p.dst_ip, src_port: p.src_port, dst_port: p.dst_port, protocol: proto, length: p.origlen }, "", fields);
    return { time: p.ts_sec * 1000 + (p.ts_frac / perSecond) * 1000, source: "pcap" as const, id: String(p.index), summary: `${proto} ${end(p.src_ip, p.src_port)} -> ${end(p.dst_ip, p.dst_port)} len=${p.origlen}`, fields };
  });
}

function fromJson(value: unknown): { kind: EventKind; events: SourceEvent[] } {
  const obj = value as { dosyalar?: unknown; kayıt?: { dosyalar?: unknown }; details?: { olaylar?: unknown }; olaylar?: unknown };
  const files = obj?.kayıt?.dosyalar ?? obj?.dosyalar;
  if (files && typeof files === "object") {
    const events = Object.entries(files as Record<string, { boyut?: number; mtime?: number }>).slice(0, MAX_EVENTS).map(([name, f]) => ({
      time: parseTime(f.mtime),
      source: "fs_snapshot" as const,
      id: name,
      summary: `modified ${name} (${f.boyut ?? "?"} bytes)`,
      fields: { path: name, size: String(f.boyut ?? "") },
    }));
    return { kind: "fs_snapshot", events };
  }
  const list = Array.isArray(value) ? value : (obj?.details?.olaylar ?? obj?.olaylar);
  if (!Array.isArray(list)) throw new Error("unrecognised JSON: expected an fs snapshot or an array of events");
  const events = list.slice(0, MAX_EVENTS).map((item, i) => {
    const fields: Record<string, string> = {};
    flat(item, "", fields);
    const time = parseTime(fields["time"] ?? fields["zaman"] ?? fields["timestamp"] ?? fields["@timestamp"] ?? fields["UtcTime"]);
    const summary = fields["signal"] ? `${fields["signal"]} @ ${fields["pc"] ?? "?"}` : fields["detay"] ? `${fields["kaynak"] ?? ""} ${fields["detay"]}`.trim() : JSON.stringify(item);
    return { time, source: "events" as const, id: String(i), summary: clip(summary), fields };
  });
  return { kind: "events", events };
}

export function loadEvents(path: string): { kind: EventKind; events: SourceEvent[] } {
  const buf = readEvidence(path, 128 * 1024 * 1024);
  if (buf.toString("latin1", 0, 8) === "ElfFile\0") return { kind: "evtx", events: fromEvtx(buf) };
  if (buf.length >= 24 && PCAP_MAGIC.includes(buf.readUInt32LE(0))) return { kind: "pcap", events: fromPcap(path) };
  const text = buf.toString("utf8").replace(/^\uFEFF/, "");
  if (/msg=audit\(\d/.test(text.slice(0, 65536))) return { kind: "auditd", events: fromAuditd(text) };
  const trimmed = text.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    let value: unknown;
    try {
      value = JSON.parse(trimmed);
    } catch {
      value = trimmed.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l) as unknown);
    }
    return fromJson(value);
  }
  throw new Error("unrecognised evidence file (EVTX, auditd log, pcap, fs snapshot or JSON events)");
}

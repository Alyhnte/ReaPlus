// artifact: konsol ROM başlıkları (iNES/Genesis/GBA), auditd metin günlüğü,
// devicetree (DTB) yapısı ve firmware imaj başlıkları (UBI/DTBO/Image4).
// Yalnız bildirilen alanlar okunur; yürütme yok. Byte-level şartname:
// rust/rea-formats (fwimage.rs). Bu modül çalışma zamanı sahibidir.
import { existsSync, readFileSync, statSync } from "node:fs";

export const FW_IMAGE_TOOLS = [
  "reaplus_rom_inspect", "reaplus_auditlog_inspect", "reaplus_devicetree_inspect", "reaplus_fwimage_inspect",
] as const;

type Engel = { ok: false; code: "capability_unsupported"; reason: string };
type Sinir = { ok: false; code: "resource_constraint"; resource: string; reason: string; maxBytes: number; size: number };
type Sonuc<T> = { ok: true; tool: string; dosya: string; details: T } | Engel | Sinir;

export const ARTIFACT_MAX_BYTES = 256 * 1024 * 1024;
const MAX_NODES = 4096;
const MAX_PROPS = 8192;

const engel = (reason: string): Engel => ({ ok: false, code: "capability_unsupported", reason });
const sinir = (size: number, maxBytes: number): Sinir => ({
  ok: false, code: "resource_constraint", resource: "file",
  reason: `paket dosyası okuma sınırı aşıldı: ${size} > ${maxBytes} bayt`,
  maxBytes, size,
} as Sinir);

function dosyaOku(yol: string): { b?: Buffer; hata?: Engel | Sinir } {
  if (!yol) return { hata: engel("yol boş") };
  try {
    if (!existsSync(yol)) return { hata: engel(`dosya yok: ${yol}`) };
    const st = statSync(yol);
    if (!st.isFile()) return { hata: engel("paket dosyası değil") };
    if (st.size > ARTIFACT_MAX_BYTES) return { hata: sinir(st.size, ARTIFACT_MAX_BYTES) };
    return { b: readFileSync(yol) };
  } catch (e) {
    return { hata: engel(`dosya okunamadı: ${(e as Error).message}`) };
  }
}

const trimText = (s: string) => s.replace(/\0.*$/, "").replace(/\s+$/, "");

// --- Console ROM -------------------------------------------------------------
type RomDetails =
  | { format: "ines"; prg_rom_16k: number; chr_rom_8k: number; flags6: number; flags7: number }
  | { format: "genesis"; console_name: string; title_domestic: string }
  | { format: "gba"; title: string; game_code: string; maker_code: string; software_version: number };

function romCoz(b: Buffer): RomDetails {
  if (b.length >= 16 && b.subarray(0, 4).toString("latin1") === "NES\x1a") {
    return {
      format: "ines",
      prg_rom_16k: b[4], chr_rom_8k: b[5], flags6: b[6], flags7: b[7],
    };
  }
  if (b.length >= 0x160 && b.subarray(0x100, 0x104).toString("ascii") === "SEGA") {
    return {
      format: "genesis",
      console_name: trimText(b.subarray(0x100, 0x110).toString("latin1")),
      title_domestic: trimText(b.subarray(0x120, 0x150).toString("latin1")),
    };
  }
  if (b.length >= 0xc0 && b[0xb2] === 0x96) {
    return {
      format: "gba",
      title: trimText(b.subarray(0xa0, 0xac).toString("ascii")),
      game_code: trimText(b.subarray(0xac, 0xb0).toString("ascii")),
      maker_code: trimText(b.subarray(0xb0, 0xb2).toString("ascii")),
      software_version: b[0xbc],
    };
  }
  throw new Error("tanınan konsol ROM başlığı yok (iNES/Genesis/GBA)");
}

export function reaplus_rom_inspect(yol: string): Sonuc<RomDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_rom_inspect", dosya: yol, details: romCoz(b) };
  } catch (e) {
    return engel(`rom çözülemedi: ${(e as Error).message}`);
  }
}

// --- auditd text log ---------------------------------------------------------
type AuditEvent = {
  serial: number; timestamp: number; types: string[];
  syscall?: string; success?: string; uid?: string; auid?: string; pid?: string;
  exe?: string; comm?: string; key?: string; argv?: string[]; paths?: string[];
};
type AuditDetails = {
  record_count: number;
  types: string[];
  first_timestamp: number | null;
  last_timestamp: number | null;
  coverage: "auditd-text";
  type_counts: Record<string, number>;
  event_count: number;
  syscalls: Record<string, number>;
  uids: string[];
  executables: string[];
  failed_events: number;
  events: AuditEvent[];
  truncated: boolean;
};

// auditd writes "type=SYSCALL msg=audit(ts:serial): k=v ..." (journal output may
// prefix node=/host fields); some forwarders move type= behind the header.
const AUDIT_HEAD = /msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s*(.*)$/;
const AUDIT_TYPE = /(?:^|\s)type=([A-Z0-9_]+)/;

/** key=value pairs; quoted values lose their quotes, hex-encoded strings are decoded. */
function auditFields(body: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/([A-Za-z_][\w-]*)=("[^"]*"|'[^']*'|[^\s]+)/g)) {
    const raw = m[2]!;
    const quoted = raw.startsWith('"') || raw.startsWith("'");
    let value = quoted ? raw.slice(1, -1) : raw;
    // auditd hex-encodes untrusted strings that hold spaces or control bytes.
    if (!quoted && /^(a\d+|comm|exe|name|cwd|proctitle|cmd|data)$/.test(m[1]!) && /^(?:[0-9A-F]{2}){2,}$/.test(value)) {
      value = Buffer.from(value, "hex").toString("utf8").replace(/\0+/g, " ").trim();
    }
    out[m[1]!] = value;
  }
  return out;
}

export function auditRecords(text: string): Array<{ type: string; timestamp: number; serial: number; fields: Record<string, string> }> {
  const out: Array<{ type: string; timestamp: number; serial: number; fields: Record<string, string> }> = [];
  for (const line of text.split(/\r?\n/)) {
    const m = AUDIT_HEAD.exec(line);
    if (!m) continue;
    const type = (AUDIT_TYPE.exec(line.slice(0, m.index)) ?? AUDIT_TYPE.exec(m[3]!))?.[1] ?? "UNKNOWN";
    const fields = auditFields(m[3]!);
    // User-space records nest a second list in msg='op=... res=success'.
    if (fields["msg"]) Object.assign(fields, { ...auditFields(fields["msg"]), ...fields });
    out.push({ type, timestamp: Number(m[1]), serial: Number(m[2]), fields });
  }
  return out;
}

function auditCoz(b: Buffer, limit: number): AuditDetails {
  const records = auditRecords(b.toString("utf8"));
  if (records.length === 0) throw new Error("auditd kaydı bulunamadı (beklenen: type=X msg=audit(ts:serial): ...)");
  const typeCounts: Record<string, number> = {};
  const events = new Map<string, AuditEvent>();
  for (const r of records) {
    typeCounts[r.type] = (typeCounts[r.type] ?? 0) + 1;
    const key = `${r.timestamp}:${r.serial}`;
    let e = events.get(key);
    if (!e) {
      e = { serial: r.serial, timestamp: r.timestamp, types: [] };
      events.set(key, e);
    }
    if (!e.types.includes(r.type)) e.types.push(r.type);
    const f = r.fields;
    if (r.type === "EXECVE") {
      e.argv = Object.keys(f).filter((k) => /^a\d+$/.test(k)).sort((x, y) => Number(x.slice(1)) - Number(y.slice(1))).map((k) => f[k]!);
      continue;
    }
    if (r.type === "PATH") {
      if (f["name"] && f["name"] !== "(null)") (e.paths ??= []).push(f["name"]);
      continue;
    }
    for (const k of ["syscall", "uid", "auid", "pid", "exe", "comm", "key"] as const) {
      if (f[k] !== undefined && f[k] !== "(null)" && e[k] === undefined) e[k] = f[k];
    }
    const success = f["success"] ?? f["res"];
    if (success !== undefined) e.success = success;
  }
  const all = [...events.values()].sort((x, y) => x.timestamp - y.timestamp || x.serial - y.serial);
  const syscalls: Record<string, number> = {};
  for (const e of all) if (e.syscall !== undefined) syscalls[e.syscall] = (syscalls[e.syscall] ?? 0) + 1;
  const distinct = (values: Array<string | undefined>) => [...new Set(values.filter((v): v is string => !!v))].slice(0, 100);
  return {
    record_count: records.length,
    types: Object.keys(typeCounts),
    first_timestamp: all[0]!.timestamp,
    last_timestamp: all[all.length - 1]!.timestamp,
    coverage: "auditd-text",
    type_counts: typeCounts,
    event_count: all.length,
    syscalls,
    uids: distinct(all.flatMap((e) => [e.uid, e.auid])),
    executables: distinct(all.map((e) => e.exe)),
    failed_events: all.filter((e) => e.success === "no" || e.success === "failed").length,
    events: all.slice(0, limit),
    truncated: all.length > limit,
  };
}

export function reaplus_auditlog_inspect(yol: string, limit = 50): Sonuc<AuditDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_auditlog_inspect", dosya: yol, details: auditCoz(b, Math.min(Math.max(1, Math.trunc(limit)), 1000)) };
  } catch (e) {
    return engel(`audit log çözülemedi: ${(e as Error).message}`);
  }
}

// --- Devicetree (DTB) ---------------------------------------------------------
// DTB değerleri türsüzdür: NUL ile biten yazdırılabilir diziler metin, 4'ün katı kısa değerler u32 sayılır.
function dtDeger(v: Buffer): DtProp["value"] {
  if (v.length > 1 && v[v.length - 1] === 0) {
    const parcalar = v.subarray(0, v.length - 1).toString("latin1").split("\0");
    if (parcalar.every((s) => /^[\x20-\x7e]+$/.test(s))) return parcalar.length === 1 ? parcalar[0]! : parcalar;
  }
  if (v.length >= 4 && v.length % 4 === 0 && v.length <= 64) return Array.from({ length: v.length / 4 }, (_, i) => v.readUInt32BE(i * 4));
  return undefined;
}

type DtProp = { node: string; path: string; name: string; value_hex: string; value?: string | string[] | number[] };
type DtDetails = {
  magic: string; total_size: number; version: number;
  nodes: string[]; properties: DtProp[]; truncated: boolean;
};

function dtbCoz(b: Buffer): DtDetails {
  if (b.length < 40 || b.readUInt32BE(0) !== 0xd00dfeed) throw new Error("DTB sihri yok (0xd00dfeed)");
  const totalSize = b.readUInt32BE(4);
  const offStruct = b.readUInt32BE(8);
  const offStrings = b.readUInt32BE(12);
  const version = b.readUInt32BE(20);
  const sizeStrings = b.readUInt32BE(32);
  const sizeStruct = b.readUInt32BE(36);
  if (totalSize < 40 || totalSize > b.length || offStruct + sizeStruct > totalSize || offStrings + sizeStrings > totalSize) {
    throw new Error("DTB kesik/bozuk: bildirilen boyutlar dosya dışında");
  }
  const strAt = (off: number): string => {
    const s = offStrings + off;
    if (s >= offStrings + sizeStrings) return "";
    const e = b.indexOf(0, s);
    return e >= 0 && e <= offStrings + sizeStrings ? b.subarray(s, e).toString("utf8") : "";
  };
  const nodes: string[] = [];
  const properties: DtProp[] = [];
  const stack: string[] = [];
  let truncated = false;
  let p = offStruct;
  const structEnd = offStruct + sizeStruct;
  while (p + 4 <= structEnd) {
    const token = b.readUInt32BE(p); p += 4;
    if (token === 9) break;
    if (token === 1) {
      const nul = b.indexOf(0, p);
      if (nul < 0 || nul >= structEnd) { truncated = true; break; }
      const name = b.subarray(p, nul).toString("utf8");
      nodes.push(name);
      stack.push(name);
      if (nodes.length > MAX_NODES) { truncated = true; break; }
      p += Math.ceil((nul - p + 1) / 4) * 4;
    } else if (token === 2) {
      stack.pop();
    } else if (token === 3) {
      if (p + 8 > structEnd) { truncated = true; break; }
      const len = b.readUInt32BE(p), nameOff = b.readUInt32BE(p + 4);
      p += 8;
      if (p + len > structEnd) { truncated = true; break; }
      const ham = b.subarray(p, p + len);
      const deger = dtDeger(ham);
      properties.push({
        node: stack[stack.length - 1] ?? "",
        path: stack.length > 1 ? stack.join("/") : "/",
        name: strAt(nameOff),
        value_hex: ham.toString("hex"),
        ...(deger === undefined ? {} : { value: deger }),
      });
      if (properties.length > MAX_PROPS) { truncated = true; break; }
      p += Math.ceil(len / 4) * 4;
    } else if (token === 4) {
      continue;
    } else {
      truncated = true;
      break;
    }
  }
  return {
    magic: "0xd00dfeed", total_size: totalSize, version,
    nodes, properties, truncated,
  };
}

export function reaplus_devicetree_inspect(yol: string): Sonuc<DtDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_devicetree_inspect", dosya: yol, details: dtbCoz(b) };
  } catch (e) {
    return engel(`dtb çözülemedi: ${(e as Error).message}`);
  }
}

// --- Firmware image headers (UBI / DTBO / Image4) ----------------------------
type FwDetails =
  | { format: "ubi-ec" | "ubi-vid"; version: number; size: number; peb_size?: number; peb_count?: number; volumes?: UbiVolume[] }
  | { format: "dtbo"; total_size: number; header_size: number; entry_size: number; total_count: number; entries_offset: number; entries: Array<{ dt_size: number; dt_offset: number; id: number; rev: number; dtb: boolean }> }
  | { format: "image4"; size: number; coverage: "der-header-only"; magic_hex: string };

type UbiVolume = { id: number; name: string | null; type: "dynamic" | "static" | null; reserved_pebs: number | null; mapped_lebs: number };
const UBI_LAYOUT_VOLUME = 0x7fffefff;

// PEB boyutu sonraki EC başlığından bulunur; birim adları yerleşim (layout) biriminin tablosundadır.
function ubiCoz(b: Buffer): { peb_size: number; peb_count: number; volumes: UbiVolume[] } | null {
  let peb = 0;
  for (let at = 4096; at <= Math.min(b.length - 4, 8 * 1024 * 1024); at += 1024) {
    if (b.readUInt32BE(at) === 0x55424923) { peb = at; break; }
  }
  if (!peb) return null;
  const birimler = new Map<number, UbiVolume>();
  const birim = (id: number) => {
    let v = birimler.get(id);
    if (!v) birimler.set(id, (v = { id, name: null, type: null, reserved_pebs: null, mapped_lebs: 0 }));
    return v;
  };
  let sayi = 0;
  for (let at = 0; at + 64 <= b.length && sayi < 100_000; at += peb) {
    if (b.readUInt32BE(at) !== 0x55424923) continue;
    sayi++;
    const vid = at + b.readUInt32BE(at + 16), veri = at + b.readUInt32BE(at + 20);
    if (vid + 64 > b.length || b.readUInt32BE(vid) !== 0x55424921) continue;
    const id = b.readUInt32BE(vid + 8);
    if (id !== UBI_LAYOUT_VOLUME) { birim(id).mapped_lebs++; continue; }
    for (let i = 0; i < 128 && veri + (i + 1) * 172 <= b.length; i++) {
      const r = b.subarray(veri + i * 172, veri + (i + 1) * 172);
      const adBoy = r.readUInt16BE(14);
      if (r.readUInt32BE(0) === 0 || adBoy === 0 || adBoy > 127) continue;
      Object.assign(birim(i), { name: r.toString("utf8", 16, 16 + adBoy), type: r[12] === 2 ? "static" : "dynamic", reserved_pebs: r.readUInt32BE(0) });
    }
  }
  return { peb_size: peb, peb_count: sayi, volumes: [...birimler.values()].sort((x, y) => x.id - y.id) };
}

function fwCoz(b: Buffer): FwDetails {
  if (b.length >= 8 && b.subarray(0, 4).toString("ascii") === "UBI#") {
    return { format: "ubi-ec", version: b[4], size: b.length, ...(ubiCoz(b) ?? {}) };
  }
  if (b.length >= 8 && b.subarray(0, 4).toString("ascii") === "UBI!") {
    return { format: "ubi-vid", version: b[4], size: b.length };
  }
  if (b.length >= 32 && b.readUInt32BE(0) === 0xd7b7ab1e) {
    const boy = b.readUInt32BE(12), adet = b.readUInt32BE(16), bas = b.readUInt32BE(20);
    const entries = [];
    for (let i = 0; i < Math.min(adet, 256) && boy >= 16 && bas + (i + 1) * boy <= b.length; i++) {
      const o = bas + i * boy, dtBoy = b.readUInt32BE(o), dtOff = b.readUInt32BE(o + 4);
      entries.push({ dt_size: dtBoy, dt_offset: dtOff, id: b.readUInt32BE(o + 8), rev: b.readUInt32BE(o + 12), dtb: dtOff + 4 <= b.length && b.readUInt32BE(dtOff) === 0xd00dfeed });
    }
    return {
      format: "dtbo",
      entries,
      total_size: b.readUInt32BE(4),
      header_size: b.readUInt32BE(8),
      entry_size: b.readUInt32BE(12),
      total_count: b.readUInt32BE(16),
      entries_offset: b.readUInt32BE(20),
    };
  }
  if (b.length >= 8 && b[0] === 0x30 && b.subarray(0, Math.min(64, b.length)).toString("latin1").includes("IMG4")) {
    return {
      format: "image4", size: b.length, coverage: "der-header-only",
      magic_hex: b.subarray(0, 16).toString("hex"),
    };
  }
  throw new Error("tanınan firmware imaj başlığı yok (UBI/DTBO/Image4)");
}

export function reaplus_fwimage_inspect(yol: string): Sonuc<FwDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_fwimage_inspect", dosya: yol, details: fwCoz(b) };
  } catch (e) {
    return engel(`firmware imajı çözülemedi: ${(e as Error).message}`);
  }
}

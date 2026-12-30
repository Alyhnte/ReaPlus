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
type AuditDetails = {
  record_count: number;
  types: string[];
  first_timestamp: number | null;
  last_timestamp: number | null;
  coverage: "auditd-text";
};

function auditCoz(b: Buffer): AuditDetails {
  const text = b.toString("utf8");
  const types: string[] = [];
  let count = 0;
  let first: number | null = null;
  let last: number | null = null;
  const re = /msg=audit\((\d+(?:\.\d+)?):(\d+)\):([^\n]*)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    count++;
    const ts = Number(m[1]);
    if (Number.isFinite(ts)) {
      if (first === null) first = ts;
      last = ts;
    }
    const t = m[3].match(/\btype=([A-Za-z_]+)/)?.[1];
    if (t && !types.includes(t)) types.push(t);
  }
  if (count === 0) throw new Error("auditd kaydı bulunamadı");
  return { record_count: count, types, first_timestamp: first, last_timestamp: last, coverage: "auditd-text" };
}

export function reaplus_auditlog_inspect(yol: string): Sonuc<AuditDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_auditlog_inspect", dosya: yol, details: auditCoz(b) };
  } catch (e) {
    return engel(`audit log çözülemedi: ${(e as Error).message}`);
  }
}

// --- Devicetree (DTB) ---------------------------------------------------------
type DtProp = { node: string; name: string; value_hex: string };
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
      properties.push({
        node: stack[stack.length - 1] ?? "",
        name: strAt(nameOff),
        value_hex: b.subarray(p, p + len).toString("hex"),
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
  | { format: "ubi-ec" | "ubi-vid"; version: number; size: number }
  | { format: "dtbo"; total_size: number; header_size: number; entry_size: number; total_count: number; entries_offset: number }
  | { format: "image4"; size: number; coverage: "der-header-only"; magic_hex: string };

function fwCoz(b: Buffer): FwDetails {
  if (b.length >= 8 && b.subarray(0, 4).toString("ascii") === "UBI#") {
    return { format: "ubi-ec", version: b[4], size: b.length };
  }
  if (b.length >= 8 && b.subarray(0, 4).toString("ascii") === "UBI!") {
    return { format: "ubi-vid", version: b[4], size: b.length };
  }
  if (b.length >= 32 && b.readUInt32BE(0) === 0xd7b7ab1e) {
    return {
      format: "dtbo",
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

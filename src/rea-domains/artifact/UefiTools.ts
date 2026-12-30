// artifact: UEFI firmware volume + EDK2 variable store çevrimdışı
// envanteri. Yürütme yok; extract yalnız seçili FFS dosyasının yükünü
// yeni bir hedefe yazar (üzerine yazma yok). Byte-level şartname:
// rust/rea-formats (uefi.rs). Bu modül çalışma zamanı sahibidir.
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";

export const UEFI_TOOLS = ["reaplus_uefi_inspect", "reaplus_uefi_extract", "reaplus_uefi_nvram_inspect"] as const;

type Engel = { ok: false; code: "capability_unsupported"; reason: string };
type Sinir = { ok: false; code: "resource_constraint"; resource: string; reason: string; maxBytes: number; size: number };
type Sonuc<T> = { ok: true; tool: string; dosya: string; details: T } | Engel | Sinir;

export const ARTIFACT_MAX_BYTES = 256 * 1024 * 1024;
const MAX_FILES = 512;
const MAX_VARIABLES = 512;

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

type FvVolume = { signature: string; offset: number; header_length: number; fv_length: number };
type FfsFile = { name: string; guid: string; type: number; size: number; offset: number; data_offset: number };

function guidText(b: Buffer): string {
  const raw = b.subarray(0, 16);
  const latin = raw.toString("latin1").replace(/[\u0000-\u001f\u007f-\u00ff]+/g, "").trim();
  const hex = raw.toString("hex");
  const grouped = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  return latin.length >= 4 ? latin : grouped;
}

function parseFvFiles(b: Buffer, start: number, end: number): FfsFile[] {
  const out: FfsFile[] = [];
  let p = start;
  while (p + 24 <= end && out.length < MAX_FILES) {
    const hdr = b.subarray(p, p + 24);
    if (hdr.every((x) => x === 0xff)) break;
    const size = hdr[20] | (hdr[21] << 8) | (hdr[22] << 16);
    if (size < 24 || p + size > end) break;
    const type = hdr[18];
    // 0xF0 volume header and 0xF1 freeform padding markers are not payload files.
    out.push({
      name: guidText(b.subarray(p, p + 16)),
      guid: b.subarray(p, p + 16).toString("hex"),
      type, size, offset: p, data_offset: p + 24,
    });
    p += Math.ceil(size / 8) * 8;
  }
  return out;
}

type UefiDetails = { volumes: FvVolume[]; files: FfsFile[] };

function uefiCoz(b: Buffer): UefiDetails {
  const volumes: FvVolume[] = [];
  const files: FfsFile[] = [];
  let from = 0;
  while (from + 56 <= b.length && volumes.length < 64) {
    const at = b.indexOf(Buffer.from("_FVH", "ascii"), from);
    if (at < 0) break;
    if (at < 40 || at + 10 > b.length) {
      from = at + 4;
      continue;
    }
    const headerLength = b.readUInt16LE(at + 8);
    const fvLen64 = b.readBigUInt64LE(at - 8);
    const fvLength = fvLen64 > 0n && fvLen64 <= BigInt(b.length) ? Number(fvLen64) : b.length - (at - 40);
    const volStart = at - 40;
    if (headerLength < 56 || volStart + headerLength > b.length) {
      from = at + 4;
      continue;
    }
    volumes.push({ signature: "_FVH", offset: volStart, header_length: headerLength, fv_length: fvLength });
    files.push(...parseFvFiles(b, volStart + headerLength, Math.min(volStart + fvLength, b.length)));
    from = at + 4;
  }
  if (volumes.length === 0) throw new Error("UEFI FV imzası (_FVH) bulunamadı");
  return { volumes, files };
}

export function reaplus_uefi_inspect(yol: string): Sonuc<UefiDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_uefi_inspect", dosya: yol, details: uefiCoz(b) };
  } catch (e) {
    return engel(`uefi çözülemedi: ${(e as Error).message}`);
  }
}

type ExtractDetails = { extracted_bytes: number; out: string; file: FfsFile };

export function reaplus_uefi_extract(yol: string, out: string, name?: string): Sonuc<ExtractDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  if (!out) return engel("çıktı yolu boş");
  if (existsSync(out)) return engel(`çıktı zaten var, üzerine yazılmıyor: ${out}`);
  let parsed: UefiDetails;
  try {
    parsed = uefiCoz(b);
  } catch (e) {
    return engel(`uefi çözülemedi: ${(e as Error).message}`);
  }
  const file = name
    ? parsed.files.find((f) => f.name === name || f.guid === name || f.guid.replace(/-/g, "") === name.replace(/-/g, ""))
    : parsed.files[0];
  if (!file) return engel(name ? `dosya bulunamadı: ${name}` : "FV içinde dosya yok");
  const payload = b.subarray(file.data_offset, file.offset + file.size);
  try {
    writeFileSync(out, payload, { flag: "wx" });
  } catch (e) {
    return engel(`çıktı yazılamadı: ${(e as Error).message}`);
  }
  return {
    ok: true, tool: "reaplus_uefi_extract", dosya: yol,
    details: { extracted_bytes: payload.length, out, file },
  };
}

type VarEntry = { name: string; data_size: number; attributes: number; offset: number };
type NvramDetails = {
  signature: string; size: number | null; format: number | null; state: number | null;
  variables: VarEntry[]; truncated: boolean; unknown_records: number;
};

function nvramCoz(b: Buffer): NvramDetails {
  if (b.length < 48 || b.subarray(0, 4).toString("ascii") !== "VARS") {
    throw new Error("EDK2 variable store imzası (VARS) yok");
  }
  const size = b.readUInt32LE(4);
  const format = b.readUInt32LE(8);
  const state = b.readUInt32LE(12);
  const variables: VarEntry[] = [];
  let unknown = 0;
  let truncated = false;
  let p = 48;
  while (p + 16 <= b.length && variables.length < MAX_VARIABLES) {
    const startId = b.readUInt16LE(p);
    const nameSize = b.readUInt32LE(p + 8);
    const dataSize = b.readUInt32LE(p + 12);
    if (startId !== 0x55aa || nameSize < 2 || nameSize > 4096 || dataSize > ARTIFACT_MAX_BYTES) {
      unknown++;
      break;
    }
    const nameEnd = p + 16 + nameSize;
    const dataEnd = nameEnd + dataSize;
    if (dataEnd > b.length) { truncated = true; break; }
    const name = b.subarray(p + 16, nameEnd).toString("utf16le").replace(/\u0000+$/, "");
    variables.push({ name, data_size: dataSize, attributes: b.readUInt32LE(p + 4), offset: p });
    p = dataEnd;
  }
  return {
    signature: "VARS",
    size: size > 0 ? size : null,
    format, state,
    variables, truncated, unknown_records: unknown,
  };
}

export function reaplus_uefi_nvram_inspect(yol: string): Sonuc<NvramDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_uefi_nvram_inspect", dosya: yol, details: nvramCoz(b) };
  } catch (e) {
    return engel(`nvram çözülemedi: ${(e as Error).message}`);
  }
}

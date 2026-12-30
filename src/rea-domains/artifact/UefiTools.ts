// artifact: UEFI firmware volume + EDK2 variable store çevrimdışı
// envanteri. Yürütme yok; extract yalnız seçili FFS dosyasının yükünü
// yeni bir hedefe yazar (üzerine yazma yok). Byte-level şartname:
// rust/rea-formats (uefi.rs). Bu modül çalışma zamanı sahibidir.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { brotliDecompressSync } from "node:zlib";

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

type FvVolume = { signature: string; offset: number; header_length: number; fv_length: number; filesystem_guid: string; depth: number; container: string };
type Section = { type: number; type_name: string; size: number; depth: number };
type FfsFile = {
  name: string; guid: string; type: number; type_name: string; size: number; offset: number; data_offset: number;
  ui_name: string | null; sections: Section[]; depth: number;
  container: string; // "image" | "fv" | "lzma" | "brotli": offset bu kabın içindedir
};
type Govde = { buf: Buffer; headerLen: number; bolumler: { type: number; body: Buffer }[] };

// EFI_GUID: ilk üç alan little-endian yazılır.
export function guidText(b: Buffer, o = 0): string {
  const h = (a: number, n: number) => b.subarray(o + a, o + a + n).toString("hex");
  const ters = (a: number, n: number) => Buffer.from(b.subarray(o + a, o + a + n)).reverse().toString("hex");
  return `${ters(0, 4)}-${ters(4, 2)}-${ters(6, 2)}-${h(8, 2)}-${h(10, 6)}`;
}

const FFS_TURLERI: Record<number, string> = {
  0x01: "raw", 0x02: "freeform", 0x03: "security_core", 0x04: "pei_core", 0x05: "dxe_core", 0x06: "peim", 0x07: "driver",
  0x08: "combined_peim_driver", 0x09: "application", 0x0a: "mm", 0x0b: "firmware_volume_image", 0x0c: "combined_mm_dxe", 0x0d: "mm_core", 0xf0: "pad",
};
const BOLUM_TURLERI: Record<number, string> = {
  0x01: "compression", 0x02: "guid_defined", 0x10: "pe32", 0x11: "pic", 0x12: "te", 0x13: "dxe_depex", 0x14: "version",
  0x15: "user_interface", 0x16: "compatibility16", 0x17: "firmware_volume_image", 0x18: "freeform_subtype_guid",
  0x19: "raw", 0x1b: "pei_depex", 0x1c: "mm_depex",
};
const LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";
const BROTLI_GUID = "3d532050-5cda-4fd0-879e-0f7f630d5afb";
const CRC32_GUID = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083";
const ACILAN_SINIRI = 128 * 1024 * 1024;
const MAX_DEPTH = 6;

type Durum = { volumes: FvVolume[]; files: FfsFile[]; govdeler: Govde[]; notlar: Set<string> };

function ac(guid: string, veri: Buffer): { veri: Buffer; kap: string } {
  if (guid === BROTLI_GUID) return { veri: brotliDecompressSync(veri.subarray(16), { maxOutputLength: ACILAN_SINIRI }), kap: "brotli" };
  const r = spawnSync("xz", ["--format=lzma", "-dc"], { input: veri, maxBuffer: ACILAN_SINIRI, timeout: 30_000, windowsHide: true });
  if (r.status !== 0) throw new Error(r.error ? "LZMA bölümü için PATH'te xz gerekli" : "LZMA bölümü açılamadı");
  return { veri: r.stdout, kap: "lzma" };
}

// Bölüm akışı; geçerli bir bölüm dizisi değilse null (ham yük).
function bolumler(veri: Buffer, depth: number, d: Durum, sahip: FfsFile, govde: Govde, kap: string): boolean {
  let p = 0;
  let adet = 0;
  while (p + 4 <= veri.length && adet < 256) {
    let size = veri.readUIntLE(p, 3);
    let head = 4;
    if (size === 0xffffff && p + 8 <= veri.length) { size = veri.readUInt32LE(p + 4); head = 8; }
    const type = veri[p + 3]!;
    if (size < head || p + size > veri.length || !(type in BOLUM_TURLERI)) return false;
    const body = veri.subarray(p + head, p + size);
    sahip.sections.push({ type, type_name: BOLUM_TURLERI[type]!, size, depth });
    govde.bolumler.push({ type, body });
    adet++;
    if (type === 0x15) sahip.ui_name ??= body.toString("utf16le").replace(/\0.*$/s, "");
    else if (depth < MAX_DEPTH && type === 0x17) fvTara(body, depth + 1, d, kap === "image" ? "fv" : kap);
    else if (depth < MAX_DEPTH && type === 0x01 && body.length >= 5) {
      if (body[4] === 0) bolumler(body.subarray(5), depth + 1, d, sahip, govde, kap);
      else d.notlar.add("Tiano/EFI sıkıştırmalı bölüm açılmadı (desteklenmiyor)");
    } else if (depth < MAX_DEPTH && type === 0x02 && body.length >= 20) {
      const guid = guidText(body);
      const icerik = veri.subarray(p + body.readUInt16LE(16), p + size);
      if (guid === CRC32_GUID) bolumler(icerik, depth + 1, d, sahip, govde, kap);
      else if (guid === LZMA_GUID || guid === BROTLI_GUID) {
        try {
          const a = ac(guid, icerik);
          bolumler(a.veri, depth + 1, d, sahip, govde, a.kap);
        } catch (e) { d.notlar.add((e as Error).message); }
      } else d.notlar.add(`GUID-defined bölüm açılmadı: ${guid}`);
    }
    p += Math.ceil(size / 4) * 4;
  }
  return adet > 0;
}

function parseFvFiles(b: Buffer, volStart: number, start: number, end: number, depth: number, d: Durum, kap: string): void {
  const hizala = (x: number) => volStart + Math.ceil((x - volStart) / 8) * 8;
  let p = hizala(start);
  while (p + 24 <= end && d.files.length < MAX_FILES) {
    if (b.subarray(p, p + 24).every((x) => x === 0xff)) break;
    let size = b.readUIntLE(p + 20, 3);
    let head = 24;
    // FFS_ATTRIB_LARGE_FILE: 24 bitlik boyut alanı 0 bırakılır, gerçek boyut genişletilmiş başlıktadır.
    if ((b[p + 19]! & 0x01) !== 0 && (size === 0 || size === 0xffffff) && p + 32 <= end) { size = Number(b.readBigUInt64LE(p + 24)); head = 32; }
    if (size < head || p + size > end) break;
    const type = b[p + 18]!;
    const guid = guidText(b, p);
    const file: FfsFile = {
      name: guid, guid, type, type_name: FFS_TURLERI[type] ?? `type_${type}`, size, offset: p, data_offset: p + head,
      ui_name: null, sections: [], depth, container: kap,
    };
    const govde: Govde = { buf: b, headerLen: head, bolumler: [] };
    d.files.push(file);
    d.govdeler.push(govde);
    if (type !== 0x01 && type !== 0xf0) {
      const once = d.files.length;
      if (!bolumler(b.subarray(p + head, p + size), depth, d, file, govde, kap) && d.files.length === once) {
        file.sections = [];
        govde.bolumler = [];
      }
    }
    if (file.ui_name) file.name = file.ui_name;
    p = hizala(p + size);
  }
}

function fvTara(b: Buffer, depth: number, d: Durum, kap: string): void {
  let from = 0;
  while (from + 56 <= b.length && d.volumes.length < 64) {
    const at = b.indexOf(Buffer.from("_FVH", "ascii"), from);
    if (at < 0) break;
    from = at + 4;
    if (at < 40 || at + 16 > b.length) continue;
    const volStart = at - 40;
    const headerLength = b.readUInt16LE(at + 8);
    const fvLen64 = b.readBigUInt64LE(at - 8);
    const fvLength = fvLen64 > 0n && fvLen64 <= BigInt(b.length - volStart) ? Number(fvLen64) : b.length - volStart;
    if (headerLength < 56 || volStart + headerLength > b.length) continue;
    d.volumes.push({ signature: "_FVH", offset: volStart, header_length: headerLength, fv_length: fvLength, filesystem_guid: guidText(b, volStart + 16), depth, container: kap });
    const end = volStart + fvLength;
    let start = volStart + headerLength;
    const ext = b.readUInt16LE(volStart + 52);
    if (ext >= headerLength && volStart + ext + 20 <= end) start = volStart + ext + b.readUInt32LE(volStart + ext + 16);
    parseFvFiles(b, volStart, start, end, depth, d, kap);
    // Bu hacmin içi tekrar imza aramasına girmez (iç hacimler bölümlerden bulunur).
    from = Math.max(from, end);
  }
}

type UefiDetails = { volumes: FvVolume[]; files: FfsFile[]; notes: string[] };

function uefiCoz(b: Buffer): UefiDetails & { govdeler: Govde[] } {
  const d: Durum = { volumes: [], files: [], govdeler: [], notlar: new Set() };
  fvTara(b, 0, d, "image");
  if (d.volumes.length === 0) throw new Error("UEFI FV imzası (_FVH) bulunamadı");
  return { volumes: d.volumes, files: d.files, notes: [...d.notlar], govdeler: d.govdeler };
}

export function reaplus_uefi_inspect(yol: string): Sonuc<UefiDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    const { govdeler: _govdeler, ...details } = uefiCoz(b);
    return { ok: true, tool: "reaplus_uefi_inspect", dosya: yol, details };
  } catch (e) {
    return engel(`uefi çözülemedi: ${(e as Error).message}`);
  }
}

type ExtractDetails = { extracted_bytes: number; out: string; extracted_section: string; file: FfsFile };
export type UefiSection = "auto" | "all" | "pe32" | "te" | "raw";

export function reaplus_uefi_extract(yol: string, out: string, name?: string, section: UefiSection = "auto"): Sonuc<ExtractDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  if (!out) return engel("çıktı yolu boş");
  if (existsSync(out)) return engel(`çıktı zaten var, üzerine yazılmıyor: ${out}`);
  let parsed: ReturnType<typeof uefiCoz>;
  try {
    parsed = uefiCoz(b);
  } catch (e) {
    return engel(`uefi çözülemedi: ${(e as Error).message}`);
  }
  // Ad: UI bölümündeki ad (büyük/küçük harf duyarsız) veya GUID (standart ya da ham hex).
  const aranan = name?.toLowerCase();
  const sade = aranan?.replace(/-/g, "");
  const index = aranan === undefined
    ? 0
    : parsed.files.findIndex((f, i) => f.ui_name?.toLowerCase() === aranan || f.guid === aranan || f.guid.replace(/-/g, "") === sade
      || parsed.govdeler[i]!.buf.subarray(f.offset, f.offset + 16).toString("hex") === sade);
  const file = parsed.files[index];
  if (!file) return engel(name ? `dosya bulunamadı: ${name}` : "FV içinde dosya yok");
  const govde = parsed.govdeler[index]!;
  const tam = govde.buf.subarray(file.data_offset, file.offset + file.size);
  const turler = section === "pe32" ? [0x10] : section === "te" ? [0x12] : section === "raw" ? [0x19] : section === "auto" ? [0x10, 0x12, 0x19] : [];
  const bolum = turler.map((t) => govde.bolumler.find((x) => x.type === t)).find((x) => x !== undefined);
  if (!bolum && section !== "auto" && section !== "all") return engel(`dosyada ${section} bölümü yok`);
  const payload = bolum?.body ?? tam;
  try {
    writeFileSync(out, payload, { flag: "wx" });
  } catch (e) {
    return engel(`çıktı yazılamadı: ${(e as Error).message}`);
  }
  return {
    ok: true, tool: "reaplus_uefi_extract", dosya: yol,
    details: { extracted_bytes: payload.length, out, extracted_section: bolum ? BOLUM_TURLERI[bolum.type]! : "file_body", file },
  };
}

type VarEntry = { name: string; vendor_guid: string; data_size: number; attributes: number; state: string; offset: number };
type NvramDetails = {
  signature: string; store_type: "standard" | "authenticated"; store_offset: number; size: number; format: number; state: number;
  variables: VarEntry[]; truncated: boolean; unknown_records: number;
};

// EDK2 VARIABLE_STORE_HEADER imzaları (gEfiVariableGuid, gEfiAuthenticatedVariableGuid).
const DEPO_GUID: Record<string, "standard" | "authenticated"> = {
  "ddcf3616-3275-4164-98b6-fe85707ffe7d": "standard",
  "aaf32c78-947b-439a-a180-2e144ec37792": "authenticated",
};
const DURUMLAR: Record<number, string> = { 0x3f: "active", 0x3e: "in_delete_transition", 0x3d: "deleted", 0x3c: "deleted", 0x7f: "header_only" };

function depoBul(b: Buffer): { offset: number; tur: "standard" | "authenticated" } | null {
  let en: { offset: number; tur: "standard" | "authenticated" } | null = null;
  for (const [guid, tur] of Object.entries(DEPO_GUID)) {
    const ham = Buffer.from(guid.replace(/-/g, ""), "hex");
    ham.subarray(0, 4).reverse(); ham.subarray(4, 6).reverse(); ham.subarray(6, 8).reverse();
    for (let i = b.indexOf(ham); i >= 0; i = b.indexOf(ham, i + 1)) {
      // Başlık alanları: format 0x5A (formatted), durum 0xFE (healthy).
      if (i + 28 <= b.length && b[i + 20] === 0x5a) {
        if (!en || i < en.offset) en = { offset: i, tur };
        break;
      }
    }
  }
  return en;
}

function nvramCoz(b: Buffer): NvramDetails {
  const depo = depoBul(b);
  if (!depo) throw new Error("EDK2 variable store başlığı (VARIABLE_STORE_HEADER) yok");
  const at = depo.offset;
  const size = b.readUInt32LE(at + 16);
  const son = Math.min(b.length, at + size);
  const basUzunluk = depo.tur === "authenticated" ? 60 : 32;
  const variables: VarEntry[] = [];
  let unknown = 0;
  let truncated = size > b.length - at;
  let p = at + 28;
  while (p + basUzunluk <= son && variables.length < MAX_VARIABLES) {
    const startId = b.readUInt16LE(p);
    if (startId === 0xffff) break; // silinmiş flash: boş alan
    if (startId !== 0x55aa) { unknown++; break; }
    const state = b[p + 2]!;
    const nameSize = b.readUInt32LE(p + basUzunluk - 24);
    const dataSize = b.readUInt32LE(p + basUzunluk - 20);
    if (nameSize > 4096 || dataSize > ARTIFACT_MAX_BYTES) { unknown++; break; }
    const nameEnd = p + basUzunluk + nameSize;
    if (nameEnd + dataSize > son) { truncated = true; break; }
    variables.push({
      name: b.subarray(p + basUzunluk, nameEnd).toString("utf16le").replace(/\0+$/, ""),
      vendor_guid: guidText(b, p + basUzunluk - 16),
      data_size: dataSize, attributes: b.readUInt32LE(p + 4),
      state: DURUMLAR[state] ?? `0x${state.toString(16)}`, offset: p,
    });
    p = at + Math.ceil((nameEnd + dataSize - at) / 4) * 4;
  }
  return {
    signature: guidText(b, at), store_type: depo.tur, store_offset: at, size,
    format: b[at + 20]!, state: b[at + 21]!, variables, truncated, unknown_records: unknown,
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

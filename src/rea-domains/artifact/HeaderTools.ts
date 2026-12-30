// artifact: GPU asset başlıkları (DDS/KTX2/GLB), Erlang BEAM chunk tablosu,
// CPython .pyc başlığı ve V8 code-cache dürüst kapısı. Yalnız bildirilen
// alanlar okunur; yürütme yok. Byte-level şartname: rust/rea-formats
// (headers.rs). Bu modül çalışma zamanı sahibidir.
import { Script } from "node:vm";
import { existsSync, readFileSync, statSync } from "node:fs";

export const HEADER_TOOLS = [
  "reaplus_gpu_header_inspect", "reaplus_beam_inspect", "reaplus_pyc_inspect", "reaplus_v8cache_inspect",
] as const;

type Engel = { ok: false; code: "capability_unsupported"; reason: string };
type Sinir = { ok: false; code: "resource_constraint"; resource: string; reason: string; maxBytes: number; size: number };
type Sonuc<T> = { ok: true; tool: string; dosya: string; details: T } | Engel | Sinir;

export const ARTIFACT_MAX_BYTES = 256 * 1024 * 1024;
const MAX_CHUNKS = 512;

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

type GpuDetails = {
  format: "dds" | "ktx2" | "glb";
  width: number | null; height: number | null;
  version: number | null; declared_length: number | null; header_size: number | null;
};

function gpuCoz(b: Buffer): GpuDetails {
  if (b.length >= 128 && b.subarray(0, 4).toString("ascii") === "DDS ") {
    return {
      format: "dds",
      width: b.readUInt32LE(16), height: b.readUInt32LE(12),
      version: null, declared_length: null, header_size: b.readUInt32LE(4),
    };
  }
  const ktx2Magic = Buffer.from([0xab, 0x4b, 0x54, 0x58, 0x20, 0x32, 0x30, 0xbb]);
  if (b.length >= 28 && b.subarray(0, 8).equals(ktx2Magic)) {
    return {
      format: "ktx2",
      width: b.readUInt32LE(20), height: b.readUInt32LE(24),
      version: null, declared_length: null, header_size: 12,
    };
  }
  if (b.length >= 12 && b.subarray(0, 4).toString("ascii") === "glTF") {
    return {
      format: "glb",
      width: null, height: null,
      version: b.readUInt32LE(4), declared_length: b.readUInt32LE(8), header_size: 12,
    };
  }
  throw new Error("tanınan GPU başlığı yok (DDS/KTX2/GLB sihri eşleşmedi)");
}

export function reaplus_gpu_header_inspect(yol: string): Sonuc<GpuDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_gpu_header_inspect", dosya: yol, details: gpuCoz(b) };
  } catch (e) {
    return engel(`gpu başlığı çözülemedi: ${(e as Error).message}`);
  }
}

type BeamLocalFunc = { name: string; arity: number; label: number };
type BeamDetails = {
  form_size: number;
  chunks: Array<{ id: string; size: number }>;
  truncated: boolean;
  atom_count?: number;
  local_functions?: BeamLocalFunc[];
};

function beamCoz(b: Buffer): BeamDetails {
  if (b.length < 12 || b.subarray(0, 4).toString("ascii") !== "FOR1" || b.subarray(8, 12).toString("ascii") !== "BEAM") {
    throw new Error("BEAM FOR1/BEAM imzası yok");
  }
  const formSize = b.readUInt32BE(4);
  const end = Math.min(8 + formSize, b.length);
  const chunks: BeamDetails["chunks"] = [];
  const chunkPayloads = new Map<string, Buffer>();
  let truncated = 8 + formSize > b.length;
  let p = 12;
  while (p + 8 <= end && chunks.length < MAX_CHUNKS) {
    const id = b.subarray(p, p + 4).toString("ascii");
    const size = b.readUInt32BE(p + 4);
    if (p + 8 + size > end) { truncated = true; break; }
    chunks.push({ id, size });
    if (id === "AtU8" || id === "Atom" || id === "LocT") {
      chunkPayloads.set(id, b.subarray(p + 8, p + 8 + size));
    }
    p += 8 + size + ((4 - (size % 4)) % 4);
  }
  if (p < end) truncated = true;

  // Decode AtU8 / Atom table and LocT local function table when present
  const atoms: string[] = [];
  const atomBuf = chunkPayloads.get("AtU8") ?? chunkPayloads.get("Atom");
  if (atomBuf && atomBuf.length >= 4) {
    const rawCount = atomBuf.readInt32BE(0);
    const count = Math.min(Math.abs(rawCount), 4096);
    let ap = 4;
    for (let i = 0; i < count && ap < atomBuf.length; i++) {
      const len = atomBuf[ap++]!;
      if (ap + len > atomBuf.length) break;
      atoms.push(atomBuf.subarray(ap, ap + len).toString(chunkPayloads.has("AtU8") ? "utf8" : "latin1"));
      ap += len;
    }
  }
  const localFuncs: BeamLocalFunc[] = [];
  const loctBuf = chunkPayloads.get("LocT");
  if (loctBuf && loctBuf.length >= 4) {
    const count = Math.min(loctBuf.readUInt32BE(0), 512);
    for (let i = 0; i < count && 4 + (i + 1) * 12 <= loctBuf.length; i++) {
      const off = 4 + i * 12;
      const funcAtomIdx = loctBuf.readUInt32BE(off);
      const arity = loctBuf.readUInt32BE(off + 4);
      const label = loctBuf.readUInt32BE(off + 8);
      const name = funcAtomIdx >= 1 && funcAtomIdx <= atoms.length ? atoms[funcAtomIdx - 1]! : `atom_${funcAtomIdx}`;
      localFuncs.push({ name, arity, label });
    }
  }

  return {
    form_size: formSize,
    chunks,
    truncated,
    ...(atoms.length > 0 ? { atom_count: atoms.length } : {}),
    ...(localFuncs.length > 0 ? { local_functions: localFuncs } : {}),
  };
}

export function reaplus_beam_inspect(yol: string): Sonuc<BeamDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_beam_inspect", dosya: yol, details: beamCoz(b) };
  } catch (e) {
    return engel(`beam çözülemedi: ${(e as Error).message}`);
  }
}

// CPython her alt sürümde bir sihir aralığı kullanır (Lib/importlib/_bootstrap_external.py).
const PYC_RANGES: ReadonlyArray<[number, number, string]> = [
  [3000, 3131, "3.0"], [3141, 3151, "3.1"], [3160, 3180, "3.2"], [3190, 3230, "3.3"], [3250, 3310, "3.4"],
  [3320, 3351, "3.5"], [3360, 3379, "3.6"], [3390, 3399, "3.7"], [3400, 3419, "3.8"], [3420, 3429, "3.9"],
  [3430, 3449, "3.10"], [3450, 3499, "3.11"], [3500, 3549, "3.12"], [3550, 3599, "3.13"], [3600, 3649, "3.14"],
  [62131, 62131, "2.5"], [62161, 62161, "2.6"], [62211, 62211, "2.7"],
];
const pycVersion = (magic: number): string | null => PYC_RANGES.find(([lo, hi]) => magic >= lo && magic <= hi)?.[2] ?? null;

type PycDetails = {
  magic: number; flags: number;
  timestamp: number | null; hash_hex: string | null; version_hint: string | null;
};

function pycCoz(b: Buffer): PycDetails {
  if (b.length < 16) throw new Error("pyc başlığı kısa");
  const magic = b.readUInt16LE(0);
  if (b[2] !== 0x0d || b[3] !== 0x0a) throw new Error("pyc sihri doğrulanamadı (CRLF yok)");
  const flags = b.readUInt32LE(4);
  const hashBased = (flags & 1) === 1;
  return {
    magic,
    flags,
    timestamp: hashBased ? null : b.readUInt32LE(8),
    hash_hex: hashBased ? b.subarray(8, 16).toString("hex") : null,
    version_hint: pycVersion(magic),
  };
}

export function reaplus_pyc_inspect(yol: string): Sonuc<PycDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_pyc_inspect", dosya: yol, details: pycCoz(b) };
  } catch (e) {
    return engel(`pyc çözülemedi: ${(e as Error).message}`);
  }
}

type V8Details = {
  size: number; magic_hex: string; recognized: boolean; coverage: "header" | "unknown";
  version_hash?: string; source_length?: number; flag_hash?: string; payload_length?: number | null;
  same_v8_as_server?: boolean; server_v8?: string;
};

// V8 serialized code (bytenode .jsc, cachedData): magic 0xC0DExxxx, version hash,
// source hash (= source length), flag hash. Sürüm hash'i tersine çevrilemez; bu
// sunucunun Node'unun ürettiğiyle karşılaştırılır.
function v8Coz(b: Buffer): V8Details {
  if (b.length < 8) throw new Error("v8 code-cache dosyası çok kısa");
  const temel = { size: b.length, magic_hex: b.subarray(0, 16).toString("hex") };
  if (b.length < 32 || (b.readUInt32LE(0) & 0xffff0000) >>> 0 !== 0xc0de0000) return { ...temel, recognized: false, coverage: "unknown" };
  const own = new Script("").createCachedData();
  const ayni = own.readUInt32LE(4) === b.readUInt32LE(4);
  // Yük uzunluğunun yeri sürüme göre kayar; yalnız aynı V8'de okunur.
  const uzunluk = ayni && b.readUInt32LE(20) <= b.length ? b.readUInt32LE(20) : null;
  return {
    ...temel,
    recognized: true,
    coverage: "header",
    version_hash: b.subarray(4, 8).readUInt32LE(0).toString(16).padStart(8, "0"),
    source_length: b.readUInt32LE(8) & 0x3fffffff,
    flag_hash: b.readUInt32LE(12).toString(16).padStart(8, "0"),
    payload_length: uzunluk,
    same_v8_as_server: ayni,
    server_v8: process.versions.v8,
  };
}

export function reaplus_v8cache_inspect(yol: string): Sonuc<V8Details> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_v8cache_inspect", dosya: yol, details: v8Coz(b) };
  } catch (e) {
    return engel(`v8cache çözülemedi: ${(e as Error).message}`);
  }
}

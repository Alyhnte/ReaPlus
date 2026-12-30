// artifact: VSIX (ZIP + extension.vsixmanifest) ve OCI image layout
// çevrimdışı envanteri. Çalıştırma/kurulum yok; yalnız başlık ve manifest
// okunur. Byte-level şartname: rust/rea-formats (vsix.rs/oci.rs). Bu modül
// çalışma zamanı sahibidir; REA_FORMATS_BIN verilirse testler parity koşar.
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { createHash } from "node:crypto";

export const VSIX_OCI_TOOLS = ["reaplus_vsix_inspect", "reaplus_oci_inspect"] as const;

type Engel = { ok: false; code: "capability_unsupported"; reason: string };
type Sinir = { ok: false; code: "resource_constraint"; resource: string; reason: string; maxBytes: number; size: number };
type Sonuc<T> = { ok: true; tool: string; dosya: string; details: T } | Engel | Sinir;

export const ARTIFACT_MAX_BYTES = 256 * 1024 * 1024;
export const ARTIFACT_ENTRY_MAX_BYTES = 16 * 1024 * 1024;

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

// --- ZIP (central directory) -----------------------------------------------
type ZipEntry = { name: string; method: number; compressed: number; uncompressed: number; offset: number };

function zipEntries(b: Buffer): ZipEntry[] {
  if (b.length < 22 || b.subarray(0, 4).toString("hex") !== "504b0304") throw new Error("zip imzası yok");
  const scan0 = Math.max(0, b.length - 65557);
  let eocd = -1;
  for (let i = b.length - 22; i >= scan0; i--) {
    if (b.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("zip EOCD bulunamadı");
  const count = b.readUInt16LE(eocd + 10);
  const cdSize = b.readUInt32LE(eocd + 12);
  const cdOffset = b.readUInt32LE(eocd + 16);
  if (cdOffset + cdSize > b.length) throw new Error("zip central dizin dosya dışında");
  const out: ZipEntry[] = [];
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    if (p + 46 > b.length || b.readUInt32LE(p) !== 0x02014b50) throw new Error("bozuk zip central başlığı");
    const method = b.readUInt16LE(p + 10);
    const compressed = b.readUInt32LE(p + 20);
    const uncompressed = b.readUInt32LE(p + 24);
    const nameLen = b.readUInt16LE(p + 28);
    const extraLen = b.readUInt16LE(p + 30);
    const commentLen = b.readUInt16LE(p + 32);
    const offset = b.readUInt32LE(p + 42);
    const nameEnd = p + 46 + nameLen;
    if (nameEnd > b.length) throw new Error("kesik zip üye adı");
    out.push({ name: b.subarray(p + 46, nameEnd).toString("utf8"), method, compressed, uncompressed, offset });
    p = nameEnd + extraLen + commentLen;
  }
  return out;
}

function zipReadEntry(b: Buffer, e: ZipEntry): Buffer {
  if (e.uncompressed > ARTIFACT_ENTRY_MAX_BYTES) throw new Error("zip üyesi sınır aşıyor");
  if (e.offset + 30 > b.length || b.readUInt32LE(e.offset) !== 0x04034b50) throw new Error("bozuk zip yerel başlık");
  const nameLen = b.readUInt16LE(e.offset + 26);
  const extraLen = b.readUInt16LE(e.offset + 28);
  const start = e.offset + 30 + nameLen + extraLen;
  const end = start + e.compressed;
  if (end > b.length) throw new Error("kesik zip üye verisi");
  const raw = b.subarray(start, end);
  if (e.method === 0) return Buffer.from(raw);
  if (e.method === 8) return inflateRawSync(raw, { maxOutputLength: ARTIFACT_ENTRY_MAX_BYTES });
  throw new Error(`desteklenmeyen zip sıkıştırma yöntemi: ${e.method}`);
}

// --- VSIX manifest ----------------------------------------------------------
type VsixDetails = {
  identity: { id: string | null; version: string | null; publisher: string | null };
  installation_targets: string[];
  assets: Array<{ type: string | null; path: string | null }>;
  entrypoints: string[];
  entries: string[];
  native_members: string[];
};

function xmlAttr(block: string, ad: string): string | null {
  const m = block.match(new RegExp(`\\b${ad}\\s*=\\s*"([^"]*)"`));
  return m ? m[1] : null;
}

function vsixCoz(b: Buffer): VsixDetails {
  const entries = zipEntries(b);
  const names = entries.map((e) => e.name);
  const manifestEntry = entries.find((e) => e.name.toLowerCase().endsWith("extension.vsixmanifest"));
  if (!manifestEntry) throw new Error("extension.vsixmanifest yok");
  // Namespace öneklerini at: <vs:Identity ...> -> <Identity ...>
  const xml = zipReadEntry(b, manifestEntry).toString("utf8").replace(/<(\/?)[A-Za-z_][\w.-]*:/g, "<$1");
  const idBlock = xml.match(/<Identity\b[^>]*>/)?.[0] ?? "";
  const targets = [...xml.matchAll(/<InstallationTarget\b[^>]*>/g)]
    .map((m) => xmlAttr(m[0], "Id")).filter((x): x is string => x !== null);
  const assets = [...xml.matchAll(/<Asset\b[^>]*>/g)].map((m) => ({
    type: xmlAttr(m[0], "Type"), path: xmlAttr(m[0], "Path"),
  }));
  const entrypoints = [...xml.matchAll(/<Entrypoint\b[^>]*>/g)]
    .map((m) => xmlAttr(m[0], "Id")).filter((x): x is string => x !== null);
  const nativeRe = /\.(dll|so|dylib|node|exe)$/i;
  return {
    identity: { id: xmlAttr(idBlock, "Id"), version: xmlAttr(idBlock, "Version"), publisher: xmlAttr(idBlock, "Publisher") },
    installation_targets: targets,
    assets,
    entrypoints,
    entries: names,
    native_members: names.filter((n) => nativeRe.test(n)),
  };
}

export function reaplus_vsix_inspect(yol: string): Sonuc<VsixDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_vsix_inspect", dosya: yol, details: vsixCoz(b) };
  } catch (e) {
    return engel(`vsix çözülemedi: ${(e as Error).message}`);
  }
}

// --- OCI layout -------------------------------------------------------------
type OciManifest = { media_type: string | null; digest: string; size: number | null; verified: boolean };
type OciDetails = {
  layout_version: string | null;
  manifests: OciManifest[];
};

function ociCoz(dizin: string): OciDetails {
  const layoutPath = join(dizin, "oci-layout");
  if (!existsSync(layoutPath)) throw new Error("oci-layout yok");
  let layoutVersion: string | null = null;
  try {
    const j = JSON.parse(readFileSync(layoutPath, "utf8")) as { imageLayoutVersion?: unknown };
    layoutVersion = typeof j.imageLayoutVersion === "string" ? j.imageLayoutVersion : null;
  } catch { /* bozuk layout: version null kalır, index yine denenir */ }
  const indexPath = join(dizin, "index.json");
  if (!existsSync(indexPath)) throw new Error("index.json yok");
  const index = JSON.parse(readFileSync(indexPath, "utf8")) as {
    manifests?: Array<{ mediaType?: unknown; digest?: unknown; size?: unknown }>;
  };
  if (!Array.isArray(index.manifests)) throw new Error("index.json manifests dizisi değil");
  const manifests: OciManifest[] = index.manifests.map((m) => {
    const digest = typeof m.digest === "string" ? m.digest : "";
    const size = typeof m.size === "number" && Number.isSafeInteger(m.size) ? m.size : null;
    let verified = false;
    const hex = digest.startsWith("sha256:") ? digest.slice("sha256:".length) : "";
    if (/^[0-9a-f]{64}$/.test(hex)) {
      const blob = join(dizin, "blobs", "sha256", hex);
      if (existsSync(blob)) {
        const bytes = readFileSync(blob);
        const h = createHash("sha256").update(bytes).digest("hex");
        verified = h === hex && (size === null || bytes.length === size);
      }
    }
    return { media_type: typeof m.mediaType === "string" ? m.mediaType : null, digest, size, verified };
  });
  return { layout_version: layoutVersion, manifests };
}

export function reaplus_oci_inspect(yol: string): Sonuc<OciDetails> {
  if (!yol) return engel("yol boş");
  try {
    const st = statSync(yol);
    if (!st.isDirectory()) return engel("OCI layout dizini değil");
  } catch {
    return engel(`dizin yok/okunamadı: ${yol}`);
  }
  try {
    return { ok: true, tool: "reaplus_oci_inspect", dosya: yol, details: ociCoz(yol) };
  } catch (e) {
    return engel(`oci çözülemedi: ${(e as Error).message}`);
  }
}

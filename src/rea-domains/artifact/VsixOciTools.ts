// artifact: VSIX (ZIP + extension.vsixmanifest) ve OCI image layout
// çevrimdışı envanteri. Çalıştırma/kurulum yok; yalnız başlık ve manifest
// okunur. Byte-level şartname: rust/rea-formats (vsix.rs/oci.rs). Bu modül
// çalışma zamanı sahibidir; REA_FORMATS_BIN verilirse testler parity koşar.
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from "node:fs";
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
  package_json: {
    path: string; name: string | null; version: string | null; publisher: string | null;
    main: string | null; browser: string | null; activation_events: string[]; contributes: Record<string, number>;
    commands: string[]; scripts: Record<string, string>;
  } | null;
};

const metin = (v: unknown): string | null => (typeof v === "string" ? v : null);
function paketJson(b: Buffer, entries: ZipEntry[]): VsixDetails["package_json"] {
  const e = entries.find((x) => x.name === "extension/package.json") ?? entries.find((x) => x.name === "package.json");
  if (!e) return null;
  const j = JSON.parse(zipReadEntry(b, e).toString("utf8").replace(/^\uFEFF/, "")) as Record<string, unknown>;
  const nesne = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
  const contributes = nesne(j.contributes);
  const komutlar = Array.isArray(contributes.commands) ? contributes.commands : [];
  return {
    path: e.name, name: metin(j.name), version: metin(j.version), publisher: metin(j.publisher),
    main: metin(j.main), browser: metin(j.browser),
    activation_events: Array.isArray(j.activationEvents) ? j.activationEvents.filter((x): x is string => typeof x === "string") : [],
    contributes: Object.fromEntries(Object.entries(contributes).map(([k, v]) => [k, Array.isArray(v) ? v.length : Object.keys(nesne(v)).length])),
    commands: komutlar.map((c) => metin(nesne(c).command)).filter((x): x is string => x !== null),
    scripts: Object.fromEntries(Object.entries(nesne(j.scripts)).filter((kv): kv is [string, string] => typeof kv[1] === "string")),
  };
}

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
  const pkg = paketJson(b, entries);
  for (const yol of [pkg?.main, pkg?.browser]) if (yol && !entrypoints.includes(yol)) entrypoints.push(yol);
  return {
    identity: { id: xmlAttr(idBlock, "Id"), version: xmlAttr(idBlock, "Version"), publisher: xmlAttr(idBlock, "Publisher") },
    installation_targets: targets,
    assets,
    entrypoints,
    entries: names,
    native_members: names.filter((n) => nativeRe.test(n)),
    package_json: pkg,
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
type OciBlob = { role: "manifest" | "index" | "config" | "layer"; media_type: string | null; digest: string; size: number | null; verified: boolean };
type OciManifest = { media_type: string | null; digest: string; size: number | null; verified: boolean };
type OciDetails = {
  layout_version: string | null;
  manifests: OciManifest[];
  blobs: OciBlob[];
  verified_all: boolean;
};
type Tanim = { mediaType?: unknown; digest?: unknown; size?: unknown };
const OCI_BLOB_SINIRI = 1000;

// Blob özeti parça parça hesaplanır (katmanlar büyük olabilir).
function blobDogrula(dizin: string, digest: string, size: number | null): { verified: boolean; yol: string | null } {
  const m = /^(sha256|sha512):([0-9a-f]+)$/.exec(digest);
  if (!m || m[2]!.length !== (m[1] === "sha256" ? 64 : 128)) return { verified: false, yol: null };
  const yol = join(dizin, "blobs", m[1]!, m[2]!);
  if (!existsSync(yol)) return { verified: false, yol: null };
  const h = createHash(m[1]!);
  let toplam = 0;
  const fd = openSync(yol, "r");
  try {
    const b = Buffer.alloc(1024 * 1024);
    for (let n = readSync(fd, b, 0, b.length, null); n > 0; n = readSync(fd, b, 0, b.length, null)) { h.update(b.subarray(0, n)); toplam += n; }
  } finally { closeSync(fd); }
  return { verified: h.digest("hex") === m[2] && (size === null || toplam === size), yol };
}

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
  const index = JSON.parse(readFileSync(indexPath, "utf8")) as { manifests?: Tanim[] };
  if (!Array.isArray(index.manifests)) throw new Error("index.json manifests dizisi değil");

  const blobs: OciBlob[] = [];
  const gorulen = new Map<string, boolean>();
  // Tanımlayıcı ve altındaki tüm blob'lar (manifest → config/layers, iç içe index) doğrulanır.
  const gez = (t: Tanim, role: OciBlob["role"], derinlik: number): boolean => {
    const digest = typeof t.digest === "string" ? t.digest : "";
    const size = typeof t.size === "number" && Number.isSafeInteger(t.size) ? t.size : null;
    const media_type = typeof t.mediaType === "string" ? t.mediaType : null;
    const onceki = gorulen.get(digest);
    if (onceki !== undefined) return onceki;
    if (blobs.length >= OCI_BLOB_SINIRI || derinlik > 4) return false;
    const { verified, yol } = blobDogrula(dizin, digest, size);
    gorulen.set(digest, verified);
    blobs.push({ role, media_type, digest, size, verified });
    let tumu = verified;
    if ((role === "manifest" || role === "index") && yol && statSync(yol).size <= ARTIFACT_ENTRY_MAX_BYTES) {
      try {
        const j = JSON.parse(readFileSync(yol, "utf8")) as { manifests?: Tanim[]; config?: Tanim; layers?: Tanim[] };
        for (const alt of j.manifests ?? []) tumu = gez(alt, "manifest", derinlik + 1) && tumu;
        if (j.config) tumu = gez(j.config, "config", derinlik + 1) && tumu;
        for (const alt of j.layers ?? []) tumu = gez(alt, "layer", derinlik + 1) && tumu;
      } catch { tumu = false; }
    }
    gorulen.set(digest, tumu);
    return tumu;
  };
  const manifests: OciManifest[] = index.manifests.map((m) => ({
    media_type: typeof m.mediaType === "string" ? m.mediaType : null,
    digest: typeof m.digest === "string" ? m.digest : "",
    size: typeof m.size === "number" && Number.isSafeInteger(m.size) ? m.size : null,
    verified: gez(m, "manifest", 0),
  }));
  return { layout_version: layoutVersion, manifests, blobs, verified_all: manifests.every((m) => m.verified) };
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

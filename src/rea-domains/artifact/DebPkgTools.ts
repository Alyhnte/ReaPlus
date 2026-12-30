// artifact: Debian .deb (ar + control tar) ve macOS flat .pkg (xar) çevrimdışı
// envanteri. Yürütme/kurulum yok; yalnız başlık ve dosya listeleri okunur.
// Byte-level şartname: rust/rea-formats (deb.rs/pkg.rs). Bu modül çalışma
// zamanı sahibidir; REA_FORMATS_BIN verilirse testler Rust parity'sini koşar.
import { existsSync, readFileSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import * as zlib from "node:zlib";
import { gunzipSync, inflateSync } from "node:zlib";

export const ARTIFACT_TOOLS = ["reaplus_deb_inspect", "reaplus_pkg_inspect"] as const;

type Engel = { ok: false; code: "capability_unsupported"; reason: string };
type Sinir = { ok: false; code: "resource_constraint"; reason: string; maxBytes: number; size: number };
type Sonuc<T> = { ok: true; tool: string; dosya: string; details: T } | Engel | Sinir;

export const ARTIFACT_MAX_BYTES = 256 * 1024 * 1024;
export const ARTIFACT_TOC_MAX_BYTES = 16 * 1024 * 1024;

const engel = (reason: string): Engel => ({ ok: false, code: "capability_unsupported", reason });
const sinir = (size: number, maxBytes: number): Sinir => ({
  ok: false, code: "resource_constraint", resource: "file",
  reason: `paket dosyası okuma sınırı aşıldı: ${size} > ${maxBytes} bayt`,
  maxBytes, size,
} as Sinir);

// Sinir hatası ayrı tutulur; diğer I/O hataları kapıdır.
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

function cstr(b: Buffer): string {
  const p = b.indexOf(0);
  return b.subarray(0, p < 0 ? b.length : p).toString("latin1");
}

type ArUye = { name: string; size: number; offset: number; data_offset: number };
type DebDetails = {
  magic: string;
  members: ArUye[];
  debian_binary: string | null;
  control: string | null;
  data: string | null;
  control_files: string[] | null;
  control_fields: Record<string, string> | null;
  maintainer_scripts: string[];
  note: string | null;
};

function tarAdlari(veri: Buffer, dosya?: (ad: string, icerik: Buffer) => void): string[] {
  const out: string[] = [];
  let off = 0;
  let uzunAd: string | null = null;
  while (off + 512 <= veri.length) {
    const h = veri.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    const ad = cstr(h.subarray(0, 100));
    const prefix = cstr(h.subarray(345, 500));
    const tam = prefix ? `${prefix}/${ad}` : ad;
    const boyut = Number.parseInt(cstr(h.subarray(124, 136)).trim(), 8);
    if (!Number.isSafeInteger(boyut) || boyut < 0) throw new Error("geçersiz tar boyutu");
    const tip = h[156] as number;
    const bas = off + 512, son = bas + boyut;
    if (son > veri.length) throw new Error("kesik tar girdisi");
    if (tip === 0x4c) uzunAd = cstr(veri.subarray(bas, son));
    else {
      const ad = uzunAd ?? tam;
      if (ad) { out.push(ad); dosya?.(ad, veri.subarray(bas, son)); }
      uzunAd = null;
    }
    off = son + ((512 - (boyut % 512)) % 512);
  }
  return out;
}

// control.tar[.gz|.zst|.xz|.lzma]; xz/lzma için PATH'teki `xz` gerekir.
function controlAc(ad: string, veri: Buffer): Buffer {
  const maks = ARTIFACT_TOC_MAX_BYTES;
  if (ad.endsWith(".tar")) return veri;
  if (ad.endsWith(".gz")) return gunzipSync(veri, { maxOutputLength: maks });
  if (ad.endsWith(".zst")) return zlib.zstdDecompressSync(veri, { maxOutputLength: maks });
  if (ad.endsWith(".xz") || ad.endsWith(".lzma")) {
    const r = spawnSync("xz", [...(ad.endsWith(".lzma") ? ["--format=lzma"] : []), "-dc"], { input: veri, maxBuffer: maks, timeout: 15_000, windowsHide: true });
    if (r.status !== 0) throw new Error(r.error ? "xz PATH'te yok" : "xz açılamadı");
    return r.stdout;
  }
  throw new Error("desteklenmeyen sıkıştırma");
}

function debCoz(b: Buffer): DebDetails {
  const magic = "!<arch>\n";
  if (b.length < magic.length || b.subarray(0, magic.length).toString("latin1") !== magic)
    throw new Error("deb ar imzası yok");
  const members: ArUye[] = [];
  let uzunAdlar = Buffer.alloc(0);
  let off = magic.length;
  while (off < b.length) {
    if (off + 60 > b.length) throw new Error("kesik ar üye başlığı");
    const h = b.subarray(off, off + 60);
    if (h.subarray(58, 60).toString("latin1") !== "`\n") throw new Error("bozuk ar üye sonlandırıcısı");
    const boyut = Number(cstr(h.subarray(48, 58)).trim());
    if (!Number.isSafeInteger(boyut) || boyut < 0) throw new Error("geçersiz ar boyutu");
    const hamAd = cstr(h.subarray(0, 16)).trimEnd();
    const veriBas = off + 60, veriSon = veriBas + boyut;
    if (veriSon > b.length) throw new Error("kesik ar üye verisi");
    const veri = b.subarray(veriBas, veriSon);
    let ad = hamAd.endsWith("/") ? hamAd.slice(0, -1) : hamAd;
    let dataOffset = veriBas, dataSize = boyut;
    if (hamAd === "//") uzunAdlar = Buffer.from(veri);
    else if (/^\/\d+$/.test(hamAd)) {
      const ix = Number(hamAd.slice(1));
      if (ix >= uzunAdlar.length) throw new Error("ar uzun ad ofseti dışında");
      const kuyruk = uzunAdlar.subarray(ix);
      const son = Math.min(...[kuyruk.indexOf(0x0a), kuyruk.indexOf(0x2f), kuyruk.indexOf(0)].filter((p) => p >= 0), kuyruk.length);
      ad = kuyruk.subarray(0, son).toString("latin1").replace(/\/$/, "");
    } else if (hamAd.startsWith("#1/")) {
      const n = Number(hamAd.slice(3));
      if (!Number.isSafeInteger(n) || n > veri.length) throw new Error("kesik BSD uzun adı");
      ad = veri.subarray(0, n).toString("latin1").replace(/\0+$/, "");
      dataOffset += n;
      dataSize -= n;
    }
    if (ad) members.push({ name: ad, size: dataSize, offset: off, data_offset: dataOffset });
    off = veriSon + (boyut % 2);
  }
  const debian = members.find((m) => m.name === "debian-binary");
  const control = members.find((m) => m.name.startsWith("control.tar"));
  const data = members.find((m) => m.name.startsWith("data.tar"));
  let controlFiles: string[] | null = null;
  let controlFields: Record<string, string> | null = null;
  let note: string | null = null;
  if (control) {
    try {
      controlFiles = tarAdlari(controlAc(control.name, b.subarray(control.data_offset, control.data_offset + control.size)), (ad, icerik) => {
        if (ad.replace(/^\.\//, "") !== "control") return;
        controlFields = {};
        let son = "";
        for (const satir of icerik.subarray(0, 64 * 1024).toString("utf8").split(/\r?\n/)) {
          const m = /^([A-Za-z0-9-]+):\s*(.*)$/.exec(satir);
          if (m) controlFields[(son = m[1]!)] = m[2]!;
          else if (son && /^\s/.test(satir)) controlFields[son] += `\n${satir.trim()}`;
        }
      });
    } catch (e) {
      note = `control arşivi çözülemedi (${control.name}): ${(e as Error).message}`;
    }
  }
  return {
    magic, members,
    debian_binary: debian ? b.subarray(debian.data_offset, debian.data_offset + debian.size).toString("latin1") : null,
    control: control?.name ?? null,
    data: data?.name ?? null,
    control_files: controlFiles,
    control_fields: controlFields,
    maintainer_scripts: (controlFiles ?? []).map((n) => n.replace(/^\.\//, "")).filter((n) => /^(?:preinst|postinst|prerm|postrm|config|triggers)$/.test(n)),
    note,
  };
}

type PkgUye = { name: string; kind: string | null; length: number | null };
type PkgDetails = {
  magic: string; header_size: number; version: number;
  compressed_length: number; uncompressed_length: number; checksum_algorithm: number;
  toc_offset: number; toc_length: number; members: PkgUye[]; toc_status: string;
};

function xmlEtiket(blok: string, ad: string): string | null {
  const ac = `<${ad}>`, kp = `</${ad}>`;
  const b = blok.indexOf(ac); if (b < 0) return null;
  const bas = b + ac.length, son = blok.indexOf(kp, bas);
  return son < 0 ? null : blok.slice(bas, son);
}
function xmlCo(s: string): string {
  return s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'").replace(/&amp;/g, "&").trim();
}
// İç içe <file> etiketlerini destekleyen XAR TOC okuyucu: çocuk <file> blokları
// (örn. dizin içindeki Payload) düşürülmez, üst düğüm kendi doğrudan metaverisini okur.
function tocCoz(xml: Buffer): PkgUye[] {
  const metin = xml.toString("utf8");
  const out: PkgUye[] = [];
  const tokenRe = /<file(?:\s[^>]*)?>|<\/file>/g;
  const yigin: { acSon: number; ilkCocukBas: number | null; idx: number }[] = [];
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(metin)) !== null) {
    if (m[0] === "</file>") {
      const ust = yigin.pop();
      if (!ust) continue;
      const kendiSon = ust.ilkCocukBas ?? m.index;
      const blok = metin.slice(ust.acSon, kendiSon);
      const ad = xmlEtiket(blok, "name");
      if (ad) {
        const kind = xmlEtiket(blok, "type");
        const lenRaw = xmlEtiket(blok, "length");
        const len = lenRaw === null ? null : Number(xmlCo(lenRaw));
        out[ust.idx] = { name: xmlCo(ad), kind: kind === null ? null : xmlCo(kind), length: len !== null && Number.isSafeInteger(len) ? len : null };
      }
    } else {
      if (yigin.length > 0 && yigin[yigin.length - 1]!.ilkCocukBas === null) {
        yigin[yigin.length - 1]!.ilkCocukBas = m.index;
      }
      const idx = out.length;
      out.push({ name: "", kind: null, length: null });
      yigin.push({ acSon: m.index + m[0].length, ilkCocukBas: null, idx });
    }
  }
  if (yigin.length > 0) throw new Error("kesik xar TOC dosya etiketi");
  return out.filter((u) => u.name.length > 0);
}

function pkgCoz(b: Buffer): PkgDetails {
  if (b.length < 28 || b.subarray(0, 4).toString("latin1") !== "xar!") throw new Error("xar imzası yok");
  const headerSize = b.readUInt16BE(4);
  if (headerSize < 28 || headerSize > b.length) throw new Error("kesik/bozuk xar başlığı");
  const version = b.readUInt16BE(6);
  if (version !== 1) throw new Error(`desteklenmeyen xar sürümü: ${version}`);
  const compressed = b.readBigUInt64BE(8);
  const uncompressed = b.readBigUInt64BE(16);
  const checksum = b.readUInt32BE(24);
  if (compressed > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("xar TOC boyutu taşması");
  const tocLength = Number(compressed);
  if (headerSize + tocLength > b.length) throw new Error("kesik xar TOC");
  if (uncompressed > BigInt(ARTIFACT_TOC_MAX_BYTES)) throw new Error("xar TOC boyutu sınırında");
  const toc = inflateSync(b.subarray(headerSize, headerSize + tocLength), { maxOutputLength: ARTIFACT_TOC_MAX_BYTES });
  if (toc.length !== Number(uncompressed)) throw new Error("xar TOC boyutu uyumsuz");
  return {
    magic: "xar!", header_size: headerSize, version,
    compressed_length: tocLength,
    uncompressed_length: Number(uncompressed),
    checksum_algorithm: checksum,
    toc_offset: headerSize, toc_length: tocLength,
    members: tocCoz(toc), toc_status: "decoded",
  };
}

export function reaplus_deb_inspect(yol: string): Sonuc<DebDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_deb_inspect", dosya: yol, details: debCoz(b) };
  } catch (e) {
    return engel(`deb çözülemedi: ${(e as Error).message}`);
  }
}

export function reaplus_pkg_inspect(yol: string): Sonuc<PkgDetails> {
  const { b, hata } = dosyaOku(yol);
  if (hata || !b) return hata!;
  try {
    return { ok: true, tool: "reaplus_pkg_inspect", dosya: yol, details: pkgCoz(b) };
  } catch (e) {
    return engel(`pkg/xar çözülemedi: ${(e as Error).message}`);
  }
}

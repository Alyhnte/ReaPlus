// reaplus_pyinstaller_extract: PyInstaller CArchive + PYZ açıcı (offline).
// Python çalıştırılmaz; .pyc dosyaları başlık eklenerek yazılır.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { inflateSync } from "node:zlib";
import { dosyaBaytlari } from "./Girdi.js";

const COOKIE = Buffer.from("4d45490c0b0a0b0e", "hex");
const GIRDI_SINIRI = 256 * 1024 * 1024;
const TOPLAM_SINIRI = 1024 * 1024 * 1024;

interface Girdi { ad: string; tur: string; boyut: number; kaynak: "carchive" | "pyz"; oku: () => Buffer }

// PYZ içindekiler tablosu için küçük marshal çözücü (liste, demet, sözlük, int, dize).
export function marshalCoz(b: Buffer): unknown {
  let p = 0, butce = 2_000_000;
  const refs: unknown[] = [];
  const bayt = (): number => { if (p >= b.length) throw new Error("marshal kesik"); return b[p++] as number; };
  const i32 = (): number => { if (p + 4 > b.length) throw new Error("marshal kesik"); const v = b.readInt32LE(p); p += 4; return v; };
  const dize = (n: number, kod: BufferEncoding): string => { if (n < 0 || p + n > b.length) throw new Error("marshal dizesi kesik"); const s = b.toString(kod, p, p + n); p += n; return s; };
  const BOS = Symbol("bos");
  const oku = (derinlik: number): unknown => {
    if (--butce < 0 || derinlik > 32) throw new Error("marshal çok büyük");
    const ham = bayt(), tur = String.fromCharCode(ham & 0x7f);
    const yer = ham & 0x80 ? refs.push(null) - 1 : -1;
    const kaydet = <T>(v: T): T => { if (yer >= 0) refs[yer] = v; return v; };
    if (tur === "0") return BOS;
    if (tur === "N") return kaydet(null);
    if (tur === "T") return kaydet(true);
    if (tur === "F") return kaydet(false);
    if (tur === "i") return kaydet(i32());
    if (tur === "l") {
      const n = i32();
      let v = 0;
      for (let k = 0; k < Math.abs(n); k++) { if (p + 2 > b.length) throw new Error("marshal kesik"); v += b.readUInt16LE(p) * 32768 ** k; p += 2; }
      return kaydet(n < 0 ? -v : v);
    }
    if (tur === "z" || tur === "Z") return kaydet(dize(bayt(), "latin1"));
    if (tur === "a" || tur === "A") return kaydet(dize(i32(), "latin1"));
    if (tur === "u" || tur === "t") return kaydet(dize(i32(), "utf8"));
    if (tur === "s") return kaydet(dize(i32(), "latin1"));
    if (tur === "r") return refs[i32()];
    if (tur === ")" || tur === "(" || tur === "[") {
      const n = tur === ")" ? bayt() : i32();
      const dizi: unknown[] = kaydet([]);
      for (let k = 0; k < n; k++) dizi.push(oku(derinlik + 1));
      return dizi;
    }
    if (tur === "{") {
      const m = kaydet(new Map<unknown, unknown>());
      for (;;) {
        const anahtar = oku(derinlik + 1);
        if (anahtar === BOS) return m;
        m.set(anahtar, oku(derinlik + 1));
      }
    }
    throw new Error(`marshal bilinmeyen tür: ${tur}`);
  };
  return oku(0);
}

const ac = (b: Buffer): Buffer => inflateSync(b, { maxOutputLength: GIRDI_SINIRI });

// .pyc: 16 baytlık başlık yoksa eklenir (magic + bayrak 0 + zaman 0 + boy 0).
function pycYap(magic: Buffer | null, veri: Buffer): Buffer {
  if (!magic || (veri.length > 4 && veri[2] === 0x0d && veri[3] === 0x0a)) return veri;
  return Buffer.concat([magic, Buffer.alloc(12), veri]);
}

export function carchiveAc(b: Buffer): { pyver: number; pylib: string; magic: Buffer | null; girdiler: Girdi[]; uyarilar: string[] } | null {
  const c = b.lastIndexOf(COOKIE);
  if (c < 0 || c + 88 > b.length) return null;
  const paketBoy = b.readUInt32BE(c + 8), tocOfs = b.readUInt32BE(c + 12), tocBoy = b.readUInt32BE(c + 16);
  const pyver = b.readUInt32BE(c + 20), pylib = b.toString("latin1", c + 24, c + 88).replace(/\0.*$/, "");
  const bas = c + 88 - paketBoy;
  if (bas < 0 || bas + tocOfs + tocBoy > b.length) return null;
  const uyarilar: string[] = [];
  const ham: { ad: string; tur: string; boyut: number; oku: () => Buffer }[] = [];
  for (let p = bas + tocOfs, son = p + tocBoy; p + 18 <= son && ham.length < 100_000;) {
    const n = b.readUInt32BE(p);
    if (n < 18 || p + n > son) break;
    const ofs = bas + b.readUInt32BE(p + 4), sikisik = b.readUInt32BE(p + 8), boyut = b.readUInt32BE(p + 12);
    const bayrak = b[p + 16] as number, tur = String.fromCharCode(b[p + 17] as number);
    const ad = b.toString("utf8", p + 18, p + n).replace(/\0.*$/, "");
    if (ofs + sikisik <= b.length) {
      ham.push({ ad, tur, boyut, oku: () => { const v = b.subarray(ofs, ofs + sikisik); return bayrak === 1 ? ac(v) : v; } });
    } else uyarilar.push(`girdi dosya dışında: ${ad}`);
    p += n;
  }
  // PYZ arşivleri: pyc magic'i ve modül tablosu.
  let magic: Buffer | null = null;
  const pyzModulleri: { ad: string; veri: () => Buffer; boyut: number; paket: boolean }[] = [];
  for (const g of ham.filter((x) => x.tur === "z")) {
    try {
      const z = g.oku();
      if (z.toString("latin1", 0, 4) !== "PYZ\0") continue;
      magic ??= Buffer.from(z.subarray(4, 8));
      const toc = marshalCoz(z.subarray(z.readUInt32BE(8)));
      const ciftler = toc instanceof Map ? [...toc] : (toc as [unknown, unknown][]);
      for (const [ad, bilgi] of ciftler) {
        const [paket, ofs, boy] = bilgi as [number | boolean, number, number];
        if (typeof ad !== "string" || ofs + boy > z.length) continue;
        pyzModulleri.push({ ad, boyut: boy, paket: paket === 1 || paket === true, veri: () => ac(z.subarray(ofs, ofs + boy)) });
      }
    } catch (e) { uyarilar.push(`PYZ çözülemedi (${g.ad}): ${(e as Error).message} — şifreli arşiv olabilir`); }
  }
  const girdiler: Girdi[] = ham.map((g) => {
    const kod = g.tur === "s" || g.tur === "m" || g.tur === "M";
    return { ad: kod ? `${g.ad}.pyc` : g.ad, tur: g.tur, boyut: g.boyut, kaynak: "carchive" as const, oku: kod ? () => pycYap(magic, g.oku()) : g.oku };
  });
  for (const m of pyzModulleri) {
    const ad = `PYZ/${m.ad.replace(/\./g, "/")}${m.paket ? "/__init__" : ""}.pyc`;
    girdiler.push({ ad, tur: "pyz", boyut: m.boyut, kaynak: "pyz", oku: () => pycYap(magic, m.veri()) });
  }
  return { pyver, pylib, magic, girdiler, uyarilar };
}

// Arşiv adları güvenilmez: kök, sürücü ve ".." parçaları atılır.
export function guvenliAd(ad: string): string {
  const parcalar = ad.replace(/\\/g, "/").split("/")
    .filter((p) => p && p !== "." && p !== "..")
    .map((p) => p.replace(/[<>:"|?*\x00-\x1f]/g, "_").replace(/[. ]+$/, "_"))
    .map((p) => (/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(p) ? `_${p}` : p));
  return parcalar.join("/") || "_";
}

export function reaplus_pyinstaller_extract(yol: string, secenek: { out?: string; filter?: string; offset?: number; limit?: number } = {}) {
  const engel = (neden: string) => ({ ok: false as const, code: "capability_unsupported" as const, neden });
  if (!yol || !existsSync(yol)) return engel(`dosya yok: ${yol}`);
  let b: Buffer;
  try { b = dosyaBaytlari(yol); } catch (e) { return engel((e as Error).message); }
  const a = carchiveAc(b);
  if (!a) return engel("PyInstaller CArchive cookie'si yok ya da bozuk (Nuitka bu araçla açılmaz)");
  const eslesen = secenek.filter ? a.girdiler.filter((g) => g.ad.includes(secenek.filter as string)) : a.girdiler;
  const offset = Math.max(0, secenek.offset ?? 0);
  const sayfa = eslesen.slice(offset, offset + Math.min(5000, Math.max(1, secenek.limit ?? 200)));
  let yazilan = 0, toplam = 0;
  const dosyalar = new Map<Girdi, { dosya: string; sha256: string }>();
  if (secenek.out) {
    // Çıkarma sayfayla sınırlı değildir: filtreye uyan her girdi yazılır.
    for (const g of eslesen) {
      try {
        const veri = g.oku();
        toplam += veri.length;
        if (toplam > TOPLAM_SINIRI) { a.uyarilar.push("toplam çıkarma sınırı (1 GiB) aşıldı; kalanlar yazılmadı"); break; }
        const hedef = join(secenek.out, guvenliAd(g.ad));
        mkdirSync(dirname(hedef), { recursive: true });
        writeFileSync(hedef, veri);
        dosyalar.set(g, { dosya: hedef, sha256: createHash("sha256").update(veri).digest("hex") });
        yazilan++;
      } catch (e) { if (a.uyarilar.length < 50) a.uyarilar.push(`${g.ad}: ${(e as Error).message}`); }
    }
  }
  return {
    ok: true as const, arac: "reaplus_pyinstaller_extract", dosya: yol,
    python: a.pyver >= 100 ? `${Math.floor(a.pyver / 100)}.${a.pyver % 100}` : `${Math.floor(a.pyver / 10)}.${a.pyver % 10}`,
    pylib: a.pylib, pyc_magic: a.magic?.toString("hex") ?? null,
    sayi: sayfa.length, toplam: eslesen.length, offset, truncated: offset + sayfa.length < eslesen.length, yazilan,
    girdiler: sayfa.map((g) => ({ ad: g.ad, tur: g.tur, kaynak: g.kaynak, boyut: g.boyut, dosya: dosyalar.get(g)?.dosya ?? null, sha256: dosyalar.get(g)?.sha256 ?? null })),
    uyarilar: a.uyarilar,
  };
}

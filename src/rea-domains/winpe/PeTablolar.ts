// PE dizin yürüyücüleri (salt okuma): bölümler, import/delay-import, export,
// x64/ARM64 .pdata, resource ağacı ve CLR dizini. Tüm sayaçlar sınırlıdır.
import { peBaslikOku, peCstr, peRvaCev, type PeBaslik } from "./PeReader.js";

export interface PeGorunum { b: Buffer; dv: DataView; h: PeBaslik }

export function peAc(b: Buffer): PeGorunum | null {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const h = peBaslikOku(b, dv);
  return h ? { b, dv, h } : null;
}

/** DataDirectory[idx]; NumberOfRvaAndSizes dışındaysa sıfır döner. */
export function peDizin({ b, dv, h }: PeGorunum, idx: number): { rva: number; size: number } {
  const opt = dv.getUint32(0x3c, true) + 24;
  const taban = opt + (h.is64 ? 112 : 96);
  if (taban > b.length) return { rva: 0, size: 0 };
  const adet = Math.min(dv.getUint32(taban - 4, true) || 16, 16); // 0: alan doldurulmamış
  if (idx >= adet || taban + (idx + 1) * 8 > h.secOff || taban + (idx + 1) * 8 > b.length) return { rva: 0, size: 0 };
  return { rva: dv.getUint32(taban + idx * 8, true), size: dv.getUint32(taban + idx * 8 + 4, true) };
}

export interface PeBolum {
  ad: string; vsize: number; vaddr: number; raw_ofset: number; raw_boyut: number;
  bayraklar_hex: string; okunur: boolean; yazilir: boolean; calisir: boolean;
}

// "/123" biçimindeki uzun ad COFF dize tablosundan çözülür (MinGW/Go çıktıları).
function uzunAd({ b, dv }: PeGorunum, ad: string): string {
  const m = /^\/(\d+)$/.exec(ad);
  if (!m) return ad;
  const coff = dv.getUint32(0x3c, true) + 4;
  const tablo = dv.getUint32(coff + 8, true), sayi = dv.getUint32(coff + 12, true);
  if (!tablo) return ad;
  return peCstr(b, tablo + sayi * 18 + Number(m[1])) || ad;
}

export function peBolumler(g: PeGorunum): PeBolum[] {
  const { b, dv, h } = g;
  const out: PeBolum[] = [];
  for (let i = 0; i < Math.min(h.nsec, 96); i++) {
    const o = h.secOff + i * 40;
    if (o + 40 > b.length) break;
    const f = dv.getUint32(o + 36, true);
    out.push({
      ad: uzunAd(g, b.subarray(o, o + 8).toString("latin1").replace(/\0.*$/, "")),
      vsize: dv.getUint32(o + 8, true), vaddr: dv.getUint32(o + 12, true),
      raw_boyut: dv.getUint32(o + 16, true), raw_ofset: dv.getUint32(o + 20, true),
      bayraklar_hex: `0x${f.toString(16)}`,
      okunur: (f & 0x40000000) !== 0, yazilir: (f & 0x80000000) !== 0, calisir: (f & 0x20000000) !== 0,
    });
  }
  return out;
}

export interface PeImportDll { dll: string; gecikmeli: boolean; fonksiyonlar: string[] }

const MAKS_DLL = 1024, MAKS_FONKSIYON = 50_000;

function thunkAdlari({ b, dv, h }: PeGorunum, dll: string, thunkRva: number, out: string[], sayac: { n: number }): void {
  const adim = h.is64 ? 8 : 4;
  for (let j = 0; j < 16_384 && sayac.n < MAKS_FONKSIYON; j++) {
    const to = peRvaCev(b, dv, h, thunkRva + j * adim);
    if (to < 0 || to + adim > b.length) return;
    const v: bigint = adim === 8 ? dv.getBigUint64(to, true) : BigInt(dv.getUint32(to, true));
    if (v === 0n) return;
    if (v >> (adim === 8 ? 63n : 31n)) { out.push(`${dll}#ordinal_${Number(v & 0xffffn)}`); sayac.n++; continue; }
    const ho = peRvaCev(b, dv, h, Number(v & 0x7fffffffn));
    if (ho < 0) continue;
    const fn = peCstr(b, ho + 2);
    if (fn) { out.push(`${dll}!${fn}`); sayac.n++; }
  }
}

/** Normal ve delay-load import tabloları; kesme yalnız sert güvenlik tavanında olur. */
export function peImportlar(g: PeGorunum): { dllers: PeImportDll[]; tavan: boolean } {
  const { b, dv, h } = g;
  const dllers: PeImportDll[] = [];
  const sayac = { n: 0 };
  const imp = peDizin(g, 1);
  if (imp.rva) {
    // Bildirilen dizin boyutu yürüyüşü sınırlar (0 ise null tanımlayıcıya kadar).
    const sinir = imp.size ? Math.min(Math.max(1, Math.floor(imp.size / 20)), MAKS_DLL) : MAKS_DLL;
    for (let k = 0; k < sinir; k++) {
      const ro = peRvaCev(b, dv, h, imp.rva + k * 20);
      if (ro < 0 || ro + 20 > b.length) break;
      const ilt = dv.getUint32(ro, true), adRva = dv.getUint32(ro + 12, true), ft = dv.getUint32(ro + 16, true);
      if (!ilt && !adRva && !ft) break;
      const ao = adRva ? peRvaCev(b, dv, h, adRva) : -1;
      const dll = ao >= 0 ? peCstr(b, ao) : "";
      if (!dll) continue;
      const fns: string[] = [];
      thunkAdlari(g, dll, ilt || ft, fns, sayac);
      dllers.push({ dll, gecikmeli: false, fonksiyonlar: fns });
    }
  }
  const gec = peDizin(g, 13);
  if (gec.rva) {
    for (let k = 0; k < MAKS_DLL; k++) {
      const ro = peRvaCev(b, dv, h, gec.rva + k * 32);
      if (ro < 0 || ro + 32 > b.length) break;
      const nitelik = dv.getUint32(ro, true), adRva = dv.getUint32(ro + 4, true), intRva = dv.getUint32(ro + 16, true);
      if (!adRva) break;
      if (!(nitelik & 1)) continue; // eski VA tabanlı biçim: adres tabanı gerektirir
      const ao = peRvaCev(b, dv, h, adRva);
      const dll = ao >= 0 ? peCstr(b, ao) : "";
      if (!dll) continue;
      const fns: string[] = [];
      if (intRva) thunkAdlari(g, dll, intRva, fns, sayac);
      dllers.push({ dll, gecikmeli: true, fonksiyonlar: fns });
    }
  }
  return { dllers, tavan: sayac.n >= MAKS_FONKSIYON };
}

export interface PeExport { ordinal: number; ad: string | null; rva: number; forwarder: string | null }

export function peExportlar(g: PeGorunum): { dll: string; taban: number; exports: PeExport[] } | null {
  const { b, dv, h } = g;
  const d = peDizin(g, 0);
  if (!d.rva) return null;
  const o = peRvaCev(b, dv, h, d.rva);
  if (o < 0 || o + 40 > b.length) return null;
  const adRva = dv.getUint32(o + 12, true), taban = dv.getUint32(o + 16, true);
  const nFn = Math.min(dv.getUint32(o + 20, true), 65_536), nAd = Math.min(dv.getUint32(o + 24, true), 65_536);
  const fnTab = peRvaCev(b, dv, h, dv.getUint32(o + 28, true));
  const adTab = peRvaCev(b, dv, h, dv.getUint32(o + 32, true));
  const ordTab = peRvaCev(b, dv, h, dv.getUint32(o + 36, true));
  const adlar = new Map<number, string>();
  if (adTab >= 0 && ordTab >= 0) {
    for (let i = 0; i < nAd; i++) {
      if (adTab + i * 4 + 4 > b.length || ordTab + i * 2 + 2 > b.length) break;
      const no = peRvaCev(b, dv, h, dv.getUint32(adTab + i * 4, true));
      if (no >= 0) adlar.set(dv.getUint16(ordTab + i * 2, true), peCstr(b, no));
    }
  }
  const exports: PeExport[] = [];
  if (fnTab >= 0) {
    for (let i = 0; i < nFn && fnTab + i * 4 + 4 <= b.length; i++) {
      const rva = dv.getUint32(fnTab + i * 4, true);
      if (!rva) continue;
      let forwarder: string | null = null;
      if (rva >= d.rva && rva < d.rva + d.size) {
        const fo = peRvaCev(b, dv, h, rva);
        forwarder = fo >= 0 ? peCstr(b, fo) : null;
      }
      exports.push({ ordinal: taban + i, ad: adlar.get(i) ?? null, rva, forwarder });
    }
  }
  const ao = adRva ? peRvaCev(b, dv, h, adRva) : -1;
  return { dll: ao >= 0 ? peCstr(b, ao) : "", taban, exports };
}

export interface PeFonksiyonAraligi { basla: number; bitis: number }

/** .pdata (Exception Directory): x64 RUNTIME_FUNCTION ya da ARM64 kayıtları. */
export function pePdata(g: PeGorunum): PeFonksiyonAraligi[] {
  const { b, dv, h } = g;
  const d = peDizin(g, 3);
  if (!d.rva || !d.size) return [];
  const o = peRvaCev(b, dv, h, d.rva);
  if (o < 0) return [];
  const out: PeFonksiyonAraligi[] = [];
  if (h.machine === 0x8664) {
    for (let i = 0; i + 12 <= d.size && o + i + 12 <= b.length; i += 12) {
      const basla = dv.getUint32(o + i, true), bitis = dv.getUint32(o + i + 4, true);
      if (!basla || bitis <= basla) continue;
      // UNW_FLAG_CHAININFO: aynı fonksiyonun devam parçası.
      const uo = peRvaCev(b, dv, h, dv.getUint32(o + i + 8, true));
      if (uo >= 0 && uo < b.length && ((b[uo] as number) >> 3) & 0x4) continue;
      out.push({ basla, bitis });
    }
  } else if (h.machine === 0xaa64) {
    for (let i = 0; i + 8 <= d.size && o + i + 8 <= b.length; i += 8) {
      const basla = dv.getUint32(o + i, true), veri = dv.getUint32(o + i + 4, true);
      if (!basla) continue;
      let uzunluk = 0;
      if (veri & 3) uzunluk = ((veri >>> 2) & 0x7ff) * 4;
      else {
        const xo = peRvaCev(b, dv, h, veri);
        if (xo >= 0 && xo + 4 <= b.length) uzunluk = (dv.getUint32(xo, true) & 0x3ffff) * 4;
      }
      out.push({ basla, bitis: basla + uzunluk });
    }
  }
  return out.sort((x, y) => x.basla - y.basla);
}

export interface PeKaynak { tur: string; ad: string; dil: number; rva: number; ofset: number; boyut: number }

export const RT_ADLARI: Record<number, string> = {
  1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR", 8: "FONT",
  9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON",
  16: "VERSION", 23: "HTML", 24: "MANIFEST",
};

/** Kaynak ağacının üç seviyesini (tür/ad/dil) yürür. */
export function peKaynaklar(g: PeGorunum, maks = 4096): PeKaynak[] {
  const { b, dv, h } = g;
  const d = peDizin(g, 2);
  if (!d.rva) return [];
  const kok = peRvaCev(b, dv, h, d.rva);
  if (kok < 0) return [];
  const out: PeKaynak[] = [];
  const adOku = (v: number, tur: boolean): string => {
    if (v & 0x80000000) {
      const o = kok + (v & 0x7fffffff);
      if (o + 2 > b.length) return "?";
      const n = Math.min(dv.getUint16(o, true), 256);
      return b.subarray(o + 2, Math.min(o + 2 + n * 2, b.length)).toString("utf16le");
    }
    return tur ? (RT_ADLARI[v] ?? `TYPE_${v}`) : `#${v}`;
  };
  const yuru = (goreli: number, seviye: number, yol: string[]): void => {
    const o = kok + goreli;
    if (o < 0 || o + 16 > b.length) return;
    const n = Math.min(dv.getUint16(o + 12, true) + dv.getUint16(o + 14, true), 2048);
    for (let i = 0; i < n && out.length < maks; i++) {
      const e = o + 16 + i * 8;
      if (e + 8 > b.length) return;
      const kimlik = dv.getUint32(e, true), veri = dv.getUint32(e + 4, true);
      if (veri & 0x80000000) {
        if (seviye < 2) yuru(veri & 0x7fffffff, seviye + 1, [...yol, adOku(kimlik, seviye === 0)]);
        continue;
      }
      const vo = kok + veri;
      if (vo + 16 > b.length) continue;
      const rva = dv.getUint32(vo, true), boyut = dv.getUint32(vo + 4, true);
      const ofset = peRvaCev(b, dv, h, rva);
      out.push({ tur: yol[0] ?? adOku(kimlik, true), ad: yol[1] ?? "#0", dil: kimlik & 0xffff, rva, ofset, boyut });
    }
  };
  yuru(0, 0, []);
  return out;
}

/** CLR (COM descriptor) dizini geçerli bir COR20 başlığını gösteriyor mu. */
export function peClrMi(g: PeGorunum): boolean {
  const d = peDizin(g, 14);
  if (!d.rva || d.size < 16) return false;
  const o = peRvaCev(g.b, g.dv, g.h, d.rva);
  return o >= 0 && o + 16 <= g.b.length && g.dv.getUint32(o, true) === 72;
}

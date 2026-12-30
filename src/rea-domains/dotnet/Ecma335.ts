// ECMA-335 metadata okuyucu (Partition II): akışlar, tüm tablolar, ad çözümü,
// IL gövde sınırları. Yalnız okur; assembly yüklenmez.

// Sütun türleri: 2/4 sabit, s=#Strings, g=#GUID, b=#Blob, "t:N" düz indeks, "c:ad" kodlu indeks.
const SEMALAR: Record<number, string> = {
  0x00: "2 s g g g", 0x01: "c:rs s s", 0x02: "4 s s c:tdr t:4 t:6", 0x03: "t:4", 0x04: "2 s b", 0x05: "t:6",
  0x06: "4 2 2 s b t:8", 0x07: "t:8", 0x08: "2 2 s", 0x09: "t:2 c:tdr", 0x0a: "c:mrp s b", 0x0b: "2 c:hc b",
  0x0c: "c:hca c:cat b", 0x0d: "c:hfm b", 0x0e: "2 c:hds b", 0x0f: "2 4 t:2", 0x10: "4 t:4", 0x11: "b",
  0x12: "t:2 t:20", 0x13: "t:20", 0x14: "2 s c:tdr", 0x15: "t:2 t:23", 0x16: "t:23", 0x17: "2 s b",
  0x18: "2 t:6 c:hs", 0x19: "t:2 c:mdr c:mdr", 0x1a: "s", 0x1b: "b", 0x1c: "2 c:mf s t:26", 0x1d: "4 t:4",
  0x1e: "4 4", 0x1f: "4", 0x20: "4 2 2 2 2 4 b s s", 0x21: "4", 0x22: "4 4 4", 0x23: "2 2 2 2 4 b s s b",
  0x24: "4 t:35", 0x25: "4 4 4 t:35", 0x26: "4 s b", 0x27: "4 4 s s c:impl", 0x28: "4 4 s c:impl",
  0x29: "t:2 t:2", 0x2a: "2 2 c:tomd s", 0x2b: "c:mdr b", 0x2c: "t:42 c:tdr",
};
const KODLU: Record<string, [number, number[]]> = {
  tdr: [2, [2, 1, 27]], hc: [2, [4, 8, 23]],
  hca: [5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43]],
  hfm: [1, [4, 8]], hds: [2, [2, 6, 32]], mrp: [3, [2, 1, 26, 6, 27]], hs: [1, [20, 23]],
  mdr: [1, [6, 10]], mf: [1, [4, 6]], impl: [2, [38, 35, 39]], cat: [3, [-1, -1, 6, 10, -1]],
  rs: [2, [0, 26, 35, 1]], tomd: [1, [2, 6]],
};

interface PeBolum { va: number; vboy: number; ham: number; hamBoy: number }

export interface Ecma {
  sayi(tablo: number): number;
  /** 1 tabanlı satır; yoksa boş dizi. */
  satir(tablo: number, no: number): number[];
  dize(ofset: number): string;
  usDize(ofset: number): string | null;
  rvaOfset(rva: number): number;
  buf: Buffer;
}

export function ecmaAc(buf: Buffer): Ecma | null {
  if (buf.length < 0x100 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 24 > buf.length || buf.toString("latin1", pe, pe + 4) !== "PE\0\0") return null;
  const bolumSayisi = buf.readUInt16LE(pe + 6), optBoy = buf.readUInt16LE(pe + 20), opt = pe + 24;
  if (opt + optBoy > buf.length || optBoy < 96) return null;
  const sihir = buf.readUInt16LE(opt);
  const dizin = sihir === 0x20b ? opt + 112 : sihir === 0x10b ? opt + 96 : -1;
  if (dizin < 0 || dizin + 15 * 8 > buf.length) return null;
  const bolumler: PeBolum[] = [];
  for (let i = 0, o = opt + optBoy; i < bolumSayisi && o + 40 <= buf.length; i++, o += 40) {
    bolumler.push({ vboy: buf.readUInt32LE(o + 8), va: buf.readUInt32LE(o + 12), hamBoy: buf.readUInt32LE(o + 16), ham: buf.readUInt32LE(o + 20) });
  }
  const rvaOfset = (rva: number): number => {
    for (const b of bolumler) {
      if (rva >= b.va && rva < b.va + Math.max(b.vboy, b.hamBoy)) return rva - b.va < b.hamBoy ? b.ham + rva - b.va : -1;
    }
    return -1;
  };
  const clr = rvaOfset(buf.readUInt32LE(dizin + 14 * 8));
  if (clr < 0 || clr + 72 > buf.length) return null;
  const kok = rvaOfset(buf.readUInt32LE(clr + 8));
  if (kok < 0 || kok + 24 > buf.length || buf.readUInt32LE(kok) !== 0x424a5342) return null;
  let p = (kok + 16 + buf.readUInt32LE(kok + 12) + 3) & ~3;
  if (p + 4 > buf.length) return null;
  const akisSayisi = buf.readUInt16LE(p + 2);
  p += 4;
  const akis: Record<string, Buffer> = {};
  for (let i = 0; i < akisSayisi && i < 16 && p + 8 < buf.length; i++) {
    const o = buf.readUInt32LE(p), boy = buf.readUInt32LE(p + 4);
    p += 8;
    const son = buf.indexOf(0, p);
    if (son < 0 || son - p > 32) return null;
    akis[buf.toString("latin1", p, son)] = buf.subarray(kok + o, Math.min(buf.length, kok + o + boy));
    p = (son + 4) & ~3;
  }
  const t = akis["#~"] ?? akis["#-"];
  if (!t || t.length < 24) return null;
  const yigin = t[6] as number, gecerli = t.readBigUInt64LE(8);
  const adet = new Array<number>(64).fill(0);
  let q = 24;
  for (let i = 0; i < 64; i++) {
    if (gecerli & (1n << BigInt(i))) {
      if (q + 4 > t.length) return null;
      adet[i] = t.readUInt32LE(q);
      q += 4;
    }
  }
  if (yigin & 0x40) q += 4; // ek veri
  const boyu = (tur: string): number => {
    if (tur === "2") return 2;
    if (tur === "4") return 4;
    if (tur === "s") return yigin & 1 ? 4 : 2;
    if (tur === "g") return yigin & 2 ? 4 : 2;
    if (tur === "b") return yigin & 4 ? 4 : 2;
    const [on, ad] = tur.split(":") as [string, string];
    if (on === "t") return (adet[Number(ad)] as number) > 0xffff ? 4 : 2;
    const [bit, tablolar] = KODLU[ad] as [number, number[]];
    return Math.max(0, ...tablolar.map((n) => (n < 0 ? 0 : (adet[n] as number)))) >= 1 << (16 - bit) ? 4 : 2;
  };
  const duzen: { bas: number; satirBoy: number; sutun: number[] }[] = [];
  for (let i = 0; i < 64; i++) {
    if (!adet[i]) continue;
    const sema = SEMALAR[i];
    if (!sema) break; // bilinmeyen tablo: sonrasının ofseti hesaplanamaz
    const sutun = sema.split(" ").map(boyu);
    const satirBoy = sutun.reduce((a, b) => a + b, 0);
    duzen[i] = { bas: q, satirBoy, sutun };
    q += satirBoy * (adet[i] as number);
  }
  const strings = akis["#Strings"] ?? Buffer.alloc(0);
  const us = akis["#US"] ?? Buffer.alloc(0);
  return {
    buf,
    rvaOfset,
    sayi: (n) => (duzen[n] ? (adet[n] as number) : 0),
    satir(n, no) {
      const d = duzen[n];
      if (!d || no < 1 || no > (adet[n] as number)) return [];
      let o = d.bas + (no - 1) * d.satirBoy;
      if (o + d.satirBoy > t.length) return [];
      return d.sutun.map((s) => {
        const v = s === 2 ? t.readUInt16LE(o) : t.readUInt32LE(o);
        o += s;
        return v;
      });
    },
    dize(o) {
      if (o <= 0 || o >= strings.length) return "";
      const son = strings.indexOf(0, o);
      return strings.toString("utf8", o, son < 0 ? strings.length : son);
    },
    usDize(o) {
      if (o <= 0 || o >= us.length) return null;
      const b0 = us[o] as number;
      let n: number, bas: number;
      if ((b0 & 0x80) === 0) { n = b0; bas = o + 1; }
      else if ((b0 & 0xc0) === 0x80 && o + 2 <= us.length) { n = ((b0 & 0x3f) << 8) | (us[o + 1] as number); bas = o + 2; }
      else if (o + 4 <= us.length) { n = us.readUInt32BE(o) & 0x1fffffff; bas = o + 4; }
      else return null;
      return bas + n <= us.length && n >= 1 ? us.toString("utf16le", bas, bas + n - 1) : null;
    },
  };
}

const tamAd = (ns: string, ad: string): string => (ns ? `${ns}.${ad}` : ad);

/** TypeDef adları (iç içe tipler Dış/İç) ve her MethodDef'in sahibi. */
export function tipVeYontemler(e: Ecma): { tipler: string[]; sahip: (yontemNo: number) => string } {
  const n = e.sayi(2);
  const tipler: string[] = [];
  const ilk: number[] = [];
  for (let i = 1; i <= n; i++) {
    const r = e.satir(2, i);
    tipler.push(tamAd(e.dize(r[2] ?? 0), e.dize(r[1] ?? 0)));
    ilk.push(r[5] ?? 0);
  }
  const dis = new Map<number, number>();
  for (let i = 1; i <= e.sayi(0x29); i++) {
    const [ic, d] = e.satir(0x29, i);
    if (ic && d) dis.set(ic, d);
  }
  const adlar = tipler.map((ad, i) => {
    let s = ad, x = i + 1;
    for (let k = 0; k < 8 && dis.has(x); k++) { x = dis.get(x) as number; s = `${tipler[x - 1] ?? "?"}/${s}`; }
    return s;
  });
  return {
    tipler: adlar,
    sahip(no) {
      let lo = 0, hi = ilk.length - 1, bulunan = -1;
      while (lo <= hi) {
        const m = (lo + hi) >> 1;
        if ((ilk[m] as number) <= no) { bulunan = m; lo = m + 1; } else hi = m - 1;
      }
      return bulunan < 0 ? "" : (adlar[bulunan] as string);
    },
  };
}

/** Metadata token'ını okunur ada çevirir (çözülemezse null). */
export function tokenAdi(e: Ecma, token: number, adlar: { tipler: string[]; sahip: (n: number) => string }): string | null {
  const tablo = token >>> 24, no = token & 0xffffff;
  if (tablo === 0x70) { const s = e.usDize(no); return s === null ? null : JSON.stringify(s.slice(0, 80)); }
  const r = e.satir(tablo, no);
  if (!r.length) return null;
  if (tablo === 0x02) return adlar.tipler[no - 1] ?? null;
  if (tablo === 0x01) return tamAd(e.dize(r[2] ?? 0), e.dize(r[1] ?? 0));
  if (tablo === 0x06) return `${adlar.sahip(no)}::${e.dize(r[3] ?? 0)}`;
  if (tablo === 0x04) return e.dize(r[1] ?? 0);
  if (tablo === 0x0a) {
    const kod = r[0] ?? 0, etiket = kod & 7, sira = kod >>> 3;
    const hedefTablo = [2, 1, 26, 6, 27][etiket];
    const ust = hedefTablo === 2 || hedefTablo === 1 ? tokenAdi(e, (hedefTablo << 24) | sira, adlar) : null;
    return `${ust ?? "?"}::${e.dize(r[1] ?? 0)}`;
  }
  if (tablo === 0x2b) return tokenAdi(e, (((r[0] ?? 0) & 1 ? 0x0a : 0x06) << 24) | ((r[0] ?? 0) >>> 1), adlar);
  return null;
}

/** MethodDef RVA'sındaki IL gövdesi (tiny/fat başlık). */
export function ilGovdesi(e: Ecma, rva: number): Buffer | null {
  const o = rva ? e.rvaOfset(rva) : -1;
  if (o < 0 || o >= e.buf.length) return null;
  const b0 = e.buf[o] as number;
  if ((b0 & 3) === 2) return o + 1 + (b0 >> 2) <= e.buf.length ? e.buf.subarray(o + 1, o + 1 + (b0 >> 2)) : null;
  if ((b0 & 3) !== 3 || o + 12 > e.buf.length) return null;
  const baslik = (e.buf.readUInt16LE(o) >> 12) * 4, boy = e.buf.readUInt32LE(o + 4);
  return baslik >= 12 && o + baslik + boy <= e.buf.length ? e.buf.subarray(o + baslik, o + baslik + boy) : null;
}

export function derlemeBilgisi(e: Ecma): { ad: string | null; surum: string | null; referanslar: { ad: string; surum: string }[]; modul_referanslari: string[] } {
  const a = e.satir(0x20, 1);
  const referanslar = [];
  for (let i = 1; i <= e.sayi(0x23); i++) {
    const r = e.satir(0x23, i);
    referanslar.push({ ad: e.dize(r[6] ?? 0), surum: r.slice(0, 4).join(".") });
  }
  const modul_referanslari = [];
  for (let i = 1; i <= e.sayi(0x1a); i++) modul_referanslari.push(e.dize(e.satir(0x1a, i)[0] ?? 0));
  return {
    ad: a.length ? e.dize(a[7] ?? 0) : null,
    surum: a.length ? a.slice(1, 5).join(".") : null,
    referanslar,
    modul_referanslari,
  };
}

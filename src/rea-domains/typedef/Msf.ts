// MSF 7.00 (PDB) kapsayıcısı: akış dizini, PDB kimliği ve sembol kayıtları (salt okuma).
const IMZA = "Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAKS_AKIS = 65_536, MAKS_AKIS_BAYT = 256 * 1024 * 1024;

export interface Msf { akisSayisi: number; akis(i: number): Buffer | null }

export function msfAc(b: Buffer): Msf | null {
  if (b.length < 56 || b.subarray(0, 32).toString("latin1") !== IMZA) return null;
  const blok = b.readUInt32LE(32), dizinBayt = b.readUInt32LE(44), haritaBlok = b.readUInt32LE(52);
  if (![512, 1024, 2048, 4096, 8192, 16384, 32768].includes(blok)) return null;
  if (dizinBayt < 4 || dizinBayt > MAKS_AKIS_BAYT) return null;
  const topla = (bloklar: number[], boyut: number): Buffer | null => {
    const out = Buffer.alloc(boyut);
    for (let i = 0; i < bloklar.length; i++) {
      const bas = (bloklar[i] as number) * blok, n = Math.min(blok, boyut - i * blok);
      if (bas + n > b.length) return null;
      b.copy(out, i * blok, bas, bas + n);
    }
    return out;
  };
  const dizinBlokSayisi = Math.ceil(dizinBayt / blok);
  const haritaBas = haritaBlok * blok;
  if (haritaBas + dizinBlokSayisi * 4 > b.length) return null;
  const dizin = topla(Array.from({ length: dizinBlokSayisi }, (_, i) => b.readUInt32LE(haritaBas + i * 4)), dizinBayt);
  if (!dizin) return null;
  const akisSayisi = dizin.readUInt32LE(0);
  if (akisSayisi > MAKS_AKIS || 4 + akisSayisi * 4 > dizin.length) return null;
  const akislar: { boyut: number; bas: number }[] = [];
  let imlec = 4 + akisSayisi * 4;
  for (let i = 0; i < akisSayisi; i++) {
    let boyut = dizin.readUInt32LE(4 + i * 4);
    if (boyut === 0xffffffff) boyut = 0;
    akislar.push({ boyut, bas: imlec });
    imlec += Math.ceil(boyut / blok) * 4;
  }
  return {
    akisSayisi,
    akis(i: number): Buffer | null {
      const a = akislar[i];
      if (!a || a.boyut > MAKS_AKIS_BAYT || a.bas + Math.ceil(a.boyut / blok) * 4 > dizin.length) return null;
      return topla(Array.from({ length: Math.ceil(a.boyut / blok) }, (_, k) => dizin.readUInt32LE(a.bas + k * 4)), a.boyut);
    },
  };
}

/** PDB bilgi akışı (1): Version, Signature, Age, GUID. */
export function pdbKimlik(b: Buffer): { guid: Buffer; yas: number; dbiYas: number | null } | null {
  const msf = msfAc(b);
  const bilgi = msf?.akis(1);
  if (!msf || !bilgi || bilgi.length < 28) return null;
  const dbi = msf.akis(3);
  return { guid: bilgi.subarray(12, 28), yas: bilgi.readUInt32LE(8), dbiYas: dbi && dbi.length >= 12 ? dbi.readUInt32LE(8) : null };
}

export interface PdbSembol { ad: string; rva: number; tur: "public" | "global" | "local"; boyut: number | null }

const S_PUB32 = 0x110e, S_LPROC32 = 0x110f, S_GPROC32 = 0x1110, S_LPROC32_ID = 0x1146, S_GPROC32_ID = 0x1147;

function cstr(b: Buffer, o: number, son: number): string {
  let e = o;
  while (e < son && b[e] !== 0) e++;
  return b.subarray(o, e).toString("utf8");
}

/** Public ve modül (GPROC/LPROC) sembollerini bölüm başlıklarıyla RVA'ya çevirir. */
export function pdbSemboller(b: Buffer): { semboller: PdbSembol[]; hata?: string } {
  const msf = msfAc(b);
  if (!msf) return { semboller: [], hata: "MSF 7.00 PDB değil" };
  const dbi = msf.akis(3);
  if (!dbi || dbi.length < 64) return { semboller: [], hata: "DBI akışı yok" };
  const symAkis = dbi.readUInt16LE(20);
  const modBayt = dbi.readInt32LE(24), sc = dbi.readInt32LE(28), sm = dbi.readInt32LE(32), si = dbi.readInt32LE(36);
  const tsm = dbi.readInt32LE(40), dbgBayt = dbi.readInt32LE(48), ec = dbi.readInt32LE(52);
  const dbgBas = 64 + modBayt + sc + sm + si + tsm + ec;
  if (dbgBayt < 12 || dbgBas + 12 > dbi.length) return { semboller: [], hata: "PDB bölüm başlığı akışı yok" };
  const bolumAkis = msf.akis(dbi.readUInt16LE(dbgBas + 10));
  if (!bolumAkis) return { semboller: [], hata: "PDB bölüm başlığı akışı okunamadı" };
  const bolumler: number[] = [];
  for (let o = 0; o + 40 <= bolumAkis.length; o += 40) bolumler.push(bolumAkis.readUInt32LE(o + 12));
  const rva = (seg: number, ofs: number): number | null => (seg >= 1 && seg <= bolumler.length ? (bolumler[seg - 1] as number) + ofs : null);

  const out = new Map<string, PdbSembol>();
  const ekle = (s: PdbSembol): void => {
    const k = `${s.rva}:${s.ad}`;
    const eski = out.get(k);
    if (!eski || (eski.boyut === null && s.boyut !== null)) out.set(k, s);
  };
  const tara = (veri: Buffer, bas: number, son: number): void => {
    for (let o = bas; o + 4 <= son;) {
      const uz = veri.readUInt16LE(o), tur = veri.readUInt16LE(o + 2);
      const bitis = o + 2 + uz;
      if (uz < 2 || bitis > son) break;
      if (tur === S_PUB32 && uz >= 12) {
        const r = rva(veri.readUInt16LE(o + 12), veri.readUInt32LE(o + 8));
        if (r !== null) ekle({ ad: cstr(veri, o + 14, bitis), rva: r, tur: "public", boyut: null });
      } else if ((tur === S_GPROC32 || tur === S_LPROC32 || tur === S_GPROC32_ID || tur === S_LPROC32_ID) && uz >= 37) {
        const r = rva(veri.readUInt16LE(o + 36), veri.readUInt32LE(o + 32));
        if (r !== null) ekle({ ad: cstr(veri, o + 39, bitis), rva: r, tur: tur === S_GPROC32 || tur === S_GPROC32_ID ? "global" : "local", boyut: veri.readUInt32LE(o + 16) });
      }
      o = bitis;
    }
  };
  const kayitlar = msf.akis(symAkis);
  if (kayitlar) tara(kayitlar, 0, kayitlar.length);
  // Modül bilgisi alt akışı: her girdi 64 bayt başlık + iki NUL-sonlu ad, 4'e hizalı.
  for (let o = 64, n = 0; o + 64 <= 64 + modBayt && o + 64 <= dbi.length && n < 20_000; n++) {
    const modAkis = dbi.readUInt16LE(o + 34), symBayt = dbi.readUInt32LE(o + 36);
    let p = o + 64;
    for (let k = 0; k < 2; k++) { while (p < dbi.length && dbi[p] !== 0) p++; p++; }
    o = Math.ceil(p / 4) * 4;
    if (modAkis === 0xffff || symBayt <= 4) continue;
    const m = msf.akis(modAkis);
    if (m && m.length >= symBayt) tara(m, 4, symBayt);
  }
  return { semboller: [...out.values()].sort((x, y) => x.rva - y.rva) };
}

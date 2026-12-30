// Küçük ELF32/64 (LE/BE) bölüm, sembol ve yükleme kesimi okuyucusu (salt okuma).
export interface ElfBolum { ad: string; tip: number; bayrak: number; adres: number; ofset: number; boyut: number; bag: number; girdi: number }
export interface ElfKesim { ofset: number; adres: number; dosyaBoyutu: number; calisir: boolean }
export interface ElfSembol { ad: string; adres: number; ofset: number; boyut: number }

export interface ElfKimlik { is64: boolean; le: boolean; makine: number; tip: number; giris: number }

export function elfKimlik(b: Buffer): ElfKimlik | null {
  if (b.length < 52 || b.readUInt32BE(0) !== 0x7f454c46) return null;
  const is64 = b[4] === 2, le = b[5] === 1;
  if (is64 && b.length < 64) return null;
  const u16 = (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o));
  const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const u64 = (o: number) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o));
  return { is64, le, makine: u16(18), tip: u16(16), giris: is64 ? u64(24) : u32(24) };
}

function okuyucu(b: Buffer, le: boolean) {
  return {
    u16: (o: number) => (le ? b.readUInt16LE(o) : b.readUInt16BE(o)),
    u32: (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o)),
    u64: (o: number) => Number(le ? b.readBigUInt64LE(o) : b.readBigUInt64BE(o)),
  };
}

function cstr(b: Buffer, o: number): string {
  if (o < 0 || o >= b.length) return "";
  const e = b.indexOf(0, o);
  return e < 0 ? "" : b.subarray(o, Math.min(e, o + 512)).toString("utf8");
}

export function elfBolumleri(b: Buffer): ElfBolum[] {
  const k = elfKimlik(b);
  if (!k) return [];
  const r = okuyucu(b, k.le);
  const shoff = k.is64 ? r.u64(40) : r.u32(32);
  const boy = r.u16(k.is64 ? 58 : 46), sayi = Math.min(r.u16(k.is64 ? 60 : 48), 4096), strndx = r.u16(k.is64 ? 62 : 50);
  if (!shoff || boy < (k.is64 ? 64 : 40)) return [];
  const ham: (ElfBolum & { adOfs: number })[] = [];
  for (let i = 0; i < sayi; i++) {
    const o = shoff + i * boy;
    if (o + boy > b.length) break;
    ham.push(k.is64
      ? { ad: "", adOfs: r.u32(o), tip: r.u32(o + 4), bayrak: r.u64(o + 8), adres: r.u64(o + 16), ofset: r.u64(o + 24), boyut: r.u64(o + 32), bag: r.u32(o + 40), girdi: r.u64(o + 56) }
      : { ad: "", adOfs: r.u32(o), tip: r.u32(o + 4), bayrak: r.u32(o + 8), adres: r.u32(o + 12), ofset: r.u32(o + 16), boyut: r.u32(o + 20), bag: r.u32(o + 24), girdi: r.u32(o + 36) });
  }
  const str = ham[strndx];
  return ham.map(({ adOfs, ...s }) => ({ ...s, ad: str ? cstr(b, str.ofset + adOfs) : "" }));
}

export function elfKesimleri(b: Buffer): ElfKesim[] {
  const k = elfKimlik(b);
  if (!k) return [];
  const r = okuyucu(b, k.le);
  const phoff = k.is64 ? r.u64(32) : r.u32(28);
  const boy = r.u16(k.is64 ? 54 : 42), sayi = Math.min(r.u16(k.is64 ? 56 : 44), 512);
  const out: ElfKesim[] = [];
  for (let i = 0; i < sayi && phoff && boy >= (k.is64 ? 56 : 32); i++) {
    const o = phoff + i * boy;
    if (o + boy > b.length) break;
    if (r.u32(o) !== 1) continue; // PT_LOAD
    out.push(k.is64
      ? { ofset: r.u64(o + 8), adres: r.u64(o + 16), dosyaBoyutu: r.u64(o + 32), calisir: (r.u32(o + 4) & 1) !== 0 }
      : { ofset: r.u32(o + 4), adres: r.u32(o + 8), dosyaBoyutu: r.u32(o + 16), calisir: (r.u32(o + 24) & 1) !== 0 });
  }
  return out;
}

export function elfVaOfset(kesimler: ElfKesim[], va: number): number {
  const s = kesimler.find((x) => va >= x.adres && va < x.adres + x.dosyaBoyutu);
  return s ? s.ofset + (va - s.adres) : -1;
}

/** .symtab (yoksa .dynsym) içindeki boyutlu STT_FUNC sembolleri. */
export function elfFonksiyonlari(b: Buffer, maks = 100_000): ElfSembol[] {
  const k = elfKimlik(b);
  if (!k) return [];
  const r = okuyucu(b, k.le);
  const bolumler = elfBolumleri(b), kesimler = elfKesimleri(b);
  const tablo = bolumler.find((s) => s.tip === 2) ?? bolumler.find((s) => s.tip === 11);
  if (!tablo || !tablo.girdi) return [];
  const str = bolumler[tablo.bag];
  const out: ElfSembol[] = [];
  for (let o = tablo.ofset; o + tablo.girdi <= Math.min(tablo.ofset + tablo.boyut, b.length) && out.length < maks; o += tablo.girdi) {
    const bilgi = b[o + (k.is64 ? 4 : 12)] as number;
    if ((bilgi & 0xf) !== 2) continue;
    let adres = k.is64 ? r.u64(o + 8) : r.u32(o + 4);
    const boyut = k.is64 ? r.u64(o + 16) : r.u32(o + 8);
    if (k.makine === 40) adres &= ~1; // Thumb biti
    const ofset = elfVaOfset(kesimler, adres);
    if (ofset < 0 || !boyut) continue;
    out.push({ ad: str ? cstr(b, str.ofset + r.u32(o)) : "", adres, ofset, boyut });
  }
  return out.sort((x, y) => x.adres - y.adres);
}

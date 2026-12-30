// Go ikilisi ayrıştırıcıları: debug/buildinfo bloğu ve pclntab (go1.18+ düzeni).
// Yalnız okur; hedef çalıştırılmaz.

const BILGI_SIHRI = Buffer.from("\xff Go buildinf:", "latin1");

function uvarint(b: Buffer, o: { p: number }): number {
  let v = 0;
  for (let i = 0; i < 6 && o.p < b.length; i++) {
    const x = b[o.p++] as number;
    v += (x & 0x7f) * 2 ** (7 * i);
    if (!(x & 0x80)) return v;
  }
  return -1;
}

export interface GoBilgi { surum: string; modinfo: string }

/** go1.18+ satır içi biçim: sihir, işaretçi boyu, bayrak, +32'de uzunluk önekli dizeler. */
export function goBuildinfo(buf: Buffer): GoBilgi | null {
  for (let i = buf.indexOf(BILGI_SIHRI); i >= 0; i = buf.indexOf(BILGI_SIHRI, i + 1)) {
    if (i + 33 > buf.length || !((buf[i + 15] as number) & 2)) continue;
    const o = { p: i + 32 };
    const dize = (): Buffer | null => {
      const n = uvarint(buf, o);
      if (n < 0 || o.p + n > buf.length) return null;
      const s = buf.subarray(o.p, o.p + n);
      o.p += n;
      return s;
    };
    const surum = dize();
    let mod = dize();
    if (!surum || !/^(go|devel)/.test(surum.toString("latin1"))) continue;
    // modinfo iki yanında 16 baytlık nöbetçi taşır.
    if (mod && mod.length >= 33 && mod[mod.length - 17] === 0x0a) mod = mod.subarray(16, mod.length - 16);
    return { surum: surum.toString("utf8"), modinfo: mod ? mod.toString("utf8") : "" };
  }
  return null;
}

export interface GoFonksiyon { ad: string; adres: number; dosya: string | null; satir: number | null }

// .text başlangıcı: go1.26+ başlıkta textStart boş olabilir.
function metinTabani(buf: Buffer): number {
  if (buf.length > 64 && buf.readUInt32BE(0) === 0x7f454c46 && buf[4] === 2 && buf[5] === 1) {
    const shoff = Number(buf.readBigUInt64LE(0x28)), boy = buf.readUInt16LE(0x3a), n = buf.readUInt16LE(0x3c), str = buf.readUInt16LE(0x3e);
    if (str < n && shoff + n * boy <= buf.length) {
      const adlar = Number(buf.readBigUInt64LE(shoff + str * boy + 24));
      for (let i = 0; i < n; i++) {
        const h = shoff + i * boy, a = adlar + buf.readUInt32LE(h);
        if (buf.toString("latin1", a, a + 6) === ".text\0") return Number(buf.readBigUInt64LE(h + 16));
      }
    }
  } else if (buf.length > 0x200 && buf.readUInt16LE(0) === 0x5a4d) {
    const pe = buf.readUInt32LE(0x3c);
    if (pe + 24 + 112 < buf.length) {
      const opt = pe + 24, sec = opt + buf.readUInt16LE(pe + 20);
      const taban = buf.readUInt16LE(opt) === 0x20b ? Number(buf.readBigUInt64LE(opt + 24)) : buf.readUInt32LE(opt + 28);
      if (buf.toString("latin1", sec, sec + 5) === ".text") return taban + buf.readUInt32LE(sec + 12);
    }
  }
  return 0;
}

export interface Pclntab { surum: string; fonksiyonSayisi: number; fonksiyon(i: number): GoFonksiyon | null }

export function pclntabAc(buf: Buffer): Pclntab | null {
  for (const [sihir, surum] of [[0xfffffff1, "1.20+"], [0xfffffff0, "1.18-1.19"]] as const) {
    const desen = Buffer.alloc(6);
    desen.writeUInt32LE(sihir, 0);
    for (let i = buf.indexOf(desen); i >= 0; i = buf.indexOf(desen, i + 1)) {
      const kuantum = buf[i + 6] as number, ps = buf[i + 7] as number;
      if (![1, 2, 4].includes(kuantum) || (ps !== 4 && ps !== 8) || i + 8 + 8 * ps > buf.length) continue;
      const soz = (k: number): number => ps === 8 ? Number(buf.readBigUInt64LE(i + 8 + k * ps)) : buf.readUInt32LE(i + 8 + k * ps);
      const sayi = soz(0), textBasi = soz(2) || metinTabani(buf);
      const [adTab, cuTab, dosyaTab, pcTab, fnTab] = [soz(3), soz(4), soz(5), soz(6), soz(7)].map((v) => i + v) as [number, number, number, number, number];
      if (sayi < 1 || sayi > 1_000_000 || [adTab, cuTab, dosyaTab, pcTab, fnTab].some((v) => v >= buf.length) || fnTab + (sayi * 2 + 1) * 4 > buf.length) continue;
      const cdize = (p: number): string | null => {
        if (p < 0 || p >= buf.length) return null;
        const son = buf.indexOf(0, p);
        return son < 0 || son - p > 1024 ? null : buf.toString("utf8", p, son);
      };
      // pcvalue dizisinin ilk değeri fonksiyon girişine aittir (başlangıç -1).
      const ilkDeger = (ofset: number): number | null => {
        const uv = uvarint(buf, { p: pcTab + ofset });
        if (uv < 0) return null;
        return -1 + (uv % 2 ? -(uv + 1) / 2 : uv / 2);
      };
      return {
        surum,
        fonksiyonSayisi: sayi,
        fonksiyon(k) {
          if (k < 0 || k >= sayi) return null;
          const f = fnTab + buf.readUInt32LE(fnTab + k * 8 + 4);
          if (f + 40 > buf.length) return null;
          const ad = cdize(adTab + buf.readInt32LE(f + 4));
          if (ad === null) return null;
          const pcfile = buf.readUInt32LE(f + 20), pcln = buf.readUInt32LE(f + 24), cu = buf.readUInt32LE(f + 32);
          let dosya: string | null = null;
          const no = pcfile ? ilkDeger(pcfile) : null;
          if (no !== null && no >= 0) {
            const g = cuTab + (cu + no) * 4;
            if (g + 4 <= buf.length) dosya = cdize(dosyaTab + buf.readUInt32LE(g));
          }
          return { ad, adres: textBasi + buf.readUInt32LE(fnTab + k * 8), dosya, satir: pcln ? ilkDeger(pcln) : null };
        },
      };
    }
  }
  return null;
}

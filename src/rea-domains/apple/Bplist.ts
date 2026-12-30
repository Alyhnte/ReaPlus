// bplist00 (ikili property list) çözücüsü ve XML'e çevirici.
export type PlistVeri = string | number | bigint | boolean | null | Date | Buffer | PlistVeri[] | { [k: string]: PlistVeri };

export function bplistCoz(b: Buffer): PlistVeri {
  if (b.length < 40 || b.subarray(0, 8).toString("latin1") !== "bplist00") throw new Error("bplist00 imzası yok");
  const son = b.length - 32;
  const ofsBoy = b[son + 6] as number, refBoy = b[son + 7] as number;
  const sayi = Number(b.readBigUInt64BE(son + 8)), kok = Number(b.readBigUInt64BE(son + 16)), tablo = Number(b.readBigUInt64BE(son + 24));
  if (!ofsBoy || ofsBoy > 8 || !refBoy || refBoy > 8 || sayi < 1 || sayi > 200_000 || tablo + sayi * ofsBoy > son || kok >= sayi) throw new Error("bplist fragmanı bozuk");
  const tam = (o: number, n: number): number => {
    let v = 0;
    for (let i = 0; i < n; i++) {
      if (o + i >= b.length) throw new Error("bplist sınır aşımı");
      v = v * 256 + (b[o + i] as number);
    }
    return v;
  };
  let butce = 500_000;
  const yol = new Set<number>();
  const oku = (no: number): PlistVeri => {
    if (no >= sayi || --butce < 0) throw new Error("bplist nesne referansı geçersiz");
    if (yol.has(no)) throw new Error("bplist döngüsü");
    let o = tam(tablo + no * ofsBoy, ofsBoy);
    if (o >= son) throw new Error("bplist ofseti geçersiz");
    const im = b[o++] as number, tur = im >> 4;
    let n = im & 0x0f;
    if (tur === 0) return im === 0x08 ? false : im === 0x09 ? true : null;
    if (tur === 1) {
      const boy = 1 << n;
      if (o + boy > son) throw new Error("bplist sayı kesik");
      if (boy >= 8) return b.readBigInt64BE(o + boy - 8);
      return tam(o, boy);
    }
    if (tur === 2) return n === 2 ? b.readFloatBE(o) : b.readDoubleBE(o);
    if (tur === 3) return new Date(Date.UTC(2001, 0, 1) + b.readDoubleBE(o) * 1000);
    if (tur === 8) return tam(o, n + 1);
    if (n === 0x0f) {
      const boy = 1 << ((b[o++] as number) & 0x0f);
      n = tam(o, boy);
      o += boy;
    }
    const uzunluk = tur === 6 ? n * 2 : tur === 0x0a || tur === 0x0c ? n * refBoy : tur === 0x0d ? n * refBoy * 2 : n;
    if (o + uzunluk > son) throw new Error("bplist nesnesi kesik");
    if (tur === 4) return b.subarray(o, o + n);
    if (tur === 5) return b.subarray(o, o + n).toString("latin1");
    if (tur === 6) return Buffer.from(b.subarray(o, o + uzunluk)).swap16().toString("utf16le");
    if (tur === 7) return b.subarray(o, o + n).toString("utf8");
    yol.add(no);
    let sonuc: PlistVeri;
    if (tur === 0x0a || tur === 0x0c) sonuc = Array.from({ length: n }, (_, i) => oku(tam(o + i * refBoy, refBoy)));
    else if (tur === 0x0d) {
      const s: { [k: string]: PlistVeri } = {};
      for (let i = 0; i < n; i++) s[String(oku(tam(o + i * refBoy, refBoy)))] = oku(tam(o + (n + i) * refBoy, refBoy));
      sonuc = s;
    } else throw new Error(`bplist bilinmeyen tür: ${tur}`);
    yol.delete(no);
    return sonuc;
  };
  return oku(kok);
}

const kacis = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

function xml(v: PlistVeri): string {
  if (typeof v === "string") return `<string>${kacis(v)}</string>`;
  if (typeof v === "bigint") return `<integer>${v}</integer>`;
  if (typeof v === "number") return Number.isInteger(v) ? `<integer>${v}</integer>` : `<real>${v}</real>`;
  if (typeof v === "boolean") return v ? "<true/>" : "<false/>";
  if (v === null) return "<string></string>";
  if (v instanceof Date) return `<date>${Number.isNaN(v.getTime()) ? "" : v.toISOString()}</date>`;
  if (Buffer.isBuffer(v)) return `<data>${v.toString("base64")}</data>`;
  if (Array.isArray(v)) return `<array>${v.map(xml).join("")}</array>`;
  return `<dict>${Object.entries(v).map(([k, d]) => `<key>${kacis(k)}</key>${xml(d)}`).join("")}</dict>`;
}

export function plistXml(v: PlistVeri): string {
  return `<?xml version="1.0"?><plist version="1.0">${xml(v)}</plist>`;
}

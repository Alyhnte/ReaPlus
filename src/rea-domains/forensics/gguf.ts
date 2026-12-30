// GGUF başlığı: KV değerleri ve tensör tanımları (ağırlıklar okunmaz).
const SKALER: Record<number, number> = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 };
const GGML_TURLERI: Record<number, string> = {
  0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 6: "Q5_0", 7: "Q5_1", 8: "Q8_0", 9: "Q8_1", 10: "Q2_K", 11: "Q3_K", 12: "Q4_K",
  13: "Q5_K", 14: "Q6_K", 15: "Q8_K", 24: "I8", 25: "I16", 26: "I32", 27: "I64", 28: "F64", 30: "BF16",
};
const MAX_KV = 512;
const MAX_TENSOR = 2000;

export function ggufCoz(buf: Buffer, kvCount: number, tensorCount: number) {
  let pos = 24;
  let butce = 64 * 1024; // döndürülen dize karakteri sınırı
  const gerek = (n: number) => { if (n < 0 || pos + n > buf.length) throw new RangeError("kesik"); };
  const u32 = () => { gerek(4); const v = buf.readUInt32LE(pos); pos += 4; return v; };
  const u64 = () => { gerek(8); const v = buf.readBigUInt64LE(pos); pos += 8; return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString(); };
  const sayi = () => { const v = u64(); if (typeof v !== "number") throw new RangeError("boyut"); return v; };
  const dize = (tut: boolean): string => {
    const n = sayi();
    gerek(n);
    const s = tut ? buf.toString("utf8", pos, pos + Math.min(n, 512, Math.max(0, butce))) : "";
    butce -= s.length;
    pos += n;
    return s;
  };
  const deger = (tur: number, derinlik: number, tut: boolean): unknown => {
    if (tur === 8) return dize(tut);
    if (tur === 9) {
      if (derinlik > 2) throw new RangeError("iç içe dizi");
      const alt = u32();
      const n = sayi();
      const ornek: unknown[] = [];
      if (alt in SKALER) {
        for (let i = 0; i < Math.min(n, 16); i++) ornek.push(deger(alt, derinlik + 1, tut));
        const kalan = (n - Math.min(n, 16)) * SKALER[alt]!;
        gerek(kalan);
        pos += kalan;
      } else {
        for (let i = 0; i < n; i++) {
          const v = deger(alt, derinlik + 1, tut && i < 16);
          if (i < 16) ornek.push(v);
        }
      }
      return { length: n, first: ornek };
    }
    const n = SKALER[tur];
    if (n === undefined) throw new RangeError(`bilinmeyen değer türü ${tur}`);
    if (n === 8) {
      if (tur === 12) { gerek(8); const v = buf.readDoubleLE(pos); pos += 8; return v; }
      if (tur === 11) { gerek(8); const v = buf.readBigInt64LE(pos); pos += 8; return Number.isSafeInteger(Number(v)) ? Number(v) : v.toString(); }
      return u64();
    }
    gerek(n);
    const v = tur === 6 ? buf.readFloatLE(pos) : tur === 7 ? buf[pos] !== 0 : tur % 2 === 1 ? buf.readIntLE(pos, n) : buf.readUIntLE(pos, n);
    pos += n;
    return v;
  };

  const metadata: Record<string, unknown> = {};
  const keys: string[] = [];
  const tensors: { name: string; dims: number[]; type: string; offset: number | string }[] = [];
  let parseError: string | null = null;
  try {
    for (let k = 0; k < kvCount; k++) {
      const n = sayi();
      if (n > 65535) throw new RangeError("anahtar uzunluğu");
      gerek(n);
      const key = buf.toString("utf8", pos, pos + n);
      pos += n;
      const v = deger(u32(), 0, keys.length < MAX_KV);
      if (keys.length < MAX_KV) { keys.push(key); metadata[key] = v; }
    }
    for (let i = 0; i < Math.min(tensorCount, MAX_TENSOR); i++) {
      const name = dize(true);
      const boyutSayisi = u32();
      if (boyutSayisi > 8) throw new RangeError("tensör boyut sayısı");
      const dims = Array.from({ length: boyutSayisi }, () => sayi());
      const tur = u32();
      tensors.push({ name, dims, type: GGML_TURLERI[tur] ?? `ggml_${tur}`, offset: u64() });
    }
  } catch (e) {
    parseError = `GGUF başlığı tam okunamadı: ${(e as Error).message}`;
  }
  return { metadata_keys: keys, metadata, tensors, tensors_truncated: tensors.length < tensorCount, parse_error: parseError };
}

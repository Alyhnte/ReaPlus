// Salt okunur ZIP erişimi (APK/IPA/HAP/VSIX/wheel): dosya tanımlayıcısından merkezi
// dizin okunur, girdiler tek tek ve boyut sınırıyla açılır (arşiv belleğe alınmaz).
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { crc32, inflateRawSync } from "node:zlib";

export type ZipEntry = { name: string; method: number; flags: number; crc: number; compressed: number; size: number; offset: number; mode: number };
export type Zip = { path: string; entries: ZipEntry[]; read(e: ZipEntry, maxBytes?: number): Buffer; close(): void };

export const ZIP_ENTRY_MAX = 128 * 1024 * 1024;
const ZIP_ENTRIES_MAX = 100_000;

function readAt(fd: number, offset: number, length: number): Buffer {
  const b = Buffer.alloc(length);
  let n = 0;
  while (n < length) {
    const k = readSync(fd, b, n, length - n, offset + n);
    if (k <= 0) throw new Error("kesik zip");
    n += k;
  }
  return b;
}

export function openZip(path: string): Zip {
  const fd = openSync(path, "r");
  try {
    const size = fstatSync(fd).size;
    if (size < 22) throw new Error("zip değil (çok kısa)");
    const tail = readAt(fd, Math.max(0, size - 65557), Math.min(size, 65557));
    let eocd = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === 0x06054b50 && i + 22 + tail.readUInt16LE(i + 20) <= tail.length) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error("zip değil (EOCD yok)");
    let count = tail.readUInt16LE(eocd + 10);
    let cdSize = tail.readUInt32LE(eocd + 12);
    let cdOffset = tail.readUInt32LE(eocd + 16);
    if (count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      // ZIP64: konum kaydı EOCD'den 20 bayt önce durur.
      const eocdAbs = size - tail.length + eocd;
      const loc = readAt(fd, eocdAbs - 20, 20);
      if (loc.readUInt32LE(0) !== 0x07064b50) throw new Error("bozuk zip64 konum kaydı");
      const rec = readAt(fd, Number(loc.readBigUInt64LE(8)), 56);
      if (rec.readUInt32LE(0) !== 0x06064b50) throw new Error("bozuk zip64 sonu");
      count = Number(rec.readBigUInt64LE(32));
      cdSize = Number(rec.readBigUInt64LE(40));
      cdOffset = Number(rec.readBigUInt64LE(48));
    }
    if (cdOffset + cdSize > size || cdSize > 64 * 1024 * 1024) throw new Error("zip merkezi dizini dosya dışında");
    const cd = readAt(fd, cdOffset, cdSize);
    const entries: ZipEntry[] = [];
    let p = 0;
    for (let i = 0; i < count && i < ZIP_ENTRIES_MAX; i++) {
      if (p + 46 > cd.length || cd.readUInt32LE(p) !== 0x02014b50) throw new Error("bozuk zip merkezi başlığı");
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      let compressed = cd.readUInt32LE(p + 20);
      let usize = cd.readUInt32LE(p + 24);
      let offset = cd.readUInt32LE(p + 42);
      if (compressed === 0xffffffff || usize === 0xffffffff || offset === 0xffffffff) {
        let x = p + 46 + nameLen;
        const xEnd = x + extraLen;
        while (x + 4 <= xEnd) {
          const id = cd.readUInt16LE(x);
          const len = cd.readUInt16LE(x + 2);
          if (id === 1) {
            let f = x + 4;
            const next = () => { const v = Number(cd.readBigUInt64LE(f)); f += 8; return v; };
            if (usize === 0xffffffff) usize = next();
            if (compressed === 0xffffffff) compressed = next();
            if (offset === 0xffffffff) offset = next();
          }
          x += 4 + len;
        }
      }
      const unix = cd[p + 5] === 3;
      entries.push({
        name: cd.toString("utf8", p + 46, p + 46 + nameLen),
        method: cd.readUInt16LE(p + 10),
        flags: cd.readUInt16LE(p + 8),
        crc: cd.readUInt32LE(p + 16),
        compressed, size: usize, offset,
        mode: unix ? cd.readUInt32LE(p + 38) >>> 16 : 0,
      });
      p += 46 + nameLen + extraLen + commentLen;
    }
    let open = true;
    return {
      path,
      entries,
      read(e, maxBytes = ZIP_ENTRY_MAX) {
        if (e.flags & 1) throw new Error(`şifreli zip girdisi: ${e.name}`);
        if (e.size > maxBytes || e.compressed > maxBytes) throw new Error(`zip girdisi sınır aşıyor: ${e.name} (${e.size} bayt)`);
        const local = readAt(fd, e.offset, 30);
        if (local.readUInt32LE(0) !== 0x04034b50) throw new Error(`bozuk zip yerel başlığı: ${e.name}`);
        const raw = readAt(fd, e.offset + 30 + local.readUInt16LE(26) + local.readUInt16LE(28), e.compressed);
        if (e.method !== 0 && e.method !== 8) throw new Error(`desteklenmeyen sıkıştırma yöntemi ${e.method}: ${e.name}`);
        const out = e.method === 0 ? raw : inflateRawSync(raw, { maxOutputLength: Math.max(1, maxBytes) });
        if (out.length !== e.size) throw new Error(`zip girdisi boyutu uyuşmuyor: ${e.name}`);
        if ((crc32(out) >>> 0) !== e.crc) throw new Error(`zip girdisi CRC uyuşmuyor: ${e.name}`);
        return out;
      },
      close() { if (open) { open = false; closeSync(fd); } },
    };
  } catch (e) {
    closeSync(fd);
    throw e;
  }
}

export function withZip<T>(path: string, fn: (z: Zip) => T): T {
  const z = openZip(path);
  try { return fn(z); } finally { z.close(); }
}

// SquashFS 4.0 (little-endian) salt okunur gezgin: dizin ağacı ve tek dosya çıkarma.
// gzip/zstd Node ile, xz/lzma PATH'teki `xz` ile açılır; lzo/lz4 desteklenmez.
import { spawnSync } from "node:child_process";
import zlib from "node:zlib";

export type SquashEntry = { path: string; type: "directory" | "regular" | "symlink" | "other"; size: number; mode: string; link_target?: string };
type Read = (offset: number, length: number) => Buffer;

type Inode = {
  type: number; mode: number; size: number;
  dirBlock?: number; dirOffset?: number;
  blocksStart?: number; frag?: number; fragOffset?: number; blockSizes?: number[];
  target?: string;
};

export function openSquashFs(read: Read, base = 0) {
  const sb = read(base, 96);
  if (sb.length < 96 || sb.toString("latin1", 0, 4) !== "hsqs") throw new Error("little-endian SquashFS değil");
  if (sb.readUInt16LE(28) !== 4) throw new Error(`desteklenmeyen SquashFS sürümü ${sb.readUInt16LE(28)}`);
  const blockSize = sb.readUInt32LE(12);
  if (blockSize < 4096 || blockSize > 1024 * 1024) throw new Error("geçersiz blok boyutu");
  const comp = sb.readUInt16LE(20);
  const u64 = (o: number) => Number(sb.readBigUInt64LE(o));
  const rootRef = sb.readBigUInt64LE(32);
  const inodeTable = base + u64(64);
  const dirTable = base + u64(72);
  const fragTable = base + u64(80);
  const fragments = sb.readUInt32LE(16);

  const ac = (veri: Buffer, maks: number): Buffer => {
    if (comp === 1) return zlib.inflateSync(veri, { maxOutputLength: maks });
    if (comp === 6) return zlib.zstdDecompressSync(veri, { maxOutputLength: maks });
    if (comp === 4 || comp === 2) {
      const r = spawnSync("xz", comp === 2 ? ["--format=lzma", "-dc"] : ["-dc"], { input: veri, timeout: 15_000, maxBuffer: maks + 1, windowsHide: true });
      if (r.status !== 0) throw new Error(r.error ? "xz PATH'te yok (xz/lzma sıkıştırmalı SquashFS)" : "xz bloğu açılamadı");
      return r.stdout;
    }
    throw new Error(`desteklenmeyen sıkıştırma (id=${comp}: lzo/lz4)`);
  };

  const meta = new Map<number, { data: Buffer; next: number }>();
  const metaBlok = (pos: number) => {
    let m = meta.get(pos);
    if (!m) {
      const h = read(pos, 2).readUInt16LE(0);
      const n = h & 0x7fff;
      if (n === 0 || n > 8192) throw new Error("bozuk metadata bloğu");
      const ham = read(pos + 2, n);
      meta.set(pos, (m = { data: h & 0x8000 ? ham : ac(ham, 8192), next: pos + 2 + n }));
      if (meta.size > 4096) throw new Error("metadata sınırı aşıldı");
    }
    return m;
  };
  // Blok sınırlarını aşan sıralı okuyucu.
  const imlec = (pos: number, off: number) => (n: number): Buffer => {
    const out: Buffer[] = [];
    while (n > 0) {
      const b = metaBlok(pos);
      const parca = b.data.subarray(off, off + n);
      out.push(parca);
      n -= parca.length;
      off += parca.length;
      if (off >= b.data.length) { pos = b.next; off = 0; }
      else if (!parca.length) throw new Error("bozuk metadata konumu");
    }
    return Buffer.concat(out);
  };

  const inodeOku = (blok: number, off: number): Inode => {
    const al = imlec(inodeTable + blok, off);
    const h = al(16);
    const type = h.readUInt16LE(0);
    const ino: Inode = { type, mode: h.readUInt16LE(2), size: 0 };
    const bloklar = (boyut: number, frag: number) => {
      const n = frag === 0xffffffff ? Math.ceil(boyut / blockSize) : Math.floor(boyut / blockSize);
      if (n > 65536) throw new Error("dosya blok sayısı sınırı aşıyor");
      const b = al(n * 4);
      return Array.from({ length: n }, (_, i) => b.readUInt32LE(i * 4));
    };
    if (type === 1) {
      const b = al(16);
      ino.dirBlock = b.readUInt32LE(0); ino.size = b.readUInt16LE(8); ino.dirOffset = b.readUInt16LE(10);
    } else if (type === 8) {
      const b = al(24);
      ino.size = b.readUInt32LE(4); ino.dirBlock = b.readUInt32LE(8); ino.dirOffset = b.readUInt16LE(18);
    } else if (type === 2) {
      const b = al(16);
      ino.blocksStart = b.readUInt32LE(0); ino.frag = b.readUInt32LE(4); ino.fragOffset = b.readUInt32LE(8); ino.size = b.readUInt32LE(12);
      ino.blockSizes = bloklar(ino.size, ino.frag);
    } else if (type === 9) {
      const b = al(40);
      ino.blocksStart = Number(b.readBigUInt64LE(0)); ino.size = Number(b.readBigUInt64LE(8)); ino.frag = b.readUInt32LE(28); ino.fragOffset = b.readUInt32LE(32);
      ino.blockSizes = bloklar(ino.size, ino.frag);
    } else if (type === 3 || type === 10) {
      const n = al(8).readUInt32LE(4);
      if (n > 4096) throw new Error("sembolik bağ hedefi sınırı aşıyor");
      ino.size = n;
      ino.target = al(n).toString("utf8");
    }
    return ino;
  };

  function list(limit: number): { entries: SquashEntry[]; inodes: Map<string, Inode>; truncated: boolean } {
    const entries: SquashEntry[] = [];
    const inodes = new Map<string, Inode>();
    let truncated = false;
    let taranan = 0;
    const gez = (ino: Inode, onek: string, derinlik: number) => {
      let kalan = ino.size - 3;
      if (derinlik > 32 || kalan <= 0) return;
      const al = imlec(dirTable + ino.dirBlock!, ino.dirOffset!);
      while (kalan > 0) {
        const h = al(12);
        kalan -= 12;
        const adet = h.readUInt32LE(0) + 1;
        const blok = h.readUInt32LE(4);
        if (adet > 256) throw new Error("bozuk dizin başlığı");
        for (let i = 0; i < adet; i++) {
          const e = al(8);
          const ad = al(e.readUInt16LE(6) + 1).toString("utf8");
          kalan -= 8 + e.readUInt16LE(6) + 1;
          if (++taranan > 100_000 || entries.length >= limit) { truncated = true; return; }
          const alt = inodeOku(blok, e.readUInt16LE(0));
          const yol = onek ? `${onek}/${ad}` : ad;
          const tur = alt.type === 1 || alt.type === 8 ? "directory" : alt.type === 2 || alt.type === 9 ? "regular" : alt.type === 3 || alt.type === 10 ? "symlink" : "other";
          entries.push({ path: yol, type: tur, size: tur === "directory" ? 0 : alt.size, mode: `0${(alt.mode & 0o7777).toString(8).padStart(4, "0")}`, ...(alt.target !== undefined ? { link_target: alt.target } : {}) });
          inodes.set(yol, alt);
          if (tur === "directory") gez(alt, yol, derinlik + 1);
        }
      }
    };
    gez(inodeOku(Number(rootRef >> 16n), Number(rootRef & 0xffffn)), "", 0);
    return { entries, inodes, truncated };
  }

  const veriBlok = (pos: number, kelime: number): Buffer => {
    const n = kelime & 0xffffff;
    if (n > blockSize) throw new Error("bozuk veri bloğu boyutu");
    const ham = read(pos, n);
    return kelime & 0x1000000 ? ham : ac(ham, blockSize);
  };

  // Dosyanın ilk maxBytes baytı.
  function readFile(ino: Inode, maxBytes: number): Buffer {
    const hedef = Math.min(ino.size, maxBytes);
    const out: Buffer[] = [];
    let toplam = 0;
    let pos = base + ino.blocksStart!;
    for (const kelime of ino.blockSizes!) {
      if (toplam >= hedef) break;
      const parca = (kelime & 0xffffff) === 0 ? Buffer.alloc(Math.min(blockSize, ino.size - toplam)) : veriBlok(pos, kelime);
      pos += kelime & 0xffffff;
      out.push(parca);
      toplam += parca.length;
    }
    if (toplam < hedef && ino.frag !== 0xffffffff) {
      if (ino.frag! >= fragments) throw new Error("bozuk fragment indeksi");
      const tablo = Number(read(fragTable + Math.floor(ino.frag! / 512) * 8, 8).readBigUInt64LE(0));
      const giris = imlec(base + tablo, 0)((ino.frag! % 512 + 1) * 16).subarray(-16);
      const blok = veriBlok(base + Number(giris.readBigUInt64LE(0)), giris.readUInt32LE(8));
      out.push(blok.subarray(ino.fragOffset!, ino.fragOffset! + (ino.size - toplam)));
    }
    return Buffer.concat(out).subarray(0, hedef);
  }

  return { list, readFile };
}

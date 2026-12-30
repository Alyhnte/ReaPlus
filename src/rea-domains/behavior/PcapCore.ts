// Ortak yakalama çözücü: klasik pcap + pcapng kayıtları, L2/L3/L4 çerçeve çözümü ve
// yön başına TCP birleştirme (yeniden iletimler ayıklanır, boşluklar sayılır).

export type CaptureFrame = {
  tsSec: number; tsFrac: number; nano: boolean; caplen: number; origlen: number;
  offset: number; linktype: number; data: Buffer;
};
export type CaptureInfo = {
  format: "pcap" | "pcapng"; magic: string; endian: "little" | "big"; nanoseconds: boolean;
  version_major: number; version_minor: number; snaplen: number; linktype: number;
};

const BLOK_SINIR = 16 * 1024 * 1024;

// Artımlı ayrıştırıcı: push() tamamlanan çerçeveleri döndürür; artık veri saklanır.
export class CaptureParser {
  info: CaptureInfo | null = null;
  private kalan: Buffer = Buffer.alloc(0);
  private taban = 0; // kalan[0]'ın dosya konumu
  private le = true;
  private arayuzler: { linktype: number; birim: number }[] = [];

  push(parca: Buffer): CaptureFrame[] {
    this.kalan = this.kalan.length ? Buffer.concat([this.kalan, parca]) : parca;
    const out: CaptureFrame[] = [];
    let p = 0;
    const b = this.kalan;
    if (!this.info) {
      if (b.length < 24) return out;
      const m = b.readUInt32LE(0);
      if (m === 0x0a0d0d0a) {
        this.info = { format: "pcapng", magic: "0a0d0d0a", endian: "little", nanoseconds: false, version_major: 0, version_minor: 0, snaplen: 0, linktype: -1 };
      } else {
        const be = b.readUInt32BE(0);
        const nano = m === 0xa1b23c4d || be === 0xa1b23c4d;
        if (m === 0xa1b2c3d4 || m === 0xa1b23c4d) this.le = true;
        else if (be === 0xa1b2c3d4 || be === 0xa1b23c4d) this.le = false;
        else throw new Error("desteklenmeyen pcap büyüsü");
        this.info = {
          format: "pcap", magic: nano ? "a1b23c4d" : "a1b2c3d4", endian: this.le ? "little" : "big", nanoseconds: nano,
          version_major: this.r16(b, 4), version_minor: this.r16(b, 6), snaplen: this.r32(b, 16), linktype: this.r32(b, 20),
        };
        p = 24;
      }
    }
    if (this.info.format === "pcap") {
      while (p + 16 <= b.length) {
        const caplen = this.r32(b, p + 8);
        if (caplen > BLOK_SINIR) throw new Error("pcap kayıt uzunluğu geçersiz");
        if (p + 16 + caplen > b.length) break;
        out.push({
          tsSec: this.r32(b, p), tsFrac: this.r32(b, p + 4), nano: this.info.nanoseconds, caplen,
          origlen: this.r32(b, p + 12), offset: this.taban + p, linktype: this.info.linktype, data: b.subarray(p + 16, p + 16 + caplen),
        });
        p += 16 + caplen;
      }
    } else {
      while (p + 12 <= b.length) {
        const shb = b.readUInt32LE(p) === 0x0a0d0d0a;
        if (shb) {
          const bom = b.readUInt32LE(p + 8);
          if (bom !== 0x1a2b3c4d && bom !== 0x4d3c2b1a) throw new Error("bozuk pcapng bölüm başlığı");
          this.le = bom === 0x1a2b3c4d;
        }
        const tur = shb ? 0x0a0d0d0a : this.r32(b, p);
        const uzun = this.r32(b, p + 4);
        if (uzun < 12 || uzun % 4 !== 0 || uzun > BLOK_SINIR) throw new Error("bozuk pcapng blok uzunluğu");
        if (p + uzun > b.length) break;
        if (shb) {
          this.arayuzler = [];
          this.info.endian = this.le ? "little" : "big";
          if (uzun >= 28) { this.info.version_major = this.r16(b, p + 12); this.info.version_minor = this.r16(b, p + 14); }
        } else if (tur === 1 && uzun >= 20) {
          const linktype = this.r16(b, p + 8);
          let birim = 1e6;
          for (let o = p + 16; o + 4 <= p + uzun - 4;) {
            const kod = this.r16(b, o), n = this.r16(b, o + 2);
            if (kod === 0) break;
            if (kod === 9 && n >= 1) { const v = b[o + 4] as number; birim = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; }
            o += 4 + ((n + 3) & ~3);
          }
          this.arayuzler.push({ linktype, birim });
          if (this.info.linktype < 0) { this.info.linktype = linktype; this.info.snaplen = this.r32(b, p + 12); this.info.nanoseconds = birim === 1e9; }
        } else if (tur === 6 && uzun >= 32) {
          const arayuz = this.arayuzler[this.r32(b, p + 8)] ?? { linktype: 1, birim: 1e6 };
          const caplen = this.r32(b, p + 20);
          if (28 + caplen > uzun - 4) throw new Error("bozuk pcapng paket bloğu");
          const ts = this.r32(b, p + 12) * 2 ** 32 + this.r32(b, p + 16);
          const nano = arayuz.birim === 1e9;
          out.push({
            tsSec: Math.floor(ts / arayuz.birim), tsFrac: Math.round(((ts % arayuz.birim) / arayuz.birim) * (nano ? 1e9 : 1e6)), nano,
            caplen, origlen: this.r32(b, p + 24), offset: this.taban + p, linktype: arayuz.linktype, data: b.subarray(p + 28, p + 28 + caplen),
          });
        } else if (tur === 3 && uzun >= 16) {
          const origlen = this.r32(b, p + 8);
          const caplen = Math.min(origlen, uzun - 16);
          out.push({ tsSec: 0, tsFrac: 0, nano: false, caplen, origlen, offset: this.taban + p, linktype: this.arayuzler[0]?.linktype ?? 1, data: b.subarray(p + 12, p + 12 + caplen) });
        }
        p += uzun;
      }
    }
    this.kalan = b.subarray(p);
    this.taban += p;
    return out;
  }

  get artik(): number { return this.kalan.length; }
  private r16(b: Buffer, o: number): number { return this.le ? b.readUInt16LE(o) : b.readUInt16BE(o); }
  private r32(b: Buffer, o: number): number { return this.le ? b.readUInt32LE(o) : b.readUInt32BE(o); }
}

export type Cozulen = {
  family: "Ethernet" | "IPv4" | "IPv6" | "TCP" | "UDP" | null;
  srcIp?: string; dstIp?: string; protocol?: number; srcPort?: number; dstPort?: number;
  seq?: number; flags?: number; payload: Buffer;
};

export const DESTEKLENEN_LINKTYPE = new Set([0, 1, 101, 113, 228, 229, 276]);
const BOS = Buffer.alloc(0);

function ip6(b: Buffer, o: number): string {
  const g: string[] = [];
  for (let i = 0; i < 16; i += 2) g.push(b.readUInt16BE(o + i).toString(16));
  return g.join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
}

export function cerceveAyristir(f: Buffer, linktype: number): Cozulen {
  let off = 0;
  let et = 0;
  if (linktype === 1) {
    if (f.length < 14) return { family: "Ethernet", payload: BOS };
    et = f.readUInt16BE(12); off = 14;
    while ((et === 0x8100 || et === 0x88a8) && f.length >= off + 4) { et = f.readUInt16BE(off + 2); off += 4; }
  } else if (linktype === 113) {
    if (f.length < 16) return { family: null, payload: BOS };
    et = f.readUInt16BE(14); off = 16;
  } else if (linktype === 276) {
    if (f.length < 20) return { family: null, payload: BOS };
    et = f.readUInt16BE(0); off = 20;
  } else if (linktype === 101 || linktype === 228 || linktype === 229 || linktype === 0) {
    off = linktype === 0 ? 4 : 0;
    const v = (f[off] ?? 0) >> 4;
    et = v === 4 ? 0x0800 : v === 6 ? 0x86dd : 0;
  } else return { family: null, payload: BOS };

  let proto: number;
  let t: number;
  let son: number;
  let srcIp: string;
  let dstIp: string;
  let family: "IPv4" | "IPv6";
  if (et === 0x0800) {
    family = "IPv4";
    if (f.length < off + 20) return { family, payload: BOS };
    const ihl = ((f[off] as number) & 0x0f) * 4;
    proto = f[off + 9] as number;
    srcIp = `${f[off + 12]}.${f[off + 13]}.${f[off + 14]}.${f[off + 15]}`;
    dstIp = `${f[off + 16]}.${f[off + 17]}.${f[off + 18]}.${f[off + 19]}`;
    if (ihl < 20 || off + ihl > f.length) return { family, protocol: proto, srcIp, dstIp, payload: BOS };
    // Ethernet dolgusu yüke karışmasın diye IP toplam uzunluğu esas alınır.
    const toplam = f.readUInt16BE(off + 2);
    son = toplam >= ihl ? Math.min(f.length, off + toplam) : f.length;
    t = off + ihl;
    if ((f.readUInt16BE(off + 6) & 0x1fff) !== 0) return { family, protocol: proto, srcIp, dstIp, payload: BOS };
  } else if (et === 0x86dd) {
    family = "IPv6";
    if (f.length < off + 40) return { family, payload: BOS };
    proto = f[off + 6] as number;
    srcIp = ip6(f, off + 8);
    dstIp = ip6(f, off + 24);
    const plen = f.readUInt16BE(off + 4);
    son = plen ? Math.min(f.length, off + 40 + plen) : f.length;
    t = off + 40;
    while ((proto === 0 || proto === 43 || proto === 60 || proto === 44) && t + 8 <= son) {
      const sonraki = f[t] as number;
      t += proto === 44 ? 8 : ((f[t + 1] as number) + 1) * 8;
      proto = sonraki;
    }
  } else return { family: linktype === 1 ? "Ethernet" : null, payload: BOS };

  const temel = { protocol: proto, srcIp, dstIp };
  if (proto === 6 && t + 20 <= son) {
    const veriOff = ((f[t + 12] as number) >> 4) * 4;
    return {
      ...temel, family: "TCP", srcPort: f.readUInt16BE(t), dstPort: f.readUInt16BE(t + 2), seq: f.readUInt32BE(t + 4),
      flags: f[t + 13] as number, payload: veriOff >= 20 && t + veriOff <= son ? f.subarray(t + veriOff, son) : BOS,
    };
  }
  if (proto === 17 && t + 8 <= son) {
    return { ...temel, family: "UDP", srcPort: f.readUInt16BE(t), dstPort: f.readUInt16BE(t + 2), payload: f.subarray(t + 8, son) };
  }
  return { ...temel, family, payload: BOS };
}

export type Segment = { seq: number; data: Buffer };
export type Birlesim = { veri: Buffer; yenidenIletim: number; eksikBayt: number };

// Tek yönün segmentleri: göreli seq'e göre sıralanır (32 bit taşma dahil), daha önce
// alınmış baytlar atılır.
export function tcpBirlestir(segmentler: Segment[], synSeq?: number): Birlesim {
  const dolu = segmentler.filter((s) => s.data.length > 0);
  if (!dolu.length) return { veri: BOS, yenidenIletim: 0, eksikBayt: 0 };
  const ref = synSeq !== undefined ? (synSeq + 1) >>> 0 : (dolu[0] as Segment).seq;
  const sirali = dolu.map((s) => ({ rel: (s.seq - ref) | 0, data: s.data })).sort((a, b) => a.rel - b.rel || b.data.length - a.data.length);
  let imlec = synSeq !== undefined ? 0 : (sirali[0] as { rel: number }).rel;
  let yenidenIletim = 0;
  let eksikBayt = 0;
  const parcalar: Buffer[] = [];
  for (const s of sirali) {
    if (s.rel > imlec) { eksikBayt += s.rel - imlec; imlec = s.rel; }
    const atla = imlec - s.rel;
    if (atla > 0) yenidenIletim++;
    if (atla >= s.data.length) continue;
    parcalar.push(s.data.subarray(atla));
    imlec = s.rel + s.data.length;
  }
  return { veri: Buffer.concat(parcalar), yenidenIletim, eksikBayt };
}

// Baytları okunur metin ya da hex olarak sınırlı döndürür.
export function yukGoster(veri: Buffer, maks: number): { kodlama: "utf8" | "hex"; veri: string; truncated: boolean } {
  const kesit = veri.subarray(0, maks);
  const metin = new TextDecoder("utf-8", { fatal: false }).decode(kesit, { stream: kesit.length < veri.length });
  // eslint-disable-next-line no-control-regex
  const okunur = !metin.includes("�") && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(metin);
  return { kodlama: okunur ? "utf8" : "hex", veri: okunur ? metin : kesit.toString("hex"), truncated: kesit.length < veri.length };
}

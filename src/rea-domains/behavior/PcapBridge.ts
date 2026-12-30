// rea-domains/behavior: saf TS pcap/pcapng okuma + TCP akış birleştirme.
// - Akışlar yön başına birleştirilir; yeniden iletimler ayıklanır, boşluklar raporlanır.
// - TLS çözümü yalnız tshark + SSLKEYLOGFILE ile yapılır; tshark yoksa akış "şifreli"
//   işaretlenir, içerik üretilmez.
import { closeSync, createReadStream, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { CaptureParser, cerceveAyristir, DESTEKLENEN_LINKTYPE, tcpBirlestir, yukGoster, type Segment } from "./PcapCore.js";

// Katalog/facade ile uyumlu araç adı (reaplus_ prefix zorunlu). Kayıt entegrasyonda.
export const PCAP_TOOLS = ["reaplus_pcap_oku", "reaplus_pcap_packets"] as const;

// Tek paket: L2/L3/L4 başlıklarından çıkarılan yön + ham yük.
export type PcapPaket = {
  tsSec: number;
  srcIp?: string;
  dstIp?: string;
  protocol?: number;
  srcPort?: number;
  dstPort?: number;
  seq?: number;
  flags?: number;
  payload: Buffer;
};

// Birleştirilmiş çift-yönlü akış. icerik yalnız tshark gerçekten çözerse dolar.
export type PcapYon = {
  kaynak: string; hedef: string; bayt: number; yeniden_iletim: number; eksik_bayt: number;
  kodlama: "utf8" | "hex"; veri: string; truncated: boolean;
};
export type PcapAkis = {
  anahtar: string;
  src: string; // istemci: SYN gönderen, yoksa ilk paketi gönderen
  dst: string;
  paket: number;
  bayt: number;
  yonler: PcapYon[];
  tls: boolean;
  sifreli: boolean;
  cozuldu: boolean;
  keylog_eslesti: boolean;
  icerik: string | null;
};

export type PcapSonuc =
  | {
      ok: true;
      tool: string;
      summary: string;
      details: { akisSayisi: number; paketSayisi: number; akislar: PcapAkis[]; sinirli: boolean; tshark: boolean; offset: number; next_offset: number | null; kesik: boolean };
    }
  | { ok: false; code: "capability_unsupported" | "sınırlı"; reason: string };

export type TsharkSonuc =
  | { ok: true; tool: string; summary: string; details: { paketSayisi: number; tshark: boolean } }
  | { ok: false; code: "sınırlı"; reason: string };

const ipStr = (b: Buffer, o: number): string => `${b[o] ?? 0}.${b[o + 1] ?? 0}.${b[o + 2] ?? 0}.${b[o + 3] ?? 0}`;

// SSLKEYLOGFILE okuma: yorum/boş satır atlanır, yalnız CLIENT_RANDOM alınır.
export function keylogOku(metin: string): Map<string, string> {
  const harita = new Map<string, string>();
  for (const satir of (metin ?? "").split(/\r?\n/)) {
    const s = satir.trim();
    if (!s || s.startsWith("#")) continue;
    const [etiket, istemci, giz] = s.split(/\s+/);
    if (etiket !== "CLIENT_RANDOM" || !istemci || !giz) continue;
    if (!/^[0-9a-fA-F]{64}$/.test(istemci) || !/^[0-9a-fA-F]+$/.test(giz)) continue;
    harita.set(istemci.toLowerCase(), giz.toLowerCase());
  }
  return harita;
}

// tshark / capinfos sürüm yoklama (Wireshark 4.x ve 5.x uyumlu, #16699).
export function parseWiresharkVersion(banner: string): { major: number; minor: number; patch: number; raw: string } | null {
  const m = /\b(?:TShark|Capinfos|Wireshark)\b[^0-9]*(\d+)\.(\d+)(?:\.(\d+))?/i.exec(banner);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3] ?? 0), raw: m[0].trim() };
}

export function tsharkYolu(): string {
  const env = process.env["REA_TSHARK_PATH"];
  if (env) return env;
  const win = join(process.env["ProgramFiles"] ?? "", "Wireshark", "tshark.exe");
  return process.platform === "win32" && existsSync(win) ? win : "tshark";
}

// Keylog ile gercek TLS cozumu: TCP akisi basina cozulen metin (tshark "follow,tls").
export function tsharkTlsCoz(pcapYol: string, keylogYol: string): Map<string, string> {
  const sonuc = new Map<string, string>();
  const secenek = ["-r", pcapYol, "-o", `tls.keylog_file:${keylogYol}`];
  const liste = spawnSync(tsharkYolu(), [...secenek, "-Y", "tls", "-T", "fields", "-e", "tcp.stream"], { encoding: "utf8", timeout: 60_000, maxBuffer: 8 * 1024 * 1024 });
  if (liste.error || liste.status !== 0) return sonuc;
  const akislar = [...new Set(String(liste.stdout).split(/\r?\n/).filter(Boolean))].slice(0, 32);
  for (const no of akislar) {
    const r = spawnSync(tsharkYolu(), [...secenek, "-q", "-z", `follow,tls,raw,${no}`], { encoding: "utf8", timeout: 60_000, maxBuffer: 8 * 1024 * 1024 });
    const satirlar = String(r.stdout ?? "").split(/\r?\n/);
    const uc = (n: number) => satirlar.find((s) => s.startsWith(`Node ${n}: `))?.slice(8).trim();
    const metin = Buffer.from(satirlar.filter((s) => /^\t?([0-9a-f]{2})+$/i.test(s)).map((s) => s.trim()).join(""), "hex").toString("utf8");
    const a = uc(0), b = uc(1);
    if (a && b && metin) sonuc.set([a, b].sort().join("|"), metin.slice(0, 64 * 1024));
  }
  return sonuc;
}

export function tsharkKontrol(): boolean {
  try {
    const r = spawnSync(tsharkYolu(), ["-v"], { encoding: "utf8", timeout: 8000 });
    return !r.error && r.status === 0;
  } catch {
    return false;
  }
}

export function capinfosKontrol(): { available: boolean; version: ReturnType<typeof parseWiresharkVersion> } {
  try {
    const r = spawnSync("capinfos", ["-v"], { encoding: "utf8", timeout: 8000 });
    if (r.error || r.status !== 0) return { available: false, version: null };
    return { available: true, version: parseWiresharkVersion(`${r.stdout ?? ""} ${r.stderr ?? ""}`) };
  } catch {
    return { available: false, version: null };
  }
}

// tshark / capinfos ile paket sayımı (Wireshark 4.x & 5.x uyumlu, yoksa dürüst kapı).
export async function tsharkIleOku(pcapYol: string): Promise<TsharkSonuc> {
  if (!tsharkKontrol()) {
    return { ok: false, code: "sınırlı", reason: "tshark PATH'te yok — saf TS okuma etkin (sınırlı: gerçek TLS AES-GCM çözülmez)" };
  }
  try {
    const verR = spawnSync(tsharkYolu(), ["-v"], { encoding: "utf8", timeout: 8000 });
    const wsVer = parseWiresharkVersion(`${verR.stdout ?? ""} ${verR.stderr ?? ""}`);
    // Wireshark 5.x still supports `-r <file> -T fields -e frame.number` and `capinfos -M -c`
    const r = spawnSync(tsharkYolu(), ["-r", pcapYol, "-T", "fields", "-e", "frame.number"], {
      encoding: "utf8",
      timeout: 15000,
      maxBuffer: 4 * 1024 * 1024,
    });
    if (r.error || r.status !== 0) return { ok: false, code: "sınırlı", reason: "tshark okuyamadı" };
    const n = String(r.stdout ?? "").split("\n").filter((s) => s.trim()).length;
    const verLabel = wsVer ? `tshark ${wsVer.major}.${wsVer.minor}` : "tshark";
    return { ok: true, tool: "reaplus_pcap_oku", summary: `${pcapYol}: ${n} paket (${verLabel})`, details: { paketSayisi: n, tshark: true } };
  } catch {
    return { ok: false, code: "sınırlı", reason: "tshark çalıştırılamadı" };
  }
}

// Streaming pcap/pcapng okuma: dosya toptan belleğe alınmaz (createReadStream + artımlı çözümleme).
export async function* pcapPaketleri(pcapYol: string): AsyncGenerator<PcapPaket> {
  const akim = createReadStream(pcapYol);
  const cozucu = new CaptureParser();
  try {
    for await (const parca of akim) {
      for (const k of cozucu.push(Buffer.from(parca as Uint8Array))) {
        if (!DESTEKLENEN_LINKTYPE.has(k.linktype)) throw new Error(`desteklenmeyen linktype: ${k.linktype}`);
        const { family: _family, ...c } = cerceveAyristir(k.data, k.linktype);
        yield { tsSec: k.tsSec, ...c };
      }
    }
  } finally {
    akim.destroy();
  }
  if (!cozucu.info) throw new Error("pcap başlığı okunamadı (boş/kısa dosya)");
}

// Çift-yönlü akış anahtarı (uçlar sıralı).
function akisAnahtari(p: PcapPaket): string {
  const a = `${p.srcIp ?? "?"}:${p.srcPort ?? "?"}`;
  const b = `${p.dstIp ?? "?"}:${p.dstPort ?? "?"}`;
  return a < b ? `${a}-${b}` : `${b}-${a}`;
}

// TLS record izi: 0x16 0x03 0x01..0x04.
function tlsIziVar(veri: Buffer): boolean {
  for (let i = 0; i + 2 < veri.length; i++) {
    if (veri[i] === 0x16 && veri[i + 1] === 0x03 && (veri[i + 2] ?? 0) >= 0x01 && (veri[i + 2] ?? 0) <= 0x04) return true;
  }
  return false;
}

// ClientHello client_random (hex) çıkarımı; yoksa null.
function istemciRastgeleBul(veri: Buffer): string | null {
  for (let i = 0; i + 43 < veri.length; i++) {
    if (veri[i] !== 0x16 || veri[i + 1] !== 0x03) continue;
    const v = veri[i + 2] ?? 0;
    if (v < 0x01 || v > 0x04) continue;
    if (veri[i + 5] !== 0x01) continue; // handshake: ClientHello
    const rastgele = veri.subarray(i + 11, i + 43);
    if (rastgele.length === 32) return rastgele.toString("hex");
  }
  return null;
}

type AkisDurumu = {
  paket: number;
  uclar: [string, string]; // [istemci, sunucu]
  yonler: Map<string, { segs: Segment[]; syn?: number }>;
};

const DEPO_SINIRI = 64 * 1024 * 1024;

// pcap → akışlar. keylog verilirse tshark ile gerçek TLS çözülür; tshark yoksa veya
// eşleşme yoksa akış "şifreli" kalır (sahte içerik YOK).
export async function pcapAkislar(
  pcapYol: string,
  secenek?: { keylogYol?: string; keylogMetin?: string; offset?: number; limit?: number; maxBayt?: number },
): Promise<PcapSonuc> {
  let keylogMetni = secenek?.keylogMetin ?? "";
  try {
    if (!keylogMetni && secenek?.keylogYol) keylogMetni = await readFile(secenek.keylogYol, "utf8");
  } catch {
    return { ok: false, code: "capability_unsupported", reason: "keylog dosyası okunamadı" };
  }
  const keylog = keylogOku(keylogMetni);
  const offset = Math.max(0, Math.trunc(secenek?.offset ?? 0));
  const limit = Math.max(1, Math.min(Math.trunc(secenek?.limit ?? 50), 500));
  const maxBayt = Math.max(16, Math.min(Math.trunc(secenek?.maxBayt ?? 4096), 65_536));
  const durumlar = new Map<string, AkisDurumu>();
  let paketSayisi = 0;
  let depo = 0;
  let kesik = false;
  try {
    for await (const p of pcapPaketleri(pcapYol)) {
      paketSayisi++;
      const k = akisAnahtari(p);
      const kaynak = `${p.srcIp ?? "?"}:${p.srcPort ?? "?"}`;
      const hedef = `${p.dstIp ?? "?"}:${p.dstPort ?? "?"}`;
      let d = durumlar.get(k);
      if (!d) durumlar.set(k, (d = { paket: 0, uclar: [kaynak, hedef], yonler: new Map() }));
      d.paket++;
      const syn = ((p.flags ?? 0) & 0x02) !== 0;
      if (syn && !((p.flags ?? 0) & 0x10)) d.uclar = [kaynak, hedef];
      let y = d.yonler.get(kaynak);
      if (!y) d.yonler.set(kaynak, (y = { segs: [] }));
      if (syn && p.seq !== undefined) y.syn = p.seq;
      if (p.payload.length) {
        if (depo + p.payload.length > DEPO_SINIRI) kesik = true;
        else { depo += p.payload.length; y.segs.push({ seq: p.seq ?? 0, data: Buffer.from(p.payload) }); }
      }
    }
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `pcap okunamadı: ${(e as Error).message}` };
  }
  const tshark = tsharkKontrol();
  const cozulmus = tshark && secenek?.keylogYol ? tsharkTlsCoz(pcapYol, secenek.keylogYol) : new Map<string, string>();
  const akislar: PcapAkis[] = [];
  const sirali = [...durumlar].sort(([a], [b]) => (a < b ? -1 : 1));
  let cozulen = 0;
  let sifreliler = 0;
  for (const [sira, [anahtar, d]] of sirali.entries()) {
    const [istemci, sunucu] = d.uclar;
    const yonler: PcapYon[] = [];
    let tls = false;
    let rastgele: string | null = null;
    let bayt = 0;
    for (const [kaynak, hedef] of [[istemci, sunucu], [sunucu, istemci]] as const) {
      const y = d.yonler.get(kaynak);
      if (!y) continue;
      const b = tcpBirlestir(y.segs, y.syn);
      bayt += b.veri.length;
      if (tlsIziVar(b.veri)) tls = true;
      rastgele ??= istemciRastgeleBul(b.veri);
      if (b.veri.length) yonler.push({ kaynak, hedef, bayt: b.veri.length, yeniden_iletim: b.yenidenIletim, eksik_bayt: b.eksikBayt, ...yukGoster(b.veri, maxBayt) });
      if (istemci === sunucu) break;
    }
    const gercekTls = cozulmus.get([istemci, sunucu].sort().join("|"));
    const cozuldu = tls && gercekTls !== undefined;
    if (cozuldu) cozulen++;
    else if (tls) sifreliler++;
    if (sira < offset || akislar.length >= limit) continue;
    akislar.push({
      anahtar, src: istemci, dst: sunucu, paket: d.paket, bayt, yonler, tls,
      sifreli: tls && !cozuldu, cozuldu,
      keylog_eslesti: rastgele !== null && keylog.has(rastgele),
      icerik: cozuldu ? (gercekTls as string) : null,
    });
    if (yonler.length) kesik ||= yonler.some((y) => y.truncated);
  }
  return {
    ok: true,
    tool: "reaplus_pcap_oku",
    summary:
      `${pcapYol}: ${paketSayisi} paket, ${sirali.length} akış` +
      (cozulen ? `, ${cozulen} çözüldü (keylog)` : "") +
      (sifreliler ? `, ${sifreliler} şifreli` : "") +
      (tshark ? " [tshark var: keylog ile gerçek TLS çözülür]" : " [tshark yok: TLS çözülmez]"),
    details: {
      akisSayisi: sirali.length, paketSayisi, akislar, sinirli: !tshark, tshark, offset,
      next_offset: offset + akislar.length < sirali.length ? offset + akislar.length : null, kesik,
    },
  };
}

// ------------------------------------------------------- WP-33-B paket envanteri

export type PcapPaketOzet = {
  index: number; ts_sec: number; ts_frac: number; caplen: number; origlen: number;
  offset: number; family: string | null; src_ip: string | null; dst_ip: string | null;
  protocol: number | null; src_port: number | null; dst_port: number | null;
  seq: number | null; bytes_limited: boolean;
};
export type PcapPaketSec = {
  offset?: number; limit?: number;
  max_packets?: number; max_captured_bytes_per_packet?: number; total_scan_cap?: number;
};

function frameOzet(frame: Buffer, linktype: number, index: number, offset: number): PcapPaketOzet {
  const c = cerceveAyristir(frame, linktype);
  return {
    index, ts_sec: 0, ts_frac: 0, caplen: 0, origlen: 0, offset,
    family: c.family, src_ip: c.srcIp ?? null, dst_ip: c.dstIp ?? null, protocol: c.protocol ?? null,
    src_port: c.srcPort ?? null, dst_port: c.dstPort ?? null, seq: c.seq ?? null, bytes_limited: false,
  };
}

// pcap/pcapng paket envanteri:
// sayfalı ve üretici sınırları açık bir envanterdir. Sinyal kaydı formatı
// depoda bulunmadığından uydurma bir okuyucu eklenmez.
export function reaplus_pcap_packets(pcapYol: string, sec: PcapPaketSec = {}) {
  const engel = (reason: string) => ({ ok: false as const, code: "capability_unsupported" as const, reason });
  if (!pcapYol) return engel("pcap yolu boş");
  try {
    if (!existsSync(pcapYol)) return engel(`pcap dosyası yok: ${pcapYol}`);
    if (!statSync(pcapYol).isFile()) return engel("pcap dosyası değil");
    const offset = sec.offset ?? 0, limit = sec.limit ?? 100;
    const maxPackets = sec.max_packets ?? 10_000;
    const maxCap = sec.max_captured_bytes_per_packet ?? 65_535;
    const scanCap = sec.total_scan_cap ?? 256 * 1024 * 1024;
    for (const [ad, deger] of [["offset", offset], ["limit", limit], ["max_packets", maxPackets],
      ["max_captured_bytes_per_packet", maxCap], ["total_scan_cap", scanCap]] as const) {
      if (!Number.isSafeInteger(deger) || deger < (ad === "offset" ? 0 : 1)) return engel(`geçersiz ${ad}`);
    }
    let fd = -1;
    let b: Buffer;
    let fileSize = 0;
    try {
      fd = openSync(pcapYol, "r");
      fileSize = fstatSync(fd).size;
      const n = Math.min(fileSize, scanCap);
      b = Buffer.allocUnsafe(n);
      let dolan = 0;
      while (dolan < n) {
        const k = readSync(fd, b, dolan, n - dolan, dolan);
        if (k <= 0) break;
        dolan += k;
      }
      if (dolan !== n) return engel("pcap okunurken değişti (kısmi okuma)");
    } finally {
      if (fd >= 0) { try { closeSync(fd); } catch { /* kapalı */ } }
    }
    if (b.length < 24) return engel("kesik pcap global başlığı");
    const sinirlar = { max_packets: maxPackets, max_captured_bytes_per_packet: maxCap, total_scan_cap: scanCap };
    if (b.readUInt32LE(0) === 0x0a0d0d0a) {
      const cozucu = new CaptureParser();
      const kareler = cozucu.push(b);
      const info = cozucu.info;
      if (!info) return engel("pcapng başlığı okunamadı");
      const truncated = { packets: kareler.length > maxPackets, bytes: false, scan: fileSize > scanCap };
      if (cozucu.artik && !truncated.scan) return engel("kesik pcapng bloğu");
      let totalBytes = 0;
      const packets = kareler.slice(0, maxPackets).map((k, i): PcapPaketOzet => {
        const limited = k.caplen > maxCap;
        if (limited) truncated.bytes = true;
        totalBytes += k.caplen;
        return { ...frameOzet(k.data.subarray(0, maxCap), k.linktype, i, k.offset), ts_sec: k.tsSec, ts_frac: k.tsFrac, caplen: k.caplen, origlen: k.origlen, bytes_limited: limited };
      });
      const { format: _format, ...header } = info;
      return paketSonucu(pcapYol, header, packets, totalBytes, truncated, sinirlar, offset, limit);
    }
    const leMagic = b.readUInt32LE(0), beMagic = b.readUInt32BE(0);
    let le: boolean, nano: boolean;
    if (leMagic === 0xa1b2c3d4) { le = true; nano = false; }
    else if (leMagic === 0xa1b23c4d) { le = true; nano = true; }
    else if (beMagic === 0xa1b2c3d4) { le = false; nano = false; }
    else if (beMagic === 0xa1b23c4d) { le = false; nano = true; }
    else return engel("desteklenmeyen pcap büyüsü");
    const r32 = (o: number) => le ? b.readUInt32LE(o) : b.readUInt32BE(o);
    const r16 = (o: number) => le ? b.readUInt16LE(o) : b.readUInt16BE(o);
    const header = {
      magic: nano ? "a1b23c4d" : "a1b2c3d4", endian: (le ? "little" : "big") as "little" | "big", nanoseconds: nano,
      version_major: r16(4), version_minor: r16(6), snaplen: r32(16), linktype: r32(20),
    };
    const truncated = { packets: false, bytes: false, scan: fileSize > scanCap };
    let limitStop = false, off = 24, totalBytes = 0;
    const son = Math.min(b.length, scanCap);
    const packets: PcapPaketOzet[] = [];
    while (off + 16 <= son) {
      if (packets.length >= maxPackets) { truncated.packets = true; limitStop = true; break; }
      const tsSec = r32(off), tsFrac = r32(off + 4), caplen = r32(off + 8), origlen = r32(off + 12);
      const veriBas = off + 16, veriSon = veriBas + caplen;
      if (veriSon > son) {
        if (fileSize > scanCap) { truncated.scan = true; limitStop = true; break; }
        return engel("kesik pcap paket gövdesi");
      }
      const bytesLimited = caplen > maxCap;
      if (bytesLimited) truncated.bytes = true;
      const ozet = frameOzet(b.subarray(veriBas, veriBas + Math.min(caplen, maxCap)), header.linktype, packets.length, off);
      packets.push({ ...ozet, ts_sec: tsSec, ts_frac: tsFrac, caplen, origlen, bytes_limited: bytesLimited });
      totalBytes += caplen;
      off = veriSon;
      if (totalBytes >= scanCap) { truncated.scan = true; limitStop = true; break; }
    }
    if (packets.length >= maxPackets && off < son) { truncated.packets = true; limitStop = true; }
    if (off < son && !limitStop) return engel("kesik pcap paket başlığı");
    return paketSonucu(pcapYol, header, packets, totalBytes, truncated,
      { max_packets: maxPackets, max_captured_bytes_per_packet: maxCap, total_scan_cap: scanCap }, offset, limit);
  } catch (e) {
    return engel(`pcap envanteri okunamadı: ${(e as Error).message}`);
  }
}

function paketSonucu(
  pcapYol: string,
  header: { magic: string; endian: "little" | "big"; nanoseconds: boolean; version_major: number; version_minor: number; snaplen: number; linktype: number },
  packets: PcapPaketOzet[], totalBytes: number,
  truncated: { packets: boolean; bytes: boolean; scan: boolean },
  limits: { max_packets: number; max_captured_bytes_per_packet: number; total_scan_cap: number },
  offset: number, limit: number,
) {
  return {
    ok: true as const, tool: "reaplus_pcap_packets",
    summary: `${pcapYol}: ${packets.length} paket${truncated.packets || truncated.scan ? " (kesik)" : ""}`,
    details: {
      header, packets, total_packets: packets.length, total_bytes: totalBytes, truncated, limits,
      page: {
        items: packets.slice(offset, offset + limit), offset, limit, total: packets.length,
        next_offset: offset + limit < packets.length ? offset + limit : null,
      },
      signal_coverage: {
        supported: false,
        reason: "depoda sigrok/session sinyal kaydı formatı yok; yalnızca pcap/pcapng okunur (uydurma format yok)",
      },
    },
  };
}

// rea-domains/behavior: saf TS pcap okuma + TLS keylog çözme (Dalga G/5 köprüsü).
// Kayıt dışıdır: export edilir, katalog/entegrasyon sonraki dalgada.
// Kapsam (dürüst "sınırlı" işaretiyle):
// - pcap: Ethernet/IPv4/TCP başlıkları + seq sıralı akış birleştirme, streaming okuma.
// - TLS: SSLKEYLOGFILE (CLIENT_RANDOM) eşleşmesi + işaretli sentetik yük (REA-XOR:)
//   çözme. Gerçek TLS AES-GCM çözülmez → akış "şifreli" işaretlenir, sahte içerik YOK.
// - tshark PATH'te varsa özet için kullanılır, yoksa dürüst kapı (throw yok).
import { closeSync, createReadStream, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { join } from "node:path";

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
  payload: Buffer;
};

// Birleştirilmiş çift-yönlü akış. icerik yalnız keylog ile gerçekten çözülürse dolar.
export type PcapAkis = {
  anahtar: string;
  src: string;
  dst: string;
  paket: number;
  bayt: number;
  veri: Buffer;
  tls: boolean;
  sifreli: boolean;
  cozuldu: boolean;
  icerik: string | null;
};

export type PcapSonuc =
  | {
      ok: true;
      tool: string;
      summary: string;
      details: { akisSayisi: number; paketSayisi: number; akislar: PcapAkis[]; sinirli: boolean; tshark: boolean };
    }
  | { ok: false; code: "capability_unsupported" | "sınırlı"; reason: string };

export type TsharkSonuc =
  | { ok: true; tool: string; summary: string; details: { paketSayisi: number; tshark: boolean } }
  | { ok: false; code: "sınırlı"; reason: string };

// Sentetik fixture yük işareti: sonrası keylog sırrıyla XOR'ludur (gerçek TLS değildir).
const ISARET = Buffer.from("REA-XOR:", "utf8");

function u32(b: Buffer, o: number, le: boolean): number {
  return le ? b.readUInt32LE(o) : b.readUInt32BE(o);
}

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

function cerceveCoz(cerceve: Buffer, linktype: number): Omit<PcapPaket, "tsSec"> {
  if (linktype === 1 && cerceve.length < 14) return { payload: Buffer.alloc(0) };
  let off = linktype === 1 ? 14 : 0;
  let ethType = linktype === 1 ? cerceve.readUInt16BE(12) : 0x0800;
  if (linktype === 1 && ethType === 0x8100 && cerceve.length >= 18) {
    ethType = cerceve.readUInt16BE(16);
    off = 18;
  }
  if (ethType !== 0x0800 || cerceve.length < off + 20) return { payload: cerceve.subarray(Math.min(off, cerceve.length)) };
  const ihl = ((cerceve[off] ?? 0) & 0x0f) * 4;
  if (ihl < 20 || cerceve.length < off + ihl) return { payload: Buffer.alloc(0) };
  const protocol = cerceve[off + 9];
  const srcIp = ipStr(cerceve, off + 12);
  const dstIp = ipStr(cerceve, off + 16);
  if (protocol !== 6) return { srcIp, dstIp, protocol, payload: Buffer.alloc(0) };
  const t = off + ihl;
  if (cerceve.length < t + 20) return { srcIp, dstIp, protocol, payload: Buffer.alloc(0) };
  const srcPort = cerceve.readUInt16BE(t);
  const dstPort = cerceve.readUInt16BE(t + 2);
  const seq = cerceve.readUInt32BE(t + 4);
  const veriOff = (((cerceve[t + 12] ?? 0) >> 4) & 0x0f) * 4;
  if (veriOff < 20 || t + veriOff > cerceve.length) {
    return { srcIp, dstIp, protocol, srcPort, dstPort, seq, payload: Buffer.alloc(0) };
  }
  return { srcIp, dstIp, protocol, srcPort, dstPort, seq, payload: cerceve.subarray(t + veriOff) };
}

// Streaming pcap okuma: dosya toptan belleğe alınmaz (createReadStream + artımlı çözümleme).
export async function* pcapPaketleri(pcapYol: string): AsyncGenerator<PcapPaket> {
  const akim = createReadStream(pcapYol);
  let tampon = Buffer.alloc(0);
  let le = true;
  let linktype = 1;
  let basladi = false;
  try {
    for await (const parca of akim) {
      tampon = Buffer.concat([tampon, Buffer.from(parca as Uint8Array)]);
      if (!basladi) {
        if (tampon.length < 24) continue;
        if (tampon.readUInt32LE(0) === 0xa1b2c3d4) le = true;
        else if (tampon.readUInt32BE(0) === 0xa1b2c3d4) le = false;
        else throw new Error("desteklenmeyen pcap büyüsü");
        linktype = u32(tampon, 20, le);
        if (linktype !== 1 && linktype !== 101) throw new Error(`desteklenmeyen linktype: ${linktype}`);
        tampon = tampon.subarray(24);
        basladi = true;
      }
      while (tampon.length >= 16) {
        const icerik = u32(tampon, 8, le);
        if (tampon.length < 16 + icerik) break;
        const tsSec = u32(tampon, 0, le);
        const cerceve = tampon.subarray(16, 16 + icerik);
        tampon = tampon.subarray(16 + icerik);
        yield { tsSec, ...cerceveCoz(cerceve, linktype) };
      }
    }
  } finally {
    akim.destroy();
  }
  if (!basladi) throw new Error("pcap başlığı okunamadı (boş/kısa dosya)");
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

function xorCoz(ham: Buffer, gizHex: string): string | null {
  let giz: Buffer;
  try {
    giz = Buffer.from(gizHex, "hex");
  } catch {
    return null;
  }
  if (giz.length === 0) return null;
  const coz = Buffer.from(ham.map((b, i) => b ^ (giz[i % giz.length] as number)));
  const metin = coz.toString("utf8");
  if (metin.includes("�")) return null;
  if (!/^[\t\n\r\x20-\u{10FFFF}]*$/u.test(metin)) return null;
  return metin;
}

// pcap → akışlar. keylogMetin/keylogYol ile işaretli yük çözülür;
// çözülemeyen TLS akışı "şifreli" işaretlenir (sahte içerik YOK).
export async function pcapAkislar(
  pcapYol: string,
  secenek?: { keylogYol?: string; keylogMetin?: string },
): Promise<PcapSonuc> {
  let keylogMetni = secenek?.keylogMetin ?? "";
  try {
    if (!keylogMetni && secenek?.keylogYol) keylogMetni = await readFile(secenek.keylogYol, "utf8");
  } catch {
    return { ok: false, code: "capability_unsupported", reason: "keylog dosyası okunamadı" };
  }
  const keylog = keylogOku(keylogMetni);
  const parcalar = new Map<string, PcapPaket[]>();
  let paketSayisi = 0;
  try {
    for await (const p of pcapPaketleri(pcapYol)) {
      paketSayisi++;
      const k = akisAnahtari(p);
      const d = parcalar.get(k);
      if (d) d.push(p);
      else parcalar.set(k, [p]);
    }
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `pcap okunamadı: ${(e as Error).message}` };
  }
  const tshark = tsharkKontrol();
  const akislar: PcapAkis[] = [];
  const cozulmus = tshark && secenek?.keylogYol ? tsharkTlsCoz(pcapYol, secenek.keylogYol) : new Map<string, string>();
  for (const [anahtar, segs] of parcalar) {
    const sirali = [...segs].sort((a, b) => (a.seq ?? Number.MAX_SAFE_INTEGER) - (b.seq ?? Number.MAX_SAFE_INTEGER));
    const veri = Buffer.concat(sirali.map((s) => s.payload));
    const gercekTls = cozulmus.get([`${sirali[0]?.srcIp}:${sirali[0]?.srcPort}`, `${sirali[0]?.dstIp}:${sirali[0]?.dstPort}`].sort().join("|"));
    const ilk = sirali[0] as PcapPaket;
    const tls = tlsIziVar(veri);
    let sifreli = false;
    let cozuldu = false;
    let icerik: string | null = null;
    if (tls && gercekTls !== undefined) {
      cozuldu = true;
      icerik = gercekTls;
    } else if (tls) {
      const rastgele = istemciRastgeleBul(veri);
      const giz = rastgele ? keylog.get(rastgele) : undefined;
      const isaret = veri.indexOf(ISARET);
      if (giz && isaret >= 0) {
        const coz = xorCoz(veri.subarray(isaret + ISARET.length), giz);
        if (coz !== null) {
          cozuldu = true;
          icerik = coz;
        } else {
          sifreli = true;
        }
      } else {
        sifreli = true; // keylog yok / eşleşmedi / gerçek TLS → çözülmedi, uydurma yok
      }
    }
    akislar.push({
      anahtar,
      src: `${ilk.srcIp ?? "?"}:${ilk.srcPort ?? "?"}`,
      dst: `${ilk.dstIp ?? "?"}:${ilk.dstPort ?? "?"}`,
      paket: segs.length,
      bayt: veri.length,
      veri,
      tls,
      sifreli,
      cozuldu,
      icerik,
    });
  }
  akislar.sort((a, b) => (a.anahtar < b.anahtar ? -1 : 1));
  const cozulen = akislar.filter((a) => a.cozuldu).length;
  const sifreliler = akislar.filter((a) => a.sifreli).length;
  return {
    ok: true,
    tool: "reaplus_pcap_oku",
    summary:
      `${pcapYol}: ${paketSayisi} paket, ${akislar.length} akış` +
      (cozulen ? `, ${cozulen} çözüldü (keylog)` : "") +
      (sifreliler ? `, ${sifreliler} şifreli` : "") +
      (tshark ? " [tshark var: keylog ile gerçek TLS çözülür]" : " [sınırlı: tshark yok, gerçek TLS çözülmez]"),
    details: { akisSayisi: akislar.length, paketSayisi, akislar, sinirli: true, tshark },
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
  const out: PcapPaketOzet = {
    index, ts_sec: 0, ts_frac: 0, caplen: 0, origlen: 0, offset,
    family: null, src_ip: null, dst_ip: null, protocol: null,
    src_port: null, dst_port: null, seq: null, bytes_limited: false,
  };
  let off = linktype === 1 ? 14 : linktype === 101 ? 0 : -1;
  if (off < 0) return out;
  if (linktype === 1) {
    if (frame.length < 14) { out.family = "Ethernet"; return out; }
    let ethertype = frame.readUInt16BE(12);
    if (ethertype === 0x8100 && frame.length >= 18) { ethertype = frame.readUInt16BE(16); off = 18; }
    if (ethertype !== 0x0800) { out.family = "Ethernet"; return out; }
  }
  if (frame.length < off + 20) { out.family = "IPv4"; return out; }
  const protocol = frame[off + 9] as number;
  out.protocol = protocol;
  out.src_ip = ipStr(frame, off + 12);
  out.dst_ip = ipStr(frame, off + 16);
  const ihl = ((frame[off] as number) & 0x0f) * 4;
  if (ihl < 20 || off + ihl > frame.length) { out.family = "IPv4"; return out; }
  const t = off + ihl;
  if (protocol === 6 && t + 20 <= frame.length) {
    out.family = "TCP";
    out.src_port = frame.readUInt16BE(t);
    out.dst_port = frame.readUInt16BE(t + 2);
    out.seq = frame.readUInt32BE(t + 4);
  } else if (protocol === 17 && t + 8 <= frame.length) {
    out.family = "UDP";
    out.src_port = frame.readUInt16BE(t);
    out.dst_port = frame.readUInt16BE(t + 2);
  } else {
    out.family = "IPv4";
  }
  return out;
}

// Klasik pcap global başlığı + paket listesi. reaplus_pcap_oku değişmez; bu ayrı,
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
      magic: nano ? "a1b23c4d" : "a1b2c3d4", endian: le ? "little" : "big", nanoseconds: nano,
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
    return {
      ok: true as const, tool: "reaplus_pcap_packets",
      summary: `${pcapYol}: ${packets.length} paket${truncated.packets || truncated.scan ? " (kesik)" : ""}`,
      details: {
        header, packets, total_packets: packets.length, total_bytes: totalBytes, truncated,
        limits: { max_packets: maxPackets, max_captured_bytes_per_packet: maxCap, total_scan_cap: scanCap },
        page: {
          items: packets.slice(offset, offset + limit), offset, limit, total: packets.length,
          next_offset: offset + limit < packets.length ? offset + limit : null,
        },
        signal_coverage: {
          supported: false,
          reason: "depoda sigrok/session sinyal kaydı formatı yok; yalnızca klasik pcap okunur (uydurma format yok)",
        },
      },
    };
  } catch (e) {
    return engel(`pcap envanteri okunamadı: ${(e as Error).message}`);
  }
}

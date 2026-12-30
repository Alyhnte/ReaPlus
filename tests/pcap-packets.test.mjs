// pcap-packets.test.mjs: WP-33-B — klasik pcap başlık/paket envanteri ve üretici sınırları.
// Koş: node --test tests/pcap-packets.test.mjs
// Gerçek yakalama/ağ YOK; tüm pcap baytları test içinde üretilir.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_pcap_packets } from "../dist/rea-domains/behavior/PcapBridge.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-pcap-packets-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

const ip = (s) => Buffer.from(s.split(".").map(Number));
function tcpFrame(payload = Buffer.from("x")) {
  const eth = Buffer.alloc(14); eth.writeUInt16BE(0x0800, 12);
  const ipv4 = Buffer.alloc(20);
  ipv4[0] = 0x45; ipv4.writeUInt16BE(40 + payload.length, 2); ipv4[9] = 6;
  ip("10.0.0.1").copy(ipv4, 12); ip("10.0.0.2").copy(ipv4, 16);
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(1234, 0); tcp.writeUInt16BE(443, 2); tcp.writeUInt32BE(7, 4); tcp[12] = 0x50;
  return Buffer.concat([eth, ipv4, tcp, payload]);
}
function udpFrame(payload = Buffer.from("u")) {
  const eth = Buffer.alloc(14); eth.writeUInt16BE(0x0800, 12);
  const ipv4 = Buffer.alloc(20);
  ipv4[0] = 0x45; ipv4.writeUInt16BE(28 + payload.length, 2); ipv4[9] = 17;
  ip("10.0.0.3").copy(ipv4, 12); ip("10.0.0.4").copy(ipv4, 16);
  const udp = Buffer.alloc(8);
  udp.writeUInt16BE(5353, 0); udp.writeUInt16BE(53, 2);
  return Buffer.concat([eth, ipv4, udp, payload]);
}
function pcapYaz(frames, { le = true, nano = false, frac = 123456 } = {}) {
  const gh = Buffer.alloc(24);
  const magic = nano ? 0xa1b23c4d : 0xa1b2c3d4;
  if (le) { gh.writeUInt32LE(magic, 0); gh.writeUInt16LE(2, 4); gh.writeUInt16LE(4, 6); gh.writeUInt32LE(65535, 16); gh.writeUInt32LE(1, 20); }
  else { gh.writeUInt32BE(magic, 0); gh.writeUInt16BE(2, 4); gh.writeUInt16BE(4, 6); gh.writeUInt32BE(65535, 16); gh.writeUInt32BE(1, 20); }
  const parcalar = [gh];
  frames.forEach((f, i) => {
    const ph = Buffer.alloc(16);
    const sec = 1700000000 + i;
    if (le) { ph.writeUInt32LE(sec, 0); ph.writeUInt32LE(frac, 4); ph.writeUInt32LE(f.length, 8); ph.writeUInt32LE(f.length, 12); }
    else { ph.writeUInt32BE(sec, 0); ph.writeUInt32BE(frac, 4); ph.writeUInt32BE(f.length, 8); ph.writeUInt32BE(f.length, 12); }
    parcalar.push(ph, f);
  });
  return Buffer.concat(parcalar);
}
const yaz = (ad, buf) => { const p = join(DIR, ad); writeFileSync(p, buf); return p; };

describe("reaplus_pcap_packets (classic pcap)", () => {
  it("LE mikro: başlık, TCP alanları ve paket özeti", () => {
    const r = reaplus_pcap_packets(yaz("le.pcap", pcapYaz([tcpFrame()])));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_pcap_packets");
    assert.equal(r.details.header.endian, "little");
    assert.equal(r.details.header.nanoseconds, false);
    assert.equal(r.details.header.linktype, 1);
    assert.equal(r.details.packets.length, 1);
    const p = r.details.packets[0];
    assert.equal(p.ts_sec, 1700000000);
    assert.equal(p.caplen, 55);
    assert.equal(p.family, "TCP");
    assert.equal(p.src_port, 1234);
    assert.equal(p.dst_port, 443);
    assert.equal(p.seq, 7);
    assert.equal(p.src_ip, "10.0.0.1");
  });

  it("BE nano: endian ve frac alanı doğru", () => {
    const r = reaplus_pcap_packets(yaz("be.pcap", pcapYaz([tcpFrame()], { le: false, nano: true })));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.header.endian, "big");
    assert.equal(r.details.header.nanoseconds, true);
    assert.equal(r.details.packets[0].ts_frac, 123456);
    assert.equal(r.details.packets[0].family, "TCP");
  });

  it("UDP paketi ayrıştırılır", () => {
    const r = reaplus_pcap_packets(yaz("udp.pcap", pcapYaz([udpFrame()])));
    assert.equal(r.ok, true);
    assert.equal(r.details.packets[0].family, "UDP");
    assert.equal(r.details.packets[0].src_port, 5353);
  });

  it("sayfalama ve açık üretici sınırları", () => {
    const dosya = yaz("uc.pcap", pcapYaz([tcpFrame(), udpFrame(), tcpFrame()]));
    const p = reaplus_pcap_packets(dosya, { offset: 0, limit: 1 });
    assert.equal(p.details.page.items.length, 1);
    assert.equal(p.details.page.total, 3);
    assert.equal(p.details.page.next_offset, 1);
    const sinirli = reaplus_pcap_packets(dosya, { max_packets: 1 });
    assert.equal(sinirli.details.packets.length, 1);
    assert.equal(sinirli.details.truncated.packets, true);
    const bayt = reaplus_pcap_packets(dosya, { max_captured_bytes_per_packet: 20 });
    assert.equal(bayt.details.truncated.bytes, true);
    assert.equal(bayt.details.packets[0].bytes_limited, true);
    const tarama = reaplus_pcap_packets(dosya, { total_scan_cap: 40 });
    assert.equal(tarama.details.truncated.scan, true);
  });

  it("bozuk magic/kesik başlık ve sinyal kapsamı dürüst", () => {
    assert.equal(reaplus_pcap_packets(yaz("yanlis.pcap", Buffer.from("bu pcap degil"))).ok, false);
    assert.equal(reaplus_pcap_packets(yaz("kesik.pcap", pcapYaz([tcpFrame()]).subarray(0, 20))).ok, false);
    const r = reaplus_pcap_packets(yaz("sinyal.pcap", pcapYaz([tcpFrame()])));
    assert.equal(r.details.signal_coverage.supported, false);
    assert.match(r.details.signal_coverage.reason, /sigrok|format|depoda/i);
  });
});

describe("Rust ↔ TS pcap parity (REA_FORMATS_BIN)", () => {
  it("aynı fixture için başlık ve paket özetleri eşleşir", (t) => {
    const bin = process.env.REA_FORMATS_BIN;
    if (!bin) { t.diagnostic("REA_FORMATS_BIN yok: Rust parity çalıştırılmadı."); return; }
    assert.ok(existsSync(bin), `binary yok: ${bin}`);
    const dosya = yaz("parity.pcap", pcapYaz([tcpFrame(), udpFrame()]));
    const rust = JSON.parse(execFileSync(bin, { input: `PCAP ${dosya}\n`, encoding: "utf8", timeout: 15000 }));
    const ts = reaplus_pcap_packets(dosya);
    assert.deepEqual(rust.details.header, ts.details.header);
    assert.deepEqual(rust.details.packets, ts.details.packets);
  });
});

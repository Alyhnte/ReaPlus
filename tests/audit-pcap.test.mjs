// Denetim regresyonları (pcap): yön ayrımı, yeniden iletim ayıklama, pcapng.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mcpBaglan } from "./helpers/mcp.mjs";

function tcp(src, dst, sp, dp, seq, payload, flags = 0x18) {
  const data = Buffer.from(payload);
  const f = Buffer.alloc(14 + 40);
  f.writeUInt16BE(0x0800, 12);
  f[14] = 0x45; f.writeUInt16BE(40 + data.length, 16); f[23] = 6;
  Buffer.from(src.split(".").map(Number)).copy(f, 26);
  Buffer.from(dst.split(".").map(Number)).copy(f, 30);
  f.writeUInt16BE(sp, 34); f.writeUInt16BE(dp, 36); f.writeUInt32BE(seq >>> 0, 38);
  f[46] = 0x50; f[47] = flags;
  return Buffer.concat([f, data]);
}
const C = "10.0.0.1", S = "10.0.0.2";
// İstemci ISN'i 32 bit sınırında: birleştirme taşmayı doğru ele almalı.
const FRAMES = [
  tcp(C, S, 50000, 80, 0xfffffffd, "", 0x02),
  tcp(C, S, 50000, 80, 0xfffffffe, "GET /a HTTP/1.1\r\n"),
  tcp(S, C, 80, 50000, 1000, "HTTP/1.1 200 OK\r\n\r\n"),
  tcp(C, S, 50000, 80, 0xfffffffe, "GET /a HTTP/1.1\r\n"), // yeniden iletim
  tcp(C, S, 50000, 80, (0xfffffffe + 17) >>> 0, "Host: x\r\n\r\n"),
];
function pcapng(frames) {
  const block = (type, body) => {
    const pad = Buffer.alloc((4 - (body.length % 4)) % 4);
    const len = 12 + body.length + pad.length;
    const h = Buffer.alloc(8); h.writeUInt32LE(type, 0); h.writeUInt32LE(len, 4);
    const t = Buffer.alloc(4); t.writeUInt32LE(len, 0);
    return Buffer.concat([h, body, pad, t]);
  };
  const shb = Buffer.alloc(16); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt16LE(1, 4); shb.writeBigInt64LE(-1n, 8);
  const idb = Buffer.alloc(8); idb.writeUInt16LE(1, 0); idb.writeUInt32LE(65535, 4);
  return Buffer.concat([block(0x0a0d0d0a, shb), block(1, idb), ...frames.map((f, i) => {
    const h = Buffer.alloc(20); h.writeUInt32LE(1000000 * (i + 1), 8); h.writeUInt32LE(f.length, 12); h.writeUInt32LE(f.length, 16);
    return block(6, Buffer.concat([h, f]));
  })]);
}
function pcap(frames) {
  const g = Buffer.alloc(24); g.writeUInt32LE(0xa1b2c3d4, 0); g.writeUInt16LE(2, 4); g.writeUInt16LE(4, 6); g.writeUInt32LE(65535, 16); g.writeUInt32LE(1, 20);
  return Buffer.concat([g, ...frames.flatMap((f) => { const h = Buffer.alloc(16); h.writeUInt32LE(f.length, 8); h.writeUInt32LE(f.length, 12); return [h, f]; })]);
}

let dir, mcp;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-audit-pcap-"));
  writeFileSync(join(dir, "a.pcap"), pcap(FRAMES));
  writeFileSync(join(dir, "a.pcapng"), pcapng(FRAMES));
  mcp = await mcpBaglan();
});
after(async () => { await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });

for (const ad of ["a.pcap", "a.pcapng"]) {
  describe(ad, () => {
    it("pcap_oku: yönler ayrı, yeniden iletim bir kez, metin olarak", async () => {
      const r = await mcp.cagir("reaplus_pcap_oku", { path: join(dir, ad) });
      assert.equal(r.isError, false, r.metin);
      const [akis] = r.govde.details.akislar;
      assert.equal(akis.src, "10.0.0.1:50000");
      assert.equal(akis.yonler[0].veri, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n");
      assert.equal(akis.yonler[0].yeniden_iletim, 1);
      assert.equal(akis.yonler[1].veri, "HTTP/1.1 200 OK\r\n\r\n");
      assert.ok(!r.metin.includes('"Buffer"'));
    });
    it("pcap_packets", async () => {
      const r = await mcp.cagir("reaplus_pcap_packets", { path: join(dir, ad) });
      assert.equal(r.isError, false, r.metin);
      assert.equal(r.govde.details.total_packets, 5);
      assert.equal(r.govde.details.packets[1].dst_port, 80);
    });
    it("streams_ja3 yeniden iletimi ayıklar", async () => {
      const r = await mcp.cagir("reaplus_pcap_streams_ja3", { path: join(dir, ad) });
      assert.equal(r.isError, false, r.metin);
      const istek = r.govde.details.tcp_streams.find((s) => s.flow.startsWith(C));
      assert.equal(istek.bytes, 28);
      assert.equal(r.govde.details.retransmitted_segments, 1);
    });
  });
}

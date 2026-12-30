// Denetim regresyonları (tarayıcı): yerel HTTP sunucusu + headless, GPU kapalı Chromium.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync, crc32 } from "node:zlib";
import { mcpBaglan } from "./helpers/mcp.mjs";
import { chromiumKurulu, HEADLESS_ARGS } from "../dist/rea-domains/browser/session.js";

const kurulu = await chromiumKurulu();

function png(renk) {
  const chunk = (tur, veri) => {
    const b = Buffer.concat([Buffer.from(tur), veri]);
    const len = Buffer.alloc(4); len.writeUInt32BE(veri.length);
    const c = Buffer.alloc(4); c.writeUInt32BE(crc32(b) >>> 0);
    return Buffer.concat([len, b, c]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(2, 0); ihdr.writeUInt32BE(1, 4); ihdr[8] = 8; ihdr[9] = 6;
  const row = Buffer.from([0, ...renk, 255, 0, 0, 0, 255]);
  return Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(row)), chunk("IEND", Buffer.alloc(0))]);
}

let dir, mcp, server, base;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-audit-browser-"));
  server = createServer((_q, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end(`<title>audit</title><button id=b onclick="document.title='clicked'">x</button><p>${"a".repeat(3000)}</p>`);
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  base = `http://127.0.0.1:${server.address().port}/`;
  mcp = await mcpBaglan();
});
after(async () => { await mcp?.kapat(); server?.close(); rmSync(dir, { recursive: true, force: true }); });

describe("tarayıcı olmadan", () => {
  it("scenario dryRun çıktısı şemadan geçer", async () => {
    const r = await mcp.cagir("reaplus_browser_scenario", { text: JSON.stringify({ dryRun: true, steps: [{ action: "goto", target: base }] }) });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde.details.dryRun, true);
  });
  it("compare PNG modu şemadan geçer", async () => {
    const a = join(dir, "a.png"), b = join(dir, "b.png");
    writeFileSync(a, png([255, 0, 0])); writeFileSync(b, png([0, 255, 0]));
    const r = await mcp.cagir("reaplus_browser_compare", { a, b });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde.details.changed_pixels, 1);
  });
  it("HAR içe aktarma hassas sorgu parametrelerini maskeler", async () => {
    const har = join(dir, "s.har");
    writeFileSync(har, JSON.stringify({ log: { entries: [{ request: { method: "GET", url: "https://u:p@example.invalid/x?token=SIR1&page=2&api_key=SIR2#access_token=SIR3", headers: [] }, response: { status: 200, content: { mimeType: "text/plain" } } }] } }));
    const r = await mcp.cagir("reaplus_browser_har_import", { path: har });
    assert.equal(r.isError, false, r.metin);
    assert.ok(!/SIR\d|u:p@/.test(r.metin), r.metin);
    assert.match(r.metin, /page=2/);
  });
});

describe("headless Chromium", { skip: !kurulu && "Chromium kurulu değil" }, () => {
  it("nav: ekran görüntüsü ve içerik sınırı", async () => {
    const out = join(dir, "n.png");
    const r = await mcp.cagir("reaplus_browser_nav", { url: base, out, max_chars: 100 });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde.details.icerik.length, 100);
    assert.equal(r.govde.details.truncated, true);
    assert.ok(statSync(out).size > 0);
  });
  it("click ve scenario gerçek sayfada çalışır", async () => {
    const out = join(dir, "c.png");
    const r = await mcp.cagir("reaplus_browser_click", { url: base, selector: "#b", out });
    assert.equal(r.govde.details.title, "clicked", r.metin);
    assert.ok(existsSync(out));
    process.env.REA_ARTIFACTS = dir;
    try {
      const s = await mcp.cagir("reaplus_browser_scenario", { text: JSON.stringify([{ action: "goto", target: base }, { action: "click", target: "#b" }]) });
      assert.equal(s.isError, false, s.metin);
      assert.equal(s.govde.details.results.length, 2);
    } finally { delete process.env.REA_ARTIFACTS; }
  });
  it("REA_CDP_URL tanımlıysa o tarayıcıya bağlanır", async () => {
    const { chromium } = await import("playwright");
    const port = await new Promise((ok) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => ok(p)); }); });
    const uzak = await chromium.launch({ headless: true, args: [...HEADLESS_ARGS, `--remote-debugging-port=${port}`] });
    process.env.REA_CDP_URL = `http://127.0.0.1:${port}`;
    try {
      const r = await mcp.cagir("reaplus_browser_nav", { url: base });
      assert.equal(r.isError, false, r.metin);
      assert.equal(r.govde.details.title, "audit");
      assert.ok(uzak.isConnected(), "uzak tarayıcı kapatılmamalı");
      // Erişilemeyen uç: sessizce yerel Chromium'a düşülmez.
      process.env.REA_CDP_URL = "http://127.0.0.1:1";
      assert.equal((await mcp.cagir("reaplus_browser_nav", { url: base })).isError, true);
    } finally { delete process.env.REA_CDP_URL; await uzak.close(); }
  });
});

const mitm = (await import("node:child_process")).spawnSync("mitmdump", ["--version"], { timeout: 20_000 }).status === 0;
describe("net_capture", { skip: !mitm && "mitmdump yok" }, () => {
  it("out yolu ve süre parametresi açıktır", async () => {
    const out = join(dir, "cap.har");
    const r = await mcp.cagir("reaplus_net_capture", { url: base, out, sure_sn: 5 });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde["kayıt"].har, out);
    assert.ok(statSync(out).size > 0);
  });
});

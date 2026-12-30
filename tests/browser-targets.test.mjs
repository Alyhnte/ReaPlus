// browser-targets.test.mjs: WP-32-B — CDP /json/list hedef listesi (loopback stub).
// Koş: node --test tests/browser-targets.test.mjs
// Canlı tarayıcı YOK; yalnız test içinde yerel HTTP sunucusu.
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { reaplus_browser_targets } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";

const HEDEFLER = [
  { id: "t1", type: "page", title: "A sayfası", url: "https://ornek.test/a", webSocketDebuggerUrl: "ws://127.0.0.1/devtools/page/t1" },
  { id: "t2", type: "service_worker", title: "SW", url: "https://ornek.test/sw.js" },
];

describe("reaplus_browser_targets (stub CDP)", () => {
  let sunucu, taban, onceki;
  before(async () => {
    onceki = process.env.REA_CDP_URL;
    sunucu = createServer((req, res) => {
      if (req.url === "/json/list") {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(HEDEFLER));
      } else {
        res.statusCode = 404;
        res.end("not found");
      }
    });
    await new Promise((r) => sunucu.listen(0, "127.0.0.1", r));
    taban = `http://127.0.0.1:${sunucu.address().port}`;
  });
  after(async () => {
    if (onceki === undefined) delete process.env.REA_CDP_URL;
    else process.env.REA_CDP_URL = onceki;
    await new Promise((r) => sunucu.close(r));
  });

  it("gerçek /json/list yanıtından hedefleri listeler", async () => {
    process.env.REA_CDP_URL = taban;
    const r = await reaplus_browser_targets();
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_browser_targets");
    assert.equal(r.details.count, 2);
    assert.deepEqual(r.details.targets.map((x) => x.id), ["t1", "t2"]);
    assert.equal(r.details.targets[0].type, "page");
  });

  it("ws:// CDP URL http discovery origin'ine çevrilir", async () => {
    process.env.REA_CDP_URL = `${taban.replace("http://", "ws://")}/devtools/browser/xyz`;
    const r = await reaplus_browser_targets();
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.count, 2);
  });

  it("REA_CDP_URL yoksa capability_unsupported", async () => {
    delete process.env.REA_CDP_URL;
    const r = await reaplus_browser_targets();
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
    assert.match(r.reason, /REA_CDP_URL/);
  });

  it("bozuk JSON yanıtı sahte hedef üretmez", async () => {
    const kotu = createServer((_req, res) => { res.setHeader("content-type", "application/json"); res.end("not-json"); });
    await new Promise((r) => kotu.listen(0, "127.0.0.1", r));
    try {
      process.env.REA_CDP_URL = `http://127.0.0.1:${kotu.address().port}`;
      const r = await reaplus_browser_targets();
      assert.equal(r.ok, false);
      assert.equal(r.code, "capability_unsupported");
      assert.match(r.reason, /json|parse|hedef/i);
    } finally {
      await new Promise((r) => kotu.close(r));
    }
  });
});

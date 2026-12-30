// Denetim-2 regresyonu: hopper_tara bağlamı, ida (sahte idat), JEB MCP el sıkışması.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_hopper_tara } from "../dist/rea-domains/hopper/HopperProvider.js";
import { reaplus_ida_flirt, reaplus_ida_hexrays_caps, reaplus_ida_idb } from "../dist/rea-domains/ida/IdaProvider.js";
import { reaplus_jeb_sorgu } from "../dist/rea-domains/jeb/JebProvider.js";

const d = mkdtempSync(join(tmpdir(), "rea-prov-"));
after(() => rmSync(d, { recursive: true, force: true }));
const yaz = (ad, v) => { const p = join(d, ad); writeFileSync(p, v); return p; };

describe("providers", () => {
  it("hopper_tara uzun satırda eşleşmeyi gösterir", () => {
    const r = reaplus_hopper_tara(yaz("h.bin", "x".repeat(5000) + "ARANAN" + "y".repeat(5000)), "aranan");
    assert.equal(r.eslesmeler[0].offset, 5000);
    assert.equal(r.eslesmeler[0].eslesen, "ARANAN");
    assert.ok(r.eslesmeler[0].metin.includes("ARANAN"));
  });
  it("flirt: sürümler tekil ve NUL'da kesik", () => {
    const r = reaplus_ida_flirt(yaz("g.bin", "GCC: (GNU) 13\0x\0GCC: (GNU) 13\0"));
    assert.deepEqual(r.surumler, ["GCC: (GNU) 13"]);
  });
  it("sahte idat: idb üretimi ve Hex-Rays yoklaması", () => {
    const idat = yaz("idat.mjs", `import {writeFileSync,readFileSync} from "node:fs"; const a=process.argv.slice(2);
const s=a.find((x)=>x.startsWith("-S"));
if(s){const m=readFileSync(s.slice(2),"utf8").match(/open\\((".*?"), 'w'\\)/);writeFileSync(JSON.parse(m[1]),JSON.stringify({decompiler:true,surum:"9.0"}));}
else writeFileSync(a.find((x)=>x.startsWith("-o")).slice(2),"IDA2");`);
    const onceki = process.env.REA_IDA_PATH;
    process.env.REA_IDA_PATH = idat;
    try {
      assert.equal(reaplus_ida_idb(yaz("t.bin", "MZ"), join(d, "t.i64")).ok, true);
      assert.equal(reaplus_ida_hexrays_caps(false).decompiler, null);
      const r = reaplus_ida_hexrays_caps(true);
      assert.deepEqual([r.decompiler, r.surum], [true, "9.0"]);
    } finally {
      if (onceki === undefined) delete process.env.REA_IDA_PATH; else process.env.REA_IDA_PATH = onceki;
    }
  });
  it("jeb_sorgu MCP el sıkışması yapar (SSE yanıt)", async () => {
    const gelen = [];
    const srv = createServer((req, res) => {
      let ham = "";
      req.on("data", (p) => { ham += p; });
      req.on("end", () => {
        const m = JSON.parse(ham);
        gelen.push([m.method, req.headers["mcp-session-id"] ?? null]);
        if (m.id === undefined) { res.writeHead(202); res.end(); return; }
        const sonuc = m.method === "initialize" ? { capabilities: {} } : { tools: ["x"] };
        res.writeHead(200, { "content-type": "text/event-stream", "mcp-session-id": "s1" });
        res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: m.id, result: sonuc })}\n\n`);
      });
    });
    await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
    try {
      const r = await reaplus_jeb_sorgu(`http://127.0.0.1:${srv.address().port}/mcp`, "tools/list");
      assert.equal(r.protokol, "mcp", r.neden);
      assert.deepEqual(JSON.parse(r.govde), { tools: ["x"] });
      assert.deepEqual(gelen, [["initialize", null], ["notifications/initialized", "s1"], ["tools/list", "s1"]]);
    } finally { srv.close(); }
  });
});

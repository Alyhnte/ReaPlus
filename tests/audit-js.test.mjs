// Denetim regresyonları (JS / Electron): MCP üzerinden, outputSchema dahil.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mcpBaglan } from "./helpers/mcp.mjs";

let dir, mcp;
before(async () => { dir = mkdtempSync(join(tmpdir(), "rea-audit-js-")); mcp = await mcpBaglan(); });
after(async () => { await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });
const cagir = async (ad, args) => { const r = await mcp.cagir(ad, args); assert.equal(r.isError, false, r.metin); return r.govde; };

describe("JS", () => {
  it("sourcemap satır/sütun çözer", async () => {
    // "AAAA;AACA,IAAIA": 2. satır sütun 4 -> a.ts 2:4 (x)
    const map = JSON.stringify({ version: 3, sources: ["a.ts"], names: ["x"], mappings: "AAAA;AACA,IAAIA", sourcesContent: ["one\nlet x = 1;"] });
    const g = await cagir("reaplus_js_sourcemap", { text: map, line: 2, column: 6 });
    assert.deepEqual(g.details.lookup.original, { source: "a.ts", line: 2, column: 4, name: "x" });
    assert.equal(g.details.lookup.source_line, "let x = 1;");
    assert.equal((await cagir("reaplus_js_sourcemap", { text: map, line: 9 })).details.lookup.original, null);
  });
  it("bundle gerçek modül envanteri verir", async () => {
    const g = await cagir("reaplus_js_bundle", { text: 'var __webpack_modules__={"./src/a.js":function(e,t,n){n("./src/b.js")},"./src/b.js":(e)=>{e.exports=require("fs")}};__webpack_require__("./src/a.js");' });
    assert.equal(g.details.format, "webpack");
    assert.deepEqual(g.details.modules.map((m) => m.id), ["./src/a.js", "./src/b.js"]);
    assert.ok(g.details.imports.includes("fs"));
    const metro = await cagir("reaplus_js_bundle", { text: '__d(function(g,r,i,a,m,e,d){r(d[0])},0,[1],"index.js");__d(function(g,r){},1,[]);' });
    assert.deepEqual(metro.details.modules.map((m) => [m.id, m.deps]), [["index.js", ["1"]], ["1", []]]);
  });
  it("ESM adlı dışa aktarımlar", async () => {
    const f = join(dir, "e.mjs");
    writeFileSync(f, 'export const q=2, r = { a: 1, b: 2 };\nexport let { s, t: u } = obj;\nexport async function go() {}\nexport class K {}\nconst z = 1; export { z as zed };\nexport * from "./other.js";\nexport default q;\nconst s2 = "export const fake = 1";\n');
    const g = await cagir("reaplus_js_export_shape", { path: f });
    assert.deepEqual(g.details.esmExportlar, ["K", "default", "go", "q", "r", "s", "u", "zed"]);
    assert.deepEqual(g.details.yenidenExportlar, [{ kaynak: "./other.js", ad: "*" }]);
  });
  it("axios ve WebSocket uçları", async () => {
    const g = await cagir("reaplus_js_runtime_observe", { text: 'axios.get("https://api.example.invalid/a"); axios({ method: "post", url: "/b" }); new WebSocket("wss://ws.example.invalid"); axios.post(dyn, 1);' });
    assert.deepEqual(g.details.retained.endpoints, ["https://api.example.invalid/a", "/b", "wss://ws.example.invalid"]);
    assert.equal(g.details.retained.counts_by_kind.websocket, 1);
    assert.ok(g.details.unknown.some((u) => u.ifade === "dyn"));
  });
  it("deobfuscate URL sonundaki tırnak/parantezi almaz", async () => {
    const f = join(dir, "u.js");
    writeFileSync(f, "fetch('https://a.example.invalid/x');\n// (bkz. https://en.example.invalid/A_(b)).\n");
    const g = await cagir("reaplus_js_deobfuscate", { path: f });
    assert.deepEqual(g.details.recovered_urls, ["https://a.example.invalid/x", "https://en.example.invalid/A_(b)"], JSON.stringify(g.details));
  });
});

describe("Electron", () => {
  it("handleOnce, webContents.send, sendToHost, sendTo", async () => {
    const g = await cagir("reaplus_electron_ipc", { text: 'ipcMain.handleOnce("a", f); win.webContents.send("b", 1); ipcRenderer.sendToHost("c"); ipcRenderer.sendTo(1, "d"); event.reply("e");' });
    assert.deepEqual(g.details.channels.map((c) => [c.kind, c.channel]), [["main", "a"], ["main", "b"], ["renderer", "c"], ["renderer", "d"], ["main", "e"]]);
  });
  it("tehlikeli webPreferences uyarısı", async () => {
    const g = await cagir("reaplus_electron_window", { text: JSON.stringify({ webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false } }) });
    assert.deepEqual(g.uyarilar.map((u) => u.anahtar), ["webPreferences.nodeIntegration", "webPreferences.contextIsolation", "webPreferences.sandbox"]);
    assert.deepEqual((await cagir("reaplus_electron_window", { text: '{"width":1}' })).uyarilar, []);
  });
});

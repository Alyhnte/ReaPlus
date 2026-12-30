// js-exports-conditions.test.mjs: JS-R1/R2/R3/R5/R6 — deterministik sahte
// package.json + kaynak dosyalarla gerçek çözümleyici davranışı (ağ/yok).
// Koş: node --test tests/js-exports-conditions.test.mjs tests/depth.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_js_require, reaplus_js_export_shape } from "../dist/rea-domains/javascript/JsDepth.js";

function sahne(ad) {
  const dir = mkdtempSync(join(tmpdir(), `js-cond-${ad}-`));
  const pkg = (ad2, json) => {
    const p = join(dir, "node_modules", ad2);
    mkdirSync(p, { recursive: true });
    writeFileSync(join(p, "package.json"), JSON.stringify(json));
    return p;
  };
  return { dir, pkg };
}
const coz = (dir, dosya) => reaplus_js_require(dir).details.cozumleme[dosya];

describe("JS-R1: exports koşulu istek tipine göre seçilir", () => {
  it("require('cond') cjs.cjs'yi, import 'cond' esm.mjs'yi seçer", () => {
    const { dir, pkg } = sahne("cond");
    try {
      const p = pkg("cond", { exports: { ".": { import: "./esm.mjs", require: "./cjs.cjs", default: "./def.cjs" } } });
      for (const ad of ["esm.mjs", "cjs.cjs", "def.cjs"]) writeFileSync(join(p, ad), "module.exports = 1;\n");
      writeFileSync(join(dir, "app.js"), 'require("cond");\n');
      writeFileSync(join(dir, "appm.mjs"), 'import "cond";\n');
      const c = coz(dir, "app.js");
      assert.deepEqual(c.cond, { tur: "bare", cozum: "node_modules/cond/cjs.cjs" });
      assert.deepEqual(coz(dir, "appm.mjs").cond, { tur: "bare", cozum: "node_modules/cond/esm.mjs" });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("JS-R2: alt yol exports eşlemesi", () => {
  it("bildirilen ./exact çözülür, blocked/* kapalı kalır", () => {
    const { dir, pkg } = sahne("sub");
    try {
      const p = pkg("sub", { exports: { "exact-not-used": 0, "./exact": "./lib/a.js", "blocked/*": null } });
      mkdirSync(join(p, "lib"));
      writeFileSync(join(p, "lib", "a.js"), "module.exports = 1;\n");
      writeFileSync(join(dir, "app.js"), 'require("sub/exact");\nrequire("sub/blocked/x");\nrequire("sub/other");\n');
      const c = coz(dir, "app.js");
      assert.deepEqual(c["sub/exact"], { tur: "bare", cozum: "node_modules/sub/lib/a.js" });
      assert.deepEqual(c["sub/blocked/x"], { tur: "bare" });
      assert.deepEqual(c["sub/other"], { tur: "bare" });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("JS-R3: main dizin biçimi", () => {
  it('main "./lib/" lib/index.js çözülür, kardeş lib.js değil', () => {
    const { dir, pkg } = sahne("dir");
    try {
      const p = pkg("dir", { main: "./lib/" });
      mkdirSync(join(p, "lib"));
      writeFileSync(join(p, "lib", "index.js"), "module.exports = 1;\n");
      writeFileSync(join(p, "lib.js"), "module.exports = 2;\n");
      writeFileSync(join(dir, "app.js"), 'require("dir");\n');
      const c = coz(dir, "app.js").dir;
      assert.deepEqual(c, { tur: "bare", cozum: "node_modules/dir/lib/index.js" });
      assert.notEqual(c.cozum, "node_modules/dir/lib.js");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("JS-R5: göreli ESM ters eğik çizgi", () => {
  it('".\\\\win.js" relative sayılır ve çözülür', () => {
    const dir = mkdtempSync(join(tmpdir(), "js-cond-win-"));
    try {
      writeFileSync(join(dir, "app.js"), 'import ".\\\\win.js";\n');
      writeFileSync(join(dir, "win.js"), "export const x = 1;\n");
      const c = coz(dir, "app.js");
      // Kaynak dosyadaki ".\\win.js" ham spec anahtarıdır (iki ters eğik çizgi).
      assert.deepEqual(c[".\\\\win.js"], { tur: "relative", cozum: "win.js" });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("JS-R6: defineProperty export alıcıları", () => {
  it("module.exports alıcısı da CJS adı üretir; exports kontrolü korunur", () => {
    const dir = mkdtempSync(join(tmpdir(), "js-cond-dprop-"));
    try {
      const p = join(dir, "dprop.js");
      writeFileSync(p, 'Object.defineProperty(module.exports, "sanal", { value: 1 });\n');
      const r = reaplus_js_export_shape(p);
      assert.equal(r.ok, true);
      assert.deepEqual(r.details.cjsExportlar, ["sanal"]);
      const q = join(dir, "eski.js");
      writeFileSync(q, 'Object.defineProperty(exports, "eski", { value: 1 });\n');
      assert.deepEqual(reaplus_js_export_shape(q).details.cjsExportlar, ["eski"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});

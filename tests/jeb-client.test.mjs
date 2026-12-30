// jeb-client.test.mjs: WP-33-C — JEB bridge/script çıktısından birim envanteri.
// Koş: node --test tests/jeb-client.test.mjs
// Canlı JEB/HTTP YOK; geçici "script output" dosyaları kullanılır.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { JEB_TOOLS, parseJebUnits, reaplus_jeb_units } from "../dist/rea-domains/jeb/JebProvider.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-jeb-units-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });
const yaz = (ad, metin) => { const p = join(DIR, ad); writeFileSync(p, metin, "utf8"); return p; };

describe("parseJebUnits (JEB çıktı metni)", () => {
  it("JSON units dizisini ad/tür olarak okur", () => {
    const json = JSON.stringify({ units: [
      { name: "com.ornek.MainActivity", type: "CLASS" },
      { name: "com.ornek.Util", type: "CLASS" },
    ] });
    const r = parseJebUnits(json);
    assert.equal(r.units.length, 2);
    assert.equal(r.units[0].name, "com.ornek.MainActivity");
    assert.equal(r.units[0].type, "CLASS");
  });

  it("metin satırlarını okur, çözülemeyenler unknown", () => {
    const metin = [
      "unit: com.ornek.A (CLASS)",
      "unit: com.ornek.b (METHOD)",
      "unit: <dynamic>",
      "garbage line",
    ].join("\n");
    const r = parseJebUnits(metin);
    assert.deepEqual(r.units.map((u) => u.name), ["com.ornek.A", "com.ornek.b"]);
    assert.equal(r.units[1].type, "METHOD");
    assert.ok(r.unknown.length >= 1);
    assert.ok(r.unknown.some((u) => /dynamic/.test(u.ifade)));
  });

  it("limit/truncated ve geçersiz offset", () => {
    const json = JSON.stringify({ units: Array.from({ length: 20 }, (_, i) => ({ name: `u${i}`, type: "CLASS" })) });
    const r = parseJebUnits(json, { offset: 0, limit: 5 });
    assert.equal(r.units.length, 5);
    assert.equal(r.truncated, true);
    assert.equal(r.page.total, 20);
    assert.throws(() => parseJebUnits(json, { offset: -1 }), /offset/);
  });
});

describe("reaplus_jeb_units (script output dosyası)", () => {
  it("dosyadaki birimleri okur", () => {
    const p = yaz("out.txt", 'unit: com.ornek.A (CLASS)\nunit: com.ornek.B (CLASS)\n');
    const r = reaplus_jeb_units(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_jeb_units");
    assert.deepEqual(r.details.units.map((u) => u.name), ["com.ornek.A", "com.ornek.B"]);
  });

  it("dosya yoksa/boşsa JEB kapısı gibi capability_unsupported", () => {
    const yok = reaplus_jeb_units(join(DIR, "yok.txt"));
    assert.equal(yok.ok, false);
    assert.equal(yok.code, "capability_unsupported");
    const bos = reaplus_jeb_units(yaz("bos.txt", ""));
    assert.equal(bos.ok, false);
    assert.equal(bos.code, "capability_unsupported");
    assert.ok(JEB_TOOLS.includes("reaplus_jeb_sorgu"));
  });
});

// js-sourcemap.test.mjs: JS-SM1/SM2 — indexli source-map bölüm yolları ve
// bilinmeyen mappings durumu (deterministik JSON fixture'ları, ağ yok).
// Koş: node --test tests/js-sourcemap.test.mjs tests/js-cross-bundle.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_js_sourcemap } from "../dist/rea-domains/javascript/JsAnalyzer.js";

const J = (o) => JSON.stringify(o);

describe("JS-SM1: indexli source-map", () => {
  const INDEX = {
    version: 3,
    sections: [{ offset: { line: 0, column: 0 }, map: { version: 3, sources: ["a.js"], mappings: "AAAA" } }],
  };

  it("kind=indexed, section haritası ve kaynakları korunur", () => {
    const r = reaplus_js_sourcemap(J(INDEX));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.details.kind, "indexed");
    assert.equal(r.details.sections.length, 1);
    assert.deepEqual(r.details.sources, ["a.js"]);
    assert.deepEqual(r.details.sections[0].sources, ["a.js"]);
    assert.equal(r.details.sections[0].offset.line, 0);
    assert.equal(r.details.sections[0].offset.column, 0);
    assert.equal(r.details.sections[0].mappingsDurum, "present");
    assert.equal(r.details.sections[0].mappingsChars, 4);
    assert.ok(r.summary.includes("1 kaynak"), r.summary);
  });

  it("harici section yolu (url) kaybolmaz; harita bilinmiyor olarak işaretlenir", () => {
    const r = reaplus_js_sourcemap(J({ version: 3, sections: [{ offset: { line: 2, column: 1 }, url: "maps/b.map" }] }));
    assert.equal(r.ok, true);
    assert.equal(r.details.kind, "indexed");
    assert.equal(r.details.sections.length, 1);
    assert.equal(r.details.sections[0].path, "maps/b.map");
    assert.deepEqual(r.details.sections[0].sources, []);
    assert.equal(r.details.sections[0].mappingsDurum, "unknown");
    assert.equal(r.details.mappingsDurum, "unknown");
    assert.match(r.summary, /bilinmiyor|unknown/i);
  });
});

describe("JS-SM2: mappings ve sürüm dürüstlüğü", () => {
  it("temel map'te mappings sayılır", () => {
    const r = reaplus_js_sourcemap(J({ version: 3, sources: ["a.js"], mappings: "AAAA" }));
    assert.equal(r.ok, true);
    assert.equal(r.details.kind, "basic");
    assert.deepEqual(r.details.sources, ["a.js"]);
    assert.equal(r.details.mappingsDurum, "present");
    assert.equal(r.details.mappingsChars, 4);
  });

  it("mappings yoksa ok:true ama bilinmiyor işareti", () => {
    const r = reaplus_js_sourcemap(J({ version: 3, sources: ["a.js"] }));
    assert.equal(r.ok, true);
    assert.equal(r.details.mappingsDurum, "unknown");
    assert.equal(r.details.mappingsChars, 0);
    assert.match(r.summary, /bilinmiyor|unknown/i);
  });

  it("desteklenmeyen sürüm ok:false döner", () => {
    const r = reaplus_js_sourcemap(J({ version: 9, sources: ["a.js"], mappings: "AAAA" }));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
    assert.match(r.reason, /sürüm|version/i);
  });

  it("sürüm alanı yoksa uydurma v3 denmez", () => {
    const r = reaplus_js_sourcemap(J({ sources: ["a.js"], mappings: "AAAA" }));
    assert.equal(r.ok, true);
    assert.equal(r.details.version, null);
    assert.ok(r.summary.includes("1 kaynak"));
  });

  it("bozuk JSON kapıdan döner", () => {
    const r = reaplus_js_sourcemap("bozuk-json");
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

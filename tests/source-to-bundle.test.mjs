// source-to-bundle.test.mjs: WP-32-C — JS runtime observation + source↔bundle
// modül karşılaştırması. Kod ÇALIŞTIRILMAZ; yalnız verilen metin okunur.
// Koş: node --test tests/source-to-bundle.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_js_runtime_observe, reaplus_js_source_bundle } from "../dist/rea-domains/javascript/JsAnalyzer.js";

const BUNDLE = [
  'document.modelContext.registerTool("reaplus_demo", {});',
  'fetch("https://api.test/v1");',
  'const x = new XMLHttpRequest(); x.open("GET", "/api/list", true);',
  "fetch(dynamicUrl);",
  "// fetch('https://yorum.test/gizli');",
].join("\n");
const MAP = JSON.stringify({ version: 3, sources: ["src/a.js", "./src/b.js", "src/missing.js"], mappings: "AAAA" });
const BUNDLE_MODULES = 'import "./src/a.js";\nrequire("./src/c.js");\n';

describe("reaplus_js_runtime_observe (offline, additive)", () => {
  it("registerTool ve fetch/XHR uçlarını sayar, değerleri raporlamaz", () => {
    const r = reaplus_js_runtime_observe(BUNDLE);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_js_runtime_observe");
    assert.deepEqual(r.details.retained.tool_registrations, ["reaplus_demo"]);
    assert.ok(r.details.retained.endpoints.includes("https://api.test/v1"));
    assert.ok(r.details.retained.endpoints.includes("/api/list"));
    assert.deepEqual(r.details.retained.counts_by_kind, { tool: 1, fetch: 1, xhr: 1 });
    assert.ok(r.details.unknown.some((u) => /dynamicUrl/.test(u.ifade ?? "")));
    const json = JSON.stringify(r);
    assert.doesNotMatch(json, /yorum\.test/);
    assert.doesNotMatch(json, /dynamicUrl\s*=/);
  });

  it("sayfalama ve boş/malformed girdi kapısı", () => {
    const page = reaplus_js_runtime_observe(BUNDLE, { offset: 0, limit: 1 });
    assert.equal(page.ok, true);
    assert.equal(page.details.page.items.length, 1);
    assert.equal(page.details.page.total, 3);
    assert.equal(page.details.page.next_offset, 1);
    assert.equal(reaplus_js_runtime_observe("").ok, false);
    assert.equal(reaplus_js_runtime_observe("x".repeat(5 * 1024 * 1024)).ok, false);
  });
});

describe("reaplus_js_source_bundle (kaynak↔paket modülleri)", () => {
  it("eklenen/kaldırılan/paylaşılan modülleri normalize eder", () => {
    const r = reaplus_js_source_bundle(MAP, BUNDLE_MODULES);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_js_source_bundle");
    assert.deepEqual(r.details.shared, ["src/a.js"]);
    assert.deepEqual(r.details.removed, ["src/b.js", "src/missing.js"]);
    assert.deepEqual(r.details.added, ["src/c.js"]);
    assert.equal(r.details.counts.sources, 3);
    assert.equal(r.details.counts.modules, 2);
  });

  it("bozuk map ve limit ihlali dürüst kapı", () => {
    assert.equal(reaplus_js_source_bundle("bozuk-json", BUNDLE_MODULES).ok, false);
    const r = reaplus_js_source_bundle(MAP, BUNDLE_MODULES, { limit: 1 });
    assert.equal(r.ok, true);
    assert.equal(r.details.limits.limit, 1);
    assert.equal(r.details.truncated.removed, true);
  });
});

// browser-compare.test.mjs: WP-32-B — iki HAR'ı çevrimdışı karşılaştırır.
// Koş: node --test tests/browser-compare.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_browser_compare } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-har-compare-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

const girdi = (method, url, status, mime, headerAdlari = []) => ({
  request: {
    method, url,
    headers: headerAdlari.map((ad) => ({ name: ad, value: `sira-${ad}` })),
  },
  response: {
    status,
    content: { mimeType: mime },
    headers: [{ name: "content-type", value: mime }],
  },
});
const har = (ad, entries) => {
  const p = join(DIR, ad);
  writeFileSync(p, JSON.stringify({ log: { version: "1.2", entries } }));
  return p;
};

describe("reaplus_browser_compare (offline HAR)", () => {
  it("eklenen/kaldırılan/değişen girdileri method+URL ile bulur", () => {
    const a = har("a.har", [
      girdi("GET", "https://x.test/ayni", 200, "text/html"),
      girdi("GET", "https://x.test/kaldirilan", 200, "text/html"),
      girdi("POST", "https://x.test/degisen", 200, "application/json", ["Authorization"]),
    ]);
    const b = har("b.har", [
      girdi("GET", "https://x.test/ayni", 200, "text/html"),
      girdi("POST", "https://x.test/degisen", 500, "application/json", ["X-Api-Key"]),
      girdi("GET", "https://x.test/eklenen", 201, "application/json"),
    ]);
    const r = reaplus_browser_compare(a, b);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.details.added, ["GET https://x.test/eklenen"]);
    assert.deepEqual(r.details.removed, ["GET https://x.test/kaldirilan"]);
    assert.deepEqual(r.details.changed.map((c) => c.key), ["POST https://x.test/degisen"]);
    const degisen = r.details.changed[0];
    assert.deepEqual(degisen.fields, ["status", "added_header_names", "removed_header_names"]);
    assert.deepEqual(degisen.added_header_names, ["X-Api-Key"]);
    assert.deepEqual(degisen.removed_header_names, ["Authorization"]);
  });

  it("başlık DEĞERLERİ asla döndürülmez", () => {
    const a = har("sira-a.har", [girdi("GET", "https://x.test/s", 200, "text/html", ["Cookie"])]);
    const b = har("sira-b.har", [girdi("GET", "https://x.test/s", 200, "text/html", ["Authorization"])]);
    const json = JSON.stringify(reaplus_browser_compare(a, b));
    assert.match(json, /Cookie/);
    assert.match(json, /Authorization/);
    assert.doesNotMatch(json, /sira-Cookie/);
    assert.doesNotMatch(json, /sira-Authorization/);
  });

  it("limit ile çıktı sınırlanır, truncated bildirilir", () => {
    const a = har("cok-a.har", []);
    const b = har("cok-b.har", Array.from({ length: 5 }, (_, i) => girdi("GET", `https://x.test/${i}`, 200, "text/html")));
    const r = reaplus_browser_compare(a, b, { limit: 2 });
    assert.equal(r.details.added.length, 2);
    assert.equal(r.details.truncated.added, true);
    assert.equal(r.details.limits.limit, 2);
  });

  it("dosya yoksa/bozuksa capability_unsupported", () => {
    const yok = reaplus_browser_compare(join(DIR, "yok.har"), har("gecerli.har", []));
    assert.equal(yok.ok, false);
    assert.equal(yok.code, "capability_unsupported");
    const bozuk = join(DIR, "bozuk.har");
    writeFileSync(bozuk, "not-json");
    assert.equal(reaplus_browser_compare(bozuk, har("gecerli2.har", [])).ok, false);
  });
});

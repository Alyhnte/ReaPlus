// har-offline.test.mjs: BR-1 — HAR, tarayıcı provider'ı olmadan da okunur.
// Koş: node --test tests/har-offline.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { reaplus_browser_har_import } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const MODUL = pathToFileURL(join(ROOT, "dist", "rea-domains", "firmware-browser", "BrowserBridge.js")).href;

function harDosyasi() {
  const dir = mkdtempSync(join(tmpdir(), "har-offline-"));
  const yol = join(dir, "offline.har");
  writeFileSync(yol, JSON.stringify({
    log: {
      version: "1.2",
      entries: [
        { request: { method: "GET", url: "https://ornek.test/a" }, response: { status: 200 } },
        { request: { method: "GET", url: "https://ornek.test/b" }, response: { status: 404 } },
      ],
    },
  }));
  return yol;
}

describe("BR-1: HAR offline okuma", () => {
  it("yerel HAR okunur, istek/yanıt sayıları doğru", () => {
    const r = reaplus_browser_har_import(harDosyasi());
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_browser_har_import");
    assert.equal(r.details.responses, 2);
    assert.equal(r.details.requests, 2);
  });

  it("PATH ve CDP olmadan child process'te de okunur", () => {
    // provider kapısı eskiden burada düşüyordu; npx playwright --version PATH'siz başarısız olur.
    const kod = `import { reaplus_browser_har_import } from ${JSON.stringify(MODUL)}; ` +
      `console.log(JSON.stringify(reaplus_browser_har_import(${JSON.stringify(harDosyasi())})));`;
    const env = { ...process.env, PATH: "", Path: "", REA_CDP_URL: "" };
    delete env.REA_CDP_URL;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", kod], {
      env, encoding: "utf8", timeout: 20_000,
    });
    assert.equal(child.status, 0, String(child.stderr ?? child.error ?? ""));
    const r = JSON.parse(String(child.stdout).trim().split(/\r?\n/).pop());
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.responses, 2);
  });

  it("dosya yoksa capability_unsupported", () => {
    const r = reaplus_browser_har_import(join(tmpdir(), "rea-har-yok-12345.har"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

// WP-32-B: retained özet + WP-29-A detail/paging sözleşmesi (additive).
function harDetayli() {
  const dir = mkdtempSync(join(tmpdir(), "har-retained-"));
  const yol = join(dir, "retained.har");
  const e = (url, mime, headers) => ({
    request: { method: "GET", url, headers: headers.map((name) => ({ name, value: "gizli-deger" })) },
    response: { status: 200, content: { mimeType: mime } },
  });
  writeFileSync(yol, JSON.stringify({ log: { entries: [
    e("https://x.test/a", "text/html", ["Authorization", "Cookie"]),
    e("https://x.test/b", "application/json", ["X-Api-Key"]),
  ] } }));
  return yol;
}

describe("WP-32-B: HAR retained özeti ve detail paging", () => {
  it("mime/tür sayımları ve kimlik bilgisi BAŞLIK ADLARI döner", () => {
    const r = reaplus_browser_har_import(harDetayli());
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.details.retained.counts_by_mime, { "text/html": 1, "application/json": 1 });
    assert.deepEqual(r.details.retained.counts_by_type, { text: 1, application: 1 });
    assert.deepEqual(r.details.retained.credential_header_names, ["Authorization", "Cookie", "X-Api-Key"]);
    assert.equal(r.details.retained.total_entries, 2);
    const json = JSON.stringify(r);
    assert.doesNotMatch(json, /gizli-deger/);
  });

  it("detail paging WP-29-A alanlarıyla uyumlu", () => {
    const r = reaplus_browser_har_import(harDetayli(), { detail: "summary", offset: 0, limit: 1 });
    assert.equal(r.ok, true);
    assert.equal(r.details.page.items.length, 1);
    assert.equal(r.details.page.total, 2);
    assert.equal(r.details.page.offset, 0);
    assert.equal(r.details.page.limit, 1);
    assert.equal(r.details.page.next_offset, 1);
  });

  it("geçersiz offset/limit sessiz kırpma yerine kapı", () => {
    const r = reaplus_browser_har_import(harDetayli(), { detail: "summary", offset: -1, limit: 1 });
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

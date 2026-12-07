// har-offline.test.mjs: BR-1 — HAR, tarayıcı provider'ı olmadan da okunur.
// Koş: node --test tests/har-offline.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { rea_browser_har_import } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";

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
    const r = rea_browser_har_import(harDosyasi());
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "rea_browser_har_import");
    assert.equal(r.details.responses, 2);
    assert.equal(r.details.requests, 2);
  });

  it("PATH ve CDP olmadan child process'te de okunur", () => {
    // provider kapısı eskiden burada düşüyordu; npx playwright --version PATH'siz başarısız olur.
    const kod = `import { rea_browser_har_import } from ${JSON.stringify(MODUL)}; ` +
      `console.log(JSON.stringify(rea_browser_har_import(${JSON.stringify(harDosyasi())})));`;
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
    const r = rea_browser_har_import(join(tmpdir(), "rea-har-yok-12345.har"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

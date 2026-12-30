// Denetim regresyonları (Android): gerçek imzalı APK fixture'ları (aapt2 + d8 + apksigner
// ile üretildi), MCP üzerinden outputSchema dahil.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mcpBaglan } from "./helpers/mcp.mjs";

const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "mobile");
const APK = join(FIX, "app.apk");
// keytool -exportcert | sha256sum ve `apksigner verify --print-certs` ile aynı değer.
const CERT = "0eb17e3213aeb87cec19dd97fb3163e96be96dd522f9b1846caa414757c8e117";

let dir;
let mcp;
let adbLog;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-audit-android-"));
  adbLog = join(dir, "adb.log");
  const fake = join(dir, "fake-adb.js");
  writeFileSync(fake, `
const fs = require("fs");
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(adbLog)}, JSON.stringify(args) + "\\n");
if (args[0] === "version") process.exit(0);
if (args[0] === "devices") { console.log("List of devices attached\\nemulator-5554\\tdevice"); process.exit(0); }
if (args.includes("pidof")) { console.log("4242"); process.exit(0); }
if (args.includes("logcat")) { for (let i = 0; i < 500; i++) console.log("line-" + i); process.exit(0); }
if (args.includes("ls")) { console.log("a b.txt"); process.exit(0); }
process.exit(1);
`);
  process.env.REA_ADB_BIN = fake;
  mcp = await mcpBaglan();
});
after(async () => { delete process.env.REA_ADB_BIN; await mcp?.kapat(); rmSync(dir, { recursive: true, force: true }); });

describe("apk_signature", () => {
  it("v1 parmak izi sertifikanındır; tek sertifika tek sayılır", async () => {
    const r = await mcp.cagir("reaplus_apk_signature", { path: APK });
    assert.equal(r.isError, false, r.metin);
    const d = r.govde.details;
    assert.deepEqual(d.certificate_sha256, [CERT]);
    assert.ok(d.signers.length >= 2 && d.signers.every((s) => s.sha256 === CERT));
    assert.equal(d.cryptographically_verified, false);
    assert.match(r.govde.summary, /certificates=1/);
  });
});

describe("axml / splits / forensics", () => {
  it("intent filtreleri ve deeplink'ler raporlanır", async () => {
    const r = await mcp.cagir("reaplus_android_axml_inspect", { path: APK });
    assert.equal(r.isError, false, r.metin);
    const uris = r.govde.details.manifest.deep_links.map((l) => l.uri);
    assert.ok(uris.includes("https://example.invalid/open*"), String(uris));
    assert.ok(uris.includes("reafix://"));
  });
  it("bundletool ve config.* split adları tanınır", async () => {
    const splits = join(dir, "splits");
    const { mkdirSync } = await import("node:fs");
    mkdirSync(splits);
    for (const ad of ["base-master.apk", "base-arm64_v8a.apk", "config.xxhdpi.apk", "split_config.tr.apk"]) copyFileSync(APK, join(splits, ad));
    const r = await mcp.cagir("reaplus_apk_splits", { path: splits });
    assert.equal(r.isError, false, r.metin);
    const harita = Object.fromEntries(r.govde.apkler.map((a) => [a.dosya, [a.rol, a.ad]]));
    assert.deepEqual(harita["base-master.apk"], ["base", null]);
    assert.deepEqual(harita["base-arm64_v8a.apk"], ["split", "config.arm64_v8a"]);
    assert.deepEqual(harita["config.xxhdpi.apk"], ["split", "config.xxhdpi"]);
    assert.deepEqual(harita["split_config.tr.apk"], ["split", "config.tr"]);
  });
  it("bugreport: parantezli bölüm adı ve yığın satırları", async () => {
    const f = join(dir, "bugreport.txt");
    writeFileSync(f, [
      "== dumpstate: 2026-01-01",
      "------ SYSTEM LOG (logcat -v threadtime -d *:v) ------",
      "01-01 E AndroidRuntime: FATAL EXCEPTION: main",
      "01-01 E AndroidRuntime: java.lang.NullPointerException: x",
      "01-01 E AndroidRuntime: \tat com.rea.Main.go(Main.java:3)",
      "01-01 I Other: unrelated",
      "------ 0.1s was the duration of 'SYSTEM LOG' ------",
    ].join("\n"));
    const r = await mcp.cagir("reaplus_android_forensics_inspect", { path: f });
    assert.equal(r.isError, false, r.metin);
    assert.deepEqual(r.govde.details.sections.map((s) => s.name), ["SYSTEM LOG (logcat -v threadtime -d *:v)"]);
    assert.equal(r.govde.details.crash_highlights.length, 3);
  });
});

describe("adb (sahte adb; cihaza yazılmaz)", () => {
  it("logcat varsayılan olarak en yeni satırları verir", async () => {
    const r = await mcp.cagir("reaplus_adb_logcat", { satir: 3 });
    assert.equal(r.isError, false, r.metin);
    assert.deepEqual(r.govde.satirlar, ["line-497", "line-498", "line-499"]);
  });
  it("logcat paket ve seviye filtresi", async () => {
    const r = await mcp.cagir("reaplus_adb_logcat", { paket: "com.rea.fix", seviye: "W", satir: 1 });
    assert.equal(r.govde.pid, 4242, r.metin);
    const { readFileSync } = await import("node:fs");
    const son = JSON.parse(readFileSync(adbLog, "utf8").trim().split("\n").pop());
    assert.ok(son.includes("--pid=4242") && son.includes("*:W"));
  });
  it("ls boşluklu yolu tırnaklayıp gönderir, kabuk işlecini reddeder", async () => {
    const r = await mcp.cagir("reaplus_adb_ls", { path: "/sdcard/My Files/it's" });
    assert.equal(r.isError, false, r.metin);
    const { readFileSync } = await import("node:fs");
    const son = JSON.parse(readFileSync(adbLog, "utf8").trim().split("\n").pop());
    assert.equal(son.at(-1), "'/sdcard/My Files/it'\\''s'");
    assert.equal((await mcp.cagir("reaplus_adb_ls", { path: "/sdcard/$(id)" })).isError, true);
  });
  it("dinamik reçete gerçek paket adını kullanır, --no-pause yok", async () => {
    const r = await mcp.cagir("reaplus_android_dinamik_recete", { path: APK });
    assert.equal(r.isError, false, r.metin);
    assert.equal(r.govde.yoklama.paket, "com.rea.fix");
    const metin = JSON.stringify(r.govde.recete);
    assert.ok(metin.includes("com.rea.fix") && !metin.includes("com.ornek.app") && !metin.includes("--no-pause"));
    const emulator = r.govde.recete.adimlar.find((a) => a.id === "emulator_ac");
    assert.equal(emulator.durum, r.govde.yoklama.emulator ? "hazir" : "eksik");
  });
});

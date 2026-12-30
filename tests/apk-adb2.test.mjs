// apk-adb2.test.mjs: Apktool build/framework/caps + ADB install/logcat/screencap (node:test, gerçek exec, stub yok).
// Koş: npm run build sonrası `node tests/apk-adb2.test.mjs` (apktool+aapt2 gerçek, adb/cihaz yok).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  APKTOOL_TOOLS,
  reaplus_apktool_build,
  reaplus_apktool_caps,
  reaplus_apktool_decode,
  reaplus_apktool_framework,
} from "../dist/rea-domains/android/ApktoolBridge.js";
import {
  ADB_TOOLS,
  reaplus_adb_devices,
  reaplus_adb_install,
  reaplus_adb_logcat,
  reaplus_adb_screencap,
} from "../dist/rea-domains/android/AdbBridge.js";

// Var olmayan yollar (arg/kapı doğrulaması için, dosya yazılmaz).
const YOK_APK = join(tmpdir(), "rea-olmayan.apk");
const YOK_PROJE = join(tmpdir(), "rea-olmayan-proje");

// Cihaz yok mu? (bu makinede adb kurulu değil; cihazlı ortamda testler ok-dalını dener.)
function cihazYok() {
  const r = reaplus_adb_devices();
  return !r.ok || r.cihazlar.length === 0;
}

// TOOLS kataloğu 5 isme genişledi (mevcut 2 + build/framework/caps).
test("APKTOOL_TOOLS 6 araç adı içerir", () => {
  assert.equal(APKTOOL_TOOLS.length, 6);
  for (const ad of ["reaplus_apktool_decode", "reaplus_apktool_info", "reaplus_apktool_build", "reaplus_apktool_framework", "reaplus_apktool_caps", "reaplus_apktool_resources"]) {
    assert.ok(APKTOOL_TOOLS.includes(ad), `eksik: ${ad}`);
  }
});

// TOOLS kataloğu 5 isme genişledi (mevcut 2 + install/logcat/screencap).
test("ADB_TOOLS 5 araç adı içerir", () => {
  assert.equal(ADB_TOOLS.length, 5);
  for (const ad of ["reaplus_adb_devices", "reaplus_adb_packages", "reaplus_adb_install", "reaplus_adb_logcat", "reaplus_adb_screencap"]) {
    assert.ok(ADB_TOOLS.includes(ad), `eksik: ${ad}`);
  }
});

// Caps gerçektir: apktool `version` + aapt2 `version` çalıştırılır, stub yok.
test("caps gerçek: apktool + aapt2 sürümü döner", () => {
  const r = reaplus_apktool_caps();
  if (!r.ok) {
    assert.equal(r.code, "capability_unsupported"); // apktool kurulu değilse kapı
    return;
  }
  assert.match(r.apktool, /\d+\.\d+/); // örn. "2.12.0"
  assert.ok(r.aapt2 !== null && r.aapt2.includes("Android Asset Packaging Tool"));
  assert.equal(r.aapt2Tamam, true);
});

// Mevcut kapı deseni korunur: decode APK yoksa capability_unsupported.
test("decode kapısı korunur: apk yoksa capability_unsupported", () => {
  const r = reaplus_apktool_decode(YOK_APK, join(tmpdir(), "rea-decode-cikti"));
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Build kapısı: proje dizini yoksa çalıştırma, capability_unsupported.
test("build: proje dizini yoksa capability_unsupported", () => {
  const r = reaplus_apktool_build(YOK_PROJE, join(tmpdir(), "rea-build.apk"));
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Build arg doğrulaması: boş yol ortamdan bağımsız unsupported.
test("build: boş yol capability_unsupported", () => {
  assert.equal(reaplus_apktool_build("", join(tmpdir(), "x.apk")).code, "capability_unsupported");
  assert.equal(reaplus_apktool_build(YOK_PROJE, "").code, "capability_unsupported");
});

// Framework kapısı: dosya yoksa çalıştırma, capability_unsupported (cihaz gerekmez).
test("framework: dosya yoksa capability_unsupported", () => {
  const r = reaplus_apktool_framework(YOK_APK);
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Framework arg doğrulaması: boş yol ortamdan bağımsız unsupported.
test("framework: boş yol capability_unsupported", () => {
  const r = reaplus_apktool_framework("");
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Install arg doğrulaması: boş yol adb/cihaz durumundan önce elenir.
test("install: boş yol capability_unsupported", () => {
  const r = reaplus_adb_install("");
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Install kapısı: dosya yoksa ya da cihaz yoksa capability_unsupported.
test("install: dosya yoksa ya da cihaz yoksa capability_unsupported", () => {
  const r = reaplus_adb_install(YOK_APK);
  assert.equal(r.ok, false);
  assert.equal(r.code, "capability_unsupported");
});

// Logcat kapısı: cihaz yoksa çalıştırma; cihaz varsa head uygular.
test("logcat: cihaz yoksa capability_unsupported", () => {
  const r = reaplus_adb_logcat(undefined, 10);
  if (cihazYok()) {
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  } else {
    assert.equal(r.ok, true);
    assert.ok(r.satirlar.length <= 10);
  }
});

// Screencap arg + kapı doğrulaması: boş çıktı yolu unsupported, cihaz yoksa unsupported.
test("screencap: boş çıktı yolu unsupported; cihaz yoksa unsupported", () => {
  const bos = reaplus_adb_screencap(undefined, "");
  assert.equal(bos.ok, false);
  assert.equal(bos.code, "capability_unsupported");
  if (cihazYok()) {
    const r = reaplus_adb_screencap(undefined, join(tmpdir(), "rea-ekran.png"));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  }
});

// ADB-2: env ile verilen sahte adb (gerçek cihaz/adb kurulumu gerekmez).
test("install: sahte adb install başarısız olunca açık kod döner, fırlatmaz", () => {
  const onceki = process.env.REA_ADB_BIN;
  const dir = mkdtempSync(join(tmpdir(), "rea-adb-stub-"));
  const stub = join(dir, "fake-adb.js");
  writeFileSync(stub, [
    'const a = process.argv.slice(2);',
    'if (a.includes("version")) { console.log("Android Debug Bridge version 1.0.41"); process.exit(0); }',
    'if (a[0] === "devices") { console.log("List of devices attached\\nfake-serie\\t\\tdevice\\n"); process.exit(0); }',
    'if (a.includes("install")) { console.error("Failure [INSTALL_FAILED_TEST_ONLY]"); process.exit(1); }',
    'process.exit(0);',
  ].join("\n"));
  const apk = join(dir, "uygulama.apk");
  writeFileSync(apk, "sahte apk");
  try {
    process.env.REA_ADB_BIN = stub;
    const c = reaplus_adb_devices();
    assert.equal(c.ok, true);
    assert.deepEqual(c.cihazlar, ["fake-serie"]);
    let r;
    assert.doesNotThrow(() => { r = reaplus_adb_install(apk); });
    assert.equal(r.ok, false);
    assert.equal(r.code, "adb_install_failed");
    assert.match(r.neden, /install|Failure/i);
  } finally {
    if (onceki === undefined) delete process.env.REA_ADB_BIN;
    else process.env.REA_ADB_BIN = onceki;
  }
});

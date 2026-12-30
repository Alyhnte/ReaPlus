// WP-32-A: ADB scope/limit/offset paging + directory listing (fake adb, offline).
// Run: npm run build && node --test tests/adb-paging.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_adb_packages, reaplus_adb_devices, reaplus_adb_logcat, reaplus_adb_ls } from "../dist/rea-domains/android/AdbBridge.js";

let dir;
let fake;
before(() => {
  dir = mkdtempSync(join(tmpdir(), "rea-adb-paging-"));
  fake = join(dir, "fake-adb.js");
  writeFileSync(fake, `
const args = process.argv.slice(2);
const sIdx = args.indexOf("-s");
const rest = sIdx >= 0 ? args.slice(sIdx + 2) : args;
const cmd = rest[0];
if (args.includes("version")) { console.log("Android Debug Bridge version 1.0.41"); process.exit(0); }
if (cmd === "devices") {
  console.log("List of devices attached");
  console.log("emulator-5554\\tdevice");
  console.log("192.168.1.10:5555\\tdevice");
  process.exit(0);
}
if (cmd === "shell" && rest[1] === "pm") {
  const scope = rest.includes("-3") ? "third" : rest.includes("-s") ? "system" : "all";
  for (let i = 0; i < 5; i++) console.log("package:com." + scope + ".app" + i);
  process.exit(0);
}
if (cmd === "shell" && rest[1] === "ls") {
  console.log("file-a.txt"); console.log("file-b.txt"); console.log("dir-c");
  process.exit(0);
}
if (cmd === "logcat") {
  for (let i = 0; i < 6; i++) console.log("line-" + i);
  process.exit(0);
}
console.error("unexpected: " + args.join(" "));
process.exit(1);
`);
  process.env.REA_ADB_BIN = fake;
});
after(() => {
  delete process.env.REA_ADB_BIN;
  rmSync(dir, { recursive: true, force: true });
});

describe("reaplus_adb_packages scope + paging", () => {
  it("scope selects the pm flag and paging slices with totals", () => {
    const r = reaplus_adb_packages("emulator-5554", undefined, { scope: "third-party", limit: 2, offset: 1 });
    assert.equal(r.ok, true);
    assert.equal(r.toplam, 5);
    assert.equal(r.limit, 2);
    assert.equal(r.offset, 1);
    assert.deepEqual(r.paketler, ["com.third.app1", "com.third.app2"]);
    assert.equal(r.scope, "third-party");
  });
  it("invalid scope is rejected honestly", () => {
    const r = reaplus_adb_packages(undefined, undefined, { scope: "galaxy" });
    assert.equal(r.ok, false);
  });
  it("defaults keep the old shape (first 500, offset 0)", () => {
    const r = reaplus_adb_packages();
    assert.equal(r.ok, true);
    assert.equal(r.offset, 0);
    assert.equal(r.paketler.length, 5);
  });
});

describe("reaplus_adb_devices paging", () => {
  it("limit/offset slice the ordered device list", () => {
    const r = reaplus_adb_devices(1, 1);
    assert.equal(r.ok, true);
    assert.equal(r.toplam, 2);
    assert.equal(r.cihazlar.length, 1);
    assert.equal(r.cihazlar[0], "192.168.1.10:5555");
  });
});

describe("reaplus_adb_logcat offset", () => {
  it("offset shifts the returned window", () => {
    const r = reaplus_adb_logcat("emulator-5554", 2, 3);
    assert.equal(r.ok, true);
    assert.deepEqual(r.satirlar, ["line-3", "line-4"]);
    assert.equal(r.offset, 3);
    assert.equal(r.toplam_satir, 7); // 6 lines + trailing empty split entry
  });
});

describe("reaplus_adb_ls directory listing", () => {
  it("lists names with paging", () => {
    const r = reaplus_adb_ls("/sdcard/Download", { seri: "emulator-5554", limit: 2, offset: 1 });
    assert.equal(r.ok, true);
    assert.deepEqual(r.girdiler, ["file-b.txt", "dir-c"]);
    assert.equal(r.toplam, 3);
  });
  it("rejects shell metacharacters in the remote path", () => {
    const r = reaplus_adb_ls("/sdcard; rm -rf /");
    assert.equal(r.ok, false);
  });
});

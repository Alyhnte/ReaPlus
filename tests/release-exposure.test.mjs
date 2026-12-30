// release-exposure.test.mjs: WP-33-D - release exposure tarayici (deger ASLA donmez).
// Kos: node --test tests/release-exposure.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_release_exposure } from "../dist/rea-domains/application/ReleaseExposure.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-exposure-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

const SENTINEL_SECRET = "S3CR3T-SENTINEL-VALUE-9871";
const SENTINEL_USER = "alice.kovacs";

describe("reaplus_release_exposure (text)", () => {
  it("kimlik bilgisi degeri ve kullanici adi hicbir donuste gorunmez; yalniz adlar/kind doner", () => {
    const text = [
      `api_key=${SENTINEL_SECRET}`,
      `Authorization: Bearer ${SENTINEL_SECRET}`,
      `home=C:\\Users\\${SENTINEL_USER}\\proj\\build.log`,
      "path=/home/bob42/work/app.log",
      "signedBy=CN=Example Signing",
      "-----BEGIN PRIVATE KEY-----",
    ].join("\n");
    const r = reaplus_release_exposure({ text });
    assert.equal(r.ok, true, JSON.stringify(r));
    const serialized = JSON.stringify(r);
    assert.ok(!serialized.includes(SENTINEL_SECRET), "gizli deger sızdı");
    assert.ok(!serialized.includes(SENTINEL_USER), "kullanici adi sızdı");
    assert.ok(!serialized.includes("bob42"), "unix kullanici adi sızdı");
    const kinds = r.details.findings.map((f) => f.kind);
    assert.ok(kinds.includes("credential_name"), kinds.join(","));
    assert.ok(kinds.includes("absolute_windows_path"), kinds.join(","));
    assert.ok(kinds.includes("home_path"), kinds.join(","));
    assert.ok(kinds.includes("signing_field"), kinds.join(","));
    const credNames = r.details.findings.filter((f) => f.kind === "credential_name").map((f) => f.name);
    assert.ok(credNames.includes("api_key"), credNames.join(","));
    assert.ok(credNames.includes("Authorization"), credNames.join(","));
    assert.ok(r.details.findings.some((f) => f.kind === "credential_name" && f.name === "PRIVATE KEY"), credNames.join(","));
    const win = r.details.findings.find((f) => f.kind === "absolute_windows_path");
    assert.ok(win.redacted.includes("<redacted>"), win.redacted);
  });

  it("sayfalama: offset/limit + next_offset; gecersiz limit firlatir", () => {
    const text = Array.from({ length: 5 }, (_, i) => `api_key=val${i}`).join("\n");
    const r1 = reaplus_release_exposure({ text, limit: 2 });
    assert.equal(r1.details.page.total, 5);
    assert.equal(r1.details.page.items.length, 2);
    assert.equal(r1.details.page.next_offset, 2);
    const r2 = reaplus_release_exposure({ text, offset: 4, limit: 2 });
    assert.equal(r2.details.page.items.length, 1);
    assert.equal(r2.details.page.next_offset, null);
    assert.throws(() => reaplus_release_exposure({ text, limit: 0 }), /limit/);
    assert.throws(() => reaplus_release_exposure({ text, offset: -1 }), /offset/);
  });

  it("hicbir girdi yoksa invalid_argument; bos metin bos envanter doner", () => {
    const bad = reaplus_release_exposure({});
    assert.equal(bad.ok, false);
    assert.equal(bad.code, "invalid_argument");
    const empty = reaplus_release_exposure({ text: "temiz metin, bulgu yok" });
    assert.equal(empty.ok, true);
    assert.equal(empty.details.page.total, 0);
  });
});

describe("reaplus_release_exposure (path)", () => {
  it("dosya modunda okur; dizin modunda sinirli tarar ve truncated bildirir", () => {
    const f1 = join(DIR, "a.txt");
    writeFileSync(f1, `password=${SENTINEL_SECRET}\n`);
    const rf = reaplus_release_exposure({ path: f1 });
    assert.equal(rf.ok, true, JSON.stringify(rf));
    assert.equal(rf.details.scanned_files, 1);
    assert.ok(!JSON.stringify(rf).includes(SENTINEL_SECRET));

    mkdirSync(join(DIR, "sub"));
    writeFileSync(join(DIR, "sub", "b.txt"), "token=abc123\n");
    writeFileSync(join(DIR, "c.txt"), "secret=xyz\n");
    const rd = reaplus_release_exposure({ path: DIR, max_files: 2 });
    assert.equal(rd.ok, true, JSON.stringify(rd));
    assert.equal(rd.details.scanned_files, 2);
    assert.equal(rd.details.truncated_scan, true);
  });

  it("olmayan yol capability_unsupported doner (sahte ok:true yok)", () => {
    const r = reaplus_release_exposure({ path: join(DIR, "yok-boyle.txt") });
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

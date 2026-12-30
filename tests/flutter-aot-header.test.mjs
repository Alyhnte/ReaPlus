// flutter-aot-header.test.mjs: WP-33-C — Dart AOT snapshot başlığı (deterministik baytlar).
// Koş: node --test tests/flutter-aot-header.test.mjs tests/flutter.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_flutter_aot_header, reaplus_flutter_snapshot } from "../dist/rea-domains/flutter/Flutter.js";

let DIR;
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-flutter-aot-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

const yaz = (ad, buf) => { const p = join(DIR, ad); writeFileSync(p, buf); return p; };
const HASH = "0123456789abcdef0123456789abcdef";
function snapshot(features = "product no-use_simulator arm64 android", kind = 3) {
  const b = Buffer.alloc(52);
  Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]).copy(b);
  b.writeBigUInt64LE(200n, 4);
  b.writeBigUInt64LE(BigInt(kind), 12);
  b.write(HASH, 20, "latin1");
  return Buffer.concat([b, Buffer.from(`${features}\0`, "latin1")]);
}

describe("reaplus_flutter_aot_header", () => {
  it("tür, sürüm özeti ve özellikler gerçek alanlardan okunur", () => {
    const r = reaplus_flutter_aot_header(yaz("aot.bin", Buffer.concat([Buffer.alloc(16), snapshot()])));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.magic, "f5f5dcdc");
    assert.equal(r.details.offset, 16);
    assert.equal(r.details.version, null);
    assert.equal(r.details.snapshot_kind_name, "full-aot");
    assert.equal(r.details.version_hash, HASH);
    assert.deepEqual(r.details.features, ["product", "no-use_simulator", "arm64", "android"]);
    assert.equal(r.details.simulator, false);
    assert.deepEqual(r.details.unknown_fields, []);
  });

  it("uydurma f5×8 başlığı ve yanlış sihir reddedilir; kesik başlık bilinmeyen alan bildirir", () => {
    assert.equal(reaplus_flutter_aot_header(yaz("f5.bin", Buffer.alloc(24, 0xf5))).ok, false);
    assert.equal(reaplus_flutter_aot_header(yaz("yanlis.bin", Buffer.alloc(24, 0x41))).ok, false);
    const r = reaplus_flutter_aot_header(yaz("kesik.bin", snapshot().subarray(0, 20)));
    assert.equal(r.ok, true);
    assert.equal(r.details.version_hash, null);
    assert.ok(r.details.unknown_fields.includes("version_hash"));
  });
});

describe("reaplus_flutter_snapshot build identity (additive)", () => {
  it("artifact işaretleri ve AOT header kapsamı dürüst raporlanır", () => {
    const bas = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
    const govde = Buffer.from(
      "kDartVmSnapshotData kDartIsolateSnapshotInstructions Dart version 3.3.0 libapp.so app.dill flutter_assets flutter/abc1234def",
      "latin1",
    );
    const p = yaz("libapp.so", Buffer.concat([bas, Buffer.alloc(64, 0), govde]));
    const r = reaplus_flutter_snapshot(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.dartSurumu, "3.3.0");
    assert.deepEqual(r.details.build_identity.artifacts, ["libapp.so", "app.dill", "flutter_assets"]);
    assert.equal(r.details.build_identity.aot_header, null);
    assert.ok(r.details.build_identity.unknown_fields.length > 0);
  });
});

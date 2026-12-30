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
function aotBaslik(versiyon = 0x00030001, simulator = 1) {
  const b = Buffer.alloc(24);
  b.fill(0xf5, 0, 8);
  b.writeUInt32LE(versiyon, 8);
  b[12] = simulator;
  return b;
}

describe("reaplus_flutter_aot_header", () => {
  it("0xf5 magic, sürüm ve simulator alanları gerçek baytlardan okunur", () => {
    const r = reaplus_flutter_aot_header(yaz("aot.bin", aotBaslik()));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_flutter_aot_header");
    assert.equal(r.details.magic, "f5f5f5f5f5f5f5f5");
    assert.equal(r.details.magic_kind, "dart_aot_f5");
    assert.equal(r.details.version, 0x00030001);
    assert.equal(r.details.simulator, true);
    assert.deepEqual(r.details.unknown_fields, []);
  });

  it("kesik/yanlış magic capability_unsupported (sahte başlık yok)", () => {
    assert.equal(reaplus_flutter_aot_header(yaz("kesik.bin", aotBaslik().subarray(0, 7))).ok, false);
    assert.equal(reaplus_flutter_aot_header(yaz("yanlis.bin", Buffer.alloc(24, 0x41))).ok, false);
    const eksik = aotBaslik();
    eksik[12] = 0x07; // 0/1 dışı → simulator unknown
    const r = reaplus_flutter_aot_header(yaz("belirsiz.bin", eksik));
    assert.equal(r.ok, true);
    assert.equal(r.details.simulator, null);
    assert.ok(r.details.unknown_fields.includes("simulator"));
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

// electron-fuse-wire.test.mjs: ELEC-1/ELEC-2 — sürüm 2 teli ve kısa tel
// çerçevesi (deterministik baytlar; Electron başlatılmaz).
// Koş: node --test tests/electron-fuse-wire.test.mjs tests/electron-offline.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_electron_fuses } from "../dist/rea-domains/electron/ElectronFuses.js";
import { reaToolMetadata } from "../dist/server/toolMetadata.js";

const SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const ADLAR = [
  "runAsNode",
  "enableCookieEncryption",
  "enableNodeOptionsEnvironmentVariable",
  "enableNodeCliInspectArguments",
  "enableEmbeddedAsarIntegrityValidation",
  "onlyLoadAppFromAsar",
  "loadBrowserProcessSpecificV8Snapshot",
  "grantFileProtocolExtraPrivileges",
];

function dosya(ad, tel, kuyruk = "-kuyruk") {
  const yol = join(mkdtempSync(join(tmpdir(), "rea-fuse-wire-")), ad);
  writeFileSync(yol, Buffer.concat([Buffer.from(SENTINEL), Buffer.from(tel), Buffer.from(kuyruk)]));
  return yol;
}

describe("ELEC-1: sürüm 2 teli kanıt olarak okunur", () => {
  it("tam sürüm 2 teli: surum=2, tüm durumlar unknown", () => {
    const r = reaplus_electron_fuses(dosya("v2.bin", [2, 0x31, 0x30, 0x31, 0x30, 0x30, 0x31, 0x31, 0x30]));
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.surum, 2);
    assert.deepEqual(r.fuses.map((f) => f.ad), ADLAR);
    assert.ok(r.fuses.every((f) => f.durum === "unknown"));
    assert.equal(r.fuses[0].bayt, 0x31);
    assert.match(String(r.not ?? ""), /unknown|bilinmiyor/i);
  });

  it("kısa sürüm 2 teli de uydurulmadan raporlanır", () => {
    const r = reaplus_electron_fuses(dosya("v2-kisa.bin", [2, 0x30]));
    assert.equal(r.ok, true);
    assert.equal(r.surum, 2);
    assert.equal(r.fuses.length, 1);
    assert.equal(r.fuses[0].durum, "unknown");
    assert.deepEqual(r.eksikFuseler, ADLAR.slice(1));
  });
});

describe("ELEC-2: kısa tel çerçevesi kuyruğu okumaz", () => {
  it("[1,0x31] + '-kuyruk' yalnız runAsNode=on verir", () => {
    const r = reaplus_electron_fuses(dosya("v1-kisa.bin", [1, 0x31]));
    assert.equal(r.ok, true);
    assert.equal(r.surum, 1);
    assert.deepEqual(r.fuses, [{ ad: "runAsNode", durum: "on" }]);
    assert.deepEqual(r.eksikFuseler, ADLAR.slice(1));
    assert.equal(r.kapsama, "partial");
  });

  it("tel içindeki tanınmayan bayt tel sonu sayılır, uydurma fuse yok", () => {
    const r = reaplus_electron_fuses(dosya("v1-boz.bin", [1, 0x2d]));
    assert.equal(r.ok, true);
    assert.deepEqual(r.fuses, []);
    assert.deepEqual(r.eksikFuseler, ADLAR);
    assert.equal(r.kapsama, "partial");
  });

  it("tam sürüm 1 teli eski on/off sözleşmesini korur", () => {
    const r = reaplus_electron_fuses(dosya("v1-tam.bin", [1, 0x31, 0x30, 0x31, 0x30, 0x30, 0x31, 0x31, 0x30]));
    assert.equal(r.ok, true);
    assert.equal(r.surum, 1);
    assert.deepEqual(r.fuses.map((f) => f.durum), ["on", "off", "on", "off", "off", "on", "on", "off"]);
    assert.equal(r.kapsama, "full");
    assert.equal(Object.hasOwn(r, "eksikFuseler"), false);
  });

  it("MCP outputSchema accepts the v2/partial result", () => {
    const sema = reaToolMetadata("reaplus_electron_fuses")?.outputSchema;
    assert.ok(sema, "fuse aracinin outputSchema'si olmali");
    const v2 = reaplus_electron_fuses(dosya("v2-sema.bin", [2, 0x31, 0x30]));
    const sonuc = sema["~standard"].validate(v2);
    assert.ok(!sonuc.issues, `outputSchema reddetti: ${JSON.stringify(sonuc.issues)}`);
    assert.equal(sonuc.value.surum, 2);
    assert.equal(sonuc.value.kapsama, "partial");
  });
});

// WP-31-C: Kuna and Hex-Rays IDA capability probes (fake binaries, offline).
// Run: npm run build && node --test tests/provider-caps.test.mjs
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_kuna_caps, kunaYolu } from "../dist/rea-domains/providers/KunaProvider.js";
import { reaplus_ida_hexrays_caps, hexraysRegistration } from "../dist/rea-domains/ida/IdaProvider.js";

let dir;
let fakeKuna;
before(() => {
  dir = mkdtempSync(join(tmpdir(), "rea-provider-caps-"));
  fakeKuna = join(dir, "kuna-fake.js");
  writeFileSync(fakeKuna, "console.log('kuna 1.1000 (fake)');\n");
});
after(() => { rmSync(dir, { recursive: true, force: true }); });

describe("Kuna capability probe", () => {
  it("finds a fake binary through REA_KUNA_BIN and reads its version banner", () => {
    const prev = process.env.REA_KUNA_BIN;
    process.env.REA_KUNA_BIN = fakeKuna;
    try {
      assert.equal(kunaYolu(), fakeKuna);
      const r = reaplus_kuna_caps();
      assert.equal(r.ok, true);
      assert.equal(r.kurulu, true);
      assert.match(String(r.surum), /1\.1000/);
    } finally {
      if (prev === undefined) delete process.env.REA_KUNA_BIN; else process.env.REA_KUNA_BIN = prev;
    }
  });
  it("reports absent honestly when no binary is configured", () => {
    const prev = process.env.REA_KUNA_BIN;
    delete process.env.REA_KUNA_BIN;
    try {
      const r = reaplus_kuna_caps();
      assert.equal(r.ok, true, "probe itself succeeds as an honest negative");
      assert.equal(typeof r.kurulu, "boolean");
      assert.ok(r.neden.length > 0);
    } finally {
      if (prev !== undefined) process.env.REA_KUNA_BIN = prev;
    }
  });
});

describe("Hex-Rays IDA probe", () => {
  it("registration descriptor names the hexrays stdio protocol", () => {
    const d = hexraysRegistration("C:\\IDA\\idat.exe");
    assert.equal(d.protocol, "hexrays");
    assert.equal(d.transport, "stdio");
    assert.equal(d.command, "C:\\IDA\\idat.exe");
  });
  it("caps report state without faking a live IDA", () => {
    const r = reaplus_ida_hexrays_caps();
    assert.equal(r.ok, true);
    assert.equal(r.protocol, "hexrays");
    assert.equal(typeof r.kurulu, "boolean");
  });
});

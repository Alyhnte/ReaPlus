// Engine detection: env override, missing engines with install hints, unknown names.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ENGINES, findEngine, probeEngine, reaplus_doctor_probe } from "../dist/facade/doctorProbe.js";
import { missingReason } from "../dist/facade/missingReasons.js";
import { MOTORLAR, bestMotor } from "../dist/facade/confidence.js";

describe("reaplus_doctor_probe", () => {
  it("reports every engine and finds one set through its env variable", () => {
    const before = process.env.REA_UPX_BIN;
    process.env.REA_UPX_BIN = process.execPath;
    try {
      const d = reaplus_doctor_probe().details;
      assert.equal(d.engines.length, ENGINES.length);
      const upx = d.engines.find((e) => e.id === "upx");
      assert.deepEqual([upx.installed, upx.source, upx.path], [true, "env", process.execPath]);
      for (const e of d.engines.filter((x) => !x.installed)) assert.ok(e.install, e.id);
    } finally {
      if (before === undefined) delete process.env.REA_UPX_BIN;
      else process.env.REA_UPX_BIN = before;
    }
  });
  it("reads a version only on request and rejects unknown names", () => {
    const before = process.env.REA_R2_BIN;
    process.env.REA_R2_BIN = process.execPath;
    try {
      assert.equal(probeEngine(findEngine("radare2")).version, undefined);
    } finally {
      if (before === undefined) delete process.env.REA_R2_BIN;
      else process.env.REA_R2_BIN = before;
    }
    assert.equal(reaplus_doctor_probe({ engines: ["nope"] }).ok, false);
  });
  it("feeds missing_reason for engines outside the fixed table", () => {
    const r = missingReason("cdb", "win32");
    assert.match(r.kur, /Debugging Tools/);
    assert.equal(r.alternatif, "x64dbg");
  });
  it("scores PE engines", () => {
    assert.ok(MOTORLAR.has("ida"));
    assert.equal(bestMotor("pe", ["radare2", "ida"]), "ida");
  });
});

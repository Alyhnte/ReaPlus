// Seed preparation, crash input collection and input checks of the engine bridges.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { lldbScript, prepareSeeds, readCrashes, ttdInfo } from "../dist/rea-domains/research/ExternalEngines.js";

describe("external engine bridges", () => {
  it("accepts one seed file and returns saved crash inputs", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-ext-"));
    try {
      const seed = join(dir, "seed.bin");
      writeFileSync(seed, "abc");
      prepareSeeds(join(dir, "in"), seed);
      assert.deepEqual(readdirSync(join(dir, "in")), ["seed.bin"]);
      writeFileSync(join(dir, "in", "id_000000"), "AB");
      assert.deepEqual(readCrashes(join(dir, "in")), [{ name: "id_000000", size: 2, input_hex: "4142" }]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it("needs exactly one of script or commands, and a trace or dump", () => {
    assert.match(lldbScript("x").neden, /script/);
    const dir = mkdtempSync(join(tmpdir(), "rea-ttd-"));
    try {
      const exe = join(dir, "a.exe");
      writeFileSync(exe, "MZ");
      assert.match(ttdInfo(exe).neden, /\.run/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// Protocol framing, hook/YARA synthesis and settings validation (audit findings).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_protocol_infer } from "../dist/rea-domains/apex-re/ProtocolInfer.js";
import { reaplus_hook_yara_synth } from "../dist/rea-domains/apex-re/HookYaraSynth.js";
import { reaplus_analysis_settings_validate } from "../dist/facade/analysisSettings.js";

const packet = (magic, body) => Buffer.concat([Buffer.from(magic, "hex"), Buffer.from([0, body.length]), Buffer.from(body)]).toString("hex");

describe("reaplus_protocol_infer", () => {
  for (const magic of ["41424344", "aa55"]) {
    it(`keeps the u16be length out of the magic ${magic}`, () => {
      const r = reaplus_protocol_infer({ samples: ["hello", "hi there!", "abc"].map((b) => packet(magic, b)) });
      assert.equal(r.ok, true, r.reason);
      const [first, second] = r.details.fields;
      assert.deepEqual([first.kind, first.size], ["magic", magic.length / 2]);
      assert.deepEqual([second.kind, second.offset, second.endian, second.size], ["length", magic.length / 2, "be", 2]);
    });
  }
});

describe("reaplus_hook_yara_synth", () => {
  it("builds no rule out of runtime text", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-synth-"));
    try {
      const f = join(dir, "a.bin");
      writeFileSync(f, "\0api-ms-win-crt-heap-l1-1-0.dll\0KERNEL32.dll\0Mingw-w64 runtime failure:\0");
      const yara = reaplus_hook_yara_synth(f, { outputs: ["yara"] }).details.yara;
      assert.equal(yara.rule, null);
      writeFileSync(f, "\0api-ms-win-crt-heap-l1-1-0.dll\0http://c2.example/gate.php\0");
      const good = reaplus_hook_yara_synth(f, { outputs: ["yara"] }).details.yara;
      assert.equal(good.self_test_verified, true);
      assert.doesNotMatch(good.rule, /api-ms/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("reaplus_analysis_settings_validate", () => {
  it("rejects values that would be silently ignored", () => {
    const r = reaplus_analysis_settings_validate({ REA_ASYNC_JOBS: "zzz", REA_SESSION_QUEUE: "1" }, {});
    assert.deepEqual(r.details.results.map((x) => x.valid), [false, true]);
  });
});

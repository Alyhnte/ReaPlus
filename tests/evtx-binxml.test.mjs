// BinXML decoding: EventID and EventData come from the template substitutions.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_evtx_inspect } from "../dist/rea-domains/forensics/ForensicsIntel.js";
import { buildEvtx } from "./helpers/evtx-fixture.mjs";

describe("reaplus_evtx_inspect BinXML", () => {
  it("decodes provider, EventID and data, filters by event_id", () => {
    const dir = mkdtempSync(join(tmpdir(), "rea-evtx-"));
    try {
      const path = join(dir, "a.evtx");
      writeFileSync(path, buildEvtx([
        { time: Date.UTC(2026, 0, 1), provider: "Microsoft-Windows-Security-Auditing", id: 4688, data: { NewProcessName: "C:\\Windows\\cmd.exe", CommandLine: "cmd /c whoami" } },
        { time: Date.UTC(2026, 0, 2), provider: "Other", id: 1, channel: "Application", data: { Message: "x" } },
      ]));
      const d = reaplus_evtx_inspect(path).details;
      assert.equal(d.decode_errors, 0);
      assert.equal(d.records[0].event_id, 4688);
      assert.equal(d.records[0].provider, "Microsoft-Windows-Security-Auditing");
      assert.equal(d.records[0].computer, "host1");
      assert.deepEqual(d.records[0].data, { NewProcessName: "C:\\Windows\\cmd.exe", CommandLine: "cmd /c whoami" });
      // EventID 1 is a security highlight only when it comes from Sysmon.
      assert.deepEqual(d.security_highlights.map((h) => h.event_id), [4688]);
      const only = reaplus_evtx_inspect(path, 10, { eventId: 1 }).details;
      assert.deepEqual(only.records.map((r) => r.record_id), [2]);
      assert.equal(only.total_records, 2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

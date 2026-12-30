// Sigma matching and timeline merge over real-format EVTX, auditd, pcap and JSON.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_sigma_scan } from "../dist/rea-domains/forensics/sigma.js";
import { reaplus_timeline_merge } from "../dist/rea-domains/forensics/timelineMerge.js";
import { parseYamlDocuments } from "../dist/rea-domains/forensics/miniYaml.js";
import { buildEvtx } from "./helpers/evtx-fixture.mjs";

const RULE = `
title: Whoami from cmd
id: 1111
level: high
logsource:
    product: windows
    category: process_creation   # 4688 or Sysmon 1
detection:
    selection:
        Image|endswith: '\\cmd.exe'
        CommandLine|contains|all:
            - whoami
            - '/c'
    filter_admin:
        CommandLine|contains: ['/priv']
    condition: selection and not 1 of filter_*
---
title: Audit execve
logsource: {}
detection:
    keywords:
        - 'nc -e'
    condition: keywords
`;

let dir = "";
const file = (name, content) => {
  const p = join(dir, name);
  writeFileSync(p, content);
  return p;
};
let evtx = "", audit = "", pcap = "", snap = "";
before(() => {
  dir = mkdtempSync(join(tmpdir(), "rea-sigma-"));
  evtx = file("s.evtx", buildEvtx([
    { time: Date.UTC(2026, 0, 1, 10), provider: "Microsoft-Windows-Security-Auditing", id: 4688, data: { NewProcessName: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd /c whoami" } },
    { time: Date.UTC(2026, 0, 1, 12), provider: "Microsoft-Windows-Security-Auditing", id: 4688, data: { NewProcessName: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd /c whoami /priv" } },
  ]));
  audit = file("audit.log", `type=EXECVE msg=audit(${Date.UTC(2026, 0, 1, 11) / 1000}.000:5): argc=1 a0="nc -e /bin/sh"\n`);
  const header = Buffer.alloc(24);
  header.writeUInt32LE(0xa1b2c3d4, 0);
  header.writeUInt16LE(2, 4);
  header.writeUInt32LE(65535, 16);
  header.writeUInt32LE(1, 20);
  const record = Buffer.alloc(16 + 14);
  record.writeUInt32LE(Date.UTC(2026, 0, 1, 9) / 1000, 0);
  record.writeUInt32LE(14, 8);
  record.writeUInt32LE(14, 12);
  pcap = file("t.pcap", Buffer.concat([header, record]));
  snap = file("snap.json", JSON.stringify({ kayıt: { dosyalar: { "a.exe": { boyut: 3, mtime: Date.UTC(2026, 0, 1, 13) } } } }));
});
after(() => rmSync(dir, { recursive: true, force: true }));

describe("reaplus_sigma_scan", () => {
  it("matches EVTX process creation with field aliases and filters", () => {
    const r = reaplus_sigma_scan({ path: evtx, rules: RULE.split("---")[0] });
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual(r.details.matches.map((m) => [m.rule, m.level, m.event_id]), [["Whoami from cmd", "high", "1"]]);
  });
  it("matches auditd keywords and reports unsupported rules instead of no-match", () => {
    const rules = file("r.yml", RULE.split("---")[1].replace("logsource: {}", "logsource:\n    product: linux"));
    assert.equal(reaplus_sigma_scan({ path: audit, rules_path: rules }).details.total_matches, 1);
    const bad = reaplus_sigma_scan({ path: audit, rules: "title: x\ndetection:\n  s:\n    a: b\n  condition: s | count() > 5\n" });
    assert.equal(bad.ok, false);
    assert.match(bad.reason, /aggregation/);
  });
  it("rejects YAML it does not understand", () => {
    assert.throws(() => parseYamlDocuments("a: &x 1\nb: *x\n"), /unsupported/);
  });
});

describe("reaplus_timeline_merge", () => {
  it("orders events from four sources by time and pages them", () => {
    const r = reaplus_timeline_merge({ paths: [evtx, audit, pcap, snap] });
    assert.equal(r.ok, true, r.reason);
    assert.deepEqual(r.details.events.map((e) => e.source), ["pcap", "evtx", "auditd", "evtx", "fs_snapshot"]);
    const page = reaplus_timeline_merge({ paths: [evtx, audit], from: "2026-01-01T10:30:00Z", limit: 1 });
    assert.deepEqual([page.details.total, page.details.next_offset, page.details.events[0].source], [2, 1, "auditd"]);
    assert.equal(reaplus_timeline_merge({ paths: [file("x.bin", "nope")] }).ok, false);
  });
});

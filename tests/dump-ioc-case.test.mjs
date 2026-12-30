// Dump triage (real cdb when installed), IOC export and the per-target case file.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAnalyze, reaplus_dump_triage } from "../dist/rea-domains/forensics/dumpTriage.js";
import { reaplus_ioc_export } from "../dist/rea-domains/forensics/iocExport.js";
import { reaplus_case } from "../dist/facade/caseFile.js";
import { storeArtifact } from "../dist/server/artifactStore.js";
import { findEngine, probeEngine } from "../dist/facade/doctorProbe.js";

let dir = "";
before(() => {
  dir = mkdtempSync(join(tmpdir(), "rea-case-"));
  process.env.REA_CASE_DIR = join(dir, "cases");
});
after(() => {
  delete process.env.REA_CASE_DIR;
  rmSync(dir, { recursive: true, force: true });
});

const cdb = process.platform === "win32" ? probeEngine(findEngine("cdb")).path : null;

describe("reaplus_dump_triage", () => {
  it("parses !analyze output", () => {
    const p = parseAnalyze("ExceptionCode: c0000005 (Access violation)\nPROCESS_NAME:  app.exe\nFAILURE_BUCKET_ID:  NULL_PTR_app!f\nSTACK_TEXT:  \naaa app!f+0x1\nbbb app!main\n\n");
    assert.deepEqual([p.exception_code, p.exception_name, p.process_name, p.stack.length], ["0xc0000005", "Access violation", "app.exe", 2]);
  });
  it("rejects a file that is not a dump", async () => {
    const f = join(dir, "x.dmp");
    writeFileSync(f, "hello world");
    assert.equal((await reaplus_dump_triage({ path: f })).ok, false);
  });
  it("analyses a real minidump", { skip: !cdb && "cdb is not installed" }, async () => {
    const dump = join(dir, "real.dmp");
    execFileSync(cdb, ["-sins", "-y", dir, "-c", `.dump /m ${dump.replace(/\\/g, "/")}; q`, "cmd.exe", "/c", "exit"], { stdio: "ignore", timeout: 90_000, windowsHide: true });
    assert.ok(existsSync(dump));
    const r = await reaplus_dump_triage({ path: dump });
    assert.equal(r.ok, true, r.reason);
    assert.equal(r.details.exception_code, "0x80000003");
    assert.ok(r.details.modules.includes("ntdll"), r.details.modules.join());
    assert.ok(r.details.current_stack.some((l) => l.includes("ntdll!")), r.details.current_stack.join("\n"));
  });
});

describe("reaplus_ioc_export", () => {
  const text = "GET hxxp://evil[.]example[.]com/a.bin from 8.8.8.8 and 10.0.0.1; kernel32.dll System.IO d41d8cd98f00b204e9800998ecf8427e boss@evil.io";
  it("extracts and renders STIX, leaving private addresses out", () => {
    const d = reaplus_ioc_export({ text }).details;
    assert.deepEqual(d.counts, { domain: 1, email: 1, ipv4: 1, md5: 1, url: 1 });
    assert.equal(d.stix.type, "bundle");
    assert.ok(d.stix.objects.some((o) => o.pattern === "[ipv4-addr:value = '8.8.8.8']" && o.spec_version === "2.1"));
  });
  it("renders CSV with file hashes", () => {
    const f = join(dir, "notes.txt");
    writeFileSync(f, text);
    const d = reaplus_ioc_export({ paths: [f], format: "csv", include_file_hashes: true }).details;
    assert.match(d.csv, /^type,value,sources\n/);
    assert.match(d.csv, /"file_sha256","[0-9a-f]{64}","notes.txt"/);
  });
});

describe("reaplus_case", () => {
  it("accumulates findings and evidence, then yields bundle, ledger and report", () => {
    const target = join(dir, "sample.bin");
    writeFileSync(target, "MZ sample");
    const artifact = storeArtifact("reaplus_file_strings", { strings: ["x"] });
    assert.equal(reaplus_case({ action: "show", target }).ok, false);
    const added = reaplus_case({ action: "add", target, finding: "hardcoded key", severity: "high", note: "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789", artifact_id: artifact.id });
    assert.equal(added.ok, true, added.reason);
    assert.doesNotMatch(added.details.finding.note, /ghp_abc/);
    reaplus_case({ action: "add", target, finding: "hardcoded key", code: "src/a.c:3" });
    reaplus_case({ action: "add", target, finding: "no canary" });
    const bundle = reaplus_case({ action: "bundle", target }).details.bundle;
    assert.equal(bundle.retained[0].id, `ev_${artifact.id}`);
    const ledger = reaplus_case({ action: "ledger", target }).details;
    assert.deepEqual([ledger.coverage.coded_percent, ledger.coverage.total], [50, 2]);
    const report = reaplus_case({ action: "report", target }).details.markdown;
    assert.match(report, /VERIFIED/);
    assert.match(report, /hardcoded key: kodlandı \(src\/a\.c:3\)/);
    assert.equal(reaplus_case({ action: "add", target, finding: "z", artifact_id: "art_000000000000" }).ok, false);
  });
});

// p1-lifecycle-parity.test.mjs: P1 lifecycle, MCP hardening & parser parity regressions.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

import { SessionRegistry, SessionExpiredError } from "../dist/conduit-core/registry.js";
import { isHostAllowed } from "../dist/conduit-core/server.js";
import { enforceInputBudget } from "../dist/facade/compactSchema.js";
import { onAbort } from "../dist/server/progress.js";
import { verifyEvidenceBundleDetailed } from "../dist/facade/evidenceBundle.js";
import { SessionQueue } from "../dist/server/sessionQueue.js";
import { reaplus_sqlite_snapshot } from "../dist/rea-domains/sqlite/SqliteSnapshot.js";
import { pcapAkislar, reaplus_pcap_packets } from "../dist/rea-domains/behavior/PcapBridge.js";
import { reaplus_flutter_aot_header, reaplus_flutter_snapshot } from "../dist/rea-domains/flutter/Flutter.js";
import { reaplus_release_exposure } from "../dist/rea-domains/application/ReleaseExposure.js";
import { reaplus_uefi_inspect } from "../dist/rea-domains/artifact/UefiTools.js";
import { reaplus_devicetree_inspect } from "../dist/rea-domains/artifact/FirmwareImageTools.js";
import { reaplus_pkg_inspect } from "../dist/rea-domains/artifact/DebPkgTools.js";
import { reaplus_macho_info, reaplus_macho_loads } from "../dist/rea-domains/apple/MachoBridge.js";
import { parseRizinJson } from "../dist/rea-domains/cutter/CutterBridge.js";
import { reaplus_r2_esil } from "../dist/rea-domains/r2plus/R2Plus.js";
import { reaplus_pdb_indir } from "../dist/rea-domains/typedef/PdbReader.js";
import { reaplus_behavior_run } from "../dist/rea-domains/behavior/BehaviorRun.js";
import { reaplus_process_run_async } from "../dist/rea-domains/firmware-browser/ProcessCapture.js";

let DIR = "";
before(() => { DIR = mkdtempSync(join(tmpdir(), "rea-p1-parity-")); });
after(() => { try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ } });

describe("P1 MCP & Lifecycle hardening", () => {
  it("SessionRegistry calls onExpire when TTL expires and throws SessionExpiredError", () => {
    const reg = new SessionRegistry();
    reg.configureTtl(500);
    const expired = [];
    reg.setOnExpire((s) => expired.push(s.id));
    const s = reg.open("radare2");
    s.createdAt = new Date(Date.now() - 5_000).toISOString();
    assert.throws(() => reg.require(s.id), SessionExpiredError);
    assert.deepEqual(expired, [s.id]);
  });

  it("isHostAllowed rejects invalid ports and accepts bracketed IPv6 loopback", () => {
    const allowed = ["localhost", "127.0.0.1", "[::1]"];
    assert.equal(isHostAllowed("localhost:8080", allowed), true);
    assert.equal(isHostAllowed("[::1]:3000", allowed), true);
    assert.equal(isHostAllowed("localhost:99999", allowed), false);
    assert.equal(isHostAllowed("localhost:0", allowed), false);
    assert.equal(isHostAllowed("localhost:abc", allowed), false);
    assert.equal(isHostAllowed("evil.com:8080", allowed), false);
  });

  it("enforceInputBudget respects REA_MCP_INPUT_SCHEMA_PROFILE=compact and guards deep JSON without stack overflow", () => {
    const prev = process.env.REA_MCP_INPUT_SCHEMA_PROFILE;
    try {
      process.env.REA_MCP_INPUT_SCHEMA_PROFILE = "compact";
      const big = enforceInputBudget("reaplus_demo", { payload: "x".repeat(20_000) });
      assert.ok(big !== null);
      assert.equal(big.reason, "too_many_bytes");
      // Deeply nested inline JSON must not throw RangeError (stack overflow)
      const deep = `${"[".repeat(120)}1${"]".repeat(120)}`;
      const deepRes = enforceInputBudget("reaplus_demo", { payload: deep }, "full");
      assert.ok(deepRes === null || deepRes.ok === false);
    } finally {
      if (prev === undefined) delete process.env.REA_MCP_INPUT_SCHEMA_PROFILE;
      else process.env.REA_MCP_INPUT_SCHEMA_PROFILE = prev;
    }
  });

  it("onAbort fires via addAbortListener even if another listener calls stopImmediatePropagation", () => {
    const ac = new AbortController();
    ac.signal.addEventListener("abort", (ev) => {
      if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
    });
    let called = false;
    const dispose = onAbort(ac.signal, () => { called = true; });
    ac.abort();
    dispose();
    assert.equal(called, true);
  });

  it("verifyEvidenceBundleDetailed rejects null entries in items/retained as invalid_request", () => {
    const r1 = verifyEvidenceBundleDetailed({ digest: "a", tools_sha256: "b", items: [null], retained: [] });
    assert.equal(r1.ok, false);
    assert.equal(r1.code, "invalid_request");
    const r2 = verifyEvidenceBundleDetailed({ digest: "a", tools_sha256: "b", items: [], retained: [null] });
    assert.equal(r2.ok, false);
    assert.equal(r2.code, "invalid_request");
  });

  it("SessionQueue clamps >32-bit timeoutMs without firing prematurely", async () => {
    const q = new SessionQueue({ timeoutMs: 3_000_000_000 });
    assert.equal(q.limits.timeoutMs, 2_147_483_647);
    const res = await q.enqueue("s1", "r1", async () => "ok");
    assert.equal(res, "ok");
  });

  it("reaplus_behavior_run kills child immediately when AbortSignal fires", async () => {
    const ac = new AbortController();
    const start = Date.now();
    setTimeout(() => ac.abort(), 150);
    const res = await reaplus_behavior_run(process.execPath, {
      args: ["-e", "setTimeout(() => {}, 30000)"],
      timeout_ms: 15_000,
      signal: ac.signal,
    });
    const elapsed = Date.now() - start;
    assert.equal(res.ok, false);
    assert.ok(elapsed < 5_000, `cancel took too long: ${elapsed}ms`);
  });

  it("reaplus_process_run_async handles clean short process with AbortSignal and huge timeout clamp", async () => {
    const ac = new AbortController();
    const res = await reaplus_process_run_async(process.execPath, {
      args: ["-e", "console.log('p1-ok')"],
      zaman_aşımı_ms: 3_000_000_000,
      signal: ac.signal,
    });
    assert.equal(res.ok, true);
    assert.equal(res.kayıt.çıkış_kodu, 0);
  });
});

describe("P1 Parser & Domain parity", () => {
  it("SQLite distinguishes truncated SQLite header from foreign file and rejects usable < 480", () => {
    const trunc = join(DIR, "trunc.db");
    writeFileSync(trunc, Buffer.from("SQLite format 3\0short", "utf8"));
    const r1 = reaplus_sqlite_snapshot(trunc);
    assert.equal(r1.ok, false);
    assert.match(r1.neden, /kesik|hasarlı/i);

    const foreign = join(DIR, "foreign.bin");
    writeFileSync(foreign, Buffer.from("NOT_SQLITE_AT_ALL"));
    const r2 = reaplus_sqlite_snapshot(foreign);
    assert.equal(r2.ok, false);
    assert.match(r2.neden, /yabancı|sihiri yok/i);

    // Page size 512, reserved 100 -> usable = 412 < 480
    const badRes = Buffer.alloc(512, 0);
    Buffer.from("SQLite format 3\0").copy(badRes, 0);
    badRes.writeUInt16BE(512, 16);
    badRes[20] = 100;
    badRes.writeUInt32BE(1, 56);
    const badResPath = join(DIR, "badres.db");
    writeFileSync(badResPath, badRes);
    const r3 = reaplus_sqlite_snapshot(badResPath);
    assert.equal(r3.ok, false);
    assert.match(r3.neden, /ayrılmış/i);
  });

  it("PCAP handles short Ethernet frame (<14 bytes) without RangeError and rejects IHL<5 TCP decode", async () => {
    const gh = Buffer.alloc(24);
    gh.writeUInt32LE(0xa1b2c3d4, 0);
    gh.writeUInt16LE(2, 4);
    gh.writeUInt16LE(4, 6);
    gh.writeUInt32LE(65535, 16);
    gh.writeUInt32LE(1, 20);
    // Packet 1: 4-byte Ethernet frame
    const ph1 = Buffer.alloc(16);
    ph1.writeUInt32LE(1700000000, 0);
    ph1.writeUInt32LE(4, 8);
    ph1.writeUInt32LE(4, 12);
    const shortFrame = Buffer.from([1, 2, 3, 4]);
    // Packet 2: IPv4 with IHL=0 (malformed) claiming proto=6 (TCP)
    const badIpFrame = Buffer.alloc(14 + 40, 0);
    badIpFrame.writeUInt16BE(0x0800, 12);
    badIpFrame[14] = 0x40; // IHL=0
    badIpFrame[14 + 9] = 6;
    const ph2 = Buffer.alloc(16);
    ph2.writeUInt32LE(1700000001, 0);
    ph2.writeUInt32LE(badIpFrame.length, 8);
    ph2.writeUInt32LE(badIpFrame.length, 12);

    const p = join(DIR, "edge.pcap");
    writeFileSync(p, Buffer.concat([gh, ph1, shortFrame, ph2, badIpFrame]));
    const streamRes = await pcapAkislar(p);
    assert.equal(streamRes.ok, true);
    const invRes = reaplus_pcap_packets(p);
    assert.equal(invRes.ok, true);
    assert.equal(invRes.details.packets[0].family, "Ethernet");
    assert.equal(invRes.details.packets[1].family, "IPv4");
    assert.equal(invRes.details.packets[1].src_port, null);
  });

  it("Flutter detects real Dart snapshot magic f5f5dcdc inside libapp.so ELF", () => {
    const elf = Buffer.alloc(256, 0);
    elf[0] = 0x7f; elf[1] = 0x45; elf[2] = 0x4c; elf[3] = 0x46;
    Buffer.from("kDartVmSnapshotData\0kDartIsolateSnapshotData\0product\0").copy(elf, 64);
    Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]).copy(elf, 160);
    elf.writeUInt32LE(2, 160 + 12); // Snapshot kind
    const p = join(DIR, "libapp.so");
    writeFileSync(p, elf);
    const hdr = reaplus_flutter_aot_header(p);
    assert.equal(hdr.ok, true);
    assert.equal(hdr.details.magic, "f5f5dcdc");
    assert.equal(hdr.details.magic_kind, "dart_snapshot_f5f5dcdc");
    const snap = reaplus_flutter_snapshot(p);
    assert.equal(snap.ok, true);
    assert.ok(snap.details.build_identity.aot_header !== null);
  });

  it("ReleaseExposure reports no_exposure_observed_in_assessed_checks honestly (null on empty dir, true on clean, false on finding)", () => {
    const emptyDir = join(DIR, "empty-rel");
    mkdirSync(emptyDir);
    const r0 = reaplus_release_exposure({ path: emptyDir });
    assert.equal(r0.ok, true);
    assert.equal(r0.details.no_exposure_observed_in_assessed_checks, null);

    const rClean = reaplus_release_exposure({ text: "hello world" });
    assert.equal(rClean.ok, true);
    assert.equal(rClean.details.no_exposure_observed_in_assessed_checks, true);

    const rHit = reaplus_release_exposure({ text: "api_key=1234" });
    assert.equal(rHit.ok, true);
    assert.equal(rHit.details.no_exposure_observed_in_assessed_checks, false);
  });

  it("UEFI skips stray early _FVH bytes before a real Firmware Volume header", () => {
    const buf = Buffer.alloc(256, 0);
    Buffer.from("_FVH", "ascii").copy(buf, 4); // stray at offset 4 (< 40)
    // Real FV starting at offset 64 -> _FVH at 64 + 40 = 104
    const volStart = 64;
    buf.writeBigUInt64LE(128n, volStart + 32);
    Buffer.from("_FVH", "ascii").copy(buf, volStart + 40);
    buf.writeUInt16LE(72, volStart + 48);
    const p = join(DIR, "stray-fvh.fd");
    writeFileSync(p, buf);
    const r = reaplus_uefi_inspect(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.volumes.length, 1);
    assert.equal(r.details.volumes[0].offset, volStart);
  });

  it("DTB cursor advances by byte length for multi-byte UTF-8 node names", () => {
    const nameBytes = Buffer.from("çğ\0", "utf8"); // 4 UTF-8 bytes + NUL = 5 bytes -> padded to 8
    const pad1 = Buffer.alloc(8 - nameBytes.length, 0);
    const childBytes = Buffer.from("child\0", "utf8"); // 6 bytes -> padded to 8
    const pad2 = Buffer.alloc(8 - childBytes.length, 0);
    const tok = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n, 0); return b; };
    const struct = Buffer.concat([tok(1), nameBytes, pad1, tok(1), childBytes, pad2, tok(2), tok(2), tok(9)]);
    const total = 40 + struct.length;
    const hdr = Buffer.alloc(40, 0);
    hdr.writeUInt32BE(0xd00dfeed, 0);
    hdr.writeUInt32BE(total, 4);
    hdr.writeUInt32BE(40, 8);
    hdr.writeUInt32BE(total, 12);
    hdr.writeUInt32BE(17, 20);
    hdr.writeUInt32BE(0, 32);
    hdr.writeUInt32BE(struct.length, 36);
    const p = join(DIR, "utf8.dtb");
    writeFileSync(p, Buffer.concat([hdr, struct]));
    const r = reaplus_devicetree_inspect(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.truncated, false);
    assert.deepEqual(r.details.nodes, ["çğ", "child"]);
  });

  it("XAR PKG parser preserves nested <file> entries inside directories", () => {
    const xml = Buffer.from(
      '<xar><toc><file id="1"><name>App.pkg</name><type>directory</type>' +
      '<file id="2"><name>Payload</name><type>file</type><length>42</length></file>' +
      '</file></toc></xar>',
      "utf8",
    );
    const zxml = deflateSync(xml);
    const hdr = Buffer.alloc(28, 0);
    Buffer.from("xar!", "ascii").copy(hdr, 0);
    hdr.writeUInt16BE(28, 4);
    hdr.writeUInt16BE(1, 6);
    hdr.writeBigUInt64BE(BigInt(zxml.length), 8);
    hdr.writeBigUInt64BE(BigInt(xml.length), 16);
    const p = join(DIR, "nested.pkg");
    writeFileSync(p, Buffer.concat([hdr, zxml]));
    const r = reaplus_pkg_inspect(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    const names = r.details.members.map((m) => m.name);
    assert.deepEqual(names, ["App.pkg", "Payload"]);
  });

  it("Mach-O detects arm64e subtype and reaplus_macho_loads rejects Java class magic & truncated FAT", () => {
    // 64-bit LE Mach-O with cputype=0x0100000c (arm64), cpusubtype=0x80000002 (arm64e with PAC flag)
    const m = Buffer.alloc(64, 0);
    m.writeUInt32BE(0xcffaedfe, 0);
    m.writeUInt32LE(0x0100000c, 4);
    m.writeUInt32LE(0x80000002, 8);
    m.writeUInt32LE(2, 12); // MH_EXECUTE
    const p = join(DIR, "arm64e.macho");
    writeFileSync(p, m);
    const info = reaplus_macho_info(p);
    assert.equal(info.ok, true, JSON.stringify(info));
    assert.equal(info.details.arch, "arm64e");

    // Java class file: cafe babe 0000 003d (Java 17)
    const jc = Buffer.alloc(32, 0);
    jc.writeUInt32BE(0xcafebabe, 0);
    jc.writeUInt16BE(0, 4);
    jc.writeUInt16BE(61, 6);
    const jp = join(DIR, "Fake.class");
    writeFileSync(jp, jc);
    const loads = reaplus_macho_loads(jp);
    assert.equal(loads.ok, false);
    assert.match(loads.neden, /Java class/i);
  });

  it("parseRizinJson skips [x] log lines and reaplus_r2_esil rejects invalid step count", () => {
    const out = "[x] Analyze all flags starting with sym. and entry0\n[x] Analyze function calls\n[{\"name\":\"main\",\"offset\":4096}]\n";
    const parsed = parseRizinJson(out);
    assert.equal(Array.isArray(parsed), true);
    assert.equal(parsed[0].name, "main");

    const dummy = join(DIR, "dummy.bin");
    writeFileSync(dummy, Buffer.from("x"));
    const badEsil = reaplus_r2_esil(dummy, "0x1000", -5);
    assert.equal(badEsil.ok, false);
  });

  it("PdbReader formats SymSrv age in uppercase hex for age >= 10", async () => {
    const HAM_BAS = 0x200, HAM_BOY = 0x400;
    const b = Buffer.alloc(HAM_BAS + HAM_BOY, 0);
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    b.write("MZ", 0, "latin1");
    dv.setUint32(0x3c, 64, true);
    b.write("PE\0\0", 64, "latin1");
    const coff = 68, opt = 88;
    dv.setUint16(coff, 0x8664, true);
    dv.setUint16(coff + 2, 1, true);
    dv.setUint16(coff + 16, 240, true);
    dv.setUint16(opt, 0x20b, true);
    dv.setUint32(opt + 108, 16, true);
    const rva2off = (rva) => HAM_BAS + (rva - 0x1000);
    const DBG = 0x1080, RSDS = 0x10a0;
    dv.setUint32(opt + 160, DBG, true);
    dv.setUint32(opt + 164, 28, true);
    const g = rva2off(DBG);
    dv.setUint32(g + 12, 2, true);
    dv.setUint32(g + 16, 36, true);
    dv.setUint32(g + 20, RSDS, true);
    dv.setUint32(g + 24, rva2off(RSDS), true);
    const p = rva2off(RSDS);
    b.write("RSDS", p, "latin1");
    dv.setUint32(p + 20, 12, true); // age = 12 -> 0xC
    b.write("hexage.pdb\0", p + 24, "latin1");
    const sec = opt + 240;
    b.write(".text", sec, "latin1");
    dv.setUint32(sec + 8, 0x200, true);
    dv.setUint32(sec + 12, 0x1000, true);
    dv.setUint32(sec + 16, HAM_BOY, true);
    dv.setUint32(sec + 20, HAM_BAS, true);
    const pePath = join(DIR, "age12.exe");
    writeFileSync(pePath, b);

    let seenUrl = "";
    const res = await reaplus_pdb_indir(pePath, {
      cacheDir: join(DIR, "symcache"),
      serverUrl: "https://symbols.invalid",
      fetchFn: async (url) => {
        seenUrl = url;
        return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
      },
    });
    assert.equal(res.ok, false);
    assert.match(seenUrl, /00000000000000000000000000000000C\/hexage\.pdb$/);
  });
});

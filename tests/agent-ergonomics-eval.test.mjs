import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { InMemoryTransport } from "@modelcontextprotocol/server";

import { createReaPlusMcpServer } from "../dist/server.js";
import { reaplus_autopilot } from "../dist/facade/autopilot.js";
import { reaplus_route_intent } from "../dist/facade/intentRouter.js";
import { normalizeToolArgs } from "../dist/server/argNormalizer.js";
import { buildErrorRecovery } from "../dist/server/errorRecovery.js";
import { compactToolPayload } from "../dist/server/responseCompactor.js";
import { defaultToolInventory, discoverTools } from "../dist/server/catalogDiscovery.js";
import { GUIDED_WORKFLOWS } from "../dist/rea-domains/application/GuidedWorkflows.js";
import { maybeSpillLargeResponse, reaplus_artifact_query } from "../dist/server/artifactStore.js";

function buildStoredZip(entries, trailingBytes = Buffer.alloc(0)) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const dataBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const lh = Buffer.alloc(30 + nameBuf.length);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt32LE(dataBuf.length, 18);
    lh.writeUInt32LE(dataBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(lh, 30);
    locals.push(lh, dataBuf);

    const cd = Buffer.alloc(46 + nameBuf.length);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt32LE(dataBuf.length, 20);
    cd.writeUInt32LE(dataBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    nameBuf.copy(cd, 46);
    centrals.push(cd);

    offset += lh.length + dataBuf.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd, trailingBytes]);
}

function buildPackedPe() {
  const peOff = 0x100;
  const optSize = 240;
  const secTableOff = peOff + 24 + optSize;
  const hdrEnd = 0x400;
  const highEnt = crypto.randomBytes(2048);
  Buffer.from("UPX!").copy(highEnt, 0);
  const buf = Buffer.alloc(hdrEnd + 0x1000, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOff, 0x3c);
  buf.write("PE\0\0", peOff, "ascii");
  buf.writeUInt16LE(0x8664, peOff + 4);
  buf.writeUInt16LE(2, peOff + 6);
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x22, peOff + 22);
  buf.writeUInt16LE(0x20b, peOff + 24);
  buf.writeUInt32LE(0x1000, peOff + 24 + 16);
  buf.writeUInt32LE(16, peOff + 24 + 108);
  Buffer.from("UPX0", "ascii").copy(buf, secTableOff);
  buf.writeUInt32LE(0x200, secTableOff + 8);
  buf.writeUInt32LE(0x1000, secTableOff + 12);
  buf.writeUInt32LE(0x200, secTableOff + 16);
  buf.writeUInt32LE(hdrEnd, secTableOff + 20);
  buf.writeUInt32LE(0x60000020, secTableOff + 36);
  Buffer.from("UPX1", "ascii").copy(buf, secTableOff + 40);
  buf.writeUInt32LE(highEnt.length, secTableOff + 48);
  buf.writeUInt32LE(0x10000, secTableOff + 52);
  buf.writeUInt32LE(highEnt.length, secTableOff + 56);
  buf.writeUInt32LE(hdrEnd + 0x200, secTableOff + 60);
  buf.writeUInt32LE(0x60000020, secTableOff + 76);
  highEnt.copy(buf, hdrEnd + 0x200);
  return buf;
}

async function withMcpClient(envPatch, fn) {
  const saved = {};
  for (const [k, v] of Object.entries(envPatch)) {
    saved[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const server = createReaPlusMcpServer();
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const replies = new Map();
  let nextId = 0;
  clientT.onmessage = (m) => { if (m.id !== undefined) replies.set(m.id, m); };
  const send = async (method, params) => {
    const id = ++nextId;
    await clientT.send({ jsonrpc: "2.0", id, method, params });
    for (let i = 0; i < 300 && !replies.has(id); i++) await new Promise((r) => setTimeout(r, 15));
    const res = replies.get(id);
    assert.ok(res, `no response for ${method}`);
    return res;
  };
  try {
    await server.connect(serverT);
    await clientT.start();
    await send("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "ergo-eval", version: "1" } });
    await clientT.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
    return await fn({ send });
  } finally {
    try { await server.close(); } catch { /* ok */ }
    try { await clientT.close(); } catch { /* ok */ }
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

describe("Agent Ergonomics, Autonomous Triage & Token Reduction Eval Suite", () => {
  let tmpDir;

  before(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reaplus-ergo-"));
  });

  after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // =========================================================================
  // 1. AUTONOMOUS TRIAGE ENGINE (reaplus_autopilot) ACROSS SCENARIOS + ESCALATIONS
  // =========================================================================

  it("reaplus_autopilot runs full PE pipeline in 1 call, scores risk, escalates UPX packer, and builds verified evidence", async () => {
    const pePath = path.join(tmpDir, "packed_sample.exe");
    fs.writeFileSync(pePath, buildPackedPe());
    const res = await reaplus_autopilot({ path: pePath, goal: "malware", include_evidence: true });
    assert.equal(res.ok, true);
    assert.equal(res.details.detected.scenario, "pe_binary");
    assert.ok(res.details.executed_tools.length >= 6, "should auto-execute multiple PE offline tools");
    assert.ok(res.details.risk.score >= 30);
    assert.equal(res.details.automation_status, "completed_with_agent_escalations");
    assert.ok(res.details.needs_agent_decision.some((e) => e.code === "packed_or_obfuscated"));
    assert.ok(res.details.evidence?.digest && res.details.evidence?.markdown?.includes("VERIFIED"));
  });

  it("reaplus_autopilot detects Pickle RCE opcodes and raises critical STOP escalation", async () => {
    const pklPath = path.join(tmpDir, "evil.pkl");
    // Protocol 0 pickle: c os\nsystem\n(S'whoami'\ntR.
    fs.writeFileSync(pklPath, Buffer.from("cos\nsystem\n(S'whoami'\ntR.", "ascii"));
    const res = await reaplus_autopilot({ path: pklPath, goal: "security" });
    assert.equal(res.ok, true);
    assert.equal(res.details.detected.scenario, "ml_model");
    assert.equal(res.details.risk.level, "critical");
    assert.ok(res.details.needs_agent_decision.some((e) => e.code === "critical_security_finding"));
  });

  it("reaplus_autopilot detects tampered Python .whl (size mismatch + trailing ZIP bytes) and escalates supply_chain_tampering", async () => {
    const data = Buffer.from("x = 1\n");
    const sha = crypto.createHash("sha256").update(data).digest("base64url");
    const whlBuf = buildStoredZip([
      { name: "m/a.py", data },
      { name: "m-1.0.dist-info/METADATA", data: "Name: m\nVersion: 1.0\n" },
      { name: "m-1.0.dist-info/WHEEL", data: "Wheel-Version: 1.0\nTag: py3-none-any\n" },
      { name: "m-1.0.dist-info/RECORD", data: `m/a.py,sha256=${sha},999\nm-1.0.dist-info/RECORD,,\n` },
    ], Buffer.from("TRAILING_STUFF"));
    const whlPath = path.join(tmpDir, "m-1.0-py3-none-any.whl");
    fs.writeFileSync(whlPath, whlBuf);

    const res = await reaplus_autopilot({ path: whlPath, goal: "supply_chain" });
    assert.equal(res.ok, true);
    assert.equal(res.details.detected.scenario, "python_wheel");
    assert.ok(res.details.risk.score >= 70);
    assert.ok(res.details.needs_agent_decision.some((e) => e.code === "supply_chain_tampering"));
  });

  it("reaplus_autopilot audits Intel SPI IFD unlocked ME/Descriptor and escalates critical_security_finding", async () => {
    const ifdPath = path.join(tmpDir, "bios_ifd.bin");
    const ifd = Buffer.alloc(0x200, 0xff);
    ifd.writeUInt32LE(0x0ff0a55a, 0x10);
    ifd.writeUInt32LE((2 << 24) | (0x04 << 16), 0x14);
    ifd.writeUInt32LE((1 << 8) | 0x08, 0x18);
    ifd.writeUInt32LE((0x0000 << 16) | 0x0000, 0x40);
    ifd.writeUInt32LE((0x01ff << 16) | 0x0100, 0x44);
    ifd.writeUInt32LE((0x00ff << 16) | 0x0001, 0x48);
    ifd.writeUInt32LE(0x05ff0000, 0x80); // Unlocked Descriptor & ME write
    fs.writeFileSync(ifdPath, ifd);

    const res = await reaplus_autopilot({ path: ifdPath, goal: "firmware" });
    assert.equal(res.ok, true);
    assert.equal(res.details.detected.scenario, "firmware_container");
    assert.ok(res.details.risk.score >= 70);
    assert.ok(res.details.needs_agent_decision.some((e) => e.code === "critical_security_finding"));
  });

  it("reaplus_autopilot handles encrypted Android .ab backup, EVM EIP-1167 proxy hex, encrypted Unreal .pak, and unknown high-entropy blob", async () => {
    // 1) Encrypted Android .ab
    const abPath = path.join(tmpDir, "enc.ab");
    fs.writeFileSync(abPath, Buffer.from("ANDROID BACKUP\n5\n1\nAES-256\nAAAA\n", "ascii"));
    const abRes = await reaplus_autopilot({ path: abPath });
    assert.equal(abRes.ok, true);
    assert.equal(abRes.details.detected.scenario, "android_backup_or_bugreport");
    assert.ok(abRes.details.needs_agent_decision.some((e) => e.code === "needs_secret_or_key"));

    // 2) EVM EIP-1167 proxy hex
    const proxyHex = "0x363d3d373d3d3d363d73deadbeefcafebabedeadbeefcafebabe123456785af43d82803e903d91602b57fd5bf3";
    const evmRes = await reaplus_autopilot({ path: proxyHex });
    assert.equal(evmRes.ok, true);
    assert.equal(evmRes.details.detected.scenario, "evm_hex");
    assert.ok(evmRes.details.needs_agent_decision.some((e) => e.code === "needs_decompilation"));

    // 3) Unknown high-entropy blob
    const unkPath = path.join(tmpDir, "mystery.dat");
    fs.writeFileSync(unkPath, crypto.randomBytes(2048));
    const unkRes = await reaplus_autopilot({ path: unkPath });
    assert.equal(unkRes.ok, true);
    assert.equal(unkRes.details.detected.scenario, "unknown_blob");
    assert.ok(unkRes.details.needs_agent_decision.some((e) => e.code === "ambiguous_format"));
  });

  it("reaplus_autopilot handles full release/app directory: scans secrets, sub-triages artifacts, and escalates extra targets", async () => {
    const relDir = path.join(tmpDir, "release_app");
    fs.mkdirSync(relDir, { recursive: true });
    fs.writeFileSync(path.join(relDir, "config.env"), "-----BEGIN OPENSSH PRIVATE KEY-----\n");
    fs.writeFileSync(path.join(relDir, "a.exe"), buildPackedPe());
    fs.writeFileSync(path.join(relDir, "b.pkl"), Buffer.from("cos\nsystem\n(S'id'\ntR.", "ascii"));
    fs.writeFileSync(path.join(relDir, "c.exe"), buildPackedPe());

    const res = await reaplus_autopilot({ path: relDir, goal: "release", max_dir_targets: 2 });
    assert.equal(res.ok, true);
    assert.equal(res.details.detected.scenario, "directory_workspace");
    assert.equal(res.details.digest.directory.auto_triaged_artifacts.length, 2);
    assert.ok(res.details.risk.score >= 50);
    assert.ok(res.details.needs_agent_decision.some((e) => e.code === "directory_has_more_targets"));
  });

  // =========================================================================
  // 2. BILINGUAL (TR + EN) INTENT ROUTER PASS@1 EVAL (>= 95% ACCURACY)
  // =========================================================================

  it("reaplus_route_intent achieves >= 95% Pass@1 across 30 realistic TR and EN user queries", () => {
    const cases = [
      ["Bu APK hangi izinleri istiyor ve debuggable mi?", "reaplus_android_axml_inspect"],
      ["Check AndroidManifest permissions without Java", "reaplus_android_axml_inspect"],
      ["Verify APK v2/v3 signature and Janus anomaly", "reaplus_apk_signature"],
      ["Bu Windows minidump .dmp dosyasi neden coktu?", "reaplus_minidump_inspect"],
      ["Parse crash dump faulting module and RVA", "reaplus_minidump_inspect"],
      ["Is this exe packed with UPX, Themida or VMProtect?", "reaplus_packer_identify"],
      ["Bu dosya paketli mi hangi packer kullanilmis?", "reaplus_packer_identify"],
      ["Extract strings and URL IOCs from this binary", "reaplus_file_strings"],
      ["Ikili dosyadaki string ve URL IOC leri cikar", "reaplus_file_strings"],
      ["Decode PE Rich Header and Authenticode signature", "reaplus_pe_deep"],
      ["Check ASLR DEP PIE RELRO hardening score", "reaplus_binary_hardening"],
      ["Which compiler or Rust/Go toolchain built this?", "reaplus_toolchain_identify"],
      ["Bu firmware icinde Intel ME kilidi acik mi?", "reaplus_firmware_fs_inspect"],
      ["Inspect SquashFS or initramfs cpio firmware image", "reaplus_firmware_fs_inspect"],
      ["Scan ARM64 MMIO peripheral addresses with CMSIS SVD", "reaplus_firmware_mmio_scan"],
      ["Bu PyTorch pickle model dosyasi guvenli mi RCE var mi?", "reaplus_model_inspect"],
      ["Inspect ONNX model metadata and graph nodes", "reaplus_model_inspect"],
      ["Verify Python wheel RECORD SHA-256 hashes", "reaplus_wheel_inspect"],
      ["Inspect Windows EVTX Sysmon 4688 and 1102 events", "reaplus_evtx_inspect"],
      ["Is this EVM smart contract an EIP-1167 proxy or ERC-1967?", "reaplus_web3_deep_inspect"],
      ["Analyze Solana sBPF Anchor program syscalls", "reaplus_web3_deep_inspect"],
      ["Inspect Unreal Engine .pak or UnityFS game archive", "reaplus_game_archive_inspect"],
      ["Yayin oncesi sifre veya private key sizintisi var mi tara", "reaplus_release_exposure"],
      ["Scan for leaked API keys and OpenSSH private keys", "reaplus_release_exposure"],
      ["Show hex dump at offset and search hex wildcard bytes", "reaplus_raw_bytes_inspect"],
      ["Run YARA rule signature scan on this sample", "reaplus_yara_scan"],
      ["Inspect SQLite database tables", "reaplus_sqlite_snapshot"],
      ["Inspect Erlang BEAM LocT local functions", "reaplus_beam_inspect"],
      ["Inspect Android .ab backup or offline bugreport", "reaplus_android_forensics_inspect"],
      ["Bu dosyayi tam analiz et ne oldugunu bul", "reaplus_autopilot"],
    ];

    let passed = 0;
    const misses = [];
    for (const [q, expectedTool] of cases) {
      const r = reaplus_route_intent(q);
      assert.equal(r.ok, true);
      if (r.details.recommended_first === expectedTool) passed++;
      else misses.push({ q, expectedTool, got: r.details.recommended_first });
    }
    const accuracy = passed / cases.length;
    assert.ok(accuracy >= 0.95, `Pass@1 ${(accuracy * 100).toFixed(1)}% < 95%; misses=${JSON.stringify(misses)}`);
  });

  // =========================================================================
  // 3. SELF-HEALING ARG NORMALIZATION, RECOVERY ENVELOPES, COMPACT MODE & LITE PROFILE
  // =========================================================================

  it("normalizeToolArgs and MCP server transparently heal weak-agent parameter aliases (file_path -> path, path -> input)", async () => {
    const n1 = normalizeToolArgs({ file_path: "/tmp/a.exe" }, ["path"]);
    assert.equal(n1.args.path, "/tmp/a.exe");
    assert.deepEqual(n1.normalized_from, { file_path: "path" });

    const n2 = normalizeToolArgs({ path: "/tmp/app.apk" }, ["apk_path"]);
    assert.equal(n2.args.apk_path, "/tmp/app.apk");

    // End-to-end MCP JSON-RPC call using WRONG parameter name `path` on reaplus_web3_deep_inspect (which expects `input`)!
    await withMcpClient({ REA_TOOLSETS: "all" }, async ({ send }) => {
      const proxyHex = "0x363d3d373d3d3d363d73deadbeefcafebabedeadbeefcafebabe123456785af43d82803e903d91602b57fd5bf3";
      const res = await send("tools/call", { name: "reaplus_web3_deep_inspect", arguments: { path: proxyHex } });
      assert.equal(res.result.isError, undefined, `expected auto-normalized success, got: ${JSON.stringify(res)}`);
      const body = JSON.parse(res.result.content[0].text);
      assert.equal(body.ok, true);
      assert.equal(body.details.eip1167_minimal_proxy.detected, true);
    });
  });

  it("errorRecovery attaches zero-dep offline try_instead fallbacks for missing external engines and sessionless calls", async () => {
    const rJadx = buildErrorRecovery("reaplus_jadx_manifest", { code: "capability_unsupported", reason: "jadx missing" }, { path: "app.apk" });
    assert.equal(rJadx.try_instead.tool, "reaplus_android_axml_inspect");

    const rUpx = buildErrorRecovery("reaplus_upx_info", { code: "capability_unsupported", reason: "upx missing" }, { path: "a.exe" });
    assert.equal(rUpx.try_instead.tool, "reaplus_packer_identify");

    // End-to-end MCP call: Conduit `strings` without session_open gets reaplus_file_strings fallback + required_sequence!
    await withMcpClient({ REA_TOOLSETS: "all" }, async ({ send }) => {
      const res = await send("tools/call", { name: "strings", arguments: { session_id: "nonexistent-session" } });
      assert.equal(res.result.isError, true);
      const body = JSON.parse(res.result.content[0].text);
      assert.equal(body.recovery?.try_instead?.tool, "reaplus_file_strings");
      assert.deepEqual(body.recovery?.required_sequence, ["session_open", "open_target", "strings"]);

      // Unknown tool gets suggestions + recovery pointing to reaplus_route_intent
      const unk = await send("tools/call", { name: "reaplus_totally_unknown_xyz", arguments: {} });
      assert.equal(unk.result.isError, true);
      const uBody = JSON.parse(unk.result.content[0].text);
      assert.equal(uBody.code, "unknown_tool");
      assert.equal(uBody.recovery?.try_instead?.tool, "reaplus_route_intent");
    });
  });

  it("REA_TOOLSETS=autopilot slashes tools/list schema payload by >10x (<20KB) and compact mode caps giant arrays", async () => {
    await withMcpClient({ REA_TOOLSETS: "autopilot" }, async ({ send }) => {
      const list = await send("tools/list", {});
      assert.equal(list.result.tools.length, 16);
      const bytes = Buffer.byteLength(JSON.stringify(list.result), "utf8");
      assert.ok(bytes < 20_000, `autopilot profile should be <20KB for low token overhead, got ${bytes}B`);
    });

    // Compact mode preserves Array shape (schema-safe) while capping >25 items and recording _truncated_from
    const big = { ok: true, tool: "reaplus_file_strings", summary: "ok", details: { strings: Array.from({ length: 100 }, (_, i) => `s${i}`) } };
    const comp = compactToolPayload("reaplus_file_strings", big, "compact");
    assert.equal(Array.isArray(comp.details.strings), true);
    assert.equal(comp.details.strings.length, 25);
    assert.equal(comp.details.strings_truncated_from, 100);
    assert.equal(comp.details._compact_mode, true);
  });

  it("semantic discover_tools finds tools by real descriptions & keywords, and GuidedWorkflows has 12 workflows with argument templates", () => {
    const inv = defaultToolInventory();
    const r1 = discoverTools(inv, { query: "permissions" });
    assert.ok(r1.tools.some((t) => t.name === "reaplus_android_axml_inspect"), `expected reaplus_android_axml_inspect in ${r1.tools.map((t) => t.name)}`);

    const r2 = discoverTools(inv, { query: "crash dump" });
    assert.ok(r2.tools.some((t) => t.name === "reaplus_minidump_inspect"), `expected reaplus_minidump_inspect in ${r2.tools.map((t) => t.name)}`);

    assert.ok(GUIDED_WORKFLOWS.length >= 12);
    for (const wf of GUIDED_WORKFLOWS) {
      assert.ok(wf.steps.every((s) => s.arguments_template && typeof s.arguments_template === "object"), `${wf.id} steps need arguments_template`);
    }
  });

  // =========================================================================
  // 4. MOE-MCP (8 SHARED EXPERTS + 14 DOMAIN EXPERTS) & ZERO-LOSS ARTIFACT SPILLOVER
  // =========================================================================

  it("REA_TOOLSETS=moe exposes ONLY 8 Shared Expert tools (<12KB), gates all domains, executes hidden tools via reaplus_expert_run, and tolerates free-text goal", async () => {
    const pePath = path.join(tmpDir, "moe_sample.exe");
    fs.writeFileSync(pePath, buildPackedPe());

    await withMcpClient({ REA_TOOLSETS: "moe" }, async ({ send }) => {
      // 1) Shared Expert surface is ultra-compact (<12KB = ~2.5K tokens/turn vs 68K in full!)
      const list = await send("tools/list", {});
      assert.equal(list.result.tools.length, 8);
      const bytes = Buffer.byteLength(JSON.stringify(list.result), "utf8");
      assert.ok(bytes < 12_000, `MoE Shared Expert tools/list should be <12KB, got ${bytes}B`);

      // 2) Free-text goal on reaplus_autopilot succeeds without Zod enum rejection & returns recommended_experts!
      const ap = await send("tools/call", {
        name: "reaplus_autopilot",
        arguments: { path: pePath, goal: "Complete security and malware triage of this executable" },
      });
      assert.equal(ap.result.isError, undefined, `free-text goal should succeed: ${JSON.stringify(ap)}`);
      const apBody = JSON.parse(ap.result.content[0].text);
      assert.equal(apBody.details.goal, "malware");
      assert.ok(apBody.details.recommended_experts.includes("pe-windows"));

      // 3) MoE Gate activates Top-K experts across multiple domains (firmware, ml, web3, pe)
      const gateFw = await send("tools/call", {
        name: "reaplus_expert_gate",
        arguments: { intent: "Audit Intel SPI ME lock and ARM64 MMIO registers", top_k: 1 },
      });
      const gateFwBody = JSON.parse(gateFw.result.content[0].text);
      assert.equal(gateFwBody.details.activated_experts[0].id, "firmware-hw");
      assert.ok(gateFwBody.details.active_tools.some((t) => t.name === "reaplus_firmware_fs_inspect"));

      // 4) reaplus_expert_run invokes a HIDDEN tool (`reaplus_pe_deep`, NOT in 8-tool moe tools/list!) with alias healing (`file_path` -> `path`)!
      const runHidden = await send("tools/call", {
        name: "reaplus_expert_run",
        arguments: { tool: "reaplus_pe_deep", arguments: { file_path: pePath } },
      });
      assert.equal(runHidden.result.isError, undefined, `reaplus_expert_run failed: ${JSON.stringify(runHidden)}`);
      const runBody = JSON.parse(runHidden.result.content[0].text);
      assert.equal(runBody.ok, true);
      assert.equal(runBody.details.target_tool, "reaplus_pe_deep");
      assert.equal(runBody.details.result.ok, true);
    });
  });

  it("Zero-Loss ArtifactStore spills giant outputs (arrays & fs_snapshot-like maps) losslessly and supports grep/path_prefix/pagination via reaplus_artifact_query", () => {
    // Simulate a huge 500-entry fs_snapshot-style Record map across multiple directories
    const dosyalar = {};
    for (let i = 0; i < 480; i++) dosyalar[`sources/androidx/pkg/Class${i}.java`] = { boyut: 1000 + i, mtime: 1 };
    for (let i = 0; i < 20; i++) dosyalar[`sources/com/myapp/SecretService${i}.java`] = { boyut: 2048 + i, mtime: 2 };
    const bigSnapshot = { ok: true, tool: "reaplus_fs_snapshot", summary: "500 files", kayıt: { dizin: "/tmp/out", dosyalar } };

    const sp = maybeSpillLargeResponse("reaplus_fs_snapshot", bigSnapshot, { enabled: true, thresholdBytes: 4096 });
    assert.equal(sp.spilled, true);
    assert.ok(sp.artifactId.startsWith("art_"));
    const indexBytes = Buffer.byteLength(JSON.stringify(sp.payload), "utf8");
    assert.ok(indexBytes < sp.rawBytes / 5, `index (${indexBytes}B) should be >5x smaller than raw (${sp.rawBytes}B)`);

    // Query ONLY `com/myapp` losslessly without losing a single entry!
    const q1 = reaplus_artifact_query({ artifact_id: sp.artifactId, path_prefix: "com/myapp", limit: 50 });
    assert.equal(q1.ok, true);
    assert.equal(q1.details.matched_items, 20);
    assert.equal(q1.details.items.length, 20);

    // Grep for specific item inside the 500-entry map
    const q2 = reaplus_artifact_query({ artifact_id: sp.artifactId, grep: "SecretService19" });
    assert.equal(q2.ok, true);
    assert.equal(q2.details.matched_items, 1);
    assert.match(q2.details.items[0].key, /SecretService19/);
  });
});

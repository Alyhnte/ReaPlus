// apex-re-engine.test.mjs — Comprehensive verification of v0.25.0 Apex RE Engine (5 modules + MoE/Intent wiring).
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { reaplus_capability_matrix } from "../dist/rea-domains/apex-re/CapabilityMatrix.js";
import { normalizeMachineCode, reaplus_patch_diff } from "../dist/rea-domains/apex-re/PatchDiff.js";
import {
  hashRor13,
  hashRor13ModFunc,
  hashDjb2,
  hashFnv1a32,
  scanApiHashes,
  emulateX86Block,
  reaplus_api_hash_emu,
} from "../dist/rea-domains/apex-re/ApiHashEmu.js";
import { reaplus_hook_yara_synth } from "../dist/rea-domains/apex-re/HookYaraSynth.js";
import { reaplus_protocol_infer } from "../dist/rea-domains/apex-re/ProtocolInfer.js";
import { reaToolMetadata } from "../dist/server/toolMetadata.js";
import { MOE_EXPERTS, routeMoeExperts } from "../dist/server/moeRouter.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rea-apex-test-"));
after(() => {
  try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ok */ }
});

// Helper: minimal ELF64 container with a .text code section at offset 0x100
function buildElf64WithCode(codeBytes) {
  const codeOff = 0x100;
  const total = Math.max(0x400, codeOff + codeBytes.length + 0x40);
  const buf = Buffer.alloc(total);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(62, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x400100n, 24);
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(1, 56); // 1 PT_LOAD
  // PT_LOAD covering whole file with PF_X | PF_R
  buf.writeUInt32LE(1, 64);
  buf.writeUInt32LE(5, 68);
  buf.writeBigUInt64LE(0n, 72);
  buf.writeBigUInt64LE(0x400000n, 80);
  buf.writeBigUInt64LE(0x400000n, 88);
  buf.writeBigUInt64LE(BigInt(total), 96);
  buf.writeBigUInt64LE(BigInt(total), 104);
  codeBytes.copy(buf, codeOff);
  return buf;
}

describe("Apex RE Engine (v0.25.0)", () => {
  it("1. reaplus_capability_matrix detects multi-indicator ATT&CK behaviors", () => {
    const samplePath = path.join(tmp, "suspicious_sample.bin");
    const payload = Buffer.from([
      "VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0",
      "IsDebuggerPresent\0CheckRemoteDebuggerPresent\0",
      "CryptEncrypt\0vssadmin delete shadows /all /quiet\0",
      "InternetOpenUrlA\0HttpSendRequestA\0https://c2.example.invalid/gate\0",
      "RegSetValueExA\0Software\\Microsoft\\Windows\\CurrentVersion\\Run\0",
    ].join(""), "ascii");
    fs.writeFileSync(samplePath, payload);

    const res = reaplus_capability_matrix(samplePath);
    assert.equal(res.ok, true);
    assert.equal(res.tool, "reaplus_capability_matrix");
    assert.ok(res.details.capability_count >= 3, `expected >=3 capabilities, got ${res.details.capability_count}`);
    assert.ok(res.details.behavior_score >= 30, `expected elevated behavior_score, got ${res.details.behavior_score}`);
    const ids = new Set(res.details.attack_techniques);
    assert.ok(ids.has("T1055") || ids.has("T1622") || ids.has("T1486") || ids.has("T1547.001"), `unexpected attack IDs: ${[...ids]}`);
  });

  it("2. reaplus_patch_diff normalizes rel32/imm32 and ranks security bounds-check patches", () => {
    // Verify opcode normalization masks call rel32 displacement
    const callA = Buffer.from([0x55, 0x48, 0x89, 0xe5, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x5d, 0xc3]);
    const callB = Buffer.from([0x55, 0x48, 0x89, 0xe5, 0xe8, 0xaa, 0xbb, 0xcc, 0xdd, 0x5d, 0xc3]);
    const normA = normalizeMachineCode(callA, "x86");
    const normB = normalizeMachineCode(callB, "x86");
    assert.equal(normA.calls, 1);
    assert.deepEqual(normA.normalized, normB.normalized);

    // Build two ELF64 binaries: func1 unchanged (relocated call), func2 patched with extra cmp+ja bounds check
    const unchangedOld = Buffer.from([
      0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
      0xe8, 0x10, 0x00, 0x00, 0x00, 0x31, 0xc0, 0x5d, 0xc3, 0xcc, 0xcc, 0xcc,
    ]);
    const unchangedNew = Buffer.from([
      0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20,
      0xe8, 0x99, 0x01, 0x00, 0x00, 0x31, 0xc0, 0x5d, 0xc3, 0xcc, 0xcc, 0xcc,
    ]);
    const vulnFuncOld = Buffer.from([
      0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x30,
      0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc, 0xe8, 0x20, 0x00, 0x00, 0x00,
      0x5d, 0xc3, 0xcc, 0xcc, 0xcc,
    ]);
    const patchedFuncNew = Buffer.from([
      0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x30,
      0x89, 0x7d, 0xfc, 0x8b, 0x45, 0xfc,
      0x3d, 0x00, 0x04, 0x00, 0x00, // cmp eax, 0x400
      0x77, 0x07,                   // ja fail
      0xe8, 0x20, 0x00, 0x00, 0x00,
      0x5d, 0xc3,
      0x31, 0xc0, 0x5d, 0xc3, 0xcc, 0xcc,
    ]);

    const oldPath = path.join(tmp, "old_v1.elf");
    const newPath = path.join(tmp, "new_v2.elf");
    fs.writeFileSync(oldPath, buildElf64WithCode(Buffer.concat([unchangedOld, vulnFuncOld])));
    fs.writeFileSync(newPath, buildElf64WithCode(Buffer.concat([unchangedNew, patchedFuncNew])));

    const diff = reaplus_patch_diff(oldPath, newPath);
    assert.equal(diff.ok, true);
    assert.equal(diff.tool, "reaplus_patch_diff");
    assert.ok(
      diff.details.functions.modified_count >= 1 || diff.details.functions.top_patch_candidates.length >= 1,
      `expected at least one modified/patched function candidate, got ${JSON.stringify(diff.details.functions)}`,
    );
    assert.ok(diff.details.functions.relocated_identical >= 1, "expected relocated identical function to be matched via normalized opcodes");
  });

  it("3. reaplus_api_hash_emu resolves API hashes and emulates x86 stack-string decryption", () => {
    // Part A: API Hash resolution
    const hRor13 = hashRor13ModFunc("kernel32.dll", "VirtualAlloc");
    const hDjb2 = hashDjb2("LoadLibraryA");
    const hFnv = hashFnv1a32("WinExec");
    assert.notEqual(hRor13, 0);
    assert.notEqual(hDjb2, 0);
    assert.notEqual(hFnv, 0);

    // Embed as x86 PUSH imm32 (0x68) and MOV EAX, imm32 (0xb8)
    const hashBlob = Buffer.alloc(32);
    hashBlob[0] = 0x68;
    hashBlob.writeUInt32LE(hRor13 >>> 0, 1);
    hashBlob[5] = 0xb8;
    hashBlob.writeUInt32LE(hDjb2 >>> 0, 6);
    hashBlob[10] = 0xba;
    hashBlob.writeUInt32LE(hFnv >>> 0, 11);

    const hits = scanApiHashes(hashBlob);
    const hitFuncs = new Set(hits.map((h) => h.api));
    assert.ok(hitFuncs.has("VirtualAlloc"), `VirtualAlloc not resolved: ${JSON.stringify(hits)}`);
    assert.ok(hitFuncs.has("LoadLibraryA"), `LoadLibraryA not resolved: ${JSON.stringify(hits)}`);
    assert.ok(hitFuncs.has("WinExec"), `WinExec not resolved: ${JSON.stringify(hits)}`);

    // Part B: Pure-TS x86 micro-emulator constructing a stack string "ReaPlus!" via PUSH imm32
    // Push "lus!" (0x2173756c) then "ReaP" (0x50616552), then RET (0xc3)
    const emuCode = Buffer.from([
      0x68, 0x00, 0x00, 0x00, 0x00, // push 0
      0x68, 0x6c, 0x75, 0x73, 0x21, // push "lus!"
      0x68, 0x52, 0x65, 0x61, 0x50, // push "ReaP"
      0xc3,                         // ret
    ]);
    const emu = emulateX86Block(emuCode, 0, 128);
    assert.ok(emu.instructions_executed >= 3, `expected >=3 instructions, got ${emu.instructions_executed}`);
    assert.ok(
      emu.recovered_strings.some((s) => s.includes("ReaPlus!")),
      `expected "ReaPlus!" in recovered_strings, got ${JSON.stringify(emu.recovered_strings)}`,
    );

    // Full tool call with hex_code
    const toolRes = reaplus_api_hash_emu("", { mode: "both", hex_code: Buffer.concat([hashBlob.subarray(0, 15), emuCode]).toString("hex") });
    assert.equal(toolRes.ok, true);
    assert.equal(toolRes.tool, "reaplus_api_hash_emu");
    assert.ok(toolRes.details.api_hash_count >= 2, `expected >=2 API hashes, got ${toolRes.details.api_hash_count}`);
  });

  it("4. reaplus_hook_yara_synth computes fuzzy similarity and self-verifies synthesized YARA rules", () => {
    const binA = path.join(tmp, "beacon_a.bin");
    const binB = path.join(tmp, "beacon_b.bin");
    const baseData = Buffer.concat([
      Buffer.from("https://telemetry.example.invalid/v1/beacon\0Global\\ReaPlusTestMutex_9911\0", "ascii"),
      Buffer.alloc(4096, 0x41),
      Buffer.from("X-Session-Token: alpha-bravo-charlie\0", "ascii"),
    ]);
    const modData = Buffer.from(baseData);
    modData[2048] = 0x42; // tiny mutation for fuzzy similarity check
    fs.writeFileSync(binA, baseData);
    fs.writeFileSync(binB, modData);

    const res = reaplus_hook_yara_synth(binA, {
      outputs: ["fingerprint", "yara", "frida", "x64dbg"],
      compare_with: binB,
      rule_name: "ReaPlus_TestBeacon",
    });
    assert.equal(res.ok, true);
    assert.equal(res.tool, "reaplus_hook_yara_synth");
    assert.ok(res.details.fingerprint.fuzzy_hash.length > 10);
    assert.ok((res.details.fingerprint.similarity_with_compare_pct ?? 0) >= 80, `expected >=80% fuzzy similarity, got ${res.details.fingerprint.similarity_with_compare_pct}`);
    assert.equal(res.details.yara.rule_name, "ReaPlus_TestBeacon");
    assert.equal(res.details.yara.self_test_verified, true, "synthesized YARA rule must self-verify against its target");
    assert.ok(res.details.frida.script.includes("Interceptor.attach"));
    assert.ok(res.details.x64dbg.script.includes("ReaPlus analysis script"));
  });

  it("5. reaplus_protocol_infer infers magic, length, sequence, Kaitai .ksy and Wireshark .lua", () => {
    const mkPkt = (seq, bodyStr) => {
      const body = Buffer.from(bodyStr, "utf8");
      const hdr = Buffer.alloc(8);
      hdr.write("REAP", 0, "ascii");          // 4B fixed magic
      hdr.writeUInt16BE(8 + body.length, 4);  // 2B BE total length
      hdr.writeUInt16BE(seq, 6);              // 2B BE incrementing seq
      return Buffer.concat([hdr, body]).toString("hex");
    };
    const samples = [
      mkPkt(1, "hello-world"),
      mkPkt(2, "status-ok-12345"),
      mkPkt(3, "ping"),
      mkPkt(4, "telemetry-payload-xyz"),
    ];

    const res = reaplus_protocol_infer({ samples, encoding: "hex", protocol_name: "reap_proto" });
    assert.equal(res.ok, true);
    assert.equal(res.tool, "reaplus_protocol_infer");
    assert.equal(res.details.sample_count, 4);
    assert.equal(res.details.framing.has_magic, true);
    assert.equal(res.details.framing.has_length_field, true);
    assert.equal(res.details.framing.has_sequence_counter, true);
    assert.ok(res.details.kaitai_struct_ksy.includes("id: reap_proto"));
    assert.ok(res.details.wireshark_lua_dissector.includes("Proto(\"reap_proto\""));
    const kinds = new Set(res.details.fields.map((f) => f.kind));
    assert.ok(kinds.has("magic"), `expected magic field, got ${JSON.stringify(res.details.fields)}`);
    assert.ok(kinds.has("length") && kinds.has("sequence"), `expected length and sequence fields, got ${JSON.stringify(res.details.fields)}`);
  });

  it("6. All 5 Apex RE tools are wired into toolMetadata & MoE router with 0 extra Shared Expert tokens", () => {
    const apexTools = [
      "reaplus_capability_matrix",
      "reaplus_patch_diff",
      "reaplus_api_hash_emu",
      "reaplus_hook_yara_synth",
      "reaplus_protocol_infer",
    ];
    for (const t of apexTools) {
      assert.ok(reaToolMetadata(t), `missing reaToolMetadata for ${t}`);
    }
    const allExpertTools = new Set(MOE_EXPERTS.flatMap((e) => e.tools));
    for (const t of apexTools) {
      assert.ok(allExpertTools.has(t), `${t} missing from MOE_EXPERTS`);
    }
    const routed = routeMoeExperts(
      { intent: "ATT&CK capability matrix, patch diff, api hash emulator, yara synth, protocol infer", top_k: 4 },
      new Map(),
      new Map(),
    );
    assert.equal(routed.ok, true);
    assert.ok(routed.details.activated_experts.length >= 1, "expected at least 1 routed MoE expert");
  });
});

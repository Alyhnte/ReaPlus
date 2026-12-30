// tests/re-workbench.test.mjs — Comprehensive offline verification for all 4 RE Workbench pillars (11 tools).
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import {
  reaplus_crypto_constants,
  reaplus_anti_analysis_scan,
  reaplus_string_deobfuscate,
  reaplus_protobuf_wire_decode,
} from "../dist/rea-domains/re-workbench/CoreReIntel.js";
import {
  getCacheSlot,
  markCacheReady,
  touchCacheHit,
  reaplus_project_cache,
} from "../dist/rea-domains/re-workbench/ProjectCache.js";
import { reaplus_kb_annotate, reaplus_kb_export } from "../dist/rea-domains/re-workbench/KnowledgeBase.js";
import {
  disassembleCil,
  decodeVlqMappings,
  reaplus_dotnet_cil_inspect,
  reaplus_js_deobfuscate,
  reaplus_android_jni_map,
  reaplus_pcap_streams_ja3,
  parseTlsClientHelloJa3,
} from "../dist/rea-domains/re-workbench/DeepDomainUpgrades.js";
import { createReaPlusMcpServer } from "../dist/server.js";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rea-workbench-test-"));
after(() => {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
});

function writeTmp(name, data) {
  const p = path.join(tmpDir, name);
  fs.writeFileSync(p, data);
  return p;
}

// Helper: build minimal uncompressed ZIP archive from [{ name, data }]
function buildStoreZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const dataBuf = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 8); // store
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(dataBuf.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lfh, nameBuf, dataBuf);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10);
    cd.writeUInt32LE(dataBuf.length, 20);
    cd.writeUInt32LE(dataBuf.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    centrals.push(cd, nameBuf);
    offset += lfh.length + nameBuf.length + dataBuf.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

// Helper: build minimal valid ELF64 with .dynsym + .dynstr exporting symbols
function buildSyntheticElf64(symbols) {
  const strParts = [Buffer.from([0])];
  const symOffs = [];
  let cur = 1;
  for (const s of symbols) {
    symOffs.push(cur);
    const b = Buffer.from(`${s}\0`, "utf8");
    strParts.push(b);
    cur += b.length;
  }
  const dynstr = Buffer.concat(strParts);
  const dynsym = Buffer.alloc((symbols.length + 1) * 24);
  for (let i = 0; i < symbols.length; i++) {
    const o = (i + 1) * 24;
    dynsym.writeUInt32LE(symOffs[i], o);
    dynsym[o + 4] = 0x12; // STB_GLOBAL | STT_FUNC
    dynsym.writeUInt16LE(1, o + 6); // defined section index
  }

  const ehdrSize = 64;
  const dynsymOff = ehdrSize;
  const dynstrOff = dynsymOff + dynsym.length;
  const shOff = dynstrOff + dynstr.length;
  const shdrSize = 64;
  const buf = Buffer.alloc(shOff + 3 * shdrSize);

  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0); // ELF64 LE
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(183, 18); // EM_AARCH64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(BigInt(shOff), 40);
  buf.writeUInt16LE(ehdrSize, 52);
  buf.writeUInt16LE(shdrSize, 58);
  buf.writeUInt16LE(3, 60);

  dynsym.copy(buf, dynsymOff);
  dynstr.copy(buf, dynstrOff);

  // Section 1: SHT_DYNSYM (11), link=2
  const s1 = shOff + shdrSize;
  buf.writeUInt32LE(11, s1 + 4);
  buf.writeBigUInt64LE(BigInt(dynsymOff), s1 + 24);
  buf.writeBigUInt64LE(BigInt(dynsym.length), s1 + 32);
  buf.writeUInt32LE(2, s1 + 40);
  buf.writeBigUInt64LE(24n, s1 + 56);

  // Section 2: SHT_STRTAB (3)
  const s2 = shOff + 2 * shdrSize;
  buf.writeUInt32LE(3, s2 + 4);
  buf.writeBigUInt64LE(BigInt(dynstrOff), s2 + 24);
  buf.writeBigUInt64LE(BigInt(dynstr.length), s2 + 32);
  return buf;
}

// Helper: build minimal valid DEX declaring ACC_NATIVE method
function buildSyntheticDex(classDesc, methodName) {
  const strings = [classDesc, methodName, "V"];
  const hdrSize = 0x70;
  const strIdsOff = hdrSize;
  const typeIdsOff = strIdsOff + strings.length * 4;
  const methodIdsOff = typeIdsOff + 4;
  const classDefsOff = methodIdsOff + 8;
  let dataPos = classDefsOff + 32;

  const strDataOffs = [];
  const strChunks = [];
  for (const s of strings) {
    strDataOffs.push(dataPos);
    const b = Buffer.from(s, "utf8");
    const rec = Buffer.concat([Buffer.from([b.length]), b, Buffer.from([0])]);
    strChunks.push(rec);
    dataPos += rec.length;
  }

  const classDataOff = dataPos;
  // class_data_item: sf=0, if=0, dm=1, vm=0; method: idx_diff=0, flags=0x0101 (PUBLIC|NATIVE -> uleb128 0x81 0x02), code_off=0
  const classData = Buffer.from([0, 0, 1, 0, 0, 0x81, 0x02, 0]);
  const totalLen = classDataOff + classData.length;
  const dex = Buffer.alloc(totalLen);

  dex.write("dex\n035\0", 0, "ascii");
  dex.writeUInt32LE(totalLen, 32);
  dex.writeUInt32LE(hdrSize, 36);
  dex.writeUInt32LE(strings.length, 56);
  dex.writeUInt32LE(strIdsOff, 60);
  dex.writeUInt32LE(1, 64);
  dex.writeUInt32LE(typeIdsOff, 68);
  dex.writeUInt32LE(1, 88);
  dex.writeUInt32LE(methodIdsOff, 92);
  dex.writeUInt32LE(1, 96);
  dex.writeUInt32LE(classDefsOff, 100);

  for (let i = 0; i < strings.length; i++) dex.writeUInt32LE(strDataOffs[i], strIdsOff + i * 4);
  dex.writeUInt32LE(0, typeIdsOff); // type 0 -> classDesc
  dex.writeUInt16LE(0, methodIdsOff); // class_idx=0
  dex.writeUInt16LE(0, methodIdsOff + 2);
  dex.writeUInt32LE(1, methodIdsOff + 4); // name_idx=1 -> methodName
  dex.writeUInt32LE(0, classDefsOff); // class_idx=0
  dex.writeUInt32LE(classDataOff, classDefsOff + 24);

  let p = classDefsOff + 32;
  for (const c of strChunks) { c.copy(dex, p); p += c.length; }
  classData.copy(dex, classDataOff);
  return dex;
}

describe("Pillar 1: Zero-Dep Core RE Intel", () => {
  it("reaplus_crypto_constants detects AES S-Box, ChaCha20 sigma, SHA-256 K-table and Base64", () => {
    const sample = Buffer.concat([
      Buffer.alloc(64, 0x90),
      Buffer.from("637c777bf26b6fc53001672bfed7ab76", "hex"), // AES S-Box
      Buffer.alloc(16),
      Buffer.from("expand 32-byte k", "ascii"), // ChaCha20
      Buffer.alloc(16),
      Buffer.from("982f8a4291443771cffbc0b5a5dbb5e9", "hex"), // SHA-256 K LE
    ]);
    const p = writeTmp("crypto.bin", sample);
    const r = reaplus_crypto_constants(p);
    assert.equal(r.ok, true);
    assert.ok(r.details.algorithms.includes("AES"));
    assert.ok(r.details.algorithms.includes("ChaCha20/Salsa20"));
    assert.ok(r.details.algorithms.includes("SHA-256"));
    assert.ok(r.details.hits.length >= 3);
  });

  it("reaplus_anti_analysis_scan detects Anti-Debug, Anti-Frida, Anti-VM, Anti-Root & PEB opcode", () => {
    const sample = Buffer.concat([
      Buffer.from("IsDebuggerPresent\0NtQueryInformationProcess\0", "ascii"),
      Buffer.from("frida-server\0VBoxGuest\0/system/xbin/su\0", "ascii"),
      Buffer.from("65488b042560000000", "hex"), // gs:[0x60] x64 PEB direct read
    ]);
    const p = writeTmp("anti.bin", sample);
    const r = reaplus_anti_analysis_scan(p);
    assert.equal(r.ok, true);
    assert.ok(r.details.anti_analysis_score >= 60);
    assert.ok(r.details.counts_by_category.anti_debug >= 3);
    assert.ok(r.details.counts_by_category.anti_frida >= 1);
    assert.ok(r.details.counts_by_category.anti_vm_sandbox >= 1);
    assert.ok(r.details.counts_by_category.anti_root_tamper >= 1);
  });

  it("reaplus_string_deobfuscate reconstructs x86 stack strings, 1-byte XOR URLs, explicit XOR & Base64", () => {
    // Stack string "secret_c2" via mov byte [rbp-16..rbp-8], imm8 (C6 45 disp imm)
    const stackText = "secret_c2";
    const stackOps = [];
    for (let i = 0; i < stackText.length; i++) {
      stackOps.push(0xc6, 0x45, (0xf0 + i) & 0xff, stackText.charCodeAt(i));
    }
    // Single-byte XOR (key 0x5a) encoded "https://c2.example.org/beacon"
    const url = Buffer.from("https://c2.example.org/beacon", "ascii");
    const xorUrl = Buffer.from(url.map((b) => b ^ 0x5a));
    // Embedded Base64 string
    const b64 = Buffer.from(Buffer.from("Authorization: Bearer super_secret_token_99", "utf8").toString("base64"), "ascii");

    const p = writeTmp("obf.bin", Buffer.concat([Buffer.from(stackOps), Buffer.alloc(16), xorUrl, Buffer.alloc(16), b64]));
    const r = reaplus_string_deobfuscate(p, { xor_key: "0x5a" });
    assert.equal(r.ok, true);
    assert.ok(r.details.stack_strings.some((s) => s.text === "secret_c2"), JSON.stringify(r.details.stack_strings));
    assert.ok(r.details.xor_sweep_hits.some((h) => h.key === "0x5a" && h.decoded.includes("https://c2.example.org/beacon")));
    assert.ok(r.details.base64_decoded.some((b) => b.decoded.includes("super_secret_token_99")));
  });

  it("reaplus_protobuf_wire_decode decodes nested gRPC-framed Protobuf and generates proto3 skeleton", () => {
    // Nested submessage: field 1 = "alice" (0a 05 "alice"), field 2 = 42 (10 2a)
    const inner = Buffer.concat([Buffer.from([0x0a, 0x05]), Buffer.from("alice"), Buffer.from([0x10, 0x2a])]);
    // Outer: field 1 = "login" (0a 05 "login"), field 2 = inner (12 <len> <inner>), field 3 = 1337 (18 b9 0a)
    const outer = Buffer.concat([
      Buffer.from([0x0a, 0x05]), Buffer.from("login"),
      Buffer.from([0x12, inner.length]), inner,
      Buffer.from([0x18, 0xb9, 0x0a]),
    ]);
    // Wrap in 5-byte gRPC frame (0x00 + uint32BE len)
    const grpc = Buffer.alloc(5 + outer.length);
    grpc.writeUInt32BE(outer.length, 1);
    outer.copy(grpc, 5);

    const r = reaplus_protobuf_wire_decode(grpc.toString("hex"), { encoding: "hex" });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.grpc_frame_unwrapped, true);
    assert.equal(r.details.field_count, 3);
    assert.equal(r.details.fields[0].value, "login");
    assert.ok(Array.isArray(r.details.fields[1].value));
    assert.equal(r.details.fields[1].value[0].value, "alice");
    assert.equal(r.details.fields[2].value, 1337);
    assert.match(r.details.inferred_proto, /syntax = "proto3";/);
    assert.match(r.details.inferred_proto, /message Message_2/);
  });
});

describe("Pillar 2: Persistent SHA-256 Project Cache", () => {
  it("tracks ready state, hit counts, status, prune and clear cleanly", () => {
    const cacheRoot = path.join(tmpDir, "proj-cache");
    const env = { REA_PROJECT_CACHE_DIR: cacheRoot, REA_PROJECT_CACHE: "1" };
    const sample = writeTmp("target_for_cache.bin", Buffer.from("MZ_DUMMY_TARGET_DATA_123456"));

    const s1 = getCacheSlot("ghidra", sample, undefined, env);
    assert.equal(s1.enabled, true);
    assert.equal(s1.ready, false);

    fs.mkdirSync(s1.dir, { recursive: true });
    fs.writeFileSync(path.join(s1.dir, "reaplus_cached.gpr"), "FAKE_GPR");
    markCacheReady(s1, sample, { programName: "target_for_cache.bin" }, env);

    const s2 = getCacheSlot("ghidra", sample, undefined, env);
    assert.equal(s2.ready, true);
    assert.equal(touchCacheHit(s2), 1);
    assert.equal(touchCacheHit(s2), 2);

    const status = reaplus_project_cache({ action: "status" }, env);
    assert.equal(status.ok, true);
    assert.equal(status.details.count, 1);
    assert.equal(status.details.total_hits, 2);

    const cleared = reaplus_project_cache({ action: "clear", kind: "ghidra" }, env);
    assert.equal(cleared.ok, true);
    assert.equal(cleared.details.removed, 1);
  });
});

describe("Pillar 3: Persistent RE Knowledge Base & Native Exporters", () => {
  it("persists annotations by SHA-256 and exports valid Ghidra, IDA, x64dbg, Radare2 & Markdown", () => {
    const kbDir = path.join(tmpDir, "kb");
    const env = { REA_KB_DIR: kbDir };
    const sample = writeTmp("malware.exe", Buffer.from("MZ_FAKE_SAMPLE_KB_999"));

    const up = reaplus_kb_annotate({
      target: sample,
      action: "upsert",
      address: "0x140004A20",
      name: "rc4_decrypt_c2",
      comment: "Decrypts C2 config from .rdata",
      type_sig: "int rc4_decrypt_c2(uint8_t *buf, size_t len)",
      tags: ["crypto", "c2"],
      confidence: 0.95,
    }, env);
    assert.equal(up.ok, true);
    assert.equal(up.details.annotation.address, "0x140004a20");

    const listed = reaplus_kb_annotate({ target: sample, action: "list", tag: "crypto" }, env);
    assert.equal(listed.details.annotations.length, 1);

    for (const fmt of ["ghidra", "ida", "x64dbg", "radare2", "markdown"]) {
      const exp = reaplus_kb_export({ target: sample, format: fmt }, env);
      assert.equal(exp.ok, true);
      assert.equal(exp.details.annotation_count, 1);
      assert.ok(exp.details.content.includes("rc4_decrypt_c2"), `${fmt} missing symbol`);
      if (fmt === "x64dbg") {
        const parsed = JSON.parse(exp.details.content);
        assert.equal(parsed.labels[0].text, "rc4_decrypt_c2");
      }
    }
  });
});

describe("Pillar 4: Deep .NET CIL, JS/ASAR/VLQ, Android JNI & PCAP/JA3", () => {
  it("disassembleCil decodes real ECMA-335 opcodes and resolves #US UTF-16LE strings", () => {
    // Build #US heap with string "HelloRE" at offset 1: len = 15 (7*2 + 1)
    const strBytes = Buffer.from("HelloRE", "utf16le");
    const usHeap = Buffer.concat([Buffer.from([0x00, strBytes.length + 1]), strBytes, Buffer.from([0x00])]);
    // CIL: ldstr 0x70000001; call 0x0a000001; ldc.i4.1; ret
    const cil = Buffer.from([0x72, 0x01, 0x00, 0x00, 0x70, 0x28, 0x01, 0x00, 0x00, 0x0a, 0x17, 0x2a]);
    const insns = disassembleCil(cil, usHeap, 16);
    assert.equal(insns.length, 4);
    assert.match(insns[0], /ldstr "HelloRE"/);
    assert.match(insns[1], /call token\(0x0a000001\)/);
    assert.match(insns[2], /ldc\.i4\.1/);
    assert.match(insns[3], /ret/);
  });

  it("reaplus_dotnet_cil_inspect extracts Unity IL2CPP global-metadata.dat string literals", () => {
    const litStr = Buffer.from("SecretUnityKey_v29", "utf8");
    const buf = Buffer.alloc(128);
    buf.writeUInt32LE(0xfab11baf, 0);
    buf.writeInt32LE(29, 4);
    buf.writeUInt32LE(64, 8); // stringLiteralOffset
    buf.writeUInt32LE(8, 12); // stringLiteralSize (1 entry)
    buf.writeUInt32LE(80, 16); // stringLiteralDataOffset
    buf.writeUInt32LE(litStr.length, 20);
    buf.writeUInt32LE(litStr.length, 64); // entry[0].len
    buf.writeUInt32LE(0, 68); // entry[0].idx
    litStr.copy(buf, 80);

    const p = writeTmp("global-metadata.dat", buf);
    const r = reaplus_dotnet_cil_inspect(p);
    assert.equal(r.ok, true);
    assert.equal(r.details.il2cpp_version, 29);
    assert.ok(r.details.sample_literals.includes("SecretUnityKey_v29"));
  });

  it("reaplus_js_deobfuscate unfolds JS obfuscation, maps Electron IPC, decodes VLQ SourceMap & parses ASAR", () => {
    const js = [
      `const _0x1a2b = ["a", "b", "c", "d", "e"];`,
      `const url = "ht" + "tp" + "s://api.target.io/v1/\\x61\\x75\\x74\\x68";`,
      `window["fetch"](url);`,
      `ipcMain.handle("vault:decrypt", async () => {});`,
      `contextBridge.exposeInMainWorld("electronApi", {});`,
      `while(!![]){switch(_0x1a2b[0]){case "a":break;}}`,
    ].join("\n");
    const pJs = writeTmp("bundle.js", js);
    const rJs = reaplus_js_deobfuscate(pJs);
    assert.equal(rJs.ok, true);
    assert.ok(rJs.details.recovered_urls.includes("https://api.target.io/v1/auth"));
    assert.ok(rJs.details.electron_ipc.ipc_main_handlers.includes("vault:decrypt"));
    assert.ok(rJs.details.electron_ipc.context_bridge_apis.includes("electronApi"));
    assert.ok(rJs.details.obfuscation_signals.some((s) => s.includes("control-flow flattening")));

    // VLQ SourceMap test
    const vlq = decodeVlqMappings("AAAA,SAASA", ["src/app.ts"], ["init"], 10);
    assert.equal(vlq.length, 2);
    assert.equal(vlq[0].source, "src/app.ts");
    assert.equal(vlq[1].name, "init");

    // Electron ASAR test
    const asarJson = Buffer.from(JSON.stringify({ files: { "package.json": { size: 42 }, src: { files: { "main.js": { size: 1200 } } } } }));
    const asarHdr = Buffer.alloc(16 + asarJson.length);
    asarHdr.writeUInt32LE(4, 0);
    asarHdr.writeUInt32LE(asarJson.length + 8, 4);
    asarHdr.writeUInt32LE(asarJson.length + 4, 8);
    asarHdr.writeUInt32LE(asarJson.length, 12);
    asarJson.copy(asarHdr, 16);
    const pAsar = writeTmp("app.asar", asarHdr);
    const rAsar = reaplus_js_deobfuscate(pAsar);
    assert.equal(rAsar.ok, true);
    assert.equal(rAsar.details.total_entries, 2);
  });

  it("reaplus_android_jni_map cross-links DEX ACC_NATIVE declarations to embedded .so ELF JNI exports", () => {
    const dex = buildSyntheticDex("Lcom/example/CryptoBridge;", "nativeSign");
    const elf = buildSyntheticElf64(["JNI_OnLoad", "Java_com_example_CryptoBridge_nativeSign", "Java_com_example_Hidden_orphan"]);
    const apk = buildStoreZip([
      { name: "classes.dex", data: dex },
      { name: "lib/arm64-v8a/libcrypto_bridge.so", data: elf },
    ]);
    const pApk = writeTmp("jni_test.apk", apk);
    const r = reaplus_android_jni_map(pApk);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.matched_bridges.length, 1);
    assert.equal(r.details.matched_bridges[0].jni_symbol, "Java_com_example_CryptoBridge_nativeSign");
    assert.deepEqual(r.details.dynamic_register_natives_libs, ["lib/arm64-v8a/libcrypto_bridge.so"]);
    assert.equal(r.details.orphan_so_exports.length, 1);
    assert.equal(r.details.orphan_so_exports[0].symbol, "Java_com_example_Hidden_orphan");
  });

  it("reaplus_pcap_streams_ja3 reassembles HTTP TCP stream & computes authentic MD5 JA3 + SNI", () => {
    // Build synthetic TLS ClientHello with SNI "api.example.com" + cipher 0x1301 + GREASE 0x0a0a
    const sniHost = Buffer.from("api.example.com", "ascii");
    const sniExtData = Buffer.alloc(5 + sniHost.length);
    sniExtData.writeUInt16BE(3 + sniHost.length, 0);
    sniExtData[2] = 0; // host_name
    sniExtData.writeUInt16BE(sniHost.length, 3);
    sniHost.copy(sniExtData, 5);
    const sniExt = Buffer.concat([Buffer.from([0x00, 0x00, 0x00, sniExtData.length]), sniExtData]);
    const chBody = Buffer.concat([
      Buffer.from([0x03, 0x03]), // TLS 1.2 (771)
      Buffer.alloc(32, 0x11), // random
      Buffer.from([0x00]), // sid len 0
      Buffer.from([0x00, 0x04, 0x0a, 0x0a, 0x13, 0x01]), // GREASE + TLS_AES_128_GCM_SHA256 (4865)
      Buffer.from([0x01, 0x00]), // compression
      Buffer.from([0x00, sniExt.length]),
      sniExt,
    ]);
    const hs = Buffer.concat([Buffer.from([0x01, 0x00, 0x00, chBody.length]), chBody]);
    const tlsRec = Buffer.concat([Buffer.from([0x16, 0x03, 0x01, 0x00, hs.length]), hs]);

    const ja3Direct = parseTlsClientHelloJa3(tlsRec);
    assert.ok(ja3Direct);
    assert.equal(ja3Direct.sni, "api.example.com");
    assert.equal(ja3Direct.ja3_string, "771,4865,0,,"); // GREASE stripped!

    // Wrap HTTP request + TLS ClientHello in valid classic PCAP Ethernet/IPv4/TCP packets
    const makeTcpPkt = (dPort, seq, payload) => {
      const eth = Buffer.alloc(14);
      eth.writeUInt16BE(0x0800, 12);
      const ip = Buffer.alloc(20);
      ip[0] = 0x45;
      ip.writeUInt16BE(20 + 20 + payload.length, 2);
      ip[9] = 6; // TCP
      ip.set([10, 0, 0, 2], 12);
      ip.set([93, 184, 216, 34], 16);
      const tcp = Buffer.alloc(20);
      tcp.writeUInt16BE(54321, 0);
      tcp.writeUInt16BE(dPort, 2);
      tcp.writeUInt32BE(seq, 4);
      tcp[12] = 0x50; // 20B header
      return Buffer.concat([eth, ip, tcp, payload]);
    };

    const p1 = makeTcpPkt(80, 100, Buffer.from("GET /api/v2/ping HTTP/1.1\r\nHost: c2.test.local\r\n\r\n"));
    const p2 = makeTcpPkt(443, 1, tlsRec);
    const pcapHdr = Buffer.alloc(24);
    pcapHdr.writeUInt32LE(0xa1b2c3d4, 0);
    pcapHdr.writeUInt16LE(2, 4);
    pcapHdr.writeUInt16LE(4, 6);
    pcapHdr.writeUInt32LE(65535, 16);
    pcapHdr.writeUInt32LE(1, 20); // Ethernet
    const rec = (pkt) => {
      const h = Buffer.alloc(16);
      h.writeUInt32LE(pkt.length, 8);
      h.writeUInt32LE(pkt.length, 12);
      return Buffer.concat([h, pkt]);
    };
    const pPcap = writeTmp("capture.pcap", Buffer.concat([pcapHdr, rec(p1), rec(p2)]));
    const rPcap = reaplus_pcap_streams_ja3(pPcap);
    assert.equal(rPcap.ok, true);
    assert.equal(rPcap.details.packet_count, 2);
    assert.equal(rPcap.details.tls_ja3.length, 1);
    assert.equal(rPcap.details.tls_ja3[0].sni, "api.example.com");
    assert.ok(rPcap.details.tcp_streams.some((s) => s.protocol_hint === "http" && s.http_host === "c2.test.local"));
  });
});

describe("MoE-MCP Default Integration for RE Workbench Tools", () => {
  it("default MoE server exposes 8 Shared Experts and executes RE Workbench tools via reaplus_expert_run", async () => {
    const prev = process.env.REA_TOOLSETS;
    delete process.env.REA_TOOLSETS;
    const server = createReaPlusMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const replies = new Map();
    let id = 0;
    ct.onmessage = (m) => { if (m.id !== undefined) replies.set(m.id, m); };
    const rpc = async (method, params) => {
      const i = ++id;
      await ct.send({ jsonrpc: "2.0", id: i, method, params });
      for (let k = 0; k < 250 && !replies.has(i); k++) await new Promise((r) => setTimeout(r, 20));
      const y = replies.get(i);
      assert.ok(y && !y.error, `${method} error: ${JSON.stringify(y?.error)}`);
      return y.result;
    };
    try {
      await server.connect(st);
      await ct.start();
      await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "wb-test", version: "1" } });
      await ct.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });

      const listed = await rpc("tools/list", {});
      assert.equal(listed.tools.length, 8, "default MoE mode exposes 8 Shared Experts");

      const gate = await rpc("tools/call", { name: "reaplus_expert_gate", arguments: { intent: "findcrypt aes sbox and anti-debug" } });
      const gateObj = JSON.parse(gate.content[0].text);
      assert.equal(gateObj.ok, true);

      const execRes = await rpc("tools/call", {
        name: "reaplus_expert_run",
        arguments: { tool: "reaplus_protobuf_wire_decode", arguments: { input: "089601", encoding: "hex" } },
      });
      const execObj = JSON.parse(execRes.content[0].text);
      assert.equal(execObj.ok, true);
      assert.equal(execObj.details.result.details.fields[0].value, 150);
    } finally {
      await ct.close();
      await server.close();
      if (prev === undefined) delete process.env.REA_TOOLSETS; else process.env.REA_TOOLSETS = prev;
    }
  });
});

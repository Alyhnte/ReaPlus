// p0-security-parity.test.mjs: P0 güvenlik, SSRF, workspace, Electron fuse,
// IL2CPP, 64-bit BE ELF, Mach-O sniff/FAT64, Ghidra scripts, JS scoped/dynamic, Browser mimeOku testleri.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { reaplus_ghidra_apply_signature, reaplus_ghidra_decompile, reaplus_ghidra_xrefs, reaplus_ghidra_disasm } from "../dist/rea-domains/ghidra/GhidraBridge.js";
import { reaplus_jadx_decompile } from "../dist/rea-domains/android/JadxBridge.js";
import { reaplus_adb_packages, parseAdbDevices, parseAdbDevicesDetailed } from "../dist/rea-domains/android/AdbBridge.js";
import { jebHostEngelliMi, reaplus_jeb_sorgu, reaplus_jeb_units } from "../dist/rea-domains/jeb/JebProvider.js";
import { applyWorkspaceRoot, WorkspaceRootError } from "../dist/server/workspaceRoot.js";
import { reaplus_electron_fuses, FUSE_SENTINEL } from "../dist/rea-domains/electron/ElectronFuses.js";
import { reaplus_il2cpp_metadata, reaplus_il2cpp_methods } from "../dist/rea-domains/dotnet/ManagedInspector.js";
import { reaplus_pwn_elf_layout } from "../dist/rea-domains/wasm-evm/GoPwnBridge.js";
import { sniffBytes } from "../dist/facade/sniff.js";
import { reaplus_apple_macho } from "../dist/rea-domains/apple/Apple.js";
import { reaplus_js_require, jsSpecler } from "../dist/rea-domains/javascript/JsDepth.js";
import { compare_source_to_bundle, reaplus_js_runtime_observe } from "../dist/rea-domains/javascript/JsAnalyzer.js";
import { reaplus_browser_har_import } from "../dist/rea-domains/firmware-browser/BrowserBridge.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
let DIR = "";

before(() => {
  DIR = mkdtempSync(join(tmpdir(), "rea-p0-parity-"));
});
after(() => {
  try { rmSync(DIR, { recursive: true, force: true }); } catch { /* temizlik */ }
});

describe("P0 Güvenlik: Komut enjeksiyonu, SSRF ve Workspace Root", () => {
  it("Ghidra signature & addr cmd.exe metakarakterlerini reddeder", () => {
    const r1 = reaplus_ghidra_apply_signature("x.bin", "0x401000", "int f(int a&calc.exe)");
    assert.equal(r1.ok, false);
    const r2 = reaplus_ghidra_apply_signature("x.bin", "0x401000", "int f(int %COMSPEC%)");
    assert.equal(r2.ok, false);
    const r3 = reaplus_ghidra_decompile("x.bin", "0x401000&calc");
    assert.equal(r3.ok, false);
    const r4 = reaplus_ghidra_xrefs("x.bin", "0x401000|whoami");
    assert.equal(r4.ok, false);
    const r5 = reaplus_ghidra_disasm("x.bin", "0x401000^&calc");
    assert.equal(r5.ok, false);
  });

  it("JADX decompile sınıf adında path traversal reddeder", () => {
    const apk = join(DIR, "dummy.apk");
    writeFileSync(apk, "PK");
    const r = reaplus_jadx_decompile(apk, "com.foo/../../evil", join(DIR, "out"));
    assert.equal(r.ok, false);
    assert.match(r.neden, /geçersiz sınıf/i);
  });

  it("ADB packages shell enjeksiyon filtresini reddeder ve kablosuz mDNS boşluklu seriyi korur", () => {
    const r = reaplus_adb_packages(undefined, "com.a;id");
    assert.equal(r.ok, false);
    assert.match(r.neden, /filtre/i);
    const rSeri = reaplus_adb_packages("-evil", "com.a");
    assert.equal(rSeri.ok, false);
    const out = "* daemon not running; starting now at tcp:5037\n* daemon started successfully\nList of devices attached\nadb-R52PBERWOI2-n5VvgJ (3)._adb-tls-connect._tcp\tdevice product:pixel\n";
    assert.deepEqual(parseAdbDevices(out), ["adb-R52PBERWOI2-n5VvgJ (3)._adb-tls-connect._tcp"]);
    assert.equal(parseAdbDevicesDetailed(out)[0].tur, "tcp");
  });

  it("JEB SSRF kapısı 127.attacker.com'u engeller, [::1]'i loopback sayar, link-local IPv6'yı engeller", async () => {
    assert.equal(jebHostEngelliMi("127.attacker.com", false), true);
    assert.equal(jebHostEngelliMi("127.0.0.1", false), false);
    assert.equal(jebHostEngelliMi("[::1]", false), false);
    assert.equal(jebHostEngelliMi("[fe80::1]", true), true);
    assert.equal(jebHostEngelliMi("[::ffff:169.254.169.254]", true), true);
    assert.equal(jebHostEngelliMi("[::ffff:a9fe:a9fe]", true), true);
    const r = await reaplus_jeb_sorgu("http://127.attacker.com:8080/mcp", "list");
    assert.equal(r.ok, false);
    const rNul = await reaplus_jeb_sorgu("http://127.0.0.1:8080/mcp%00evil", "list");
    assert.equal(rNul.ok, false);
    // reaplus_jeb_units geçersiz offset'te throw etmez, ok:false döner
    const p = join(DIR, "units.txt");
    writeFileSync(p, "unit: com.a.B (CLASS)\n");
    const ru = reaplus_jeb_units(p, { offset: -1 });
    assert.equal(ru.ok, false);
  });

  it("REA_WORKSPACE_ROOT ciktiDir, projeDir, keylog, browser_compare a/b'yi zorlar; reaplus_adb_ls uzak path'i korur", () => {
    const ws = join(DIR, "ws");
    const dis = join(DIR, "dis");
    mkdirSync(ws, { recursive: true });
    mkdirSync(dis, { recursive: true });
    const env = { REA_WORKSPACE_ROOT: ws };
    assert.throws(() => applyWorkspaceRoot("reaplus_jadx_class_view", { ciktiDir: dis, sinif: "A" }, env, ws), WorkspaceRootError);
    assert.throws(() => applyWorkspaceRoot("reaplus_apktool_resources", { projeDir: dis }, env, ws), WorkspaceRootError);
    assert.throws(() => applyWorkspaceRoot("reaplus_pcap_oku", { path: join(ws, "a.pcap"), keylog: join(dis, "k.log") }, env, ws), WorkspaceRootError);
    assert.throws(() => applyWorkspaceRoot("reaplus_browser_compare", { a: join(ws, "a.har"), b: join(dis, "b.har") }, env, ws), WorkspaceRootError);
    // reaplus_diff_match a/b JSON metni olarak dokunulmaz
    const diffArgs = applyWorkspaceRoot("reaplus_diff_match", { a: "[]", b: "[]" }, env, ws);
    assert.equal(diffArgs.a, "[]");
    // reaplus_adb_ls path'i uzak Android cihaz yoludur, host kökü olarak reddedilmez
    const adbArgs = applyWorkspaceRoot("reaplus_adb_ls", { path: "/data/local/tmp" }, env, ws);
    assert.equal(adbArgs.path, "/data/local/tmp");
  });
});

describe("P0 Parser & Format Kırıkları", () => {
  it("Electron gerçek [wire_version, declared_length, ...bytes] telini ve removed (0x72) + WasmTrapHandlers'ı okur", () => {
    const p = join(DIR, "real-electron.bin");
    const wire = Buffer.from([1, 9, 0x31, 0x30, 0x31, 0x30, 0x30, 0x31, 0x31, 0x30, 0x72]);
    writeFileSync(p, Buffer.concat([Buffer.from("HDR"), Buffer.from(FUSE_SENTINEL), wire, Buffer.from("TAIL")]));
    const r = reaplus_electron_fuses(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.surum, 1);
    assert.equal(r.declaredLength, 9);
    assert.equal(r.kapsama, "full");
    assert.equal(r.fuses.length, 9);
    assert.equal(r.fuses[0].durum, "on");
    assert.equal(r.fuses[8].ad, "wasmTrapHandlers");
    assert.equal(r.fuses[8].durum, "removed");
  });

  it("IL2CPP gerçek bayt-boyutu (methodsSize = N*32) başlığını doğru eleman sayısına çevirir", () => {
    const p = join(DIR, "real-global-metadata.dat");
    const strBuf = Buffer.from("Awake\0Start\0", "utf8");
    const metOff = 256;
    const metCount = 2;
    const metSize = metCount * 32; // gerçek Unity methodsSize = 64 bayt!
    const strOff = metOff + metSize;
    const buf = Buffer.alloc(strOff + strBuf.length + 64, 0);
    buf.writeUInt32LE(0xfab11baf, 0);
    buf.writeUInt32LE(29, 4);
    buf.writeUInt32LE(strOff, 24);
    buf.writeUInt32LE(strBuf.length, 28);
    buf.writeUInt32LE(metOff, 48);
    buf.writeUInt32LE(metSize, 52); // bayt boyutu!
    buf.writeUInt32LE(strOff + strBuf.length, 160);
    buf.writeUInt32LE(0, 164);
    // 2 method girişi (nameIndex=0 "Awake", nameIndex=6 "Start")
    buf.writeUInt32LE(0, metOff);
    buf.writeUInt32LE(6, metOff + 32);
    strBuf.copy(buf, strOff);
    writeFileSync(p, buf);

    const m = reaplus_il2cpp_metadata(p);
    assert.equal(m.ok, true, JSON.stringify(m));
    assert.equal(m.metodSayisi, 2);
    const ms = reaplus_il2cpp_methods(p);
    assert.equal(ms.ok, true, JSON.stringify(ms));
    assert.equal(ms.sinirli, false);
    assert.deepEqual(ms.imzalar.map((x) => x.ad), ["Awake", "Start"]);
  });

  it("64-bit Big-Endian ELF DT_NEEDED 8-bayt d_tag ile doğru okunur", () => {
    const p = join(DIR, "be64.elf");
    const buf = Buffer.alloc(0x400, 0);
    // ELF64 BE header
    buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 2, 1, 0], 0);
    buf.writeUInt16BE(3, 16); // ET_DYN
    buf.writeUInt16BE(21, 18); // EM_PPC64
    buf.writeBigUInt64BE(64n, 32); // e_phoff
    buf.writeUInt16BE(56, 54); // e_phentsize
    buf.writeUInt16BE(2, 56); // e_phnum = 2 (PT_LOAD + PT_DYNAMIC)
    // PHDR 0: PT_LOAD covering [0..0x400] at vaddr 0
    buf.writeUInt32BE(1, 64); // PT_LOAD
    buf.writeBigUInt64BE(0n, 64 + 8);
    buf.writeBigUInt64BE(0n, 64 + 16);
    buf.writeBigUInt64BE(0x400n, 64 + 32);
    buf.writeBigUInt64BE(0x400n, 64 + 40);
    // PHDR 1: PT_DYNAMIC at 0x200 size 0x40
    const dynOff = 0x200;
    const strOff = 0x300;
    buf.writeUInt32BE(2, 64 + 56); // PT_DYNAMIC
    buf.writeBigUInt64BE(BigInt(dynOff), 64 + 56 + 8);
    buf.writeBigUInt64BE(BigInt(dynOff), 64 + 56 + 16);
    buf.writeBigUInt64BE(0x40n, 64 + 56 + 32);
    buf.writeBigUInt64BE(0x40n, 64 + 56 + 40);
    // Dynamic entries: DT_STRTAB(5)=0x300, DT_STRSZ(10)=16, DT_NEEDED(1)=1, DT_NULL(0)
    buf.writeBigUInt64BE(5n, dynOff); buf.writeBigUInt64BE(BigInt(strOff), dynOff + 8);
    buf.writeBigUInt64BE(10n, dynOff + 16); buf.writeBigUInt64BE(16n, dynOff + 24);
    buf.writeBigUInt64BE(1n, dynOff + 32); buf.writeBigUInt64BE(1n, dynOff + 40);
    buf.writeBigUInt64BE(0n, dynOff + 48); buf.writeBigUInt64BE(0n, dynOff + 56);
    Buffer.from("\0libc.so.6\0", "latin1").copy(buf, strOff);
    writeFileSync(p, buf);

    const r = reaplus_pwn_elf_layout(p);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.deepEqual(r.details.needed, ["libc.so.6"]);
  });

  it("sniffBytes 64-bit LE Mach-O (cffaedfe) ve FAT64 (cafebabf) tanır; Apple.ts FAT64 ve kesik dilimi doğrular", () => {
    assert.deepEqual(sniffBytes(Buffer.from("cffaedfe0c000001", "hex")), { tip: "macho", motor: "hopper" });
    assert.deepEqual(sniffBytes(Buffer.from("cafebabf00000001", "hex")), { tip: "macho", motor: "hopper" });

    // Geçerli FAT64
    const fatOk = Buffer.alloc(64, 0);
    fatOk.writeUInt32BE(0xcafebabf, 0);
    fatOk.writeUInt32BE(1, 4); // nfat=1
    fatOk.writeBigUInt64BE(40n, 8 + 8); // offset=40 (>= 8+32)
    fatOk.writeBigUInt64BE(24n, 8 + 16); // size=24 (40+24=64 <= 64)
    const pOk = join(DIR, "fat64-ok.bin");
    writeFileSync(pOk, fatOk);
    const ro = reaplus_apple_macho(pOk);
    assert.equal(ro.ok, true, JSON.stringify(ro));
    assert.equal(ro.details.fatMi, true);

    // Kesik FAT dilimi (offset+size > buf.length)
    const fatBad = Buffer.alloc(64, 0);
    fatBad.writeUInt32BE(0xcafebabe, 0);
    fatBad.writeUInt32BE(1, 4);
    fatBad.writeUInt32BE(32, 8 + 8);
    fatBad.writeUInt32BE(999, 8 + 12);
    const pBad = join(DIR, "fat-trunc.bin");
    writeFileSync(pBad, fatBad);
    assert.equal(reaplus_apple_macho(pBad).ok, false);
  });
});

describe("P0 Ghidra Script'leri, JS Depth/Analyzer ve Browser mimeOku", () => {
  it("DefineType.py ve ApplySignature.py geçerli Ghidra API çağrıları kullanır", () => {
    const def = readFileSync(join(ROOT, "src/rea-domains/ghidra/scripts/DefineType.py"), "utf8");
    assert.ok(def.includes("StructureDataType(name, 0)"));
    assert.ok(def.includes("struct.add(dt,"));
    assert.ok(!def.includes("addField("));
    assert.ok(def.includes("from ghidra.program.model.data import DataTypeConflictHandler"));
    const app = readFileSync(join(ROOT, "src/rea-domains/ghidra/scripts/ApplySignature.py"), "utf8");
    assert.ok(app.includes("FunctionSignatureParser"));
    assert.ok(app.includes("ApplyFunctionSignatureCmd"));
    const tr = readFileSync(join(ROOT, "src/rea-domains/ghidra/scripts/ImportTrace.py"), "utf8");
    assert.ok(tr.includes("len(e[2]) - 1"));
  });

  it("JsDepth JS-R4 dinamik import() ve @scope/pkg çözümlemesi + koşullu wildcard exports çalışır", () => {
    const proj = join(DIR, "js-proj");
    mkdirSync(join(proj, "node_modules", "@acme", "core", "cjs"), { recursive: true });
    mkdirSync(join(proj, "node_modules", "@acme", "core", "esm"), { recursive: true });
    writeFileSync(join(proj, "lazy.js"), "export const x = 1;\n");
    writeFileSync(join(proj, "node_modules", "@acme", "core", "cjs", "index.cjs"), "module.exports = 1;\n");
    writeFileSync(join(proj, "node_modules", "@acme", "core", "cjs", "util.cjs"), "module.exports = 2;\n");
    writeFileSync(join(proj, "node_modules", "@acme", "core", "esm", "util.mjs"), "export default 2;\n");
    writeFileSync(
      join(proj, "node_modules", "@acme", "core", "package.json"),
      JSON.stringify({
        name: "@acme/core",
        exports: {
          ".": { require: "./cjs/index.cjs" },
          "./*": { require: "./cjs/*.cjs", import: "./esm/*.mjs" },
        },
      }),
    );
    writeFileSync(
      join(proj, "app.js"),
      `const core = require("@acme/core");\nconst u = require("@acme/core/util");\nconst lazy = import("./lazy.js");\n`,
    );

    assert.ok(jsSpecler('const z = import("./lazy.js");').includes("./lazy.js"));
    const r = reaplus_js_require(proj);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.ok(r.details.graf["app.js"].includes("./lazy.js"));
    assert.equal(r.details.cozumleme["app.js"]["@acme/core"].cozum, "node_modules/@acme/core/cjs/index.cjs");
    assert.equal(r.details.cozumleme["app.js"]["@acme/core/util"].cozum, "node_modules/@acme/core/cjs/util.cjs");
    assert.equal(r.details.cozumleme["app.js"]["./lazy.js"].cozum, "lazy.js");
  });

  it("JsAnalyzer indexed map karşılaştırması ve URL kimlik sansürü çalışır", () => {
    const idxA = JSON.stringify({ version: 3, sections: [{ offset: { line: 0, column: 0 }, map: { version: 3, sources: ["src/a.ts", "src/shared.ts"], mappings: "AAAA" } }] });
    const idxB = JSON.stringify({ version: 3, sections: [{ offset: { line: 0, column: 0 }, map: { version: 3, sources: ["src/b.ts", "src/shared.ts"], mappings: "AAAA" } }] });
    const diff = compare_source_to_bundle("a", "b", idxA, idxB);
    assert.equal(diff.ok, true);
    assert.deepEqual(diff.details.iliskiler.paylasilanKaynaklar, ["src/shared.ts"]);

    const obs = reaplus_js_runtime_observe('fetch("https://alice:secret@api.example.com/v1"); fetch("//bob:pw@cdn.example.com/x.js");');
    assert.equal(obs.ok, true);
    assert.ok(!obs.details.retained.endpoints.some((u) => u.includes("secret") || u.includes("pw")));
  });

  it("BrowserBridge mimeOku Content-Type header değerini döner (adını değil) ve HAR URL kimliğini gizler", () => {
    const harPath = join(DIR, "sample.har");
    writeFileSync(
      harPath,
      JSON.stringify({
        log: {
          entries: [{
            request: { method: "GET", url: "https://user:pass123@example.test/api", headers: [] },
            response: {
              status: 200,
              headers: [{ name: "Content-Type", value: "application/json; charset=utf-8" }],
              content: {},
            },
          }],
        },
      }),
    );
    const r = reaplus_browser_har_import(harPath, { detail: "complete" });
    assert.equal(r.ok, true, JSON.stringify(r));
    const row = r.details.page.items[0];
    assert.equal(row.mime, "application/json");
    assert.ok(!row.url.includes("pass123"));
  });
});

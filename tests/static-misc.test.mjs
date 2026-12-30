// Denetim-2 regresyonu: diff, recon, dosya_izi, typedef yayılımı, anti-analysis,
// string_deobfuscate C7 45, api_hash_emu REX.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_diff_match, reaplus_diff_summary } from "../dist/rea-domains/javascript/BinaryDiff.js";
import { reaplus_recon_funcs, reaplus_recon_harness, reaplus_recon_tag } from "../dist/rea-domains/javascript/ReconHarness.js";
import { reaplus_dosya_izi } from "../dist/rea-domains/behavior/FileRegProfiles.js";
import { reaplus_typedef_oner } from "../dist/rea-domains/typedef/TypeSpread.js";
import { reaplus_anti_analysis_scan, reaplus_string_deobfuscate } from "../dist/rea-domains/re-workbench/CoreReIntel.js";
import { emulateX86Block, scanApiHashes, hashRor13 } from "../dist/rea-domains/apex-re/ApiHashEmu.js";

const d = mkdtempSync(join(tmpdir(), "rea-misc-"));
after(() => rmSync(d, { recursive: true, force: true }));
const yaz = (ad, v) => { const p = join(d, ad); writeFileSync(p, v); return p; };

describe("diff / recon", () => {
  it("gövdesiz kayıt çökmez; dize dizileri adlarıyla karşılaştırılır", () => {
    assert.equal(reaplus_diff_match([{ name: "f" }], [{ name: "f", sig: "x" }]).details.matched[0].to, "f");
    const r = reaplus_diff_summary(["a", "b"], ["b", "c"]);
    assert.deepEqual([r.details.added_names, r.details.removed_names], [["c"], ["a"]]);
    assert.equal(reaplus_diff_summary([1], []).ok, false);
  });
  it("C imzaları ve çalışan harness", () => {
    const kod = "int parse_header(undefined4 *p, int n)\n{\n  if (n > 0) { return sub_401000(n); }\n  return 0;\n}\n";
    assert.equal(reaplus_recon_funcs(kod).details.imzalar[0].ad, "parse_header");
    const h = reaplus_recon_harness(kod).details;
    assert.deepEqual(h.cagrilan, ["parse_header"]);
    assert.deepEqual(h.stublar, ["sub_401000"]);
    assert.match(h.harness, /parse_header\(0, 0\);/);
    assert.match(h.harness, /typedef unsigned int undefined4;/);
    assert.deepEqual(reaplus_recon_tag("7", "n", kod).details.fonksiyonlar, ["parse_header", "sub_401000"]);
  });
});

describe("davranış / tip / tarama", () => {
  it("GENERIC_READ CreateFileW okuma sayılır", () => {
    const r = reaplus_dosya_izi([{ api: "CreateFileW", args: ["C:\\r", 0x80000000] }, { api: "CreateFileW", args: ["C:\\w", 0x40000000] }]);
    assert.deepEqual(r.details, { yazilanDosyalar: ["C:\\w"], okunanDosyalar: ["C:\\r"] });
  });
  it("yayılım aynı fonksiyonla sınırlı", () => {
    const r = reaplus_typedef_oner({ cagrilar: [
      { api: "CreateFileW", fonksiyon: "a", args: ["rcx"] },
      { api: "Foo", fonksiyon: "b", args: ["rcx"] },
      { api: "Bar", fonksiyon: "a", args: ["rcx"] },
      { api: "WriteProcessMemory", args: ["rcx"] },
    ] });
    assert.deepEqual(r.oneriler.map((o) => `${o.api}:${o.oneri}`), ["CreateFileW:lpFileName", "WriteProcessMemory:hProcess", "Bar:lpFileName"]);
  });
  it("anti-analysis: dize sınırı ve sayım", () => {
    const r = reaplus_anti_analysis_scan(yaz("a.bin", "xxptracexx\0ptrace\0ptrace\0"));
    const f = r.details.findings.filter((x) => /ptrace/i.test(x.indicator));
    assert.equal(f[0].count, 2);
  });
  it("C7 45 dword stack string", () => {
    const b = Buffer.concat([Buffer.from([0xc7, 0x45, 0xf0]), Buffer.from("hell"), Buffer.from([0xc7, 0x45, 0xf4]), Buffer.from("owd\0"), Buffer.alloc(8)]);
    const r = reaplus_string_deobfuscate(yaz("s.bin", b));
    assert.ok(r.details.stack_strings.some((s) => s.text === "hellowd"), JSON.stringify(r.details.stack_strings));
  });
  it("REX.B: mov r8, imm64 rax'a yazmaz", () => {
    const e = emulateX86Block(Buffer.from([0x49, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 0xc3]));
    assert.equal(e.registers.r8, "0x807060504030201");
    assert.equal(e.registers.rax, "0x0");
  });
  it("katalog dışı ad listesi", () => {
    const b = Buffer.alloc(8); b.writeUInt32LE(hashRor13("OzelFonksiyonum"), 0);
    assert.ok(scanApiHashes(b, 10, ["OzelFonksiyonum"]).some((h) => h.api === "OzelFonksiyonum"));
  });
});

// Denetim-2 regresyonu: ECMA-335 tabloları, IL gövdeleri, tam opcode tablosu,
// managed_verify derleme yolu, il2cpp sınıf adları/binary bağı, sahte ilspycmd/Il2CppDumper.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { reaplus_dotnet_metadata, reaplus_dotnet_cil, reaplus_il2cpp_dump, reaplus_il2cpp_methods, reaplus_il2cpp_metadata } from "../dist/rea-domains/dotnet/ManagedInspector.js";
import { reaplus_managed_verify } from "../dist/rea-domains/dotnet/ManagedWorkflow.js";
import { reaplus_dotnet_cil_inspect, disassembleCil } from "../dist/rea-domains/re-workbench/DeepDomainUpgrades.js";
import { reaplus_ilspy_decompile } from "../dist/rea-domains/unpack/Unpack.js";

const dll = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "static", "ornek.dll");

describe("dotnet", () => {
  it("metadata: assembly, referans, P/Invoke, tipler", () => {
    const r = reaplus_dotnet_metadata(dll);
    assert.equal(r.assembly, "ornek");
    assert.equal(r.referanslar[0].ad, "mscorlib");
    assert.deepEqual(r.modul_referanslari, ["kernel32.dll"]);
    assert.ok(r.tipler.includes("Ornek.Hesap/Ic"));
    assert.ok(r.methods.includes("Ornek.Hesap::Topla"));
  });
  it("cil: IL gövdesi ve tip adı; filtre tip üzerinden de eşleşir", () => {
    const r = reaplus_dotnet_cil(dll, "Hesap::Topla");
    assert.deepEqual(r.methods, ["Topla"]);
    assert.equal(r.govdeler[0].tip, "Ornek.Hesap");
    assert.deepEqual(r.govdeler[0].il.map((s) => s.split(": ")[1]), ["ldarg.1", "ldarg.2", "add", "ret"]);
    assert.equal(reaplus_dotnet_cil(dll, undefined, 0, 1).truncated, true);
  });
  it("cil_inspect: bilinmeyen opcode yok, token adları çözülür", () => {
    const r = reaplus_dotnet_cil_inspect(dll);
    const il = r.details.methods.flatMap((m) => m.cil).join("\n");
    assert.doesNotMatch(il, / db 0x|truncated/);
    assert.match(il, /switch \(4 targets\)/);
    assert.match(il, /ldc\.i8 0x1122334455/);
    assert.match(il, /call System\.Console::WriteLine/);
    assert.match(il, /ldstr "sifir"/);
  });
  it("conv.u8 / ldind / ldc.i4.s doğru boyda çözülür", () => {
    const il = disassembleCil(Buffer.from([0x6e, 0x4a, 0x1f, 0xff, 0x54, 0x2a]), null).map((s) => s.split(": ")[1]);
    assert.deepEqual(il, ["conv.u8", "ldind.i4", "ldc.i4.s -1", "stind.i4", "ret"]);
  });
  it("managed_verify derleme yolunu doğrular", () => {
    const r = reaplus_managed_verify(dll, JSON.stringify(["mscorlib", "kernel32.dll", "Ornek.Hesap::Topla", "yokBoyle"]));
    assert.equal(r.ok, true, r.neden);
    assert.deepEqual(r.detay.eksik, ["yokBoyle"]);
    assert.deepEqual(r.detay.fazla, []);
  });
});

describe("il2cpp ve ilspy (sahte araçlarla)", () => {
  const d = mkdtempSync(join(tmpdir(), "rea-il2-"));
  const meta = join(d, "global-metadata.dat");
  const b = Buffer.alloc(512);
  b.writeUInt32LE(0xfab11baf, 0); b.writeUInt32LE(29, 4);
  b.writeUInt32LE(220, 24); b.writeUInt32LE(32, 28);      // string tablosu
  b.write("\0Calis\0Oyuncu\0Ad\0", 220);                  // 1=Calis 7=Oyuncu 14=Ad
  b.writeUInt32LE(256, 48); b.writeUInt32LE(32, 52);      // 1 method (bayt boyu)
  b.writeUInt32LE(320, 160); b.writeUInt32LE(88, 164);    // 1 tip
  b.writeUInt32LE(1, 256); b.writeInt32LE(0, 260);
  b.writeUInt32LE(7, 320); b.writeUInt32LE(14, 324);
  writeFileSync(meta, b);
  const ikili = join(d, "GameAssembly.so");
  writeFileSync(ikili, Buffer.from("\x7fELF sahte"));
  const sahte = join(d, "sahte.mjs");
  writeFileSync(sahte, `import {writeFileSync,mkdirSync} from "node:fs"; const a=process.argv.slice(2);
if(a[0]==="--version")process.exit(0);
const out=a[0]==="-o"?a[1]:a[2]; mkdirSync(out,{recursive:true}); writeFileSync(out+"/A.cs","class A{}"); console.log("tamam");`);

  it("methods: sınıf adı ve sayfalama", () => {
    const r = reaplus_il2cpp_methods(meta);
    assert.equal(r.imzalar[0].ad, "Calis");
    assert.equal(r.imzalar[0].sinif, "Ad.Oyuncu");
    assert.equal(r.truncated, false);
  });
  it("metadata: binary bağı sahte linked:true demez", () => {
    const r = reaplus_il2cpp_metadata(meta, { binary_path: ikili });
    assert.equal(r.native_link.linked, false);
  });
  it("dump ve ilspy sahte araçla uçtan uca", () => {
    process.env.REA_IL2CPPDUMPER_BIN = sahte;
    process.env.REA_ILSPYCMD_BIN = sahte;
    try {
      const r = reaplus_il2cpp_dump(meta, ikili);
      assert.equal(r.ok, true, r.neden);
      assert.equal(r.dosyaSayisi, 1);
      rmSync(r.cikti, { recursive: true, force: true });
      const out = join(d, "cs");
      assert.equal(reaplus_ilspy_decompile(dll, out).uyari, undefined);
      assert.match(reaplus_ilspy_decompile(dll, out).uyari, /boş değildi/);
    } finally {
      delete process.env.REA_IL2CPPDUMPER_BIN;
      delete process.env.REA_ILSPYCMD_BIN;
      rmSync(d, { recursive: true, force: true });
    }
  });
});

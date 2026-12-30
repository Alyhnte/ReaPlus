// Denetim-2 regresyonu: EVM opcode/seçici, WASM decode yan etkisiz, path girdileri,
// MZ/INT21/MIPS/COM/AOT sezgileri.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_evm_disasm } from "../dist/rea-domains/wasm-evm/EvmTools.js";
import { reaplus_evm_selectors, reaplus_evm_stats } from "../dist/rea-domains/wasm-evm/EvmInfo.js";
import { reaplus_evm_selector, reaplus_wasm_decode, reaplus_wasm_exports } from "../dist/rea-domains/wasm-evm/WasmEvmBridge.js";
import { reaplus_dos_int21, reaplus_dos_mz, reaplus_mips_funcs } from "../dist/rea-domains/wasm-evm/DosMipsBridge.js";
import { reaplus_aot_detect, reaplus_aot_objc, reaplus_aot_swift } from "../dist/rea-domains/wasm-evm/NativeAotBridge.js";
import { reaplus_dos_com } from "../dist/rea-domains/dos/DosCom.js";
import { hexGirdi, b64Girdi } from "../dist/rea-domains/static-plus/Girdi.js";

const d = mkdtempSync(join(tmpdir(), "rea-we-"));
after(() => rmSync(d, { recursive: true, force: true }));
const yaz = (ad, v) => { const p = join(d, ad); writeFileSync(p, v); return p; };

describe("evm", () => {
  it("PUSH0 ve Cancun opcode'ları", () => {
    const r = reaplus_evm_disasm("0x5f495c5d5e");
    assert.deepEqual(r.detay.ops.map((o) => o.ad), ["PUSH0", "BLOBHASH", "TLOAD", "TSTORE", "MCOPY"]);
  });
  it("seçici: parametre adları atılır, uint kanonikleşir", () => {
    for (const s of ["transfer(address to, uint amount)", "function transfer(address,uint256)"]) {
      assert.equal(reaplus_evm_selector(s).details.selector, "0xa9059cbb");
    }
    assert.equal(reaplus_evm_selector("f((uint a, address b)[] x)").details.kanonik, "f((uint256,address)[])");
    assert.equal(reaplus_evm_selector("f(").ok, false);
  });
  it("dispatcher seçicileri", () => {
    const kod = "0x608060405260043610610030575f3560e01c8063a9059cbb1461003557806318160ddd14610040575b5f80fd5b00";
    assert.deepEqual(reaplus_evm_selectors(kod).details.adaylar, ["0xa9059cbb", "0x18160ddd"]);
    assert.equal(reaplus_evm_stats(kod).details.tahminiFonksiyon, 2);
    assert.equal(hexGirdi(undefined, yaz("k.hex", kod)), kod);
  });
});

describe("wasm", () => {
  it(".wat doğrudan okunur, hiçbir şey yazılmaz", () => {
    const wat = yaz("m.wat", '(module\n  ;; (export "sahte")\n  (; (export "yorum") ;)\n  (func (export "gercek")))\n');
    const once = [readdirSync(d), readdirSync(process.cwd())];
    const r = reaplus_wasm_decode(wat);
    assert.equal(r.details.bin, "wat");
    assert.match(r.details.text, /gercek/);
    assert.deepEqual([readdirSync(d), readdirSync(process.cwd())], once);
    assert.deepEqual(reaplus_wasm_exports("", wat).details.names, ["gercek"]);
  });
  it("ikili .wasm export ve path→b64", () => {
    const w = yaz("t.wasm", Buffer.from("0061736d0100000007050101610000", "hex"));
    assert.deepEqual(reaplus_wasm_exports("", w).details.names, ["a"]);
    assert.equal(Buffer.from(b64Girdi(undefined, w), "base64").length, 15);
  });
});

describe("dos / mips / aot", () => {
  it("MZ alanları", () => {
    const b = Buffer.alloc(64);
    b.write("MZ"); b.writeUInt16LE(0x1234, 20); b.writeUInt16LE(0x10, 22);
    assert.equal(reaplus_dos_mz(b).details.cs_ip, "10:1234");
  });
  it("küçük COM'da INT 21h ofset ve AH", () => {
    const r = reaplus_dos_int21(Buffer.from([0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x00, 0x4c, 0xcd, 0x21]));
    assert.deepEqual(r.details.cagrilar, [{ offset: 2, ah: "0x09" }, { offset: 7, ah: "0x4c" }]);
  });
  it("little-endian MIPS", () => {
    const b = Buffer.alloc(32);
    b.writeUInt32LE(0x0c000004, 0); b.writeUInt32LE(0x03e00008, 8);
    const r = reaplus_mips_funcs(b);
    assert.equal(r.details.endian, "le");
    assert.deepEqual(r.details.fonksiyonlar, ["0x10"]);
  });
  it("COM: wasm ve plist aday değil", () => {
    assert.equal(reaplus_dos_com(yaz("w.wasm", Buffer.from("0061736d01000000", "hex"))).ok, false);
    assert.equal(reaplus_dos_com(yaz("Info.plist", "<plist></plist>")).ok, false);
  });
  it("AOT: ikili taranır; ObjC/Swift yanlış pozitif yok", () => {
    const pe = Buffer.alloc(256); pe.write("MZ"); pe.write("S_P_CoreLib", 140);
    assert.equal(reaplus_aot_detect(pe, "").ok, true);
    assert.equal(reaplus_aot_objc("arr - [1, 2]").ok, false);
    assert.equal(reaplus_aot_swift("cost $sum $super").ok, false);
    assert.equal(reaplus_aot_swift("$sSayxG $s4main1fyyF").details.mangled, 2);
  });
});

// Denetim-2 regresyonu: ikili plist, ObjC metot adları (.o ve dylib), function
// starts sonlandırıcısı + __TEXT tabanı, load komutlarından dyld, bundle anatomisi.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { reaplus_apple_bundle, reaplus_apple_macho, reaplus_apple_plist } from "../dist/rea-domains/apple/Apple.js";
import { reaplus_macho_function_starts, reaplus_macho_objc } from "../dist/rea-domains/apple/MachoBridge.js";

const fx = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "static");

describe("apple/macho", () => {
  it("ikili plist çözülür", () => {
    const r = reaplus_apple_plist(join(fx, "Info.bplist"));
    assert.equal(r.ok, true, r.reason);
    assert.equal(r.details.bundleId, "com.ornek.ikili");
    assert.equal(r.details.bicim, "binary");
    assert.equal(r.details.anahtarTipleri.CFBundleVersion.deger, "42");
  });
  for (const f of ["objc.o", "objc.dylib"]) {
    it(`ObjC sınıf ve metot adları: ${f}`, () => {
      const r = reaplus_macho_objc(join(fx, f));
      assert.deepEqual(r.details.siniflar, ["Foo"]);
      assert.deepEqual(r.details.metotlar[0].ornek, ["sayi", "ayarla:ikinci:"]);
      assert.deepEqual(r.details.metotlar[0].sinifMetotlari, ["yeni"]);
    });
  }
  it("function starts sıfırda durur", () => {
    const r = reaplus_macho_function_starts(join(fx, "objc.dylib"));
    assert.equal(r.details.count, new Set(r.details.addresses).size);
  });
  it("dyld listesi load komutlarından gelir", () => {
    const r = reaplus_apple_macho(join(fx, "objc.dylib"));
    assert.equal(r.details.dyldKaynak, "load_commands");
    assert.deepEqual(r.details.dyld, ["/usr/lib/libornek.dylib"]);
  });
  it("bundle: plist alanları + ana ikili mimarisi; yalnız Info.plist'li klasör değil", () => {
    const d = mkdtempSync(join(tmpdir(), "rea-bundle-"));
    try {
      const app = join(d, "Ornek.app");
      mkdirSync(app);
      copyFileSync(join(fx, "Info.bplist"), join(app, "Info.plist"));
      copyFileSync(join(fx, "objc.dylib"), join(app, "Ornek"));
      const r = reaplus_apple_bundle(app);
      assert.equal(r.details.bundleId, "com.ornek.ikili");
      assert.deepEqual(r.details.anaIkili.mimariler, ["x86_64"]);
      const bos = join(d, "klasor");
      mkdirSync(bos);
      writeFileSync(join(bos, "Info.plist"), "<plist><dict></dict></plist>");
      assert.equal(reaplus_apple_bundle(bos).ok, false);
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
});

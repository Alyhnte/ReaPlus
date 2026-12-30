// Denetim-2 regresyonu: unpack yönlendirmesi CLR dizinine bakar; packer tespiti kullanılır;
// capability_matrix entropi hükmünü okur.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { dotnetDllMi, reaplus_unpack_try } from "../dist/rea-domains/unpack/Unpack.js";
import { reaplus_unpack_hunt } from "../dist/rea-domains/unpack/UnpackHunt.js";
import { reaplus_capability_matrix } from "../dist/rea-domains/apex-re/CapabilityMatrix.js";

const kok = dirname(fileURLToPath(import.meta.url));
const nativeDll = join(kok, "fixtures", "static", "sym.dll");

describe("unpack yönlendirme", () => {
  it("native DLL dotnet sayılmaz", () => {
    assert.equal(dotnetDllMi(nativeDll), false);
    assert.equal(reaplus_unpack_try(nativeDll).yontem, "dump-hunt");
    assert.equal(reaplus_unpack_hunt(nativeDll).karar, "dump");
  });
  it("PyInstaller cookie'si olan PE yeni çıkarıcıya yönlenir", () => {
    const d = mkdtempSync(join(tmpdir(), "rea-hunt-"));
    try {
      const f = join(d, "app.exe");
      writeFileSync(f, Buffer.concat([readFileSync(nativeDll), Buffer.from("MEI\x0c\x0b\x0a\x0b\x0e", "latin1"), Buffer.alloc(80)]));
      const r = reaplus_unpack_hunt(f);
      assert.equal(r.karar, "pyinstaller");
      assert.equal(r.adimlar[0].tool, "reaplus_pyinstaller_extract");
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
  it("yüksek entropili PE likely_packed=true verir ve paketlenmiş kuralı ateşler", () => {
    const d = mkdtempSync(join(tmpdir(), "rea-cap-"));
    try {
      const f = join(d, "p.exe");
      writeFileSync(f, Buffer.concat([readFileSync(nativeDll), randomBytes(256 * 1024)]));
      const r = reaplus_capability_matrix(f);
      assert.equal(r.details.signals_observed.likely_packed, true);
      assert.ok(r.details.capabilities.some((c) => c.id === "packed_high_entropy"));
    } finally { rmSync(d, { recursive: true, force: true }); }
  });
  const mscorlib = "C:/Windows/Microsoft.NET/Framework64/v4.0.30319/System.dll";
  it("gerçek .NET derlemesi tanınır", { skip: !existsSync(mscorlib) }, () => {
    assert.equal(dotnetDllMi(mscorlib), true);
  });
});

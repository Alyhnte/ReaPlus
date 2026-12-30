// Gerçek Ghidra headless (LIVE: REA_GHIDRA_DIR ister). Sunucu depo dışı cwd'den koşar.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as G from "../dist/rea-domains/ghidra/GhidraBridge.js";

const elf = join(dirname(fileURLToPath(import.meta.url)), "corpus", "mini_branch.elf");
const var_ = Boolean(process.env.REA_GHIDRA_DIR);

describe("ghidra canlı", { skip: !var_, timeout: 600_000 }, () => {
  it("funcs, imza, tip, ad/yorum ve decompile depo dışı cwd'de çalışır", () => {
    const gecici = mkdtempSync(join(tmpdir(), "rea-gh-live-"));
    process.env.REA_PROJECT_CACHE_DIR = gecici;
    process.chdir(gecici);
    const fn = G.reaplus_ghidra_funcs(elf);
    assert.equal(fn.ok, true, fn.neden);
    const a = "0x" + fn.fonksiyonlar[0].entry;
    const imza = G.reaplus_ghidra_apply_signature(elf, a, "int rea_test(int value)");
    assert.equal(imza.sonuc?.applied?.prototype, true, JSON.stringify(imza));
    for (const spec of [{ kind: "struct", name: "Pt", fields: [{ name: "x", type: "int" }] }, { kind: "typedef", name: "MyInt", target: "int" }]) {
      const r = G.reaplus_ghidra_define_type(elf, JSON.stringify(spec));
      assert.equal(r.ok, true, r.neden);
    }
    assert.equal(G.reaplus_ghidra_rename_comment(elf, a, "rea_renamed", "rea yorum").ok, true);
    const d = G.reaplus_ghidra_decompile(elf, a);
    assert.match(d.kod, /rea_renamed/);
    assert.match(d.kod, /rea yorum/);
    const yok = G.reaplus_ghidra_decompile(elf, "0x10");
    assert.equal(yok.ok, false);
    assert.doesNotMatch(yok.neden, /ENOENT/);
    process.chdir(tmpdir());
    rmSync(gecici, { recursive: true, force: true });
  });
});

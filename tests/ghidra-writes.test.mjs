// WP-31-C: Ghidra signature/type/batch bridge gates (offline; no headless run).
// Run: npm run build && node --test tests/ghidra-writes.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  reaplus_ghidra_apply_signature,
  reaplus_ghidra_define_type,
  reaplus_ghidra_batch_decompile,
  ghidraSignatureScript,
  ghidraDefineTypeScript,
} from "../dist/rea-domains/ghidra/GhidraBridge.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

describe("signature validation happens before any headless run", () => {
  it("rejects a bad address", () => {
    const r = reaplus_ghidra_apply_signature("hedef.bin", "not-an-addr", "int foo()");
    assert.equal(r.ok, false);
  });
  it("rejects a signature with statement separators", () => {
    const r = reaplus_ghidra_apply_signature("hedef.bin", "0x401000", "int foo(); system(1)");
    assert.equal(r.ok, false);
  });
  it("generated script carries the address and prototype", () => {
    const s = ghidraSignatureScript("0x401000", "int compute(int x)");
    assert.match(s, /0x401000/);
    assert.match(s, /int compute\(int x\)/);
    assert.match(s, /setPrototype|FunctionSignature/i);
  });
});

describe("data type definition validation", () => {
  it("struct spec generates a type script", () => {
    const s = ghidraDefineTypeScript({ kind: "struct", name: "Point", fields: [{ name: "x", type: "int" }, { name: "y", type: "int" }] });
    assert.match(s, /Point/);
    assert.match(s, /Structure|addField/i);
  });
  it("unknown kind is rejected", () => {
    const r = reaplus_ghidra_define_type("hedef.bin", JSON.stringify({ kind: "galaxy", name: "X" }));
    assert.equal(r.ok, false);
  });
  it("malformed JSON is rejected", () => {
    const r = reaplus_ghidra_define_type("hedef.bin", "{nope");
    assert.equal(r.ok, false);
  });
});

describe("batch decompile bounds", () => {
  it("empty address list is rejected", () => {
    const r = reaplus_ghidra_batch_decompile("hedef.bin", JSON.stringify([]));
    assert.equal(r.ok, false);
  });
  it("more than 50 addresses is rejected", () => {
    const many = JSON.stringify(Array.from({ length: 51 }, (_, i) => `0x${(0x401000 + i).toString(16)}`));
    const r = reaplus_ghidra_batch_decompile("hedef.bin", many);
    assert.equal(r.ok, false);
  });
  it("missing Ghidra gates before any run", () => {
    const r = reaplus_ghidra_batch_decompile("hedef.bin", JSON.stringify(["0x401000"]));
    assert.equal(r.ok, false);
    assert.equal(r.code, "capability_unsupported");
  });
});

describe("bridge scripts on disk", () => {
  it("ApplySignature.py and DefineType.py exist beside DumpDecompile.py", () => {
    for (const f of ["ApplySignature.py", "DefineType.py"]) {
      const txt = readFileSync(join(root, "src/rea-domains/ghidra/scripts", f), "utf8");
      assert.ok(txt.length > 100, `${f} present`);
    }
  });
});

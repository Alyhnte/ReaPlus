// The built-in YARA subset: the audit's silent false negatives, and loud errors.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseYara, scanYara, YaraError } from "../dist/rea-domains/forensics/yaraLite.js";

const buf = Buffer.concat([Buffer.from("MZ\x90\x00", "latin1"), Buffer.from("This program says Hello. ", "latin1"), Buffer.from("secret", "utf16le"), Buffer.alloc(100)]);
const run = (condition, strings = '$a = "This program"') =>
  scanYara(parseYara(`rule r { ${strings ? `strings: ${strings}` : ""} condition: ${condition} }`), buf).length === 1;

describe("yara-lite", () => {
  it("evaluates filesize, uintXX and regular expressions", () => {
    assert.equal(run("$a and filesize > 100"), true);
    assert.equal(run("$a and filesize > 1MB"), false);
    assert.equal(run("$a and uint16(0) == 0x5A4D"), true);
    assert.equal(run("uint16(0) == 0x5A4D", ""), true);
    assert.equal(run("uint16be(0) == 0x4D5A", ""), true);
    assert.equal(run("$a", "$a = /This [a-z]+/"), true);
    assert.equal(run("$a", "$a = /this PROGRAM/i"), true);
  });
  it("handles modifiers, hex syntax, counts, offsets and sets", () => {
    assert.equal(run("$a", '$a = "secret" wide'), true);
    assert.equal(run("$a", '$a = "secret"'), false);
    assert.equal(run("$a", '$a = "HELLO" nocase fullword'), true);
    assert.equal(run("$a", '$a = "ell" fullword'), false);
    assert.equal(run("$a at 0", "$a = { 4D 5? [0-2] 00 }"), true);
    assert.equal(run("$a", "$a = { 4D (5A | 00) ~00 }"), true);
    assert.equal(run("#a == 2 and @a[2] > @a[1]", '$a = "s "'), true);
    assert.equal(run("#a >= 1 and !a[1] == 4", '$a = "This"'), true);
    assert.equal(run("2 of ($s*)", '$s1 = "This" $s2 = "Hello" $t = "zzz"'), true);
    assert.equal(run("all of them", '$s1 = "This" $t = "zzz"'), false);
    assert.equal(run("50% of them", '$s1 = "This" $t = "zzz"'), true);
    assert.equal(run("$a in (0..3)", '$a = "This"'), false);
  });
  it("supports meta, comments and rule references", () => {
    const rules = parseYara('private rule mz { condition: uint16(0) == 0x5A4D }\n// note\nrule x : tag { meta: a = "}" n = 1 condition: mz /* c */ and filesize > 0 }');
    assert.deepEqual(scanYara(rules, buf).map((m) => m.rule), ["x"]);
  });
  it("throws on anything it cannot evaluate", () => {
    for (const rule of [
      'import "pe" rule r { condition: pe.number_of_sections > 0 }',
      'rule r { strings: $a = "x" xor condition: $a }',
      "rule r { condition: for any i in (0..1) : (true) }",
      'rule r { strings: $a = "x" condition: $b }',
      "rule r { condition: entrypoint == 0 }",
      "rule r { condition: }",
      'rule r { strings: $a = "x" condition: $a and }',
      "not a rule",
    ]) assert.throws(() => parseYara(rule), YaraError, rule);
  });
});

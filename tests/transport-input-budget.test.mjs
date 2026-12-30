// transport-input-budget.test.mjs: MCP-04 -- girdi bütçesi dispatched ONCE
// zorlanir (Dalga 25 / lane B). "compact" profili ve 13KB bayt bütçesi vardi
// ama hicbir cagri noktasinda kullanilmiyordu; ust akis (6.9-L275, #7905)
// 1.024 birlesik ogrenin sinirini ve pre-dispatch resource_constraint zarfini
// ister. Bu testLER kitaplık sozlesmesini sabitler: kisirma yok, hata zarfi
// var, "full" profili siniri sessizce atlamaz.
// Kos: npm run build sonrasi `node --test tests/transport-input-budget.test.mjs`.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  MAX_INPUT_ELEMENTS,
  enforceInputBudget,
  resourceConstraintResult,
} from "../dist/facade/compactSchema.js";

// Audit senaryosundaki gercek yuk: 2000 ogreli "api" JSON dizisi.
const buyukApi = JSON.stringify(
  Array.from({ length: 2000 }, (_, i) => ({ kaynak: "t", zaman: i, detay: "x" })),
);

describe("MCP-04 tasima girdi butcesi (enforceInputBudget)", () => {
  it("birlesik ogenin siniri 1024", () => {
    assert.equal(MAX_INPUT_ELEMENTS, 1024);
  });

  it("sinir altinda kisit yok (null)", () => {
    assert.equal(enforceInputBudget("reaplus_behavior_full", { api: "[1,2,3]" }), null);
    assert.equal(enforceInputBudget("health", {}), null);
    assert.equal(enforceInputBudget("health", undefined), null);
  });

  it("tam 1024 gecer, 1025 reddedilir (sinir dahil)", () => {
    assert.equal(enforceInputBudget("hea", { dizi: Array(1024).fill(1) }), null);
    const env = enforceInputBudget("reaplus_behavior_full", { dizi: Array(1025).fill(1) });
    assert.ok(env, "1025 oge reddedilmeli");
    assert.equal(env.reported_limits.max_input_elements, 1024);
  });

  it("2000 ogreli inline JSON api dizisi resource_constraint zarfini dondurur", () => {
    const args = { api: buyukApi };
    const env = enforceInputBudget("reaplus_behavior_full", args);
    assert.ok(env, "buyuk api reddedilmeli");
    assert.equal(env.code, "resource_constraint");
    assert.equal(env.resource, "transport");
    assert.equal(env.tool, "reaplus_behavior_full");
    assert.equal(env.reported_limits.max_input_elements, 1024);
    assert.equal(env.reason, "too_many_elements");
    assert.match(env.message, /reaplus_behavior_full/);
    assert.ok(env.violations.length >= 1);
    assert.ok(env.violations.every((v) => v.elements > v.limit));
  });

  it("varsayilan 'full' ve acik 'full' profili siniri atlamaz; 'compact' da zorlar", () => {
    for (const profil of [undefined, "full", "compact"]) {
      const env = enforceInputBudget("reaplus_behavior_full", { api: buyukApi }, profil);
      assert.ok(env, `profil=${String(profil)} siniri atlamamali`);
      assert.equal(env.code, "resource_constraint");
      assert.equal(env.reported_limits.max_input_elements, 1024);
    }
  });

  it("birden fazla dizinin toplami 1024'u asarsa reddedilir (birlesik sayim)", () => {
    const env = enforceInputBudget("reaplus_behavior_full", { api: "[".concat("1,".repeat(599), "1]"), net: Array(600).fill(1) });
    assert.ok(env, "600+600 = 1200 > 1024 reddedilmeli");
    assert.equal(env.reported_limits.max_input_elements, 1024);
  });

  it("ice ice nesne ve diziler sayilir; bos dizi/parse edilemeyen metin sayilmaz", () => {
    assert.equal(enforceInputBudget("x", { katman: { ic: Array(1100).fill(0) } })?.code, "resource_constraint");
    assert.equal(enforceInputBudget("x", { dizi: [] }), null);
    assert.equal(enforceInputBudget("x", { api: "bu json degil {" }), null);
  });

  it("kisirma yapmaz: gelen arguman aynen durur", () => {
    const args = { api: buyukApi };
    const kopya = { ...args };
    enforceInputBudget("reaplus_behavior_full", args);
    assert.deepEqual(args, kopya);
    assert.equal(args.api.length, buyukApi.length);
  });

  it("bilinmeyen profil sessizce gecmez, erken patlar", () => {
    assert.throws(
      () => enforceInputBudget("x", { dizi: [1] }, "off"),
      /desteklenmeyen girdi profili/,
    );
  });

  it("compact profilde 13KB bayt bütcesi de zorlanir", () => {
    const env = enforceInputBudget("x", { veri: "x".repeat(14 * 1024) }, "compact");
    assert.ok(env, "13KB ustu compact girdi reddedilmeli");
    assert.equal(env.code, "resource_constraint");
    assert.equal(env.resource, "transport");
    assert.equal(env.reported_limits.max_input_elements, 1024);
    assert.equal(env.reported_limits.max_input_bytes, 13 * 1024);
  });
});

describe("MCP-04 pre-dispatch zarfı (handler calismadan doner)", () => {
  it("resourceConstraintResult isError + structuredContent + text JSON tasir", () => {
    const env = enforceInputBudget("reaplus_behavior_full", { api: buyukApi });
    const sonuc = resourceConstraintResult(env);
    assert.equal(sonuc.isError, true);
    assert.deepEqual(sonuc.structuredContent, env);
    const metin = sonuc.content.find((c) => c.type === "text");
    assert.ok(metin);
    assert.deepEqual(JSON.parse(metin.text), env);
  });

  it("kisit varsa handler cagirilmadan hata dondurulur", async () => {
    let cagrildi = false;
    const handler = async (args) => {
      cagrildi = true;
      return { ok: true, tool: "reaplus_behavior_full" };
    };
    // registerReaTools.ts'deki calistir()'in kullandigi minimum desendir.
    const dispatch = async (ad, args, is) => {
      const kisit = enforceInputBudget(ad, args);
      if (kisit) return resourceConstraintResult(kisit);
      return handler(args);
    };
    const sonuc = await dispatch("reaplus_behavior_full", { api: buyukApi }, handler);
    assert.equal(cagrildi, false, "handler asla cagrilmamali");
    assert.equal(sonuc.isError, true);
    assert.equal(sonuc.structuredContent.code, "resource_constraint");
    assert.equal(sonuc.structuredContent.reported_limits.max_input_elements, 1024);
    assert.notEqual(sonuc.structuredContent.ok, true, "handler uretimi ok:true gorunmemeli");

    const gecerli = await dispatch("reaplus_behavior_full", { api: "[1,2]" }, handler);
    assert.equal(cagrildi, true, "kucuk girdi handler'a ulasmali");
    assert.deepEqual(gecerli, { ok: true, tool: "reaplus_behavior_full" });
  });
});

describe("MCP-05 outputSchema profile", () => {
  it("defaults to full and rejects unknown values", async () => {
    const { parseOutputSchemaProfile, shouldAdvertiseOutputSchema } =
      await import("../dist/server/conduitMetadata.js");
    assert.equal(parseOutputSchemaProfile({}), "full");
    assert.equal(parseOutputSchemaProfile({ REA_MCP_OUTPUT_SCHEMA_PROFILE: "off" }), "off");
    assert.equal(parseOutputSchemaProfile({ REA_MCP_OUTPUT_SCHEMA_PROFILE: "compact" }), "compact");
    assert.throws(() => parseOutputSchemaProfile({ REA_MCP_OUTPUT_SCHEMA_PROFILE: "yes" }), /invalid/);
    assert.equal(shouldAdvertiseOutputSchema("full"), true);
    assert.equal(shouldAdvertiseOutputSchema("compact"), true);
    assert.equal(shouldAdvertiseOutputSchema("off"), false);
  });
});

// analysis-settings.test.mjs: WP-33-D - effective settings inspect + validate (mutasyonsuz).
// Kos: node --test tests/analysis-settings.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_analysis_settings, reaplus_analysis_settings_validate } from "../dist/facade/analysisSettings.js";

describe("reaplus_analysis_settings (inspect)", () => {
  it("varsayilan env'de gercek parser degerlerini doner", () => {
    const r = reaplus_analysis_settings({});
    assert.equal(r.ok, true, JSON.stringify(r));
    const s = r.details.settings;
    assert.equal(s.sessionTtlEnabled, true);
    assert.equal(s.sessionTtlMs, 30 * 60 * 1000);
    assert.equal(s.outputSchemaProfile, "full");
    assert.equal(s.catalogProfile, "full");
    assert.equal(s.asyncJobsEnabled, false);
    assert.deepEqual(s.toolsetProfiles, ["moe"]);
    assert.equal(s.toolFamilies, null);
    assert.equal(r.details.errors.length, 0);
  });

  it("env override degerleri yansir", () => {
    const r = reaplus_analysis_settings({
      REA_SESSION_TTL_MS: "0",
      REA_MCP_OUTPUT_SCHEMA_PROFILE: "compact",
      REA_TOOLSETS: "web,android",
      REA_SESSION_QUEUE: "1",
      REA_SESSION_QUEUE_MAX: "7",
      REA_ASYNC_JOBS: "1",
    });
    const s = r.details.settings;
    assert.equal(s.sessionTtlEnabled, false);
    assert.equal(s.sessionTtlMs, 0);
    assert.equal(s.outputSchemaProfile, "compact");
    assert.deepEqual(s.toolsetProfiles, ["web", "android"]);
    assert.equal(s.sessionQueueEnabled, true);
    assert.equal(s.sessionQueueMaxDepth, 7);
    assert.equal(s.asyncJobsEnabled, true);
  });

  it("bozuk env tek bolumu dusurur, diger bolumler errors ile surer (sessiz varsayilan yok)", () => {
    const r = reaplus_analysis_settings({ REA_SESSION_TTL_MS: "abc", REA_TOOLSETS: "bogus-profil" });
    assert.equal(r.ok, true);
    const sections = r.details.errors.map((e) => e.section);
    assert.ok(sections.includes("sessionTtl"), sections.join(","));
    assert.ok(sections.includes("toolsets"), sections.join(","));
    assert.equal(r.details.settings.outputSchemaProfile, "full");
  });
});

describe("reaplus_analysis_settings_validate", () => {
  it("gecerli/gecersiz degerleri ayni parser hatalariyla bildirir, process.env degismez", () => {
    const before = { ...process.env };
    const r = reaplus_analysis_settings_validate({
      REA_SESSION_TTL_MS: "0",
      REA_HTTP_RATE_LIMIT_PER_MIN: "-3",
      REA_MCP_OUTPUT_SCHEMA_PROFILE: "bogus",
      REA_TOOLSETS: "web",
      REA_BILINMEYEN_AYAR: "1",
    });
    assert.equal(r.ok, true, JSON.stringify(r));
    const byKey = Object.fromEntries(r.details.results.map((x) => [x.key, x]));
    assert.equal(byKey.REA_SESSION_TTL_MS.valid, true);
    assert.equal(byKey.REA_HTTP_RATE_LIMIT_PER_MIN.valid, false);
    assert.match(byKey.REA_HTTP_RATE_LIMIT_PER_MIN.error, /REA_HTTP_RATE_LIMIT_PER_MIN/);
    assert.equal(byKey.REA_MCP_OUTPUT_SCHEMA_PROFILE.valid, false);
    assert.equal(byKey.REA_TOOLSETS.valid, true);
    assert.equal(byKey.REA_BILINMEYEN_AYAR.valid, false);
    assert.equal(r.details.valid, false);
    assert.deepEqual({ ...process.env }, before);
  });

  it("tum gecerli degisiklik valid:true doner", () => {
    const r = reaplus_analysis_settings_validate({
      REA_SESSION_TTL_MS: "60000",
      REA_SESSION_QUEUE_MAX: "16",
      REA_MCP_TOOL_CATALOG_PROFILE: "hot-cold",
      REA_MCP_TOOL_FAMILIES: "android,pcap",
    });
    assert.equal(r.details.valid, true, JSON.stringify(r.details.results));
  });
});

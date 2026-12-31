// autopilot, katalog imzali Windows dosyasina "imzasiz" dememeli (authenticode_verify ile celisiyordu).
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { mcpBaglan } from "./helpers/mcp.mjs";

const windows = process.platform === "win32";

describe("autopilot: gomulu imzasi olmayan PE", { skip: !windows }, () => {
  const dir = mkdtempSync(join(tmpdir(), "rea-imza-"));
  after(() => rmSync(dir, { recursive: true, force: true }));

  const tara = async (kaynak, ad) => {
    const hedef = join(dir, ad);
    copyFileSync(kaynak, hedef);
    const mcp = await mcpBaglan();
    try {
      return (await mcp.cagir("reaplus_autopilot", { path: hedef })).govde;
    } finally {
      await mcp.kapat();
    }
  };

  it("katalog imzali notepad.exe imzasiz diye isaretlenmez", async () => {
    const r = await tara(join(process.env.SystemRoot, "System32", "notepad.exe"), "notepad.exe");
    assert.equal(r.details.digest.pe.cert_status, "catalog-signed");
    assert.ok(!r.details.risk.highlights.some((h) => /unsigned/i.test(h)), r.details.risk.highlights.join(" | "));
  });

  it("gercekten imzasiz PE yine isaretlenir", async () => {
    const r = await tara(fileURLToPath(new URL("./corpus/real_tiny.exe", import.meta.url)), "tiny.exe");
    assert.ok(r.details.risk.highlights.includes("PE binary is unsigned"), r.details.risk.highlights.join(" | "));
  });
});

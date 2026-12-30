// Smaller audit improvements, called through the real server.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reaplus_bindiff_fonksiyonlar, reaplus_bindiff_karsilastir } from "../dist/rea-domains/diff/BinaryDiff.js";
import { startServer } from "./helpers/mcp-client.mjs";

let server, dir;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rea-impr-"));
  server = await startServer({ REA_KB_DIR: join(dir, "kb") });
});
after(() => {
  server?.close();
  rmSync(dir, { recursive: true, force: true });
});
const call = async (name, args) => {
  const r = await server.call(name, args);
  return { error: r.isError === true, text: r.content[0].text, data: r.structuredContent ?? JSON.parse(r.content[0].text) };
};

describe("audit improvements", () => {
  it("REA_ARTIFACT_THRESHOLD_KB applies in full mode too", async () => {
    const { getSpilloverConfig } = await import("../dist/server/artifactStore.js");
    assert.equal(getSpilloverConfig({ REA_TOOLSETS: "all", REA_ARTIFACT_THRESHOLD_KB: "8" }).thresholdBytes, 8192);
    assert.equal(getSpilloverConfig({ REA_TOOLSETS: "all" }).thresholdBytes, 524288);
  });
  it("bindiff takes two paths and uses .pdata on x64", { skip: process.platform !== "win32" }, async () => {
    const exe = process.execPath;
    const f = reaplus_bindiff_fonksiyonlar(exe);
    assert.equal(f.sinir, "pdata");
    assert.deepEqual(reaplus_bindiff_karsilastir("C:/Windows/System32/cmd.exe", "C:/Windows/System32/cmd.exe").ozet.degisen, 0);
    const r = await call("reaplus_bindiff_karsilastir", { old_path: "C:/Windows/System32/whoami.exe", new_path: "C:/Windows/System32/whoami.exe" });
    assert.equal(r.error, false, r.text);
  });
  it("sniff accepts a path and does not call every zip an APK", async () => {
    const zip = join(dir, "a.zip");
    writeFileSync(zip, Buffer.from("PK\x03\x04something.txt"));
    assert.equal((await call("reaplus_sniff", { path: zip })).data.tip, "zip");
  });
  it("kb: a hash prefix finds the knowledge base; clear needs confirm", async () => {
    const sha = "ab".repeat(32);
    await call("reaplus_kb_annotate", { target: sha, address: "0x401000", name: "main" });
    const listed = await call("reaplus_kb_annotate", { target: sha.slice(0, 16), action: "search", query: "main" });
    assert.match(listed.text, /1 matching/);
    assert.match((await call("reaplus_kb_annotate", { target: sha, action: "clear" })).text, /confirm/);
    const exported = await call("reaplus_kb_export", { target: sha, format: "x64dbg", image_base: "0x400000" });
    assert.match(exported.text, /0x1000/);
  });
  it("fs_diff accepts snapshot files and sees same-size edits with hashes", async () => {
    const tree = mkdtempSync(join(dir, "tree-"));
    writeFileSync(join(tree, "a"), "1111");
    const first = await call("reaplus_fs_snapshot", { path: tree, hash: true });
    const before = join(dir, "before.json");
    writeFileSync(before, JSON.stringify(first.data));
    writeFileSync(join(tree, "a"), "2222");
    const second = await call("reaplus_fs_snapshot", { path: tree, hash: true });
    const diff = await call("reaplus_fs_diff", { once: before, sonra: JSON.stringify(second.data) });
    assert.match(diff.text, /~1/);
  });
  it("investigate plans real tools and follows the question", async () => {
    const js = join(dir, "app.js");
    writeFileSync(js, "var a = 1;");
    const plan = (await call("reaplus_investigate", { path: js, soru: "find crypto constants" })).data.plan;
    assert.deepEqual(plan.slice(0, 1).map((s) => s.tool), ["reaplus_js_deobfuscate"]);
    assert.ok(plan.some((s) => s.tool === "reaplus_crypto_constants"));
    assert.ok(plan.every((s) => server.tools.some((t) => t.name === s.tool)), JSON.stringify(plan));
  });
  it("scan_repo sees sources, takes a single file and names real tools", async () => {
    const script = join(dir, "tool.py");
    writeFileSync(script, "print(1)");
    const r = await call("reaplus_scan_repo", { path: script });
    assert.equal(r.data.details.planlar[0].arac, "reaplus_file_strings", r.text);
  });
  it("readiness derives counts from a ledger", async () => {
    const ledger = { links: [{ durum: "testli", test: "t" }, { durum: "açık", test: "" }] };
    const r = await call("reaplus_readiness", { text: JSON.stringify(ledger) });
    assert.equal(r.data.skor, 70, r.text);
  });
});

describe("audit common issues", () => {
  it("a bad JSON argument is not answered with autopilot", async () => {
    const r = await call("reaplus_evidence_verify", { text: "{}" }).catch((e) => ({ text: e.message }));
    assert.doesNotMatch(r.text, /TARGET_PATH/);
  });
  it("tool descriptions are English sentences", () => {
    const bad = server.tools.filter((t) => t.name.startsWith("reaplus_") && (/[çğışİ]/.test(t.description.replace(/state \S+?\)/g, "")) || t.description.split(/\s+/).length < 3));
    assert.deepEqual(bad.map((t) => `${t.name}: ${t.description}`), []);
  });
});

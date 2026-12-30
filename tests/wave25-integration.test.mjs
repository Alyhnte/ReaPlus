// WP-25-D: wave-25 integration gates (offline only).
// Run: npm run build && node --test tests/wave25-integration.test.mjs
import { after, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { createReaPlusMcpServer, isRequestHostAllowed } from "../dist/server.js";
import { registry, SessionExpiredError } from "../dist/conduit-core/registry.js";
import { raceWithCancellation } from "../dist/server/registerReaTools.js";

const onceki = {
  async: process.env.REA_ASYNC_JOBS,
  ttl: process.env.REA_SESSION_TTL_MS,
  output: process.env.REA_MCP_OUTPUT_SCHEMA_PROFILE,
  toolsets: process.env.REA_TOOLSETS,
};
after(() => {
  for (const [k, v] of [
    ["REA_ASYNC_JOBS", onceki.async],
    ["REA_SESSION_TTL_MS", onceki.ttl],
    ["REA_MCP_OUTPUT_SCHEMA_PROFILE", onceki.output],
    ["REA_TOOLSETS", onceki.toolsets],
  ]) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

async function baglan() {
  process.env.REA_TOOLSETS = "all";
  const server = createReaPlusMcpServer({ transport: "http" });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const replies = new Map();
  let id = 0;
  clientT.onmessage = (m) => { if (m.id !== undefined) replies.set(m.id, m); };
  const send = async (method, params) => {
    const i = ++id;
    await clientT.send({ jsonrpc: "2.0", id: i, method, params });
    for (let k = 0; k < 250 && !replies.has(i); k++) await new Promise((r) => setTimeout(r, 10));
    const y = replies.get(i);
    assert.ok(y, `${method} yaniti gelmedi`);
    assert.ok(!y.error, `${method} protokol hatasi: ${JSON.stringify(y.error)}`);
    return y.result;
  };
  await server.connect(serverT);
  await clientT.start();
  await send("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "wave25-test", version: "0" } });
  await clientT.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
  const call = (name, args) => send("tools/call", { name, arguments: args });
  const govde = (r) => JSON.parse(r.content.find((c) => c.type === "text").text);
  const listTools = async () => {
    const all = [];
    let cursor;
    do {
      const page = await send("tools/list", cursor ? { cursor } : {});
      all.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor);
    return all;
  };
  return { call, govde, listTools, close: () => server.close() };
}

describe("same-tick cancel retains a completed result", () => {
  it("keeps value when cancellation wins the race", async () => {
    let done;
    const work = new Promise((r) => { done = r; });
    let cancel;
    const cancellation = new Promise((r) => { cancel = r; });
    const p = raceWithCancellation(work, cancellation);
    done({ ok: true, tool: "x" });
    cancel("user_cancel");
    const r = await p;
    assert.equal(r.cancelled, true);
    assert.equal(r.hasValue, true);
    assert.deepEqual(r.value, { ok: true, tool: "x" });
  });

  it("returns cancelled when no value settled", async () => {
    let cancel;
    const cancellation = new Promise((r) => { cancel = r; });
    const p = raceWithCancellation(new Promise(() => {}), cancellation);
    cancel("user_cancel");
    const r = await p;
    assert.equal(r.cancelled, true);
    assert.equal(r.hasValue, false);
  });
});

describe("server boundary wiring", () => {
  it("applies REA_SESSION_TTL_MS to the process-wide registry", () => {
    process.env.REA_SESSION_TTL_MS = "50";
    createReaPlusMcpServer();
    const s = registry.open("radare2");
    s.createdAt = new Date(Date.now() - 1000).toISOString();
    assert.throws(() => registry.require(s.id), (e) =>
      e instanceof SessionExpiredError && e.code === "session_expired");
    assert.equal(registry.get(s.id), undefined);
  });

  it("suggests a close tool name on an unknown call", async () => {
    const c = await baglan();
    try {
      const r = c.govde(await c.call("reaplus_ghidra_decompil", {}));
      assert.equal(r.ok, false);
      assert.equal(r.code, "unknown_tool");
      assert.ok(Array.isArray(r.suggestions));
      assert.ok(r.suggestions.includes("reaplus_ghidra_decompile"));
    } finally {
      await c.close();
    }
  });

  it("rejects an oversized inline array before the handler runs", async () => {
    const c = await baglan();
    try {
      const r = await c.call("reaplus_behavior_full", {
        api: JSON.stringify(Array.from({ length: 2000 }, (_, i) => ({ kaynak: "t", zaman: i, detay: "x" }))),
      });
      assert.equal(r.isError, true);
      assert.equal(r.structuredContent.code, "resource_constraint");
      assert.equal(r.structuredContent.resource, "transport");
      assert.equal(r.structuredContent.reported_limits.max_input_elements, 1024);
    } finally {
      await c.close();
    }
  });

  it("omits outputSchema when the profile is off", async () => {
    process.env.REA_MCP_OUTPUT_SCHEMA_PROFILE = "off";
    const c = await baglan();
    try {
      const tools = await c.listTools();
      assert.ok(tools.length > 0);
      assert.equal(tools.some((t) => t.outputSchema !== undefined), false);
    } finally {
      delete process.env.REA_MCP_OUTPUT_SCHEMA_PROFILE;
      await c.close();
    }
  });

  it("gates Host headers on a non-loopback bind", () => {
    assert.equal(isRequestHostAllowed("0.0.0.0", "lab.local:3847", { MCP_ALLOWED_HOSTS: "lab.local" }), true);
    assert.equal(isRequestHostAllowed("0.0.0.0", "evil.example", { MCP_ALLOWED_HOSTS: "lab.local" }), false);
    assert.equal(isRequestHostAllowed("127.0.0.1", "localhost", {}), true);
  });

  it("returns a typed envelope for a wrong-kind evidence verify call", async () => {
    const c = await baglan();
    try {
      const r = c.govde(await c.call("reaplus_evidence_verify", {
        text: JSON.stringify({ target: { kind: "file" }, execution: {} }),
      }));
      assert.equal(r.ok, false);
      assert.equal(r.code, "invalid_request");
      assert.equal(r.details.reason, "wrong-kind");
      assert.ok(r.details.issues[0].field);
    } finally {
      await c.close();
    }
  });

  it("shares async jobs across two stateless HTTP server instances", async () => {
    process.env.REA_ASYNC_JOBS = "1";
    const dir = mkdtempSync(join(tmpdir(), "rea-wave25-jobs-"));
    writeFileSync(join(dir, "a.txt"), "ok");
    const a = await baglan();
    const b = await baglan();
    try {
      const started = a.govde(await a.call("reaplus_job_start", { tool: "reaplus_scan_repo", arguments: { path: dir } }));
      assert.equal(started.ok, true);
      const status = b.govde(await b.call("reaplus_job_status", { job_id: started.job.id }));
      assert.equal(status.ok, true, "the second server instance must see the job");
      assert.equal(status.job.tool, "reaplus_scan_repo");
    } finally {
      await a.close();
      await b.close();
    }
  });
});

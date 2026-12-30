// WP-29-D: discover_tools kaydı, input_schema sunumu ve unknown-tool önerisi.
// Koş: npm run build && node --test tests/discovery-suggest.test.mjs
// Yalnız tools/list ve tools/call; canlı arac/cihaz/debugger yok.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { createReaPlusMcpServer } from "../dist/server.js";

async function withServer(env, fn) {
  const keys = ["REA_MCP_TOOL_CATALOG_PROFILE", "REA_MCP_TOOL_FAMILIES", "REA_TOOLSETS"];
  const saved = new Map(keys.map((k) => [k, process.env[k]]));
  for (const k of keys) {
    if (env[k] === undefined) {
      if (k === "REA_TOOLSETS") process.env[k] = "all";
      else delete process.env[k];
    } else process.env[k] = env[k];
  }
  const server = createReaPlusMcpServer();
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  const replies = new Map();
  let id = 0;
  clientT.onmessage = (m) => { if (m.id !== undefined) replies.set(m.id, m); };
  const send = async (method, params) => {
    const n = ++id;
    await clientT.send({ jsonrpc: "2.0", id: n, method, params });
    for (let i = 0; i < 250 && !replies.has(n); i++) await new Promise((r) => setTimeout(r, 20));
    const reply = replies.get(n);
    assert.ok(reply, `${method} yanıtı gelmedi`);
    return reply;
  };
  try {
    await server.connect(serverT);
    await clientT.start();
    await send("initialize", {
      protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "discovery-test", version: "0" },
    });
    await clientT.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
    return await fn({ send });
  } finally {
    try { await server.close(); } catch { /* kapalı */ }
    try { await clientT.close(); } catch { /* kapalı */ }
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

async function tools(send) {
  const all = [];
  let cursor;
  do {
    const page = (await send("tools/list", cursor ? { cursor } : {})).result;
    all.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  return all;
}

describe("WP-29-D discover_tools registration", () => {
  it("default full profile keeps the 304-tool surface unchanged", async () => {
    await withServer({}, async ({ send }) => {
      const list = await tools(send);
      assert.equal(list.length, 304);
      assert.ok(!list.some((t) => t.name === "discover_tools"));
    });
  });

  it("hot-cold profile registers discover_tools with schema and read-only annotation", async () => {
    await withServer({ REA_MCP_TOOL_CATALOG_PROFILE: "hot-cold" }, async ({ send }) => {
      const list = await tools(send);
      assert.equal(list.length, 305);
      const tool = list.find((t) => t.name === "discover_tools");
      assert.ok(tool);
      assert.ok(tool.inputSchema);
      assert.ok(tool.outputSchema);
      assert.equal(tool.annotations.readOnlyHint, true);
    });
  });

  it("query mode pages ranked tools; names mode returns full descriptors with input_schema", async () => {
    await withServer({ REA_MCP_TOOL_CATALOG_PROFILE: "hot-cold" }, async ({ send }) => {
      const query = await send("tools/call", { name: "discover_tools", arguments: { query: "adb", limit: 2 } });
      assert.ok(!query.result.isError);
      const body = query.result.structuredContent;
      assert.equal(body.ok, true);
      assert.equal(body.profile, "hot-cold");
      assert.ok(body.tools.length <= 2);
      assert.ok(body.tools[0].name.includes("adb"));
      assert.ok(typeof body.next_offset === "number" || body.next_offset === null);

      const exact = await send("tools/call", { name: "discover_tools", arguments: { names: ["reaplus_adb_devices"] } });
      const exactBody = exact.result.structuredContent;
      assert.equal(exactBody.tools[0].name, "reaplus_adb_devices");
      assert.equal(exactBody.tools[0].input_schema.type, "object");
      assert.equal(exactBody.next_offset, null);
    });
  });

  it("malformed discovery and unknown tool names return typed envelopes", async () => {
    await withServer({ REA_MCP_TOOL_CATALOG_PROFILE: "hot-cold" }, async ({ send }) => {
      const bad = await send("tools/call", {
        name: "discover_tools", arguments: { names: ["health"], query: "adb" },
      });
      assert.equal(bad.result.isError, true);
      assert.equal(bad.result.structuredContent.failure_kind, "invalid_request");
      assert.equal(bad.result.structuredContent.code, "invalid_request");

      const unknown = await send("tools/call", { name: "reaplus_ghidra_decompil", arguments: {} });
      assert.equal(unknown.result.isError, true);
      const body = unknown.result.structuredContent ?? JSON.parse(unknown.result.content[0].text);
      assert.ok(body.suggestions.includes("reaplus_ghidra_decompile"));
    });
  });
});

// Every tool of the server must be reachable through expert_gate and route_intent.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { MOE_EXPERTS } from "../dist/server/moeRouter.js";
import { startServer } from "./helpers/mcp-client.mjs";

let server, names;
before(async () => {
  server = await startServer({});
  names = server.tools.map((t) => t.name);
});
after(() => server?.close());
const json = async (name, args) => {
  const r = await server.call(name, args);
  return r.structuredContent ?? JSON.parse(r.content[0].text);
};

describe("routing coverage", () => {
  it("every tool is in an expert pack, and packs name only real tools", () => {
    const packed = new Set(MOE_EXPERTS.flatMap((e) => e.tools));
    assert.deepEqual(names.filter((n) => !packed.has(n)), []);
    assert.deepEqual([...packed].filter((n) => !names.includes(n)), []);
  });
  it("route_intent finds every tool by its name", async () => {
    const lost = [];
    for (const name of names) {
      const r = await json("reaplus_route_intent", { question: name });
      if (r.details.recommended_first !== name) lost.push(`${name} -> ${r.details.recommended_first}`);
    }
    assert.deepEqual(lost, []);
  });
  it("routes the requests the audit reported", async () => {
    for (const [question, tool] of [
      ["angr symbolic execution", "reaplus_angr_explore"],
      ["fuzz this program", "reaplus_afl_fuzz"],
      ["read registers debugger", "debug_registers"],
      [".net il2cpp", "reaplus_il2cpp_dump"],
      ["bellekte değer ara", "reaplus_mem_scan"],
    ]) {
      assert.equal((await json("reaplus_route_intent", { question })).details.recommended_first, tool, question);
    }
  });
  it("expert_run executes a conduit tool hidden from tools/list", async () => {
    const small = await startServer({ REA_TOOLSETS: "moe" });
    try {
      assert.ok(!small.tools.some((t) => t.name === "session_list"));
      const r = await small.call("reaplus_expert_run", { tool: "session_list", arguments: {} });
      assert.notEqual(r.isError, true, r.content[0].text);
      const gate = await small.call("reaplus_expert_gate", { experts: ["live-debug-session"] });
      assert.match(gate.content[0].text, /debug_registers/);
    } finally {
      small.close();
    }
  });
});

// Every argument template of the guided workflows must fit its tool's schema.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { GUIDED_WORKFLOWS } from "../dist/rea-domains/application/GuidedWorkflows.js";
import { startServer } from "./helpers/mcp-client.mjs";

let server;
before(async () => { server = await startServer(); });
after(() => server?.close());

describe("guided workflow templates", () => {
  it("use existing parameters and give every required one", () => {
    const schemas = new Map(server.tools.map((t) => [t.name, t.inputSchema]));
    const wrong = [];
    for (const step of GUIDED_WORKFLOWS.flatMap((w) => w.steps)) {
      const schema = schemas.get(step.tool);
      assert.ok(schema, `unknown tool ${step.tool}`);
      const given = Object.keys(step.arguments_template ?? {});
      const extra = given.filter((k) => !(k in (schema.properties ?? {})));
      const missing = (schema.required ?? []).filter((k) => !given.includes(k));
      if (extra.length || missing.length) wrong.push(`${step.tool}: unknown [${extra}] missing [${missing}]`);
    }
    assert.deepEqual(wrong, []);
  });
});

// guided-workflows.test.mjs: WP-33-D - guided workflow descriptor listesi (calistirma yok).
// Kos: node --test tests/guided-workflows.test.mjs
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { reaplus_guided_workflows, GUIDED_WORKFLOWS } from "../dist/rea-domains/application/GuidedWorkflows.js";
import { REA_TOOL_NAMES } from "../dist/server/registerReaTools.js";

describe("reaplus_guided_workflows", () => {
  it("her adimdaki tool gercekten kayitli bir rea aracidir (uydurma tool yok)", () => {
    assert.ok(GUIDED_WORKFLOWS.length >= 3);
    const names = new Set(REA_TOOL_NAMES);
    for (const wf of GUIDED_WORKFLOWS) {
      assert.ok(wf.id && wf.title && Array.isArray(wf.steps) && wf.steps.length > 0, wf.id);
      for (const step of wf.steps) {
        assert.ok(names.has(step.tool), `${wf.id} adimi kayitsiz tool: ${step.tool}`);
        assert.ok(step.purpose && step.purpose.length > 0, `${wf.id}/${step.tool} purpose bos`);
      }
    }
  });

  it("id filtresi tek workflow doner; bilinmeyen id invalid_argument", () => {
    const r = reaplus_guided_workflows({ id: GUIDED_WORKFLOWS[0].id });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.details.workflows.length, 1);
    assert.equal(r.details.workflows[0].id, GUIDED_WORKFLOWS[0].id);
    const bad = reaplus_guided_workflows({ id: "yok-boyle-workflow" });
    assert.equal(bad.ok, false);
    assert.equal(bad.code, "invalid_argument");
  });

  it("sayfalama calisir: limit + next_offset", () => {
    const r = reaplus_guided_workflows({ limit: 2 });
    assert.equal(r.ok, true);
    assert.equal(r.details.page.items.length, 2);
    assert.ok(r.details.page.total >= 2);
    if (r.details.page.total > 2) assert.equal(r.details.page.next_offset, 2);
  });
});

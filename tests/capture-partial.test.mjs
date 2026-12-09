// capture-partial.test.mjs: RP-CAPTURE-01 — çok adımlı capture sonraki bir
// adım patlarsa önceki başarılı okumaları kısmi checkpoint olarak kaydeder.
// Gerçek Frida/debugger yok; sahte engine.callAgent kullanılır.
// Koş: node --test tests/capture-partial.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { capture } from "../dist/conduit-core/dynamic_tools.js";
import { clearCheckpoints, listCheckpoints } from "../dist/conduit-core/snapshots.js";

const ID = "capture-partial-1";
afterEach(() => clearCheckpoints(ID));

function sahteEngine(arama) {
  return {
    id: "frida",
    callAgent: async (_sid, ad, args) => {
      const cevap = arama[ad];
      if (cevap instanceof Error) throw cevap;
      return typeof cevap === "function" ? cevap(args) : cevap;
    },
  };
}

const TEMEL = {
  listThreads: { threads: [{ id: 7, state: "running", entry: "0x1000" }], activeThreadId: 7 },
  instructionPointer: "0x401000",
  readMemory: { address: "0x401000", hex: "4889c8", size: 3 },
};

describe("RP-CAPTURE-01: kısmi checkpoint", () => {
  it("threadContext hatası önceki okumaları kaydeder ve secondary_failures taşır", async () => {
    const engine = sahteEngine({
      ...TEMEL,
      threadContext: new Error("threadContext RPC failed"),
    });
    const r = await capture(engine, ID, 16);
    assert.ok(r.checkpoint, "kısmi checkpoint üretilmeli");
    assert.equal(r.checkpoint.address, "0x401000");
    assert.equal(r.checkpoint.memoryHex, "4889c8");
    assert.equal(r.checkpoint.threads.length, 1);
    assert.ok(Array.isArray(r.secondary_failures));
    assert.equal(r.secondary_failures.length, 1);
    assert.equal(r.secondary_failures[0].step, "threadContext");
    assert.match(r.secondary_failures[0].cause, /threadContext RPC failed/);
    const kayitli = listCheckpoints(ID);
    assert.equal(kayitli.length, 1, "addCheckpoint tam bir kez çağrılmalı");
    assert.equal(kayitli[0].memoryHex, "4889c8");
  });

  it("tüm adımlar başarılıysa secondary_failures yok", async () => {
    const engine = sahteEngine({
      ...TEMEL,
      threadContext: { general: { rax: "0x1" } },
    });
    const r = await capture(engine, ID, 16);
    assert.equal(r.secondary_failures, undefined);
    assert.equal(r.checkpoint.registers.rax, "0x1");
    assert.equal(listCheckpoints(ID).length, 1);
  });
});

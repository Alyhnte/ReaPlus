// r2-cleanup-owner.test.mjs: RP-R2-01 — r2 kapatma sahipliği ve hata raporu.
// Sahte pipe kullanılır; gerçek r2/taskkill süreci doğmaz.
// Koş: node --test tests/r2-cleanup-owner.test.mjs
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { __r2TestHooks, radare2Engine } from "../dist/conduit-core/engines/radare2.js";

const ELF = join(dirname(fileURLToPath(import.meta.url)), "corpus", "mini_branch.elf");
const bekle = (ms) => new Promise((r) => setTimeout(r, ms));

afterEach(() => {
  delete __r2TestHooks.spawnPipe;
});

function sahtePipe(closeImpl) {
  return {
    cmd: async () => "ok",
    close: closeImpl,
  };
}

describe("RP-R2-01: radare2 cleanup sahipliği", () => {
  it("close pipe bitene kadar oturumu korur", async () => {
    let serbest;
    const kapi = new Promise((r) => { serbest = r; });
    __r2TestHooks.spawnPipe = async () => sahtePipe(async () => { await kapi; });
    const id = "r2-owner-1";
    await radare2Engine.open(id, ELF);
    const kapatma = radare2Engine.close(id);
    await bekle(30);
    assert.equal(radare2Engine.isOpen(id), true, "pipe.close bitmeden sahiplik bırakılmaz");
    serbest();
    await kapatma;
    assert.equal(radare2Engine.isOpen(id), false);
  });

  it("pipe.close hatası açık engine_error ve korunan sahiplik", async () => {
    __r2TestHooks.spawnPipe = async () => sahtePipe(async () => { throw new Error("pipe close failed"); });
    const id = "r2-owner-2";
    await radare2Engine.open(id, ELF);
    await assert.rejects(radare2Engine.close(id), (e) => e.code === "engine_error" && /pipe close failed/.test(e.message));
    assert.equal(radare2Engine.isOpen(id), true, "başarısız cleanup sonrası sahiplik korunur");
  });
});

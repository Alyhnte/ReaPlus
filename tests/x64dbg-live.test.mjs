// x64dbg-live.test.mjs: the packaged x64dbg bridge. The file checks always run;
// the live part needs X64DBG_DIR (a portable x64dbg snapshot), Windows x64 and gcc.
import { spawnSync } from "node:child_process";
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { alive, compileTarget, ROOT, sleep, startServer, startTarget } from "./helpers/live-target.mjs";

describe("packaged x64dbg bridge", () => {
  it("is found relative to the build and shipped by package.json", async () => {
    const engine = await import(pathToFileURL(join(ROOT, "dist", "conduit-core", "engines", "x64dbg.js")).href);
    assert.equal(engine.pluginSourceDir(), join(ROOT, "plugin", "x64dbg"));
    for (const arch of ["x64", "x86"]) {
      const files = engine.bridgeFileSet(arch);
      for (const path of [files.loaderSource, files.sdkSource, files.bridgeSource]) {
        assert.equal(existsSync(path), true, path);
      }
      const loader = readFileSync(files.loaderSource);
      const machine = loader.readUInt16LE(loader.readUInt32LE(0x3c) + 4);
      assert.equal(machine, arch === "x64" ? 0x8664 : 0x14c);
      assert.equal(loader.includes("pluginit\0"), true);
    }
    const shipped = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")).files;
    assert.equal(shipped.includes("plugin/x64dbg/prebuilt/"), true);
    assert.equal(shipped.includes("plugin/x64dbg/*.py"), true);
  });
});

const dir = process.env.X64DBG_DIR;
const built = dir ? compileTarget() : null;

describe("live x64dbg", { skip: built ? false : "needs X64DBG_DIR, Windows x64 and gcc" }, () => {
  let server;
  const targets = [];
  before(async () => { server = await startServer(); });
  after(() => {
    for (const t of targets) t.proc.kill();
    server?.stop();
    built?.remove();
  });

  it("attaches, breaks, inspects, watches and leaves the target running", async () => {
    const T = await startTarget(built.exe);
    targets.push(T);
    const { session_id } = await server.call("session_open", { engine: "x64dbg" });
    const S = { session_id };
    const C = { session_id, confirm: true };
    const attached = await server.call("debug_attach", { ...S, pid: T.info.pid });
    assert.equal(attached.attached, true, JSON.stringify(attached));
    const modules = await server.call("debug_modules", { ...S, action: "resolve", symbol: "kernel32!Sleep" });
    assert.equal(BigInt(modules.address), BigInt(T.info.sleep));
    await server.call("debug_breakpoint", { ...S, action: "set", address: T.info.tick });
    const hit = await server.call("debug_continue", S);
    assert.equal(hit.reason, "breakpoint", JSON.stringify(hit));
    assert.equal(BigInt(hit.address), BigInt(T.info.tick));
    const stack = await server.call("debug_callstack", S);
    assert.equal(stack.frames.length > 1, true, JSON.stringify(stack));
    const found = await server.call("debug_memory", { ...C, action: "search", pattern: "REA_LIVE_MARKER_XYZZY", search_type: "ascii" });
    assert.equal(found.total_found >= 1, true, JSON.stringify(found));
    const explained = await server.call("explain", { ...C, address: T.info.tick, count: 8 });
    assert.equal(explained.cagrilar.some((c) => /!GetTickCount/.test(c.hedef)), true, JSON.stringify(explained.cagrilar));
    const stepped = await server.call("debug_step", { ...S, kind: "over" });
    assert.equal(BigInt(stepped.address) > BigInt(T.info.tick), true, JSON.stringify(stepped));
    await server.call("debug_breakpoint", { ...S, action: "remove", address: T.info.tick });
    const watch = await server.call("debug_watch", { ...C, address: T.info.value, size: 4, access: "write", max_hits: 2 });
    assert.equal(watch.total_hits, 2, JSON.stringify(watch));
    const running = await server.call("debug_continue", { ...S, timeout_ms: 500 });
    assert.equal(running.reason, "running", JSON.stringify(running));
    const paused = await server.call("debug_pause", S);
    assert.notEqual(paused.isError, true, JSON.stringify(paused));
    await server.call("debug_close", S);
    await sleep(500);
    assert.equal(alive(T.proc), true, "attached target must keep running");
  });

  it("launches with arguments and no leftover breakpoints", async () => {
    const { session_id } = await server.call("session_open", { engine: "x64dbg" });
    const S = { session_id };
    const opened = await server.call("debug_open", { ...S, path: built.exe, command_line_args: "one two" });
    assert.equal(opened.opened, true, JSON.stringify(opened));
    const listed = await server.call("debug_breakpoint", { ...S, action: "list" });
    assert.deepEqual(listed.breakpoints, []);
    const running = await server.call("debug_continue", { ...S, timeout_ms: 1000 });
    assert.equal(running.reason, "running", JSON.stringify(running));
    await server.call("debug_close", S);
  });
});

describe("x64dbg after the server goes away", { skip: built ? false : "needs X64DBG_DIR, Windows x64 and gcc" }, () => {
  it("detaches the attached target and closes its hidden debugger", async () => {
    const again = compileTarget();
    const T = await startTarget(again.exe);
    const server = await startServer();
    try {
      const { session_id } = await server.call("session_open", { engine: "x64dbg" });
      const attached = await server.call("debug_attach", { session_id, pid: T.info.pid });
      assert.equal(attached.attached, true, JSON.stringify(attached));
      const count = () => spawnSync("tasklist", ["/fi", "imagename eq x64dbg.exe", "/nh"], { encoding: "utf8" }).stdout.split("x64dbg.exe").length - 1;
      const before = count();
      server.stop();
      for (let i = 0; i < 40 && count() >= before; i += 1) await sleep(250);
      assert.equal(count(), before - 1);
      assert.equal(alive(T.proc), true, "attached target must survive");
    } finally {
      T.proc.kill();
      again.remove();
    }
  });
});

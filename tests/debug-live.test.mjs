// debug-live.test.mjs: live cdb and frida sessions against our own compiled
// target (tests/helpers/live-target.c). Skipped without Windows x64 + gcc; the
// cdb part is skipped when cdb is not installed.
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { alive, compileTarget, sleep, startServer, startTarget } from "./helpers/live-target.mjs";

const built = compileTarget();
const CDB = process.env.REA_CDB_PATH ?? "C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\cdb.exe";
let server;
const targets = [];

before(async () => { if (built) server = await startServer(); });
after(() => {
  for (const t of targets) t.proc.kill();
  server?.stop();
  built?.remove();
});

async function attach(engine) {
  const target = await startTarget(built.exe);
  targets.push(target);
  const { session_id } = await server.call("session_open", { engine });
  const attached = await server.call("debug_attach", { session_id, pid: target.info.pid });
  assert.equal(attached.attached, true, JSON.stringify(attached));
  return { ...target, S: { session_id }, C: { session_id, confirm: true } };
}

for (const engine of ["frida", "cdb"]) {
  const skip = !built ? "needs Windows x64 and gcc" : engine === "cdb" && !existsSync(CDB) ? "cdb not installed" : false;
  describe(`live ${engine} session`, { skip }, () => {
    let T;
    before(async () => { T = await attach(engine); });

    it("lists modules and resolves module!name both ways", async () => {
      const list = await server.call("debug_modules", { ...T.S, filter: "kernel32" });
      assert.equal(list.modules.length >= 1, true, JSON.stringify(list));
      const found = await server.call("debug_modules", { ...T.S, action: "resolve", symbol: "kernel32!Sleep" });
      assert.equal(BigInt(found.address), BigInt(T.info.sleep));
      const at = await server.call("debug_modules", { ...T.S, action: "symbol", address: T.info.sleep });
      assert.match(at.symbol, /kernel32.*!Sleep$/i);
    });

    it("keeps a conditional breakpoint across continues and reports aligned stack frames", async () => {
      const condition = engine === "frida" ? "parseInt(regs.rcx) !== -1" : "@rcx!=0xffffffff";
      const set = await server.call("debug_breakpoint", { ...T.S, address: T.info.tick, condition, name: "tick" });
      assert.equal(set.resolved, true, JSON.stringify(set));
      for (let i = 0; i < 2; i += 1) {
        const stop = await server.call("debug_continue", { ...T.S });
        assert.equal(stop.reason, "breakpoint", JSON.stringify(stop));
        assert.equal(BigInt(stop.address), BigInt(T.info.tick));
      }
      const stack = await server.call("debug_callstack", { ...T.S, max_frames: 4 });
      assert.equal(BigInt(stack.frames[0].address), BigInt(T.info.tick));
      await server.call("debug_breakpoint", { ...T.S, action: "remove", address: T.info.tick });
    });

    it("run_to reaches the address and leaves no breakpoint", async () => {
      const run = await server.call("debug_code", { ...T.C, action: "run_to", address: T.info.tick });
      assert.equal(run.reached, true, JSON.stringify(run));
      assert.equal((await server.call("debug_breakpoint", { ...T.S, action: "list" })).breakpoints.length, 0);
    });

    it("continue reports running without killing the session, debug_wait follows", async () => {
      const running = await server.call("debug_continue", { ...T.S, timeout_ms: 500 });
      assert.equal(running.reason, "running", JSON.stringify(running));
      assert.equal((await server.call("debug_state", { ...T.S })).open, true);
      assert.equal((await server.call("debug_wait", { ...T.S, timeout_ms: 200 })).reason, "running");
    });

    it("debug_watch records who writes a global", async () => {
      const watch = await server.call("debug_watch", { ...T.C, address: T.info.value, max_hits: 3 });
      assert.equal(watch.total_hits, 3, JSON.stringify(watch));
      assert.equal(watch.ended, "hit_limit");
      assert.equal(watch.hits[0].value_hex.length, 8);
      assert.equal(alive(T.proc), true);
    });

    it("default memory search covers the whole main module", async () => {
      if (engine === "cdb") await server.call("debug_pause", { ...T.S });
      const found = await server.call("debug_memory", { ...T.C, action: "search", pattern: "REA_LIVE_MARKER", search_type: "ascii" });
      assert.equal(found.total_found >= 1, true, JSON.stringify(found));
    });

    it("dumps the main module with file offsets equal to memory offsets", async () => {
      const path = join(built.dir, `dump-${engine}.bin`);
      const dump = await server.call("debug_plugin", { ...T.C, action: "dump", output_path: path });
      assert.equal(dump.imports_rebuilt, false, JSON.stringify(dump));
      const image = readFileSync(path);
      assert.equal(image.length, dump.size);
      const marker = Number(BigInt(T.info.marker) - BigInt(dump.base));
      assert.equal(image.subarray(marker, marker + 15).toString("latin1"), "REA_LIVE_MARKER");
    });

    it("rewind writes the captured data back", async () => {
      const snap = await server.call("debug_time", { ...T.C, action: "snapshot", memory_regions: [{ address: T.info.value, size: 4 }] });
      const region = snap.checkpoint.regions.find((r) => r.label === "region");
      assert.ok(region, JSON.stringify(snap));
      const rewound = await server.call("debug_time", { ...T.C, action: "rewind", checkpoint_id: snap.checkpoint.id });
      assert.equal(rewound.memory_restored, true, JSON.stringify(rewound));
    });

    it("close while stopped at a breakpoint leaves the attached target alive", async () => {
      await server.call("debug_breakpoint", { ...T.S, address: T.info.tick });
      assert.equal((await server.call("debug_continue", { ...T.S })).reason, "breakpoint");
      assert.equal((await server.call("debug_close", { ...T.S })).closed, true);
      await sleep(1000);
      assert.equal(alive(T.proc), true, `target exited with ${T.proc.exitCode}`);
    });
  });
}

describe("live frida_plus and process tools", { skip: built ? false : "needs Windows x64 and gcc" }, () => {
  let T;
  before(async () => { T = await startTarget(built.exe); targets.push(T); });

  it("frida_step executes one instruction and follows the real flow", async () => {
    const step = await server.call("reaplus_frida_step", { pid: T.info.pid, adres: T.info.tick });
    assert.equal(step.vurdu, true, JSON.stringify(step));
    assert.equal(BigInt(step.sonra.pc), BigInt(step.sonraki));
    assert.equal(BigInt(step.sonraki) > BigInt(T.info.tick), true);
  });

  it("frida_cond rejects a condition that does not compile", async () => {
    const bad = await server.call("reaplus_frida_cond", { pid: T.info.pid, adres: T.info.sleep, kosul: "regs.rcx ===" });
    assert.equal(bad.code, "invalid_argument", JSON.stringify(bad));
  });

  it("frida_api finds a function by name and says when nothing matches", async () => {
    const hit = await server.call("reaplus_frida_api", { pid: T.info.pid, desen: "Sleep", sure_ms: 600, limit: 3 });
    assert.equal(hit.sayi >= 1, true, JSON.stringify(hit));
    const none = await server.call("reaplus_frida_api", { pid: T.info.pid, desen: "no_such_api*", sure_ms: 300 });
    assert.equal(none.code, "not_found", JSON.stringify(none));
  });

  it("frida_hook returns typed arguments", async () => {
    const hook = await server.call("reaplus_frida_hook", { pid: T.info.pid, target: "kernel32!Sleep", args: ["uint"], ret: "void", limit: 2 });
    assert.equal(hook.calls.length, 2, JSON.stringify(hook));
    assert.equal([50, 200].includes(hook.calls[0].args[0]), true);
    assert.equal(alive(T.proc), true);
  });

  it("process_list, mem_resolve and mem_scan_diff agree with the target", async () => {
    const list = await server.call("reaplus_process_list", { name: "live-target" });
    if (list.code === "capability_unsupported") return; // reaplus-mem is not built
    assert.equal(list.processes.some((p) => p.pid === T.info.pid), true, JSON.stringify(list));
    const chain = await server.call("reaplus_mem_resolve", { pid: T.info.pid, address: T.info.ptr, offsets: [0] });
    assert.equal(BigInt(chain.address), BigInt(T.info.value));
    const first = await server.call("reaplus_mem_scan_diff", { pid: T.info.pid, type: "i32", addresses: [T.info.value] });
    await sleep(200);
    const next = await server.call("reaplus_mem_scan_diff", { pid: T.info.pid, type: "i32", previous: first.entries, mode: "increased" });
    assert.equal(next.entries.length, 1, JSON.stringify(next));
  });

  it("r2_debug is ok only when the breakpoint is reached", { skip: existsSync(CDB) ? false : "cdb not installed" }, async () => {
    const hit = await server.call("reaplus_r2_debug", { path: built.exe, addr: T.info.tick });
    assert.equal(hit.reached, true, JSON.stringify(hit));
    const miss = await server.call("reaplus_r2_debug", { path: built.exe, addr: "0x1234" });
    assert.equal(miss.ok, false);
  });
});

describe("live explain", { skip: built ? false : "needs Windows x64 and gcc" }, () => {
  it("names the call target and honours count", async () => {
    const T = await startTarget(built.exe);
    targets.push(T);
    const { session_id } = await server.call("session_open", { engine: "frida" });
    await server.call("debug_attach", { session_id, pid: T.info.pid });
    const out = await server.call("explain", { session_id, confirm: true, address: T.info.tick, count: 8 });
    assert.equal(out.komut_sayisi, 8, JSON.stringify(out));
    assert.equal(out.cagrilar.some((c) => /!GetTickCount/.test(c.hedef)), true, JSON.stringify(out.cagrilar));
    // The worker loop loads Sleep into a register first; `call reg` must be named too.
    const wide = await server.call("explain", { session_id, confirm: true, address: T.info.tick, count: 16 });
    assert.equal(wide.cagrilar.some((c) => /!Sleep/.test(c.hedef)), true, JSON.stringify(wide.cagrilar));
    await server.call("debug_close", { session_id });
  });
});

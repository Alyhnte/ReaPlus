// rust-memory.test.mjs: TypeScript bridge to reaplus-mem. A Node script stands in for the binary.
// Run: node --test tests/rust-memory.test.mjs
import { after, afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as mem from "../dist/rea-domains/memory/RustMemory.js";
import { HTTP_READ_ONLY_TOOL_SET } from "../dist/server/httpPolicy.js";
import { reaToolMetadata } from "../dist/server/toolMetadata.js";
import { applyWorkspaceRoot } from "../dist/server/workspaceRoot.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const REAL = join(ROOT, "rust", "reaplus-mem", "target", "release", process.platform === "win32" ? "reaplus-mem.exe" : "reaplus-mem");
const DIR = mkdtempSync(join(tmpdir(), "rust-memory-"));
const LOG = join(DIR, "calls.json");
const FAKE = join(DIR, "fake-reaplus-mem.mjs");

// The behaviour is picked through FAKE_MODE; every run records what it received.
writeFileSync(FAKE, `
import { writeFileSync } from "node:fs";
const mode = process.env.FAKE_MODE ?? "echo";
let input = "";
process.stdin.on("data", (c) => (input += c));
process.stdin.on("end", () => {
  const command = process.argv[2];
  const request = JSON.parse(input);
  writeFileSync(${JSON.stringify(LOG)}, JSON.stringify({ pid: process.pid, command, request }));
  const reply = (v, code = 0) => { process.exitCode = code; process.stdout.write(typeof v === "string" ? v : JSON.stringify(v) + "\\n"); };
  if (mode === "echo") reply({ ok: true, command, request });
  else if (mode.startsWith("fail:")) reply({ ok: false, code: mode.slice(5), reason: "fake reason" }, 1);
  else if (mode === "garbage") reply("not json");
  else if (mode === "crash") { process.stderr.write("boom"); process.exit(3); }
  else if (mode === "ok-exit1") reply({ ok: true }, 1);
  else if (mode === "huge") reply("x".repeat(2 * 1024 * 1024));
  else if (mode === "hang") setInterval(() => {}, 1000);
});
`);

const saved = { path: process.env.REA_MEM_PATH, mode: process.env.FAKE_MODE };
function restore(key, value) {
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
}
after(() => {
  restore("REA_MEM_PATH", saved.path);
  restore("FAKE_MODE", saved.mode);
  rmSync(DIR, { recursive: true, force: true });
});

const lastCall = () => JSON.parse(readFileSync(LOG, "utf8"));

async function gone(pid) {
  for (let i = 0; i < 100; i++) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    await new Promise((r) => setTimeout(r, 20));
  }
  return false;
}

async function waitForLog() {
  for (let i = 0; i < 500 && !existsSync(LOG); i++) await new Promise((r) => setTimeout(r, 20));
}

describe("RustMemory with a fake binary", () => {
  beforeEach(() => {
    process.env.REA_MEM_PATH = FAKE;
    delete process.env.FAKE_MODE;
    rmSync(LOG, { force: true });
  });

  it("sends each command with its request", async () => {
    const cases = [
      ["regions", "regions", { pid: 7 }],
      ["modules", "modules", { pid: 7 }],
      ["read", "read", { pid: 7, address: "0x10", length: 4 }],
      ["scan", "scan", { pid: 7, pattern: "48 ?? 05", protect: "rw-", limit: 5 }],
      ["pointers", "pointers", { pid: 7, address: "0x10", depth: 3, max_offset: 256 }],
      ["dumpInfo", "dump-info", { path: "C:\\a b\\ş & %x%.dmp" }],
      ["dumpScan", "dump-scan", { path: "a.dmp", pattern: "90", limit: 1 }],
    ];
    for (const [fn, command, args] of cases) {
      const res = await mem[fn](args);
      assert.equal(res.ok, true, res.reason);
      assert.equal(res.command, command);
      assert.deepEqual(res.request, args);
    }
  });

  it("write sends nothing without onay:true", async () => {
    for (const onay of [undefined, false, "true", 1]) {
      const res = await mem.write({ pid: 7, address: "0x10", hex: "90", onay });
      assert.equal(res.ok, false);
      assert.equal(res.code, "invalid_argument");
    }
    assert.equal(existsSync(LOG), false);

    const res = await mem.write({ pid: 7, address: "0x10", hex: "90", onay: true });
    assert.equal(res.ok, true, res.reason);
    assert.deepEqual(lastCall().request, { pid: 7, address: "0x10", hex: "90", onay: true });
  });

  it("write refuses the server process and its parent without spawning", async () => {
    // On Windows OpenProcess ignores the two low bits, so pid+1 is the same process.
    const own = [process.pid, process.ppid, ...(process.platform === "win32" ? [process.pid + 1] : [])];
    for (const pid of own) {
      const res = await mem.write({ pid, address: "0x10", hex: "90", onay: true });
      assert.equal(res.code, "access_denied", String(pid));
    }
    assert.equal(existsSync(LOG), false);
  });

  it("passes error codes through unchanged", async () => {
    for (const code of ["invalid_argument", "capability_unsupported", "not_found", "access_denied", "read_failed", "os_error"]) {
      process.env.FAKE_MODE = `fail:${code}`;
      assert.deepEqual(await mem.regions({ pid: 7 }), { ok: false, code, reason: "fake reason" });
    }
  });

  it("reports broken replies as os_error", async () => {
    for (const [mode, pattern] of [["garbage", /no valid reply/], ["crash", /exit code 3.*boom/], ["ok-exit1", /exit code 1/], ["huge", /exceeds 1 MiB/]]) {
      process.env.FAKE_MODE = mode;
      const res = await mem.regions({ pid: 7 });
      assert.equal(res.ok, false, mode);
      assert.equal(res.code, "os_error", mode);
      assert.match(res.reason, pattern);
    }
  });

  it("refuses a request over 1 MiB without spawning", async () => {
    const res = await mem.scan({ pid: 7, pattern: "90 ".repeat(400_000) });
    assert.equal(res.code, "invalid_argument");
    assert.equal(existsSync(LOG), false);
  });

  it("kills the program on timeout", async () => {
    process.env.FAKE_MODE = "hang";
    const res = await mem.regions({ pid: 7 }, { timeoutMs: 2000 });
    assert.equal(res.code, "os_error");
    assert.match(res.reason, /timed out/);
    assert.equal(await gone(lastCall().pid), true);
  });

  it("kills the program on abort", async () => {
    process.env.FAKE_MODE = "hang";
    const abort = new AbortController();
    const pending = mem.regions({ pid: 7 }, { signal: abort.signal });
    await waitForLog();
    abort.abort();
    const res = await pending;
    assert.equal(res.code, "os_error");
    assert.match(res.reason, /aborted/);
    assert.equal(await gone(lastCall().pid), true);
  });

  it("does not spawn when already aborted", async () => {
    const res = await mem.regions({ pid: 7 }, { signal: AbortSignal.abort() });
    assert.equal(res.ok, false);
    assert.equal(existsSync(LOG), false);
  });
});

describe("RustMemory without a binary", () => {
  afterEach(() => delete process.env.REA_MEM_PATH);

  it("returns capability_unsupported with a build hint", async () => {
    process.env.REA_MEM_PATH = join(DIR, "missing.exe");
    assert.equal(mem.findRustMem(), null);
    const res = await mem.dumpInfo({ path: "x.dmp" });
    assert.equal(res.ok, false);
    assert.equal(res.code, "capability_unsupported");
    assert.match(res.reason, /cargo build --release/);
  });
});

/** Smallest dump reaplus-mem accepts: a header and one SystemInfo stream saying x64. */
function minimalDump() {
  const buf = Buffer.alloc(32 + 12 + 56);
  buf.write("MDMP", 0);
  buf.writeUInt32LE(1, 8); // stream count
  buf.writeUInt32LE(32, 12); // directory offset
  buf.writeUInt32LE(7, 32); // SystemInfo
  buf.writeUInt32LE(56, 36);
  buf.writeUInt32LE(44, 40);
  buf.writeUInt16LE(9, 44); // x64
  return buf;
}

describe("RustMemory with the real binary", { skip: existsSync(REAL) ? false : "reaplus-mem is not built (release)" }, () => {
  beforeEach(() => (process.env.REA_MEM_PATH = REAL));
  afterEach(() => delete process.env.REA_MEM_PATH);

  it("dump-info reads a minimal dump", async () => {
    const path = join(DIR, "minimal.dmp");
    writeFileSync(path, minimalDump());
    assert.deepEqual(await mem.dumpInfo({ path }), { ok: true, arch: "x64", modules: [], threads: 0, regions: 0, bytes: 0 });
  });

  it("dump-info passes the binary's error through", async () => {
    const path = join(DIR, "not-a-dump.bin");
    writeFileSync(path, "x".repeat(64));
    const res = await mem.dumpInfo({ path });
    assert.equal(res.ok, false);
    assert.equal(res.code, "invalid_argument");
    assert.match(res.reason, /MDMP/);
  });
});

describe("reaplus_mem_* registration", () => {
  const LIVE = ["regions", "modules", "read", "scan", "pointers", "write"].map((n) => `reaplus_mem_${n}`);
  const DUMP = ["dump_info", "dump_scan"].map((n) => `reaplus_mem_${n}`);

  it("live tools reach outside, only write is destructive, dump tools only read files", () => {
    for (const name of LIVE) {
      const a = reaToolMetadata(name).annotations;
      assert.equal(a.readOnlyHint, false, name);
      assert.equal(a.openWorldHint, true, name);
      assert.equal(a.destructiveHint, name === "reaplus_mem_write" ? true : undefined, name);
    }
    for (const name of DUMP) {
      const a = reaToolMetadata(name).annotations;
      assert.equal(a.readOnlyHint, true, name);
      assert.equal(a.openWorldHint, false, name);
    }
  });

  it("no memory tool is offered over HTTP without a token", () => {
    for (const name of [...LIVE, ...DUMP]) assert.equal(HTTP_READ_ONLY_TOOL_SET.has(name), false, name);
  });

  it("the workspace root covers the dump path", () => {
    for (const name of DUMP) {
      assert.throws(() => applyWorkspaceRoot(name, { path: join(ROOT, "package.json") }, { REA_WORKSPACE_ROOT: DIR }), /workspace_root/);
    }
  });
});

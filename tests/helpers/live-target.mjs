// Shared by the live debugger tests: compiles tests/helpers/live-target.c with gcc
// (skip when there is none) and speaks to dist/server.js over stdio.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

export function compileTarget() {
  if (process.platform !== "win32" || process.arch !== "x64") return null;
  const dir = mkdtempSync(join(tmpdir(), "rea-live-"));
  const exe = join(dir, "live-target.exe");
  const built = spawnSync("gcc", ["-O1", "-o", exe, join(ROOT, "tests", "helpers", "live-target.c")], { encoding: "utf8" });
  if (built.status !== 0) {
    rmSync(dir, { recursive: true, force: true });
    return null;
  }
  return { exe, dir, remove: () => { try { rmSync(dir, { recursive: true, force: true }); } catch { /* still mapped */ } } };
}

/** Start the target; resolves with its process and the addresses it prints. */
export function startTarget(exe) {
  return new Promise((done, fail) => {
    const proc = spawn(exe, [], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    let text = "";
    proc.once("error", fail);
    proc.stdout.on("data", (chunk) => {
      text += chunk;
      if (text.includes("\n")) done({ proc, info: JSON.parse(text.split("\n")[0]) });
    });
  });
}

export const alive = (proc) => proc.exitCode === null && proc.signalCode === null;
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function startServer() {
  const child = spawn(process.execPath, [join(ROOT, "dist", "server.js")], {
    env: { ...process.env, REA_TOOLSETS: "all" },
    stdio: ["pipe", "pipe", "ignore"],
  });
  let buffer = "";
  let next = 0;
  const waiting = new Map();
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    for (let at = buffer.indexOf("\n"); at >= 0; at = buffer.indexOf("\n")) {
      const line = buffer.slice(0, at);
      buffer = buffer.slice(at + 1);
      let message;
      try { message = JSON.parse(line); } catch { continue; }
      waiting.get(message.id)?.(message);
      waiting.delete(message.id);
    }
  });
  const send = (body) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...body })}\n`);
  const rpc = (method, params) =>
    new Promise((done, fail) => {
      const id = ++next;
      const timer = setTimeout(() => fail(new Error(`${method} got no reply`)), 60_000);
      waiting.set(id, (m) => { clearTimeout(timer); done(m); });
      send({ id, method, params });
    });
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "live-test", version: "1" } });
  send({ method: "notifications/initialized" });
  /** Returns the parsed reply; `isError` is added for failed calls. */
  const call = async (name, args = {}) => {
    const message = await rpc("tools/call", { name, arguments: args });
    if (message.error) return { isError: true, error: message.error.message };
    const text = message.result.content[0]?.text ?? "";
    let body;
    try { body = JSON.parse(text); } catch { body = { text }; }
    return message.result.isError ? { ...body, isError: true } : body;
  };
  return { call, rpc, stop: () => { child.stdin.end(); child.kill(); } };
}

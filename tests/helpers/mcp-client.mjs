// Minimal stdio JSON-RPC client for the built server.
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

export async function startServer(env = {}) {
  const server = fileURLToPath(new URL("../../dist/server.js", import.meta.url));
  const child = spawn(process.execPath, [server], { env: { ...process.env, REA_TOOLSETS: "all", ...env }, stdio: ["pipe", "pipe", "ignore"] });
  const waiting = new Map();
  let id = 0;
  createInterface({ input: child.stdout }).on("line", (line) => {
    const message = JSON.parse(line);
    waiting.get(message.id)?.(message);
  });
  const send = (message) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...message })}\n`);
  const rpc = (method, params) =>
    new Promise((resolve, reject) => {
      const n = ++id;
      const timer = setTimeout(() => reject(new Error(`timeout: ${method}`)), 60_000);
      waiting.set(n, (m) => {
        clearTimeout(timer);
        resolve(m);
      });
      send({ id: n, method, params });
    });
  await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });
  send({ method: "notifications/initialized" });
  const tools = [];
  let cursor;
  do {
    const page = (await rpc("tools/list", cursor ? { cursor } : {})).result;
    tools.push(...page.tools);
    cursor = page.nextCursor;
  } while (cursor);
  return {
    tools,
    call: async (name, args) => {
      const m = await rpc("tools/call", { name, arguments: args });
      return m.result ?? { isError: true, content: [{ type: "text", text: JSON.stringify(m.error) }] };
    },
    close: () => child.kill(),
  };
}

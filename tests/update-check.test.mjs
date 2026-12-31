// tests/update-check.test.mjs: opt-in update checker + MCP session notice + setup opt-in flags.
// 100% offline: uses local loopback HTTP mock registry + InMemoryTransport + temp HOME/cache.
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import {
  compareSemver,
  createUpdateChecker,
  formatUpdateNotice,
  isUpdateCheckEnabled,
} from "../dist/server/updateCheck.js";
import { createReaPlusMcpServer, REA_PLUS_VERSION } from "../dist/server.js";
import { REA_SERVER_INFO_URI } from "../dist/server/registerResourcesPrompts.js";
import { UPDATE_CHECK_PROMPT } from "../dist/cli/setup.js";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const cli = join(root, "dist", "cli", "index.js");

let mockServer;
let mockUrl = "";
let mockHits = 0;
let mockVersion = "9.9.9";
const tempDirs = [];

function makeTempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

before(async () => {
  mockServer = createServer((req, res) => {
    mockHits += 1;
    if (req.url === "/fail") {
      res.writeHead(503);
      res.end("unavailable");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ name: "rea-plus", version: mockVersion }));
  });
  await new Promise((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
  const addr = mockServer.address();
  mockUrl = `http://127.0.0.1:${addr.port}/latest`;
});

after(async () => {
  if (mockServer) await new Promise((resolve) => mockServer.close(resolve));
  for (const d of tempDirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
});

describe("updateCheck: opt-in gate, semver & cache", () => {
  it("is strictly OFF by default and respects opt-out / CI", () => {
    assert.equal(isUpdateCheckEnabled({}), false);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "0" }), false);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "1" }), true);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "true" }), true);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "1", REA_NO_UPDATE_CHECK: "1" }), false);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "1", NO_UPDATE_NOTIFIER: "1" }), false);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "1", CI: "true" }), false);
    assert.equal(isUpdateCheckEnabled({ REA_UPDATE_CHECK: "1", CI: "true", REA_UPDATE_CHECK_FORCE: "1" }), true);
  });

  it("compares semver strictly and rejects malformed versions", () => {
    assert.ok(compareSemver("0.22.2", "0.22.1") > 0);
    assert.ok(compareSemver("1.0.0", "0.99.99") > 0);
    assert.equal(compareSemver("0.22.1", "0.22.1"), 0);
    assert.ok(compareSemver("0.21.0", "0.22.1") < 0);
    assert.equal(compareSemver("invalid", "0.22.1"), 0);
    assert.equal(compareSemver("0.22.1-beta.1", "0.22.1"), 0);
  });

  it("makes ZERO network requests when disabled", async () => {
    const beforeHits = mockHits;
    const checker = createUpdateChecker("0.22.0", { env: {}, registryUrl: mockUrl });
    await checker.awaitReady(100);
    assert.equal(mockHits, beforeHits);
    assert.equal(checker.consumeSessionNotice(), null);
    assert.equal(checker.getStatus().enabled, false);
    assert.equal(checker.getStatus().autoDownload, false);
  });

  it("fetches once, caches for 24h, and notifies once per session with explicit permission warning", async () => {
    const dir = makeTempDir("rea-upd-cache-");
    const cachePath = join(dir, "update-check.json");
    const hitsStart = mockHits;
    mockVersion = "9.9.9";

    const c1 = createUpdateChecker("0.22.0", {
      env: { REA_UPDATE_CHECK: "1", REA_UPDATE_CHECK_FORCE: "1" },
      registryUrl: mockUrl,
      cachePath,
    });
    await c1.awaitReady(2000);
    assert.equal(mockHits, hitsStart + 1, "first checker fetches registry once");

    const notice1 = c1.consumeSessionNotice();
    assert.ok(notice1, "first call gets update notice");
    assert.match(notice1, /v9\.9\.9/);
    assert.match(notice1, /NEVER downloads or installs updates automatically/i);
    assert.match(notice1, /npx -y rea-plus@9\.9\.9/);
    assert.equal(c1.consumeSessionNotice(), null, "second call in same session returns null");

    // Second checker reads from 24h cache without hitting HTTP server again
    const c2 = createUpdateChecker("0.22.0", {
      env: { REA_UPDATE_CHECK: "1", REA_UPDATE_CHECK_FORCE: "1" },
      registryUrl: mockUrl,
      cachePath,
    });
    await c2.awaitReady(2000);
    assert.equal(mockHits, hitsStart + 1, "second checker uses cache (0 extra network hits)");
    assert.ok(c2.consumeSessionNotice(), "new session notifies once from cached version");
  });

  it("stays silent on HTTP errors / offline", async () => {
    const dir = makeTempDir("rea-upd-err-");
    const cachePath = join(dir, "update-check.json");
    const failUrl = mockUrl.replace("/latest", "/fail");
    const c = createUpdateChecker("0.22.0", {
      env: { REA_UPDATE_CHECK: "1", REA_UPDATE_CHECK_FORCE: "1" },
      registryUrl: failUrl,
      cachePath,
    });
    await c.awaitReady(2000);
    assert.equal(c.consumeSessionNotice(), null);
    assert.equal(c.getStatus().updateAvailable, false);
  });

  it("formatUpdateNotice explicitly states no automatic download without user permission", () => {
    const text = formatUpdateNotice("0.22.1", "0.23.0");
    assert.match(text, /NEVER downloads or installs/i);
    assert.match(text, /ask whether they want to upgrade/i);
    assert.match(text, /ghcr\.io\/alyhnte\/reaplus:0\.23\.0/);
  });
});

describe("MCP server integration: once-per-session update notice + server-info", () => {
  it("appends update notice on 1st tool call only, preserves structuredContent, and updates server-info", async () => {
    const dir = makeTempDir("rea-upd-mcp-");
    const cachePath = join(dir, "update-check.json");
    const prevEnv = {
      REA_UPDATE_CHECK: process.env.REA_UPDATE_CHECK,
      REA_UPDATE_CHECK_FORCE: process.env.REA_UPDATE_CHECK_FORCE,
      REA_UPDATE_CHECK_URL: process.env.REA_UPDATE_CHECK_URL,
      REA_UPDATE_CHECK_CACHE: process.env.REA_UPDATE_CHECK_CACHE,
      REA_TOOLSETS: process.env.REA_TOOLSETS,
    };
    process.env.REA_UPDATE_CHECK = "1";
    process.env.REA_UPDATE_CHECK_FORCE = "1";
    process.env.REA_UPDATE_CHECK_URL = mockUrl;
    process.env.REA_UPDATE_CHECK_CACHE = cachePath;
    process.env.REA_TOOLSETS = "moe";
    mockVersion = "9.9.9";

    const server = createReaPlusMcpServer();
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const replies = new Map();
    let rpcId = 0;
    ct.onmessage = (m) => { if (m.id !== undefined) replies.set(m.id, m); };
    const rpc = async (method, params) => {
      const id = ++rpcId;
      await ct.send({ jsonrpc: "2.0", id, method, params });
      for (let i = 0; i < 250 && !replies.has(id); i++) await new Promise((r) => setTimeout(r, 20));
      const y = replies.get(id);
      assert.ok(y && !y.error, `${method} failed: ${JSON.stringify(y?.error)}`);
      return y.result;
    };
    try {
      await server.connect(st);
      await ct.start();
      await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test-update-client", version: "1.0.0" } });
      await ct.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });

      const r1 = await rpc("tools/call", { name: "reaplus_route_intent", arguments: { query: "analyze pe imports" } });
      assert.ok(Array.isArray(r1.content) && r1.content.length >= 2, "1st call appends update notice block");
      assert.ok(r1.structuredContent && typeof r1.structuredContent === "object", "structuredContent intact");
      assert.equal("update_notice" in r1.structuredContent, false, "structuredContent schema not mutated");
      assert.match(r1.content[r1.content.length - 1].text, /\[ReaPlus Update Available\] v9\.9\.9/);

      const r2 = await rpc("tools/call", { name: "reaplus_route_intent", arguments: { query: "analyze apk manifest" } });
      assert.equal(r2.content.length, 1, "2nd call in same session does NOT repeat update notice");

      const infoRes = await rpc("resources/read", { uri: REA_SERVER_INFO_URI });
      const info = JSON.parse(infoRes.contents[0].text);
      assert.equal(info.version, REA_PLUS_VERSION);
      assert.equal(info.updateCheck.enabled, true);
      assert.equal(info.updateCheck.autoDownload, false);
      assert.equal(info.updateCheck.updateAvailable, true);
      assert.equal(info.updateCheck.latest, "9.9.9");
    } finally {
      await ct.close();
      await server.close();
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });
});

describe("setup wizard: explicit opt-in prompt & --update-check / --no-update-check", () => {
  it("interactive prompt clearly states check-only & no auto-download without permission", () => {
    assert.match(UPDATE_CHECK_PROMPT, /version checks/i);
    assert.match(UPDATE_CHECK_PROMPT, /EVER downloaded/i);
    assert.match(UPDATE_CHECK_PROMPT, /without your permission/i);
  });

  it("--update-check writes REA_UPDATE_CHECK=1 in JSON and TOML, and --no-update-check disables it", () => {
    const home = makeTempDir("rea-setup-upd-");
    const env = { ...process.env, REA_PLUS_SETUP_HOME: home, REA_PLUS_SETUP_NO_REGISTRY: "1" };

    // Cursor JSON with --update-check
    execFileSync(process.execPath, [cli, "setup", "--client", "cursor", "--update-check", "--yes"], { env });
    const cursorPath = join(home, ".cursor", "mcp.json");
    const cfg1 = JSON.parse(readFileSync(cursorPath, "utf8"));
    assert.deepEqual(cfg1.mcpServers["rea-plus"], {
      command: "npx",
      args: ["-y", "rea-plus"],
      env: { REA_UPDATE_CHECK: "1" },
    });

    // Cursor JSON toggle OFF with --no-update-check
    execFileSync(process.execPath, [cli, "setup", "--client", "cursor", "--no-update-check", "--yes"], { env });
    const cfg2 = JSON.parse(readFileSync(cursorPath, "utf8"));
    assert.deepEqual(cfg2.mcpServers["rea-plus"], { command: "npx", args: ["-y", "rea-plus"] });

    // Codex TOML with --update-check
    execFileSync(process.execPath, [cli, "setup", "--client", "codex", "--update-check", "--yes"], { env });
    const tomlPath = join(home, ".codex", "config.toml");
    const toml1 = readFileSync(tomlPath, "utf8");
    assert.ok(toml1.includes("[mcp_servers.rea-plus.env]"));
    assert.ok(toml1.includes('REA_UPDATE_CHECK = "1"'));

    // Codex TOML toggle OFF with --no-update-check
    execFileSync(process.execPath, [cli, "setup", "--client", "codex", "--no-update-check", "--yes"], { env });
    const toml2 = readFileSync(tomlPath, "utf8");
    assert.ok(!toml2.includes("REA_UPDATE_CHECK"));
  });
});

#!/usr/bin/env node
// rea-plus çalışır MCP sunucusu: conduit araçları + reaplus_* araçları (stdio/HTTP).
import "./node-surum.js";
import { GUVENILMEYEN_VERI_TALIMATI } from "./server/untrusted.js";
import { createHash, timingSafeEqual } from "node:crypto";
import { realpathSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { localhostHostValidation, localhostOriginValidation, toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { parseServeOptions, parseAllowedHosts, isHostAllowed, PROTOCOL_VERSION } from "./conduit-core/server.js";
import { registerTools } from "./conduit-core/tools.js";
import { captureConduitTools } from "./server/conduitCatalog.js";
import { registry } from "./conduit-core/registry.js";
import { parseSessionTtlConfig } from "./server/sessionTtl.js";
import {
  auditLoggerFromEnv,
  createAuditLogger,
  createConcurrencyGate,
  createRateLimiter,
  HTTP_READ_ONLY_TOOLS,
  httpReadOnlyAllowed,
  parseHttpLimits,
  registerWithAudit,
  type AuditLogger,
  type AuditTransport,
} from "./server/httpPolicy.js";
import { registerWithConduitSurface } from "./server/conduitMetadata.js";
import { registerReaTools, REA_TOOL_NAMES, REA_TOOL_INPUT_KEYS } from "./server/registerReaTools.js";
import { normalizeToolArgs, buildExampleCall } from "./server/argNormalizer.js";
import { buildErrorRecovery } from "./server/errorRecovery.js";
import { registerResourcesPrompts } from "./server/registerResourcesPrompts.js";
import { attachLegacyRoots, resolveRootsEnabled } from "./server/roots.js";
import { registerWithSessionQueue } from "./server/sessionQueue.js";
import { parseToolsets, registerWithToolsetFilter } from "./server/toolsets.js";
import { createUpdateChecker, type UpdateChecker } from "./server/updateCheck.js";

export const REA_PLUS_NAME = "rea-plus";
export const REA_PLUS_VERSION = "0.26.0";

// SDK 2 rejects an unknown tools/call name before any registered handler runs.
// Wrap its already-installed request handler so the agent gets an actionable
// isError envelope with close tool names instead of a bare JSON-RPC error.
function editDistance(a: string, b: string): number {
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i += 1) {
    let diagonal = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const saved = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diagonal + (a[i - 1] === b[j - 1] ? 0 : 1));
      diagonal = saved;
    }
  }
  return prev[b.length];
}

const MALFORMED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;

export function hasMalformedPercentEncoding(url: string | undefined): boolean {
  return typeof url === "string" && MALFORMED_PERCENT_RE.test(url);
}

const LOOPBACK_BIND_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/** Loopback keeps SDK validation; non-loopback requires an explicit Host allow-list. */
export function isRequestHostAllowed(
  bindHost: string,
  hostHeader: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (LOOPBACK_BIND_HOSTS.has(bindHost.toLowerCase())) return true;
  return isHostAllowed(hostHeader, parseAllowedHosts(env));
}

export function suggestToolNames(query: string, names: readonly string[] = REA_TOOL_NAMES): string[] {
  const scored = names
    .map((name) => ({ name, d: editDistance(query, name) }))
    .filter((x) => x.d <= 3 || x.name.includes(query) || query.includes(x.name))
    .sort((a, b) => a.d - b.d || (a.name < b.name ? -1 : 1))
    .slice(0, 5)
    .map((x) => x.name);
  return scored;
}

function attachUnknownToolSuggestions(server: McpServer, updateChecker?: UpdateChecker): void {
  const low = server.server as unknown as {
    _requestHandlers: Map<string, (request: unknown, ctx: unknown) => Promise<unknown>>;
  };
  const handler = low._requestHandlers.get("tools/call");
  if (!handler) return;
  const appendUpdateNoticeOnce = async <T extends { content?: Array<{ type?: string; text?: string }> }>(res: T): Promise<T> => {
    if (!updateChecker?.enabled) return res;
    await updateChecker.awaitReady(250);
    const notice = updateChecker.consumeSessionNotice();
    if (!notice || !Array.isArray(res?.content)) return res;
    return { ...res, content: [...res.content, { type: "text", text: notice }] };
  };
  low._requestHandlers.set("tools/call", async (request, ctx) => {
    const reqObj = request as { params?: { name?: unknown; arguments?: unknown } };
    const name = reqObj?.params?.name;
    let effectiveReq = request;

    // Self-healing argument normalization BEFORE SDK Zod validation (e.g. file_path -> path, path -> apk_path/input)
    if (typeof name === "string" && reqObj?.params?.arguments && typeof reqObj.params.arguments === "object") {
      const expectedKeys = REA_TOOL_INPUT_KEYS.get(name);
      if (expectedKeys && expectedKeys.length > 0) {
        const norm = normalizeToolArgs(reqObj.params.arguments, expectedKeys);
        if (norm.normalized_from) {
          effectiveReq = {
            ...reqObj,
            params: { ...reqObj.params, arguments: norm.args },
          };
        }
      }
    }

    try {
      const res = (await handler(effectiveReq, ctx)) as {
        content?: Array<{ type?: string; text?: string }>;
        isError?: boolean;
        structuredContent?: Record<string, unknown>;
      };
      // Enrich Conduit / session-dependent isError responses with offline recovery hints
      if (res?.isError && typeof name === "string" && Array.isArray(res.content) && res.content[0]?.text) {
        try {
          const parsed = JSON.parse(res.content[0].text) as Record<string, unknown>;
          if (parsed && typeof parsed === "object" && parsed.recovery === undefined) {
            const rec = buildErrorRecovery(name, parsed, reqObj?.params?.arguments);
            if (rec) {
              const enriched = { ...parsed, recovery: rec };
              return await appendUpdateNoticeOnce({
                ...res,
                content: [{ type: "text", text: JSON.stringify(enriched) }],
                ...(res.structuredContent ? { structuredContent: enriched } : {}),
              });
            }
          }
        } catch {
          const rec = buildErrorRecovery(name, { reason: res.content[0].text }, reqObj?.params?.arguments);
          if (rec) {
            const enriched = { ok: false, code: "tool_error", tool: name, reason: res.content[0].text, recovery: rec };
            return await appendUpdateNoticeOnce({ ...res, content: [{ type: "text", text: JSON.stringify(enriched) }] });
          }
        }
      }
      return await appendUpdateNoticeOnce(res);
    } catch (e) {
      if (typeof name !== "string") throw e;
      const errText = String(e);
      if (/not found/i.test(errText)) {
        const suggestions = suggestToolNames(name);
        const body: Record<string, unknown> = { ok: false, code: "unknown_tool", tool: name, suggestions };
        const rec = buildErrorRecovery(name, body, reqObj?.params?.arguments);
        if (rec) body.recovery = rec;
        return {
          content: [{ type: "text", text: JSON.stringify(body) }],
          isError: true,
        };
      }
      // Validation / InvalidParams error -> return actionable example_call for weaker agents
      const expectedKeys = REA_TOOL_INPUT_KEYS.get(name);
      if (expectedKeys && /invalid arguments|required|expected/i.test(errText)) {
        const body = {
          ok: false,
          code: "invalid_arguments",
          tool: name,
          reason: errText.slice(0, 300),
          expected_keys: expectedKeys,
          example_call: buildExampleCall(name, expectedKeys),
        };
        return {
          content: [{ type: "text", text: JSON.stringify(body) }],
          isError: true,
        };
      }
      throw e;
    }
  });
}

export interface CreateReaPlusServerOptions {
  /**
   * Tokensiz HTTP modu: yalniz httpPolicy.ts allowlist'i (toolset ile kesiserek)
   * kaydolur. Varsayilan false = mevcut tam yuzey; startHttp bunu token yoklugunda
   * acikca true gecirir, stdio ve token'li HTTP hicbir zaman acmaz.
   */
  readOnlyOnly?: boolean;
  /** Audit kaydina islenecek transport etiketi (varsayilan "stdio"). */
  transport?: AuditTransport;
  /** Hazir audit logger'i (startHttp/startStdio surec basina bir tane paylasir). */
  auditLogger?: AuditLogger;
  /** REA_AUDIT_LOG yerine acik yol (test/yerlestirme kolayligi). */
  auditLogPath?: string;
  /**
   * Roots pilotu fabrika opt-in'i: yalniz REA_ROOTS=1 ile birlikte etkinlesir
   * (resolveRootsEnabled). startStdio gecirir; HTTP stateless fabrikasi asla
   * gecirmez — surec geneli istemci koku sizintisi olmaz. Varsayilan kapali.
   */
  roots?: boolean;
}

export function createReaPlusMcpServer(options: CreateReaPlusServerOptions = {}): McpServer {
  // Process-wide session TTL: stateless HTTP creates a fresh server per request,
  // so the registry must be configured at this boundary, not inside a tool.
  registry.configureTtl(parseSessionTtlConfig(process.env).ttlMs);
  // REA_TOOLSETS: tanimsiz/bos/all = tum araclar; bilinmeyen profil burada acik hata verir.
  const toolsets = parseToolsets(process.env.REA_TOOLSETS);
  // Tokensiz HTTP: toolset kumesi allowlist ile kesisir; aksi halde toolset sonucu aynendir.
  const allowedTools = httpReadOnlyAllowed(toolsets.allowedTools, options.readOnlyOnly === true);
  const auditLogger =
    options.auditLogger ??
    createAuditLogger({ path: options.auditLogPath ?? process.env.REA_AUDIT_LOG });
  const transport: AuditTransport = options.transport ?? "stdio";
  // resources: subscribe ilan edilmez (statik salt-okunur icerik); prompts: yan etkisiz metin.
  const server = new McpServer({ name: REA_PLUS_NAME, version: REA_PLUS_VERSION }, { capabilities: { tools: {}, resources: {}, prompts: {} }, instructions: GUVENILMEYEN_VERI_TALIMATI });
  // Filtre + audit + conduit metadata yalniz bilesim kokundedir: conduit/rea kayit dosyalarina dokunulmaz, SDK this baglami korunur.
  // Oturum kuyrugu en distadir: etkinse (REA_SESSION_QUEUE=1) session_id'li
  // araclari FIFO'ya alir ve status aracini filtrenin disinda her zaman gorunur
  // kilar; devre disiyken kayit ve davranis birebir korunur (tum araclar).
  registerWithSessionQueue(server, () => {
  registerWithToolsetFilter(server, allowedTools, () => {
    registerWithAudit(server, auditLogger, transport, () => {
      // Conduit sarmalayici audit'in ICINDE ve yalniz conduit kaydinin cevresindedir:
      // annotations/outputSchema ekler, handler sonucuna structuredContent tasir;
      // audit isError'i sarilmis sonuc uzerinden gorur; rea kaydina hic girmez.
      captureConduitTools(server, () => registerWithConduitSurface(server, () => registerTools(server))); // conduit 30 araç (isimler dondurulmuş)
      registerReaTools(server);
    });
  }); // reaplus_* araçları (merkezi gerçek kayıt)
  });
  const updateChecker = createUpdateChecker(REA_PLUS_VERSION, { env: process.env });
  registerResourcesPrompts(server, { name: REA_PLUS_NAME, version: REA_PLUS_VERSION, getUpdateStatus: () => updateChecker.getStatus() }); // 2 resource + 7 prompt
  // Roots: cift opt-in yoksa attach hicbir handler'a dokunmaz (varsayilan birebir).
  if (resolveRootsEnabled(options.roots, process.env)) attachLegacyRoots(server, { enabled: true });
  attachUnknownToolSuggestions(server, updateChecker);
  return server;
}

type Opts = ReturnType<typeof parseServeOptions>;
// Token kapısı: DBG_BRIDGE_TOKEN varsa Bearer zorunlu (conduit ile aynı).
function authed(auth: string | undefined, want: string): boolean {
  if (typeof auth !== "string" || !auth.startsWith("Bearer ")) return false;
  const d = (s: string) => createHash("sha256").update(s, "utf8").digest();
  return timingSafeEqual(d(auth.slice(7)), d(want));
}
// HTTP: conduit mantığı (/health + /mcp), fabrika rea-plus.
export function startHttp(o: Opts): void {
  // Gecersiz limit env'i sessiz varsayilana dusmez: acik baslangic hatasi (main exit 1 yapar).
  const limits = parseHttpLimits(process.env);
  const rateLimiter = createRateLimiter(limits.rateLimitPerMin, 60_000);
  const concurrencyGate = createConcurrencyGate(limits.maxConcurrent);
  const auditLogger = auditLoggerFromEnv();
  const readOnlyOnly = o.token === undefined;
  if (readOnlyOnly) {
    console.error(
      `[rea-plus] UYARI: DBG_BRIDGE_TOKEN tanımsız; HTTP kimlik doğrulamasız ve SALT-OKUNUR modda çalışıyor: ` +
        `yalnız ${HTTP_READ_ONLY_TOOLS.length} allowlist aracı kayıtlı, yazan/süreç/debug/tarayici/cihaz araçları kayıt dışı. ` +
        `Tam yüzey için DBG_BRIDGE_TOKEN tanımlayın.`,
    );
  }
  const h = createMcpHandler(
    () => createReaPlusMcpServer({ readOnlyOnly, transport: "http", auditLogger }),
    { legacy: "stateless", responseMode: "json" },
  );
  const nh = toNodeHandler(h);
  const vh = localhostHostValidation(); const vo = localhostOriginValidation();
  const srv = createServer((req, res) => {
    if (hasMalformedPercentEncoding(req.url)) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end('{"error":"bad_request","detail":"malformed_percent_encoding"}');
      return;
    }
    if (o.token !== undefined && !authed(req.headers.authorization, o.token)) {
      res.writeHead(401, { "content-type": "application/json" }); res.end('{"error":"unauthorized"}'); return; }
    const path = req.url?.split("?")[0] ?? "/";
    if (req.method === "GET" && path === "/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok", name: REA_PLUS_NAME, version: REA_PLUS_VERSION, protocol: PROTOCOL_VERSION, transport: "streamable-http" })); return; }
    if (path !== "/mcp") { res.writeHead(404, { "content-type": "application/json" }); res.end('{"error":"not_found"}'); return; }
    if (!isRequestHostAllowed(o.host, req.headers.host)) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "host_not_allowed", detail: "MCP_ALLOWED_HOSTS" }));
      return;
    }
    // SDK localhost validation is meaningful only for a loopback bind; on an
    // explicit non-loopback bind validate both Host and Origin (if present) against MCP_ALLOWED_HOSTS.
    if (LOOPBACK_BIND_HOSTS.has(o.host.toLowerCase())) {
      if (!vh(req, res) || !vo(req, res)) return;
    } else if (typeof req.headers.origin === "string" && req.headers.origin.trim() !== "") {
      let originOk = false;
      try {
        const u = new URL(req.headers.origin);
        originOk = (u.protocol === "http:" || u.protocol === "https:") && isHostAllowed(u.host, parseAllowedHosts(process.env));
      } catch {
        originOk = false;
      }
      if (!originOk) {
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "origin_not_allowed", detail: "MCP_ALLOWED_HOSTS" }));
        return;
      }
    }
    // IP basina dakikalik hiz limiti: asimda handler'a hic ulasilmaz.
    const ip = req.socket.remoteAddress ?? "unknown";
    const karar = rateLimiter.check(ip);
    if (!karar.allowed) {
      res.writeHead(429, {
        "content-type": "application/json",
        "retry-after": String(Math.max(1, Math.ceil(karar.retryAfterMs / 1000))),
      });
      res.end(JSON.stringify({ error: "too_many_requests", detail: "rate_limit", retryAfterMs: karar.retryAfterMs }));
      return;
    }
    // Aktif istek tavani: release idempotenttir, finish/close ikisi de guvenle baglanir.
    const release = concurrencyGate.acquire();
    if (release === null) {
      res.writeHead(429, { "content-type": "application/json", "retry-after": "1" });
      res.end(JSON.stringify({ error: "too_many_requests", detail: "concurrency_limit" }));
      return;
    }
    res.once("finish", release);
    res.once("close", release);
    void nh(req, res);
  });
  srv.listen(o.port, o.host, () => console.error(`${REA_PLUS_NAME} streamable-http ${PROTOCOL_VERSION} http://${o.host}:${o.port}/mcp`));
  const stop = () => {
    try {
      void Promise.resolve(h.close())
        .catch(() => undefined)
        .finally(() => srv.close(() => process.exit(0)));
    } catch {
      srv.close(() => process.exit(0));
    }
  };
  process.once("SIGINT", stop); process.once("SIGTERM", stop);
}

export function startStdio(): void {
  const auditLogger = auditLoggerFromEnv();
  // roots:true yalniz burada: baglanti omru tek istemciye sabitli legacy stdio yolu.
  serveStdio(() => createReaPlusMcpServer({ transport: "stdio", auditLogger, roots: true }), { legacy: "serve" });
}

function main(): void {
  // Hazir fabrikalar tembel cagrildigi icin REA_TOOLSETS acilista dogrulanir; hata sessizce all'a dusmez.
  try { parseToolsets(process.env.REA_TOOLSETS); }
  catch (e) { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); }
  let o: Opts;
  try { o = parseServeOptions(process.argv.slice(2)); } // --transport/--port/--host + DBG_BRIDGE_* env
  catch (e) { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); }
  if (o.transport === "http") {
    // Gecersiz REA_HTTP_* limiti de ayni acik baslangic hatasi yolundan durur.
    try { startHttp(o); }
    catch (e) { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); }
    return;
  }
  startStdio();
}

const _argv1 = process.argv[1]?.replace(/\\/g, "/") ?? "";
// npm's bin entries are symlinks on Linux/macOS, so compare real paths too.
function isThisModule(entry: string | undefined): boolean {
  if (!entry) return false;
  try { return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url)); }
  catch { return false; }
}
const invokedDirectly = isThisModule(process.argv[1])
  || ((_argv1.endsWith("/src/server.ts") || _argv1.endsWith("/dist/server.js")) && !_argv1.includes("conduit-core"));
if (invokedDirectly) main();

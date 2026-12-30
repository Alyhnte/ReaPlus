// server/artifactStore.ts:
// Universal Zero-Loss Artifact Spillover Store for ReaPlus MCP.
// Instead of truncating and discarding useful data from large tool outputs (e.g. 3.46 MB reaplus_fs_snapshot,
// 710 KB reaplus_apktool_resources, huge string/symbol/EVTX/firmware dumps), persists 100% of the raw JSON
// payload under an `artifact_id` handle and returns a compact lossless structural index + query hints.
// Works across BOTH long-lived stdio and stateless HTTP/CLI invocations via bounded tmpdir backing.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const ARTIFACT_STORE_TOOLS = ["reaplus_artifact_query"] as const;

const ARTIFACT_DIR = path.join(os.tmpdir(), "rea-plus-artifacts");
const SAFE_ID_RE = /^art_[a-f0-9]{12}$/;
const MAX_ARTIFACTS = 32;
const TTL_MS = 15 * 60 * 1000;
const MAX_STORED_BYTES = 16 * 1024 * 1024;

export interface SpilloverConfig {
  enabled: boolean;
  thresholdBytes: number;
}

export function getSpilloverConfig(env: NodeJS.ProcessEnv = process.env): SpilloverConfig {
  const explicit = (env.REA_ARTIFACT_SPILLOVER ?? "").trim().toLowerCase();
  if (explicit === "0" || explicit === "false" || explicit === "off") {
    return { enabled: false, thresholdBytes: Infinity };
  }
  const compact = (env.REA_RESPONSE_MODE ?? "").trim().toLowerCase() === "compact";
  const rawToolsets = (env.REA_TOOLSETS ?? "").trim().toLowerCase();
  const moe = rawToolsets === "" || rawToolsets.split(",").map((s) => s.trim()).includes("moe");
  const customKb = Number(env.REA_ARTIFACT_THRESHOLD_KB ?? "");
  const custom = Number.isFinite(customKb) && customKb >= 4 && customKb <= 2048 ? customKb : null;
  if (explicit === "1" || explicit === "true" || explicit === "on" || compact || moe) {
    return { enabled: true, thresholdBytes: (custom ?? 24) * 1024 };
  }
  // Safety valve even in default `full` mode: prevent runaway >512 KB responses (like 3.46 MB fs_snapshot)
  return { enabled: true, thresholdBytes: (custom ?? 512) * 1024 };
}

function ensureArtifactDir(): void {
  fs.mkdirSync(ARTIFACT_DIR, { recursive: true });
}

function pruneArtifacts(): void {
  try {
    if (!fs.existsSync(ARTIFACT_DIR)) return;
    const now = Date.now();
    const files = fs.readdirSync(ARTIFACT_DIR)
      .filter((f) => f.endsWith(".json") && SAFE_ID_RE.test(f.slice(0, -5)))
      .map((f) => {
        const full = path.join(ARTIFACT_DIR, f);
        try {
          const st = fs.statSync(full);
          return { full, mtimeMs: st.mtimeMs };
        } catch {
          return null;
        }
      })
      .filter((x): x is { full: string; mtimeMs: number } => x !== null)
      .sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (let i = 0; i < files.length; i++) {
      const f = files[i]!;
      if (i >= MAX_ARTIFACTS || now - f.mtimeMs > TTL_MS) {
        try { fs.rmSync(f.full, { force: true }); } catch { /* ok */ }
      }
    }
  } catch {
    // non-fatal housekeeping
  }
}

export function storeArtifact(toolName: string, payload: unknown): { id: string; bytes: number; sha256: string } | null {
  try {
    const serialized = JSON.stringify(payload);
    const bytes = Buffer.byteLength(serialized, "utf8");
    if (bytes > MAX_STORED_BYTES) return null;
    ensureArtifactDir();
    const payloadSha256 = crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
    const hash = crypto.createHash("sha256").update(`${toolName}:${Date.now()}:${Math.random()}:${payloadSha256}`).digest("hex").slice(0, 12);
    const id = `art_${hash}`;
    const dest = path.join(ARTIFACT_DIR, `${id}.json`);
    // Refuse hard-linked destination paths (#19508)
    if (fs.existsSync(dest)) {
      const st = fs.lstatSync(dest);
      if (st.nlink > 1 || st.isSymbolicLink()) return null;
    }
    const envelope = JSON.stringify({
      id,
      tool: toolName,
      stored_at: new Date().toISOString(),
      bytes,
      payload_sha256: payloadSha256,
      payload,
    });
    // Atomic publication via temp + rename so concurrent readers never observe partial JSON (#19410)
    const tmpFile = path.join(ARTIFACT_DIR, `.${id}.${process.pid}.${Date.now()}.tmp`);
    fs.writeFileSync(tmpFile, envelope, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmpFile, dest);
    pruneArtifacts();
    return { id, bytes, sha256: payloadSha256 };
  } catch {
    return null;
  }
}

/** Retained payload of a spilled result, digest-checked; null when gone or tampered. */
export function readArtifact(id: string): { tool: string; serialized: string; sha256: string } | null {
  if (!SAFE_ID_RE.test(id)) return null;
  try {
    const stored = JSON.parse(fs.readFileSync(path.join(ARTIFACT_DIR, `${id}.json`), "utf8")) as { tool: string; payload_sha256?: string; payload: unknown };
    const serialized = JSON.stringify(stored.payload);
    const sha256 = crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
    if (stored.payload_sha256 && stored.payload_sha256 !== sha256) return null;
    return { tool: stored.tool, serialized, sha256 };
  } catch {
    return null;
  }
}

function summarizeArray(arr: unknown[]): Record<string, unknown> {
  const byExt: Record<string, number> = {};
  const byDir: Record<string, number> = {};
  const byKind: Record<string, number> = {};

  for (const item of arr) {
    let pathStr: string | null = null;
    if (typeof item === "string") {
      pathStr = item;
    } else if (item && typeof item === "object" && !Array.isArray(item)) {
      const o = item as Record<string, unknown>;
      const pCand = o.path ?? o.yol ?? o.file ?? o.name ?? o.rel ?? o.dosya;
      if (typeof pCand === "string") pathStr = pCand;
      const kCand = o.kind ?? o.type ?? o.category ?? o.scheme;
      if (typeof kCand === "string") byKind[kCand] = (byKind[kCand] ?? 0) + 1;
    }
    if (pathStr && (pathStr.includes("/") || pathStr.includes("\\") || pathStr.includes("."))) {
      const norm = pathStr.replace(/\\/g, "/");
      const ext = path.extname(norm).toLowerCase();
      if (ext && ext.length <= 12) byExt[ext] = (byExt[ext] ?? 0) + 1;
      const parts = norm.split("/").filter(Boolean);
      if (parts.length >= 2) {
        const prefix = parts.slice(0, Math.min(3, parts.length - 1)).join("/");
        byDir[prefix] = (byDir[prefix] ?? 0) + 1;
      }
    }
  }

  const topEntries = (rec: Record<string, number>, n = 10) =>
    Object.entries(rec).sort((a, b) => b[1] - a[1]).slice(0, n);

  return {
    total_items: arr.length,
    ...(Object.keys(byExt).length > 0 ? { top_extensions: Object.fromEntries(topEntries(byExt, 10)) } : {}),
    ...(Object.keys(byDir).length > 0 ? { top_directories: Object.fromEntries(topEntries(byDir, 12)) } : {}),
    ...(Object.keys(byKind).length > 0 ? { by_kind: Object.fromEntries(topEntries(byKind, 10)) } : {}),
    sample: arr.slice(0, 8),
  };
}

function summarizeRecordKeys(rec: Record<string, unknown>): Record<string, unknown> {
  const keys = Object.keys(rec);
  const byExt: Record<string, number> = {};
  const byDir: Record<string, number> = {};
  for (const k of keys) {
    const norm = k.replace(/\\/g, "/");
    const ext = path.extname(norm).toLowerCase();
    if (ext && ext.length <= 12) byExt[ext] = (byExt[ext] ?? 0) + 1;
    const parts = norm.split("/").filter(Boolean);
    if (parts.length >= 2) {
      const pref = parts.slice(0, Math.min(3, parts.length - 1)).join("/");
      byDir[pref] = (byDir[pref] ?? 0) + 1;
    }
  }
  const top = (r: Record<string, number>, n = 12) => Object.entries(r).sort((a, b) => b[1] - a[1]).slice(0, n);
  const sampleEntries: Record<string, unknown> = {};
  for (const k of keys.slice(0, 8)) sampleEntries[k] = rec[k];
  return {
    total_keys: keys.length,
    ...(Object.keys(byExt).length > 0 ? { top_extensions: Object.fromEntries(top(byExt, 10)) } : {}),
    ...(Object.keys(byDir).length > 0 ? { top_directories: Object.fromEntries(top(byDir, 12)) } : {}),
    sample: sampleEntries,
  };
}

function buildLosslessIndex(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { type: typeof payload };
  }
  const obj = payload as Record<string, unknown>;
  const index: Record<string, unknown> = {};

  const walkObj = (src: Record<string, unknown>, target: Record<string, unknown>, prefix = "") => {
    for (const [k, v] of Object.entries(src)) {
      const fullKey = prefix ? `${prefix}.${k}` : k;
      if (Array.isArray(v)) {
        target[k] = v.length > 15 ? summarizeArray(v) : v;
      } else if (typeof v === "string") {
        target[k] = v.length > 600 ? `${v.slice(0, 600)}… [${v.length} chars stored in artifact]` : v;
      } else if (v && typeof v === "object") {
        const rec = v as Record<string, unknown>;
        const keyCount = Object.keys(rec).length;
        if (keyCount > 30) {
          target[k] = summarizeRecordKeys(rec);
        } else {
          const subBytes = Buffer.byteLength(JSON.stringify(v), "utf8");
          if (subBytes <= 2048) {
            target[k] = v;
          } else {
            const subOut: Record<string, unknown> = {};
            walkObj(rec, subOut, fullKey);
            target[k] = subOut;
          }
        }
      } else {
        target[k] = v;
      }
    }
  };
  walkObj(obj, index);
  return index;
}

function shrinkPreservingShape(v: unknown, depth = 0): unknown {
  if (depth > 6 || v === null || v === undefined) return v;
  if (typeof v === "string") return v.length > 2000 ? `${v.slice(0, 2000)}…` : v;
  if (Array.isArray(v)) {
    return v.slice(0, 20).map((item) => shrinkPreservingShape(item, depth + 1));
  }
  if (typeof v === "object") {
    const rec = v as Record<string, unknown>;
    const keys = Object.keys(rec);
    const out: Record<string, unknown> = {};
    const take = keys.length > 25 ? keys.slice(0, 20) : keys;
    for (const k of take) {
      out[k] = shrinkPreservingShape(rec[k], depth + 1);
    }
    return out;
  }
  return v;
}

/**
 * Schema-safe spillover for direct tool calls: stores 100% of raw payload in ArtifactStore,
 * shrinks oversized arrays/maps while preserving exact JSON types so strict Zod outputSchema
 * still validates cleanly, and attaches `artifact_id` + lossless `artifact_index`.
 */
export function maybeSpillPreservingShape(
  toolName: string,
  payload: unknown,
  cfg: SpilloverConfig = getSpilloverConfig(),
): { spilled: boolean; payload: unknown; artifactId?: string; rawBytes?: number } {
  if (!cfg.enabled || toolName === "reaplus_artifact_query" || toolName === "reaplus_expert_run" || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { spilled: false, payload };
  }
  const rawBytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
  if (rawBytes <= cfg.thresholdBytes) {
    return { spilled: false, payload, rawBytes };
  }
  const stored = storeArtifact(toolName, payload);
  if (!stored) return { spilled: false, payload, rawBytes };
  const shrunk = shrinkPreservingShape(payload, 0) as Record<string, unknown>;
  const idx = buildLosslessIndex(payload);
  const note = `[Zero-Loss Spillover: ${(stored.bytes / 1024).toFixed(1)} KB stored in ${stored.id}; query 100% of data via reaplus_artifact_query(artifact_id="${stored.id}", grep/path_prefix/key)]`;
  if (typeof shrunk.summary === "string") shrunk.summary = `${shrunk.summary} ${note}`;
  return {
    spilled: true,
    artifactId: stored.id,
    rawBytes: stored.bytes,
    payload: {
      ...shrunk,
      artifact_id: stored.id,
      artifact_raw_bytes: stored.bytes,
      artifact_index: idx,
      artifact_hint: note,
    },
  };
}

/**
 * Checks if a tool's raw payload exceeds the spillover threshold.
 * If so, persists 100% of the payload to ArtifactStore and returns a compact lossless index
 * envelope with `artifact_id` and ready `reaplus_artifact_query` instructions.
 */
export function maybeSpillLargeResponse(
  toolName: string,
  payload: unknown,
  cfg: SpilloverConfig = getSpilloverConfig(),
): { spilled: boolean; payload: unknown; artifactId?: string; rawBytes?: number } {
  if (!cfg.enabled || toolName === "reaplus_artifact_query" || !payload || typeof payload !== "object") {
    return { spilled: false, payload };
  }
  const rawBytes = Buffer.byteLength(JSON.stringify(payload), "utf8");
  if (rawBytes <= cfg.thresholdBytes) {
    return { spilled: false, payload, rawBytes };
  }
  const stored = storeArtifact(toolName, payload);
  if (!stored) {
    return { spilled: false, payload, rawBytes };
  }
  const summaryIndex = buildLosslessIndex(payload);
  return {
    spilled: true,
    artifactId: stored.id,
    rawBytes: stored.bytes,
    payload: {
      ok: true,
      tool: toolName,
      summary: `Output (${(stored.bytes / 1024).toFixed(1)} KB) stored losslessly as ${stored.id}. Use reaplus_artifact_query to filter/grep/page without losing any data.`,
      spilled: true,
      artifact_id: stored.id,
      raw_bytes: stored.bytes,
      index: summaryIndex,
      how_to_read_more: {
        tool: "reaplus_artifact_query",
        examples: [
          { artifact_id: stored.id, grep: "<regex>", limit: 30 },
          { artifact_id: stored.id, path_prefix: "<dir_or_pkg_prefix>", limit: 40 },
          { artifact_id: stored.id, key: "<dot.path.to.array>", offset: 0, limit: 30 },
        ],
      },
    },
  };
}

function getByDotPath(obj: unknown, dotPath?: string): unknown {
  if (!dotPath || !dotPath.trim()) return obj;
  let cur: unknown = obj;
  for (const part of dotPath.trim().split(".")) {
    if (cur && typeof cur === "object" && !Array.isArray(cur) && part in (cur as Record<string, unknown>)) {
      cur = (cur as Record<string, unknown>)[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

function findLargestCollection(obj: unknown, pathSoFar = ""): { key: string; kind: "array" | "record"; size: number; value: unknown } | null {
  let best: { key: string; kind: "array" | "record"; size: number; value: unknown } | null = null;
  const visit = (v: unknown, p: string, depth: number) => {
    if (depth > 5 || !v || typeof v !== "object") return;
    if (Array.isArray(v)) {
      if (!best || v.length > best.size) best = { key: p || "$", kind: "array", size: v.length, value: v };
      return;
    }
    const rec = v as Record<string, unknown>;
    const keys = Object.keys(rec);
    if (keys.length > 20 && (!best || keys.length > best.size)) {
      best = { key: p || "$", kind: "record", size: keys.length, value: rec };
    }
    for (const [k, val] of Object.entries(rec)) {
      visit(val, p ? `${p}.${k}` : k, depth + 1);
    }
  };
  visit(obj, pathSoFar, 0);
  return best;
}

export interface ArtifactQueryOpts {
  artifact_id: string;
  key?: string;
  grep?: string;
  path_prefix?: string;
  offset?: number;
  limit?: number;
  artifact_ids?: string[];
  imported_node_id?: string;
}

function extractEvidenceFeatures(payload: unknown): {
  urls: string[];
  domains: string[];
  ips: string[];
  sha256s: string[];
  ja3s: string[];
  modules: string[];
} {
  const text = JSON.stringify(payload).slice(0, 512 * 1024);
  const urls = [...new Set([...text.matchAll(/https?:\/\/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]{4,140}/g)].map((m) => m[0]))].slice(0, 40);
  const domains = [...new Set(urls.map((u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return ""; } }).filter(Boolean))].slice(0, 40);
  const ips = [...new Set([...text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map((m) => m[0]).filter((ip) => ip !== "0.0.0.0" && ip !== "127.0.0.1"))].slice(0, 30);
  const sha256s = [...new Set([...text.matchAll(/\b[a-f0-9]{64}\b/gi)].map((m) => m[0].toLowerCase()))].slice(0, 20);
  const ja3s = [...new Set([...text.matchAll(/"ja3_hash"\s*:\s*"([a-f0-9]{32})"/gi)].map((m) => m[1]!.toLowerCase()))].slice(0, 15);
  const modules = [...new Set([...text.matchAll(/"(?:cozum|resolved|specifier|module)"\s*:\s*"([^"]{2,120})"/g)].map((m) => m[1]!))].slice(0, 40);
  return { urls, domains, ips, sha256s, ja3s, modules };
}

/**
 * Cross-artifact Evidence clustering & IOC correlation (#4589, #19872).
 * Verifies SHA-256 digests of retained artifacts, computes Jaccard similarity on shared IOCs
 * (domains, URLs, IPs, SHA-256s, JA3, modules), and groups related artifacts into clusters.
 */
export function clusterArtifacts(opts: { artifact_ids?: string[]; imported_node_id?: string } = {}) {
  if (!fs.existsSync(ARTIFACT_DIR)) {
    return { ok: true as const, tool: "reaplus_artifact_query" as const, summary: "No retained artifacts to cluster.", details: { artifact_count: 0, clusters: [], shared_iocs: {} } };
  }
  const ids = opts.artifact_ids && opts.artifact_ids.length > 0
    ? opts.artifact_ids.filter((id) => SAFE_ID_RE.test(id))
    : fs.readdirSync(ARTIFACT_DIR)
        .filter((f) => f.endsWith(".json") && SAFE_ID_RE.test(f.slice(0, -5)))
        .map((f) => f.slice(0, -5))
        .slice(0, 32);

  const items: Array<{ id: string; tool: string; bytes: number; integrity_verified: boolean; features: Set<string>; summary_counts: Record<string, number> }> = [];
  const iocToArtifacts = new Map<string, string[]>();
  const moduleMatches: Array<{ artifact_id: string; tool: string; module: string }> = [];

  for (const id of ids) {
    const fp = path.join(ARTIFACT_DIR, `${id}.json`);
    if (!fs.existsSync(fp)) continue;
    try {
      const env = JSON.parse(fs.readFileSync(fp, "utf8")) as { id: string; tool: string; bytes: number; payload_sha256?: string; payload: unknown };
      const integrityVerified = env.payload_sha256
        ? crypto.createHash("sha256").update(JSON.stringify(env.payload), "utf8").digest("hex") === env.payload_sha256
        : true;
      if (!integrityVerified) continue;
      const feats = extractEvidenceFeatures(env.payload);
      const tokenSet = new Set<string>([
        ...feats.domains.map((d) => `domain:${d}`),
        ...feats.ips.map((i) => `ip:${i}`),
        ...feats.sha256s.map((h) => `sha256:${h}`),
        ...feats.ja3s.map((j) => `ja3:${j}`),
        ...feats.modules.map((m) => `module:${m}`),
      ]);
      if (opts.imported_node_id) {
        const needle = opts.imported_node_id.trim().replace(/\\/g, "/");
        for (const m of feats.modules) {
          if (m.replace(/\\/g, "/") === needle || m.includes(needle)) {
            moduleMatches.push({ artifact_id: id, tool: env.tool, module: m });
          }
        }
      }
      for (const tok of tokenSet) {
        (iocToArtifacts.get(tok) ?? iocToArtifacts.set(tok, []).get(tok)!).push(id);
      }
      items.push({
        id,
        tool: env.tool,
        bytes: env.bytes,
        integrity_verified: integrityVerified,
        features: tokenSet,
        summary_counts: {
          domains: feats.domains.length,
          ips: feats.ips.length,
          sha256s: feats.sha256s.length,
          ja3s: feats.ja3s.length,
          modules: feats.modules.length,
        },
      });
    } catch { /* skip unreadable */ }
  }

  const parent = new Map<string, string>(items.map((x) => [x.id, x.id]));
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    return r;
  };
  const union = (a: string, b: string) => {
    const ra = find(a), rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };

  const links: Array<{ a: string; b: string; jaccard: number; shared_features: string[] }> = [];
  for (let i = 0; i < items.length; i++) {
    for (let j = i + 1; j < items.length; j++) {
      const A = items[i]!, B = items[j]!;
      const shared: string[] = [];
      for (const f of A.features) if (B.features.has(f)) shared.push(f);
      if (shared.length > 0) {
        union(A.id, B.id);
        const unionSz = A.features.size + B.features.size - shared.length;
        links.push({
          a: A.id,
          b: B.id,
          jaccard: unionSz > 0 ? Math.round((shared.length / unionSz) * 1000) / 1000 : 0,
          shared_features: shared.slice(0, 20),
        });
      }
    }
  }

  const clusterMap = new Map<string, Array<{ id: string; tool: string; bytes: number; summary_counts: Record<string, number> }>>();
  for (const it of items) {
    const root = find(it.id);
    (clusterMap.get(root) ?? clusterMap.set(root, []).get(root)!).push({
      id: it.id,
      tool: it.tool,
      bytes: it.bytes,
      summary_counts: it.summary_counts,
    });
  }
  const clusters = [...clusterMap.values()].map((members, idx) => ({
    cluster_id: `cluster_${idx + 1}`,
    size: members.length,
    members,
  })).sort((a, b) => b.size - a.size);

  const sharedIocs: Record<string, string[]> = {};
  for (const [ioc, artList] of iocToArtifacts.entries()) {
    if (artList.length > 1) sharedIocs[ioc] = artList;
  }

  return {
    ok: true as const,
    tool: "reaplus_artifact_query" as const,
    summary: `Clustered ${items.length} retained artifact(s) into ${clusters.length} cluster(s) (${Object.keys(sharedIocs).length} shared IOC(s), ${links.length} correlation edge(s)).`,
    details: {
      mode: "cluster",
      artifact_count: items.length,
      clusters,
      correlation_edges: links.slice(0, 64),
      shared_iocs: sharedIocs,
      ...(opts.imported_node_id ? { imported_node_id: opts.imported_node_id, module_matches: moduleMatches } : {}),
    },
  };
}

export function reaplus_artifact_query(opts: ArtifactQueryOpts) {
  const id = opts.artifact_id?.trim();
  if (id === "cluster") {
    return clusterArtifacts({ artifact_ids: opts.artifact_ids, imported_node_id: opts.imported_node_id });
  }
  if (!id || !SAFE_ID_RE.test(id)) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: `Invalid artifact_id '${String(id)}'. Expected format art_<12 hex chars> or 'cluster'.`,
    };
  }
  const filePath = path.join(ARTIFACT_DIR, `${id}.json`);
  if (!fs.existsSync(filePath)) {
    return {
      ok: false as const,
      code: "capability_unsupported" as const,
      reason: `Artifact '${id}' not found or expired (TTL 15 min). Re-run the source tool to regenerate.`,
    };
  }

  let stored: { id: string; tool: string; bytes: number; payload_sha256?: string; payload: unknown };
  try {
    stored = JSON.parse(fs.readFileSync(filePath, "utf8")) as { id: string; tool: string; bytes: number; payload_sha256?: string; payload: unknown };
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported" as const, reason: `Artifact unreadable: ${(e as Error).message}` };
  }

  // Verify retained Evidence SHA-256 digest before reuse (#19323)
  if (stored.payload_sha256) {
    const actualSha = crypto.createHash("sha256").update(JSON.stringify(stored.payload), "utf8").digest("hex");
    if (actualSha !== stored.payload_sha256) {
      return {
        ok: false as const,
        code: "integrity_error" as const,
        reason: `Artifact '${id}' SHA-256 digest mismatch (expected ${stored.payload_sha256.slice(0, 12)}…, got ${actualSha.slice(0, 12)}…). Refusing tampered Evidence.`,
      };
    }
  }

  const offset = Math.max(0, Math.trunc(opts.offset ?? 0));
  const limit = Math.max(1, Math.min(200, Math.trunc(opts.limit ?? 30)));

  let regex: RegExp | null = null;
  if (opts.grep && opts.grep.trim()) {
    try {
      regex = new RegExp(opts.grep.trim(), "i");
    } catch (e) {
      return { ok: false as const, code: "invalid_argument" as const, reason: `Invalid grep regex: ${(e as Error).message}` };
    }
  }
  const prefixNorm = opts.path_prefix?.trim().replace(/\\/g, "/").toLowerCase() || null;

  // Locate target array or object slice
  let targetVal = opts.key ? getByDotPath(stored.payload, opts.key) : undefined;
  let resolvedKey = opts.key ?? "$";

  if (opts.key && targetVal === undefined) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: `Key '${opts.key}' not found in artifact ${id}.`,
    };
  }
  if (!opts.key) {
    const largest = findLargestCollection(stored.payload);
    if (largest) {
      targetVal = largest.value;
      resolvedKey = largest.key;
    } else {
      targetVal = stored.payload;
    }
  }

  // Support querying large Record<string, unknown> maps (like reaplus_fs_snapshot's kayıt.dosyalar) as key/value entries!
  if (targetVal && typeof targetVal === "object" && !Array.isArray(targetVal) && Object.keys(targetVal as Record<string, unknown>).length > 20) {
    const entries = Object.entries(targetVal as Record<string, unknown>);
    let filtered = entries;
    if (prefixNorm) {
      filtered = filtered.filter(([k]) => k.replace(/\\/g, "/").toLowerCase().includes(prefixNorm));
    }
    if (regex) {
      filtered = filtered.filter(([k, val]) => regex!.test(k) || regex!.test(JSON.stringify(val)));
    }
    const page = filtered.slice(offset, offset + limit).map(([k, val]) => ({ key: k, value: val }));
    const nextOffset = offset + limit < filtered.length ? offset + limit : null;
    return {
      ok: true as const,
      tool: "reaplus_artifact_query" as const,
      summary: `Artifact ${id} (${stored.tool}) key=${resolvedKey}: matched ${filtered.length}/${entries.length} map entries, returning ${page.length} (offset=${offset}).`,
      details: {
        artifact_id: id,
        source_tool: stored.tool,
        raw_bytes: stored.bytes,
        key: resolvedKey,
        total_items: entries.length,
        matched_items: filtered.length,
        offset,
        limit,
        next_offset: nextOffset,
        items: page,
      },
    };
  }

  if (Array.isArray(targetVal)) {
    let filtered = targetVal;
    if (prefixNorm) {
      filtered = filtered.filter((item) => {
        const s = (typeof item === "string" ? item : JSON.stringify(item)).replace(/\\/g, "/").toLowerCase();
        return s.includes(prefixNorm);
      });
    }
    if (regex) {
      filtered = filtered.filter((item) => {
        const s = typeof item === "string" ? item : JSON.stringify(item);
        return regex!.test(s);
      });
    }
    const page = filtered.slice(offset, offset + limit);
    const nextOffset = offset + limit < filtered.length ? offset + limit : null;
    return {
      ok: true as const,
      tool: "reaplus_artifact_query" as const,
      summary: `Artifact ${id} (${stored.tool}) key=${resolvedKey}: matched ${filtered.length}/${targetVal.length} items, returning ${page.length} (offset=${offset}).`,
      details: {
        artifact_id: id,
        source_tool: stored.tool,
        raw_bytes: stored.bytes,
        key: resolvedKey,
        total_items: targetVal.length,
        matched_items: filtered.length,
        offset,
        limit,
        next_offset: nextOffset,
        items: page,
      },
    };
  }

  // Non-array target (string or object): support line grep or sliced JSON
  const asText = typeof targetVal === "string" ? targetVal : JSON.stringify(targetVal, null, 2);
  const lines = asText.split(/\r?\n/);
  const matchedLines = regex || prefixNorm
    ? lines.filter((l) => (!regex || regex.test(l)) && (!prefixNorm || l.replace(/\\/g, "/").toLowerCase().includes(prefixNorm)))
    : lines;
  const pageLines = matchedLines.slice(offset, offset + limit);
  const nextOffset = offset + limit < matchedLines.length ? offset + limit : null;

  return {
    ok: true as const,
    tool: "reaplus_artifact_query" as const,
    summary: `Artifact ${id} (${stored.tool}) key=${resolvedKey}: ${matchedLines.length} lines matched, returning ${pageLines.length}.`,
    details: {
      artifact_id: id,
      source_tool: stored.tool,
      raw_bytes: stored.bytes,
      key: resolvedKey,
      total_lines: lines.length,
      matched_lines: matchedLines.length,
      offset,
      limit,
      next_offset: nextOffset,
      lines: pageLines,
    },
  };
}

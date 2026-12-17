// server/artifactStore.ts:
// Universal Zero-Loss Artifact Spillover Store for ReaPlus MCP.
// Instead of truncating and discarding useful data from large tool outputs (e.g. 3.46 MB rea_fs_snapshot,
// 710 KB rea_apktool_resources, huge string/symbol/EVTX/firmware dumps), persists 100% of the raw JSON
// payload under an `artifact_id` handle and returns a compact lossless structural index + query hints.
// Works across BOTH long-lived stdio and stateless HTTP/CLI invocations via bounded tmpdir backing.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const ARTIFACT_STORE_TOOLS = ["rea_artifact_query"] as const;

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
  if (explicit === "1" || explicit === "true" || explicit === "on" || compact || moe) {
    const customKb = Number(env.REA_ARTIFACT_THRESHOLD_KB ?? "");
    const kb = Number.isFinite(customKb) && customKb >= 4 && customKb <= 2048 ? customKb : 24;
    return { enabled: true, thresholdBytes: kb * 1024 };
  }
  // Safety valve even in default `full` mode: prevent runaway >512 KB responses (like 3.46 MB fs_snapshot)
  return { enabled: true, thresholdBytes: 512 * 1024 };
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

export function storeArtifact(toolName: string, payload: unknown): { id: string; bytes: number } | null {
  try {
    const serialized = JSON.stringify(payload);
    const bytes = Buffer.byteLength(serialized, "utf8");
    if (bytes > MAX_STORED_BYTES) return null;
    ensureArtifactDir();
    const hash = crypto.createHash("sha256").update(`${toolName}:${Date.now()}:${Math.random()}`).digest("hex").slice(0, 12);
    const id = `art_${hash}`;
    const envelope = JSON.stringify({ id, tool: toolName, stored_at: new Date().toISOString(), bytes, payload });
    fs.writeFileSync(path.join(ARTIFACT_DIR, `${id}.json`), envelope, "utf8");
    pruneArtifacts();
    return { id, bytes };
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
  if (!cfg.enabled || toolName === "rea_artifact_query" || toolName === "rea_expert_run" || !payload || typeof payload !== "object" || Array.isArray(payload)) {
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
  const note = `[Zero-Loss Spillover: ${(stored.bytes / 1024).toFixed(1)} KB stored in ${stored.id}; query 100% of data via rea_artifact_query(artifact_id="${stored.id}", grep/path_prefix/key)]`;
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
 * envelope with `artifact_id` and ready `rea_artifact_query` instructions.
 */
export function maybeSpillLargeResponse(
  toolName: string,
  payload: unknown,
  cfg: SpilloverConfig = getSpilloverConfig(),
): { spilled: boolean; payload: unknown; artifactId?: string; rawBytes?: number } {
  if (!cfg.enabled || toolName === "rea_artifact_query" || !payload || typeof payload !== "object") {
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
      summary: `Output (${(stored.bytes / 1024).toFixed(1)} KB) stored losslessly as ${stored.id}. Use rea_artifact_query to filter/grep/page without losing any data.`,
      spilled: true,
      artifact_id: stored.id,
      raw_bytes: stored.bytes,
      index: summaryIndex,
      how_to_read_more: {
        tool: "rea_artifact_query",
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
}

export function rea_artifact_query(opts: ArtifactQueryOpts) {
  const id = opts.artifact_id?.trim();
  if (!id || !SAFE_ID_RE.test(id)) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: `Invalid artifact_id '${String(id)}'. Expected format art_<12 hex chars>.`,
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

  let stored: { id: string; tool: string; bytes: number; payload: unknown };
  try {
    stored = JSON.parse(fs.readFileSync(filePath, "utf8")) as { id: string; tool: string; bytes: number; payload: unknown };
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported" as const, reason: `Artifact unreadable: ${(e as Error).message}` };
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

  // Support querying large Record<string, unknown> maps (like rea_fs_snapshot's kayıt.dosyalar) as key/value entries!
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
      tool: "rea_artifact_query" as const,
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
      tool: "rea_artifact_query" as const,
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
    tool: "rea_artifact_query" as const,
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

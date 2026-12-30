// ProjectCache.ts — Pillar 2: Persistent SHA-256 keyed project cache for Ghidra & JADX.
// Eliminates redundant re-import / re-auto-analysis / re-decompilation across repeated queries
// on the same binary or APK (10-30x speedup in real iterative RE workflows).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const PROJECT_CACHE_TOOLS = ["reaplus_project_cache"] as const;

export type ProjectCacheKind = "ghidra" | "jadx";

export interface ProjectCacheMeta {
  kind: ProjectCacheKind;
  key: string;
  sha256: string;
  sourceName: string;
  sourceSize: number;
  extraKey?: string;
  programName?: string;
  createdAt: number;
  lastUsedAt: number;
  hits: number;
}

export interface ProjectCacheSlot {
  enabled: boolean;
  kind: ProjectCacheKind;
  key: string;
  sha256: string;
  dir: string;
  metaPath: string;
  ready: boolean;
  meta: ProjectCacheMeta | null;
}

const DEFAULT_MAX_ENTRIES = 16;
const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export function isProjectCacheEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const raw = (env["REA_PROJECT_CACHE"] ?? "").trim().toLowerCase();
  if (raw === "0" || raw === "false" || raw === "off") return false;
  return true;
}

export function projectCacheRoot(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env["REA_PROJECT_CACHE_DIR"]?.trim();
  if (explicit) return explicit;
  return path.join(os.tmpdir(), "rea-plus-project-cache");
}

/** Bounded streaming SHA-256 hash so large binaries/APKs never blow RAM. */
export function hashFileSha256(filePath: string): { sha256: string; size: number } {
  const st = fs.statSync(filePath);
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const chunk = Buffer.allocUnsafe(256 * 1024);
  try {
    let pos = 0;
    while (pos < st.size) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, pos);
      if (n <= 0) break;
      hash.update(chunk.subarray(0, n));
      pos += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { sha256: hash.digest("hex"), size: st.size };
}

function safeKey(sha256: string, extraKey?: string): string {
  const base = sha256.slice(0, 16);
  if (!extraKey) return base;
  const suffix = crypto.createHash("sha256").update(extraKey).digest("hex").slice(0, 8);
  return `${base}_${suffix}`;
}

export function getCacheSlot(
  kind: ProjectCacheKind,
  targetPath: string,
  extraKey?: string,
  env: NodeJS.ProcessEnv = process.env,
): ProjectCacheSlot {
  const enabled = isProjectCacheEnabled(env);
  const { sha256 } = hashFileSha256(targetPath);
  const key = safeKey(sha256, extraKey);
  const dir = path.join(projectCacheRoot(env), kind, key);
  const metaPath = path.join(dir, ".rea-cache-meta.json");

  if (!enabled) {
    return { enabled: false, kind, key, sha256, dir, metaPath, ready: false, meta: null };
  }

  let meta: ProjectCacheMeta | null = null;
  let ready = false;
  try {
    if (fs.existsSync(metaPath)) {
      const parsed = JSON.parse(fs.readFileSync(metaPath, "utf8")) as ProjectCacheMeta;
      if (parsed && parsed.sha256 === sha256 && parsed.kind === kind) {
        meta = parsed;
        ready = true;
      }
    }
  } catch {
    meta = null;
    ready = false;
  }

  return { enabled: true, kind, key, sha256, dir, metaPath, ready, meta };
}

export function markCacheReady(
  slot: ProjectCacheSlot,
  targetPath: string,
  extra: { extraKey?: string; programName?: string } = {},
  env: NodeJS.ProcessEnv = process.env,
): ProjectCacheMeta {
  fs.mkdirSync(slot.dir, { recursive: true });
  const now = Date.now();
  const st = fs.statSync(targetPath);
  const meta: ProjectCacheMeta = {
    kind: slot.kind,
    key: slot.key,
    sha256: slot.sha256,
    sourceName: path.basename(targetPath),
    sourceSize: st.size,
    ...(extra.extraKey ? { extraKey: extra.extraKey } : {}),
    ...(extra.programName ? { programName: extra.programName } : {}),
    createdAt: slot.meta?.createdAt ?? now,
    lastUsedAt: now,
    hits: slot.meta?.hits ?? 0,
  };
  fs.writeFileSync(slot.metaPath, JSON.stringify(meta, null, 2), "utf8");
  pruneProjectCache(slot.kind, DEFAULT_MAX_ENTRIES, DEFAULT_TTL_MS, env);
  return meta;
}

export function touchCacheHit(slot: ProjectCacheSlot): number {
  try {
    if (!fs.existsSync(slot.metaPath)) return 0;
    const meta = JSON.parse(fs.readFileSync(slot.metaPath, "utf8")) as ProjectCacheMeta;
    meta.hits = (meta.hits ?? 0) + 1;
    meta.lastUsedAt = Date.now();
    fs.writeFileSync(slot.metaPath, JSON.stringify(meta, null, 2), "utf8");
    return meta.hits;
  } catch {
    return 0;
  }
}

function dirSizeBytes(dir: string): number {
  let total = 0;
  try {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) total += dirSizeBytes(p);
      else if (entry.isFile()) total += fs.statSync(p).size;
    }
  } catch { /* ignore */ }
  return total;
}

export function listCacheEntries(kindFilter: "all" | ProjectCacheKind = "all", env: NodeJS.ProcessEnv = process.env): Array<ProjectCacheMeta & { dir: string; diskBytes: number }> {
  const kinds: ProjectCacheKind[] = kindFilter === "all" ? ["ghidra", "jadx"] : [kindFilter];
  const root = projectCacheRoot(env);
  const out: Array<ProjectCacheMeta & { dir: string; diskBytes: number }> = [];
  for (const kind of kinds) {
    const kDir = path.join(root, kind);
    if (!fs.existsSync(kDir)) continue;
    for (const ent of fs.readdirSync(kDir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const slotDir = path.join(kDir, ent.name);
      const mp = path.join(slotDir, ".rea-cache-meta.json");
      if (!fs.existsSync(mp)) continue;
      try {
        const meta = JSON.parse(fs.readFileSync(mp, "utf8")) as ProjectCacheMeta;
        out.push({ ...meta, dir: slotDir, diskBytes: dirSizeBytes(slotDir) });
      } catch { /* ignore corrupt */ }
    }
  }
  out.sort((a, b) => (b.lastUsedAt ?? 0) - (a.lastUsedAt ?? 0));
  return out;
}

export function pruneProjectCache(
  kindFilter: "all" | ProjectCacheKind = "all",
  maxEntries = DEFAULT_MAX_ENTRIES,
  ttlMs = DEFAULT_TTL_MS,
  env: NodeJS.ProcessEnv = process.env,
): { removed: number; kept: number } {
  const entries = listCacheEntries(kindFilter, env);
  const now = Date.now();
  let removed = 0;
  let kept = 0;
  const perKindCount: Record<string, number> = {};
  for (const e of entries) {
    const expired = now - (e.lastUsedAt ?? 0) > ttlMs;
    const count = (perKindCount[e.kind] ?? 0) + 1;
    if (expired || count > maxEntries) {
      try {
        fs.rmSync(e.dir, { recursive: true, force: true });
        removed += 1;
      } catch { /* best effort */ }
    } else {
      perKindCount[e.kind] = count;
      kept += 1;
    }
  }
  return { removed, kept };
}

export function reaplus_project_cache(
  opts: { action?: "status" | "prune" | "clear"; kind?: "all" | ProjectCacheKind; sha256?: string; max_entries?: number } = {},
  env: NodeJS.ProcessEnv = process.env,
) {
  const action = opts.action ?? "status";
  const kind = opts.kind ?? "all";
  const enabled = isProjectCacheEnabled(env);
  const root = projectCacheRoot(env);

  if (action === "clear") {
    const entries = listCacheEntries(kind, env);
    let removed = 0;
    for (const e of entries) {
      if (opts.sha256 && !e.sha256.startsWith(opts.sha256.toLowerCase())) continue;
      try {
        fs.rmSync(e.dir, { recursive: true, force: true });
        removed += 1;
      } catch { /* ignore */ }
    }
    return {
      ok: true as const,
      tool: "reaplus_project_cache",
      summary: `Cleared ${removed} cached project(s) (${kind}${opts.sha256 ? `, sha256=${opts.sha256}` : ""}).`,
      details: { enabled, action, kind, removed, cache_root: root },
    };
  }

  if (action === "prune") {
    const res = pruneProjectCache(kind, opts.max_entries ?? DEFAULT_MAX_ENTRIES, DEFAULT_TTL_MS, env);
    return {
      ok: true as const,
      tool: "reaplus_project_cache",
      summary: `Pruned ${res.removed} expired/excess project cache entry(s); ${res.kept} kept.`,
      details: { enabled, action, kind, ...res, cache_root: root },
    };
  }

  const entries = listCacheEntries(kind, env);
  const totalBytes = entries.reduce((s, e) => s + e.diskBytes, 0);
  const totalHits = entries.reduce((s, e) => s + (e.hits ?? 0), 0);
  return {
    ok: true as const,
    tool: "reaplus_project_cache",
    summary: `Project cache ${enabled ? "ENABLED" : "DISABLED"}: ${entries.length} cached project(s), ${totalHits} cache hit(s), ${(totalBytes / (1024 * 1024)).toFixed(2)} MB on disk.`,
    details: {
      enabled,
      action: "status",
      kind,
      cache_root: root,
      count: entries.length,
      total_hits: totalHits,
      total_disk_bytes: totalBytes,
      entries: entries.map((e) => ({
        kind: e.kind,
        key: e.key,
        sha256: e.sha256,
        source_name: e.sourceName,
        source_size: e.sourceSize,
        hits: e.hits,
        disk_bytes: e.diskBytes,
        last_used_at: new Date(e.lastUsedAt).toISOString(),
      })),
    },
  };
}

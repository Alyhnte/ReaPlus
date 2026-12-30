// KnowledgeBase.ts — Pillar 3: Persistent per-target RE Knowledge Base & Script Exporter.
// Stores analyst-discovered function names, types, comments, tags, and confidence keyed by target SHA-256,
// and exports safe, ready-to-import scripts for Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, and Markdown.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hashFileSha256 } from "./ProjectCache.js";

export const KNOWLEDGE_BASE_TOOLS = ["reaplus_kb_annotate", "reaplus_kb_export"] as const;

export interface KbAnnotation {
  address: string;
  name?: string;
  comment?: string;
  type_sig?: string;
  tags: string[];
  confidence: number;
  updated_at: string;
}

export interface KbDocument {
  schema: "reaplus-kb-v1";
  sha256: string;
  target_name: string;
  updated_at: string;
  annotations: Record<string, KbAnnotation>;
}

const HEX_SHA_RE = /^[a-f0-9]{16,64}$/i;
const SAFE_ADDR_RE = /^(?:0x)?[0-9a-fA-F]{1,16}$/;
const SAFE_SYM_RE = /^[A-Za-z_][A-Za-z0-9_.:$]{0,127}$/;

export function kbRootDir(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env["REA_KB_DIR"]?.trim();
  if (explicit) return explicit;
  if (process.platform === "win32") {
    const base = env["LOCALAPPDATA"]?.trim() || path.join(os.homedir(), "AppData", "Local");
    return path.join(base, "rea-plus", "kb");
  }
  const xdg = env["XDG_CACHE_HOME"]?.trim() || path.join(os.homedir(), ".cache");
  return path.join(xdg, "rea-plus", "kb");
}

function normalizeAddress(addr: string): string | null {
  const t = addr.trim();
  if (!SAFE_ADDR_RE.test(t)) return null;
  const hex = t.replace(/^0x/i, "").toLowerCase().replace(/^0+/, "") || "0";
  return `0x${hex}`;
}

/** A short hash names the existing knowledge base it prefixes, not a new empty one. */
function expandShaPrefix(prefix: string): string | null {
  if (prefix.length >= 64) return prefix;
  let files: string[];
  try {
    files = fs.readdirSync(kbRootDir());
  } catch {
    return prefix;
  }
  const hits = new Set<string>();
  for (const file of files) {
    if (!file.endsWith(".json") || !file.startsWith(prefix.slice(0, 24))) continue;
    try {
      const sha = (JSON.parse(fs.readFileSync(path.join(kbRootDir(), file), "utf8")) as KbDocument).sha256;
      if (sha.startsWith(prefix)) hits.add(sha);
    } catch { /* damaged file */ }
  }
  // A file written earlier under the bare prefix loses to the full hash.
  const full = [...hits].filter((h) => h.length === 64);
  if (full.length > 1) return null;
  return full[0] ?? prefix;
}

function resolveTarget(target: string): { sha256: string; targetName: string } | { error: string } {
  const t = target.trim();
  if (!t) return { error: "target must be a file path or SHA-256 hex string" };
  if (HEX_SHA_RE.test(t) && !fs.existsSync(t)) {
    const full = expandShaPrefix(t.toLowerCase());
    if (full === null) return { error: `SHA-256 prefix ${t} matches more than one knowledge base; give the full hash` };
    return { sha256: full, targetName: `sha256:${t.slice(0, 12).toLowerCase()}` };
  }
  if (!fs.existsSync(t) || !fs.statSync(t).isFile()) {
    return { error: `Target file not found (and not a 16-64 char hex SHA-256): ${t}` };
  }
  const { sha256 } = hashFileSha256(t);
  return { sha256, targetName: path.basename(t) };
}

function kbFilePath(sha256: string, env: NodeJS.ProcessEnv = process.env): string {
  return path.join(kbRootDir(env), `${sha256.slice(0, 24)}.json`);
}

function loadKb(sha256: string, targetName: string, env: NodeJS.ProcessEnv = process.env): KbDocument {
  const fp = kbFilePath(sha256, env);
  if (fs.existsSync(fp)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(fp, "utf8")) as KbDocument;
      if (parsed && parsed.schema === "reaplus-kb-v1" && parsed.annotations) return parsed;
    } catch { /* fall through to empty */ }
  }
  return {
    schema: "reaplus-kb-v1",
    sha256,
    target_name: targetName,
    updated_at: new Date().toISOString(),
    annotations: {},
  };
}

function saveKb(doc: KbDocument, env: NodeJS.ProcessEnv = process.env): string {
  const fp = kbFilePath(doc.sha256, env);
  fs.mkdirSync(path.dirname(fp), { recursive: true });
  doc.updated_at = new Date().toISOString();
  const tmp = `${fp}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(doc, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, fp);
  return fp;
}

export function reaplus_kb_annotate(
  opts: {
    target: string;
    action?: "upsert" | "get" | "list" | "search" | "delete" | "summary" | "clear";
    confirm?: boolean;
    address?: string;
    name?: string;
    comment?: string;
    type_sig?: string;
    tags?: string[];
    confidence?: number;
    query?: string;
    tag?: string;
  },
  env: NodeJS.ProcessEnv = process.env,
) {
  const res = resolveTarget(opts.target);
  if ("error" in res) return { ok: false as const, code: "invalid_target", reason: res.error };

  const action = opts.action ?? (opts.address ? "upsert" : "list");
  const doc = loadKb(res.sha256, res.targetName, env);

  if (action === "search" && !opts.query && !opts.tag) return { ok: false as const, code: "invalid_arguments", reason: "search needs query or tag" };
  if (action === "clear") {
    if (opts.confirm !== true) return { ok: false as const, code: "confirmation_required", reason: `clear deletes all ${Object.keys(doc.annotations).length} annotation(s) of ${doc.target_name}; repeat with confirm: true` };
    const count = Object.keys(doc.annotations).length;
    doc.annotations = {};
    saveKb(doc, env);
    return {
      ok: true as const,
      tool: "reaplus_kb_annotate",
      summary: `Cleared ${count} annotation(s) for ${doc.target_name} (${doc.sha256.slice(0, 12)}).`,
      details: { sha256: doc.sha256, target_name: doc.target_name, cleared: count },
    };
  }

  if (action === "upsert") {
    if (!opts.address) return { ok: false as const, code: "invalid_arguments", reason: "address is required for upsert (e.g. 0x140004a20)" };
    const normAddr = normalizeAddress(opts.address);
    if (!normAddr) return { ok: false as const, code: "invalid_arguments", reason: `Invalid hex address: ${opts.address}` };
    if (opts.name !== undefined && opts.name.trim() !== "" && !SAFE_SYM_RE.test(opts.name.trim())) {
      return { ok: false as const, code: "invalid_arguments", reason: `Invalid symbol name (allowed: A-Za-z0-9_.:$): ${opts.name}` };
    }

    const prev = doc.annotations[normAddr];
    const cleanTags = opts.tags
      ? [...new Set(opts.tags.map((t) => t.trim().toLowerCase()).filter((t) => /^[a-z0-9_-]{1,32}$/.test(t)))]
      : prev?.tags ?? [];
    const conf = typeof opts.confidence === "number" && Number.isFinite(opts.confidence)
      ? Math.min(1, Math.max(0, opts.confidence))
      : prev?.confidence ?? 0.85;

    const entry: KbAnnotation = {
      address: normAddr,
      ...(opts.name !== undefined ? { name: opts.name.trim() || undefined } : prev?.name ? { name: prev.name } : {}),
      ...(opts.comment !== undefined ? { comment: opts.comment.trim().slice(0, 1000) || undefined } : prev?.comment ? { comment: prev.comment } : {}),
      ...(opts.type_sig !== undefined ? { type_sig: opts.type_sig.trim().slice(0, 300) || undefined } : prev?.type_sig ? { type_sig: prev.type_sig } : {}),
      tags: cleanTags,
      confidence: conf,
      updated_at: new Date().toISOString(),
    };

    doc.annotations[normAddr] = entry;
    const savedPath = saveKb(doc, env);
    return {
      ok: true as const,
      tool: "reaplus_kb_annotate",
      summary: `Saved KB annotation at ${normAddr}${entry.name ? ` (${entry.name})` : ""} for ${doc.target_name} (${Object.keys(doc.annotations).length} total).`,
      details: { sha256: doc.sha256, target_name: doc.target_name, kb_file: savedPath, annotation: entry, total_annotations: Object.keys(doc.annotations).length },
    };
  }

  if (action === "delete") {
    if (!opts.address) return { ok: false as const, code: "invalid_arguments", reason: "address is required for delete" };
    const normAddr = normalizeAddress(opts.address);
    if (!normAddr) return { ok: false as const, code: "invalid_arguments", reason: `Invalid hex address: ${opts.address}` };
    const existed = normAddr in doc.annotations;
    if (existed) {
      delete doc.annotations[normAddr];
      saveKb(doc, env);
    }
    return {
      ok: true as const,
      tool: "reaplus_kb_annotate",
      summary: existed ? `Deleted annotation at ${normAddr}.` : `No annotation existed at ${normAddr}.`,
      details: { sha256: doc.sha256, deleted: existed, address: normAddr, total_annotations: Object.keys(doc.annotations).length },
    };
  }

  if (action === "get") {
    if (!opts.address) return { ok: false as const, code: "invalid_arguments", reason: "address is required for get" };
    const normAddr = normalizeAddress(opts.address);
    if (!normAddr) return { ok: false as const, code: "invalid_arguments", reason: `Invalid hex address: ${opts.address}` };
    const entry = doc.annotations[normAddr] ?? null;
    return {
      ok: true as const,
      tool: "reaplus_kb_annotate",
      summary: entry ? `Found annotation at ${normAddr}${entry.name ? ` (${entry.name})` : ""}.` : `No annotation at ${normAddr}.`,
      details: { sha256: doc.sha256, target_name: doc.target_name, annotation: entry },
    };
  }

  let items = Object.values(doc.annotations).sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
  if (opts.tag) {
    const want = opts.tag.trim().toLowerCase();
    items = items.filter((x) => x.tags.includes(want));
  }
  if (opts.query) {
    const q = opts.query.trim().toLowerCase();
    items = items.filter((x) =>
      x.address.includes(q) ||
      (x.name ?? "").toLowerCase().includes(q) ||
      (x.comment ?? "").toLowerCase().includes(q) ||
      (x.type_sig ?? "").toLowerCase().includes(q) ||
      x.tags.some((t) => t.includes(q)),
    );
  }

  const tagCounts: Record<string, number> = {};
  for (const it of Object.values(doc.annotations)) {
    for (const t of it.tags) tagCounts[t] = (tagCounts[t] ?? 0) + 1;
  }

  return {
    ok: true as const,
    tool: "reaplus_kb_annotate",
    summary: `Knowledge base for ${doc.target_name} (${doc.sha256.slice(0, 12)}): ${items.length} matching annotation(s) (${Object.keys(doc.annotations).length} total).`,
    details: {
      sha256: doc.sha256,
      target_name: doc.target_name,
      total_annotations: Object.keys(doc.annotations).length,
      tag_counts: tagCounts,
      annotations: action === "summary" ? items.slice(0, 20) : items,
    },
  };
}

function pyStr(s: string): string {
  return JSON.stringify(s);
}

export function reaplus_kb_export(
  opts: { target: string; format: "ghidra" | "ida" | "x64dbg" | "radare2" | "markdown" | "json"; module_name?: string; image_base?: string },
  env: NodeJS.ProcessEnv = process.env,
) {
  const res = resolveTarget(opts.target);
  if ("error" in res) return { ok: false as const, code: "invalid_target", reason: res.error };

  const doc = loadKb(res.sha256, res.targetName, env);
  const items = Object.values(doc.annotations).sort((a, b) => (BigInt(a.address) < BigInt(b.address) ? -1 : 1));
  const fmt = opts.format;
  const modName = (opts.module_name?.trim() || doc.target_name).toLowerCase();

  let script = "";
  let fileExt = ".txt";
  // x64dbg databases hold module-relative addresses; the KB may hold absolute ones.
  let base = 0n;
  if (opts.image_base !== undefined) {
    if (!SAFE_ADDR_RE.test(opts.image_base)) return { ok: false as const, code: "invalid_arguments", reason: `Invalid image_base: ${opts.image_base}` };
    base = BigInt(/^0x/i.test(opts.image_base) ? opts.image_base : `0x${opts.image_base}`);
  }
  const rva = (address: string) => (fmt === "x64dbg" && BigInt(address) >= base ? `0x${(BigInt(address) - base).toString(16)}` : address);

  if (fmt === "ghidra") {
    fileExt = ".py";
    const lines = [
      `# ReaPlus Knowledge Base -> Ghidra Python import script`,
      `# Target: ${doc.target_name} (SHA-256: ${doc.sha256})`,
      `# Annotations: ${items.length}`,
      `from ghidra.program.model.symbol import SourceType`,
      `from ghidra.program.model.listing import CodeUnit`,
      ``,
      `ANNOTATIONS = ${JSON.stringify(items, null, 2)}`,
      ``,
      `for item in ANNOTATIONS:`,
      `    addr = toAddr(item["address"])`,
      `    name = item.get("name")`,
      `    if name:`,
      `        fn = getFunctionAt(addr)`,
      `        if fn is not None:`,
      `            fn.setName(name, SourceType.USER_DEFINED)`,
      `        else:`,
      `            createLabel(addr, name, True)`,
      `    parts = []`,
      `    if item.get("type_sig"): parts.append("Signature: " + item["type_sig"])`,
      `    if item.get("comment"): parts.append(item["comment"])`,
      `    if item.get("tags"): parts.append("Tags: " + ", ".join(item["tags"]))`,
      `    if parts:`,
      `        setEOLComment(addr, " | ".join(parts))`,
      `        createBookmark(addr, "ReaPlus", " | ".join(parts))`,
      `print("ReaPlus KB imported %d annotations." % len(ANNOTATIONS))`,
    ];
    script = lines.join("\n") + "\n";
  } else if (fmt === "ida") {
    fileExt = ".py";
    const lines = [
      `# ReaPlus Knowledge Base -> IDAPython import script`,
      `# Target: ${doc.target_name} (SHA-256: ${doc.sha256})`,
      `import idc`,
      ``,
      `for item in ${JSON.stringify(items, null, 2)}:`,
      `    ea = int(item["address"], 16)`,
      `    if item.get("name"):`,
      `        idc.set_name(ea, str(item["name"]), idc.SN_NOWARN | idc.SN_NOCHECK)`,
      `    cmt = " | ".join(p for p in [item.get("comment"), ("tags=" + ",".join(item.get("tags", []))) if item.get("tags") else None] if p)`,
      `    if cmt:`,
      `        idc.set_cmt(ea, cmt, 0)`,
      `    if item.get("type_sig"):`,
      `        idc.SetType(ea, str(item["type_sig"]))`,
      `print("ReaPlus KB imported %d annotations into IDA." % ${items.length})`,
    ];
    script = lines.join("\n") + "\n";
  } else if (fmt === "x64dbg") {
    fileExt = ".dd64";
    const db = {
      labels: items
        .filter((x) => x.name)
        .map((x) => ({ module: modName, address: rva(x.address), text: x.name, manual: true })),
      comments: items
        .filter((x) => x.comment || x.type_sig || x.tags.length > 0)
        .map((x) => ({
          module: modName,
          address: rva(x.address),
          text: [x.type_sig, x.comment, x.tags.length ? `[${x.tags.join(",")}]` : ""].filter(Boolean).join(" | "),
          manual: true,
        })),
    };
    script = JSON.stringify(db, null, 2) + "\n";
  } else if (fmt === "radare2") {
    fileExt = ".r2";
    const lines = [
      `# ReaPlus Knowledge Base -> Radare2 script`,
      `# Target: ${doc.target_name} (${doc.sha256})`,
    ];
    for (const x of items) {
      if (x.name) lines.push(`f rea.${x.name.replace(/[^A-Za-z0-9_]/g, "_")} @ ${x.address}`);
      const cmt = [x.type_sig, x.comment, x.tags.length ? `[${x.tags.join(",")}]` : ""].filter(Boolean).join(" | ");
      if (cmt) lines.push(`CCu base64:${Buffer.from(cmt, "utf8").toString("base64")} @ ${x.address}`);
    }
    script = lines.join("\n") + "\n";
  } else if (fmt === "markdown") {
    fileExt = ".md";
    const lines = [
      `# RE Analyst Knowledge Base — ${doc.target_name}`,
      ``,
      `- **SHA-256:** \`${doc.sha256}\``,
      `- **Annotations:** ${items.length}`,
      `- **Updated:** ${doc.updated_at}`,
      ``,
      `| Address | Symbol | Signature | Tags | Confidence | Comment |`,
      `|---|---|---|---|---:|---|`,
      ...items.map((x) =>
        `| \`${x.address}\` | ${x.name ? `\`${x.name}\`` : "—"} | ${x.type_sig ? `\`${x.type_sig}\`` : "—"} | ${x.tags.join(", ") || "—"} | ${Math.round(x.confidence * 100)}% | ${(x.comment ?? "—").replace(/\|/g, "\\|")} |`,
      ),
    ];
    script = lines.join("\n") + "\n";
  } else {
    fileExt = ".json";
    script = JSON.stringify(doc, null, 2) + "\n";
  }

  return {
    ok: true as const,
    tool: "reaplus_kb_export",
    summary: `Exported ${items.length} KB annotation(s) for ${doc.target_name} as ${fmt} (${pyStr(fileExt)}).`,
    details: {
      sha256: doc.sha256,
      target_name: doc.target_name,
      format: fmt,
      suggested_filename: `${doc.target_name.replace(/[^A-Za-z0-9._-]/g, "_")}.reaplus${fileExt}`,
      annotation_count: items.length,
      content: script,
    },
  };
}

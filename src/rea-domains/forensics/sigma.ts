// Sigma rule matching over EVTX, auditd and JSON events. A rule using anything
// this evaluator does not implement is reported as unsupported, never as clean.
import { readdirSync, statSync } from "node:fs";
import { BlockList, isIP } from "node:net";
import { join } from "node:path";
import { fail, readEvidence } from "./evidenceIo.js";
import { loadEvents, type SourceEvent } from "./eventSources.js";
import { parseYamlDocuments } from "./miniYaml.js";

type Matcher = (event: SourceEvent) => boolean;
interface Rule { title: string; id: string | null; level: string; logsource: Record<string, string>; applies: Matcher; matches: Matcher }

// Security 4688 carries the Sysmon process fields under other names.
const ALIASES: Record<string, string[]> = {
  image: ["NewProcessName"],
  parentimage: ["ParentProcessName"],
  processid: ["NewProcessId"],
  user: ["SubjectUserName"],
};

function fieldValue(event: SourceEvent, name: string): string | undefined {
  const lower = name.toLowerCase();
  const names = [lower, ...(ALIASES[lower] ?? []).map((a) => a.toLowerCase())];
  for (const wanted of names) {
    for (const [k, v] of Object.entries(event.fields)) if (k.toLowerCase() === wanted) return v;
  }
  return undefined;
}

/** Sigma wildcards (* ? with backslash escapes) to a regular expression body. */
function glob(value: string): string {
  let out = "";
  for (let i = 0; i < value.length; i++) {
    const c = value[i]!;
    if (c === "\\" && /[*?\\]/.test(value[i + 1] ?? "")) out += `\\${value[++i]}`;
    else if (c === "*") out += "[\\s\\S]*";
    else if (c === "?") out += "[\\s\\S]";
    else out += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return out;
}

const MODIFIERS = new Set(["contains", "startswith", "endswith", "all", "re", "i", "cidr", "cased", "exists", "lt", "lte", "gt", "gte", "windash", "base64"]);

function fieldMatcher(key: string, expected: unknown): Matcher {
  const [field = "", ...mods] = key.split("|");
  const unknown = mods.find((m) => !MODIFIERS.has(m));
  if (unknown) throw new Error(`unsupported field modifier |${unknown}`);
  const values = Array.isArray(expected) ? expected : [expected];
  if (mods.includes("exists")) return (e) => (fieldValue(e, field) !== undefined) === (values[0] === true);
  const flags = mods.includes("cased") || (mods.includes("re") && !mods.includes("i")) ? "" : "i";
  const tests = values.map((raw): ((v: string | undefined) => boolean) => {
    if (raw === null) return (v) => v === undefined || v === "" || v === "-";
    if (typeof raw === "object") throw new Error(`unsupported nested value for ${key}`);
    let text = String(raw);
    if (mods.includes("re")) {
      const re = new RegExp(text, flags);
      return (v) => v !== undefined && re.test(v);
    }
    const compare = (["lt", "lte", "gt", "gte"] as const).find((m) => mods.includes(m));
    if (compare) {
      const n = Number(text);
      return (v) => {
        const x = Number(v);
        if (v === undefined || Number.isNaN(x)) return false;
        return compare === "lt" ? x < n : compare === "lte" ? x <= n : compare === "gt" ? x > n : x >= n;
      };
    }
    if (mods.includes("cidr")) {
      const [net = "", bits = ""] = text.split("/");
      const family = isIP(net) === 6 ? "ipv6" : "ipv4";
      const list = new BlockList();
      list.addSubnet(net, Number(bits), family);
      return (v) => v !== undefined && isIP(v) !== 0 && list.check(v, isIP(v) === 6 ? "ipv6" : "ipv4");
    }
    if (mods.includes("base64")) text = Buffer.from(text).toString("base64");
    let body = mods.includes("base64") ? glob(text.replace(/[*?\\]/g, "\\$&")) : glob(text);
    if (mods.includes("windash")) body = body.replace(/(^|\s)[-/]/g, "$1[-/–—―]");
    const open = mods.includes("contains") || mods.includes("endswith") || mods.includes("base64") ? "" : "^";
    const close = mods.includes("contains") || mods.includes("startswith") || mods.includes("base64") ? "" : "$";
    const re = new RegExp(open + body + close, flags);
    return (v) => v !== undefined && re.test(v);
  });
  const every = mods.includes("all");
  return (e) => {
    const value = fieldValue(e, field);
    return every ? tests.every((t) => t(value)) : tests.some((t) => t(value));
  };
}

function selection(def: unknown): Matcher {
  if (Array.isArray(def)) {
    const parts = def.map((item) => (item && typeof item === "object" ? selection(item) : keyword(String(item))));
    return (e) => parts.some((p) => p(e));
  }
  if (def && typeof def === "object") {
    const parts = Object.entries(def).map(([k, v]) => (k.startsWith("|") ? keywordList(k, v) : fieldMatcher(k, v)));
    return (e) => parts.every((p) => p(e));
  }
  return keyword(String(def));
}

function keyword(text: string): Matcher {
  const re = new RegExp(glob(text), "i");
  return (e) => Object.values(e.fields).some((v) => re.test(v));
}

function keywordList(key: string, values: unknown): Matcher {
  if (key !== "|all") throw new Error(`unsupported modifier ${key}`);
  const parts = (Array.isArray(values) ? values : [values]).map((v) => keyword(String(v)));
  return (e) => parts.every((p) => p(e));
}

function condition(text: string, selections: Map<string, Matcher>): Matcher {
  if (text.includes("|")) throw new Error("aggregation conditions (| count ...) are unsupported");
  const tokens = text.match(/\(|\)|[^\s()]+/g) ?? [];
  let at = 0;
  const named = (pattern: string): Matcher[] => {
    const re = new RegExp(`^${glob(pattern)}$`);
    const hits = [...selections].filter(([name]) => (pattern === "them" ? !name.startsWith("_") : re.test(name))).map(([, m]) => m);
    if (!hits.length) throw new Error(`condition refers to unknown selection ${pattern}`);
    return hits;
  };
  const primary = (): Matcher => {
    const token = tokens[at++];
    if (token === undefined) throw new Error("condition ends unexpectedly");
    if (token === "(") {
      const inner = or();
      if (tokens[at++] !== ")") throw new Error("condition: missing )");
      return inner;
    }
    if (token === "not") {
      const inner = primary();
      return (e) => !inner(e);
    }
    if (tokens[at] === "of") {
      at++;
      const parts = named(tokens[at++] ?? "");
      if (token === "all") return (e) => parts.every((p) => p(e));
      const need = token === "any" ? 1 : Number(token);
      if (!Number.isInteger(need) || need < 1) throw new Error(`condition: bad quantifier ${token}`);
      return (e) => parts.filter((p) => p(e)).length >= need;
    }
    const found = selections.get(token);
    if (!found) throw new Error(`condition refers to unknown selection ${token}`);
    return found;
  };
  const and = (): Matcher => {
    let left = primary();
    while (tokens[at] === "and") {
      at++;
      const l = left, r = primary();
      left = (e) => l(e) && r(e);
    }
    return left;
  };
  function or(): Matcher {
    let left = and();
    while (tokens[at] === "or") {
      at++;
      const l = left, r = and();
      left = (e) => l(e) || r(e);
    }
    return left;
  }
  const result = or();
  if (at !== tokens.length) throw new Error(`condition: unexpected ${tokens[at]}`);
  return result;
}

const CATEGORY_EVENT_IDS: Record<string, Array<[RegExp | null, number]>> = {
  process_creation: [[/sysmon/i, 1], [/security-auditing/i, 4688]],
  network_connection: [[/sysmon/i, 3]],
  driver_load: [[/sysmon/i, 6]],
  image_load: [[/sysmon/i, 7]],
  file_event: [[/sysmon/i, 11]],
  registry_set: [[/sysmon/i, 13]],
  registry_add: [[/sysmon/i, 12]],
  dns_query: [[/sysmon/i, 22]],
  ps_script: [[/powershell/i, 4104]],
};
const SERVICE_CHANNELS: Record<string, RegExp> = {
  security: /^security$/i, system: /^system$/i, application: /^application$/i, sysmon: /sysmon/i, powershell: /powershell/i,
  taskscheduler: /taskscheduler/i, "windefend": /defender/i,
};

function logsourceFilter(logsource: Record<string, string>): Matcher {
  const { product, category, service } = logsource;
  return (e) => {
    // Generic JSON events carry no origin, so every rule is tried on them.
    if (e.source === "events") return true;
    if (e.source === "auditd") return product === "linux" || service === "auditd";
    if (e.source !== "evtx" || (product && product !== "windows")) return false;
    if (service && !(SERVICE_CHANNELS[service]?.test(e.fields["Channel"] ?? "") ?? false)) return false;
    if (category) {
      const wanted = CATEGORY_EVENT_IDS[category];
      if (!wanted) return false;
      return wanted.some(([provider, id]) => e.fields["EventID"] === String(id) && (!provider || provider.test(e.fields["Provider_Name"] ?? "")));
    }
    return true;
  };
}

export function compileSigma(document: unknown): Rule {
  const doc = document as { title?: unknown; id?: unknown; level?: unknown; logsource?: Record<string, string>; detection?: Record<string, unknown>; correlation?: unknown };
  if (doc?.correlation) throw new Error("correlation rules are unsupported");
  const detection = doc?.detection;
  if (!detection || typeof detection !== "object") throw new Error("rule has no detection section");
  const { condition: when, timeframe, ...rest } = detection;
  if (timeframe !== undefined) throw new Error("timeframe is unsupported");
  const selections = new Map(Object.entries(rest).map(([name, def]) => [name, selection(def)]));
  const conditions = (Array.isArray(when) ? when : [when]).map((c) => {
    if (typeof c !== "string") throw new Error("detection.condition is missing");
    return condition(c, selections);
  });
  const logsource = { ...(doc.logsource ?? {}) };
  if (logsource["category"] && !CATEGORY_EVENT_IDS[logsource["category"]] && logsource["product"] === "windows") {
    throw new Error(`unsupported logsource category ${logsource["category"]}`);
  }
  if (logsource["service"] && !SERVICE_CHANNELS[logsource["service"]] && logsource["product"] === "windows") {
    throw new Error(`unsupported logsource service ${logsource["service"]}`);
  }
  return {
    title: String(doc.title ?? "(untitled)"),
    id: doc.id === undefined ? null : String(doc.id),
    level: String(doc.level ?? "medium"),
    logsource,
    applies: logsourceFilter(logsource),
    matches: (e) => conditions.some((c) => c(e)),
  };
}

function ruleTexts(input: { rules?: string | undefined; rules_path?: string | undefined }): Array<{ origin: string; text: string }> {
  if (input.rules !== undefined) return [{ origin: "inline", text: input.rules }];
  const root = input.rules_path!;
  const files: string[] = [];
  const walk = (dir: string, depth: number) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (files.length >= 2000) return;
      const path = join(dir, entry.name);
      if (entry.isDirectory() && depth < 6) walk(path, depth + 1);
      else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) files.push(path);
    }
  };
  if (statSync(root).isDirectory()) walk(root, 0);
  else files.push(root);
  return files.map((path) => ({ origin: path, text: readEvidence(path, 1024 * 1024).toString("utf8") }));
}

export function reaplus_sigma_scan(input: { path: string; rules?: string | undefined; rules_path?: string | undefined; limit?: number | undefined }) {
  const limit = Math.min(Math.max(1, Math.trunc(input.limit ?? 100)), 1000);
  if ((input.rules === undefined) === (input.rules_path === undefined)) return fail("give exactly one of rules (YAML text) or rules_path (file or folder)");
  const rules: Rule[] = [];
  const unsupported: Array<{ rule: string; reason: string }> = [];
  let events: SourceEvent[];
  let kind: string;
  try {
    for (const { origin, text } of ruleTexts(input)) {
      try {
        for (const doc of parseYamlDocuments(text)) rules.push(compileSigma(doc));
      } catch (e) {
        unsupported.push({ rule: origin, reason: (e as Error).message });
      }
    }
    if (!rules.length) return fail(`no usable Sigma rule: ${unsupported.slice(0, 5).map((u) => `${u.rule}: ${u.reason}`).join("; ") || "none found"}`);
    ({ events, kind } = loadEvents(input.path));
  } catch (e) {
    return fail((e as Error).message);
  }
  const matches: Array<{ rule: string; id: string | null; level: string; event_id: string; time: string | null; summary: string }> = [];
  const counts: Record<string, number> = {};
  const notApplicable: string[] = [];
  let total = 0;
  for (const rule of rules) {
    const candidates = events.filter(rule.applies);
    if (!candidates.length) notApplicable.push(rule.title);
    for (const e of candidates) {
      if (!rule.matches(e)) continue;
      total++;
      counts[rule.title] = (counts[rule.title] ?? 0) + 1;
      if (matches.length < limit) {
        matches.push({ rule: rule.title, id: rule.id, level: rule.level, event_id: e.id, time: e.time === null ? null : new Date(e.time).toISOString(), summary: e.summary });
      }
    }
  }
  return {
    ok: true as const,
    tool: "reaplus_sigma_scan" as const,
    summary: `${total} match(es) from ${rules.length} rule(s) over ${events.length} ${kind} event(s)${unsupported.length ? `; ${unsupported.length} rule file(s) unsupported` : ""}${notApplicable.length ? `; ${notApplicable.length} rule(s) had no applicable event` : ""}`,
    details: { source_kind: kind, events_scanned: events.length, rules_loaded: rules.length, total_matches: total, matches_by_rule: counts, matches, not_applicable: notApplicable.slice(0, 100), unsupported: unsupported.slice(0, 100), truncated: total > matches.length },
  };
}

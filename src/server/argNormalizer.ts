// server/argNormalizer.ts:
// Self-healing argument normalizer for weaker/smaller LLM agents.
// Silently maps common parameter aliases (e.g. file_path/target/apk -> path, path/hex -> input,
// json/content -> text, query -> question) ONLY when the canonical key is absent and expected by the tool.
// Never mutates valid calls or invents values.

export interface NormalizationResult {
  args: Record<string, unknown>;
  normalized_from?: Record<string, string>;
}

const ALIAS_MAP: Readonly<Record<string, readonly string[]>> = {
  path: ["file", "file_path", "filepath", "target", "target_path", "binary", "apk", "apk_path", "sample", "yol", "dosya"],
  apk_path: ["path", "file", "file_path", "apk", "target"],
  input: ["path", "file", "file_path", "bytecode", "hex", "target", "data"],
  text: ["json", "content", "bundle", "data", "body", "metin"],
  question: ["query", "q", "intent", "prompt", "task", "soru"],
  hex: ["bytecode", "input", "data"],
  rules: ["rule", "yara", "yara_rules"],
  sql: ["query"],
  addr: ["address", "offset", "adres"],
  eski: ["old", "old_path", "before", "a"],
  yeni: ["new", "new_path", "after", "b"],
};

export function normalizeToolArgs(
  rawArgs: unknown,
  expectedKeys: readonly string[],
): NormalizationResult {
  if (!rawArgs || typeof rawArgs !== "object" || Array.isArray(rawArgs)) {
    return { args: (rawArgs && typeof rawArgs === "object" ? rawArgs : {}) as Record<string, unknown> };
  }
  const src = rawArgs as Record<string, unknown>;
  const expectedSet = new Set(expectedKeys);
  const out: Record<string, unknown> = { ...src };
  const mapped: Record<string, string> = {};

  for (const canonical of expectedKeys) {
    if (out[canonical] !== undefined) continue;
    const aliases = ALIAS_MAP[canonical];
    if (!aliases) continue;
    for (const alias of aliases) {
      if (alias === canonical || expectedSet.has(alias)) continue;
      if (out[alias] !== undefined) {
        out[canonical] = out[alias];
        delete out[alias];
        mapped[alias] = canonical;
        break;
      }
    }
  }

  return Object.keys(mapped).length > 0 ? { args: out, normalized_from: mapped } : { args: out };
}

export function buildExampleCall(toolName: string, expectedKeys: readonly string[]): Record<string, unknown> {
  const sampleArgs: Record<string, unknown> = {};
  for (const k of expectedKeys.slice(0, 4)) {
    if (k === "path") sampleArgs[k] = "/path/to/target";
    else if (k === "input") sampleArgs[k] = "/path/to/target_or_0x_hex";
    else if (k === "question") sampleArgs[k] = "What permissions does this APK request?";
    else if (k === "text") sampleArgs[k] = "{}";
    else if (k === "addr") sampleArgs[k] = "0x1000";
    else if (k === "sql") sampleArgs[k] = "SELECT name FROM sqlite_master WHERE type='table' LIMIT 20";
    else if (k === "rules") sampleArgs[k] = "rule sample { strings: $a = \"MZ\" condition: $a }";
    else if (k === "session_id") sampleArgs[k] = "<session_id from session_open>";
    else sampleArgs[k] = `<${k}>`;
  }
  return { tool: toolName, arguments: sampleArgs };
}

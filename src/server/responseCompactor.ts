// server/responseCompactor.ts:
// Opt-in compact response mode (REA_RESPONSE_MODE=compact) to minimize token consumption
// for smaller/weaker LLMs while keeping default mode ("full") 100% backward compatible.

export type ResponseMode = "full" | "compact";

export function parseResponseMode(env: NodeJS.ProcessEnv = process.env): ResponseMode {
  const raw = (env.REA_RESPONSE_MODE ?? "full").trim().toLowerCase();
  return raw === "compact" ? "compact" : "full";
}

const COMPACT_ARRAY_LIMIT = 25;
const COMPACT_STRING_LIMIT = 4000;

function compactValue(v: unknown, depth: number): unknown {
  if (depth > 8) return "[max_depth]";
  if (typeof v === "string") {
    if (v.length <= COMPACT_STRING_LIMIT) return v;
    return `${v.slice(0, COMPACT_STRING_LIMIT)}… [truncated ${v.length - COMPACT_STRING_LIMIT} chars]`;
  }
  if (Array.isArray(v)) {
    if (v.length <= COMPACT_ARRAY_LIMIT) {
      return v.map((item) => compactValue(item, depth + 1));
    }
    // Preserve Array shape so strict MCP outputSchema (z.array(...)) always validates cleanly.
    return v.slice(0, COMPACT_ARRAY_LIMIT).map((item) => compactValue(item, depth + 1));
  }
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      out[k] = compactValue(val, depth + 1);
      if (Array.isArray(val) && val.length > COMPACT_ARRAY_LIMIT) {
        out[`${k}_truncated_from`] = val.length;
      }
    }
    return out;
  }
  return v;
}

export function compactToolPayload(toolName: string, payload: unknown, mode: ResponseMode = parseResponseMode()): unknown {
  if (mode !== "compact" || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    return payload;
  }
  const compacted = compactValue(payload, 0) as Record<string, unknown>;
  if (compacted.ok === true && compacted.details && typeof compacted.details === "object" && !Array.isArray(compacted.details) && toolName !== "reaplus_autopilot") {
    const d = compacted.details as Record<string, unknown>;
    if (d._compact_mode === undefined) {
      d._compact_mode = true;
      d._next_actions = [
        "For multi-tool correlation and escalations, call reaplus_autopilot(path).",
        "To route a follow-up question to the exact tool, call reaplus_route_intent(question, path).",
      ];
    }
  }
  return compacted;
}

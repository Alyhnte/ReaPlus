// WP-33-D: analysis settings inspect + validate (mutasyonsuz).
// Degerler mevcut env parser'larindan okunur; validate ayni parser hatalarini
// doner ama process.env'e ASLA yazmaz ve kalici store yoktur (process-içi).
import { parseSessionTtlConfig } from "../server/sessionTtl.js";
import { parseHttpLimits } from "../server/httpPolicy.js";
import { parseOutputSchemaProfile } from "../server/conduitMetadata.js";
import { parseSessionQueueConfig, sessionQueueEnabled } from "../server/sessionQueue.js";
import { parseToolsets, parseToolFamilies, parseCatalogProfile } from "../server/toolsets.js";
import { asyncJobsEnabled } from "../server/asyncJobs.js";

export const ANALYSIS_SETTINGS_TOOLS = ["reaplus_analysis_settings", "reaplus_analysis_settings_validate"] as const;

export interface AnalysisSettingsSnapshot {
  sessionTtlEnabled: boolean | null;
  sessionTtlMs: number | null;
  httpRateLimitPerMin: number | null;
  httpMaxConcurrent: number | null;
  outputSchemaProfile: string | null;
  sessionQueueEnabled: boolean;
  sessionQueueMaxDepth: number | null;
  sessionQueueTimeoutMs: number | null;
  toolsetProfiles: string[] | null;
  toolFamilies: string[] | null;
  catalogProfile: string | null;
  asyncJobsEnabled: boolean;
}

export function reaplus_analysis_settings(env: NodeJS.ProcessEnv = process.env) {
  const errors: Array<{ section: string; error: string }> = [];
  const settings: AnalysisSettingsSnapshot = {
    sessionTtlEnabled: null,
    sessionTtlMs: null,
    httpRateLimitPerMin: null,
    httpMaxConcurrent: null,
    outputSchemaProfile: null,
    sessionQueueEnabled: sessionQueueEnabled(env),
    sessionQueueMaxDepth: null,
    sessionQueueTimeoutMs: null,
    toolsetProfiles: null,
    toolFamilies: null,
    catalogProfile: null,
    asyncJobsEnabled: asyncJobsEnabled(env),
  };
  const bolum = (section: string, fn: () => void) => {
    try {
      fn();
    } catch (e) {
      errors.push({ section, error: e instanceof Error ? e.message : String(e) });
    }
  };
  bolum("sessionTtl", () => {
    const c = parseSessionTtlConfig(env);
    settings.sessionTtlEnabled = c.enabled;
    settings.sessionTtlMs = c.ttlMs;
  });
  bolum("httpLimits", () => {
    const c = parseHttpLimits(env);
    settings.httpRateLimitPerMin = c.rateLimitPerMin;
    settings.httpMaxConcurrent = c.maxConcurrent;
  });
  bolum("outputSchemaProfile", () => {
    settings.outputSchemaProfile = parseOutputSchemaProfile(env);
  });
  bolum("sessionQueue", () => {
    const c = parseSessionQueueConfig(env);
    settings.sessionQueueEnabled = c.enabled;
    settings.sessionQueueMaxDepth = c.maxDepth;
    settings.sessionQueueTimeoutMs = c.timeoutMs;
  });
  bolum("toolsets", () => {
    settings.toolsetProfiles = [...parseToolsets(env.REA_TOOLSETS).names];
  });
  bolum("toolFamilies", () => {
    const f = parseToolFamilies(env.REA_MCP_TOOL_FAMILIES);
    settings.toolFamilies = f ? [...f] : null;
  });
  bolum("catalogProfile", () => {
    settings.catalogProfile = parseCatalogProfile(env);
  });
  return {
    ok: true as const,
    tool: "reaplus_analysis_settings" as const,
    summary: `analysis settings (${errors.length} bolum hatasi)`,
    details: { settings, errors },
  };
}

// Aç/kapa anahtarları yalnız "1" ile açılır; "true" ya da "zzz" sessizce yok sayılırdı.
function anahtar(env: NodeJS.ProcessEnv, ad: string): void {
  if (!["", "0", "1"].includes(env[ad] ?? "")) throw new Error(`${ad} yalnız "1" (açık) ya da "0"/boş (kapalı) olabilir: ${env[ad]}`);
}

const BILINEN_AYARLAR: Readonly<Record<string, (env: NodeJS.ProcessEnv) => void>> = {
  REA_SESSION_TTL_MS: (env) => { parseSessionTtlConfig(env); },
  REA_HTTP_RATE_LIMIT_PER_MIN: (env) => { parseHttpLimits(env); },
  REA_HTTP_MAX_CONCURRENT: (env) => { parseHttpLimits(env); },
  REA_MCP_OUTPUT_SCHEMA_PROFILE: (env) => { parseOutputSchemaProfile(env); },
  REA_SESSION_QUEUE: (env) => { anahtar(env, "REA_SESSION_QUEUE"); },
  REA_SESSION_QUEUE_MAX: (env) => { parseSessionQueueConfig({ ...env, REA_SESSION_QUEUE: "1" }); },
  REA_SESSION_QUEUE_TIMEOUT_MS: (env) => { parseSessionQueueConfig({ ...env, REA_SESSION_QUEUE: "1" }); },
  REA_TOOLSETS: (env) => { parseToolsets(env.REA_TOOLSETS); },
  REA_MCP_TOOL_FAMILIES: (env) => { parseToolFamilies(env.REA_MCP_TOOL_FAMILIES); },
  REA_MCP_TOOL_CATALOG_PROFILE: (env) => { parseCatalogProfile(env); },
  REA_ASYNC_JOBS: (env) => { anahtar(env, "REA_ASYNC_JOBS"); },
};

export function reaplus_analysis_settings_validate(
  changes: Record<string, string>,
  baseEnv: NodeJS.ProcessEnv = process.env,
) {
  const results = Object.entries(changes).map(([key, value]) => {
    const dogrula = BILINEN_AYARLAR[key];
    if (!dogrula) {
      return { key, valid: false, error: `bilinmeyen ayar: ${key} (bilinenler: ${Object.keys(BILINEN_AYARLAR).join(", ")})` };
    }
    try {
      dogrula({ ...baseEnv, [key]: value });
      return { key, valid: true, error: null as string | null };
    } catch (e) {
      return { key, valid: false, error: e instanceof Error ? e.message : String(e) };
    }
  });
  return {
    ok: true as const,
    tool: "reaplus_analysis_settings_validate" as const,
    summary: `${results.filter((r) => r.valid).length}/${results.length} gecerli`,
    details: { valid: results.every((r) => r.valid), results },
  };
}

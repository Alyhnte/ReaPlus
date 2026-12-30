// AppEcosystemIntel.ts — Pure-TS Application Ecosystem Intelligence (Zero External Deps):
//   1. Supabase SDK & PostgREST Filter Recognizer + Filter Replay + BaaS JWT Role Audit (#18766)
//   2. Shipped Desktop Crash-Reporting, Analytics & Auto-Update Service Fingerprinter (#16821)
//   3. .NET .deps.json NuGet DLL<->Package Association + Package-Level development_dependency (#15793, #19155)
//   4. Gradle Module Metadata & Dependency Category Preservation (#15818, #16859)
//   5. Pure-TS PNG Decoder/Encoder & Screenshot Region Diff with Bounding Boxes (#2988, #17033)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { crc32Buffer } from "../binary-intel/BinaryIntel.js";

// ===========================================================================
// 1. Supabase SDK, PostgREST Filter Replay & BaaS Security Intelligence
// ===========================================================================

export interface PostgrestFilter {
  column: string;
  operator: string;
  raw_value: string;
  inferred_type: "number" | "boolean" | "uuid" | "iso_date" | "null" | "array" | "string";
  parsed_value: unknown;
}

export interface SupabaseEndpoint {
  table_or_rpc: string;
  kind: "rest_table" | "rpc" | "auth" | "storage" | "functions";
  url?: string;
  provenance: "sdk_call" | "rest_url";
  select?: string;
  filters: PostgrestFilter[];
}

export interface BaasJwtAudit {
  issuer: string | null;
  role: string | null;
  project_ref: string | null;
  exp: number | null;
  severity: "critical" | "info";
  warning?: string;
}

function inferObservedValueType(raw: string): { type: PostgrestFilter["inferred_type"]; value: unknown } {
  const s = raw.trim();
  if (/^null$/i.test(s)) return { type: "null", value: null };
  if (/^(true|false)$/i.test(s)) return { type: "boolean", value: s.toLowerCase() === "true" };
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return { type: "number", value: Number(s) };
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return { type: "uuid", value: s };
  if (/^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2})?/.test(s)) return { type: "iso_date", value: s };
  if (s.startsWith("(") && s.endsWith(")")) {
    const items = s.slice(1, -1).split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
    return { type: "array", value: items };
  }
  return { type: "string", value: s };
}

const POSTGREST_OPS = new Set([
  "eq", "neq", "gt", "gte", "lt", "lte", "like", "ilike", "match", "imatch",
  "is", "in", "cs", "cd", "sl", "sr", "nxl", "nxr", "adj", "ov", "fts", "plfts", "phfts", "wfts",
]);

export function parsePostgrestQuery(queryString: string): { select?: string; order?: string; limit?: number; filters: PostgrestFilter[] } {
  const q = queryString.startsWith("?") ? queryString.slice(1) : queryString;
  const params = new URLSearchParams(q);
  const filters: PostgrestFilter[] = [];
  let select: string | undefined;
  let order: string | undefined;
  let limit: number | undefined;

  for (const [key, val] of params.entries()) {
    if (key === "select") { select = val; continue; }
    if (key === "order") { order = val; continue; }
    if (key === "limit") { const n = Number(val); if (Number.isFinite(n)) limit = n; continue; }
    if (key === "offset" || key === "apikey") continue;
    let negated = false;
    let rest = val;
    if (rest.startsWith("not.")) { negated = true; rest = rest.slice(4); }
    const dot = rest.indexOf(".");
    if (dot > 0) {
      const op = rest.slice(0, dot).toLowerCase();
      const rawVal = rest.slice(dot + 1);
      if (POSTGREST_OPS.has(op)) {
        const inferred = inferObservedValueType(rawVal);
        filters.push({
          column: key,
          operator: negated ? `not.${op}` : op,
          raw_value: rawVal,
          inferred_type: inferred.type,
          parsed_value: inferred.value,
        });
      }
    }
  }
  return { ...(select ? { select } : {}), ...(order ? { order } : {}), ...(limit !== undefined ? { limit } : {}), filters };
}

/** Replay captured PostgREST filters against an array of observed JSON rows (#18766). */
export function replayPostgrestFilters(
  rows: Array<Record<string, unknown>>,
  filters: PostgrestFilter[],
  select?: string,
): Array<Record<string, unknown>> {
  const matchSingle = (row: Record<string, unknown>, f: PostgrestFilter): boolean => {
    const neg = f.operator.startsWith("not.");
    const op = neg ? f.operator.slice(4) : f.operator;
    const cell = row[f.column];
    let ok = false;
    if (op === "eq") ok = cell === f.parsed_value || String(cell) === f.raw_value;
    else if (op === "neq") ok = cell !== f.parsed_value && String(cell) !== f.raw_value;
    else if (op === "gt") ok = Number(cell) > Number(f.parsed_value);
    else if (op === "gte") ok = Number(cell) >= Number(f.parsed_value);
    else if (op === "lt") ok = Number(cell) < Number(f.parsed_value);
    else if (op === "lte") ok = Number(cell) <= Number(f.parsed_value);
    else if (op === "is") ok = f.parsed_value === null ? (cell === null || cell === undefined) : cell === f.parsed_value;
    else if (op === "in" && Array.isArray(f.parsed_value)) ok = f.parsed_value.map(String).includes(String(cell));
    else if (op === "like" || op === "ilike") {
      const esc = f.raw_value.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/[*%]/g, ".*").replace(/_/g, ".");
      ok = new RegExp(`^${esc}$`, op === "ilike" ? "i" : "").test(String(cell ?? ""));
    } else if (op === "cs" && Array.isArray(cell)) {
      const want = Array.isArray(f.parsed_value) ? f.parsed_value : [f.parsed_value];
      ok = want.every((w) => cell.includes(w));
    } else {
      ok = true;
    }
    return neg ? !ok : ok;
  };

  const matched = rows.filter((r) => filters.every((f) => matchSingle(r, f)));
  if (!select || select.trim() === "*") return matched;
  const cols = select.split(",").map((c) => c.trim().split("(")[0]!.trim()).filter(Boolean);
  if (cols.length === 0) return matched;
  return matched.map((r) => {
    const out: Record<string, unknown> = {};
    for (const c of cols) if (c in r) out[c] = r[c];
    return out;
  });
}

function decodeJwtPayloadOffline(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1]!, "base64url").toString("utf8");
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function analyzeSupabaseAndBaas(text: string, capturedRows?: Array<Record<string, unknown>>) {
  const endpoints: SupabaseEndpoint[] = [];
  const projectUrls = new Set<string>();
  const jwtAudits: BaasJwtAudit[] = [];
  const otherBaas: Array<{ provider: string; endpoint: string }> = [];

  // 1. Supabase project URLs & REST/Auth/Storage/Functions paths
  for (const m of text.matchAll(/https?:\/\/([a-z0-9-]+\.supabase\.(?:co|in|net))(\/[^\s"'`<>)]*)?/gi)) {
    const host = m[1]!;
    const fullPath = m[2] ?? "";
    projectUrls.add(`https://${host}`);
    const [pathname, qs] = fullPath.split("?");
    if (pathname?.startsWith("/rest/v1/rpc/")) {
      const rpc = pathname.slice("/rest/v1/rpc/".length).split("/")[0]!;
      const parsed = qs ? parsePostgrestQuery(qs) : { filters: [] };
      endpoints.push({ table_or_rpc: rpc, kind: "rpc", url: `https://${host}${pathname}`, provenance: "rest_url", select: parsed.select, filters: parsed.filters });
    } else if (pathname?.startsWith("/rest/v1/")) {
      const table = pathname.slice("/rest/v1/".length).split("/")[0]!;
      if (table) {
        const parsed = qs ? parsePostgrestQuery(qs) : { filters: [] };
        endpoints.push({ table_or_rpc: table, kind: "rest_table", url: `https://${host}${pathname}`, provenance: "rest_url", select: parsed.select, filters: parsed.filters });
      }
    } else if (pathname?.startsWith("/auth/v1")) {
      endpoints.push({ table_or_rpc: pathname, kind: "auth", url: `https://${host}${pathname}`, provenance: "rest_url", filters: [] });
    } else if (pathname?.startsWith("/storage/v1")) {
      endpoints.push({ table_or_rpc: pathname, kind: "storage", url: `https://${host}${pathname}`, provenance: "rest_url", filters: [] });
    } else if (pathname?.startsWith("/functions/v1/")) {
      const fn = pathname.slice("/functions/v1/".length).split("/")[0]!;
      endpoints.push({ table_or_rpc: fn || pathname, kind: "functions", url: `https://${host}${pathname}`, provenance: "rest_url", filters: [] });
    }
  }

  // 2. Supabase JS SDK provenance: createClient(...) + .from('table').select(...).eq(...) / .rpc('fn')
  const hasSdkProvenance = /\bcreateClient\s*\(|@supabase\/supabase-js|supabase\.from\s*\(|supabase\.rpc\s*\(/.test(text);
  if (hasSdkProvenance || projectUrls.size > 0) {
    for (const m of text.matchAll(/\.from\s*\(\s*["'`]([A-Za-z0-9_.-]+)["'`]\s*\)([\s\S]{0,360}?)(?:;|\n\n|$)/g)) {
      const table = m[1]!;
      const chain = m[2] ?? "";
      const selMatch = /\.select\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/.exec(chain);
      const filters: PostgrestFilter[] = [];
      for (const fm of chain.matchAll(/\.(eq|neq|gt|gte|lt|lte|like|ilike|is|in)\s*\(\s*["'`]([^"'`]+)["'`]\s*,\s*([^)]+)\)/g)) {
        const op = fm[1]!;
        const col = fm[2]!;
        const rawArg = fm[3]!.trim().replace(/^["'`]|["'`]$/g, "");
        const inferred = inferObservedValueType(rawArg);
        filters.push({ column: col, operator: op, raw_value: rawArg, inferred_type: inferred.type, parsed_value: inferred.value });
      }
      endpoints.push({
        table_or_rpc: table,
        kind: "rest_table",
        provenance: "sdk_call",
        ...(selMatch ? { select: selMatch[1] } : {}),
        filters,
      });
    }
    for (const m of text.matchAll(/\.rpc\s*\(\s*["'`]([A-Za-z0-9_.-]+)["'`]/g)) {
      endpoints.push({ table_or_rpc: m[1]!, kind: "rpc", provenance: "sdk_call", filters: [] });
    }
  }

  // 3. Offline JWT inspection (detects leaked Supabase service_role keys!)
  const seenJwts = new Set<string>();
  for (const jm of text.matchAll(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g)) {
    const tok = jm[0];
    if (seenJwts.has(tok) || jwtAudits.length >= 16) continue;
    seenJwts.add(tok);
    const payload = decodeJwtPayloadOffline(tok);
    if (!payload) continue;
    const iss = typeof payload.iss === "string" ? payload.iss : null;
    const role = typeof payload.role === "string" ? payload.role : null;
    const ref = typeof payload.ref === "string" ? payload.ref : null;
    const exp = typeof payload.exp === "number" ? payload.exp : null;
    if (iss === "supabase" || role === "service_role" || role === "anon" || ref) {
      const isCrit = role === "service_role" || role === "supabase_admin";
      jwtAudits.push({
        issuer: iss,
        role,
        project_ref: ref,
        exp,
        severity: isCrit ? "critical" : "info",
        ...(isCrit ? { warning: `CRITICAL: Embedded Supabase ${role} JWT bypasses Row-Level Security (RLS)!` } : {}),
      });
    }
  }

  // 4. Other BaaS providers (Firebase, Appwrite, PocketBase)
  for (const m of text.matchAll(/https?:\/\/[a-z0-9.-]+\.(?:firebaseio\.com|firebaseapp\.com|cloudfunctions\.net)(?:\/[^\s"'`<>)]*)?/gi)) {
    if (otherBaas.length < 32) otherBaas.push({ provider: "firebase", endpoint: m[0] });
  }
  for (const m of text.matchAll(/https?:\/\/[^\s"'`<>)]*\/v1\/(?:databases|account|storage)\b[^\s"'`<>)]*/gi)) {
    if (/appwrite/i.test(m[0]) && otherBaas.length < 32) otherBaas.push({ provider: "appwrite", endpoint: m[0] });
  }
  for (const m of text.matchAll(/https?:\/\/[^\s"'`<>)]*\/api\/collections\/[A-Za-z0-9_-]+\/records[^\s"'`<>)]*/gi)) {
    if (otherBaas.length < 32) otherBaas.push({ provider: "pocketbase", endpoint: m[0] });
  }

  // Optional PostgREST replay against captured rows
  let replayedRows: Array<Record<string, unknown>> | undefined;
  if (capturedRows && endpoints.length > 0) {
    const withFilters = endpoints.find((e) => e.filters.length > 0) ?? endpoints[0]!;
    replayedRows = replayPostgrestFilters(capturedRows, withFilters.filters, withFilters.select);
  }

  return {
    supabase_detected: projectUrls.size > 0 || hasSdkProvenance || jwtAudits.some((j) => j.issuer === "supabase"),
    sdk_provenance: hasSdkProvenance,
    project_urls: [...projectUrls],
    endpoints: endpoints.slice(0, 100),
    jwt_audits: jwtAudits,
    other_baas: otherBaas,
    ...(replayedRows !== undefined ? { replayed_rows: replayedRows } : {}),
  };
}

// ===========================================================================
// 2. Shipped Desktop Crash-Reporting, Analytics & Auto-Update Services (#16821)
// ===========================================================================

export interface ShippedServiceFinding {
  category: "crash_reporting" | "analytics" | "updater";
  vendor: string;
  evidence: string;
  endpoint?: string;
  security_risk?: string;
}

export function detectShippedDesktopServices(text: string): ShippedServiceFinding[] {
  const out: ShippedServiceFinding[] = [];
  const seen = new Set<string>();
  const add = (f: ShippedServiceFinding) => {
    const key = `${f.category}:${f.vendor}:${f.endpoint ?? f.evidence}`;
    if (!seen.has(key) && out.length < 64) {
      seen.add(key);
      out.push(f);
    }
  };

  // Crash reporting
  for (const m of text.matchAll(/https?:\/\/[a-f0-9]{16,64}@(?:[a-z0-9-]+\.)*ingest(?:\.[a-z0-9-]+)?\.sentry\.io\/\d+/gi)) {
    const redacted = m[0].replace(/:\/\/[^@]+@/, "://<redacted>@");
    add({ category: "crash_reporting", vendor: "Sentry", evidence: "Sentry DSN", endpoint: redacted });
  }
  if (/crashpad_handler|CrashpadClient|google_breakpad|breakpad/i.test(text)) {
    add({ category: "crash_reporting", vendor: /crashpad/i.test(text) ? "Crashpad" : "Breakpad", evidence: "native crash handler symbol/string" });
  }
  if (/notify\.bugsnag\.com|sessions\.bugsnag\.com|@bugsnag\//i.test(text)) {
    add({ category: "crash_reporting", vendor: "Bugsnag", evidence: "Bugsnag SDK/endpoint" });
  }
  if (/api\.rollbar\.com|submit\.backtrace\.io|browser-intake-datadoghq\.com/i.test(text)) {
    const v = /rollbar/i.test(text) ? "Rollbar" : /backtrace/i.test(text) ? "Backtrace" : "Datadog RUM";
    add({ category: "crash_reporting", vendor: v, evidence: `${v} crash/error intake` });
  }

  // Analytics & Telemetry
  const analyticsRules: Array<[string, RegExp]> = [
    ["Mixpanel", /api(?:-eu)?\.mixpanel\.com|mixpanel-browser/i],
    ["Amplitude", /api2?\.amplitude\.com|@amplitude\//i],
    ["PostHog", /(?:app|us|eu)\.posthog\.com|posthog-js/i],
    ["Segment", /api\.segment\.io|analytics\.segment\.com/i],
    ["Google Analytics", /google-analytics\.com\/(?:g\/collect|collect)|googletagmanager\.com/i],
    ["TelemetryDeck", /nom\.telemetrydeck\.com|TelemetryDeck/i],
    ["Application Insights", /dc\.services\.visualstudio\.com|in\.applicationinsights\.azure\.com/i],
  ];
  for (const [vendor, re] of analyticsRules) {
    const m = re.exec(text);
    if (m) add({ category: "analytics", vendor, evidence: m[0] });
  }

  // Auto-update services (with MITM / unsigned update security audit!)
  const sparkleFeed = /<key>SUFeedURL<\/key>\s*<string>([^<]+)<\/string>/i.exec(text);
  const hasSparkleKey = /<key>SUPublic(?:ED|DSA)Key<\/key>/i.test(text);
  if (sparkleFeed || /Sparkle\.framework|SUUpdater|WinSparkle/i.test(text)) {
    const url = sparkleFeed?.[1]?.trim();
    let risk: string | undefined;
    if (url && url.startsWith("http://")) risk = "CRITICAL: Plaintext HTTP Sparkle update feed (MITM RCE vector)";
    else if (sparkleFeed && !hasSparkleKey) risk = "HIGH: Sparkle SUFeedURL without SUPublicEDKey/SUPublicDSAKey signature pin";
    add({ category: "updater", vendor: /WinSparkle/i.test(text) ? "WinSparkle" : "Sparkle", evidence: url ? "SUFeedURL" : "Sparkle framework", ...(url ? { endpoint: url } : {}), ...(risk ? { security_risk: risk } : {}) });
  }
  if (/electron-updater|autoUpdater\.setFeedURL|autoUpdater\.checkForUpdates/i.test(text)) {
    const feedM = /setFeedURL\s*\([^)]*?(https?:\/\/[^\s"'`)]+)/i.exec(text);
    const url = feedM?.[1];
    add({
      category: "updater",
      vendor: "Electron autoUpdater",
      evidence: "autoUpdater API",
      ...(url ? { endpoint: url } : {}),
      ...(url && url.startsWith("http://") ? { security_risk: "CRITICAL: Plaintext HTTP Electron auto-update feed" } : {}),
    });
  }
  if (/Squirrel\.Windows|Velopack|Update\.exe.*--update/i.test(text)) {
    add({ category: "updater", vendor: /Velopack/i.test(text) ? "Velopack" : "Squirrel.Windows", evidence: "Windows updater runtime" });
  }
  if (/tauri-plugin-updater|updater\.endpoints/i.test(text)) {
    add({ category: "updater", vendor: "Tauri Updater", evidence: "Tauri updater plugin" });
  }

  return out;
}

// ===========================================================================
// 3. .NET .deps.json NuGet Association (#15793, #19155) & Gradle Metadata (#15818, #16859)
// ===========================================================================

export interface DotnetDepsPackage {
  identity: {
    name: string;
    version: string;
    type: string;
    sha512: string | null;
    serviceable: boolean;
    development_dependency: boolean;
  };
  runtime_dlls: string[];
  native_libraries: string[];
  dependencies: Record<string, string>;
}

export function parseDotnetDepsJson(jsonText: string): Record<string, unknown> | null {
  try {
    const doc = JSON.parse(jsonText) as Record<string, unknown>;
    if (!doc || typeof doc !== "object" || typeof doc.targets !== "object" || typeof doc.libraries !== "object") {
      return null;
    }
    const runtimeTargetObj = (doc.runtimeTarget && typeof doc.runtimeTarget === "object" ? doc.runtimeTarget : {}) as Record<string, unknown>;
    const runtimeTarget = typeof runtimeTargetObj.name === "string" ? runtimeTargetObj.name : Object.keys(doc.targets as Record<string, unknown>)[0] ?? "";
    const targets = doc.targets as Record<string, Record<string, Record<string, unknown>>>;
    const libraries = doc.libraries as Record<string, Record<string, unknown>>;
    const targetMap = targets[runtimeTarget] ?? Object.values(targets)[0] ?? {};

    const packages: DotnetDepsPackage[] = [];
    const dllToPackage: Record<string, string> = {};

    for (const [pkgKey, libMeta] of Object.entries(libraries)) {
      const slash = pkgKey.indexOf("/");
      const name = slash > 0 ? pkgKey.slice(0, slash) : pkgKey;
      const version = slash > 0 ? pkgKey.slice(slash + 1) : "";
      const targetEntry = targetMap[pkgKey] ?? {};
      const runtimeObj = (targetEntry.runtime && typeof targetEntry.runtime === "object" ? targetEntry.runtime : {}) as Record<string, unknown>;
      const nativeObj = (targetEntry.native && typeof targetEntry.native === "object" ? targetEntry.native : {}) as Record<string, unknown>;
      const depsObj = (targetEntry.dependencies && typeof targetEntry.dependencies === "object" ? targetEntry.dependencies : {}) as Record<string, string>;
      const runtimeDlls = Object.keys(runtimeObj);
      const nativeLibs = Object.keys(nativeObj);
      const hasRuntimeOrNative = runtimeDlls.length > 0 || nativeLibs.length > 0;
      const libType = typeof libMeta.type === "string" ? libMeta.type : "unknown";
      // Package-level development_dependency (#19155): package ships no runtime/native assets or is marked dev-only
      const devDep = libType === "package" && !hasRuntimeOrNative && Object.keys(depsObj).length === 0;

      for (const dll of [...runtimeDlls, ...nativeLibs]) {
        dllToPackage[path.basename(dll)] = `${name}@${version}`;
      }
      packages.push({
        identity: {
          name,
          version,
          type: libType,
          sha512: typeof libMeta.sha512 === "string" ? libMeta.sha512 : null,
          serviceable: Boolean(libMeta.serviceable),
          development_dependency: devDep,
        },
        runtime_dlls: runtimeDlls,
        native_libraries: nativeLibs,
        dependencies: depsObj,
      });
    }

    return {
      format: "dotnet_deps_json",
      runtime_target: runtimeTarget,
      package_count: packages.length,
      dll_association_count: Object.keys(dllToPackage).length,
      dll_to_package: dllToPackage,
      packages: packages.slice(0, 200),
    };
  } catch {
    return null;
  }
}

export function parseGradleMetadata(text: string, sourceLocation?: string): Record<string, unknown> | null {
  const trimmed = text.trimStart();
  // Branch 1: Gradle Module Metadata 1.1 JSON (.module)
  if (trimmed.startsWith("{")) {
    try {
      const doc = JSON.parse(text) as Record<string, unknown>;
      if (typeof doc.formatVersion !== "string" || !doc.component || typeof doc.component !== "object") return null;
      const comp = doc.component as Record<string, unknown>;
      const variants = Array.isArray(doc.variants) ? (doc.variants as Array<Record<string, unknown>>) : [];
      const dependencies: Array<{
        group: string;
        module: string;
        version: string | null;
        requested_category: string | null;
        variant: string;
        component_metadata_location: string | null;
      }> = [];
      for (const v of variants) {
        const vName = typeof v.name === "string" ? v.name : "default";
        const vAttrs = (v.attributes && typeof v.attributes === "object" ? v.attributes : {}) as Record<string, unknown>;
        const vCat = typeof vAttrs["org.gradle.category"] === "string" ? vAttrs["org.gradle.category"] : null;
        const deps = Array.isArray(v.dependencies) ? (v.dependencies as Array<Record<string, unknown>>) : [];
        for (const d of deps) {
          const dAttrs = (d.attributes && typeof d.attributes === "object" ? d.attributes : {}) as Record<string, unknown>;
          const verObj = (d.version && typeof d.version === "object" ? d.version : {}) as Record<string, unknown>;
          const ver = typeof verObj.requires === "string" ? verObj.requires : typeof verObj.strictly === "string" ? verObj.strictly : null;
          dependencies.push({
            group: String(d.group ?? ""),
            module: String(d.module ?? ""),
            version: ver,
            requested_category: typeof dAttrs["org.gradle.category"] === "string" ? dAttrs["org.gradle.category"] : vCat,
            variant: vName,
            component_metadata_location: sourceLocation ?? (typeof comp.url === "string" ? comp.url : null),
          });
        }
      }
      return {
        format: "gradle_module_metadata",
        format_version: doc.formatVersion,
        component: {
          group: comp.group ?? null,
          module: comp.module ?? null,
          version: comp.version ?? null,
          url: comp.url ?? sourceLocation ?? null,
        },
        component_metadata_location: sourceLocation ?? (typeof comp.url === "string" ? comp.url : null),
        variant_count: variants.length,
        dependencies: dependencies.slice(0, 200),
      };
    } catch {
      return null;
    }
  }

  // Branch 2: build.gradle / build.gradle.kts dependency declarations with platform/enforcedPlatform category
  const deps: Array<{ configuration: string; notation: string; requested_category: string; component_metadata_location: string | null }> = [];
  for (const m of text.matchAll(/\b(implementation|api|compileOnly|runtimeOnly|testImplementation|ksp|kapt|annotationProcessor)\s*\(?\s*(?:(enforcedPlatform|platform|testFixtures)\s*\(\s*)?["']([^"']+:[^"']+(?::[^"']+)?)["']/g)) {
    const cfg = m[1]!;
    const wrapper = m[2];
    const notation = m[3]!;
    const cat = wrapper === "enforcedPlatform" ? "enforced-platform" : wrapper === "platform" ? "platform" : wrapper === "testFixtures" ? "test-fixtures" : "library";
    deps.push({ configuration: cfg, notation, requested_category: cat, component_metadata_location: sourceLocation ?? null });
  }
  if (deps.length === 0) return null;
  return {
    format: "gradle_build_script",
    component_metadata_location: sourceLocation ?? null,
    dependency_count: deps.length,
    dependencies: deps.slice(0, 200),
  };
}

// ===========================================================================
// 4. Pure-TS PNG Decoder/Encoder & Screenshot Region Diff (#2988, #17033)
// ===========================================================================

export interface DecodedPng {
  width: number;
  height: number;
  rgba: Uint8Array;
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

export function decodePng(buf: Buffer): DecodedPng | null {
  if (buf.length < 33 || !buf.subarray(0, 8).equals(PNG_SIG)) return null;
  let width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
  let palette: Buffer | null = null;
  const idatChunks: Buffer[] = [];
  let pos = 8;

  while (pos + 12 <= buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString("ascii");
    if (pos + 12 + len > buf.length) break;
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === "IHDR" && len >= 13) {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8]!;
      colorType = data[9]!;
      interlace = data[12]!;
    } else if (type === "PLTE") {
      palette = data;
    } else if (type === "IDAT") {
      idatChunks.push(data);
    } else if (type === "IEND") {
      break;
    }
    pos += 12 + len;
  }

  if (width <= 0 || height <= 0 || width > 8192 || height > 8192 || bitDepth !== 8 || interlace !== 0 || idatChunks.length === 0) {
    return null;
  }
  const bppMap: Record<number, number> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
  const bpp = bppMap[colorType];
  if (!bpp) return null;

  const stride = width * bpp;
  const expectedRaw = height * (stride + 1);
  let raw: Buffer;
  try {
    raw = zlib.inflateSync(Buffer.concat(idatChunks), { maxOutputLength: Math.max(expectedRaw + 64, 64 * 1024 * 1024) });
  } catch {
    return null;
  }
  if (raw.length < expectedRaw) return null;

  const recon = new Uint8Array(height * stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)]!;
    const srcRow = y * (stride + 1) + 1;
    const dstRow = y * stride;
    const prevRow = (y - 1) * stride;
    for (let x = 0; x < stride; x++) {
      const f = raw[srcRow + x]!;
      const a = x >= bpp ? recon[dstRow + x - bpp]! : 0;
      const b = y > 0 ? recon[prevRow + x]! : 0;
      const c = x >= bpp && y > 0 ? recon[prevRow + x - bpp]! : 0;
      let val = f;
      if (filter === 1) val = (f + a) & 0xff;
      else if (filter === 2) val = (f + b) & 0xff;
      else if (filter === 3) val = (f + ((a + b) >>> 1)) & 0xff;
      else if (filter === 4) val = (f + paethPredictor(a, b, c)) & 0xff;
      recon[dstRow + x] = val;
    }
  }

  const rgba = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const di = (y * width + x) * 4;
      const si = y * stride + x * bpp;
      if (colorType === 6) {
        rgba[di] = recon[si]!; rgba[di + 1] = recon[si + 1]!; rgba[di + 2] = recon[si + 2]!; rgba[di + 3] = recon[si + 3]!;
      } else if (colorType === 2) {
        rgba[di] = recon[si]!; rgba[di + 1] = recon[si + 1]!; rgba[di + 2] = recon[si + 2]!; rgba[di + 3] = 255;
      } else if (colorType === 0) {
        const g = recon[si]!;
        rgba[di] = g; rgba[di + 1] = g; rgba[di + 2] = g; rgba[di + 3] = 255;
      } else if (colorType === 4) {
        const g = recon[si]!;
        rgba[di] = g; rgba[di + 1] = g; rgba[di + 2] = g; rgba[di + 3] = recon[si + 1]!;
      } else if (colorType === 3 && palette) {
        const idx = recon[si]! * 3;
        rgba[di] = palette[idx] ?? 0; rgba[di + 1] = palette[idx + 1] ?? 0; rgba[di + 2] = palette[idx + 2] ?? 0; rgba[di + 3] = 255;
      }
    }
  }
  return { width, height, rgba };
}

export function encodePngRgba(width: number, height: number, rgba: Uint8Array): Buffer {
  const makeChunk = (type: string, data: Buffer): Buffer => {
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, "ascii");
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32Buffer(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc(height * (width * 4 + 1));
  for (let y = 0; y < height; y++) {
    raw[y * (width * 4 + 1)] = 0; // filter None
    Buffer.from(rgba.buffer, rgba.byteOffset + y * width * 4, width * 4).copy(raw, y * (width * 4 + 1) + 1);
  }
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([PNG_SIG, makeChunk("IHDR", ihdr), makeChunk("IDAT", idat), makeChunk("IEND", Buffer.alloc(0))]);
}

export interface ScreenshotRegion {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface ScreenshotDiffOptions {
  regions?: ScreenshotRegion[];
  threshold?: number; // per-channel delta (default 4)
  diff_image_path?: string;
}

export function comparePngScreenshots(pathA: string, pathB: string, opts: ScreenshotDiffOptions = {}) {
  if (!pathA || !fs.existsSync(pathA)) return { ok: false as const, code: "capability_unsupported", reason: `Screenshot A not found: ${pathA}` };
  if (!pathB || !fs.existsSync(pathB)) return { ok: false as const, code: "capability_unsupported", reason: `Screenshot B not found: ${pathB}` };
  const imgA = decodePng(fs.readFileSync(pathA));
  const imgB = decodePng(fs.readFileSync(pathB));
  if (!imgA || !imgB) return { ok: false as const, code: "capability_unsupported", reason: "Both inputs must be valid non-interlaced 8-bit PNG images" };

  const compW = Math.min(imgA.width, imgB.width);
  const compH = Math.min(imgA.height, imgB.height);
  const threshold = Math.max(0, Math.min(255, Math.trunc(opts.threshold ?? 4)));
  const regions: ScreenshotRegion[] = opts.regions && opts.regions.length > 0
    ? opts.regions.map((r) => ({
        x: Math.max(0, Math.min(compW, Math.trunc(r.x))),
        y: Math.max(0, Math.min(compH, Math.trunc(r.y))),
        width: Math.max(0, Math.min(compW - Math.max(0, Math.trunc(r.x)), Math.trunc(r.width))),
        height: Math.max(0, Math.min(compH - Math.max(0, Math.trunc(r.y)), Math.trunc(r.height))),
      })).filter((r) => r.width > 0 && r.height > 0)
    : [{ x: 0, y: 0, width: compW, height: compH }];

  const diffRgba = opts.diff_image_path ? new Uint8Array(compW * compH * 4) : null;
  if (diffRgba) {
    for (let y = 0; y < compH; y++) {
      for (let x = 0; x < compW; x++) {
        const si = (y * imgB.width + x) * 4;
        const di = (y * compW + x) * 4;
        // Dim unchanged baseline so red diff highlights stand out clearly
        diffRgba[di] = imgB.rgba[si]! >>> 2;
        diffRgba[di + 1] = imgB.rgba[si + 1]! >>> 2;
        diffRgba[di + 2] = imgB.rgba[si + 2]! >>> 2;
        diffRgba[di + 3] = 255;
      }
    }
  }

  let totalPixels = 0;
  let changedPixels = 0;
  const changedRegions: Array<{ x: number; y: number; width: number; height: number; changed_pixels: number }> = [];

  for (const reg of regions) {
    let minX = reg.x + reg.width, minY = reg.y + reg.height, maxX = -1, maxY = -1;
    let regChanged = 0;
    for (let y = reg.y; y < reg.y + reg.height; y++) {
      for (let x = reg.x; x < reg.x + reg.width; x++) {
        totalPixels++;
        const ia = (y * imgA.width + x) * 4;
        const ib = (y * imgB.width + x) * 4;
        const dr = Math.abs(imgA.rgba[ia]! - imgB.rgba[ib]!);
        const dg = Math.abs(imgA.rgba[ia + 1]! - imgB.rgba[ib + 1]!);
        const db = Math.abs(imgA.rgba[ia + 2]! - imgB.rgba[ib + 2]!);
        const da = Math.abs(imgA.rgba[ia + 3]! - imgB.rgba[ib + 3]!);
        if (dr > threshold || dg > threshold || db > threshold || da > threshold) {
          changedPixels++;
          regChanged++;
          if (x < minX) minX = x;
          if (y < minY) minY = y;
          if (x > maxX) maxX = x;
          if (y > maxY) maxY = y;
          if (diffRgba) {
            const di = (y * compW + x) * 4;
            diffRgba[di] = 255;
            diffRgba[di + 1] = 32;
            diffRgba[di + 2] = 32;
            diffRgba[di + 3] = 255;
          }
        }
      }
    }
    if (regChanged > 0 && maxX >= minX && maxY >= minY) {
      changedRegions.push({ x: minX, y: minY, width: maxX - minX + 1, height: maxY - minY + 1, changed_pixels: regChanged });
    }
  }

  let writtenDiffPath: string | null = null;
  let diffSha256: string | null = null;
  if (opts.diff_image_path && diffRgba) {
    fs.mkdirSync(path.dirname(opts.diff_image_path), { recursive: true });
    const pngBuf = encodePngRgba(compW, compH, diffRgba);
    fs.writeFileSync(opts.diff_image_path, pngBuf);
    writtenDiffPath = opts.diff_image_path;
    diffSha256 = crypto.createHash("sha256").update(pngBuf).digest("hex");
  }

  const ratio = totalPixels > 0 ? Math.round((changedPixels / totalPixels) * 1000000) / 1000000 : 0;
  return {
    ok: true as const,
    tool: "reaplus_browser_compare",
    summary: `PNG diff (${compW}x${compH}): ${changedPixels}/${totalPixels} px changed (${(ratio * 100).toFixed(2)}%), ${changedRegions.length} changed region(s)${writtenDiffPath ? `, diff=${writtenDiffPath}` : ""}`,
    details: {
      dimensions_a: { width: imgA.width, height: imgA.height },
      dimensions_b: { width: imgB.width, height: imgB.height },
      dimensions_match: imgA.width === imgB.width && imgA.height === imgB.height,
      total_pixels: totalPixels,
      changed_pixels: changedPixels,
      change_ratio: ratio,
      threshold,
      changed_regions: changedRegions,
      ...(writtenDiffPath ? { diff_image_path: writtenDiffPath, diff_image_sha256: diffSha256 } : {}),
    },
  };
}

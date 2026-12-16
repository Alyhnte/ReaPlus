// rea-plus facade: kompakt girdi profili (compact schema)
// MCP girdi şemaları 13KB altında tutulur; profil bayrağı tek kaynaktan okunur.
export const REA_MCP_INPUT_SCHEMA_PROFILE = "compact" as const;

// Bütçe: tek tool girdisi (JSON) bu bayt sayısını aşamaz.
export const COMPACT_INPUT_BUDGET_BYTES = 13 * 1024;

// Profil çıktısı: kısaltılan alanlar adlarıyla raporlanır.
export interface CompactProfile {
  profile: typeof REA_MCP_INPUT_SCHEMA_PROFILE;
  bytes: number;
  budget: number;
  kırpılan: string[];
  girdi: Record<string, unknown>;
}

// Bayt ölçümü: Buffer ile UTF-8 uzunluğu alınır, tahminle değil ölçümle gidilir.
export function measureInputBytes(girdi: Record<string, unknown>): number {
  return Buffer.byteLength(JSON.stringify(girdi), "utf8");
}

// Bütçe kapısı: aşım varsa hata verir, çağıran toCompactProfile() ile kırpar.
export function assertCompactInput(girdi: Record<string, unknown>, budget = COMPACT_INPUT_BUDGET_BYTES): void {
  const bytes = measureInputBytes(girdi);
  // Sınır sert: sessiz kırpma yok, karar çağırana aittir.
  if (bytes > budget) throw new Error(`compact profil aşıldı: ${bytes} > ${budget} bayt`);
}

// Kompaktlaştırma: uzun string alanlar kuyruktan kırpılır, kırpılan adları listelenir.
export function toCompactProfile(girdi: Record<string, unknown>, budget = COMPACT_INPUT_BUDGET_BYTES): CompactProfile {
  // Anahtar sırası korunur; yalnız string değerler kısaltılır.
  const out: Record<string, unknown> = { ...girdi };
  const kırpılan: string[] = [];
  let bytes = measureInputBytes(out);
  for (const key of Object.keys(out)) {
    if (bytes <= budget) break;
    const v = out[key];
    if (typeof v === "string" && v.length > 256) {
      // Baştan 256 karakter tutulur, sonuna kırpma işareti eklenir.
      out[key] = v.slice(0, 256) + "…[kırpıldı]";
      kırpılan.push(key);
      bytes = measureInputBytes(out);
    }
  }
  return { profile: REA_MCP_INPUT_SCHEMA_PROFILE, bytes, budget, kırpılan, girdi: out };
}

// Profil özeti: log satırına tek cümlelik bütçe durumu düşer.
export function describeCompactProfile(p: CompactProfile): string {
  if (p.kırpılan.length === 0) return `compact: ${p.bytes}/${p.budget} bayt, kırpma yok`;
  return `compact: ${p.bytes}/${p.budget} bayt, kırpılan: ${p.kırpılan.join(", ")}`;
}

// Ortam bayrağı: REA_MCP_INPUT_SCHEMA_PROFILE yalnız "compact" değerini kabul eder.
export function resolveInputSchemaProfile(env?: string): typeof REA_MCP_INPUT_SCHEMA_PROFILE {
  const v = env ?? (typeof process !== "undefined" ? process.env.REA_MCP_INPUT_SCHEMA_PROFILE : undefined);
  // Yanlış değer erken patlar; sessiz varsayılan şema kaymasına izin yok.
  if (v !== undefined && v !== "compact") throw new Error(`desteklenmeyen profil: ${v}`);
  return REA_MCP_INPUT_SCHEMA_PROFILE;
}

// --- MCP-04: pre-dispatch girdi bütçesi -------------------------------------
// Kompakt şema profili var diye büyük girdi handler'a ulaşamaz: agents
// resource_constraint alır ve hangi kontrolü gevşeteceğini bilir.
export const MAX_INPUT_ELEMENTS = 1024;

export interface InputBudgetViolation {
  field: string;
  elements: number;
  limit: number;
}

export interface InputBudgetEnvelope {
  ok: false;
  code: "resource_constraint";
  resource: "transport";
  tool: string;
  reason: "too_many_elements" | "too_many_bytes";
  message: string;
  reported_limits: { max_input_elements: number; max_input_bytes?: number };
  violations: InputBudgetViolation[];
}

const MAX_PARSE_DEPTH = 32;
const MAX_INLINE_JSON_PARSE_CHARS = 2 * 1024 * 1024;

function countElements(value: unknown, field: string, violations: InputBudgetViolation[], depth = 0): number {
  if (depth > MAX_PARSE_DEPTH) {
    violations.push({ field: field || "$", elements: MAX_INPUT_ELEMENTS + 1, limit: MAX_INPUT_ELEMENTS });
    return MAX_INPUT_ELEMENTS + 1;
  }
  if (Array.isArray(value)) {
    if (value.length > 0) violations.push({ field, elements: value.length, limit: MAX_INPUT_ELEMENTS });
    let total = value.length;
    for (const item of value) {
      total += countElements(item, field, violations, depth + 1);
      if (total > MAX_INPUT_ELEMENTS) return total;
    }
    return total;
  }
  if (value && typeof value === "object") {
    let total = 0;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      total += countElements(v, field === "" ? k : `${field}.${k}`, violations, depth + 1);
      if (total > MAX_INPUT_ELEMENTS) return total;
    }
    return total;
  }
  if (typeof value === "string") {
    const trimmed = value.trimStart();
    if (!trimmed.startsWith("[") && !trimmed.startsWith("{")) return 0;
    if (value.length > MAX_INLINE_JSON_PARSE_CHARS) {
      violations.push({ field: field || "$", elements: MAX_INPUT_ELEMENTS + 1, limit: MAX_INPUT_ELEMENTS });
      return MAX_INPUT_ELEMENTS + 1;
    }
    try {
      return countElements(JSON.parse(value), field, violations, depth + 1);
    } catch {
      return 0; // düz metin dizi değildir; yanlış pozitif yok
    }
  }
  return 0;
}

function budgetEnvelope(
  tool: string,
  reason: InputBudgetEnvelope["reason"],
  violations: InputBudgetViolation[],
  compact: boolean,
): InputBudgetEnvelope {
  return {
    ok: false,
    code: "resource_constraint",
    resource: "transport",
    tool,
    reason,
    message: `${tool}: girdi bütçesi aşıldı (${reason})`,
    reported_limits: {
      max_input_elements: MAX_INPUT_ELEMENTS,
      ...(compact ? { max_input_bytes: COMPACT_INPUT_BUDGET_BYTES } : {}),
    },
    violations,
  };
}

/** null = serbest; aksi halde handler çağrılmadan döndürülecek isError gövdesi. */
export function enforceInputBudget(
  tool: string,
  args: unknown,
  profile?: "full" | "compact",
): InputBudgetEnvelope | null {
  const envProfil = typeof process !== "undefined" ? process.env.REA_MCP_INPUT_SCHEMA_PROFILE : undefined;
  const secili = profile ?? (envProfil === "compact" ? "compact" : "full");
  if (secili !== "full" && secili !== "compact") {
    throw new Error(`desteklenmeyen girdi profili: ${secili}`);
  }
  if (secili === "compact" && args && typeof args === "object" && measureInputBytes(args as Record<string, unknown>) > COMPACT_INPUT_BUDGET_BYTES) {
    return budgetEnvelope(tool, "too_many_bytes", [], true);
  }
  const violations: InputBudgetViolation[] = [];
  const elements = countElements(args, "", violations);
  if (elements > MAX_INPUT_ELEMENTS) {
    const asanlar = violations.filter((v) => v.elements > MAX_INPUT_ELEMENTS);
    return budgetEnvelope(tool, "too_many_elements", asanlar.length > 0 ? asanlar : violations.filter((v) => v.elements > 0), secili === "compact");
  }
  return null;
}

/** MCP isError zarfı: structuredContent ve text JSON aynı gövdeyi taşır. */
export function resourceConstraintResult(env: InputBudgetEnvelope): {
  content: Array<{ type: "text"; text: string }>;
  isError: true;
  structuredContent: InputBudgetEnvelope;
} {
  return {
    content: [{ type: "text", text: JSON.stringify(env) }],
    isError: true,
    structuredContent: env,
  };
}

// rea-domains/javascript: JS bundle + source-map iskeleti
// Offline çalışır, harici source-map lib yoksa capability döner.
// WP-32-C: mevcut bağımlılık ayrıştırıcısı (JsDepth) paket modül envanteri için kullanılır.
import { createHash } from "node:crypto";
import { jsSpecler } from "./JsDepth.js";
import { bundleEnvanteri, konumCoz } from "./JsStatic.js";
export type ReaJsResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

function needNode(): ReaJsResult | null {
  // Env kontrolü: Node dışı runtime'da çalışmaz.
  if (typeof process === "undefined" || !process.version) {
    return { ok: false, code: "capability_unsupported", reason: "node runtime yok" };
  }
  return null;
}

// Source-map özeti: gerçek VLQ decode yok (iskelet); mappings varlığı ve
// uzunluğu sinyal, yokluğu "unknown" olarak açıkça raporlanır.
type HaritaOzet = {
  kind: "basic" | "indexed" | "unknown";
  version: number | null;
  sources: string[];
  mappingsDurum: "present" | "unknown";
  mappingsChars: number;
  sections?: HaritaOzet[];
  offset?: { line: number; column: number };
  path?: string; // harici bölüm haritası yolu (url)
  not?: string;
};

function haritaOzet(map: unknown, derinlik = 0): HaritaOzet | { hata: string } {
  if (!map || typeof map !== "object" || Array.isArray(map)) return { hata: "source-map nesnesi değil" };
  const o = map as Record<string, unknown>;
  const version = typeof o.version === "number" ? o.version : null;
  // JS-SM2: bilinmeyen sürüm dürüstçe null; desteklenen değilse açık kapı.
  if (version !== null && version !== 3) return { hata: `desteklenmeyen source-map sürümü: ${version}` };
  if (derinlik > 8) return { hata: "source-map bölüm iç içe sınırı aşıldı" };

  if (Array.isArray(o.sections)) {
    if (!o.sections.length) return { hata: "indexli source-map bölümü yok" };
    const bolumler: HaritaOzet[] = [];
    for (const ham of o.sections) {
      if (!ham || typeof ham !== "object" || Array.isArray(ham)) return { hata: "geçersiz index bölümü" };
      const s = ham as Record<string, unknown>;
      const off = s.offset && typeof s.offset === "object" && !Array.isArray(s.offset)
        ? s.offset as Record<string, unknown> : {};
      const offset = {
        line: typeof off.line === "number" ? off.line : 0,
        column: typeof off.column === "number" ? off.column : 0,
      };
      const path = typeof s.url === "string" ? s.url : undefined;
      if (s.map !== undefined) {
        const alt = haritaOzet(s.map, derinlik + 1);
        if ("hata" in alt) return { hata: `bölüm haritası: ${alt.hata}` };
        bolumler.push({ ...alt, offset, ...(path ? { path } : {}) });
      } else {
        // Harici bölüm okunmadı: yolu koru, haritayı uydurma.
        bolumler.push({
          kind: "unknown", version: null, sources: [], mappingsDurum: "unknown", mappingsChars: 0,
          offset, ...(path ? { path } : {}), not: "bölüm haritası yüklenmedi",
        });
      }
    }
    const tumKaynaklar = new Set<string>();
    for (const b of bolumler) for (const k of b.sources) tumKaynaklar.add(k);
    const mappingsChars = bolumler.reduce((t, b) => t + b.mappingsChars, 0);
    return {
      kind: "indexed", version, sources: [...tumKaynaklar],
      mappingsDurum: bolumler.every((b) => b.mappingsDurum === "present") ? "present" : "unknown",
      mappingsChars, sections: bolumler,
    };
  }

  const sources = Array.isArray(o.sources) ? o.sources.filter((s): s is string => typeof s === "string") : [];
  const mappings = typeof o.mappings === "string" ? o.mappings : null;
  return {
    kind: "basic", version, sources,
    mappingsDurum: mappings === null ? "unknown" : "present",
    mappingsChars: mappings?.length ?? 0,
  };
}

// Source-map çözümleme: indexed/basic ayrımı + kaynak/listelenen bölüm facts.
export function reaplus_js_sourcemap(mapText: string, konum: { line?: number; column?: number } = {}): ReaJsResult {
  const env = needNode();
  if (env) return env;
  try {
    const ozet = haritaOzet(JSON.parse(mapText));
    if ("hata" in ozet) return { ok: false, code: "capability_unsupported", reason: ozet.hata };
    const mappings = ozet.mappingsDurum === "present" ? `${ozet.mappingsChars} mappings char` : "mappings bilinmiyor";
    const bolum = ozet.kind === "indexed" ? `, ${ozet.sections?.length ?? 0} bölüm` : "";
    const lookup = konum.line === undefined ? undefined : konumCoz(JSON.parse(mapText), konum.line, konum.column ?? 0);
    const nokta = lookup?.original ? ` | ${lookup.generated.line}:${lookup.generated.column} -> ${lookup.original.source}:${lookup.original.line}:${lookup.original.column}` : lookup ? " | konum eşlenmemiş" : "";
    return {
      ok: true, tool: "reaplus_js_sourcemap",
      summary: `${ozet.sources.length} kaynak, ${mappings}${bolum}${nokta}`,
      details: lookup ? { ...ozet, lookup } : ozet,
    };
  } catch {
    return { ok: false, code: "capability_unsupported", reason: "source-map parse edilemedi" };
  }
}

// Kaynak yolu normalizasyonu: ters bölü -> eğik çizgi + baştaki "./" kırpılır
// (JsDepth/JadxBridge'deki mevcut yol normalizasyonuyla aynı idiom).
function kaynakYolu(yol: string): string {
  return yol.replace(/\\/g, "/").replace(/^\.\//, "");
}

// İlişki şekli: normalize edilmiş kaynak kümeleri, alfabetik (deterministik) üçlü.
type Iliskiler = { paylasilanKaynaklar: string[]; yalnizA: string[]; yalnizB: string[] };

// İki source-map metninden ilişki çıkarır (basic + indexed map); bozuk map'te null döner.
function kaynakİlişkileri(mapA: string, mapB: string): Iliskiler | null {
  try {
    const oa = haritaOzet(JSON.parse(mapA));
    const ob = haritaOzet(JSON.parse(mapB));
    if ("hata" in oa || "hata" in ob) return null;
    const sa = new Set(oa.sources.map(kaynakYolu));
    const sb = new Set(ob.sources.map(kaynakYolu));
    return {
      paylasilanKaynaklar: [...sa].filter((s) => sb.has(s)).sort(),
      yalnizA: [...sa].filter((s) => !sb.has(s)).sort(),
      yalnizB: [...sb].filter((s) => !sa.has(s)).sort(),
    };
  } catch { return null; }
}

// Bundle diff: iki bundle metni satır bazında karşılaştırır.
// mapA+mapB verilirse details'a additive iliskiler eklenir; satır farkı alanları değişmez.
export function compare_source_to_bundle(a: string, b: string, mapA?: string, mapB?: string): ReaJsResult {
  const env = needNode();
  if (env) return env;
  // İlişki kurtarma iki map'i birlikte ister; tek map sessizce yok sayılmaz.
  if ((mapA === undefined) !== (mapB === undefined)) {
    return { ok: false, code: "capability_unsupported", reason: "iki source-map gerekli" };
  }
  const la = a.split("\n");
  const lb = b.split("\n");
  // Ucuz LCS yerine satır kümesi farkı (iskelet, hızlı).
  const setB = new Set(lb);
  const onlyA = la.filter((l) => !setB.has(l)).length;
  const setA = new Set(la);
  const onlyB = lb.filter((l) => !setA.has(l)).length;
  const iliskiler = mapA !== undefined && mapB !== undefined ? kaynakİlişkileri(mapA, mapB) : null;
  if (mapA !== undefined && mapB !== undefined && !iliskiler) {
    return { ok: false, code: "capability_unsupported", reason: "source-map parse edilemedi" };
  }
  return {
    ok: true,
    tool: "reaplus_js_bundle_diff",
    summary: `onlyA=${onlyA} onlyB=${onlyB}`,
    details: iliskiler ? { onlyA, onlyB, iliskiler } : { onlyA, onlyB },
  };
}

// Tek giriş: bundle + opsiyonel map ile özet çıkarır.
export function reaplus_js_bundle(bundle: string, mapText?: string): ReaJsResult {
  if (!bundle) return { ok: false, code: "capability_unsupported", reason: "boş bundle" };
  if (mapText) return reaplus_js_sourcemap(mapText);
  const envanter = bundleEnvanteri(bundle, jsSpecler(bundle));
  return {
    ok: true, tool: "reaplus_js_bundle",
    summary: `${envanter.format}: ${envanter.module_count} modül, ${envanter.imports.length} import, ${envanter.exports.length} export (${bundle.length} char)`,
    details: envanter,
  };
}

// ---------------------------------------------------------------- WP-32-C ----
export type JsObserveOptions = { detail?: "summary" | "complete"; offset?: number; limit?: number };
export type JsBundleCompareOptions = { offset?: number; limit?: number };
type Gozlem = { kind: "registerTool" | "fetch" | "xhr" | "axios" | "websocket" | "eventsource" | "beacon"; value: string; offset: number };
// axios("u"), axios.get("u"), axios({url:"u"}), axios.create({baseURL:"u"}), new WebSocket("u") …
const AG_KALIPLARI: [Gozlem["kind"], RegExp, RegExp | null][] = [
  ["axios", /\baxios\s*(?:\.\s*(?:get|post|put|delete|patch|head|options|request)\s*)?\(\s*(["'`])([^"'`]+)\1/g, /\baxios\s*(?:\.\s*(?:get|post|put|delete|patch|head|options|request)\s*)?\(\s*([A-Za-z_$][\w$.]*)/g],
  ["axios", /\baxios\s*(?:\.\s*(?:create|request)\s*)?\(\s*\{[^{}]{0,400}?\b(?:url|baseURL)\s*:\s*(["'`])([^"'`]+)\1/g, null],
  ["websocket", /\bnew\s+(?:window\s*\.\s*)?WebSocket\s*\(\s*(["'`])([^"'`]+)\1/g, /\bnew\s+(?:window\s*\.\s*)?WebSocket\s*\(\s*([A-Za-z_$][\w$.]*)/g],
  ["eventsource", /\bnew\s+EventSource\s*\(\s*(["'`])([^"'`]+)\1/g, /\bnew\s+EventSource\s*\(\s*([A-Za-z_$][\w$.]*)/g],
  ["beacon", /\bsendBeacon\s*\(\s*(["'`])([^"'`]+)\1/g, null],
];
const GOZLEM_MAKS = 500, OBS_DEFAULT = 25, DIFF_DEFAULT = 200, DIFF_MAKS = 1000;

function jsYorumMask(kod: string): string {
  let out = kod.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  out = out.replace(/(^|[^:"'`])\/\/.*$/gm, (m, once: string) => once + " ".repeat(m.length - once.length));
  return out;
}
function jsSayfa<T>(rows: T[], offset: number, limit: number) {
  return {
    items: rows.slice(offset, offset + limit), offset, limit,
    total: rows.length, next_offset: offset + limit < rows.length ? offset + limit : null,
  };
}
function jsSinir(sec: { offset?: number; limit?: number }, varsayilan: number): { offset: number; limit: number } | null {
  const offset = sec.offset ?? 0, limit = sec.limit ?? varsayilan;
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(limit) || limit < 1 || limit > DIFF_MAKS) return null;
  return { offset, limit };
}
const KAYIT_RE = /\b(?:document\s*\.\s*modelContext\s*\.\s*registerTool|registerTool)\s*\(\s*(["'`])([^"'`]+)\1/g;
const FETCH_RE = /\bfetch\s*\(\s*(["'`])([^"'`]+)\1/g;
const FETCH_DINAMIK_RE = /\bfetch\s*\(\s*([A-Za-z_$][\w$]*)/g;
const XHR_RE = /\.\s*open\s*\(\s*(["'`])(?:GET|POST|PUT|DELETE|PATCH)\1\s*,\s*(["'`])([^"'`]+)\2/g;

// URL kimlik bilgisi sansürleme (upstream #19327): scheme-relative //user:pass@host dahil.
export function redakteUrl(ham: string): string {
  const s = ham.trim();
  if (s.startsWith("//")) {
    try {
      const u = new URL("https:" + s);
      if (u.username || u.password) {
        u.username = "";
        u.password = "";
        return u.toString().slice("https:".length);
      }
      return ham;
    } catch {
      return ham.replace(/^(\/\/)[^/@\s]+@/, "$1");
    }
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) {
    try {
      const u = new URL(s);
      if (u.username || u.password) {
        u.username = "";
        u.password = "";
        return u.toString();
      }
    } catch { /* ham koru */ }
  }
  return ham;
}

// Per-source in-memory analysis cache (bounded LRU 32 entries, #19315/#19822)
const JS_OBS_CACHE = new Map<string, {
  gozlemler: Gozlem[];
  unknown: { kind: string; ifade: string; offset: number; reason: string }[];
  shadowed: Array<{ symbol: string; offset: number }>;
}>();

// Detect locally shadowed fetch/XMLHttpRequest identifiers so shadowed calls are excluded from endpoint candidates (#19539/#19871)
function detectShadowedNetworkNames(kod: string): Set<string> {
  const shadowed = new Set<string>();
  if (/\b(?:function\s+fetch\b|(?:const|let|var)\s+fetch\s*=|\(\s*(?:[^)]*,\s*)?fetch\s*(?:=|,|\)))/.test(kod)) {
    shadowed.add("fetch");
  }
  if (/\b(?:function\s+XMLHttpRequest\b|class\s+XMLHttpRequest\b|(?:const|let|var)\s+XMLHttpRequest\s*=)/.test(kod)) {
    shadowed.add("XMLHttpRequest");
  }
  return shadowed;
}

// Supplied bundle text üzerinde SALT statik gözlem: kod çalıştırılmaz, ağa çıkılmaz.
export function reaplus_js_runtime_observe(kaynak: string, secenek: JsObserveOptions = {}): ReaJsResult {
  const env = needNode(); if (env) return env;
  if (typeof kaynak !== "string" || !kaynak.trim()) return { ok: false, code: "capability_unsupported", reason: "bundle metni boş" };
  if (kaynak.length > 4 * 1024 * 1024) return { ok: false, code: "capability_unsupported", reason: "bundle metni 4 MiB sınırını aşıyor" };
  const detay = secenek.detail ?? "summary";
  if (detay !== "summary" && detay !== "complete") return { ok: false, code: "capability_unsupported", reason: `geçersiz detail: ${detay}` };
  const sayfaSec = jsSinir(secenek, OBS_DEFAULT);
  if (!sayfaSec) return { ok: false, code: "capability_unsupported", reason: "geçersiz offset/limit" };

  const sourceHash = createHash("sha256").update(kaynak).digest("hex");
  let cached = JS_OBS_CACHE.get(sourceHash);
  if (!cached) {
    const kod = jsYorumMask(kaynak);
    const shadowedNames = detectShadowedNetworkNames(kod);
    const gozlemler: Gozlem[] = [];
    const unknown: { kind: string; ifade: string; offset: number; reason: string }[] = [];
    const shadowed: Array<{ symbol: string; offset: number }> = [];

    for (const m of kod.matchAll(KAYIT_RE)) {
      if (gozlemler.length < GOZLEM_MAKS) gozlemler.push({ kind: "registerTool", value: m[2] as string, offset: m.index ?? 0 });
    }
    for (const m of kod.matchAll(FETCH_RE)) {
      const idx = m.index ?? 0;
      // Ignore property calls like obj.fetch(...) unless globalThis.fetch/window.fetch, and exclude shadowed fetch (#19539)
      const prevChar = idx > 0 ? kod[idx - 1] : "";
      if (shadowedNames.has("fetch") && prevChar !== ".") {
        shadowed.push({ symbol: "fetch", offset: idx });
        unknown.push({ kind: "fetch", ifade: redakteUrl(m[2] as string).slice(0, 120), offset: idx, reason: "yerel olarak gölgelenmiş fetch çağrısı (shadowed)" });
        continue;
      }
      if (gozlemler.length < GOZLEM_MAKS) gozlemler.push({ kind: "fetch", value: redakteUrl(m[2] as string), offset: idx });
    }
    for (const m of kod.matchAll(FETCH_DINAMIK_RE)) {
      unknown.push({ kind: "fetch", ifade: (m[1] as string).slice(0, 120), offset: m.index ?? 0, reason: "dinamik uç ifadesi" });
    }
    for (const m of kod.matchAll(XHR_RE)) {
      if (gozlemler.length < GOZLEM_MAKS) gozlemler.push({ kind: "xhr", value: redakteUrl(m[3] as string), offset: m.index ?? 0 });
    }
    for (const [kind, sabit, dinamik] of AG_KALIPLARI) {
      for (const m of kod.matchAll(sabit)) {
        if (gozlemler.length < GOZLEM_MAKS) gozlemler.push({ kind, value: redakteUrl(m[2] as string), offset: m.index ?? 0 });
      }
      for (const m of dinamik ? kod.matchAll(dinamik) : []) unknown.push({ kind, ifade: (m[1] as string).slice(0, 120), offset: m.index ?? 0, reason: "dinamik uç ifadesi" });
    }
    gozlemler.sort((a, b) => a.offset - b.offset);
    if (JS_OBS_CACHE.size >= 32) {
      const oldest = JS_OBS_CACHE.keys().next().value;
      if (oldest) JS_OBS_CACHE.delete(oldest);
    }
    cached = { gozlemler, unknown, shadowed };
    JS_OBS_CACHE.set(sourceHash, cached);
  }
  const { gozlemler, unknown, shadowed } = cached;
  const counts_by_kind: Record<string, number> = { tool: 0, fetch: 0, xhr: 0 };
  for (const g of gozlemler) {
    const ad = g.kind === "registerTool" ? "tool" : g.kind;
    counts_by_kind[ad] = (counts_by_kind[ad] ?? 0) + 1;
  }
  const gorunen = gozlemler.map((g) => detay === "complete" ? g : { kind: g.kind, value: g.value });
  return {
    ok: true, tool: "reaplus_js_runtime_observe",
    summary: `${gozlemler.length} gözlem, ${unknown.length} bilinmeyen`,
    details: {
      detail: detay,
      source_sha256: sourceHash,
      shadowed_network_calls: shadowed.length,
      retained: {
        tool_registrations: gozlemler.filter((g) => g.kind === "registerTool").map((g) => g.value),
        endpoints: gozlemler.filter((g) => g.kind !== "registerTool").map((g) => g.value),
        counts_by_kind,
        truncated: gozlemler.length >= GOZLEM_MAKS,
      },
      unknown,
      page: jsSayfa(gorunen, sayfaSec.offset, sayfaSec.limit),
    },
  };
}

// Source-map kaynakları ile bundle'ın JsDepth envanterindeki modülleri karşılaştırır.
export function reaplus_js_source_bundle(mapText: string, bundleText: string, secenek: JsBundleCompareOptions = {}): ReaJsResult {
  const env = needNode(); if (env) return env;
  const sm = reaplus_js_sourcemap(mapText);
  if (!sm.ok) return sm;
  if (typeof bundleText !== "string" || !bundleText.trim()) return { ok: false, code: "capability_unsupported", reason: "bundle metni boş" };
  const limitSec = jsSinir(secenek, DIFF_DEFAULT);
  if (!limitSec) return { ok: false, code: "capability_unsupported", reason: "geçersiz offset/limit" };
  const kaynaklar = [...new Set(((sm.details as HaritaOzet).sources ?? []).map(kaynakYolu))].sort();
  const moduller = [...new Set(jsSpecler(bundleText).map(kaynakYolu))].sort();
  const sk = new Set(kaynaklar), sm2 = new Set(moduller);
  const shared = kaynaklar.filter((k) => sm2.has(k));
  const removed = kaynaklar.filter((k) => !sm2.has(k));
  const added = moduller.filter((k) => !sk.has(k));
  const kes = <T>(xs: T[]) => xs.slice(limitSec.offset, limitSec.offset + limitSec.limit);
  return {
    ok: true, tool: "reaplus_js_source_bundle",
    summary: `+${added.length} -${removed.length} ~${shared.length}`,
    details: {
      added: kes(added), removed: kes(removed), shared: kes(shared),
      counts: { sources: kaynaklar.length, modules: moduller.length },
      limits: limitSec,
      truncated: {
        added: limitSec.offset + limitSec.limit < added.length,
        removed: limitSec.offset + limitSec.limit < removed.length,
        shared: limitSec.offset + limitSec.limit < shared.length,
      },
    },
  };
}

// rea-domains/javascript: JS bundle + source-map iskeleti
// Offline çalışır, harici source-map lib yoksa capability döner.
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
export function rea_js_sourcemap(mapText: string): ReaJsResult {
  const env = needNode();
  if (env) return env;
  try {
    const ozet = haritaOzet(JSON.parse(mapText));
    if ("hata" in ozet) return { ok: false, code: "capability_unsupported", reason: ozet.hata };
    const mappings = ozet.mappingsDurum === "present" ? `${ozet.mappingsChars} mappings char` : "mappings bilinmiyor";
    const bolum = ozet.kind === "indexed" ? `, ${ozet.sections?.length ?? 0} bölüm` : "";
    return {
      ok: true, tool: "rea_js_sourcemap",
      summary: `${ozet.sources.length} kaynak, ${mappings}${bolum}`,
      details: ozet,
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

// İki source-map metninden ilişki çıkarır; bozuk map'te null döner (çağıran kapıya çevirir).
function kaynakİlişkileri(mapA: string, mapB: string): Iliskiler | null {
  try {
    const sa = new Set(((JSON.parse(mapA) as { sources?: string[] }).sources ?? []).map(kaynakYolu));
    const sb = new Set(((JSON.parse(mapB) as { sources?: string[] }).sources ?? []).map(kaynakYolu));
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
    tool: "rea_js_bundle_diff",
    summary: `onlyA=${onlyA} onlyB=${onlyB}`,
    details: iliskiler ? { onlyA, onlyB, iliskiler } : { onlyA, onlyB },
  };
}

// Tek giriş: bundle + opsiyonel map ile özet çıkarır.
export function rea_js_bundle(bundle: string, mapText?: string): ReaJsResult {
  if (!bundle) return { ok: false, code: "capability_unsupported", reason: "boş bundle" };
  if (mapText) return rea_js_sourcemap(mapText);
  return { ok: true, tool: "rea_js_bundle", summary: `${bundle.length} char bundle (map yok)` };
}

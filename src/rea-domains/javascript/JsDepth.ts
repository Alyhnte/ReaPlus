// rea-domains/javascript: require/import grafı + export şekli (regex + gerçek fs)
// AST yok; dosya->bağımlılık listesi ile fonksiyon/sınıf/default özeti çıkarılır.
// Graf dokunulmaz; çözümleme/sınıflama ayrı (additive) alanlarda verilir.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, relative } from "node:path";
import { esmExportlari } from "./JsStatic.js";

export type ReaJsDerinlikSonuç =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

// require() + import-from + export-from + dinamik import() yakalar (dört gruptan biri dolar; JS-R4).
const BAĞIMLILIK_RE = /require\(\s*["']([^"']+)["']\s*\)|import\s+(?:[^"'`]*?\s+from\s+)?["'`]([^"'`]+)["'`]|export\s+[^"'`]*?\s+from\s+["'`]([^"'`]+)["'`]|\bimport\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g;
// Bildirim kalıpları: function, ok-fonksiyon sabiti, class, default.
const FONKSİYON_RE = /function\s+([A-Za-z_$][\w$]*)|export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/g;
const OKFONK_RE = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?[^;{]*?=>/g;
const SINIF_RE = /class\s+([A-Za-z_$][\w$]*)|export\s+(?:default\s+)?class\s+([A-Za-z_$][\w$]*)/g;
const DEFAULT_RE = /(?:export\s+default\b|module\.exports\s*=)/;

// WP-32-C: aynı bağımlılık ayrıştırıcısı paket metni envanteri için dışa açılır.
export function jsSpecler(kod: string): string[] {
  const out: string[] = [];
  for (const m of temizle(kod).matchAll(BAĞIMLILIK_RE)) {
    const d = m[1] ?? m[2] ?? m[3] ?? m[4];
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

// Eşleşen adları toplar, tekrarları tekler (grup1 ?? grup2).
function adları(re: RegExp, kod: string): string[] {
  const out: string[] = [];
  for (const m of kod.matchAll(re)) { const ad = m[1] ?? m[2]; if (ad && !out.includes(ad)) out.push(ad); }
  return out;
}

// Yorum ayıklama: blok + satır yorumları eşleşme dışı bırakılır.
function temizle(kod: string): string {
  return kod.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

// JS uzantıları: çalıştırılabilir kaynak + TS ESM/CJS kaynakları + React Native .jsbundle (#15135).
const JS_UZANTI = new Set([".js", ".mjs", ".cjs", ".mts", ".cts", ".jsbundle"]);

// Recursive JS toplama: alt dizinlere iner, okunamayanı atlar.
function jsTopla(cur: string, out: string[]): void {
  for (const ad of readdirSync(cur)) {
    const tam = join(cur, ad);
    try {
      const st = statSync(tam);
      if (st.isDirectory()) jsTopla(tam, out);
      else if (st.isFile() && JS_UZANTI.has(extname(tam).toLowerCase())) out.push(tam);
    } catch { /* kilitli dosya atlanır */ }
  }
}

// Spek sınıfı: relative | builtin | subpath_import | scoped | bare | url (sıra belirleyici).
type JsSpekTur = "relative" | "builtin" | "subpath_import" | "scoped" | "bare" | "url";
// İstek kimliği: require() CommonJS, import/export-from ESM koşuludur.
type JsKosul = "require" | "import";

// Yerleşik Node modülleri: node: önekli her şey + bu sabit liste (alt yolsuz ad).
const BUILTINLER: ReadonlySet<string> = new Set([
  "fs", "path", "os", "crypto", "util", "events", "stream", "http", "https",
  "child_process", "worker_threads", "zlib", "assert", "buffer", "url", "net",
  "tls", "dns", "vm", "module", "timers", "readline", "string_decoder",
  "querystring", "perf_hooks", "async_hooks", "v8", "inspector",
  "diagnostics_channel", "dgram", "cluster", "process", "sys",
]);

// Göreli spec çözüm adayları: tam yol -> uzantılar -> dizin index'leri.
const GÖRELİ_UZANTI = [".js", ".mjs", ".cjs", ".json", ".mts", ".cts"];
const İNDEKS_ADLAR = ["index.js", "index.mjs", "index.cjs", "index.json"];

// Dosya mı? (var + normal dosya; kilitliyse yok sayılır.)
function dosyaMı(yol: string): boolean {
  try { return existsSync(yol) && statSync(yol).isFile(); } catch { return false; }
}

// Spec sınıflaması: node: ve sabit liste builtin; şema url; # subpath_import; ./ .. relative; @ scoped; kalan bare.
function sınıfla(spec: string): JsSpekTur {
  if (spec.startsWith("node:")) return "builtin";
  if (/^(?:https?:\/\/|data:)/.test(spec)) return "url";
  if (spec.startsWith("#")) return "subpath_import";
  if (spec === "." || spec === ".." || spec.startsWith("./") || spec.startsWith("../")) return "relative";
  if (spec.startsWith("@")) return "scoped";
  if (BUILTINLER.has(spec)) return "builtin";
  return "bare";
}

// Göreli çözüm: ithal edenin dizininden; tam yol, uzantı adayları, dizin index'leri.
function göreliÇöz(importerTam: string, spec: string): string | null {
  const hedef = join(dirname(importerTam), spec);
  if (dosyaMı(hedef)) return hedef;
  for (const u of GÖRELİ_UZANTI) if (dosyaMı(hedef + u)) return hedef + u;
  for (const ad of İNDEKS_ADLAR) { const p = join(hedef, ad); if (dosyaMı(p)) return p; }
  return null;
}

// exports adayı paket kökünün içinde kalan gerçek dosya mı?
function paketİçiDosya(kok: string, rel: string): string | null {
  if (typeof rel !== "string" || rel.length === 0) return null;
  const tam = join(kok, rel);
  const iç = relative(kok, tam);
  if (!iç || iç.startsWith("..") || iç.startsWith("/") || /^[A-Za-z]:/.test(iç)) return null;
  return dosyaMı(tam) ? tam : null;
}

// Koşullu exports hedefinden aday yollar: istek koşulu önce, import asla
// require isteğine verilmez; nötr "node"/"default" sondadır. Fallback dizileri ve
// iç içe koşullu nesneler derinlik sınırıyla (<= 8) çözülür.
function exportsAdayları(kosul: JsKosul, hedef: unknown, derinlik = 0): string[] {
  if (derinlik > 8 || hedef === null || hedef === undefined) return [];
  if (typeof hedef === "string") return [hedef];
  if (Array.isArray(hedef)) {
    const aday: string[] = [];
    for (const oge of hedef) aday.push(...exportsAdayları(kosul, oge, derinlik + 1));
    return aday;
  }
  if (typeof hedef !== "object") return [];
  const o = hedef as Record<string, unknown>;
  const sira: readonly string[] = kosul === "require" ? ["require", "node", "default"] : ["import", "node", "default"];
  const aday: string[] = [];
  for (const k of sira) {
    if (Object.prototype.hasOwnProperty.call(o, k)) {
      aday.push(...exportsAdayları(kosul, o[k], derinlik + 1));
    }
  }
  return aday;
}

// Wildcard ikamesi: string, dizi ve iç içe koşullu nesnelerde tüm '*' yerine mid koyar ($& tuzağı yok).
function wildcardUygula(hedef: unknown, mid: string, derinlik = 0): unknown {
  if (derinlik > 8 || hedef === null || hedef === undefined) return hedef;
  if (typeof hedef === "string") return hedef.split("*").join(mid);
  if (Array.isArray(hedef)) return hedef.map((x) => wildcardUygula(x, mid, derinlik + 1));
  if (typeof hedef === "object") {
    const kopya: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(hedef as Record<string, unknown>)) {
      kopya[k] = wildcardUygula(v, mid, derinlik + 1);
    }
    return kopya;
  }
  return hedef;
}

function guvenliWildcardParcasi(mid: string): boolean {
  if (!mid) return false;
  const parcalar = mid.split("/");
  return !parcalar.some((p) => p === "." || p === ".." || p === "node_modules");
}

// exports anahtarı: tam alt yol, üst düzey koşullu kısayol ya da en spesifik "pattern/*" eşlemesi.
// "exact-not-used" gibi ilgisiz anahtarlar asla eşleşmez.
function exportsHedefi(exports: unknown, altYol: string): { hedef?: unknown; bulundu: boolean } {
  if (typeof exports === "string" || Array.isArray(exports)) {
    return altYol === "." ? { hedef: exports, bulundu: true } : { bulundu: false };
  }
  if (!exports || typeof exports !== "object") return { bulundu: false };
  const e = exports as Record<string, unknown>;
  const anahtarlar = Object.keys(e);
  // Üst düzey koşullu kısayol: {"import": "./a.mjs", "require": "./b.cjs"} ('.' anahtarı yok).
  if (anahtarlar.length > 0 && anahtarlar.every((k) => !k.startsWith("."))) {
    return altYol === "." ? { hedef: e, bulundu: true } : { bulundu: false };
  }
  if (Object.prototype.hasOwnProperty.call(e, altYol)) return { hedef: e[altYol], bulundu: true };
  let enPre = -1;
  let enPost = -1;
  let secili: { hedef?: unknown; bulundu: boolean } = { bulundu: false };
  for (const [key, val] of Object.entries(e)) {
    const i = key.indexOf("*");
    if (i < 0 || key.indexOf("*", i + 1) >= 0) continue; // tek '*' kuralı (#2018)
    const pre = key.slice(0, i), post = key.slice(i + 1);
    if (!altYol.startsWith(pre) || !altYol.endsWith(post) || altYol.length <= pre.length + post.length) continue;
    const mid = altYol.slice(pre.length, altYol.length - post.length);
    if (!guvenliWildcardParcasi(mid)) continue;
    // Node spec: önce en uzun önek (pre), eşitlikte en uzun sonek (post).
    if (pre.length > enPre || (pre.length === enPre && post.length > enPost)) {
      enPre = pre.length;
      enPost = post.length;
      secili = { hedef: wildcardUygula(val, mid), bulundu: true };
    }
  }
  return secili;
}

// exports bildirilmişse main/index'e düşülmez: kapalı/eksik alt yol unavailable.
function exportsÇöz(kok: string, exports: unknown, altYol: string, kosul: JsKosul): string | null {
  const { hedef, bulundu } = exportsHedefi(exports, altYol);
  if (!bulundu || hedef === null || hedef === undefined) return null;
  for (const rel of exportsAdayları(kosul, hedef)) {
    const dosya = paketİçiDosya(kok, rel);
    if (dosya) return dosya;
  }
  return null;
}

// "sub/exact" -> paket "sub", alt yol "./exact" (scoped: @a/b -> @a/b + ., @a/b/x -> @a/b + ./x).
function bolSpec(spec: string): { kokSpec: string; altYol: string } {
  if (spec.startsWith("@")) {
    const ilk = spec.indexOf("/");
    if (ilk < 0) return { kokSpec: spec, altYol: "." };
    const ikinci = spec.indexOf("/", ilk + 1);
    return ikinci < 0 ? { kokSpec: spec, altYol: "." } : { kokSpec: spec.slice(0, ikinci), altYol: "." + spec.slice(ikinci) };
  }
  const ilk = spec.indexOf("/");
  return ilk < 0 ? { kokSpec: spec, altYol: "." } : { kokSpec: spec.slice(0, ilk), altYol: "." + spec.slice(ilk) };
}

// Paket çözümü: exports, sonra main, sonra index.js. Yukarı doğru node_modules aranır.
function paketÇöz(importerTam: string, spec: string, kosul: JsKosul): string | null {
  const { kokSpec, altYol } = bolSpec(spec);
  let dizin = dirname(importerTam);
  for (;;) {
    const kok = join(dizin, "node_modules", kokSpec);
    if (dosyaMı(join(kok, "package.json"))) {
      try {
        const j = JSON.parse(readFileSync(join(kok, "package.json"), "utf8")) as { main?: unknown; exports?: unknown };
        if (j.exports !== undefined) return exportsÇöz(kok, j.exports, altYol, kosul);
        if (altYol === "." && typeof j.main === "string") {
          const ham = j.main;
          const dizinFormu = ham.endsWith("/") || ham.endsWith("\\");
          const m = join(kok, ham);
          if (dizinFormu) {
            // main "./lib/" yalnız dizin içindeki index'e bakar; kardeş lib.js seçilmez.
            for (const ad of İNDEKS_ADLAR) { const p = join(m, ad); if (dosyaMı(p)) return p; }
          } else {
            if (dosyaMı(m)) return m;
            if (dosyaMı(m + ".js")) return m + ".js";
            if (dosyaMı(m + ".json")) return m + ".json";
            for (const ad of İNDEKS_ADLAR) { const p = join(m, ad); if (dosyaMı(p)) return p; }
          }
        }
        if (altYol !== ".") {
          // exports olmayan pakette alt yol dosya/uzantı/index olarak aranır; bulunamazsa kök index.js'e düşülmez.
          const hedef = join(kok, altYol.slice(2));
          if (dosyaMı(hedef)) return hedef;
          for (const u of GÖRELİ_UZANTI) if (dosyaMı(hedef + u)) return hedef + u;
          for (const ad of İNDEKS_ADLAR) { const p = join(hedef, ad); if (dosyaMı(p)) return p; }
          return null;
        }
      } catch { /* bozuk package.json: index'e düşülür */ }
      if (altYol !== ".") return null;
      const ix = join(kok, "index.js");
      return dosyaMı(ix) ? ix : null;
    }
    const üst = dirname(dizin);
    if (üst === dizin) return null;
    dizin = üst;
  }
}

// package.json `imports` (#subpath) wildcard & koşullu çözüm (#2018).
function subpathImportsÇöz(importerTam: string, spec: string, kosul: JsKosul): string | null {
  if (!spec.startsWith("#")) return null;
  let dizin = dirname(importerTam);
  for (;;) {
    const pkgYol = join(dizin, "package.json");
    if (dosyaMı(pkgYol)) {
      try {
        const j = JSON.parse(readFileSync(pkgYol, "utf8")) as { imports?: unknown };
        if (j.imports && typeof j.imports === "object" && !Array.isArray(j.imports)) {
          const imp = j.imports as Record<string, unknown>;
          let hedef: unknown = undefined;
          let bulundu = false;
          if (Object.prototype.hasOwnProperty.call(imp, spec)) {
            hedef = imp[spec];
            bulundu = true;
          } else {
            let enPre = -1;
            let enPost = -1;
            for (const [key, val] of Object.entries(imp)) {
              if (!key.startsWith("#")) continue;
              const i = key.indexOf("*");
              if (i < 0 || key.indexOf("*", i + 1) >= 0) continue;
              const pre = key.slice(0, i), post = key.slice(i + 1);
              if (!spec.startsWith(pre) || !spec.endsWith(post) || spec.length <= pre.length + post.length) continue;
              const mid = spec.slice(pre.length, spec.length - post.length);
              if (!guvenliWildcardParcasi(mid)) continue;
              if (pre.length > enPre || (pre.length === enPre && post.length > enPost)) {
                enPre = pre.length;
                enPost = post.length;
                hedef = wildcardUygula(val, mid);
                bulundu = true;
              }
            }
          }
          if (!bulundu || hedef === null || hedef === undefined) return null;
          for (const rel of exportsAdayları(kosul, hedef)) {
            if (rel.startsWith("./") || rel.startsWith("../")) {
              const dosya = paketİçiDosya(dizin, rel);
              if (dosya) return dosya;
            } else {
              const pkgHedef = paketÇöz(pkgYol, rel, kosul);
              if (pkgHedef) return pkgHedef;
            }
          }
        }
      } catch { /* bozuk package.json */ }
      return null;
    }
    const üst = dirname(dizin);
    if (üst === dizin) return null;
    dizin = üst;
  }
}

// Graf: her JS dosyasının require/import bağımlılıkları (göreli yol->liste).
// Ek alanlar: cozumleme (spec->tur/cozum) + eksik (yalnız çözülemeyen göreli spec'ler).
// İsteğe bağlı importedNodeId filtresi (#19872): yalnızca bu modülü/hedefi ithal eden kenarları döndürür.
export function reaplus_js_require(dizin: string, importedNodeId?: string): ReaJsDerinlikSonuç {
  if (!dizin) return { ok: false, code: "capability_unsupported", reason: "boş dizin" };
  if (!existsSync(dizin)) return { ok: false, code: "capability_unsupported", reason: `dizin yok: ${dizin}` };
  try {
    const dosyalar: string[] = [];
    jsTopla(dizin, dosyalar);
    const graf: Record<string, string[]> = {};
    const cozumleme: Record<string, Record<string, { tur: JsSpekTur; cozum?: string }>> = {};
    const eksik: string[] = [];
    for (const tam of dosyalar) {
      const kod = temizle(readFileSync(tam, "utf8"));
      const göreli = relative(dizin, tam).replace(/\\/g, "/");
      const out: string[] = [];
      for (const m of kod.matchAll(BAĞIMLILIK_RE)) { const d = m[1] ?? m[2] ?? m[3] ?? m[4]; if (d && !out.includes(d)) out.push(d); }
      graf[göreli] = out;
      const dosyaÇözüm: Record<string, { tur: JsSpekTur; cozum?: string }> = {};
      for (const m of kod.matchAll(BAĞIMLILIK_RE)) {
        const spec = m[1] ?? m[2] ?? m[3] ?? m[4];
        if (!spec || spec in dosyaÇözüm) continue;
        // JS-R1: birinci grup require(), diğerleri ESM isteğidir.
        const kosul: JsKosul = m[1] !== undefined ? "require" : "import";
        // JS-R5: Windows kaynaklı ters eğik çizgileri ayırıcıya çevir (anahtar ham kalır).
        const norm = spec.replace(/\\/g, "/");
        const tur = sınıfla(norm);
        if (tur === "relative") {
          const hedef = göreliÇöz(tam, norm);
          if (hedef) dosyaÇözüm[spec] = { tur, cozum: relative(dizin, hedef).replace(/\\/g, "/") };
          else {
            dosyaÇözüm[spec] = { tur };
            const satır = `${göreli} -> ${spec}`;
            if (!eksik.includes(satır)) eksik.push(satır);
          }
        } else if (tur === "subpath_import") {
          const hedef = subpathImportsÇöz(tam, norm, kosul);
          dosyaÇözüm[spec] = hedef ? { tur, cozum: relative(dizin, hedef).replace(/\\/g, "/") } : { tur };
        } else if (tur === "bare" || tur === "scoped") {
          const hedef = paketÇöz(tam, norm, kosul);
          dosyaÇözüm[spec] = hedef ? { tur, cozum: relative(dizin, hedef).replace(/\\/g, "/") } : { tur };
        } else {
          dosyaÇözüm[spec] = { tur };
        }
      }
      cozumleme[göreli] = dosyaÇözüm;
    }
    const filterTarget = importedNodeId?.trim().replace(/\\/g, "/").replace(/^\.\//, "");
    let filteredReferences: Array<{ importer: string; specifier: string; resolved?: string }> | undefined;
    if (filterTarget) {
      filteredReferences = [];
      for (const [importer, specs] of Object.entries(cozumleme)) {
        for (const [spec, info] of Object.entries(specs)) {
          const normSpec = spec.replace(/\\/g, "/").replace(/^\.\//, "");
          const normRes = info.cozum?.replace(/\\/g, "/").replace(/^\.\//, "");
          if (normRes === filterTarget || normSpec === filterTarget) {
            filteredReferences.push({ importer, specifier: spec, ...(info.cozum ? { resolved: info.cozum } : {}) });
          }
        }
      }
    }
    const kenar = Object.values(graf).reduce((t, l) => t + l.length, 0);
    return {
      ok: true,
      tool: "reaplus_js_require",
      summary: filterTarget
        ? `${dosyalar.length} dosya, ${filteredReferences!.length} referans -> ${filterTarget}`
        : `${dosyalar.length} dosya, ${kenar} kenar`,
      details: {
        graf,
        cozumleme,
        eksik,
        ...(filteredReferences !== undefined ? { imported_node_id: filterTarget, filtered_references: filteredReferences } : {}),
      },
    };
  } catch (e) { return { ok: false, code: "capability_unsupported", reason: `tarama başarısız: ${(e as Error).message}` }; }
}

// CJS dışa aktarım kalıpları: exports.AD =, module.exports.AD =, defineProperty(exports, "AD", ...).
// Doğrudan exports'ta nokta/kelime öncesi negatif bakış: module.exports.AD'ye çift yakalanmaz.
const CJS_DOĞRUDAN_RE = /(?<![\w$.])exports\.([A-Za-z_$][\w$]*)\s*=/g;
const CJS_MODUL_RE = /module\s*\.\s*exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=/g;
// JS-R6: alıcı ya da exports ya da module.exports olabilir.
const CJS_TANIM_RE = /Object\s*\.\s*defineProperty\s*\(\s*(?:module\s*\.\s*exports|exports)\s*,\s*["']([^"']+)["']/g;

// CJS adları: üç kalıptan tekilleştirilmiş, sıralı liste.
function cjsAdları(kod: string): string[] {
  const out: string[] = [];
  for (const re of [CJS_DOĞRUDAN_RE, CJS_MODUL_RE, CJS_TANIM_RE]) {
    for (const m of kod.matchAll(re)) { const ad = m[1]; if (ad && !out.includes(ad)) out.push(ad); }
  }
  return out.sort();
}

// Şekil: dosyadaki fonksiyon/sınıf adları + default export var mı + CJS adları.
export function reaplus_js_export_shape(dosya: string): ReaJsDerinlikSonuç {
  if (!dosya) return { ok: false, code: "capability_unsupported", reason: "boş dosya yolu" };
  if (!existsSync(dosya)) return { ok: false, code: "capability_unsupported", reason: `dosya yok: ${dosya}` };
  try {
    const kod = temizle(readFileSync(dosya, "utf8"));
    const fonksiyonlar = adları(FONKSİYON_RE, kod);
    for (const a of adları(OKFONK_RE, kod)) if (!fonksiyonlar.includes(a)) fonksiyonlar.push(a);
    const siniflar = adları(SINIF_RE, kod);
    const defaultVarMi = DEFAULT_RE.test(kod);
    const cjsExportlar = cjsAdları(kod);
    const esm = esmExportlari(readFileSync(dosya, "utf8"));
    return { ok: true, tool: "reaplus_js_export_shape", summary: `${fonksiyonlar.length} fonksiyon, ${siniflar.length} sınıf, ${esm.adlar.length} ESM export, default=${defaultVarMi ? "var" : "yok"}`, details: { fonksiyonlar, siniflar, defaultVarMi, cjsExportlar, esmExportlar: esm.adlar, yenidenExportlar: esm.yeniden } };
  } catch (e) { return { ok: false, code: "capability_unsupported", reason: `okuma başarısız: ${(e as Error).message}` }; }
}

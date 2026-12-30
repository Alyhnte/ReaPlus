// Bundle envanteri, ESM dışa aktarımları ve source-map konum çözümü (statik; kod çalıştırılmaz).
import { createHash } from "node:crypto";
import { decodeVlqMappings } from "../re-workbench/DeepDomainUpgrades.js";

// Yorum, dize ve şablon içeriklerini aynı uzunlukta boşlukla maskeler (tırnaklar kalır).
export function jsMaskele(kod: string): string {
  return kod.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\[\s\S])*`/g, (m) => {
    const govde = (s: string) => s.replace(/[^\n]/g, " ");
    return m.startsWith("/") ? govde(m) : m[0] + govde(m.slice(1, -1)) + m[0];
  });
}

export function esmExportlari(kod: string): { adlar: string[]; yeniden: { kaynak: string; ad: string }[] } {
  const maske = jsMaskele(kod);
  const adlar = new Set<string>();
  const yeniden: { kaynak: string; ad: string }[] = [];
  const kaynakOku = (bitis: number): string | null => {
    const m = /^\s*from\s*(["'])/.exec(maske.slice(bitis, bitis + 80));
    if (!m) return null;
    const bas = bitis + m[0].length;
    const son = maske.indexOf(m[1]!, bas);
    return son < 0 ? null : kod.slice(bas, son);
  };
  // export function / class (async, generator dahil)
  for (const m of maske.matchAll(/(?<![\w$.])export\s+(?:async\s+)?(?:function\b\s*\*?|class\b)\s*([A-Za-z_$][\w$]*)/g)) adlar.add(m[1]!);
  // export const a = …, b = … / export const { x, y: z } = …
  for (const m of maske.matchAll(/(?<![\w$.])export\s+(?:const|let|var)\s+/g)) {
    let derinlik = 0;
    let parca = "";
    const bitir = () => {
      const bildirim = parca.split("=")[0]!.trim();
      if (/^[{[]/.test(bildirim)) {
        for (const n of bildirim.slice(1, -1).split(",")) {
          const ad = /([A-Za-z_$][\w$]*)\s*$/.exec(n.split("=")[0]!.trim())?.[1];
          if (ad) adlar.add(ad);
        }
      } else {
        const ad = /^[A-Za-z_$][\w$]*/.exec(bildirim)?.[0];
        if (ad) adlar.add(ad);
      }
      parca = "";
    };
    let i = m.index! + m[0].length;
    for (; i < maske.length; i++) {
      const c = maske[i]!;
      if ("([{".includes(c)) derinlik++;
      else if (")]}".includes(c)) derinlik--;
      if (derinlik < 0 || (derinlik === 0 && c === ";")) break;
      if (derinlik === 0 && c === "\n" && !/[,=+\-*/&|?:.(]\s*$/.test(parca) && !/^\s*[,=+\-*/&|?:.]/.test(maske.slice(i + 1, i + 40))) break;
      if (derinlik === 0 && c === ",") bitir();
      else parca += c;
    }
    if (parca.trim()) bitir();
  }
  // export { a, b as c } [from "x"]
  for (const m of maske.matchAll(/(?<![\w$.])export\s*(?:type\s*)?\{([^}]*)\}/g)) {
    const kaynak = kaynakOku(m.index! + m[0].length);
    for (const oge of m[1]!.split(",")) {
      const ad = /([A-Za-z_$][\w$]*)\s*$/.exec(oge.trim())?.[1];
      if (!ad) continue;
      adlar.add(ad);
      if (kaynak !== null) yeniden.push({ kaynak, ad });
    }
  }
  // export * [as ns] from "x"
  for (const m of maske.matchAll(/(?<![\w$.])export\s*\*\s*(?:as\s+([A-Za-z_$][\w$]*))?/g)) {
    const kaynak = kaynakOku(m.index! + m[0].length);
    if (kaynak === null) continue;
    if (m[1]) adlar.add(m[1]);
    yeniden.push({ kaynak, ad: m[1] ?? "*" });
  }
  if (/(?<![\w$.])export\s+default\b/.test(maske)) adlar.add("default");
  return { adlar: [...adlar].sort(), yeniden };
}

const MODUL_SINIRI = 500;

export function bundleEnvanteri(bundle: string, specler: string[]) {
  const moduller: { id: string; offset: number; deps?: string[] }[] = [];
  let toplam = 0;
  const ekle = (m: { id: string; offset: number; deps?: string[] }) => { toplam++; if (moduller.length < MODUL_SINIRI) moduller.push(m); };
  const metro = /\b__d\s*\(\s*function/.test(bundle);
  const webpack = !metro && /__webpack_require__|webpackChunk|webpackJsonp|__webpack_modules__/.test(bundle);
  if (metro) {
    // Metro: __d(function(...){...}, <id>, [<bağımlılıklar>], "<ad>"?)
    for (const m of bundle.matchAll(/\}\s*,\s*(\d+)\s*,\s*\[([\d,\s]*)\]\s*(?:,\s*"([^"]+)"\s*)?\)/g)) {
      ekle({ id: m[3] ?? m[1]!, offset: m.index!, deps: m[2]!.split(",").map((s) => s.trim()).filter(Boolean) });
    }
  } else if (webpack) {
    // Modül tablosu girdileri: "./src/a.js": fn, veya 123: fn / 123(e,t,n){…}
    for (const m of bundle.matchAll(/(?<=[{,]\s*(?:\/\*[^*]*\*\/\s*)?)(?:(["'])(\.{0,2}\/[^"'\n]{1,300}|[\w@./-]+\.[cm]?[jt]sx?)\1\s*:\s*(?:\(\s*(?:function|\()|function\b|\([^)]{0,80}\)\s*=>)|(\d+)\s*(?::\s*(?:function\s*)?)?\([^)]{0,80}\)\s*(?:=>)?\s*\{)/g)) {
      ekle({ id: m[2] ?? m[3]!, offset: m.index! });
    }
  }
  const format = metro ? "metro" : webpack ? "webpack"
    : /\b__vite|import\.meta\b/.test(bundle) ? "vite/rollup"
      : /\b(?:parcelRequire)\b/.test(bundle) ? "parcel"
        : /(?:^|[;\n])\s*(?:import\s|export\s)/.test(bundle) ? "esm"
          : /\brequire\s*\(|module\.exports/.test(bundle) ? "commonjs" : "bilinmiyor";
  const esm = esmExportlari(bundle);
  const satirlar = bundle.split("\n");
  const harita = /\/\/[#@]\s*sourceMappingURL=(\S+)\s*$/m.exec(bundle.slice(-4096))?.[1] ?? null;
  return {
    format,
    bytes: Buffer.byteLength(bundle),
    lines: satirlar.length,
    minified: satirlar.some((l) => l.length > 2000),
    sha256: createHash("sha256").update(bundle).digest("hex"),
    source_mapping_url: harita === null ? null : harita.startsWith("data:") ? "data:(inline)" : harita,
    module_count: toplam,
    modules: moduller,
    imports: specler.slice(0, MODUL_SINIRI),
    exports: esm.adlar.slice(0, MODUL_SINIRI),
    truncated: toplam > moduller.length || specler.length > MODUL_SINIRI || esm.adlar.length > MODUL_SINIRI,
  };
}

export type KonumSonucu = {
  generated: { line: number; column: number };
  original: { source: string | null; line: number; column: number; name: string | null } | null;
  source_line: string | null;
};

// line 1 tabanlı, column 0 tabanlı (yığın izindeki sütun - 1). İndexli haritada bölüm ofseti uygulanır.
export function konumCoz(harita: unknown, line: number, column: number): KonumSonucu {
  const bos: KonumSonucu = { generated: { line, column }, original: null, source_line: null };
  if (!harita || typeof harita !== "object") return bos;
  const o = harita as { sections?: { offset?: { line?: number; column?: number }; map?: unknown }[]; mappings?: unknown; sources?: unknown; names?: unknown; sourcesContent?: unknown; sourceRoot?: unknown };
  if (Array.isArray(o.sections)) {
    let secili: (typeof o.sections)[number] | undefined;
    for (const s of o.sections) {
      const l = s.offset?.line ?? 0, c = s.offset?.column ?? 0;
      if (l < line - 1 || (l === line - 1 && c <= column)) secili = s;
    }
    if (!secili?.map) return bos;
    const l = secili.offset?.line ?? 0;
    const r = konumCoz(secili.map, line - l, line - 1 === l ? column - (secili.offset?.column ?? 0) : column);
    return { ...r, generated: { line, column } };
  }
  if (typeof o.mappings !== "string") return bos;
  const sources = Array.isArray(o.sources) ? (o.sources as string[]) : [];
  const names = Array.isArray(o.names) ? (o.names as string[]) : [];
  const hepsi = decodeVlqMappings(o.mappings, sources, names, Number.MAX_SAFE_INTEGER);
  let bulunan: (typeof hepsi)[number] | undefined;
  for (const e of hepsi) {
    if (e.gen_line === line && e.gen_col <= column && (!bulunan || e.gen_col >= bulunan.gen_col)) bulunan = e;
  }
  if (!bulunan) return bos;
  const icerik = Array.isArray(o.sourcesContent) ? (o.sourcesContent as unknown[])[sources.indexOf(bulunan.source!)] : undefined;
  const kok = typeof o.sourceRoot === "string" && o.sourceRoot ? o.sourceRoot.replace(/\/?$/, "/") : "";
  return {
    generated: { line, column },
    original: { source: bulunan.source === undefined ? null : kok + bulunan.source, line: bulunan.orig_line!, column: bulunan.orig_col!, name: bulunan.name ?? null },
    source_line: typeof icerik === "string" ? (icerik.split("\n")[bulunan.orig_line! - 1] ?? "").slice(0, 400) : null,
  };
}

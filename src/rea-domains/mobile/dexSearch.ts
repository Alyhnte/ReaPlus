import { statSync } from "node:fs";
import { dexleriOku, dosyaMi, engel, tamam, type Sonuc } from "./common.js";
import { parseDex } from "./dex.js";

export type DexSearchKind = "class" | "method" | "string" | "xref";
const AD = "reaplus_dex_search";

export function reaplus_dex_search(yol: string, query: string, kind: DexSearchKind = "method", offset = 0, limit = 100): Sonuc {
  if (!dosyaMi(yol)) return engel(`dosya yok: ${yol}`);
  if (!query) return engel("query boş");
  if (statSync(yol).size > 1024 * 1024 * 1024) return engel("dosya 1 GiB sınırını aşıyor");
  let dexler: { ad: string; veri: Buffer }[];
  try { dexler = dexleriOku(yol); } catch (e) { return engel(`DEX okunamadı: ${(e as Error).message}`); }
  if (!dexler.length) return engel("classes*.dex yok");
  const q = query.toLowerCase();
  const uyar = (s: string) => s.toLowerCase().includes(q);
  const sonuc: Record<string, unknown>[] = [];
  let toplam = 0;
  const ekle = (r: Record<string, unknown>) => { if (toplam++ >= offset && sonuc.length < limit) sonuc.push(r); };
  const hatalar: string[] = [];
  for (const { ad, veri } of dexler) {
    try {
      const d = parseDex(veri);
      if (kind === "class") {
        for (const c of d.classes) if (uyar(c.name)) ekle({ dex: ad, class: c.name, superclass: c.superclass, methods: c.methods.length });
      } else if (kind === "method") {
        const tanimli = new Set(d.classes.flatMap((c) => c.methods.map((m) => m.sig)));
        for (const sig of d.methodRefs) if (uyar(sig)) ekle({ dex: ad, method: sig, defined: tanimli.has(sig) });
      } else if (kind === "string") {
        const kullanan = new Map<string, Set<string>>();
        d.refs((r) => {
          if (r.kind !== "const-string" || !uyar(r.target)) return;
          let s = kullanan.get(r.target);
          if (!s) kullanan.set(r.target, (s = new Set()));
          if (s.size < 20) s.add(r.caller);
        });
        for (const s of d.strings) if (uyar(s)) ekle({ dex: ad, string: s.slice(0, 500), used_by: [...(kullanan.get(s) ?? [])] });
      } else {
        d.refs((r) => { if (uyar(r.target)) ekle({ dex: ad, caller: r.caller, target: r.target.slice(0, 500), kind: r.kind, code_offset: r.offset }); });
      }
    } catch (e) {
      hatalar.push(`${ad}: ${(e as Error).message}`);
    }
  }
  if (hatalar.length === dexler.length) return engel(`DEX çözülemedi: ${hatalar.join("; ")}`);
  return tamam(AD, `${kind} "${query}": ${toplam} eşleşme (${dexler.length} dex)`, {
    kind, query, dex_files: dexler.map((d) => d.ad), results: sonuc, total: toplam, offset,
    next_offset: offset + sonuc.length < toplam ? offset + sonuc.length : null, errors: hatalar,
  });
}

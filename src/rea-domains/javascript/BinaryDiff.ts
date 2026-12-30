// rea-domains/javascript: sürümler arası fonksiyon eşleme iskeleti (offline)
// İsim + imza benzerliği ile fonksiyonları eşler, harici diff lib yok.
export type ReaDiffResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

// Fonksiyon kaydı: ad + imza + gövde özeti (yer tutucu hash).
export interface FnRecord { name: string; sig: string; body: string }

// Kayıtlar ad dizesi ya da {name, sig?, body?} olabilir; başka biçim reddedilir.
function normallestir(x: unknown): FnRecord[] | null {
  if (!Array.isArray(x)) return null;
  const out: FnRecord[] = [];
  for (const o of x) {
    if (typeof o === "string" && o) { out.push({ name: o, sig: "", body: "" }); continue; }
    const r = o as { name?: unknown; ad?: unknown; sig?: unknown; body?: unknown } | null;
    const name = r && typeof r === "object" ? (r.name ?? r.ad) : null;
    if (typeof name !== "string" || !name) return null;
    out.push({ name, sig: typeof r!.sig === "string" ? r!.sig : "", body: typeof r!.body === "string" ? r!.body : "" });
  }
  return out;
}
const GECERSIZ = "her kayıt bir ad dizesi ya da {name, sig?, body?} nesnesi olmalı";

function needLists(a: FnRecord[] | null, b: FnRecord[] | null): ReaDiffResult | null {
  if (!a || !b) return { ok: false, code: "capability_unsupported", reason: GECERSIZ };
  if (!a.length && !b.length) return { ok: false, code: "capability_unsupported", reason: "fonksiyon listesi yok" };
  return null;
}

// Jaccard benzerliği: token kümeleri üzerinden 0..1 skor.
function jaccard(x: string, y: string): number {
  // Gövdeyi boşluklara bölüp küme karşılaştırması yapar.
  const sx = new Set(x.split(/\s+/).filter(Boolean));
  const sy = new Set(y.split(/\s+/).filter(Boolean));
  if (!sx.size && !sy.size) return 1;
  let inter = 0;
  for (const t of sx) if (sy.has(t)) inter++;
  return inter / (sx.size + sy.size - inter || 1);
}

// Eşleme: ad+imza tam eşleşme, sonra gövde benzerliği; gövde yoksa ada göre.
export function reaplus_diff_match(ham_a: unknown, ham_b: unknown, threshold = 0.6): ReaDiffResult {
  const a = normallestir(ham_a), b = normallestir(ham_b);
  const gate = needLists(a, b);
  if (gate) return gate;
  if (threshold <= 0 || threshold > 1) return { ok: false, code: "capability_unsupported", reason: "eşik aralık dışı" };
  const matched: Array<{ from: string; to: string; score: number }> = [];
  for (const fa of a!) {
    const exact = b!.find((fb) => fb.name === fa.name && fb.sig === fa.sig);
    if (exact) { matched.push({ from: fa.name, to: exact.name, score: 1 }); continue; }
    let best: FnRecord | null = null; let bestS = 0;
    if (fa.body) for (const fb of b!) { const s = fb.body ? jaccard(fa.body, fb.body) : 0; if (s > bestS) { bestS = s; best = fb; } }
    if (best && bestS >= threshold) { matched.push({ from: fa.name, to: best.name, score: bestS }); continue; }
    const ayniAd = b!.find((fb) => fb.name === fa.name);
    if (ayniAd) matched.push({ from: fa.name, to: ayniAd.name, score: 0.5 });
  }
  if (!matched.length) return { ok: false, code: "capability_unsupported", reason: "eşleşme yok" };
  return { ok: true, tool: "reaplus_diff_match", summary: `${matched.length} eşleşme`, details: { matched } };
}

// Özet: eklenen/silinen/değişen adlar.
export function reaplus_diff_summary(ham_a: unknown, ham_b: unknown): ReaDiffResult {
  const a = normallestir(ham_a), b = normallestir(ham_b);
  const gate = needLists(a, b);
  if (gate) return gate;
  const ma = new Map(a!.map((f) => [f.name, f])), mb = new Map(b!.map((f) => [f.name, f]));
  const added_names = [...mb.keys()].filter((n) => !ma.has(n));
  const removed_names = [...ma.keys()].filter((n) => !mb.has(n));
  const changed_names = [...ma].filter(([n, f]) => { const g = mb.get(n); return g && (g.sig !== f.sig || g.body !== f.body); }).map(([n]) => n);
  return {
    ok: true, tool: "reaplus_diff_summary", summary: `+${added_names.length} -${removed_names.length} ~${changed_names.length}`,
    details: { added: added_names.length, removed: removed_names.length, changed: changed_names.length, added_names, removed_names, changed_names },
  };
}

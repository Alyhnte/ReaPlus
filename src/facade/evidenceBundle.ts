// rea-plus facade: kanıt paketi (evidence bundle)
// Büyük blob'lar pakete gömülmez; ev_* referansıyla retained-evidence deposunda tutulur.
import { createHash } from "node:crypto";
import { mergedCatalog } from "./catalogMerge.js";

// Retained-evidence kaydı: içerik deposunda durur, pakete yalnız referansı girer.
export interface RetainedEvidence {
  // Kararlı referans: her zaman "ev_" ile başlar (örn. ev_9f2c…).
  id: `ev_${string}`;
  sha256: string;
  bytes: number;
  mime: string;
}

// Tek kanıt girdisi: satır içi küçük değer ya da ev_* referansı taşır.
export interface EvidenceItem {
  ad: string;
  // Satır içi değer 4KB altı işler için; üstü retained-evidence ister.
  inline?: string;
  ref?: `ev_${string}`;
}

// Stabil paket: digest + tools_sha256 her derlemede aynı sırayla hesaplanır.
export interface EvidenceBundle {
  digest: string;
  tools_sha256: string;
  items: EvidenceItem[];
  retained: RetainedEvidence[];
}

// ev_* öneki koruması: yanlış referans pakete girmeden elenir.
export function isRetainedRef(id: string): id is `ev_${string}` {
  return id.startsWith("ev_") && id.length > 4;
}

// Katalog kimliklerinden stabil tools_sha256 üretir (sıralı + birleşik hash).
export function buildToolsSha256(ids?: readonly string[]): string {
  // Varsayılan: mergedCatalog() kimlikleri; sıralama stabiliteyi garanti eder.
  const list = [...(ids ?? mergedCatalog().map((c) => c.id))].sort();
  return createHash("sha256").update(list.join("\n"), "utf8").digest("hex");
}

// WP-33-A: paket kimliği öğe sırasına bağlı olmasın; WP-29-A sayfalama da
// öğeleri ad/ref sırasına göre sabitliyordu. Diziler sıralanıp canonical JSON
// üretilir; böylece aynı içerik her derlemede aynı digest'i verir.
function canonicalBundleBody(items: EvidenceItem[], retainedIds: string[], tools_sha256: string): string {
  const siraliItems = [...items].sort((a, b) =>
    a.ad < b.ad ? -1 : a.ad > b.ad ? 1 :
    (a.ref ?? "") < (b.ref ?? "") ? -1 : (a.ref ?? "") > (b.ref ?? "") ? 1 : 0);
  return canonicalJson({ items: siraliItems, retained: [...retainedIds].sort(), tools_sha256 });
}

// Paket özeti: öğe adları + referanslar + tools_sha256 tek digest'te birleşir.
export function buildEvidenceBundle(items: EvidenceItem[], retained: RetainedEvidence[]): EvidenceBundle {
  // Önce referans bütünlüğü denetlenir, sonra özet hesaplanır.
  for (const it of items) {
    if (it.ref && !isRetainedRef(it.ref)) throw new Error(`geçersiz evidence ref: ${it.ref}`);
  }
  const tools_sha256 = buildToolsSha256();
  // WP-33-A: canonical JSON — aynı içerik farklı anahtar sırasıyla aynı kimliği verir.
  const body = canonicalBundleBody(items, retained.map((r) => r.id), tools_sha256);
  const digest = createHash("sha256").update(body, "utf8").digest("hex");
  return { digest, tools_sha256, items, retained };
}

export interface EvidenceIssue {
  field: string;
  reason: string;
}

export interface EvidenceVerifyResult {
  ok: boolean;
  code?: "invalid_request" | "integrity_mismatch";
  details?: {
    reason: "wrong-kind" | "digest-mismatch" | "tools-mismatch";
    issues: EvidenceIssue[];
  };
  failure_kind?: "invalid_request" | "integrity_mismatch";
  retry?: string | null;
}

// Paketi doğrular: şekil hatası ile bütünlük hatası ayrılır; ajan hangi
// alanı düzelteceğini bilir. Boolean helper eski çağrılar için korunur.
export function verifyEvidenceBundleDetailed(value: unknown): EvidenceVerifyResult {
  const issues: EvidenceIssue[] = [];
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {
      ok: false,
      code: "invalid_request",
      details: { reason: "wrong-kind", issues: [{ field: "$", reason: "object-required" }] },
      failure_kind: "invalid_request",
      retry: null,
    };
  }
  const bundle = value as Record<string, unknown>;
  if (!Array.isArray(bundle.items)) issues.push({ field: "items", reason: "array-required" });
  if (!Array.isArray(bundle.retained)) issues.push({ field: "retained", reason: "array-required" });
  if (typeof bundle.digest !== "string") issues.push({ field: "digest", reason: "string-required" });
  if (typeof bundle.tools_sha256 !== "string") issues.push({ field: "tools_sha256", reason: "string-required" });
  if (issues.length > 0) {
    return {
      ok: false,
      code: "invalid_request",
      details: { reason: "wrong-kind", issues },
      failure_kind: "invalid_request",
      retry: null,
    };
  }
  const typed = bundle as unknown as EvidenceBundle;
  const body = canonicalBundleBody(typed.items, typed.retained.map((r) => r.id), typed.tools_sha256);
  const digest = createHash("sha256").update(body, "utf8").digest("hex");
  if (digest !== typed.digest) {
    return {
      ok: false,
      code: "integrity_mismatch",
      details: { reason: "digest-mismatch", issues: [{ field: "digest", reason: "recomputed-mismatch" }] },
      failure_kind: "integrity_mismatch",
      retry: null,
    };
  }
  if (typed.tools_sha256 !== buildToolsSha256()) {
    return {
      ok: false,
      code: "integrity_mismatch",
      details: { reason: "tools-mismatch", issues: [{ field: "tools_sha256", reason: "catalog-mismatch" }] },
      failure_kind: "integrity_mismatch",
      retry: null,
    };
  }
  return { ok: true };
}

// Eski boolean sözleşmesi birebir korunur.
export function verifyEvidenceBundle(bundle: EvidenceBundle): boolean {
  return verifyEvidenceBundleDetailed(bundle).ok;
}

// WP-29-A: retained-evidence kimliği, detail seçici ve sayfalama sözleşmesi.
// Anahtar sırası anlam taşımaz; canonical JSON aynı içerik için aynı kimliği verir.
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** İçerikten türetilen kararlı ev_* kimliği (aynı içerik = aynı kimlik). */
export function evidenceIdOf(value: unknown): `ev_${string}` {
  return `ev_${sha256(canonicalJson(value))}`;
}

export type EvidenceDetail = "complete" | "summary";

export interface EvidenceDetailView {
  detail: EvidenceDetail;
  // Özet view'ın dayandığı tam paketin kimliği; sayfalama bu kimliği taşır.
  parent_evidence_id: `ev_${string}`;
  items: EvidenceItem[];
  retained: RetainedEvidence[];
  digest: string;
  tools_sha256: string;
  total: number;
}

/**
 * detail=complete satır içi değerleri korur; detail=summary (öntanımlı) her
 * satır içi değeri retained deposuna alıp yalnızca ev_* referansı döndürür.
 * Böylece büyük Evidence inline olarak tokens bütçesini doldurmaz.
 */
export function selectEvidenceDetail(bundle: EvidenceBundle, detail: EvidenceDetail = "summary"): EvidenceDetailView {
  if (detail !== "complete" && detail !== "summary") throw new Error(`invalid evidence detail: ${detail}`);
  const check = verifyEvidenceBundleDetailed(bundle);
  if (!check.ok) throw new Error(`invalid evidence bundle: ${check.code}`);

  const retained = [...bundle.retained];
  const byId = new Map(retained.map((r) => [r.id, r]));
  const items = detail === "complete"
    ? [...bundle.items]
    : bundle.items.map((item) => {
        if (item.ref) {
          if (!byId.has(item.ref)) throw new Error(`missing retained evidence: ${item.ref}`);
          return { ad: item.ad, ref: item.ref };
        }
        const payload = { ad: item.ad, inline: item.inline };
        const id = evidenceIdOf(payload);
        if (!byId.has(id)) {
          const inline = item.inline ?? "";
          let mime = "text/plain";
          try {
            JSON.parse(inline);
            mime = "application/json";
          } catch {
            // Düz metin için varsayılan mime korunur.
          }
          byId.set(id, {
            id,
            sha256: sha256(inline),
            bytes: Buffer.byteLength(inline, "utf8"),
            mime,
          });
          retained.push(byId.get(id)!);
        }
        return { ad: item.ad, ref: id };
      });

  const parent_evidence_id = `ev_${bundle.digest}` as `ev_${string}`;
  const digest = sha256(canonicalJson({
    detail,
    parent_evidence_id,
    items,
    retained: retained.map((r) => r.id),
    tools_sha256: bundle.tools_sha256,
  }));
  return {
    detail,
    parent_evidence_id,
    items,
    retained,
    digest,
    tools_sha256: bundle.tools_sha256,
    total: items.length,
  };
}

export interface EvidencePageRequest {
  offset?: number;
  limit?: number;
}

export interface EvidencePage extends EvidenceDetailView {
  offset: number;
  limit: number;
  next_offset: number | null;
  has_more: boolean;
}

/**
 * View öğelerini ad (ve eşitlikte ref) sırasına göre sabitler; aynı view ve
 * aynı istek her zaman aynı sayfayı verir. Hatalı istek sessizce kırpılmaz.
 */
export function pageEvidenceDetail(view: EvidenceDetailView, request: EvidencePageRequest = {}): EvidencePage {
  const offset = request.offset ?? 0;
  const limit = request.limit ?? 25;
  if (!Number.isInteger(offset) || offset < 0) throw new RangeError("invalid evidence page offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new RangeError("invalid evidence page limit");
  const sorted = [...view.items].sort((a, b) =>
    a.ad < b.ad ? -1 : a.ad > b.ad ? 1 : (a.ref ?? "") < (b.ref ?? "") ? -1 : (a.ref ?? "") > (b.ref ?? "") ? 1 : 0,
  );
  if (offset > sorted.length) throw new RangeError("evidence page offset out of range");
  const next = offset + limit < sorted.length ? offset + limit : null;
  return {
    ...view,
    items: sorted.slice(offset, offset + limit),
    offset,
    limit,
    total: sorted.length,
    next_offset: next,
    has_more: next !== null,
  };
}

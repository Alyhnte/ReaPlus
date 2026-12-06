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

// Paket özeti: öğe adları + referanslar + tools_sha256 tek digest'te birleşir.
export function buildEvidenceBundle(items: EvidenceItem[], retained: RetainedEvidence[]): EvidenceBundle {
  // Önce referans bütünlüğü denetlenir, sonra özet hesaplanır.
  for (const it of items) {
    if (it.ref && !isRetainedRef(it.ref)) throw new Error(`geçersiz evidence ref: ${it.ref}`);
  }
  const tools_sha256 = buildToolsSha256();
  const body = JSON.stringify({ items, retained: retained.map((r) => r.id), tools_sha256 });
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
  failure_kind?: "invalid_request" | "integrity_mismatch" | "ok";
  retry: string | null;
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
  const body = JSON.stringify({ items: typed.items, retained: typed.retained.map((r) => r.id), tools_sha256: typed.tools_sha256 });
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
  return { ok: true, failure_kind: "ok", retry: null };
}

// Eski boolean sözleşmesi birebir korunur.
export function verifyEvidenceBundle(bundle: EvidenceBundle): boolean {
  return verifyEvidenceBundleDetailed(bundle).ok;
}

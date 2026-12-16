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
  if (Array.isArray(bundle.items)) {
    for (let i = 0; i < bundle.items.length; i++) {
      const it = bundle.items[i] as Record<string, unknown> | null;
      if (!it || typeof it !== "object" || Array.isArray(it) || typeof it.ad !== "string") {
        issues.push({ field: `items[${i}]`, reason: "item-object-with-ad-required" });
      }
    }
  }
  if (Array.isArray(bundle.retained)) {
    for (let i = 0; i < bundle.retained.length; i++) {
      const r = bundle.retained[i] as Record<string, unknown> | null;
      if (!r || typeof r !== "object" || Array.isArray(r) || typeof r.id !== "string") {
        issues.push({ field: `retained[${i}]`, reason: "retained-object-with-id-required" });
      }
    }
  }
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

// ---------------------------------------------------------------------------
// Bounded in-memory EvidenceStore with UTF-16 surrogate-pair safe byte paging (#19375)
// ---------------------------------------------------------------------------

export interface StoredEvidenceRecord {
  id: string;
  sha256: string;
  bytes: number;
  mime: string;
  content: string;
}

export interface EvidenceTextPage {
  id: string;
  mime: string;
  total_bytes: number;
  byte_offset: number;
  byte_length: number;
  next_byte_offset: number | null;
  has_more: boolean;
  text: string;
}

const MAX_STORE_ENTRIES = 128;
const MAX_STORE_BYTES = 32 * 1024 * 1024;

/** UTF-8 byte-budget slice that never splits a multi-byte char or UTF-16 surrogate pair (#19375). */
export function sliceUtf8Safe(text: string, byteOffset: number, maxBytes: number): { text: string; byteLength: number; nextByteOffset: number | null } {
  const buf = Buffer.from(text, "utf8");
  const start = Math.max(0, Math.min(byteOffset, buf.length));
  if (start >= buf.length || maxBytes <= 0) {
    return { text: "", byteLength: 0, nextByteOffset: null };
  }
  // Advance start past UTF-8 continuation bytes (10xxxxxx) if caller landed mid-codepoint.
  let safeStart = start;
  while (safeStart < buf.length && (buf[safeStart]! & 0xc0) === 0x80) safeStart++;

  let end = Math.min(buf.length, safeStart + maxBytes);
  // Walk back from end if it lands inside a multi-byte UTF-8 sequence.
  if (end < buf.length) {
    while (end > safeStart && (buf[end]! & 0xc0) === 0x80) end--;
    // Guarantee forward progress if maxBytes < 4 on a 4-byte emoji codepoint.
    if (end === safeStart) {
      let lead = buf[safeStart]!;
      let seqLen = 1;
      if ((lead & 0xf8) === 0xf0) seqLen = 4;
      else if ((lead & 0xf0) === 0xe0) seqLen = 3;
      else if ((lead & 0xe0) === 0xc0) seqLen = 2;
      end = Math.min(buf.length, safeStart + seqLen);
    }
  }
  const slice = buf.subarray(safeStart, end);
  return {
    text: slice.toString("utf8"),
    byteLength: slice.length,
    nextByteOffset: end < buf.length ? end : null,
  };
}

export class EvidenceStore {
  private readonly entries = new Map<string, StoredEvidenceRecord>();
  private totalBytes = 0;

  retain(content: string, mime = "text/plain"): StoredEvidenceRecord {
    const hash = sha256(content);
    const id = `ev_${hash}`;
    const existing = this.entries.get(id);
    if (existing) {
      // Refresh LRU position
      this.entries.delete(id);
      this.entries.set(id, existing);
      return existing;
    }
    const bytes = Buffer.byteLength(content, "utf8");
    const rec: StoredEvidenceRecord = { id, sha256: hash, bytes, mime, content };
    while (this.entries.size >= MAX_STORE_ENTRIES || (this.totalBytes + bytes > MAX_STORE_BYTES && this.entries.size > 0)) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const old = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      if (old) this.totalBytes -= old.bytes;
    }
    this.entries.set(id, rec);
    this.totalBytes += bytes;
    return rec;
  }

  get(id: string): StoredEvidenceRecord | undefined {
    return this.entries.get(id);
  }

  readPage(id: string, byteOffset = 0, maxBytes = 16 * 1024): EvidenceTextPage | null {
    const rec = this.entries.get(id);
    if (!rec) return null;
    const clampedMax = Math.min(Math.max(1, Math.trunc(maxBytes) || 16384), 256 * 1024);
    const safeOffset = Math.max(0, Math.trunc(byteOffset) || 0);
    const s = sliceUtf8Safe(rec.content, safeOffset, clampedMax);
    return {
      id: rec.id,
      mime: rec.mime,
      total_bytes: rec.bytes,
      byte_offset: safeOffset,
      byte_length: s.byteLength,
      next_byte_offset: s.nextByteOffset,
      has_more: s.nextByteOffset !== null,
      text: s.text,
    };
  }

  list(): Array<Omit<StoredEvidenceRecord, "content">> {
    return [...this.entries.values()].map(({ id, sha256: h, bytes, mime }) => ({ id, sha256: h, bytes, mime }));
  }

  clear(): void {
    this.entries.clear();
    this.totalBytes = 0;
  }
}

export const DEFAULT_EVIDENCE_STORE = new EvidenceStore();
export function retainEvidence(content: string, mime = "text/plain"): StoredEvidenceRecord {
  return DEFAULT_EVIDENCE_STORE.retain(content, mime);
}
export function readEvidencePage(id: string, byteOffset = 0, maxBytes = 16 * 1024): EvidenceTextPage | null {
  return DEFAULT_EVIDENCE_STORE.readPage(id, byteOffset, maxBytes);
}


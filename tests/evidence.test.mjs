// evidence.test.mjs: kanıt paketi build/verify + stabil tools_sha256 + ev_ öneki.
// Koş: node --test tests/evidence.test.mjs (alternatif: node tests/evidence.test.mjs)
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildEvidenceBundle,
  buildToolsSha256,
  isRetainedRef,
  verifyEvidenceBundle,
  verifyEvidenceBundleDetailed,
} from "../dist/facade/evidenceBundle.js";
import * as evidenceFacade from "../dist/facade/evidenceBundle.js";

describe("evidence bundle", () => {
  // En küçük paket kurulup doğrulanmalı (digest yeniden hesapla tutar).
  it("bundle build/verify turu geçer", () => {
    const b = buildEvidenceBundle([{ ad: "not", inline: "merhaba" }], []);
    assert.equal(typeof b.digest, "string");
    assert.equal(b.digest.length, 64);
    assert.equal(verifyEvidenceBundle(b), true);
  });

  // ev_* referanslı paket de doğrulanmalı (retained deposu yolu).
  it("ev_ referanslı paket doğrulanır", () => {
    const retained = [{ id: "ev_test123", sha256: "abc", bytes: 10, mime: "text/plain" }];
    const b = buildEvidenceBundle([{ ad: "rapor", ref: "ev_test123" }], retained);
    assert.equal(verifyEvidenceBundle(b), true);
  });

  // WP-33-A: aynı içerik, farklı anahtar sırası → aynı paket kimliği.
  it("digest anahtar sırasına bakılmaksızın kararlıdır", () => {
    const bir = buildEvidenceBundle([{ ad: "b", inline: "2" }, { ad: "a", inline: "1" }], []);
    const iki = buildEvidenceBundle([{ ad: "a", inline: "1" }, { ad: "b", inline: "2" }], []);
    assert.equal(bir.digest, iki.digest);
    assert.equal(bir.tools_sha256, iki.tools_sha256);
    assert.equal(verifyEvidenceBundle(iki), true);
    const retainedBir = [{ id: "ev_xxxx", sha256: "s", bytes: 1, mime: "text/plain" }];
    const retainedIki = [{ mime: "text/plain", bytes: 1, sha256: "s", id: "ev_xxxx" }];
    assert.equal(
      buildEvidenceBundle([{ ad: "r", ref: "ev_xxxx" }], retainedBir).digest,
      buildEvidenceBundle([{ ad: "r", ref: "ev_xxxx" }], retainedIki).digest,
    );
  });

  // tools_sha256 katalogdan türetilir ve her çağrıda aynıdır (stabil).
  it("tools_sha256 stabil ve 64 haneli", () => {
    const a = buildToolsSha256();
    const b = buildToolsSha256();
    assert.equal(a, b);
    assert.equal(a.length, 64);
  });

  // Aynı girdiye aynı tools_sha256: sıralama stabiliteyi garanti eder.
  it("aynı kimlik listesi aynı hash'i verir", () => {
    const a = buildToolsSha256(["b", "a", "c"]);
    const b = buildToolsSha256(["c", "b", "a"]);
    assert.equal(a, b);
  });

  // ev_ öneki koruması: doğru önek geçer, çıplak ad elenir.
  it("ev_ öneki doğru ayrılır", () => {
    assert.equal(isRetainedRef("ev_9f2c41"), true);
    assert.equal(isRetainedRef("rapor-1"), false);
    assert.equal(isRetainedRef("ev_"), false);
  });

  // Yanlış referans pakete girmeden elenmeli (erken hata).
  it("geçersiz ref build'i patlatır", () => {
    assert.throws(() => buildEvidenceBundle([{ ad: "x", ref: "yanlis" }], []), /geçersiz evidence ref/);
  });

  // Kurcalanmış digest doğrulamadan geçmemeli (bütünlük kapısı).
  it("kurcalanmış paket verify'den geçemez", () => {
    const b = buildEvidenceBundle([{ ad: "not", inline: "orijinal" }], []);
    const sahte = { ...b, items: [{ ad: "not", inline: "kurcalandı" }] };
    assert.equal(verifyEvidenceBundle(sahte), false);
  });
});

describe("typed evidence verification envelope", () => {
  it("wrong-kind input is invalid_request with a field-level issue", () => {
    const r = verifyEvidenceBundleDetailed({ target: { kind: "file" }, execution: {} });
    assert.equal(r.ok, false);
    assert.equal(r.code, "invalid_request");
    assert.equal(r.details.reason, "wrong-kind");
    assert.ok(r.details.issues[0].field.length > 0);
    assert.equal(r.failure_kind, "invalid_request");
    assert.equal(r.retry, null);
  });

  it("tampering is integrity_mismatch, not wrong-kind", () => {
    const b = buildEvidenceBundle([{ ad: "not", inline: "orijinal" }], []);
    const sahte = { ...b, items: [{ ad: "not", inline: "kurcalandı" }] };
    const r = verifyEvidenceBundleDetailed(sahte);
    assert.equal(r.ok, false);
    assert.equal(r.code, "integrity_mismatch");
    assert.equal(r.details.reason, "digest-mismatch");
    assert.equal(verifyEvidenceBundle(b), true, "boolean helper stays compatible");
  });
});

describe("WP-29-A retained evidence identity, detail and paging", () => {
  it("evidence_id is content-addressed and stable under key order", () => {
    const a = evidenceFacade.evidenceIdOf({ b: 2, a: 1 });
    const b = evidenceFacade.evidenceIdOf({ a: 1, b: 2 });
    assert.equal(a, b);
    assert.match(a, /^ev_[0-9a-f]{64}$/);
    assert.equal(evidenceFacade.isRetainedRef(a), true);
    assert.notEqual(a, evidenceFacade.evidenceIdOf({ a: 1, b: 3 }));
  });

  it("summary detail retains inline values as ev_ records", () => {
    const bundle = buildEvidenceBundle([{ ad: "b", inline: "two" }, { ad: "a", inline: "one" }], []);
    const view = evidenceFacade.selectEvidenceDetail(bundle, "summary");
    assert.equal(view.detail, "summary");
    assert.equal(view.parent_evidence_id, `ev_${bundle.digest}`);
    assert.equal(view.items.length, 2);
    assert.ok(view.items.every((item) => typeof item.ref === "string" && item.inline === undefined));
    assert.equal(view.retained.length, 2);
    assert.equal(verifyEvidenceBundle(bundle), true, "the original bundle stays verifiable");
  });

  it("complete detail keeps inline values and summary is the default selector", () => {
    const bundle = buildEvidenceBundle([{ ad: "x", inline: "value" }], []);
    const complete = evidenceFacade.selectEvidenceDetail(bundle, "complete");
    assert.equal(complete.detail, "complete");
    assert.equal(complete.items[0].inline, "value");
    assert.equal(evidenceFacade.selectEvidenceDetail(bundle).detail, "summary");
  });

  it("paging is stable, bounded and reports the next offset", () => {
    const bundle = buildEvidenceBundle(["d", "c", "b", "a"].map((ad) => ({ ad, inline: ad })), []);
    const view = evidenceFacade.selectEvidenceDetail(bundle, "complete");
    const first = evidenceFacade.pageEvidenceDetail(view, { offset: 0, limit: 2 });
    assert.deepEqual(first.items.map((item) => item.ad), ["a", "b"]);
    assert.equal(first.total, 4);
    assert.equal(first.next_offset, 2);
    assert.equal(first.has_more, true);
    const second = evidenceFacade.pageEvidenceDetail(view, { offset: 2, limit: 2 });
    assert.deepEqual(second.items.map((item) => item.ad), ["c", "d"]);
    assert.equal(second.next_offset, null);
    assert.equal(second.has_more, false);
    assert.deepEqual(evidenceFacade.pageEvidenceDetail(view, { limit: 2 }), first);
  });

  it("invalid paging is rejected, not silently clamped", () => {
    const bundle = buildEvidenceBundle([{ ad: "x", inline: "v" }], []);
    const view = evidenceFacade.selectEvidenceDetail(bundle, "complete");
    assert.throws(() => evidenceFacade.pageEvidenceDetail(view, { offset: -1 }), /invalid evidence page offset/);
    assert.throws(() => evidenceFacade.pageEvidenceDetail(view, { limit: 0 }), /invalid evidence page limit/);
    assert.throws(() => evidenceFacade.pageEvidenceDetail(view, { limit: 1001 }), /invalid evidence page limit/);
    assert.throws(() => evidenceFacade.pageEvidenceDetail(view, { offset: 9 }), /evidence page offset out of range/);
  });
});

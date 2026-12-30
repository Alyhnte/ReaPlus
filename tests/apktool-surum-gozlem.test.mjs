// apktool-surum-gozlem.test.mjs: Apktool sürüm satırı GÖZLEM yüzeyi (node:test).
// Sürüm kanıt değil gözlemdir: ham satır saklanır, sayısal çekirdek yalnız
// desene uyuyorsa çıkarılır; bozuk/boş satırda alan ÜRETİLMEZ (uydurma yok).
// apktool kurulumu gerekmez: saf fonksiyon + fixture satırları (köprü testi
// kurulu değilse kapı dalını doğrular).
// Koş: npm run build sonrası `node --test tests/apktool-surum-gozlem.test.mjs`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  apktoolSurumGozlem,
  reaplus_apktool_info,
  reaplus_apktool_caps,
  reaplus_apktool_resources,
} from "../dist/rea-domains/android/ApktoolBridge.js";
import { reaToolMetadata } from "../dist/server/toolMetadata.js";

// (a) Düz sürüm: ham satır aynen, sayısal çekirdek birebir.
test("gözlem: '2.9.3' düz satırda ham + sayısal çekirdek verir", () => {
  assert.deepEqual(apktoolSurumGozlem("2.9.3"), { ham: "2.9.3", sayisal: "2.9.3" });
});

// (b) Ön-sürüm: sayısal çekirdek ayrışır, ham satır bozulmaz.
test("gözlem: '2.10.0-rc1' ön-sürümünde sayısal çekirdek '2.10.0'", () => {
  assert.deepEqual(apktoolSurumGozlem("2.10.0-rc1"), { ham: "2.10.0-rc1", sayisal: "2.10.0" });
});

// (c) İki-parçalı sürüm de geçerlidir (desen dayatması yok).
test("gözlem: iki-parçalı '2.9' satırı da gözlemdir", () => {
  assert.deepEqual(apktoolSurumGozlem("2.9"), { ham: "2.9", sayisal: "2.9" });
});

// (d) Kırpma: CRLF/BOM/baş-son boşluk launcher çıktısından temizlenir.
test("gözlem: kırpma CRLF/BOM/boşluğu temizler", () => {
  assert.deepEqual(apktoolSurumGozlem("  2.12.0\r\n"), { ham: "2.12.0", sayisal: "2.12.0" });
  assert.deepEqual(apktoolSurumGozlem("\uFEFF2.12.0"), { ham: "2.12.0", sayisal: "2.12.0" });
});

// (e) Bozuk/ilgisiz çıktıda alan yok: sessizce undefined (uydurma yok).
test("gözlem: bozuk çıktıda undefined (uydurma yok)", () => {
  const bozuklar = [
    "",
    "   ",
    "apktool: command not found",
    "Usage: apktool [-v|--version]",
    "Press any key to continue . . .",
    "WARNING: apktool 2.9.3 bulunamadi",
    "2.9.3 (lisansli)",
    "2.9.3\n2.10.0",
    "surum=2.9.3",
  ];
  for (const satir of bozuklar) {
    assert.equal(apktoolSurumGozlem(satir), undefined, `beklenmeyen gözlem: ${JSON.stringify(satir)}`);
  }
  assert.equal(apktoolSurumGozlem(undefined), undefined);
  assert.equal(apktoolSurumGozlem(null), undefined);
});

// (f) Şekil sözleşmesi: yalnız ham+sayisal; kanıt/evidence statüsü ASLA yok.
test("gözlem şekli: yalnız ham+sayisal, kanıt statü alanı yok", () => {
  const g = apktoolSurumGozlem("2.9.3");
  assert.deepEqual(Object.keys(g).sort(), ["ham", "sayisal"]);
  for (const yasak of ["kanit", "evidence", "status", "durum"]) {
    assert.ok(!(yasak in g), `gözlemde ${yasak} alanı olmamalı`);
  }
});

// (g) outputSchema additive: surumGozlem opsiyonel alan olarak kabul edilir,
// alan yokken de eski başarı şekli geçerli kalır.
test("outputSchema: surumGozlem opsiyonel; eski şekil bozulmaz", () => {
  const infoMeta = reaToolMetadata("reaplus_apktool_info");
  assert.ok(infoMeta?.outputSchema, "reaplus_apktool_info outputSchema almali");
  const infoAlanlar = Object.keys(infoMeta.outputSchema.shape);
  assert.ok(infoAlanlar.includes("surumGozlem"), "info şemasında surumGozlem olmalı");
  const infoDolu = infoMeta.outputSchema.parse({
    ok: true, arac: "reaplus_apktool_info", surum: "2.12.0",
    surumGozlem: { ham: "2.12.0", sayisal: "2.12.0" },
  });
  assert.equal(infoDolu.surumGozlem.ham, "2.12.0");
  const infoEski = infoMeta.outputSchema.parse({ ok: true, arac: "reaplus_apktool_info", surum: "2.12.0" });
  assert.equal(infoEski.surumGozlem, undefined);

  const capsMeta = reaToolMetadata("reaplus_apktool_caps");
  assert.ok(capsMeta?.outputSchema, "reaplus_apktool_caps outputSchema almali");
  const capsAlanlar = Object.keys(capsMeta.outputSchema.shape);
  assert.ok(capsAlanlar.includes("surumGozlem"), "caps şemasında surumGozlem olmalı");
  const capsDolu = capsMeta.outputSchema.parse({
    ok: true, arac: "reaplus_apktool_caps", apktool: "2.12.0", aapt2: null, aapt2Tamam: false,
    surumGozlem: { ham: "2.12.0" },
  });
  assert.equal(capsDolu.surumGozlem.ham, "2.12.0");
  const capsEski = capsMeta.outputSchema.parse({
    ok: true, arac: "reaplus_apktool_caps", apktool: "2.12.0", aapt2: "x", aapt2Tamam: true,
  });
  assert.equal(capsEski.surumGozlem, undefined);
});

// (h) Köprü entegrasyonu: alan ancak saf fonksiyon derse üretilir; apktool
// kurulu değilse kapı sözleşmesi (capability_unsupported) hiç değişmez.
test("köprü: surumGozlem saf fonksiyonla birebir; kurulum yoksa kapı korunur", () => {
  const info = reaplus_apktool_info();
  if (!info.ok) {
    assert.equal(info.code, "capability_unsupported");
    assert.ok(!("surumGozlem" in info));
  } else {
    assert.deepEqual(info.surumGozlem ?? undefined, apktoolSurumGozlem(info.surum));
    assert.ok(!("kanit" in (info.surumGozlem ?? {})));
  }

  const caps = reaplus_apktool_caps();
  if (!caps.ok) {
    assert.equal(caps.code, "capability_unsupported");
    assert.ok(!("surumGozlem" in caps));
  } else {
    assert.deepEqual(caps.surumGozlem ?? undefined, apktoolSurumGozlem(caps.apktool));
  }
});

// WP-32-D: decode edilmiş proje dizininden yerel (locale) kaynak tabloları.
function decodeProjesi() {
  const dir = mkdtempSync(join(tmpdir(), "rea-apktool-res-"));
  const xml = (ad) => `<resources><string name="${ad}">${ad}</string><color name="renk_${ad}">#fff</color></resources>`;
  for (const [klasor, ad] of [["values", "varsayilan"], ["values-tr", "turkce"], ["values-de", "almanca"]]) {
    const p = join(dir, "res", klasor);
    mkdirSync(p, { recursive: true });
    writeFileSync(join(p, "strings.xml"), xml(ad));
  }
  return dir;
}

test("reaplus_apktool_resources: locale tabloları sayfalı listelenir", () => {
  const proje = decodeProjesi();
  try {
    const r = reaplus_apktool_resources(proje);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.tool, "reaplus_apktool_resources");
    assert.deepEqual(r.details.locales.map((l) => l.locale), ["default", "de", "tr"]);
    assert.ok(r.details.locales.every((l) => l.kayitlar.length === 2));
    assert.equal(r.details.page.total, 3);
    assert.equal(r.details.page.next_offset, null);
  } finally {
    rmSync(proje, { recursive: true, force: true });
  }
});

test("reaplus_apktool_resources: locale seçimi ve limit/truncated", () => {
  const proje = decodeProjesi();
  try {
    const secili = reaplus_apktool_resources(proje, { locale: "tr" });
    assert.equal(secili.ok, true);
    assert.deepEqual(secili.details.locales.map((l) => l.locale), ["tr"]);
    const r = reaplus_apktool_resources(proje, { offset: 0, limit: 1 });
    assert.equal(r.details.locales.length, 1);
    assert.equal(r.details.page.next_offset, 1);
    assert.equal(r.details.truncated.locales, true);
    assert.equal(reaplus_apktool_resources(proje, { offset: -1 }).ok, false);
  } finally {
    rmSync(proje, { recursive: true, force: true });
  }
});

test("reaplus_apktool_resources: proje/res yoksa capability_unsupported", () => {
  assert.equal(reaplus_apktool_resources(join(tmpdir(), "rea-apktool-res-yok-12345")).ok, false);
  const bos = mkdtempSync(join(tmpdir(), "rea-apktool-res-bos-"));
  assert.equal(reaplus_apktool_resources(bos).ok, false);
  rmSync(bos, { recursive: true, force: true });
});

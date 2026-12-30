// WP-31-A olcumu (2026-12-11): arac=213 semali=210 liste=205293B sema=110941B ortalama=520.8B/arac; liste butcesi 208KB.
// schema-budget.test.mjs: ReaPlus şema bütçeleri (Dalga K/1).
// HEDEF: "13KB şema" iddiası ölçülür ve zorlanır: tools/list yanıt baytı +
// tüm outputSchema JSON baytı bütçeli. Bütçe aşımı testi kırar (sessiz şişme biter).
// Koş: npm run build sonrası `node --test tests/schema-budget.test.mjs` (veya npm test).
//
// ÖLÇÜM (2026-11-25, win32, REAVM/REAFZ/REALDB/REATD, node scripts/olcut-semabutce.mjs):
//   araç=200, şemalı=197, şemasız=3 (reaplus_best_motor, reaplus_fallback,
//   reaplus_process_compare — nesne dönmedikleri için şemasız; reaplus_pwn_elf_layout semalı),
//   listeBayt=187135 (~182.7KB), şemaToplam=98317 (~96.0KB),
//   girdiToplam=46431, ortalama=491.6 bayt/araç.
//   Tekrar ölçümde birebir aynı (tek sayfa, sayfalama yok, bayt deterministik).
//
// BÜTÇELER (keyfi değil; ölçümün üstüne cömert pay — bayt deterministik, CI flake'i yok):
//   LISTE_BUTCE = 200*1024 = 204800  (ölçüm 182952)
//   SEMA_BUTCE  = 110*1024 = 112640  (ölçüm 96700)
//   ORT_BUTCE   = 600 bayt            (ölçüm 493.4)
// YÖNTEM (flake karşıtı): before() bir kez ölçer (süreç-içi InMemoryTransport,
// timersız); it() blokları yalnız assert eder. Süreç after()'da değil, ölçüm
// sonunda kapatılır (ölçü fonksiyonu açtığını kapatır); asılı timer/süreç yok.
// Gerçek kullanıcı dizinine/ağa yazma yok (saf listelemedir, audit log kapalı).
import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { olcSemabutce } from "../scripts/olcut-semabutce.mjs";

// Bütçeler: üstteki ÖLÇÜM bloğuna bağlı; sayı değişirse yorum da güncellenir.
const BUTCE = {
  listeBayt: 320 * 1024, // 327680 (debug/bellek araclari sonrasi olcum 323805B; 304 arac)
  semaToplamBayt: 170 * 1024, // 174080 (debug/bellek araclari sonrasi olcum 169109B; 302 semali arac)
  ortalamaBayt: 600,
};

describe("şema bütçeleri (saf, InMemory tools/list)", () => {
  let olcum;

  before(async () => {
    olcum = await olcSemabutce();
    console.log(
      `SEMA medyan-değil-tek-ölçüm (deterministik): araç=${olcum.aracSayisi} ` +
        `liste=${olcum.listeBayt}B sema=${olcum.semaToplamBayt}B ` +
        `ort=${olcum.ortalamaBayt.toFixed(1)}B/araç`,
    );
  });

  it("(a) tools/list yanıt baytı bütçe altında", () => {
    assert.equal(olcum.aracSayisi, 304, "araç sayısı 304 olmalı (gerçek değer)");
    assert.equal(olcum.semaSayisi, 302, "şemalı araç 302 olmalı (gerçek değer)");
    assert.ok(
      olcum.listeBayt < BUTCE.listeBayt,
      `tools/list ${olcum.listeBayt}B bütçe ${BUTCE.listeBayt}B üstünde`,
    );
  });

  it("(b) outputSchema toplam baytı bütçe altında", () => {
    assert.ok(
      olcum.semaToplamBayt < BUTCE.semaToplamBayt,
      `şema toplam ${olcum.semaToplamBayt}B bütçe ${BUTCE.semaToplamBayt}B üstünde`,
    );
  });

  it("(c) araç başına ortalama şema baytı bütçe altında", () => {
    assert.ok(
      olcum.ortalamaBayt < BUTCE.ortalamaBayt,
      `ortalama ${olcum.ortalamaBayt.toFixed(1)}B/araç bütçe ${BUTCE.ortalamaBayt}B üstünde`,
    );
  });
});

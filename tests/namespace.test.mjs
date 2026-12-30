// rea-plus ad-alanı testi: qualifyReaTool prefix kuralını kilitler.
// Çalıştırma: node tests/namespace.test.mjs (başarıda exit 0, hatada exit 1).
import {
  FROZEN_CONDUIT_TOOLS,
  assertNoCollision,
  qualifyReaTool,
} from "../dist/facade/toolNamespace.js";

// Basit assert: koşul tutmazsa Türkçe mesajla patlat.
function assert(kosul, mesaj) {
  if (!kosul) throw new Error(mesaj);
}

// Beklenen eşleşme tablosu; çıplak ad asla dönmemeli.
const ornekler = [
  ["health", "reaplus_health"],
  ["disassemble", "reaplus_disassemble"],
];

try {
  // Dondurulmuş listedeki her ad reaplus_ prefixi almalı.
  for (const [girdi, beklenen] of ornekler) {
    assert(qualifyReaTool(girdi) === beklenen, `${girdi} -> ${beklenen} olmalı`);
  }
  // reaplus_ ile başlayan rea aracı aynen kalır, iki kez prefixlenmez.
  assert(qualifyReaTool("reaplus_evm_selector") === "reaplus_evm_selector", "rea adı değişmemeli");
  // Bilinmeyen çıplak ad da aynen kalır; kural yalnız frozen listeyi kapsar.
  assert(qualifyReaTool("reaplus_wasm_decode") === "reaplus_wasm_decode", "rea decode adı değişmemeli");
  // Çakışma yok: frozen prefixli adlar + rea adları tek kümede durur.
  const tumu = [...FROZEN_CONDUIT_TOOLS.map(qualifyReaTool), "reaplus_evm_selector", "reaplus_wasm_decode"];
  assertNoCollision(tumu);
  // Negatif yol: aynı ad iki kez geçerse collision hatası vermeli.
  let yakalandi = false;
  try {
    assertNoCollision(["reaplus_health", "reaplus_health"]);
  } catch {
    yakalandi = true;
  }
  assert(yakalandi, "çift ad collision vermeli");
  // Özet satırları başarı kanıtı olarak konsola yazılır.
  console.log("OK: health->reaplus_health disassemble->reaplus_disassemble");
  console.log("OK: reaplus_evm_selector prefixsiz aynen kalır, collision kilitli");
  process.exit(0);
} catch (hata) {
  // Hata Türkçe mesajla stderr'e düşer, süreç 1 ile biter.
  console.error(`FAIL: ${hata instanceof Error ? hata.message : String(hata)}`);
  process.exit(1);
}

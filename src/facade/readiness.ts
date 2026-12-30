// readiness: kanıt hazırlık skoru + kapsama oranı (saf TS, yürütme yok).
// Hazır kuralı: fonksiyon>=1, problem=0, bilinmeyen<=2 ise hazır.
// Skor: 100 - cezalar (fonksiyon yoksa -60, problem başına -30, fazla bilinmeyen başına -10).
// Seviye: kural tutarsa hazir, tutmazsa skor>=50 kismi, altı eksik.
import { verifyEvidenceBundle, type EvidenceBundle } from "./evidenceBundle.js";

export type HazirlikSeviye = "hazir" | "kismi" | "eksik";
export type HazirlikSonuc =
  | { ok: true; arac: string; skor: number; seviye: HazirlikSeviye; eksik: string[] }
  | { ok: false; code: "capability_unsupported"; neden: string };
export type KapsamaSonuc =
  | { ok: true; arac: string; oran: number; kalan: number }
  | { ok: false; code: "capability_unsupported"; neden: string };
// Kapı sonucu: bozuk/boş girdi için tek tip hata (sahte skor yok).
function kapi(neden: string): HazirlikSonuc {
  return { ok: false, code: "capability_unsupported", neden };
}
// Kanıt sayıları: negatif ya da sayı-dışı değer elenir.
function sayiMi(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0 && Number.isInteger(v);
}
// Sayılar elle verilmediyse kanıt paketinden ya da obligation defterinden türetilir.
function turet(o: Record<string, unknown>): Record<string, unknown> {
  const links = o["links"];
  if (Array.isArray(links)) {
    const say = (f: (l: { durum?: string; test?: string }) => boolean) => links.filter((l) => f(l as { durum?: string; test?: string })).length;
    return { fonksiyonlar: say((l) => l.durum !== "açık"), problemler: say((l) => l.durum === "açık"), bilinmeyenler: say((l) => l.durum !== "açık" && !l.test) };
  }
  if (Array.isArray(o["items"]) && typeof o["digest"] === "string") {
    const items = o["items"] as Array<{ ref?: string }>;
    return { fonksiyonlar: items.length, problemler: verifyEvidenceBundle(o as unknown as EvidenceBundle) ? 0 : 1, bilinmeyenler: items.filter((i) => !i?.ref).length };
  }
  return o;
}

// Kanıt JSON'undan 0-100 skor + seviye + eksik listesi üretir.
export function reaplus_readiness(kanitJson: string): HazirlikSonuc {
  let k: unknown;
  try { k = JSON.parse(kanitJson); } catch { return kapi("geçersiz kanıt JSON"); }
  if (k === null || typeof k !== "object") return kapi("geçersiz kanıt JSON");
  const o = turet(k as Record<string, unknown>);
  const f = o["fonksiyonlar"] ?? o["fonksiyon"];
  const p = o["problemler"] ?? o["problem"];
  const b = o["bilinmeyenler"] ?? o["bilinmeyen"];
  if (!sayiMi(f) || !sayiMi(p) || !sayiMi(b)) return kapi("kanıt sayıları gerekli (fonksiyonlar, problemler, bilinmeyenler)");
  let skor = 100;
  const eksik: string[] = [];
  if (f < 1) { skor -= 60; eksik.push("fonksiyon yok"); }
  if (p > 0) { skor -= Math.min(90, p * 30); eksik.push(`${p} problem var`); }
  if (b > 2) { skor -= (b - 2) * 10; eksik.push(`bilinmeyen fazla: ${b}`); }
  skor = Math.max(0, Math.min(100, skor));
  const hazir = f >= 1 && p === 0 && b <= 2;
  const seviye: HazirlikSeviye = hazir ? "hazir" : skor >= 50 ? "kismi" : "eksik";
  return { ok: true, arac: "reaplus_readiness", skor, seviye, eksik };
}
// Kapsama: incelenen/toplam oranı (0..1, iki ondalık) + kalan iş sayısı.
export function reaplus_coverage(incelenen: number, toplam: number): KapsamaSonuc {
  if (!Number.isInteger(incelenen) || !Number.isInteger(toplam)) return { ok: false, code: "capability_unsupported", neden: "tamsayı gerekli" };
  if (toplam <= 0 || incelenen < 0 || incelenen > toplam) return { ok: false, code: "capability_unsupported", neden: "aralık dışı (0<=incelenen<=toplam, toplam>0)" };
  const oran = Math.round((incelenen / toplam) * 100) / 100;
  return { ok: true, arac: "reaplus_coverage", oran, kalan: toplam - incelenen };
}

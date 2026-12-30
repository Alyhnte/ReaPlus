// rea-domains/browser: depolama + konsol derinliği (gerçek chromium)
// data: URL ile offline test edilir; her çağrıda browser kapatılır (sızıntı yok).
import { tarayiciAc, type TarayiciOturumu } from "./session.js";

export type ReaBrDerinlikSonuç =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

// Üst sınır: tek sayfa bekleyişi 30sn'yi geçmez.
const DERİNLİK_ZAMAN_AŞIMI = 30_000;

// URL kapısı: yalnızca data/http/https kabul edilir.
function gecerliUrl(url: string): boolean {
  if (!url || typeof url !== "string") return false;
  try {
    const u = new URL(url);
    return u.protocol === "data:" || u.protocol === "http:" || u.protocol === "https:";
  } catch { return false; }
}

// localStorage okuma betiği: opak origin'de (data:) hata yerine {} döner.
const DEPO_BETİĞİ = "(() => { try { const o = {}; for (let i = 0; i < window.localStorage.length; i++) { const k = window.localStorage.key(i); if (k) o[k] = window.localStorage.getItem(k); } return o; } catch (e) { return {}; } })()";

// Depolama dökümü: context çerezleri + sayfa localStorage (gerçek chromium).
/** Keeps names and lengths; session tokens do not belong in a transcript. */
export const maskValue = (v: string | null): string | null => (v === null ? null : v.length <= 4 ? "****" : `${v.slice(0, 2)}…(${v.length} chars)`);

export async function reaplus_storage_dump(url: string, mask = true): Promise<ReaBrDerinlikSonuç> {
  if (!gecerliUrl(url)) return { ok: false, code: "capability_unsupported", reason: `gecersiz url: ${url}` };
  let oturum: TarayiciOturumu | null = null;
  try {
    oturum = await tarayiciAc();
    const { context: ctx, page } = oturum;
    await page.goto(url, { timeout: DERİNLİK_ZAMAN_AŞIMI, waitUntil: "domcontentloaded" });
    const cookies = await ctx.cookies(); // gerçek çerez listesi
    const depo = (await page.evaluate(DEPO_BETİĞİ)) as Record<string, string | null>;
    return { ok: true, tool: "reaplus_storage_dump", summary: `${cookies.length} çerez, ${Object.keys(depo).length} depo girdisi`, details: {
      cookies: mask ? cookies.map((c) => ({ ...c, value: maskValue(c.value) })) : cookies,
      localStorage: mask ? Object.fromEntries(Object.entries(depo).map(([k, v]) => [k, maskValue(v)])) : depo,
    } };
  } catch (e) { return { ok: false, code: "capability_unsupported", reason: `depo okunamadı: ${(e as Error).message}` }; }
  finally { await oturum?.close(); }
}

// Konsol yakalama: sayfa sure_ms boyunca dinlenir, tip+metin toplanır.
export async function reaplus_console_yakala(url: string, sure_ms = 1000): Promise<ReaBrDerinlikSonuç> {
  if (!gecerliUrl(url)) return { ok: false, code: "capability_unsupported", reason: `gecersiz url: ${url}` };
  if (!Number.isFinite(sure_ms) || sure_ms < 0 || sure_ms > DERİNLİK_ZAMAN_AŞIMI) return { ok: false, code: "capability_unsupported", reason: `sure_ms aralık dışı: ${sure_ms}` };
  let oturum: TarayiciOturumu | null = null;
  const iletiler: Array<{ tip: string; metin: string }> = [];
  try {
    oturum = await tarayiciAc();
    const page = oturum.page;
    page.on("console", (m) => { iletiler.push({ tip: m.type(), metin: m.text() }); }); // gerçek konsol akışı
    await page.goto(url, { timeout: DERİNLİK_ZAMAN_AŞIMI, waitUntil: "domcontentloaded" });
    await page.waitForTimeout(Math.min(sure_ms, DERİNLİK_ZAMAN_AŞIMI)); // betiklerin çalışması beklenir
    return { ok: true, tool: "reaplus_console_yakala", summary: `${iletiler.length} konsol iletisi (${sure_ms}ms)`, details: { mesajlar: iletiler, sure_ms } };
  } catch (e) { return { ok: false, code: "capability_unsupported", reason: `konsol yakalanamadı: ${(e as Error).message}` }; }
  finally { await oturum?.close(); }
}

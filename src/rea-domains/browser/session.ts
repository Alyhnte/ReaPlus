// Tek tarayıcı açma noktası. REA_CDP_URL tanımlıysa o tarayıcıya BAĞLANILIR (yalnız
// açtığımız bağlam kapatılır); değilse yerel headless Chromium, GPU kapalı başlatılır.
// Playwright opsiyonel bağımlılıktır: paket yoksa çağıran dürüst hata döner.
import { existsSync } from "node:fs";

type Playwright = typeof import("playwright");

export const HEADLESS_ARGS = ["--disable-gpu"];

export async function tarayiciAc() {
  const pw: Playwright = await import("playwright");
  const cdp = process.env.REA_CDP_URL?.trim();
  const browser = cdp
    ? await pw.chromium.connectOverCDP(cdp, { timeout: 15_000 })
    : await pw.chromium.launch({ headless: true, args: HEADLESS_ARGS });
  const context = await browser.newContext();
  const page = await context.newPage();
  return {
    context,
    page,
    cdp: Boolean(cdp),
    async close() {
      try { await context.close(); } catch { /* kapalı */ }
      // CDP bağlantısında close() yalnız bağlantıyı bırakır; uzak tarayıcı açık kalır.
      try { await browser.close(); } catch { /* kapalı */ }
    },
  };
}
export type TarayiciOturumu = Awaited<ReturnType<typeof tarayiciAc>>;

// Yerel Chromium kurulu mu (indirme yapmaz). Headless koşu ayrı "headless shell"
// ikilisini kullanır: tam Chromium olmadan yalnız o da yeterlidir.
export async function chromiumKurulu(): Promise<boolean> {
  try {
    const pw: Playwright = await import("playwright");
    const tam = pw.chromium.executablePath();
    return existsSync(tam) || existsSync(tam.replace(/chromium-(\d+)[\\/].*$/, "chromium_headless_shell-$1"));
  } catch {
    return false;
  }
}

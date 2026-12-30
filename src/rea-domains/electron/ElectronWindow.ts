// BrowserWindow kurucu secenekleri: Electron acik dokumanindaki anahtar tablosu.
// https://www.electronjs.org/docs/latest/api/browser-window
// Anahtar siniflandirilir; pencere acilmaz.
export const ELECTRON_WINDOW_TOOLS = ["reaplus_electron_window"] as const;

export const BROWSER_WINDOW_OPTIONS: readonly string[] = [
  "width",
  "height",
  "x",
  "y",
  "useContentSize",
  "center",
  "minWidth",
  "minHeight",
  "maxWidth",
  "maxHeight",
  "resizable",
  "movable",
  "minimizable",
  "maximizable",
  "closable",
  "focusable",
  "alwaysOnTop",
  "fullscreen",
  "fullscreenable",
  "simpleFullscreen",
  "skipTaskbar",
  "hiddenInMissionControl",
  "kiosk",
  "title",
  "icon",
  "show",
  "paintWhenInitiallyHidden",
  "frame",
  "parent",
  "modal",
  "acceptFirstMouse",
  "disableAutoHideCursor",
  "autoHideMenuBar",
  "enableLargerThanScreen",
  "backgroundColor",
  "hasShadow",
  "opacity",
  "darkTheme",
  "transparent",
  "type",
  "visualEffectState",
  "titleBarStyle",
  "titleBarOverlay",
  "trafficLightPosition",
  "roundedCorners",
  "thickFrame",
  "vibrancy",
  "backgroundMaterial",
  "zoomToPageWidth",
  "tabbingIdentifier",
  "webPreferences",
  "shadow",
  "accentColor",
];

const BILINEN = new Set(BROWSER_WINDOW_OPTIONS);

// Güvenli varsayılandan sapan webPreferences değerleri (Electron güvenlik kılavuzu).
const RISKLI: [string, boolean, "high" | "medium", string][] = [
  ["nodeIntegration", true, "high", "renderer içeriği Node API'lerine erişir (XSS -> RCE)"],
  ["contextIsolation", false, "high", "sayfa betikleri preload ve Electron iç nesneleriyle aynı bağlamda çalışır"],
  ["sandbox", false, "medium", "renderer süreci OS sandbox'ı olmadan çalışır"],
  ["webSecurity", false, "high", "same-origin politikası kapalı"],
  ["allowRunningInsecureContent", true, "high", "HTTPS sayfada HTTP betiği çalışır"],
  ["nodeIntegrationInWorker", true, "high", "web worker'lar Node API'lerine erişir"],
  ["nodeIntegrationInSubFrames", true, "high", "alt çerçevelerde preload/Node etkin"],
  ["enableRemoteModule", true, "high", "remote modülü ana süreç nesnelerini açar"],
  ["webviewTag", true, "medium", "<webview> ile yeni ayrıcalıklı görünüm açılabilir"],
  ["experimentalFeatures", true, "medium", "deneysel Chromium özellikleri açık"],
];

type Engel = { ok: false; code: "capability_unsupported"; neden: string };
const engel = (neden: string): Engel => ({ ok: false, code: "capability_unsupported", neden });

function duzNesne(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const p = Object.getPrototypeOf(v) as unknown;
  return p === Object.prototype || p === null;
}

export function reaplus_electron_window(text: string) {
  if (!text || !text.trim()) return engel("BrowserWindow JSON yok");
  let v: unknown;
  try { v = JSON.parse(text); } catch { return engel("BrowserWindow JSON değil"); }
  if (!duzNesne(v)) return engel("BrowserWindow seçenekleri nesne değil");
  const bilinen: string[] = [];
  const bilinmeyen: string[] = [];
  for (const anahtar of Object.keys(v)) {
    if (BILINEN.has(anahtar)) bilinen.push(anahtar);
    else bilinmeyen.push(anahtar);
  }
  const tercihler = duzNesne(v.webPreferences) ? v.webPreferences : {};
  const uyarilar = RISKLI.filter(([ad, deger]) => tercihler[ad] === deger)
    .map(([ad, deger, siddet, neden]) => ({ anahtar: `webPreferences.${ad}`, deger, siddet, neden }));
  bilinen.sort();
  bilinmeyen.sort();
  return {
    ok: true as const,
    arac: "reaplus_electron_window" as const,
    bilinen,
    bilinmeyen,
    uyarilar,
    calisiyor: false as const,
  };
}

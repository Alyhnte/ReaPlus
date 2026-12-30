// rea-domains/firmware-browser: gerçek tarayıcı kapısı (CDP/Playwright).
// REA_CDP_URL yoksa `npx playwright --version` ile kurulum doğrulanır.
import { execSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { comparePngScreenshots, type ScreenshotDiffOptions } from "../re-workbench/AppEcosystemIntel.js";
// Playwright opsiyonel bağımlılık: paket kurulumunda yoksa sunucu yine açılır,
// tarayıcı araçları kapıdan döner. Bu yüzden statik import yerine tembel shim.
type Chromium = (typeof import("playwright"))["chromium"];
const chromium = {
  async launch(...args: Parameters<Chromium["launch"]>) {
    const pw = await import("playwright");
    return pw.chromium.launch(...args);
  },
};
export type ReaBrResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: string; reason: string; details?: unknown };
// Senaryo adımı: goto/click/type/wait sırayla GERÇEKTEN çalıştırılır (sahte başarı yok).
export type BrowserScenarioStep = { action: string; target?: string; value?: string; ms?: number };
// MCP girdisi: düz dizi ya da dryRun bayraklı zarf (kayıt yeri değişmeden çalışır).
export type BrowserScenarioInput = BrowserScenarioStep[] | { steps: BrowserScenarioStep[]; dryRun?: boolean };
// Enjekte edilebilir tarayıcı arkayüzü: testler sahte backend verir, ürün gerçek
// chromium kullanır. Metotlar kanıt değeri döner, patlarsa hata fırlatır.
export type ScenarioBackend = {
  goto(url: string): Promise<unknown>;
  click(selector: string): Promise<unknown>;
  type(selector: string, text: string): Promise<unknown>;
  wait(ms: number): Promise<unknown>;
  close?(): Promise<void>;
};
export type ScenarioOptions = { backend?: ScenarioBackend | null; dryRun?: boolean };
export type ScenarioStepResult = {
  sira: number; action: string; target?: string;
  ok: boolean; durum: "ok" | "hata" | "calismadi";
  kanit?: unknown; hata?: string;
};
// Playwright sürümünü gerçekten sorgular, yoksa null döner.
function playwrightVer(): string | null {
  try {
    const out = execSync("npx playwright --version", { stdio: "pipe", timeout: 15000 });
    const v = out.toString().trim();
    return v || null;
  } catch { return null; }
}
// Kapı: CDP URL varsa geç, yoksa Playwright kurulumu şart.
function needBrowser(): ReaBrResult | null {
  if (typeof process !== "undefined" && process.env.REA_CDP_URL) return null;
  const v = playwrightVer();
  if (v) return null;
  return { ok: false, code: "capability_unsupported", reason: "CDP yok ve Playwright kurulu değil (REA_CDP_URL/npx playwright)" };
}
// Kurulum ipucu: backend yoksa dürüst unsupported + ne kurulacağı söylenir.
const BACKEND_YOK_IPUCU = "tarayıcı backend yok (Playwright kurulu değil ya da REA_CDP_URL tanımsız). Kurulum: npx playwright install chromium ya da REA_CDP_URL=wss://... adresini tanımla";

// ---------------------------------------------------------------- WP-32-B seam
export type BrowserHarImportOptions = { detail?: "summary" | "complete"; offset?: number; limit?: number };
export type BrowserCompareOptions = { offset?: number; limit?: number };
type HarEntry = {
  request?: { method?: unknown; url?: unknown; headers?: unknown };
  response?: { status?: unknown; content?: { mimeType?: unknown }; headers?: unknown };
};
type HarRow = { method: string; url: string; status: number | null; mime: string; credential_header_names: string[]; header_names: string[] };
const CREDENTIAL_HEADER = /authorization|cookie|set-cookie|api[-_]?key|token|secret|proxy-authorization/i;
const PAGE_DEFAULT = 25, PAGE_MAX = 1000, COMPARE_DEFAULT = 200, CDP_MAX = 200;

function kap(reason: string): ReaBrResult {
  return { ok: false, code: "capability_unsupported", reason };
}
const ACCEPTED_CDP_FORMS = "Accepted loopback endpoint forms: http://127.0.0.1:<port>, http://localhost:<port>, http://[::1]:<port>, ws://127.0.0.1:<port>/devtools/browser/<id>, ws://[::1]:<port>/devtools/browser/<id>";

function isLoopbackHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1";
}

// Redact WebSocket devtools/inspector socket identifiers (#19909)
export function redactSocketUrl(raw: string): string {
  return raw
    .replace(/(\/devtools\/(?:browser|page|worker)\/)([A-Za-z0-9_-]{6,})/gi, "$1<redacted-socket-id>")
    .replace(/(\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi, "/<redacted-uuid>");
}

function cdpDiscovery(ham: string): string | null {
  try {
    const u = new URL(ham.trim());
    if (u.protocol === "ws:") u.protocol = "http:";
    else if (u.protocol === "wss:") u.protocol = "https:";
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (!isLoopbackHost(u.hostname)) return null;
    return `${u.origin}/json/list`;
  } catch { return null; }
}
function harEntries(yol: string): HarEntry[] | { hata: string } {
  if (!yol) return { hata: "HAR yolu boş" };
  if (!existsSync(yol)) return { hata: `HAR dosyası yok: ${yol}` };
  try {
    const har = JSON.parse(readFileSync(yol, "utf8")) as { log?: { entries?: unknown } };
    if (!har || typeof har !== "object" || !har.log || !Array.isArray(har.log.entries))
      return { hata: "HAR log.entries dizisi yok" };
    return har.log.entries as HarEntry[];
  } catch { return { hata: "HAR parse edilemedi" }; }
}
function headerAdlari(ham: unknown): string[] {
  const out: string[] = [];
  if (Array.isArray(ham)) {
    for (const h of ham) {
      const ad = h && typeof h === "object" && typeof (h as { name?: unknown }).name === "string"
        ? (h as { name: string }).name.trim() : "";
      if (ad && !out.includes(ad)) out.push(ad);
    }
  } else if (ham && typeof ham === "object") {
    for (const ad of Object.keys(ham as Record<string, unknown>)) if (ad && !out.includes(ad)) out.push(ad);
  }
  return out;
}
function headerDegeri(ham: unknown, arananAd: string): string | null {
  const hedef = arananAd.toLowerCase();
  if (Array.isArray(ham)) {
    for (const h of ham) {
      if (h && typeof h === "object") {
        const obj = h as { name?: unknown; value?: unknown };
        if (typeof obj.name === "string" && obj.name.trim().toLowerCase() === hedef && typeof obj.value === "string") {
          return obj.value.trim();
        }
      }
    }
  } else if (ham && typeof ham === "object") {
    for (const [k, v] of Object.entries(ham as Record<string, unknown>)) {
      if (k.trim().toLowerCase() === hedef && typeof v === "string") return v.trim();
    }
  }
  return null;
}
function urlKimlikGizle(ham: string): string {
  try {
    const u = new URL(ham);
    if (u.username || u.password) {
      u.username = "";
      u.password = "";
      return u.toString();
    }
  } catch { /* ham koru */ }
  return ham;
}
function mimeOku(e: HarEntry): string {
  const ham = e.response?.content?.mimeType;
  if (typeof ham === "string" && ham) return ham.split(";")[0]!.trim();
  const ct = headerDegeri(e.response?.headers, "content-type");
  return ct ? ct.split(";")[0]!.trim() : "unknown";
}
function harSatiri(e: HarEntry): HarRow {
  const method = typeof e.request?.method === "string" ? e.request.method : "GET";
  const url = typeof e.request?.url === "string" ? urlKimlikGizle(e.request.url) : "";
  const status = typeof e.response?.status === "number" ? e.response.status : null;
  const header_names = [...headerAdlari(e.request?.headers), ...headerAdlari(e.response?.headers)]
    .filter((ad, i, xs) => xs.indexOf(ad) === i);
  return {
    method, url, status, mime: mimeOku(e),
    credential_header_names: header_names.filter((ad) => CREDENTIAL_HEADER.test(ad)),
    header_names,
  };
}
function sayfa<T>(satirlar: T[], offset: number, limit: number) {
  return {
    items: satirlar.slice(offset, offset + limit), offset, limit,
    total: satirlar.length, next_offset: offset + limit < satirlar.length ? offset + limit : null,
  };
}
function sayfaSec(sec: { offset?: number; limit?: number }, varsayilan: number): { offset: number; limit: number } | null {
  const offset = sec.offset ?? 0, limit = sec.limit ?? varsayilan;
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(limit) || limit < 1 || limit > PAGE_MAX) return null;
  return { offset, limit };
}

// Gerçek CDP endpoint'inden /json/list okur (Electron loopback ws:// dahil, socket ID sansürlü, #19909/#19397).
export async function reaplus_browser_targets(): Promise<ReaBrResult> {
  const raw = process.env.REA_CDP_URL;
  if (!raw || !raw.trim()) return kap(`REA_CDP_URL tanımlı değil; CDP hedef listesi alınamaz. ${ACCEPTED_CDP_FORMS}`);
  const endpoint = cdpDiscovery(raw);
  if (!endpoint) return kap(`geçersiz veya loopback dışı REA_CDP_URL: ${redactSocketUrl(raw)}. ${ACCEPTED_CDP_FORMS}`);
  try {
    const res = await fetch(endpoint, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) return kap(`CDP /json/list HTTP ${res.status}`);
    const govde: unknown = await res.json();
    if (!Array.isArray(govde)) return kap("CDP /json/list dizi değil");
    const targets = govde.slice(0, CDP_MAX).map((x) => {
      const t = x && typeof x === "object" ? x as Record<string, unknown> : {};
      return {
        id: typeof t.id === "string" ? t.id : "",
        type: typeof t.type === "string" ? t.type : "unknown",
        title: typeof t.title === "string" ? t.title : "",
        url: typeof t.url === "string" ? urlKimlikGizle(t.url) : "",
        ...(typeof t.webSocketDebuggerUrl === "string" ? { webSocketDebuggerUrl: redactSocketUrl(t.webSocketDebuggerUrl) } : {}),
      };
    }).filter((t) => t.id !== "");
    return {
      ok: true, tool: "reaplus_browser_targets", summary: `${targets.length} CDP hedefi`,
      details: { endpoint, count: targets.length, targets, truncated: govde.length > CDP_MAX },
    };
  } catch (e) {
    return kap(`CDP hedef listesi alınamadı: ${(e as Error).message}`);
  }
}

// Adım önden-doğrulama: bilinmeyen/eksik adım backend'e dokunmadan reddedilir.
function adimDogrula(sira: number, adım: BrowserScenarioStep): string | null {
  if (!adım || typeof adım.action !== "string") return `adım ${sira + 1}: action yok`;
  switch (adım.action) {
    case "goto":
      if (!adım.target || !gecerliUrl(adım.target)) return `adım ${sira + 1} (goto): geçersiz url`;
      return null;
    case "click":
      if (!adım.target || typeof adım.target !== "string") return `adım ${sira + 1} (click): boş selector`;
      return null;
    case "type":
      if (!adım.target || typeof adım.target !== "string") return `adım ${sira + 1} (type): boş selector`;
      if (typeof adım.value !== "string") return `adım ${sira + 1} (type): value yok`;
      return null;
    case "wait": {
      const ms = adım.ms ?? (adım.target !== undefined ? Number(adım.target) : (adım.value !== undefined ? Number(adım.value) : NaN));
      if (!Number.isFinite(ms) || (ms as number) < 0 || (ms as number) > BROWSER_ZAMAN_ASIMI) return `adım ${sira + 1} (wait): süre aralık dışı`;
      return null;
    }
    default:
      return `adım ${sira + 1}: bilinmeyen action '${adım.action}' (goto/click/type/wait olmalı)`;
  }
}

// wait adımının ms değeri (doğrulamadan geçtiği için burada her zaman sayıdır).
function beklemeSuresi(adım: BrowserScenarioStep): number {
  if (typeof adım.ms === "number") return adım.ms;
  if (adım.target !== undefined) return Number(adım.target);
  return Number(adım.value);
}

// Senaryoyu GERÇEKTEN sırayla çalıştırır (tek browser oturumu, her çağrıda kapatılır).
// backend verilirse kapıya bakılmadan o kullanılır (testler sahte backend verir);
// backend null ise ya da kapı düşerse dürüst capability_unsupported + kurulum ipucu.
// dryRun: çalıştırmadan listeler/doğrular, backend'e dokunmaz.
// Patlayan adımda durur, kalanlar durum:"calismadi" olur (sahte başarı yok).
export async function reaplus_browser_scenario(stepsOrInput: BrowserScenarioInput, secenekler?: ScenarioOptions): Promise<ReaBrResult> {
  const girdi = Array.isArray(stepsOrInput) ? { steps: stepsOrInput, dryRun: secenekler?.dryRun ?? false }
    : (stepsOrInput && typeof stepsOrInput === "object" && Array.isArray((stepsOrInput as { steps?: unknown }).steps))
      ? { steps: (stepsOrInput as { steps: BrowserScenarioStep[] }).steps, dryRun: (stepsOrInput as { dryRun?: boolean }).dryRun ?? secenekler?.dryRun ?? false }
      : null;
  if (!girdi) return { ok: false, code: "capability_unsupported", reason: "geçersiz senaryo girdisi (adım dizisi ya da {steps,dryRun} olmalı)" };
  const { steps, dryRun } = girdi;
  if (!steps.length) return { ok: false, code: "capability_unsupported", reason: "boş senaryo" };
  for (let i = 0; i < steps.length; i++) {
    const hata = adimDogrula(i, steps[i] as BrowserScenarioStep);
    if (hata) return { ok: false, code: "capability_unsupported", reason: hata };
  }
  if (dryRun) {
    const results: ScenarioStepResult[] = steps.map((s, i) => ({ sira: i, action: s.action, target: s.target, ok: true, durum: "ok" as const, kanit: { dogrulandi: true } }));
    return { ok: true, tool: "reaplus_browser_scenario", summary: `${steps.length} adım doğrulandı (dry-run, çalıştırılmadı)`, details: { dryRun: true, adimSayisi: steps.length, results } };
  }
  // null backend = yok dalı (deterministik, gerçek tarayıcı açılmaz).
  if (secenekler && secenekler.backend === null) return { ok: false, code: "capability_unsupported", reason: BACKEND_YOK_IPUCU };
  let backend = secenekler?.backend ?? null;
  let gercekTarayici: Awaited<ReturnType<typeof chromium.launch>> | null = null;
  try {
    if (!backend) {
      const gate = needBrowser();
      if (gate && !gate.ok) return { ok: false, code: "capability_unsupported", reason: `${gate.reason}. ${BACKEND_YOK_IPUCU}` };
      gercekTarayici = await chromium.launch({ headless: true }); // tek oturum, finally'de kapatılır
      const page = await gercekTarayici.newPage();
      backend = {
        async goto(url: string) {
          await page.goto(url, { timeout: BROWSER_ZAMAN_ASIMI, waitUntil: "domcontentloaded" });
          return { url: page.url(), title: await page.title() };
        },
        async click(selector: string) {
          await page.click(selector, { timeout: BROWSER_ZAMAN_ASIMI });
          return { selector, title: await page.title() };
        },
        async type(selector: string, text: string) {
          await page.fill(selector, text, { timeout: BROWSER_ZAMAN_ASIMI });
          return { selector };
        },
        async wait(ms: number) {
          await page.waitForTimeout(ms);
          return { ms };
        },
      };
    }
    const results: ScenarioStepResult[] = [];
    let patladi = -1;
    for (let i = 0; i < steps.length; i++) {
      const s = steps[i] as BrowserScenarioStep;
      try {
        let kanit: unknown;
        if (s.action === "goto") kanit = await (backend as ScenarioBackend).goto(s.target as string);
        else if (s.action === "click") kanit = await (backend as ScenarioBackend).click(s.target as string);
        else if (s.action === "type") kanit = await (backend as ScenarioBackend).type(s.target as string, s.value as string);
        else kanit = await (backend as ScenarioBackend).wait(beklemeSuresi(s));
        results.push({ sira: i, action: s.action, target: s.target, ok: true, durum: "ok", kanit });
      } catch (e) {
        patladi = i;
        results.push({ sira: i, action: s.action, target: s.target, ok: false, durum: "hata", hata: (e as Error).message });
        break; // patlayan adımda durulur
      }
    }
    for (let i = patladi + 1; patladi >= 0 && i < steps.length; i++) {
      const s = steps[i] as BrowserScenarioStep;
      results.push({ sira: i, action: s.action, target: s.target, ok: false, durum: "calismadi" });
    }
    results.sort((a, b) => a.sira - b.sira);
    const okSayi = results.filter((r) => r.durum === "ok").length;
    const dir = process.env.REA_ARTIFACTS ?? join(tmpdir(), "rea-browser");
    let file: string | null = null;
    try {
      mkdirSync(dir, { recursive: true }); // sonuç kaydı gerçekten yazılır
      file = join(dir, `scenario-${Date.now()}.json`);
      writeFileSync(file, JSON.stringify({ steps, results }, null, 2), "utf8");
    } catch { file = null; }
    if (patladi >= 0) {
      const p = results[patladi] as ScenarioStepResult;
      return { ok: false, code: "scenario_step_failed", reason: `adım ${patladi + 1} (${p.action}) başarısız: ${p.hata ?? "bilinmeyen hata"}`, details: { results, file, dir } };
    }
    const kinds = [...new Set(steps.map((s) => s.action))].join(",");
    return { ok: true, tool: "reaplus_browser_scenario", summary: `${okSayi}/${steps.length} adım ok (${kinds})${file ? ` -> ${file}` : ""}`, details: { results, file, dir } };
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `senaryo çalıştırılamadı: ${(e as Error).message}. ${BACKEND_YOK_IPUCU}` };
  } finally {
    if (gercekTarayici) { try { await gercekTarayici.close(); } catch { /* kapatma hatası yoksayılır */ } }
    // Enjekte backend'in kapatması varsa çağır (sızıntı yok, test saf kalır).
    const b = secenekler?.backend;
    if (b && typeof b.close === "function") { try { await b.close(); } catch { /* yoksay */ } }
  }
}
// HAR dosyasını gerçekten okur, request/response sayar.
// WP-32-B: retained özet + WP-29-A detail/page alanları ADDITIVE; eski
// summary/entries/requests/responses/offline sözleşmesi birebir korunur.
export function reaplus_browser_har_import(harPath: string, secenek: BrowserHarImportOptions = {}): ReaBrResult {
  // BR-1: HAR yerel bir dosyadır; CDP/Playwright kapısı burada uygulanmaz.
  const entries = harEntries(harPath);
  if (typeof entries === "object" && "hata" in entries) return kap(entries.hata);
  const detay = secenek.detail ?? "summary";
  if (detay !== "summary" && detay !== "complete") return kap(`geçersiz detail: ${detay}`);
  const sayfaSecenek = sayfaSec(secenek, PAGE_DEFAULT);
  if (!sayfaSecenek) return kap("geçersiz offset/limit (0..1000)");
  const req = entries.filter((e) => e.request).length;
  const res = entries.filter((e) => typeof e.response?.status === "number" && e.response.status > 0).length;
  const satirlar = entries.map(harSatiri);
  const counts_by_mime: Record<string, number> = {};
  const counts_by_type: Record<string, number> = {};
  const kredi: string[] = [];
  for (const s of satirlar) {
    counts_by_mime[s.mime] = (counts_by_mime[s.mime] ?? 0) + 1;
    const tur = s.mime.includes("/") ? (s.mime.split("/")[0] as string) : "other";
    counts_by_type[tur] = (counts_by_type[tur] ?? 0) + 1;
    for (const ad of s.credential_header_names) if (!kredi.includes(ad)) kredi.push(ad);
  }
  kredi.sort();
  const gorunen = satirlar.map((s) => detay === "complete"
    ? s
    : { method: s.method, url: s.url, status: s.status, mime: s.mime, credential_header_names: s.credential_header_names });
  return {
    ok: true, tool: "reaplus_browser_har_import",
    summary: `${entries.length} girdi (${req} req/${res} resp)`,
    details: {
      entries: entries.length, requests: req, responses: res, file: harPath, offline: true,
      retained: {
        total_entries: entries.length, counts_by_mime, counts_by_type,
        credential_header_names: kredi, headers_scanned: satirlar.reduce((n, s) => n + s.header_names.length, 0),
      },
      detail: detay,
      page: sayfa(gorunen, sayfaSecenek.offset, sayfaSecenek.limit),
    },
  };
}

// İki HAR'ı çevrimdışı karşılaştırır: method+URL anahtarı, yalnız başlık ADLARI.
// HAR veya PNG ekran görüntüsü karşılaştırması (#2988, #17033): iki PNG verilirse saf-TS piksel/bölge diff koşar.
export function reaplus_browser_compare(a: string, b: string, secenek: BrowserCompareOptions & ScreenshotDiffOptions = {}): ReaBrResult {
  if ((a.toLowerCase().endsWith(".png") && b.toLowerCase().endsWith(".png"))) {
    return comparePngScreenshots(a, b, secenek);
  }
  const A = harEntries(a), B = harEntries(b);
  if (typeof A === "object" && "hata" in A) return kap(A.hata);
  if (typeof B === "object" && "hata" in B) return kap(B.hata);
  const limitSec = sayfaSec(secenek, COMPARE_DEFAULT);
  if (!limitSec) return kap("geçersiz offset/limit");
  const anahtar = (s: HarRow) => `${s.method} ${s.url}`;
  const harita = (rows: HarRow[]) => new Map(rows.map((s) => [anahtar(s), s]));
  const ma = harita(A.map(harSatiri)), mb = harita(B.map(harSatiri));
  const added = [...mb.keys()].filter((k) => !ma.has(k)).sort();
  const removed = [...ma.keys()].filter((k) => !mb.has(k)).sort();
  const changed: Record<string, unknown>[] = [];
  for (const [k, sa] of ma) {
    const sb = mb.get(k); if (!sb) continue;
    const fields: string[] = [];
    const detay: Record<string, unknown> = { key: k };
    if (sa.status !== sb.status) { fields.push("status"); detay.status = { before: sa.status, after: sb.status }; }
    if (sa.mime !== sb.mime) { fields.push("mime"); detay.mime = { before: sa.mime, after: sb.mime }; }
    const eklenen = sb.header_names.filter((x) => !sa.header_names.includes(x));
    const kaldirilan = sa.header_names.filter((x) => !sb.header_names.includes(x));
    if (eklenen.length) { fields.push("added_header_names"); detay.added_header_names = eklenen; }
    if (kaldirilan.length) { fields.push("removed_header_names"); detay.removed_header_names = kaldirilan; }
    if (fields.length) { detay.fields = fields; changed.push(detay); }
  }
  changed.sort((x, y) => String(x.key).localeCompare(String(y.key)));
  const kes = <T>(xs: T[]) => xs.slice(limitSec.offset, limitSec.offset + limitSec.limit);
  const truncated = {
    added: limitSec.offset + limitSec.limit < added.length,
    removed: limitSec.offset + limitSec.limit < removed.length,
    changed: limitSec.offset + limitSec.limit < changed.length,
  };
  return {
    ok: true, tool: "reaplus_browser_compare",
    summary: `+${added.length} -${removed.length} ~${changed.length}`,
    details: {
      added: kes(added), removed: kes(removed), changed: kes(changed),
      truncated, limits: limitSec, files: { a, b },
    },
  };
}
// Sürücü durumunu gerçekten yoklar (CDP + Playwright sürümü).
export function reaplus_browser_caps(): ReaBrResult {
  const cdp = Boolean(process.env.REA_CDP_URL);
  const pw = playwrightVer();
  if (!cdp && !pw) return { ok: false, code: "capability_unsupported", reason: "tarayıcı sürücüsü yok (REA_CDP_URL/Playwright)" };
  return { ok: true, tool: "reaplus_browser_caps", summary: cdp ? `cdp + ${pw ?? "pw yok"}` : (pw as string), details: { cdp, playwright: pw } };
}

// Tüm goto/click işlemleri için üst sınır (30sn); ağ yok, data: URL hızlı döner.
const BROWSER_ZAMAN_ASIMI = 30_000;

export function reaplus_browser_screenshot_diff(a: string, b: string, opts: ScreenshotDiffOptions = {}): ReaBrResult {
  return comparePngScreenshots(a, b, opts);
}

// URL kapısı: data/http/https ve yalnızca caller-allowed kökler içindeki file:// kabul edilir (#17041).
export function gecerliUrl(url: string, allowedRoots?: string[]): boolean {
  if (!url || typeof url !== "string") return false;
  try {
    const u = new URL(url);
    if (u.protocol === "data:" || u.protocol === "http:" || u.protocol === "https:") return true;
    if (u.protocol === "file:") {
      const roots = allowedRoots && allowedRoots.length > 0
        ? allowedRoots
        : (process.env["REA_WORKSPACE_ROOT"] ? [process.env["REA_WORKSPACE_ROOT"]] : []);
      if (roots.length === 0) return false;
      const target = resolve(fileURLToPath(u));
      return roots.some((r) => {
        const base = resolve(r);
        const rel = relative(base, target);
        return rel === "" || (!rel.startsWith("..") && !/^[A-Za-z]:/.test(rel));
      });
    }
    return false;
  } catch { return false; }
}

// Ekran görüntüsü yolu verildiyse ebeveyn klasörü gerçekten oluşturur.
function ebeveynHazirla(dosya: string): void {
  mkdirSync(dirname(dosya), { recursive: true }); // shot yolu yoksa açılır
}

// Gerçek chromium ile sayfaya gider, başlık+url döndürür, istenirse png yazar.
// Her çağrıda browser kapatılır (sızıntı yok).
export async function reaplus_browser_nav(url: string, ciktiShot?: string): Promise<ReaBrResult> {
  const gate = needBrowser(); // kapı deseni korunur
  if (gate) return gate;
  if (!gecerliUrl(url)) return { ok: false, code: "capability_unsupported", reason: `gecersiz url: ${url}` };
  let browser: Awaited<ReturnType<typeof chromium.launch>> | null = null;
  try {
    browser = await chromium.launch({ headless: true }); // headless shell kullanılır
    const page = await browser.newPage();
    await page.goto(url, { timeout: BROWSER_ZAMAN_ASIMI, waitUntil: "domcontentloaded" }); // 30sn sınır
    const baslik = await page.title(); // sayfa başlığı gerçekten okunur
    const oankiUrl = page.url();
    const icerik = await page.content(); // h1 doğrulaması için gerçek DOM
    let shot: string | null = null;
    if (ciktiShot) {
      ebeveynHazirla(ciktiShot);
      await page.screenshot({ path: ciktiShot }); // png gerçekten yazılır
      shot = ciktiShot;
    }
    return { ok: true, tool: "reaplus_browser_nav", summary: `${baslik || "(basliksiz)"} -> ${oankiUrl}${shot ? ` + ${shot}` : ""}`, details: { title: baslik, url: oankiUrl, shot, icerik } };
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `nav basarisiz: ${(e as Error).message}` };
  } finally {
    if (browser) { try { await browser.close(); } catch { /* kapatma hatası yoksayılır */ } } // sızıntı yok
  }
}

// Gerçek chromium ile sayfaya gidip seçiciye tıklar, sonrası başlık/url/shot döndürür.
// Her çağrıda browser kapatılır (sızıntı yok).
export async function reaplus_browser_click(url: string, selector: string, ciktiShot?: string): Promise<ReaBrResult> {
  const gate = needBrowser(); // kapı deseni korunur
  if (gate) return gate;
  if (!gecerliUrl(url)) return { ok: false, code: "capability_unsupported", reason: `gecersiz url: ${url}` };
  if (!selector || typeof selector !== "string") return { ok: false, code: "capability_unsupported", reason: "bos selector" };
  let browser: Awaited<ReturnType<typeof chromium.launch>> | null = null;
  try {
    browser = await chromium.launch({ headless: true }); // headless shell kullanılır
    const page = await browser.newPage();
    await page.goto(url, { timeout: BROWSER_ZAMAN_ASIMI, waitUntil: "domcontentloaded" }); // önce sayfa açılır
    await page.click(selector, { timeout: BROWSER_ZAMAN_ASIMI }); // gerçek tıklama (inline JS çalışır)
    const baslik = await page.title(); // tıklama sonrası başlık
    const oankiUrl = page.url();
    const icerik = await page.content(); // sayaç artışı buradan doğrulanır
    let shot: string | null = null;
    if (ciktiShot) {
      ebeveynHazirla(ciktiShot);
      await page.screenshot({ path: ciktiShot }); // sonrası kare yazılır
      shot = ciktiShot;
    }
    return { ok: true, tool: "reaplus_browser_click", summary: `click ${selector} -> ${baslik || "(basliksiz)"}${shot ? ` + ${shot}` : ""}`, details: { title: baslik, url: oankiUrl, selector, shot, icerik } };
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `click basarisiz: ${(e as Error).message}` };
  } finally {
    if (browser) { try { await browser.close(); } catch { /* kapatma hatası yoksayılır */ } } // sızıntı yok
  }
}

// Gerçek chromium ile sayfanın tam boy png görüntüsünü dosyaya yazar.
// Her çağrıda browser kapatılır (sızıntı yok).
export async function reaplus_browser_shot(url: string, cikti: string): Promise<ReaBrResult> {
  const gate = needBrowser(); // kapı deseni korunur
  if (gate) return gate;
  if (!gecerliUrl(url)) return { ok: false, code: "capability_unsupported", reason: `gecersiz url: ${url}` };
  if (!cikti || typeof cikti !== "string") return { ok: false, code: "capability_unsupported", reason: "bos cikti yolu" };
  let browser: Awaited<ReturnType<typeof chromium.launch>> | null = null;
  try {
    browser = await chromium.launch({ headless: true }); // headless shell kullanılır
    const page = await browser.newPage();
    await page.goto(url, { timeout: BROWSER_ZAMAN_ASIMI, waitUntil: "domcontentloaded" }); // 30sn sınır
    ebeveynHazirla(cikti);
    await page.screenshot({ path: cikti, fullPage: true }); // tam sayfa png
    const baslik = await page.title();
    return { ok: true, tool: "reaplus_browser_shot", summary: `${cikti} (${baslik || "basliksiz"})`, details: { file: cikti, url: page.url(), title: baslik } };
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `shot basarisiz: ${(e as Error).message}` };
  } finally {
    if (browser) { try { await browser.close(); } catch { /* kapatma hatası yoksayılır */ } } // sızıntı yok
  }
}

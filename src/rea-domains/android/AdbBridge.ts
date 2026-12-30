// ADB köprüsü: cihaz/paket listeleme + kurulum/logcat/screencap (gerçek exec, uygulama çalıştırmaz).
import { execFileSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";

// Facade prefix kuralı: reaplus_ öneki zorunlu.
export const ADB_TOOLS = [
  "reaplus_adb_devices",
  "reaplus_adb_packages",
  "reaplus_adb_install",
  "reaplus_adb_logcat",
  "reaplus_adb_screencap",
] as const;

// adb komutu: varsayılan PATH'teki "adb"; REA_ADB_BIN ile test/operatör
// geçersizleştirmesi (.js/.mjs/.cjs ise process.execPath ile çalıştırılır).
function adbKomutu(): { bin: string; onEk: string[] } {
  const e = (process.env.REA_ADB_BIN ?? "").trim();
  if (!e) return { bin: "adb", onEk: [] };
  if (/\.(?:c|m)?js$/i.test(e)) return { bin: process.execPath, onEk: [e] };
  return { bin: e, onEk: [] };
}
const ADB_VARSAYILAN_SURE_MS = 30_000;
const ADB_FILTRE_GUVENLI = /^[A-Za-z0-9._-]+$/;
const ADB_SERI_YASAK = /[\0\r\n&|^%<>!"]/;
const ADB_DURUM_RE = /^(.+?)\s+(device|offline|unauthorized|recovery|sideload|bootloader|host|authorizing|no permissions)(?:\s+.*)?$/;

function seriDogrula(seri?: string): string | null {
  if (seri === undefined) return null;
  if (!seri || seri.startsWith("-") || ADB_SERI_YASAK.test(seri)) return `geçersiz cihaz serisi: ${seri.slice(0, 80)}`;
  return null;
}

export function adb(args: string[], secenekler?: Parameters<typeof execFileSync>[2]): Buffer {
  const { bin, onEk } = adbKomutu();
  const birlesik = { timeout: ADB_VARSAYILAN_SURE_MS, stdio: ["ignore", "pipe", "pipe"] as ["ignore", "pipe", "pipe"], ...(secenekler ?? {}) };
  return execFileSync(bin, [...onEk, ...args], birlesik) as Buffer;
}

// adb platform-tools PATH'te mi?
// Yoksa kurulum URL'si catalogMerge.ts'teki prerequisites ile aynıdır.
function adbTamam(): boolean {
  try {
    adb(["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

// ADB-1: "device" sözcüğü seride değil DURUM kolonunda aranır.
export type AdbCihaz = { seri: string; durum: string; tur: "usb" | "tcp" | "unknown" };
function seriTuru(seri: string): AdbCihaz["tur"] {
  const kucuk = seri.toLowerCase();
  if (kucuk.startsWith("adb-tls-connect.") || kucuk.startsWith("adb-tls-pairing.") || kucuk.includes("._tcp")) return "tcp";
  if (/^[a-z0-9.\-]+:\d+$/i.test(seri)) return "tcp"; // host:5555
  // Seriden USB olduğu çıkarılamaz: bilinmeyen olarak korunur (uydurma USB yok).
  return "unknown";
}
export function parseAdbDevicesDetailed(cikti: string): AdbCihaz[] {
  const out: AdbCihaz[] = [];
  const satirlar = cikti.split(/\r?\n/);
  const basIdx = satirlar.findIndex((s) => /^List of devices attached\b/i.test(s.trim()));
  const govde = basIdx >= 0 ? satirlar.slice(basIdx + 1) : satirlar.slice(1);
  for (const hamSatir of govde) {
    const satir = hamSatir.trim();
    if (!satir || satir.startsWith("*")) continue;
    const m = ADB_DURUM_RE.exec(satir);
    if (m) {
      const seri = (m[1] ?? "").trim();
      const durum = m[2] ?? "";
      if (seri) out.push({ seri, durum, tur: seriTuru(seri) });
      continue;
    }
    const p = satir.split(/\s+/);
    const seri = p[0] ?? "";
    if (!seri) continue;
    out.push({ seri, durum: p[1] ?? "", tur: seriTuru(seri) });
  }
  return out;
}
// Bağlı cihaz serileri: USB/bilinmeyen önce, bilinen TCP (mDNS) sonra.
export function parseAdbDevices(cikti: string): string[] {
  const c = parseAdbDevicesDetailed(cikti).filter((x) => x.durum === "device");
  return [...c.filter((x) => x.tur !== "tcp"), ...c.filter((x) => x.tur === "tcp")].map((x) => x.seri);
}

// Cihaz bağlı mı? (server başlatmadan liste okur).
export type AdbSayfalama = { limit?: number; offset?: number };
export type AdbKapsam = "all" | "third-party" | "system";

function sayfalamaDogruMu(limit: unknown, offset: unknown, varsayilanLimit: number): string | null {
  if (limit !== undefined && (!Number.isInteger(limit) || (limit as number) < 1 || (limit as number) > 5000)) return "limit 1..5000 olmalı";
  if (offset !== undefined && (!Number.isInteger(offset) || (offset as number) < 0)) return "offset >= 0 olmalı";
  void varsayilanLimit;
  return null;
}
function sayfala<T>(liste: T[], limit: number | undefined, offset: number | undefined, varsayilan: number): { dilim: T[]; limit: number; offset: number } {
  const lim = Math.min(5000, Math.max(1, Math.trunc(limit ?? varsayilan) || varsayilan));
  const off = Math.max(0, Math.trunc(offset ?? 0) || 0);
  return { dilim: liste.slice(off, off + lim), limit: lim, offset: off };
}

export function reaplus_adb_devices(limit?: number, offset?: number) {
  const bozuk = sayfalamaDogruMu(limit, offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  if (!adbTamam()) return { ok: false as const, code: "capability_unsupported", neden: "adb PATH'te yok (platform-tools kurulu değil)" };
  let out: string;
  try {
    out = adb(["devices", "-l"], { stdio: ["ignore", "pipe", "ignore"] }).toString();
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported", neden: `adb devices başarısız: ${e instanceof Error ? e.message : String(e)}` };
  }
  const cihazlar = parseAdbDevices(out);
  const detay = parseAdbDevicesDetailed(out).filter((c) => c.durum === "device");
  const s = sayfala(cihazlar, limit, offset, 500);
  return {
    ok: true as const, arac: "reaplus_adb_devices", cihazlar: s.dilim,
    toplam: cihazlar.length, limit: s.limit, offset: s.offset,
    cihazTurleri: Object.fromEntries(detay.map((c) => [c.seri, c.tur])),
  };
}

// Yüklü paketleri listele (çalıştırmadan, sadece pm list).
export function reaplus_adb_packages(seri?: string, filtre?: string, opts?: { scope?: AdbKapsam | string; limit?: number; offset?: number }) {
  const seriHata = seriDogrula(seri);
  if (seriHata) return { ok: false as const, code: "capability_unsupported", neden: seriHata };
  if (filtre !== undefined && filtre !== "" && !ADB_FILTRE_GUVENLI.test(filtre)) {
    return { ok: false as const, code: "capability_unsupported", neden: "geçersiz paket filtresi (yalnız harf, rakam, '.', '_', '-')" };
  }
  const scope = opts?.scope ?? "all";
  if (scope !== "all" && scope !== "third-party" && scope !== "system") {
    return { ok: false as const, code: "capability_unsupported", neden: `geçersiz scope: ${String(scope)} (all|third-party|system)` };
  }
  const bozuk = sayfalamaDogruMu(opts?.limit, opts?.offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  const args = seri ? ["-s", seri, "shell", "pm", "list", "packages"] : ["shell", "pm", "list", "packages"];
  if (scope === "third-party") args.push("-3");
  else if (scope === "system") args.push("-s");
  if (filtre) args.push(filtre);
  try {
    const out = adb(args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
    const tumu = out.split("\n").map((s) => s.replace("package:", "").trim()).filter(Boolean);
    const s = sayfala(tumu, opts?.limit, opts?.offset, 500);
    return { ok: true as const, arac: "reaplus_adb_packages", paketler: s.dilim, toplam: tumu.length, limit: s.limit, offset: s.offset, scope };
  } catch {
    // Cihaz yetkisiz/offline ise çalıştırma, hata dön.
    return { ok: false as const, code: "capability_unsupported", neden: "Cihaz erişilemez (yetkisiz/offline olabilir)" };
  }
}

// Bağlı cihaz serileri; null = `adb devices` çalışmadı.
// (devices() listeleme amaçlıdır; bu yardımcı kapı kararı içindir, durumu `device` olanlar alınır.)
function bagliCihazlar(): string[] | null {
  try {
    const out = adb(["devices"], { stdio: ["ignore", "pipe", "ignore"] }).toString();
    return parseAdbDevices(out);
  } catch {
    return null;
  }
}

// Cihaz kapısı: adb yoksa ya da hedef cihaz bağlı değilse capability_unsupported (çalıştırma yok).
export function cihazKapi(seri?: string) {
  const seriHata = seriDogrula(seri);
  if (seriHata) return { ok: false as const, code: "capability_unsupported", neden: seriHata };
  if (!adbTamam()) return { ok: false as const, code: "capability_unsupported", neden: "adb PATH'te yok (platform-tools kurulu değil)" };
  const cihazlar = bagliCihazlar();
  if (cihazlar === null) return { ok: false as const, code: "capability_unsupported", neden: "adb devices çalışmadı" };
  if (seri && !cihazlar.includes(seri)) return { ok: false as const, code: "capability_unsupported", neden: `Cihaz bağlı değil: ${seri}` };
  if (!seri && cihazlar.length === 0) return { ok: false as const, code: "capability_unsupported", neden: "Bağlı cihaz yok (adb devices boş)" };
  return null;
}

// APK kur: `adb install -r` (cihaz şart, cihaz yoksa unsupported).
export function reaplus_adb_install(apkYolu: string, seri?: string) {
  if (!apkYolu) return { ok: false as const, code: "capability_unsupported", neden: "APK yolu boş" };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  if (!existsSync(apkYolu)) return { ok: false as const, code: "capability_unsupported", neden: `APK yok: ${apkYolu}` };
  const args = seri ? ["-s", seri, "install", "-r", apkYolu] : ["install", "-r", apkYolu];
  let out: Buffer;
  try {
    out = adb(args);
  } catch (e) {
    // ADB-2: install başarısızlığı fırlatmaz; açık kod + gerekçe döner.
    const hata = e as Error & { stderr?: Buffer | string };
    const ayrinti = typeof hata.stderr === "string" ? hata.stderr : String(hata.stderr ?? "");
    return {
      ok: false as const, code: "adb_install_failed",
      neden: `adb install başarısız: ${hata.message}${ayrinti ? ` — ${ayrinti.trim().slice(-300)}` : ""}`,
    };
  }
  return { ok: true as const, arac: "reaplus_adb_install", apk: apkYolu, sonuc: out.toString().trim().slice(-500) };
}

export type LogcatSec = { paket?: string; pid?: number; seviye?: "V" | "D" | "I" | "W" | "E" | "F" };

// Logcat dökümü: `adb logcat -d -v brief`. offset verilmezse tamponun SONU (en yeni
// `satir` satır), verilirse baştan `offset` atlanarak pencere döner.
export function reaplus_adb_logcat(seri?: string, satir = 200, offset?: number, sec: LogcatSec = {}) {
  const bozuk = sayfalamaDogruMu(satir, offset, 200);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  if (sec.paket !== undefined && !ADB_FILTRE_GUVENLI.test(sec.paket)) return { ok: false as const, code: "capability_unsupported", neden: "geçersiz paket adı" };
  if (sec.seviye !== undefined && !/^[VDIWEF]$/.test(sec.seviye)) return { ok: false as const, code: "capability_unsupported", neden: "seviye V|D|I|W|E|F olmalı" };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  const on = seri ? ["-s", seri] : [];
  let pid = sec.pid;
  if (sec.paket && pid === undefined) {
    try {
      pid = Number(adb([...on, "shell", "pidof", "-s", sec.paket], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim());
    } catch { pid = NaN; }
    if (!Number.isInteger(pid) || pid <= 0) return { ok: false as const, code: "capability_unsupported", neden: `Paket çalışmıyor (pid yok): ${sec.paket}` };
  }
  const args = [...on, "logcat", "-d", "-v", "brief", ...(pid !== undefined ? [`--pid=${pid}`] : []), ...(sec.seviye ? [`*:${sec.seviye}`] : [])];
  let out: string;
  try {
    out = adb(args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 }).toString();
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported", neden: `adb logcat başarısız: ${e instanceof Error ? e.message : String(e)}` };
  }
  const tum = out.split(/\r?\n/);
  const adet = Math.max(1, satir);
  let off: number;
  let satirlar: string[];
  if (offset === undefined) {
    let son = tum.length;
    while (son > 0 && tum[son - 1] === "") son--;
    off = Math.max(0, son - adet);
    satirlar = tum.slice(off, son);
  } else {
    off = Math.max(0, Math.trunc(offset) || 0);
    satirlar = tum.slice(off, off + adet);
  }
  return { ok: true as const, arac: "reaplus_adb_logcat", satirlar, toplam_satir: tum.length, offset: off, ...(pid !== undefined ? { pid } : {}) };
}

// Ekran görüntüsü: `adb exec-out screencap -p` çıktısı PNG olarak dosyaya yazılır.
export function reaplus_adb_screencap(seri?: string, cikti = "") {
  if (!cikti) return { ok: false as const, code: "capability_unsupported", neden: "Çıktı yolu boş" };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  const args = seri ? ["-s", seri, "exec-out", "screencap", "-p"] : ["exec-out", "screencap", "-p"];
  let buf: Buffer;
  try {
    buf = adb(args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024, timeout: 60_000 });
    writeFileSync(cikti, buf);
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported", neden: `adb screencap başarısız: ${e instanceof Error ? e.message : String(e)}` };
  }
  return { ok: true as const, arac: "reaplus_adb_screencap", yol: cikti, bayt: buf.length };
}

// Dizin listeleme: `adb shell ls -1 <yol>` satirlari (adlar); metakarakter reddedilir.
export function reaplus_adb_ls(uzakYol: string, opts?: { seri?: string; limit?: number; offset?: number }) {
  // Boşluk, parantez ve tek tırnak cihaz kabuğu için tırnaklanır; kabuk işleçleri reddedilir.
  if (!uzakYol || !uzakYol.startsWith("/") || /[\0\r\n\t;|&$`"\\<>]/.test(uzakYol) || uzakYol.split("/").includes("..")) {
    return { ok: false as const, code: "capability_unsupported", neden: "geçersiz uzak yol (mutlak yol, metakarakter yok)" };
  }
  const bozuk = sayfalamaDogruMu(opts?.limit, opts?.offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  const engel = cihazKapi(opts?.seri);
  if (engel) return engel;
  const hedef = /^[A-Za-z0-9._\/:@%+=,-]+$/.test(uzakYol) ? uzakYol : `'${uzakYol.replace(/'/g, `'\\''`)}'`;
  const args = opts?.seri
    ? ["-s", opts.seri, "shell", "ls", "-1", hedef]
    : ["shell", "ls", "-1", hedef];
  try {
    const out = adb(args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
    const tumu = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const s = sayfala(tumu, opts?.limit, opts?.offset, 500);
    return { ok: true as const, arac: "reaplus_adb_ls", yol: uzakYol, girdiler: s.dilim, toplam: tumu.length, limit: s.limit, offset: s.offset };
  } catch {
    return { ok: false as const, code: "capability_unsupported", neden: "adb ls başarısız (yol yok ya da cihaz erişilemez)" };
  }
}

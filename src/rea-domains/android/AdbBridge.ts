// ADB köprüsü: cihaz/paket listeleme + kurulum/logcat/screencap (gerçek exec, uygulama çalıştırmaz).
import { execFileSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";

// Facade prefix kuralı: rea_ öneki zorunlu.
export const ADB_TOOLS = [
  "rea_adb_devices",
  "rea_adb_packages",
  "rea_adb_install",
  "rea_adb_logcat",
  "rea_adb_screencap",
] as const;

// adb komutu: varsayılan PATH'teki "adb"; REA_ADB_BIN ile test/operatör
// geçersizleştirmesi (.js/.mjs/.cjs ise process.execPath ile çalıştırılır).
function adbKomutu(): { bin: string; onEk: string[] } {
  const e = (process.env.REA_ADB_BIN ?? "").trim();
  if (!e) return { bin: "adb", onEk: [] };
  if (/\.(?:c|m)?js$/i.test(e)) return { bin: process.execPath, onEk: [e] };
  return { bin: e, onEk: [] };
}
function adb(args: string[], secenekler?: Parameters<typeof execFileSync>[2]): Buffer {
  const { bin, onEk } = adbKomutu();
  return execFileSync(bin, [...onEk, ...args], secenekler ?? { stdio: ["ignore", "pipe", "pipe"] }) as Buffer;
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
  for (const satir of cikti.split(/\r?\n/).slice(1)) {
    const p = satir.trim().split(/\s+/);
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

export function rea_adb_devices(limit?: number, offset?: number) {
  const bozuk = sayfalamaDogruMu(limit, offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  if (!adbTamam()) return { ok: false as const, code: "capability_unsupported", neden: "adb PATH'te yok (platform-tools kurulu değil)" };
  const out = adb(["devices", "-l"], { stdio: ["ignore", "pipe", "ignore"] }).toString();
  const cihazlar = parseAdbDevices(out);
  const detay = parseAdbDevicesDetailed(out).filter((c) => c.durum === "device");
  const s = sayfala(cihazlar, limit, offset, 500);
  return {
    ok: true as const, arac: "rea_adb_devices", cihazlar: s.dilim,
    toplam: cihazlar.length, limit: s.limit, offset: s.offset,
    cihazTurleri: Object.fromEntries(detay.map((c) => [c.seri, c.tur])),
  };
}

// Yüklü paketleri listele (çalıştırmadan, sadece pm list).
export function rea_adb_packages(seri?: string, filtre?: string, opts?: { scope?: AdbKapsam | string; limit?: number; offset?: number }) {
  const scope = opts?.scope ?? "all";
  if (scope !== "all" && scope !== "third-party" && scope !== "system") {
    return { ok: false as const, code: "capability_unsupported", neden: `geçersiz scope: ${String(scope)} (all|third-party|system)` };
  }
  const bozuk = sayfalamaDogruMu(opts?.limit, opts?.offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  if (!adbTamam()) return { ok: false as const, code: "capability_unsupported", neden: "adb PATH'te yok (platform-tools kurulu değil)" };
  const args = seri ? ["-s", seri, "shell", "pm", "list", "packages"] : ["shell", "pm", "list", "packages"];
  if (scope === "third-party") args.push("-3");
  else if (scope === "system") args.push("-s");
  if (filtre) args.push(filtre);
  try {
    const out = adb(args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
    const tumu = out.split("\n").map((s) => s.replace("package:", "").trim()).filter(Boolean);
    const s = sayfala(tumu, opts?.limit, opts?.offset, 500);
    return { ok: true as const, arac: "rea_adb_packages", paketler: s.dilim, toplam: tumu.length, limit: s.limit, offset: s.offset, scope };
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
function cihazKapi(seri?: string) {
  if (!adbTamam()) return { ok: false as const, code: "capability_unsupported", neden: "adb PATH'te yok (platform-tools kurulu değil)" };
  const cihazlar = bagliCihazlar();
  if (cihazlar === null) return { ok: false as const, code: "capability_unsupported", neden: "adb devices çalışmadı" };
  if (seri && !cihazlar.includes(seri)) return { ok: false as const, code: "capability_unsupported", neden: `Cihaz bağlı değil: ${seri}` };
  if (!seri && cihazlar.length === 0) return { ok: false as const, code: "capability_unsupported", neden: "Bağlı cihaz yok (adb devices boş)" };
  return null;
}

// APK kur: `adb install -r` (cihaz şart, cihaz yoksa unsupported).
export function rea_adb_install(apkYolu: string, seri?: string) {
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
  return { ok: true as const, arac: "rea_adb_install", apk: apkYolu, sonuc: out.toString().trim().slice(-500) };
}

// Logcat dökümü: `adb logcat -d -v brief` (baştan `satir` satır, head).
export function rea_adb_logcat(seri?: string, satir = 200, offset = 0) {
  const bozuk = sayfalamaDogruMu(satir, offset, 200);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  const args = seri ? ["-s", seri, "logcat", "-d", "-v", "brief"] : ["logcat", "-d", "-v", "brief"];
  const out = adb(args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 * 1024 * 1024 }).toString();
  const tum = out.split("\n");
  const off = Math.max(0, Math.trunc(offset) || 0);
  const satirlar = tum.slice(off, off + Math.max(1, satir));
  return { ok: true as const, arac: "rea_adb_logcat", satirlar, toplam_satir: tum.length, offset: off };
}

// Ekran görüntüsü: `adb exec-out screencap -p` çıktısı PNG olarak dosyaya yazılır.
export function rea_adb_screencap(seri?: string, cikti = "") {
  if (!cikti) return { ok: false as const, code: "capability_unsupported", neden: "Çıktı yolu boş" };
  const engel = cihazKapi(seri);
  if (engel) return engel;
  const args = seri ? ["-s", seri, "exec-out", "screencap", "-p"] : ["exec-out", "screencap", "-p"];
  const buf = adb(args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 32 * 1024 * 1024 });
  writeFileSync(cikti, buf);
  return { ok: true as const, arac: "rea_adb_screencap", yol: cikti, bayt: buf.length };
}

// Dizin listeleme: `adb shell ls -1 <yol>` satirlari (adlar); metakarakter reddedilir.
export function rea_adb_ls(uzakYol: string, opts?: { seri?: string; limit?: number; offset?: number }) {
  if (!uzakYol || !uzakYol.startsWith("/") || /[\s;|&$`"'\\]/.test(uzakYol) || uzakYol.split("/").includes("..")) {
    return { ok: false as const, code: "capability_unsupported", neden: "geçersiz uzak yol (mutlak yol, metakarakter yok)" };
  }
  const bozuk = sayfalamaDogruMu(opts?.limit, opts?.offset, 500);
  if (bozuk) return { ok: false as const, code: "capability_unsupported", neden: bozuk };
  const engel = cihazKapi(opts?.seri);
  if (engel) return engel;
  const args = opts?.seri
    ? ["-s", opts.seri, "shell", "ls", "-1", uzakYol]
    : ["shell", "ls", "-1", uzakYol];
  try {
    const out = adb(args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
    const tumu = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const s = sayfala(tumu, opts?.limit, opts?.offset, 500);
    return { ok: true as const, arac: "rea_adb_ls", yol: uzakYol, girdiler: s.dilim, toplam: tumu.length, limit: s.limit, offset: s.offset };
  } catch {
    return { ok: false as const, code: "capability_unsupported", neden: "adb ls başarısız (yol yok ya da cihaz erişilemez)" };
  }
}

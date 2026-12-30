// Apktool köprüsü: decode + build + framework (gerçek exec, apktool launcher gerekir).
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { withZip } from "../mobile/zip.js";

// Facade prefix kuralı: reaplus_ öneki zorunlu.
export const APKTOOL_TOOLS = [
  "reaplus_apktool_decode",
  "reaplus_apktool_info",
  "reaplus_apktool_build",
  "reaplus_apktool_framework",
  "reaplus_apktool_caps",
  "reaplus_apktool_resources",
] as const;

const CMD_GUVENSIZ = /[&|^%<>!"\r\n\0]/;

// apktool launcher koşusu (gerçek exec, stub yok).
// Windows'ta apktool bir .bat'tir: doğrudan spawn edilemez (ENOENT/EINVAL),
// o yüzden cmd.exe üstünden koşar ve shell metakarakterleri reddedilir.
// stdin ignore edilir ki launcher sonundaki `pause` EOF görüp beklemesin.
function apktoolKos(args: string[], sureMs = 180_000): { durum: number; cikti: string } {
  if (process.platform === "win32") {
    for (const arg of args) {
      if (CMD_GUVENSIZ.test(arg)) {
        return { durum: 1, cikti: `Windows cmd.exe için güvensiz karakter reddedildi: ${arg.slice(0, 80)}` };
      }
    }
  }
  const r =
    process.platform === "win32"
      ? spawnSync("cmd.exe", ["/d", "/c", "apktool", ...args], {
          encoding: "utf8",
          timeout: sureMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "pipe"],
        })
      : spawnSync("apktool", args, {
          encoding: "utf8",
          timeout: sureMs,
          maxBuffer: 16 * 1024 * 1024,
          stdio: ["ignore", "pipe", "pipe"],
        });
  return { durum: r.status ?? 1, cikti: `${r.stdout ?? ""}\n${r.stderr ?? ""}` };
}

// apktool launcher (bat/sh/wrapper) PATH'te mi?
// Not: doğru altkomut `version`dır (`-version` tanınmaz, usage basar).
function apktoolTamam(): boolean {
  try {
    return apktoolKos(["version"], 60_000).durum === 0;
  } catch {
    return false;
  }
}

// Java kontrolü: apktool da JVM ister.
function javaTamam(): boolean {
  try {
    execFileSync("java", ["-version"], { stdio: "ignore" });
    return true;
  } catch {
    return !!process.env.JAVA_HOME;
  }
}

// Ortak kapı: eksik bağımlılıkta capability_unsupported.
function kapi() {
  if (!javaTamam()) return { ok: false as const, code: "capability_unsupported", neden: "Java bulunamadı (apktool JVM ister)" };
  if (!apktoolTamam()) return { ok: false as const, code: "capability_unsupported", neden: "apktool launcher PATH'te yok (https://apktool.org/)" };
  return null;
}

// APK'yı decode et: manifest + res/xml çıkarımı.
export function reaplus_apktool_decode(apkYolu: string, ciktiDir: string, frameworkDir?: string) {
  const engel = kapi();
  if (engel) return engel;
  if (!existsSync(apkYolu)) return { ok: false as const, code: "capability_unsupported", neden: `APK yok: ${apkYolu}` };
  const args = ["d", "-f", "-o", ciktiDir, apkYolu];
  if (frameworkDir) args.push("-p", frameworkDir);
  const { durum, cikti } = apktoolKos(args);
  if (durum !== 0) throw new Error(`apktool decode başarısız (kod=${durum}): ${cikti.trim().slice(-500)}`);
  return { ok: true as const, arac: "reaplus_apktool_decode", apk: apkYolu, ciktiDir };
}

// Sürüm satırı GÖZLEMİ: ham metin aynen + (yalnız desene uyuyorsa) sayısal
// çekirdek. Bu alan bir KANIT değildir; launcher çıktısının gözlemidir.
// Parse edilemeyen/bozuk satırda alan ÜRETİLMEZ (uydurma yok).
export interface ApktoolSurumGozlem {
  ham: string;
  sayisal?: string;
}

const APKTOOL_SURUM_DESENI = /^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z][0-9A-Za-z.-]*)?$/;
const APKTOOL_SAYISAL_DESENI = /^\d+\.\d+(?:\.\d+)?/;

// Saf ayrıştırıcı (exec yok): satırı kırpar, desene uymuyorsa undefined döner.
export function apktoolSurumGozlem(surumSatiri: string): ApktoolSurumGozlem | undefined {
  const ham = typeof surumSatiri === "string" ? surumSatiri.trim() : "";
  if (!ham || !APKTOOL_SURUM_DESENI.test(ham)) return undefined;
  const sayisal = ham.match(APKTOOL_SAYISAL_DESENI)?.[0];
  return { ham, sayisal };
}

// Ortam bilgisi: sürüm metni (launcher `pause` satırı ayıklanır, ilk dolu satır alınır).
export function reaplus_apktool_info() {
  const engel = kapi();
  if (engel) return engel;
  const { cikti } = apktoolKos(["version"], 60_000);
  const surum = cikti.split("\n").map((s) => s.trim()).find((s) => s.length > 0) ?? "";
  const gozlem = apktoolSurumGozlem(surum);
  return { ok: true as const, arac: "reaplus_apktool_info", surum, aapt2: aapt2Surum(), ...(gozlem ? { surumGozlem: gozlem } : {}) };
}

// aapt2 yolu: REA_AAPT2_BIN önce (varsa ve mevcutsa), PATH sonra (dinamik env okuma).
function aapt2Yolu(): string | null {
  const envYol = (process.env.REA_AAPT2_BIN ?? "").trim();
  if (envYol && existsSync(envYol)) return envYol;
  const r = spawnSync("aapt2", ["version"], {
    encoding: "utf8",
    timeout: 30_000,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return r.status === 0 ? "aapt2" : null;
}

// aapt2 çalışıyor mu? (build kapısı; yoksa capability_unsupported).
function aapt2Tamam(): boolean {
  return aapt2Yolu() !== null;
}

// aapt2 sürüm metni (sürüm stdout'a değil stderr'e yazılır, ikisi birleştirilir).
function aapt2Surum(): string | null {
  const yol = aapt2Yolu();
  if (!yol) return null;
  try {
    const r = spawnSync(yol, ["version"], {
      encoding: "utf8",
      timeout: 30_000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if ((r.status ?? 1) !== 0) return null;
    return `${r.stdout ?? ""}\n${r.stderr ?? ""}`.split("\n").map((s) => s.trim()).find((s) => s.length > 0) ?? null;
  } catch {
    return null;
  }
}

// Decode edilmiş projeyi yeniden paketle: `apktool b -o <ciktiApk> <projeDir>`.
// aapt2 yoksa derleme yapılamaz → capability_unsupported.
export function reaplus_apktool_build(projeDir: string, ciktiApk: string) {
  if (!projeDir || !ciktiApk) return { ok: false as const, code: "capability_unsupported", neden: "Proje dizini ve çıktı APK yolu gerekli" };
  const engel = kapi();
  if (engel) return engel;
  if (!aapt2Tamam()) return { ok: false as const, code: "capability_unsupported", neden: "aapt2 bulunamadı (PATH'e aapt2 kurun veya REA_AAPT2_BIN tanımlayın)" };
  if (!existsSync(projeDir)) return { ok: false as const, code: "capability_unsupported", neden: `Proje dizini yok: ${projeDir}` };
  const { durum, cikti } = apktoolKos(["b", "-o", ciktiApk, projeDir]);
  if (durum !== 0) throw new Error(`apktool build başarısız (kod=${durum}): ${cikti.trim().slice(-500)}`);
  return { ok: true as const, arac: "reaplus_apktool_build", proje: projeDir, ciktiApk };
}

// resources.arsc içindeki ilk paket kimliği (framework 0x01, uygulama 0x7f).
export function arscPaketKimligi(apkYolu: string): number | null {
  try {
    return withZip(apkYolu, (z) => {
      const e = z.entries.find((x) => x.name === "resources.arsc");
      if (!e) return null;
      const b = z.read(e);
      for (let p = b.length >= 12 ? b.readUInt16LE(2) : b.length; p + 12 <= b.length;) {
        const size = b.readUInt32LE(p + 4);
        if (size < 8) break;
        if (b.readUInt16LE(p) === 0x0200) return b.readUInt32LE(p + 8);
        p += size;
      }
      return null;
    });
  } catch {
    return null;
  }
}

// Framework APK kur: `apktool if <apk> [-p <dizin>]` (cihaz gerekmez). `-p` verilmezse
// kullanıcı genelindeki dizine yazılır; orada yalnız gerçek framework paketi kabul edilir.
export function reaplus_apktool_framework(apkYolu: string, frameDir?: string) {
  if (!apkYolu) return { ok: false as const, code: "capability_unsupported", neden: "APK yolu boş" };
  const engel = kapi();
  if (engel) return engel;
  if (!existsSync(apkYolu)) return { ok: false as const, code: "capability_unsupported", neden: `APK yok: ${apkYolu}` };
  const kimlik = arscPaketKimligi(apkYolu);
  if (!frameDir && (kimlik === null || kimlik === 0x7f)) {
    return { ok: false as const, code: "capability_unsupported", neden: `framework APK değil (paket kimliği ${kimlik === null ? "okunamadı" : "0x7f, uygulama"}); kullanıcı genelindeki framework dizinine kurulmaz. Yalıtılmış kurulum için frame_dir verin` };
  }
  const { durum, cikti } = apktoolKos(["if", apkYolu, ...(frameDir ? ["-p", frameDir] : [])]);
  if (durum !== 0) throw new Error(`apktool install-framework başarısız (kod=${durum}): ${cikti.trim().slice(-500)}`);
  return { ok: true as const, arac: "reaplus_apktool_framework", apk: apkYolu, ...(kimlik !== null ? { paket_kimligi: kimlik } : {}), ...(frameDir ? { frame_dir: frameDir } : {}) };
}

// Yetenek bilgisi: apktool + aapt2 gerçek sürümleri (ikisi de gerçekten çalıştırılır).
export function reaplus_apktool_caps() {
  const engel = kapi();
  if (engel) return engel;
  const { cikti } = apktoolKos(["version"], 60_000);
  const apktool = cikti.split("\n").map((s) => s.trim()).find((s) => s.length > 0) ?? "";
  const aapt2 = aapt2Surum();
  const gozlem = apktoolSurumGozlem(apktool);
  return { ok: true as const, arac: "reaplus_apktool_caps", apktool, aapt2, aapt2Tamam: aapt2 !== null, ...(gozlem ? { surumGozlem: gozlem } : {}) };
}

// WP-32-D: decode edilmiş projenin res/values[-*] yerel kaynak tabloları.
// Saf FS/metin okumasıdır; apktool çağrılmaz, ikili XML çözülmez.
const KAYNAK_AD = /\<([A-Za-z_][\w-]*)\s+name\s*=\s*["']([^"']+)["']/g;
type LocaleSec = { locale?: string; offset?: number; limit?: number };

export function reaplus_apktool_resources(projeDir: string, sec: LocaleSec = {}) {
  const engel = (neden: string) => ({ ok: false as const, code: "capability_unsupported", neden });
  if (!projeDir || !existsSync(projeDir)) return engel("Proje dizini yok");
  const res = join(projeDir, "res");
  if (!existsSync(res)) return engel("Decode projesinde res dizini yok");
  const offset = sec.offset ?? 0, limit = sec.limit ?? 25;
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(limit) || limit < 1 || limit > 1000)
    return engel("geçersiz offset/limit");
  let klasorler;
  try { klasorler = readdirSync(res, { withFileTypes: true }); } catch { return engel("res dizini okunamadı"); }
  const locales = klasorler
    .filter((d) => d.isDirectory() && (d.name === "values" || /^values-.+/.test(d.name)))
    .map((d) => ({ locale: d.name === "values" ? "default" : d.name.slice("values-".length), dir: join(res, d.name) }))
    .filter((l) => sec.locale === undefined || l.locale === sec.locale)
    // Varsayılan tablo önce, sonra yerel kod alfabetik (deterministik sıra).
    .sort((a, b) => a.locale === "default" ? -1 : b.locale === "default" ? 1 : a.locale.localeCompare(b.locale));
  if (!locales.length) return engel(sec.locale ? `Yerel kaynak tablosu yok: ${sec.locale}` : "Yerel kaynak tablosu yok");
  const tablolar = locales.map((l) => {
    const kayitlar: { dosya: string; ad: string; tur: string }[] = [];
    let dosyalar: string[] = [];
    try { dosyalar = readdirSync(l.dir).filter((d) => d.toLowerCase().endsWith(".xml")).sort(); } catch { dosyalar = []; }
    for (const dosya of dosyalar) {
      let metin = "";
      try { metin = readFileSync(join(l.dir, dosya), "utf8"); } catch { continue; }
      for (const m of metin.matchAll(KAYNAK_AD)) kayitlar.push({ dosya, ad: m[2] as string, tur: m[1] as string });
    }
    return { ...l, dosyalar, kayitlar };
  });
  return {
    ok: true as const, arac: "reaplus_apktool_resources", tool: "reaplus_apktool_resources",
    summary: `${tablolar.length} yerel tablo${sec.locale ? ` (${sec.locale})` : ""}`,
    details: {
      proje: projeDir, seciliLocale: sec.locale ?? null,
      locales: tablolar.slice(offset, offset + limit),
      page: {
        items: tablolar.slice(offset, offset + limit), offset, limit, total: tablolar.length,
        next_offset: offset + limit < tablolar.length ? offset + limit : null,
      },
      truncated: { locales: offset + limit < tablolar.length },
    },
  };
}

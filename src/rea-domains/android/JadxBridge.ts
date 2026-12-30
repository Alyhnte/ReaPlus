// Jadx köprüsü: headless decompile (throw etmez; her başarısızlık ok:false döner).
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { accessSync, constants as fsSabitleri, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { getCacheSlot, markCacheReady, touchCacheHit } from "../re-workbench/ProjectCache.js";

// Katalog/facade ile uyumlu araç adları (reaplus_ prefix zorunlu).
// Not: yeni WP-32-D araçları (reaplus_jadx_class_view / reaplus_jadx_method_view /
// reaplus_android_jni) bu katalog dizisine ENTEGRASYON dalgasında eklenir; mevcut
// 7 adlık sözleşme korunur (jadx-full.test.mjs).
export const JADX_TOOLS = ["reaplus_jadx_manifest", "reaplus_jadx_classes", "reaplus_jadx_decompile", "reaplus_jadx_full", "reaplus_jadx_methods", "reaplus_jadx_xrefs", "reaplus_jadx_read", "reaplus_jadx_class_view", "reaplus_jadx_method_view", "reaplus_android_jni"] as const;

type Hata = { ok: false; code: "capability_unsupported"; neden: string };
const hata = (neden: string): Hata => ({ ok: false as const, code: "capability_unsupported", neden });

// ---------------------------------------------------------------- keşif ----

export interface JadxCommand {
  komut: string;
  onEkArgs: string[];
  kaynak: string;
}

// Java komutu: JAVA_HOME/bin/java (varsa) önce, yoksa PATH'teki java
// (PATH'te de yoksa spawn ENOENT verir ve koşucu bunu ok:false'a çevirir).
export function resolveJavaCommand(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string {
  const javaHome = (env.JAVA_HOME ?? "").trim();
  if (javaHome) {
    const aday = join(javaHome, "bin", platform === "win32" ? "java.exe" : "java");
    if (existsSync(aday)) return aday;
  }
  return "java";
}

// Windows: `where jadx` çıktısındaki launcher'ın yanındaki lib/jadx-*-all.jar.
// Dağıtım düzeni bin/jadx.bat + lib/… olduğundan hem aynı dizin hem üst dizin taranır.
function windowsJarBul(): { jar: string | null; launcher: string | null } {
  try {
    const r = spawnSync("where", ["jadx"], { encoding: "utf8", timeout: 30_000, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    if (r.error || (r.status ?? 1) !== 0) return { jar: null, launcher: null };
    const satirlar = (r.stdout ?? "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    for (const launcher of satirlar) {
      for (const kok of [dirname(launcher), join(dirname(launcher), "..")]) {
        const lib = join(kok, "lib");
        if (!existsSync(lib)) continue;
        const jar = readdirSync(lib).filter((f) => /^jadx-.*-all\.jar$/i.test(f)).sort()[0];
        if (jar) return { jar: join(lib, jar), launcher };
      }
    }
    return { jar: null, launcher: satirlar[0] ?? null };
  } catch {
    return { jar: null, launcher: null };
  }
}

// POSIX `jadx` keşfi: PATH dizinlerinde çalıştırılabilir dosya arar.
// Bulunamazsa null (Windows `where` dalıyla aynı dürüstlük).
function posixJadxBul(env: NodeJS.ProcessEnv): JadxCommand | null {
  const pathEnv = (env.PATH ?? "").trim();
  if (!pathEnv) return null;
  for (const ham of pathEnv.split(":")) {
    const dir = (ham ?? "").trim();
    if (!dir) continue;
    const aday = join(dir, "jadx");
    try {
      if (!existsSync(aday)) continue;
      accessSync(aday, fsSabitleri.X_OK);
      return { komut: "jadx", onEkArgs: [], kaynak: "PATH" };
    } catch {
      continue;
    }
  }
  return null;
}

// jadx keşfi (sıra): REA_JADX_JAR → REA_JADX_BIN → Windows where+jar → POSIX jadx.
// Env değişkeni tanımlıysa otoritatif sayılır: gösterdiği dosya yoksa sessizce
// başka keşfe düşülmez, null döner (bozuk yapılandırma açıkça görünsün).
export function resolveJadxCommand(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): JadxCommand | null {
  const jarEnv = (env.REA_JADX_JAR ?? "").trim();
  if (jarEnv) {
    if (!existsSync(jarEnv)) return null;
    // jadx fat-jar'i -jar ile degil -cp + ana sinif ile kosulur (1.5.x'te
    // -jar asilabiliyor; resmi jadx.bat da -cp jadx.cli.JadxCLI kullanir).
    return { komut: resolveJavaCommand(env, platform), onEkArgs: ["-cp", jarEnv, "jadx.cli.JadxCLI"], kaynak: "REA_JADX_JAR" };
  }
  const binEnv = (env.REA_JADX_BIN ?? "").trim();
  if (binEnv) {
    const yolIcerir = binEnv.includes("/") || binEnv.includes("\\");
    if (yolIcerir && !existsSync(binEnv)) return null;
    // Windows'ta .bat/.cmd doğrudan spawn edilemez; cmd.exe üstünden koşulur.
    if (platform === "win32" && /\.(bat|cmd)$/i.test(binEnv)) {
      return { komut: "cmd.exe", onEkArgs: ["/d", "/c", binEnv], kaynak: "REA_JADX_BIN" };
    }
    return { komut: binEnv, onEkArgs: [], kaynak: "REA_JADX_BIN" };
  }
  if (platform === "win32") {
    const { jar, launcher } = windowsJarBul();
    if (jar) return { komut: resolveJavaCommand(env, platform), onEkArgs: ["-cp", jar, "jadx.cli.JadxCLI"], kaynak: "where jadx + lib jar" };
    if (launcher) return { komut: "cmd.exe", onEkArgs: ["/d", "/c", launcher], kaynak: "where jadx" };
    return null;
  }
  // POSIX: launcher PATH'te GERÇEKTEN aranır (Windows `where` karşılığı).
  // Körü körüne non-null dönülmez; yoksa null → dürüst "jadx bulunamadı"
  // kapısı (docs-examples gate'i de buradan beslenir; CI/offline yeşil kalır).
  // Salt fs taramasıdır: spawn/timer yok, asılı kaynak bırakmaz.
  return posixJadxBul(env);
}

// ---------------------------------------------------------------- koşucu ---

interface JadxKosSonuc {
  ok: boolean;
  neden?: string;
  stdout: string;
  stderr: string;
  // jadx kısmi hata özeti ("finished with errors, count: N"): exit=1 ama çıktı üretildi.
  hataliSinif?: number;
}

// jadx günlükleri stdout'a yazar (stderr genelde boş); hata kuyruğu ikisinden beslenir.
function kosKuyrugu(kos: JadxKosSonuc): string {
  return (kos.stderr.trim() || kos.stdout.trim()).slice(-500) || "yok";
}

function hataliSinifSayisi(stdout: string, stderr: string): number | undefined {
  const m = /finished with errors, count:\s*(\d+)/i.exec(`${stdout}\n${stderr}`);
  return m ? Number(m[1]) : undefined;
}

const CMD_GUVENSIZ = /[&|^%<>!"\r\n\0]/;

// Ortak koşucu: asla throw etmez. spawnSync error/status/timeout ok:false
// nedenine çevrilir; neden, stderr kuyruğunu (son 500 karakter) taşır.
function jadxKos(args: string[], sureMs = 300_000): JadxKosSonuc {
  const cmd = resolveJadxCommand();
  if (!cmd) {
    return {
      ok: false,
      neden: "jadx bulunamadı (REA_JADX_JAR veya REA_JADX_BIN tanımlayın ya da jadx'i PATH'e kurun: https://github.com/skylot/jadx)",
      stdout: "",
      stderr: "",
    };
  }
  const tumArg = [...cmd.onEkArgs, ...args];
  if (cmd.komut === "cmd.exe") {
    for (const arg of tumArg.slice(2)) {
      if (CMD_GUVENSIZ.test(arg)) {
        return { ok: false, neden: `Windows cmd.exe için güvensiz karakter reddedildi: ${arg.slice(0, 80)}`, stdout: "", stderr: "" };
      }
    }
  }
  let r: SpawnSyncReturns<string>;
  try {
    r = spawnSync(cmd.komut, tumArg, {
      encoding: "utf8",
      timeout: sureMs,
      maxBuffer: 16 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
  } catch (e) {
    return { ok: false, neden: `jadx başlatılamadı (${cmd.kaynak}): ${e instanceof Error ? e.message : String(e)}`, stdout: "", stderr: "" };
  }
  const stdout = typeof r.stdout === "string" ? r.stdout : "";
  const stderr = typeof r.stderr === "string" ? r.stderr : "";
  const kuyruk = (stderr.trim() || stdout.trim()).slice(-500);
  if (r.error) {
    const kod = (r.error as NodeJS.ErrnoException).code ?? "";
    if (kod === "ETIMEDOUT") return { ok: false, neden: `jadx zaman aşımı (${sureMs}ms)${kuyruk ? `: ${kuyruk}` : ""}`, stdout, stderr };
    if (kod === "ENOENT") return { ok: false, neden: `jadx/java çalıştırılamadı (ENOENT, kaynak: ${cmd.kaynak}, komut: ${cmd.komut}) — JDK ve jadx kurulumunu doğrulayın`, stdout, stderr };
    return { ok: false, neden: `jadx çalıştırma hatası: ${r.error.message}${kuyruk ? ` — ${kuyruk}` : ""}`, stdout, stderr };
  }
  if ((r.status ?? 1) !== 0) {
    // Kısmi başarı: jadx bazı sınıfları decompile edemeyip exit=1 verir ama kalan
    // çıktıyı yazar ("finished with errors, count: N", canlı: Fitify.apk 3552 hata /
    // 28694 .java). Bunu koşu başarısızlığı saymak üretilen çıktıyı çöpe atar;
    // çağıranlar çıktıyı (manifest/sınıf/dosya) ayrıca doğruladığı için burası
    // yalnızca "koşu tamamlandı, N sınıf hatalı" bilgisini taşımalı.
    const hataliSinif = hataliSinifSayisi(stdout, stderr);
    if (hataliSinif !== undefined) return { ok: true, hataliSinif, stdout, stderr };
    return { ok: false, neden: `jadx başarısız (kod=${r.status ?? "?"})${kuyruk ? `: ${kuyruk}` : ""}`, stdout, stderr };
  }
  return { ok: true, stdout, stderr };
}

// ------------------------------------------------------------ saf yardımcılar

// Yardımcı: dizindeki tüm .java dosyalarını recursive topla (dizin yoksa boş).
function javaDosyalari(dizin: string): string[] {
  const bulunan: string[] = [];
  let girdiler;
  try {
    girdiler = readdirSync(dizin, { withFileTypes: true });
  } catch {
    return bulunan;
  }
  for (const girdi of girdiler) {
    const yol = join(dizin, girdi.name);
    if (girdi.isDirectory()) bulunan.push(...javaDosyalari(yol));
    else if (girdi.name.endsWith(".java")) bulunan.push(yol);
  }
  return bulunan;
}

// Göreli .java yolundan FQCN üret: "com/ornek/api/ApiClient.java" → "com.ornek.api.ApiClient".
export function fqcnFromRelativeJavaPath(goreliYol: string): string {
  return goreliYol.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\.java$/i, "").split("/").filter(Boolean).join(".");
}

// Çıktı dizininden FQCN listesi: "sources" alt dizini varsa kök odur
// (jadx düzeni: <out>/sources/<paket>/…), yoksa dizinin kendisi.
export function collectClassFqcns(ciktiDir: string): string[] {
  const sources = join(ciktiDir, "sources");
  const kok = existsSync(sources) ? sources : ciktiDir;
  return javaDosyalari(kok)
    .map((d) => fqcnFromRelativeJavaPath(relative(kok, d)))
    .filter(Boolean)
    .sort();
}

// AndroidManifest.xml saf ayrıştırıcısı (jadx gerektirmez, inline XML ile test edilir).
export function parseAndroidManifestXml(xml: string): { paket: string | null; izinler: string[]; aktiviteler: string[] } {
  const tekilles = (liste: string[]) => [...new Set(liste)];
  const paket = /<manifest\b[^>]*\bpackage\s*=\s*"([^"]+)"/.exec(xml)?.[1] ?? /<manifest\b[^>]*\bpackage\s*=\s*'([^']+)'/.exec(xml)?.[1] ?? null;
  const adlar = (desen: RegExp) => [...xml.matchAll(desen)].map((m) => m[1] ?? "").filter(Boolean);
  return {
    paket,
    izinler: tekilles([
      ...adlar(/<uses-permission(?:-sdk-23)?\b[^>]*\bandroid:name\s*=\s*"([^"]+)"/g),
      ...adlar(/<uses-permission(?:-sdk-23)?\b[^>]*\bandroid:name\s*=\s*'([^']+)'/g),
    ]),
    aktiviteler: tekilles([
      ...adlar(/<activity(?:-alias)?\b[^>]*\bandroid:name\s*=\s*"([^"]+)"/g),
      ...adlar(/<activity(?:-alias)?\b[^>]*\bandroid:name\s*=\s*'([^']+)'/g),
    ]),
  };
}

// Dizinde ada göre ilk dosyayı recursive bul (manifest konumu düzene göre değişir).
function dosyaBul(dizin: string, ad: string): string | null {
  let girdiler;
  try {
    girdiler = readdirSync(dizin, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const girdi of girdiler) {
    const yol = join(dizin, girdi.name);
    if (girdi.isFile() && girdi.name === ad) return yol;
    if (girdi.isDirectory()) {
      const bulunan = dosyaBul(yol, ad);
      if (bulunan) return bulunan;
    }
  }
  return null;
}

function geciciTemizle(dir: string) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // Temizlik hatası sonucu değiştirmez.
  }
}

// ----------------------------------------------------------------- araçlar --

// AndroidManifest.xml özeti: kalıcı SHA-256 önbelleği açıksa ikinci çağrıda JVM açmadan okur.
export function reaplus_jadx_manifest(apkYolu: string) {
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const cmd = resolveJadxCommand();
  const cacheExtra = `manifest:${cmd ? `${cmd.komut}:${cmd.onEkArgs.join(" ")}` : "none"}`;
  const slot = getCacheSlot("jadx", apkYolu, cacheExtra);
  if (slot.enabled && slot.ready) {
    const cachedManifest = dosyaBul(slot.dir, "AndroidManifest.xml");
    if (cachedManifest) {
      try {
        const parsed = parseAndroidManifestXml(readFileSync(cachedManifest, "utf8"));
        if (parsed.paket) {
          touchCacheHit(slot);
          return { ok: true as const, arac: "reaplus_jadx_manifest", apk: apkYolu, paket: parsed.paket, izinler: parsed.izinler, aktiviteler: parsed.aktiviteler, cache_hit: true };
        }
      } catch { /* fall through to re-run */ }
    }
  }
  let hedefDir: string;
  const geciciMi = !slot.enabled;
  try {
    hedefDir = slot.enabled ? slot.dir : mkdtempSync(join(tmpdir(), "rea-jadx-manifest-"));
    if (slot.enabled) mkdirSync(hedefDir, { recursive: true });
  } catch (e) {
    return hata(`Geçici dizin oluşturulamadı: ${e instanceof Error ? e.message : String(e)}`);
  }
  try {
    const kos = jadxKos(["-d", hedefDir, "--no-src", apkYolu]);
    if (!kos.ok) return hata(kos.neden ?? "jadx çalışmadı");
    const manifestYolu = dosyaBul(hedefDir, "AndroidManifest.xml");
    if (!manifestYolu) return hata(`jadx çıktısında AndroidManifest.xml bulunamadı (günlük: ${kosKuyrugu(kos)})`);
    const parsed = parseAndroidManifestXml(readFileSync(manifestYolu, "utf8"));
    if (!parsed.paket) return hata("AndroidManifest.xml içinde package özniteliği bulunamadı");
    if (slot.enabled) markCacheReady(slot, apkYolu, { extraKey: cacheExtra });
    return { ok: true as const, arac: "reaplus_jadx_manifest", apk: apkYolu, paket: parsed.paket, izinler: parsed.izinler, aktiviteler: parsed.aktiviteler, ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
  } catch (e) {
    return hata(`Manifest okunamadı: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    if (geciciMi) geciciTemizle(hedefDir);
  }
}

// Sınıf listesi: kalıcı SHA-256 önbelleği açıksa ikinci çağrıda diskten milisaniyelerde döner.
export function reaplus_jadx_classes(apkYolu: string, limit = 200) {
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const cmd = resolveJadxCommand();
  const cacheExtra = `sources:${cmd ? `${cmd.komut}:${cmd.onEkArgs.join(" ")}` : "none"}`;
  const slot = getCacheSlot("jadx", apkYolu, cacheExtra);
  if (slot.enabled && slot.ready) {
    const cachedClasses = collectClassFqcns(slot.dir);
    if (cachedClasses.length > 0) {
      touchCacheHit(slot);
      return { ok: true as const, arac: "reaplus_jadx_classes", toplam_sinif: cachedClasses.length, siniflar: cachedClasses.slice(0, limit), cache_hit: true };
    }
  }
  let hedefDir: string;
  const geciciMi = !slot.enabled;
  try {
    hedefDir = slot.enabled ? slot.dir : mkdtempSync(join(tmpdir(), "rea-jadx-classes-"));
    if (slot.enabled) mkdirSync(hedefDir, { recursive: true });
  } catch (e) {
    return hata(`Geçici dizin oluşturulamadı: ${e instanceof Error ? e.message : String(e)}`);
  }
  try {
    const kos = jadxKos(["-d", hedefDir, "--no-res", apkYolu]);
    if (!kos.ok) return hata(kos.neden ?? "jadx çalışmadı");
    const siniflar = collectClassFqcns(hedefDir);
    if (siniflar.length === 0) return hata(`jadx çıktısında hiç .java üretilmedi (günlük: ${kosKuyrugu(kos)})`);
    if (slot.enabled) markCacheReady(slot, apkYolu, { extraKey: cacheExtra });
    return { ok: true as const, arac: "reaplus_jadx_classes", toplam_sinif: siniflar.length, siniflar: siniflar.slice(0, limit), ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
  } finally {
    if (geciciMi) geciciTemizle(hedefDir);
  }
}

// Tek sınıf decompile: --single-class/--single-class-output ile tek dosyaya yazar;
// dosya yoksa ya da boşsa başarı sayılmaz.
export function reaplus_jadx_decompile(apkYolu: string, sinif: string, ciktiDir: string) {
  if (!sinif) return hata("Sınıf adı boş");
  if (sinif.includes("/") || sinif.includes("\\") || sinif.includes("..") || CMD_GUVENSIZ.test(sinif)) {
    return hata(`geçersiz sınıf adı (yol kaçışı veya yasak karakter): ${sinif.slice(0, 80)}`);
  }
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const kisaAd = sinif.split(/[.$]/).filter(Boolean).pop() ?? sinif;
  const hedefDosya = join(ciktiDir, `${kisaAd}.java`);
  try {
    mkdirSync(ciktiDir, { recursive: true });
  } catch (e) {
    return hata(`Çıktı dizini oluşturulamadı: ${e instanceof Error ? e.message : String(e)}`);
  }
  let oncekiMtime = -1;
  try {
    oncekiMtime = existsSync(hedefDosya) ? statSync(hedefDosya).mtimeMs : -1;
  } catch {
    oncekiMtime = -1;
  }
  const kos = jadxKos(["--single-class", sinif, "--single-class-output", hedefDosya, apkYolu]);
  if (!kos.ok) return hata(kos.neden ?? "jadx çalışmadı");
  let boyut = 0;
  let mtime = -1;
  try {
    if (existsSync(hedefDosya)) {
      const bilgi = statSync(hedefDosya);
      boyut = bilgi.size;
      mtime = bilgi.mtimeMs;
    }
  } catch {
    boyut = 0;
    mtime = -1;
  }
  if (boyut <= 0 || (oncekiMtime >= 0 && mtime <= oncekiMtime)) return hata(`jadx ${sinif} için yeni çıktı üretmedi (dosya yok/boş/eski: ${hedefDosya}; günlük: ${kosKuyrugu(kos)})`);
  return { ok: true as const, arac: "reaplus_jadx_decompile", sinif, ciktiDir, dosya: hedefDosya, bayt: boyut, ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
}

// Method imza deseni: erişim belirteçli bildirim satırları.
const METHOD_DESENI = /(public|private|protected) .*\(.*\)/;

// Tüm APK decompile: koşu öncesi mevcut .java kümesi snapshot'lanır; yalnız bu
// koşuda YENİ üretilen dosyalar sayılır, yeni dosya yoksa başarı sayılmaz.
export function reaplus_jadx_full(apkYolu: string, ciktiDir: string) {
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const onceki = new Set(existsSync(ciktiDir) ? javaDosyalari(ciktiDir) : []);
  const kos = jadxKos(["-d", ciktiDir, apkYolu], 600_000);
  if (!kos.ok) return hata(kos.neden ?? "jadx çalışmadı");
  const yeni = javaDosyalari(ciktiDir).filter((d) => !onceki.has(d));
  if (yeni.length === 0) return hata(`jadx yeni .java üretmedi (önceden mevcut ${onceki.size} dosya sayılmadı; günlük: ${kosKuyrugu(kos)})`);
  return { ok: true as const, arac: "reaplus_jadx_full", ciktiDir, java_dosya_sayisi: yeni.length, ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
}

// Çıktı dizinindeki method imzaları (jadx gerektirmez, salt dosya tarama).
export function reaplus_jadx_methods(ciktiDir: string, sinifFiltre?: string, limit = 200) {
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const methodlar: { sinif: string; method: string }[] = [];
  for (const dosya of javaDosyalari(ciktiDir)) {
    const sinif = dosya.split(/[\\/]/).pop()?.replace(/\.java$/, "") ?? dosya;
    if (sinifFiltre && !sinif.includes(sinifFiltre) && !dosya.includes(sinifFiltre)) continue;
    for (const satir of readFileSync(dosya, "utf8").split("\n")) {
      if (METHOD_DESENI.test(satir)) {
        methodlar.push({ sinif, method: satir.trim() });
        if (methodlar.length >= limit) return { ok: true as const, arac: "reaplus_jadx_methods", methodlar };
      }
    }
  }
  return { ok: true as const, arac: "reaplus_jadx_methods", methodlar };
}

// Terim geçen satırlar: ajanın xref takibi için (dosya:satır:metin).
export function reaplus_jadx_xrefs(ciktiDir: string, terim: string, limit = 100) {
  if (!terim) return hata("Arama terimi boş");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const kayitlar: { dosya: string; satir: number; metin: string }[] = [];
  for (const dosya of javaDosyalari(ciktiDir)) {
    const satirlar = readFileSync(dosya, "utf8").split("\n");
    for (let i = 0; i < satirlar.length; i++) {
      const metin = (satirlar[i] ?? "").trim();
      if (metin.includes(terim)) {
        kayitlar.push({ dosya, satir: i + 1, metin });
        if (kayitlar.length >= limit) return { ok: true as const, arac: "reaplus_jadx_xrefs", kayitlar };
      }
    }
  }
  return { ok: true as const, arac: "reaplus_jadx_xrefs", kayitlar };
}

// Sınıfın .java dosyasını bul, ilk 400 satırını döndür (ajan okusun diye).
export function reaplus_jadx_read(ciktiDir: string, sinif: string) {
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const hedef = javaDosyalari(ciktiDir).find((d) => d.endsWith(`${sinif}.java`) || d.includes(sinif));
  if (!hedef) return hata(`Sınıf bulunamadı: ${sinif}`);
  const satirlar = readFileSync(hedef, "utf8").split("\n");
  return { ok: true as const, arac: "reaplus_jadx_read", dosya: hedef, toplam_satir: satirlar.length, satirlar: satirlar.slice(0, 400) };
}

// ------------------------------------------------------- WP-32-D görünümler --

type GorunumSec = { offset?: number; limit?: number };
const VARS_SAYFA = 25, SAYFA_MAKS = 1000;

function gorunumSayfa<T>(rows: T[], sec: GorunumSec) {
  const offset = sec.offset ?? 0, limit = sec.limit ?? VARS_SAYFA;
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(limit) || limit < 1 || limit > SAYFA_MAKS) return null;
  return {
    items: rows.slice(offset, offset + limit), offset, limit, total: rows.length,
    next_offset: offset + limit < rows.length ? offset + limit : null,
  };
}

function sinifDosyasi(ciktiDir: string, sinif: string): string | null {
  if (!existsSync(ciktiDir)) return null;
  const sources = join(ciktiDir, "sources");
  const kok = existsSync(sources) ? sources : ciktiDir;
  return javaDosyalari(kok).find((d) =>
    d.endsWith(`${sinif}.java`) || fqcnFromRelativeJavaPath(relative(kok, d)) === sinif) ?? null;
}

const ALAN_DESENI = /^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public|private|protected|static|final|transient|volatile|synchronized|native|abstract|strictfp|default)\s+(?:[\w$<>\[\],.?]+\s+)+[\w$]+\s*(?:=.*)?;\s*$/;

type MetodGorunum = {
  ad: string; imza: string; satir: number; baslangicSatir: number | null;
  bitisSatir: number | null; govde: { no: number; metin: string }[]; not?: string;
};

function metodlariCoz(satirlar: string[]): MetodGorunum[] {
  const out: MetodGorunum[] = [];
  for (let i = 0; i < satirlar.length; i++) {
    const satir = satirlar[i] ?? "";
    if (!METHOD_DESENI.test(satir)) continue;
    const ad = /\b([A-Za-z_$][\w$]*)\s*\(/.exec(satir)?.[1];
    if (!ad) continue;
    const imza = satir.trim().replace(/\s*\{\s*$/, "");
    let ac: { satir: number; kolon: number } | null = null;
    let kap: { satir: number; kolon: number } | null = null;
    let derinlik = 0;
    for (let j = i; j < satirlar.length && !kap; j++) {
      const sat = satirlar[j] ?? "";
      for (let k = 0; k < sat.length; k++) {
        const c = sat[k];
        if (c === "{") { if (!ac) ac = { satir: j, kolon: k }; derinlik++; }
        else if (c === "}") {
          derinlik--;
          if (derinlik === 0 && ac) { kap = { satir: j, kolon: k }; break; }
        }
      }
    }
    if (!ac || !kap || kap.satir <= ac.satir) {
      out.push({ ad, imza, satir: i + 1, baslangicSatir: null, bitisSatir: null, govde: [], not: "gövde yok (soyut/yerel metod)" });
      continue;
    }
    const govde = satirlar.slice(ac.satir + 1, kap.satir)
      .map((s, ix) => ({ no: ac!.satir + 2 + ix, metin: s.trim() }))
      .filter((x) => x.metin !== "");
    out.push({ ad, imza, satir: i + 1, baslangicSatir: ac.satir + 1, bitisSatir: kap.satir + 1, govde });
    i = kap.satir;
  }
  return out;
}

export function reaplus_jadx_class_view(ciktiDir: string, sinif: string, sec: GorunumSec = {}) {
  if (!sinif) return hata("Sınıf adı boş");
  const dosya = sinifDosyasi(ciktiDir, sinif);
  if (!dosya) return hata(`Çıktı dizininde sınıf yok: ${sinif}`);
  const sayfalar = { alanlar: gorunumSayfa([], sec), metodlar: gorunumSayfa([], sec) };
  if (!sayfalar.alanlar || !sayfalar.metodlar) return hata("geçersiz offset/limit");
  const satirlar = readFileSync(dosya, "utf8").split("\n");
  const alanlar = satirlar.flatMap((s, ix) => ALAN_DESENI.test(s) ? [{ no: ix + 1, metin: s.trim() }] : []);
  const metodlar = metodlariCoz(satirlar).map((m) => ({ ad: m.ad, imza: m.imza, satir: m.satir, govdeSatirlari: m.govde.length }));
  return {
    ok: true as const, tool: "reaplus_jadx_class_view", dosya, sinif,
    details: {
      dosya, sinif, alanlar, metodlar,
      // İngilizce takma adlar MCP tüketicileri için; Türkçe alanlar korunur.
      fields: alanlar, methods: metodlar,
      fields_page: gorunumSayfa(alanlar, sec), methods_page: gorunumSayfa(metodlar, sec),
    },
  };
}

export function reaplus_jadx_method_view(ciktiDir: string, sinif: string, yontem: string, sec: GorunumSec = {}) {
  if (!sinif || !yontem) return hata("Sınıf ve metod adı gerekli");
  const dosya = sinifDosyasi(ciktiDir, sinif);
  if (!dosya) return hata(`Çıktı dizininde sınıf yok: ${sinif}`);
  const m = metodlariCoz(readFileSync(dosya, "utf8").split("\n")).find((x) => x.ad === yontem);
  if (!m) return hata(`Metod bulunamadı: ${sinif}.${yontem}`);
  const page = gorunumSayfa(m.govde, sec);
  if (!page) return hata("geçersiz offset/limit");
  return {
    ok: true as const, tool: "reaplus_jadx_method_view", dosya, sinif, yontem,
    details: { dosya, sinif, ad: m.ad, imza: m.imza, satir: m.satir, govdeVarMi: m.govde.length > 0, ...(m.not ? { not: m.not } : {}), body: m.govde, page },
  };
}

// --------------------------------------------------------------- JNI metin --

const JNI_TABLO = /\bJNINativeMethod\s+([A-Za-z_$][\w$]*)\s*\[\s*\]\s*=\s*\{([\s\S]*?)\};/g;
const JNI_GIRIS = /\{\s*"([^"]+)"\s*,\s*"([^"]+)"(?:\s*,\s*[^}]*)?\}/g;
const JNI_CAGRI = /\bRegisterNatives\s*\(\s*[^,]+,\s*[^,]+,\s*([A-Za-z_$][\w$]*)\s*,/g;
const JNI_SIMGE = /\b(Java_[A-Za-z0-9_$]+)\s*\(/g;
const LOAD_STATIC = /System\.loadLibrary\s*\(\s*(["'])([^"']+)\1\s*\)/g;
const LOAD_DINAMIK = /System\.loadLibrary\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g;

export function reaplus_android_jni(kaynak: string, sec: GorunumSec & { dosya?: string } = {}) {
  if (typeof kaynak !== "string" || !kaynak.trim()) return hata("JNI kaynak metni boş");
  if (kaynak.length > 4 * 1024 * 1024) return hata("JNI kaynak metni 4 MiB sınırını aşıyor");
  if (!gorunumSayfa([], sec)) return hata("geçersiz offset/limit");
  const natives: { table: string; name: string; signature: string; offset: number; call_offset?: number }[] = [];
  const unknown: { ifade: string; offset: number; reason: string }[] = [];
  for (const t of kaynak.matchAll(JNI_TABLO)) {
    const tablo = t[1] as string;
    const govde = t[2] as string;
    const tabloBas = t.index ?? 0;
    for (const g of govde.matchAll(JNI_GIRIS)) {
      const ham = g[0];
      const offset = tabloBas + (t[0] as string).indexOf(ham);
      if (natives.length < SAYFA_MAKS) natives.push({ table: tablo, name: g[1] as string, signature: g[2] as string, offset });
    }
  }
  for (const c of kaynak.matchAll(JNI_CAGRI)) {
    const tablo = c[1] as string;
    const offset = c.index ?? 0;
    const bagli = natives.filter((n) => n.table === tablo);
    if (!bagli.length) unknown.push({ ifade: tablo, offset, reason: "RegisterNatives tablosu çözülemedi" });
    else for (const n of bagli) if (n.call_offset === undefined) n.call_offset = offset;
  }
  const exports = [...kaynak.matchAll(JNI_SIMGE)].map((m) => ({ symbol: m[1] as string, offset: m.index ?? 0 }));
  const libraries = [...kaynak.matchAll(LOAD_STATIC)].map((m) => ({ name: m[2] as string, offset: m.index ?? 0 }));
  for (const m of kaynak.matchAll(LOAD_DINAMIK)) {
    unknown.push({ ifade: (m[1] as string).slice(0, 120), offset: m.index ?? 0, reason: "dinamik kütüphane adı" });
  }
  const kes = <T>(xs: T[]) => xs.slice(sec.offset ?? 0, (sec.offset ?? 0) + (sec.limit ?? VARS_SAYFA));
  const sinir = (n: number) => (sec.offset ?? 0) + (sec.limit ?? VARS_SAYFA) < n;
  return {
    ok: true as const, tool: "reaplus_android_jni",
    summary: `${natives.length} native, ${exports.length} JNI simgesi, ${libraries.length} kütüphane`,
    details: {
      ...(sec.dosya ? { dosya: sec.dosya } : {}),
      natives: kes(natives), exports: kes(exports), libraries: kes(libraries), unknown: kes(unknown),
      counts: { natives: natives.length, exports: exports.length, libraries: libraries.length, unknown: unknown.length },
      truncated: { natives: sinir(natives.length), exports: sinir(exports.length), libraries: sinir(libraries.length), unknown: sinir(unknown.length) },
    },
  };
}

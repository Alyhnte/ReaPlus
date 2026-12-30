// Jadx köprüsü: headless decompile (throw etmez; her başarısızlık ok:false döner).
import { spawn, spawnSync, type SpawnSyncReturns } from "node:child_process";
import { accessSync, constants as fsSabitleri, existsSync, mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { getCacheSlot, markCacheReady, touchCacheHit } from "../re-workbench/ProjectCache.js";
import { outlineJava, type JavaMethod } from "./javaOutline.js";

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

// Ortak hazırlık: komut keşfi + cmd.exe güvenlik kapısı.
function jadxHazirla(args: string[]): { cmd: JadxCommand; tumArg: string[] } | JadxKosSonuc {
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
  return { cmd, tumArg };
}

// Süreç sonucunu JadxKosSonuc'a çevirir (senkron ve asenkron koşucu ortak kullanır).
function jadxDegerlendir(cmd: JadxCommand, sureMs: number, r: { status: number | null; stdout?: unknown; stderr?: unknown; error?: Error }): JadxKosSonuc {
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

// Ortak koşucu: asla throw etmez. spawnSync error/status/timeout ok:false
// nedenine çevrilir; neden, stderr kuyruğunu (son 500 karakter) taşır.
function jadxKos(args: string[], sureMs = 300_000): JadxKosSonuc {
  const h = jadxHazirla(args);
  if (!("cmd" in h)) return h;
  let r: SpawnSyncReturns<string>;
  try {
    r = spawnSync(h.cmd.komut, h.tumArg, {
      encoding: "utf8",
      timeout: sureMs,
      maxBuffer: 16 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
  } catch (e) {
    return { ok: false, neden: `jadx başlatılamadı (${h.cmd.kaynak}): ${e instanceof Error ? e.message : String(e)}`, stdout: "", stderr: "" };
  }
  return jadxDegerlendir(h.cmd, sureMs, r);
}

// Olay döngüsünü kilitlemeyen koşucu: uzun tam decompile sırasında sunucu yanıt vermeye
// devam eder; iptal/zaman aşımında yalnız bu çağrının başlattığı süreç ağacı öldürülür.
function jadxKosAsync(args: string[], sureMs: number, signal?: AbortSignal): Promise<JadxKosSonuc> {
  const h = jadxHazirla(args);
  if (!("cmd" in h)) return Promise.resolve(h);
  return new Promise((coz) => {
    const kuyruk = { stdout: "", stderr: "" };
    let hata: Error | undefined;
    let bitti = false;
    const cocuk = spawn(h.cmd.komut, h.tumArg, { stdio: ["ignore", "pipe", "pipe"], windowsHide: true, detached: process.platform !== "win32" });
    const oldur = (kod: string, mesaj: string) => {
      hata = Object.assign(new Error(mesaj), { code: kod });
      if (cocuk.pid === undefined) return;
      try {
        if (process.platform === "win32") spawnSync("taskkill", ["/pid", String(cocuk.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
        else process.kill(-cocuk.pid, "SIGKILL");
      } catch { /* süreç zaten bitmiş */ }
    };
    const zaman = setTimeout(() => oldur("ETIMEDOUT", "timeout"), sureMs);
    const iptal = () => oldur("ABORTED", "iptal edildi");
    signal?.addEventListener("abort", iptal, { once: true });
    const biriktir = (ad: "stdout" | "stderr") => (d: Buffer) => { kuyruk[ad] = (kuyruk[ad] + d.toString("utf8")).slice(-64 * 1024); };
    cocuk.stdout?.on("data", biriktir("stdout"));
    cocuk.stderr?.on("data", biriktir("stderr"));
    const bitir = (status: number | null) => {
      if (bitti) return;
      bitti = true;
      clearTimeout(zaman);
      signal?.removeEventListener("abort", iptal);
      coz(jadxDegerlendir(h.cmd, sureMs, { status, ...kuyruk, ...(hata ? { error: hata } : {}) }));
    };
    cocuk.on("error", (e) => { hata = e; bitir(null); });
    cocuk.on("close", bitir);
    if (signal?.aborted) iptal();
  });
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
function sinifSayfasi(siniflar: string[], offset: number, limit: number) {
  const next = offset + limit < siniflar.length ? offset + limit : null;
  return { toplam_sinif: siniflar.length, siniflar: siniflar.slice(offset, offset + limit), offset, limit, next_offset: next, truncated: next !== null };
}

export function reaplus_jadx_classes(apkYolu: string, limit = 200, offset = 0, filtre?: string) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 5000 || !Number.isInteger(offset) || offset < 0) return hata("geçersiz offset/limit (limit 1..5000)");
  const sec = (hepsi: string[]) => sinifSayfasi(filtre ? hepsi.filter((s) => s.toLowerCase().includes(filtre.toLowerCase())) : hepsi, offset, limit);
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const cmd = resolveJadxCommand();
  const cacheExtra = `sources:${cmd ? `${cmd.komut}:${cmd.onEkArgs.join(" ")}` : "none"}`;
  const slot = getCacheSlot("jadx", apkYolu, cacheExtra);
  if (slot.enabled && slot.ready) {
    const cachedClasses = collectClassFqcns(slot.dir);
    if (cachedClasses.length > 0) {
      touchCacheHit(slot);
      return { ok: true as const, arac: "reaplus_jadx_classes", ...sec(cachedClasses), cache_hit: true };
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
    return { ok: true as const, arac: "reaplus_jadx_classes", ...sec(siniflar), ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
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

// Tüm APK decompile: koşu öncesi mevcut .java kümesi snapshot'lanır; yalnız bu
// koşuda YENİ üretilen dosyalar sayılır, yeni dosya yoksa başarı sayılmaz.
function fullSonuc(ciktiDir: string, onceki: Set<string>, kos: JadxKosSonuc) {
  if (!kos.ok) return hata(kos.neden ?? "jadx çalışmadı");
  const yeni = javaDosyalari(ciktiDir).filter((d) => !onceki.has(d));
  if (yeni.length === 0) return hata(`jadx yeni .java üretmedi (önceden mevcut ${onceki.size} dosya sayılmadı; günlük: ${kosKuyrugu(kos)})`);
  return { ok: true as const, arac: "reaplus_jadx_full", ciktiDir, java_dosya_sayisi: yeni.length, ...(kos.hataliSinif !== undefined ? { hatali_sinif: kos.hataliSinif } : {}) };
}

export function reaplus_jadx_full(apkYolu: string, ciktiDir: string) {
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const onceki = new Set(existsSync(ciktiDir) ? javaDosyalari(ciktiDir) : []);
  return fullSonuc(ciktiDir, onceki, jadxKos(["-d", ciktiDir, apkYolu], 600_000));
}

// Sunucunun kullandığı varyant: jadx çalışırken olay döngüsü serbest kalır.
export async function reaplus_jadx_full_async(apkYolu: string, ciktiDir: string, signal?: AbortSignal) {
  if (!existsSync(apkYolu)) return hata(`APK yok: ${apkYolu}`);
  const onceki = new Set(existsSync(ciktiDir) ? javaDosyalari(ciktiDir) : []);
  return fullSonuc(ciktiDir, onceki, await jadxKosAsync(["-d", ciktiDir, apkYolu], 600_000, signal));
}

function sayfaGecerli(offset: number, limit: number, maks: number): boolean {
  return Number.isInteger(offset) && offset >= 0 && Number.isInteger(limit) && limit >= 1 && limit <= maks;
}

// Çıktı dizinindeki method bildirimleri (jadx gerektirmez, salt dosya tarama).
export function reaplus_jadx_methods(ciktiDir: string, sinifFiltre?: string, limit = 200, offset = 0) {
  if (!sayfaGecerli(offset, limit, 5000)) return hata("geçersiz offset/limit (limit 1..5000)");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const methodlar: { sinif: string; method: string; satir: number }[] = [];
  let toplam = 0;
  for (const dosya of javaDosyalari(ciktiDir).sort()) {
    const sinif = dosya.split(/[\\/]/).pop()?.replace(/\.java$/, "") ?? dosya;
    if (sinifFiltre && !sinif.includes(sinifFiltre) && !dosya.includes(sinifFiltre)) continue;
    for (const m of outlineJava(readFileSync(dosya, "utf8")).methods) {
      if (toplam >= offset && methodlar.length < limit) methodlar.push({ sinif, method: m.signature, satir: m.line });
      toplam++;
    }
  }
  const next = offset + limit < toplam ? offset + limit : null;
  return { ok: true as const, arac: "reaplus_jadx_methods", methodlar, toplam, offset, limit, next_offset: next, truncated: next !== null };
}

const XREF_TARAMA_TAVANI = 20_000;

// Terim geçen satırlar (düz metin araması, gerçek çağrı grafiği değildir).
export function reaplus_jadx_xrefs(ciktiDir: string, terim: string, limit = 100, offset = 0) {
  if (!terim) return hata("Arama terimi boş");
  if (!sayfaGecerli(offset, limit, 2000)) return hata("geçersiz offset/limit (limit 1..2000)");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const kayitlar: { dosya: string; satir: number; metin: string }[] = [];
  let toplam = 0;
  for (const dosya of javaDosyalari(ciktiDir).sort()) {
    const satirlar = readFileSync(dosya, "utf8").split("\n");
    for (let i = 0; i < satirlar.length && toplam < XREF_TARAMA_TAVANI; i++) {
      const metin = (satirlar[i] ?? "").trim();
      if (!metin.includes(terim)) continue;
      if (toplam >= offset && kayitlar.length < limit) kayitlar.push({ dosya, satir: i + 1, metin });
      toplam++;
    }
  }
  const next = offset + limit < toplam ? offset + limit : null;
  return { ok: true as const, arac: "reaplus_jadx_xrefs", kayitlar, toplam, offset, limit, next_offset: next, truncated: next !== null || toplam >= XREF_TARAMA_TAVANI };
}

// Sınıfın .java dosyasından bir pencere döndürür (varsayılan ilk 400 satır).
export function reaplus_jadx_read(ciktiDir: string, sinif: string, offset = 0, limit = 400) {
  if (!sayfaGecerli(offset, limit, 2000)) return hata("geçersiz offset/limit (limit 1..2000)");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const bul = sinifBul(ciktiDir, sinif);
  if (bul.dosya === null) return hata(bul.neden);
  const satirlar = readFileSync(bul.dosya, "utf8").split("\n");
  const next = offset + limit < satirlar.length ? offset + limit : null;
  return { ok: true as const, arac: "reaplus_jadx_read", dosya: bul.dosya, toplam_satir: satirlar.length, satirlar: satirlar.slice(offset, offset + limit), offset, next_offset: next };
}

// Sınıf adını dosyaya çevirir: önce tam FQCN, sonra tam dosya adı. Parça eşleşmesi yok
// ("Activity" MainActivity'yi döndürmez); iç sınıf dış sınıfın dosyasında aranır.
function sinifBul(ciktiDir: string, sinif: string): { dosya: string; ic: string | null } | { dosya: null; neden: string } {
  const sources = join(ciktiDir, "sources");
  const kok = existsSync(sources) ? sources : ciktiDir;
  const dosyalar = javaDosyalari(kok).sort();
  const fqcn = (d: string) => fqcnFromRelativeJavaPath(relative(kok, d));
  const parcalar = sinif.replace(/\.java$/, "").split(/[./$]/).filter(Boolean);
  for (let kes = parcalar.length; kes >= 1; kes--) {
    const ad = parcalar.slice(0, kes).join(".");
    const ic = kes < parcalar.length ? parcalar.slice(kes - 1).join(".") : null;
    const tam = dosyalar.filter((d) => fqcn(d) === ad);
    const adaylar = tam.length ? tam : dosyalar.filter((d) => fqcn(d).endsWith(`.${ad}`));
    if (adaylar.length === 1) return { dosya: adaylar[0] as string, ic };
    if (adaylar.length > 1) {
      return { dosya: null, neden: `Sınıf adı belirsiz: ${sinif}; tam adı verin (${adaylar.slice(0, 8).map(fqcn).join(", ")})` };
    }
  }
  return { dosya: null, neden: `Sınıf bulunamadı: ${sinif}` };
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

// İstenen iç sınıfa ait üyeleri seçer; iç sınıf istenmediyse dosyanın tamamı.
function uyeSec<T extends { className: string }>(uyeler: T[], ic: string | null): T[] {
  return ic === null ? uyeler : uyeler.filter((u) => u.className === ic || u.className.endsWith(`.${ic}`));
}

export function reaplus_jadx_class_view(ciktiDir: string, sinif: string, sec: GorunumSec = {}) {
  if (!sinif) return hata("Sınıf adı boş");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const bul = sinifBul(ciktiDir, sinif);
  if (bul.dosya === null) return hata(bul.neden);
  const dosya = bul.dosya;
  if (!gorunumSayfa([], sec)) return hata("geçersiz offset/limit");
  const ana = outlineJava(readFileSync(dosya, "utf8"));
  const alanlar = uyeSec(ana.fields, bul.ic).map((f) => ({ no: f.line, metin: f.text, sinif: f.className }));
  const metodlar = uyeSec(ana.methods, bul.ic).map((m) => ({ ad: m.name, imza: m.signature, satir: m.line, govdeSatirlari: m.body.length, sinif: m.className }));
  const alanSayfa = gorunumSayfa(alanlar, sec)!;
  const metodSayfa = gorunumSayfa(metodlar, sec)!;
  return {
    ok: true as const, tool: "reaplus_jadx_class_view", dosya, sinif,
    details: {
      dosya, sinif, alanlar: alanSayfa.items, metodlar: metodSayfa.items,
      // İngilizce takma adlar MCP tüketicileri için; Türkçe alanlar korunur.
      fields: alanSayfa.items, methods: metodSayfa.items,
      fields_page: alanSayfa, methods_page: metodSayfa,
    },
  };
}

export function reaplus_jadx_method_view(ciktiDir: string, sinif: string, yontem: string, sec: GorunumSec = {}) {
  if (!sinif || !yontem) return hata("Sınıf ve metod adı gerekli");
  if (!existsSync(ciktiDir)) return hata(`Çıktı dizini yok: ${ciktiDir}`);
  const bul = sinifBul(ciktiDir, sinif);
  if (bul.dosya === null) return hata(bul.neden);
  const dosya = bul.dosya;
  const tumu = uyeSec(outlineJava(readFileSync(dosya, "utf8")).methods, bul.ic);
  // Aşırı yüklemeler: ad yerine imza parçası ("foo(int") verilerek seçilebilir.
  const adaylar: JavaMethod[] = yontem.includes("(")
    ? tumu.filter((x) => x.signature.includes(yontem))
    : tumu.filter((x) => x.name === yontem);
  const m = adaylar.find((x) => x.bodyStart !== null) ?? adaylar[0];
  if (!m) return hata(`Metod bulunamadı: ${sinif}.${yontem}`);
  const page = gorunumSayfa(m.body, sec);
  if (!page) return hata("geçersiz offset/limit");
  return {
    ok: true as const, tool: "reaplus_jadx_method_view", dosya, sinif, yontem,
    details: {
      dosya, sinif, ad: m.name, imza: m.signature, satir: m.line, govdeVarMi: m.bodyStart !== null,
      ...(m.note ? { not: m.note } : {}),
      ...(adaylar.length > 1 ? { asiri_yuklemeler: adaylar.map((x) => x.signature) } : {}),
      body: page.items, page,
    },
  };
}

// --------------------------------------------------------------- JNI metin --

const JNI_TABLO = /\bJNINativeMethod\s+([A-Za-z_$][\w$]*)\s*\[\s*\]\s*=\s*\{([\s\S]*?)\};/g;
const JNI_GIRIS = /\{\s*"([^"]+)"\s*,\s*"([^"]+)"(?:\s*,\s*[^}]*)?\}/g;
// C (`(*env)->RegisterNatives(env, clazz, tablo, n)`) ve C++ (`env->RegisterNatives(clazz, tablo, n)`).
const JNI_CAGRI = /\bRegisterNatives\s*\(\s*(?:[^,;()]+,\s*){1,2}?([A-Za-z_$][\w$]*)\s*,\s*(?:\d|sizeof|[A-Za-z_(])/g;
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

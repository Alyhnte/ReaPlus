// rea-domains/apple: Mach-O + bundle + plist taraması (offline)
// Mach-O sihirleri ve Info.plist anahtarları saf TS ile okunur, xar açıcı yok.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { reaplus_macho_info, reaplus_macho_loads } from "./MachoBridge.js";
import { bplistCoz, plistXml } from "./Bplist.js";
export type ReaAppleResult =
  | { ok: true; tool: string; summary: string; details: Record<string, unknown> }
  | { ok: false; code: "capability_unsupported"; reason: string };
// Ortam kapısı: dosya yoksa ya da okunamazsa analiz yapılamaz.
function hamOku(yol: string): Buffer | null {
  // existsSync + try/catch ile silinmiş/bozuk hedef elenir.
  try { if (!existsSync(yol)) return null; return readFileSync(yol); }
  catch { return null; }
}
// Sihir oku: ilk 4 baytı LE hex olarak "cffaedfe" biçiminde verir.
function sihir(buf: Buffer): string { return buf.subarray(0, 4).toString("hex"); }

// CA FE BA BE hem big-endian FAT Mach-O hem Java class sihridir. JVM sınıfı,
// offset 4-5 minor (0 veya 0xFFFF), offset 6-7 major (45..70) ile ayrılır.
// Apache/older class versions below 45 are not valid class files.
export function isJavaClassMagic(buf: Uint8Array): boolean {
  if (buf.length < 8 || buf[0] !== 0xca || buf[1] !== 0xfe || buf[2] !== 0xba || buf[3] !== 0xbe) return false;
  const minor = (buf[4] << 8) | buf[5];
  const major = (buf[6] << 8) | buf[7];
  return (minor === 0 || minor === 0xffff) && major >= 45 && major <= 70;
}
// dyld yolları: metin içindeki .dylib/.framework yollarını toplar.
function dyldBul(txt: string): string[] {
  // LC_LOAD_DYLIB adları mutlak yol olduğundan metin taraması yeterlidir.
  const m = txt.match(/\/[\w.\-@/]+?\.(dylib|framework\/[\w.\-]+)/g);
  return [...new Set(m ?? [])].slice(0, 50);
}
// Mach-O/fat kontrolü: sihir + dyld yol listesi.
export function reaplus_apple_macho(yol: string): ReaAppleResult {
  const buf = hamOku(yol);
  // Dosya yoksa Mach-O bakılamaz.
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  // JVM class dosyası FAT sanılıp Hopper'a gönderilmemeli; bu kapı 8 baytla çalışır.
  if (isJavaClassMagic(buf)) {
    return { ok: false, code: "capability_unsupported", reason: "Java class dosyası (cafebabe + JVM major): Mach-O/FAT değil" };
  }
  if (buf.length < 32) return { ok: false, code: "capability_unsupported", reason: "dosya çok kısa" };
  const s = sihir(buf);
  // FAT tablosu ve dilim sınırları kontrol edilir: kesik tablo veya dosya dışı dilim başarı sayılmaz.
  const fatSihirleri = new Set(["cafebabe", "bebafeca", "cafebabf", "bfbafeca"]);
  if (fatSihirleri.has(s)) {
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const le = s === "bebafeca" || s === "bfbafeca";
    const fat64 = s === "cafebabf" || s === "bfbafeca";
    const nfat = dv.getUint32(4, le);
    const adim = fat64 ? 32 : 20;
    const tabanSonu = 8 + nfat * adim;
    if (nfat === 0 || nfat > 32 || tabanSonu > buf.length) {
      return { ok: false, code: "capability_unsupported", reason: `FAT tablosu kesik/bozuk: nfat=${nfat}` };
    }
    for (let i = 0; i < nfat; i++) {
      const p = 8 + i * adim;
      const off = fat64 ? dv.getBigUint64(p + 8, le) : BigInt(dv.getUint32(p + 8, le));
      const size = fat64 ? dv.getBigUint64(p + 16, le) : BigInt(dv.getUint32(p + 12, le));
      if (size === 0n || off < BigInt(tabanSonu) || off + size > BigInt(buf.length)) {
        return { ok: false, code: "capability_unsupported", reason: `FAT dilimi dosya dışında/kesik: dilim=${i}` };
      }
    }
  }
  // 64-bit LE cffaedfe, 64-bit BE feedfacf, 32-bit cefaedfe/feedface, FAT32/FAT64.
  const bilinen = new Set(["cffaedfe", "feedfacf", "cefaedfe", "feedface", "cafebabe", "bebafeca", "cafebabf", "bfbafeca"]);
  // Sihir tutmazsa Mach-O değildir.
  if (!bilinen.has(s)) return { ok: false, code: "capability_unsupported", reason: `Mach-O/fat sihri yok: ${s}` };
  // Dylib listesi load komutlarından; komut tablosu boşsa metin taraması.
  const komutlar = reaplus_macho_loads(yol, 256);
  const yuklenen = komutlar.ok
    ? [...new Set((komutlar.details.komutlar as { tur: string; yol?: string }[]).filter((k) => k.tur.endsWith("dylib") && k.tur !== "id_dylib" && k.yol).map((k) => k.yol as string))]
    : [];
  const dyld = yuklenen.length > 0 ? yuklenen : dyldBul(buf.toString("latin1"));
  const dyldKaynak = yuklenen.length > 0 ? "load_commands" : "metin_taramasi";
  const fatMi = fatSihirleri.has(s);
  return { ok: true, tool: "reaplus_apple_macho", summary: `sihir=${s}${fatMi ? " fat" : ""} dyld=${dyld.length}`, details: { sihir: s, fatMi, dyld, dyldKaynak } };
}
// Basit plist key parse: <key>X</key><string>Y</string> eşleşmesi.
function plistKey(txt: string, anahtar: string): string | null {
  // Boşluk/satır sonu farkını yutmak için \s* kullanılır.
  const m = txt.match(new RegExp(`<key>${anahtar}<\\/key>\\s*<string>([^<]*)<\\/string>`));
  return m?.[1] ?? null;
}
// Tip görünümü: değer daima ham metin tutulur; sayılar JS Number'a uğramaz.
type PlistTip = "string" | "integer" | "real" | "boolean";
type PlistDeger = { tip: PlistTip; deger: string };
// XML varlık çözümü: tek geçişte &lt; &gt; &amp; &apos; &quot; (çift çözümleme yok).
function xmlVarlikCoz(s: string): string {
  const harita: Record<string, string> = { lt: "<", gt: ">", amp: "&", apos: "'", quot: '"' };
  return s.replace(/&(lt|gt|amp|apos|quot);/g, (_, ad: string) => harita[ad] ?? `&${ad};`);
}
// Tip duyarlı değer okuma: tanınan düğüm yoksa null; integer/real ham metinle kayıpsız kalır.
function plistTipDeger(txt: string, anahtar: string): PlistDeger | null {
  const m = txt.match(new RegExp(
    `<key>${anahtar}<\\/key>\\s*(?:<string>([\\s\\S]*?)<\\/string>|<integer>([^<]*)<\\/integer>|<real>([^<]*)<\\/real>|<(true|false)\\s*\\/>)`));
  if (!m) return null;
  if (m[1] !== undefined) return { tip: "string", deger: xmlVarlikCoz(m[1]) };
  if (m[2] !== undefined) return { tip: "integer", deger: m[2].trim() };
  if (m[3] !== undefined) return { tip: "real", deger: m[3].trim() };
  return { tip: "boolean", deger: m[4] === "true" ? "true" : "false" };
}
// Tip görünümü kapsamı: aracın okuduğu kimlik/sürüm anahtarları.
const PLIST_ANAHTARLARI = [
  "CFBundleIdentifier", "CFBundleExecutable", "CFBundleName",
  "CFBundleVersion", "CFBundleShortVersionString", "MinimumOSVersion",
] as const;
// CarPlay sahneleri & yetkileri (video kabiliyetleri dahil, #19381)
function detectCarPlay(txt: string): {
  detected: boolean;
  scenes: string[];
  entitlements: string[];
  video_capable: boolean;
} {
  const scenes: string[] = [];
  for (const m of txt.matchAll(/<(?:key|string)>(CPTemplateApplication(?:Dashboard)?SceneSessionRoleApplication|CPSessionConfiguration|UISceneClassName|CPApplicationDelegate|CarPlay[A-Za-z0-9_.-]*)<\/(?:key|string)>/g)) {
    const val = m[1]!;
    if (!scenes.includes(val)) scenes.push(val);
  }
  const entitlements: string[] = [];
  for (const m of txt.matchAll(/<key>(com\.apple\.developer\.carplay-[a-z0-9.-]+)<\/key>/g)) {
    const ent = m[1]!;
    if (!entitlements.includes(ent)) entitlements.push(ent);
  }
  const videoCapable =
    entitlements.some((e) => /video|media|driving-task|entertainment|playback/i.test(e)) ||
    /<key>CPCarPlayVideoPlayback<\/key>\s*<true\s*\/>/i.test(txt) ||
    /carplay-video/i.test(txt);
  return {
    detected: scenes.length > 0 || entitlements.length > 0 || videoCapable,
    scenes,
    entitlements,
    video_capable: videoCapable,
  };
}

// Info.plist / Entitlements plist: CFBundleIdentifier + Executable + subject SHA-256 (#15134) + CarPlay (#19381).
export function reaplus_apple_plist(yol: string): ReaAppleResult {
  const buf = hamOku(yol);
  // Plist dosyası yoksa kapı dışıdır.
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  let txt = buf.toString("utf8");
  const ikili = buf.subarray(0, 8).toString("latin1") === "bplist00";
  if (ikili) {
    try { txt = plistXml(bplistCoz(buf)); }
    catch (e) { return { ok: false, code: "capability_unsupported", reason: `ikili plist çözülemedi: ${(e as Error).message}` }; }
  }
  // <plist> kökü yoksa Apple plist değildir.
  if (!txt.includes("<plist")) return { ok: false, code: "capability_unsupported", reason: "plist kökü yok" };
  const subjectSha256 = createHash("sha256").update(buf).digest("hex");
  const bundleId = plistKey(txt, "CFBundleIdentifier");
  const exec = plistKey(txt, "CFBundleExecutable") ?? plistKey(txt, "CFBundleName");
  const carplay = detectCarPlay(txt);
  // Entitlements plist'leri CFBundle anahtarı içermeyebilir ama CarPlay/developer yetkisi taşıyabilir.
  if (!bundleId && !exec && !carplay.detected) return { ok: false, code: "capability_unsupported", reason: "CFBundle anahtarı yok" };
  // Katkı alan: tip görünümü. Eski alanlar (bundleId/executable) yukarıdaki gibi birebir kalır.
  const anahtarTipleri: Record<string, PlistDeger> = {};
  for (const anahtar of PLIST_ANAHTARLARI) {
    const deger = plistTipDeger(txt, anahtar);
    if (deger) anahtarTipleri[anahtar] = deger;
  }
  const suFeedUrl = plistKey(txt, "SUFeedURL");
  const hasSparkleKey = /<key>SUPublic(?:ED|DSA)Key<\/key>/.test(txt);
  return {
    ok: true,
    tool: "reaplus_apple_plist",
    summary: `bundle=${bundleId ?? "?"}${carplay.detected ? ` carplay(video=${carplay.video_capable})` : ""}`,
    details: {
      subject: { path: yol, sha256: subjectSha256, bytes: buf.length },
      bicim: ikili ? "binary" : "xml",
      subject_sha256: subjectSha256,
      bundleId,
      executable: exec,
      anahtarTipleri,
      ...(carplay.detected ? { carplay } : {}),
      ...(suFeedUrl ? { sparkle_updater: { feed_url: suFeedUrl, has_signature_key: hasSparkleKey, insecure_http: suFeedUrl.startsWith("http://") } } : {}),
    },
  };
}
// Bundle anatomisi: Contents/MacOS + Frameworks sayımı + Info.plist.
export function reaplus_apple_bundle(dizin: string): ReaAppleResult {
  // Dizin yoksa ya da dosya ise bundle bakılamaz.
  try { if (!existsSync(dizin) || !statSync(dizin).isDirectory()) return { ok: false, code: "capability_unsupported", reason: `dizin yok: ${dizin}` }; }
  catch { return { ok: false, code: "capability_unsupported", reason: `dizin okunamadı: ${dizin}` }; }
  // Kök liste + olası Info.plist konumları taranır.
  const kok = readdirSync(dizin);
  const adayPlist = [join(dizin, "Info.plist"), join(dizin, "Contents", "Info.plist")];
  const plist = adayPlist.find((p) => existsSync(p)) ?? null;
  const macos = existsSync(join(dizin, "Contents", "MacOS"));
  const fwDir = join(dizin, "Contents", "Frameworks");
  const iosFw = join(dizin, "Frameworks");
  // Frameworks varsa dylib/framework say, yoksa 0 kabul et.
  let frameworks = 0;
  try { frameworks = existsSync(fwDir) ? readdirSync(fwDir).length : existsSync(iosFw) ? readdirSync(iosFw).length : 0; } catch { frameworks = 0; }
  const bilgi = plist ? reaplus_apple_plist(plist) : null;
  const anahtarlar = bilgi?.ok ? (bilgi.details as { bundleId: string | null; executable: string | null; anahtarTipleri: Record<string, { deger: string }> }) : null;
  // Info.plist tek başına yetmez: paket uzantısı, Contents/MacOS ya da CFBundle anahtarı gerekir.
  const paketAdi = /\.(app|framework|bundle|appex|xpc|kext|plugin)[\\/]?$/i.test(dizin);
  if (!macos && !paketAdi && !anahtarlar?.bundleId && !kok.some((k) => k.endsWith(".app") || k === "Contents"))
    return { ok: false, code: "capability_unsupported", reason: "bundle anatomisi yok" };
  let anaIkili: { yol: string; mimariler: string[]; filetype: string | null } | null = null;
  const exe = anahtarlar?.executable;
  if (exe && !/[\\/]/.test(exe)) {
    const aday = [join(dizin, "Contents", "MacOS", exe), join(dizin, exe)].find((p) => existsSync(p));
    if (aday) {
      const r = reaplus_macho_info(aday);
      const d = r.ok ? (r.details as { arch?: string; filetype_ad?: string; mimariler?: { arch: string }[] }) : null;
      anaIkili = { yol: aday, mimariler: d?.mimariler?.map((m) => m.arch) ?? (d?.arch ? [d.arch] : []), filetype: d?.filetype_ad ?? null };
    }
  }
  const tipler = anahtarlar?.anahtarTipleri ?? {};
  return {
    ok: true, tool: "reaplus_apple_bundle",
    summary: `macos=${macos} fw=${frameworks}${anaIkili ? ` arch=${anaIkili.mimariler.join(",")}` : ""}`,
    details: {
      macos, frameworks, plist, kok: kok.length,
      bundleId: anahtarlar?.bundleId ?? null, executable: exe ?? null,
      surum: tipler.CFBundleShortVersionString?.deger ?? tipler.CFBundleVersion?.deger ?? null,
      minimumOS: tipler.MinimumOSVersion?.deger ?? null, anaIkili,
    },
  };
}

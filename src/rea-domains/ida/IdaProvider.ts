// IDA statik provider iskeleti (WP4a): idat headless, hedef çalıştırılmaz.
// Conduit StaticEngine şekline uyar: id + capabilities + open/close.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dugumKos } from "../unpack/AracKos.js";
import type { Capabilities } from "../../conduit-core/engines/types.js";

// Facade prefix kuralı: reaplus_ öneki zorunlu.
export const IDA_TOOLS = ["reaplus_ida_ac", "reaplus_ida_semboller", "reaplus_ida_idb", "reaplus_ida_flirt"] as const;

export interface StatikSaglayici {
  readonly id: string;
  readonly capabilities: Capabilities;
  open(oturumId: string, hedefYol: string): Promise<void>;
  close(oturumId: string): Promise<void>;
}

// Kurulum yolu: env öncelikli, sonra PATH'teki idat/ida.
export function idaYolu(env = process.env): string | null {
  const aday = (env.REA_IDA_PATH ?? "").trim();
  if (aday) return aday;
  for (const bin of ["idat64", "idat", "ida64"]) {
    try {
      execFileSync(bin, ["-h"], { stdio: "ignore" });
      return bin;
    } catch { /* sonraki adaya geç */ }
  }
  return null;
}

// Ortak kapı: lisanssız/lisansız ortamda çalıştırma yok.
export function idaDurumu(env = process.env) {
  const yol = idaYolu(env);
  if (!yol) return { tamam: false as const, neden: "REA_IDA_PATH yok ve idat PATH'te bulunamadı" };
  if (yol.includes("/") || yol.includes("\\")) {
    if (!existsSync(yol)) return { tamam: false as const, neden: `IDA yolu yok: ${yol}` };
  }
  return { tamam: true as const, yol };
}

export class IdaProvider implements StatikSaglayici {
  readonly id = "ida";
  readonly capabilities: Capabilities = {
    kind: "static",
    disassembly: true,
    symbols: true,
    readMemory: false,
    writeMemory: false,
    breakpoints: false,
    registers: false,
    modules: false,
    threads: false,
  };

  // Statik açma: idb/i64 üretimi WP4b'de, burada yalnız doğrulama.
  async open(oturumId: string, hedefYol: string): Promise<void> {
    void oturumId;
    const durum = idaDurumu();
    if (!durum.tamam) throw new Error(`capability_unsupported: ${durum.neden}`);
    if (!existsSync(hedefYol)) throw new Error(`capability_unsupported: hedef yok: ${hedefYol}`);
  }

  async close(oturumId: string): Promise<void> {
    void oturumId; // .idb kalıntısı bırakılmaz, üretici WP4b'de temizler
  }
}

// idat batch ile .idb üretimi (hedef çalıştırılmaz, IDA analizörleri koşar).
// Batch kip: `-A` (otonom) + `-B` (batch, idb üretip kapat); `-S <betik>`
// varyantı da aynı kapıdan geçer, betikli koşumlar için betik yolu verilir.
const IDB_ZAMAN_ASIMI = 300_000;
export function reaplus_ida_idb(hedef: string, cikti: string) {
  if (!hedef || !existsSync(hedef))
    return { ok: false as const, code: "capability_unsupported" as const, neden: `hedef yok: ${hedef}` };
  if (!cikti || !cikti.trim())
    return { ok: false as const, code: "capability_unsupported" as const, neden: "cikti yolu boş" };
  const durum = idaDurumu();
  if (!durum.tamam)
    return { ok: false as const, code: "capability_unsupported" as const, neden: `${durum.neden} — fallback: rizin/cutter (reaplus_cutter_*) ya da Ghidra headless (reaplus_ghidra_analyze) ile analiz edin` };
  try {
    // Önce bitişik -o formu, kabul etmezse ayrı argüman formu denenir.
    try {
      dugumKos(durum.yol, ["-A", "-B", `-o${cikti}`, hedef], IDB_ZAMAN_ASIMI);
    } catch {
      dugumKos(durum.yol, ["-A", "-B", "-o", cikti, hedef], IDB_ZAMAN_ASIMI);
    }
    if (!existsSync(cikti))
      return { ok: false as const, code: "capability_unsupported" as const, neden: `idb üretilemedi: ${cikti}` };
    return { ok: true as const, arac: "reaplus_ida_idb", hedef, idb: cikti, idat: durum.yol };
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: `idat batch hatası: ${e instanceof Error ? e.message : String(e)}` };
  }
}

// Çevrimdışı string-sezgisel derleyici/kütüphane tahmini (gerçek FLIRT imzası
// DEĞİL: imza veritabanı uygulanmaz, IDA/lisans gerekmez; hedef çalıştırılmaz,
// salt okuma). Gerçek FLIRT için reaplus_ida_idb çıktısına IDA'da imza uygulanmalıdır.
const FLIRT_KALIPLARI = ["MSVC", "Microsoft Visual C++", "RTTI", "MFC", "ATL", "GCC:", "clang version", "__cxa_", ".eh_frame", "Borland", "Delphi", "FLIRT"] as const;

// Güven eşiği: altında kalan eşleşme "bilinmiyor" döner (sahte kesinlik yok).
const FLIRT_GUVEN_ESIGI = 0.5;

function flirtKutuphaneTahmini(eslesmeler: string[], surumler: string[]): string {
  const kume = new Set(eslesmeler);
  if (kume.has("MSVC") || kume.has("Microsoft Visual C++") || kume.has("MFC") || kume.has("ATL"))
    return "MSVC (tahmini)";
  if (kume.has("clang version")) return surumler[0] ?? "Clang (tahmini)";
  if (kume.has("GCC:") || kume.has("__cxa_") || kume.has(".eh_frame"))
    return surumler[0] ?? "GCC (tahmini)";
  if (kume.has("Borland") || kume.has("Delphi")) return "Borland/Delphi (tahmini)";
  // Yalnız "FLIRT"/"RTTI" kelimesi tek başına kütüphane kanıtı değildir.
  return "bilinmiyor";
}

export function reaplus_ida_flirt(hedef: string, env = process.env) {
  if (!hedef || !existsSync(hedef))
    return { ok: false as const, code: "capability_unsupported" as const, neden: `hedef yok: ${hedef}` };
  try {
    const metin = readFileSync(hedef).toString("latin1");
    const eslesmeler = FLIRT_KALIPLARI.filter((k) => metin.includes(k));
    const surumler = [...new Set([...metin.matchAll(/((?:GCC:|clang version)[^\r\n\0]{0,80})/g)].map((m) => (m[1] as string).trim()))].slice(0, 10);
    const guven = Math.min(0.95, 0.25 * eslesmeler.length + (surumler.length ? 0.3 : 0));
    const kutuphane = guven < FLIRT_GUVEN_ESIGI ? "bilinmiyor" : flirtKutuphaneTahmini(eslesmeler, surumler);
    const ida = idaDurumu(env);
    const not = ida.tamam
      ? "IDA mevcut ancak bu araç gerçek FLIRT imzası uygulamaz; doğrulama için reaplus_ida_idb çıktısını IDA'da imza uygulayarak kullanın."
      : `IDA bulunamadı (${ida.neden}); gerçek FLIRT imzası uygulanmadı, sonuç string-sezgisel tahmindir.`;
    return { ok: true as const, arac: "reaplus_ida_flirt", hedef, eslesmeler, surumler, sayi: eslesmeler.length, method: "string-heuristic" as const, guven, kutuphane, idaMevcut: ida.tamam, not };
  } catch (e) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: `flirt taraması hatası: ${e instanceof Error ? e.message : String(e)}` };
  }
}

// Hex-Rays IDA MCP (headless stdio) kayit tanimi + yetenek probu.
// Sahte sonuc uretilmez: IDA yoksa kurulu:false ve neden dondurulur.
export function hexraysRegistration(command: string) {
  return { protocol: "hexrays", transport: "stdio", command } as const;
}

// probe=true: idat geçici veritabanıyla bir betik koşar ve Hex-Rays eklentisinin
// gerçekten açılıp açılmadığını sorar. probe yoksa yalnız idat varlığı bildirilir.
export function reaplus_ida_hexrays_caps(probe = false) {
  const durum = idaDurumu();
  const temel = { ok: true as const, arac: "reaplus_ida_hexrays_caps", protocol: "hexrays" as const };
  if (!durum.tamam) return { ...temel, kurulu: false, yol: null, decompiler: null, neden: durum.neden };
  if (!probe) return { ...temel, kurulu: true, yol: durum.yol, decompiler: null, neden: "decompiler yoklanmadı (probe=true ile idat koşulur)" };
  const dizin = mkdtempSync(join(tmpdir(), "rea-hexrays-"));
  try {
    const sonuc = join(dizin, "sonuc.json");
    const betik = join(dizin, "probe.py");
    writeFileSync(betik, [
      "import json, idc, ida_auto",
      "ida_auto.auto_wait()",
      "r = {'decompiler': False}",
      "try:",
      "    import ida_hexrays",
      "    r['decompiler'] = bool(ida_hexrays.init_hexrays_plugin())",
      "    r['surum'] = ida_hexrays.get_hexrays_version() if r['decompiler'] else None",
      "except Exception as e:",
      "    r['hata'] = str(e)",
      `open(${JSON.stringify(sonuc)}, 'w').write(json.dumps(r))`,
      "idc.qexit(0)",
    ].join("\n"));
    try { dugumKos(durum.yol, ["-A", "-t", `-S${betik}`, `-o${join(dizin, "probe.idb")}`], 120_000); }
    catch { /* sonuç dosyası belirleyicidir */ }
    if (!existsSync(sonuc)) return { ...temel, kurulu: true, yol: durum.yol, decompiler: null, neden: "idat betiği sonuç üretmedi (lisans ya da sürüm sorunu olabilir)" };
    const r = JSON.parse(readFileSync(sonuc, "utf8")) as { decompiler?: boolean; surum?: string; hata?: string };
    return { ...temel, kurulu: true, yol: durum.yol, decompiler: r.decompiler === true, ...(r.surum ? { surum: r.surum } : {}), neden: r.hata ?? "" };
  } finally {
    rmSync(dizin, { recursive: true, force: true });
  }
}

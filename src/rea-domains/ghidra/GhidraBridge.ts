// Ghidra headless köprüsü: hedef çalıştırılmaz, salt-okunur analiz dökümleri.
// Kapı deseni GhidraProvider.ghidraDurumu'ndan gelir (aynen korunur).
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { GHIDRA_TOOLS, ghidraDurumu } from "./GhidraProvider.js";
import { getCacheSlot, markCacheReady, touchCacheHit } from "../re-workbench/ProjectCache.js";
// Yeni araçlar Provider dosyasına dokunulmadan çalışırken listeye eklenir.
for (const ad of ["rea_ghidra_vt", "rea_ghidra_trace"] as const) {
  if (!(GHIDRA_TOOLS as readonly string[]).includes(ad)) {
    (GHIDRA_TOOLS as unknown as string[]).push(ad);
  }
}
// Üst sınırlar: büyük binary analizinde takılmasın (300sn), çıktı sığsın (16MB).
const ZAMAN_ASIMI = 300_000;
const MAKS_TAMPON = 16 * 1024 * 1024;
const PROJE_ADI = "rea_tmp";
const CMD_GUVENSIZ = /[&|^%<>!"\r\n\0]/;
const GUVENLI_ADDR = /^[0-9A-Za-z_.:+\-]+$/;
const GUVENLI_PROCESSOR = /^[A-Za-z0-9:_-]{3,64}$/;
type Engel = { ok: false; code: "capability_unsupported" | "unsupported"; neden: string };
// Betik dizini: önce src (dev), sonra dist — tsc .py kopyalamaz.
function betikDizini(): string {
  const adaylar = [join(process.cwd(), "src", "rea-domains", "ghidra", "scripts"), join(process.cwd(), "dist", "rea-domains", "ghidra", "scripts")];
  for (const a of adaylar) if (existsSync(a)) return a;
  return adaylar[0] as string;
}
// Headless binary: Windows'ta .bat, diğerinde shell betiği.
function headlessYolu(dizin: string): string {
  const bat = join(dizin, "support", "analyzeHeadless.bat");
  return existsSync(bat) ? bat : join(dizin, "support", "analyzeHeadless");
}
// PyGhidra çalıştırıcı: .py betikler bu kiple koşar (Ghidra 12 headless Jython içermez).
function pyghidraYolu(dizin: string): string {
  const bat = join(dizin, "support", "pyghidraRun.bat");
  return existsSync(bat) ? bat : join(dizin, "support", "pyghidraRun");
}
// Betik adı uzantısız verilebilir ("DumpFuncs" -> "DumpFuncs.py"); gerçek dosya bulunur.
function betikDosyasi(betik: string): string {
  if (/\.(py|java)$/i.test(betik)) return betik;
  const dizin = betikDizini();
  for (const uzanti of [".py", ".java"]) {
    try {
      if (existsSync(join(dizin, `${betik}${uzanti}`))) return `${betik}${uzanti}`;
    } catch { /* sonraki uzantı denenir */ }
  }
  return betik; // bulunamazsa headless açık hata verir
}
// Ortak çalıştırıcı: Windows .bat/.cmd cmd.exe üstünden koşar; cmd.exe metakarakterleri reddedilir.
function calistir(bin: string, argv: string[]): string {
  const secenekler = { encoding: "utf8" as const, timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "pipe"] as ["ignore", "pipe", "pipe"] };
  if (/\.bat$/i.test(bin) || /\.cmd$/i.test(bin)) {
    for (const parca of [bin, ...argv]) {
      if (CMD_GUVENSIZ.test(parca)) {
        throw new Error(`Windows cmd.exe için güvensiz karakter reddedildi: ${parca.slice(0, 80)}`);
      }
    }
    return execFileSync("cmd.exe", ["/d", "/c", bin, ...argv], secenekler);
  }
  return execFileSync(bin, argv, secenekler);
}
// Ortak kapı: Ghidra durumu + hedef varlığı; geçerse bin döner.
function giris(hedef: string): { bin: string; dizin: string } | Engel {
  const durum = ghidraDurumu();
  if (!durum.tamam) return { ok: false, code: "capability_unsupported", neden: durum.neden };
  if (!existsSync(hedef)) return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${hedef}` };
  return { bin: headlessYolu(durum.dizin), dizin: durum.dizin };
}
// Hata zarfı: headless/parse hatası capability_unsupported olur.
function hata(neden: string, e: unknown): Engel {
  return { ok: false, code: "capability_unsupported", neden: `${neden}: ${e instanceof Error ? e.message : String(e)}` };
}
// Çekirdek koşucu: kalıcı SHA-256 proje önbelleği (REA_PROJECT_CACHE!=0) varsa
// ilk çağrıda import+analiz eder ve önbellekte saklar; sonraki çağrılar -process -noanalysis
// ile yeniden import/analiz yapmadan 10-30x hızlı koşar. Önbellek kapalıysa izole geçici
// proje açılıp -deleteProject ile temizlenir.
export function runHeadless(hedef: string, betik: string, betikArgumanlari: string[] = [], processor?: string): string {
  const g = giris(hedef);
  if ("neden" in g) throw new Error(`capability_unsupported: ${g.neden}`);
  if (processor !== undefined && !GUVENLI_PROCESSOR.test(processor)) {
    throw new Error(`capability_unsupported: geçersiz processor dil kimliği: ${processor}`);
  }
  const gercekBetik = betikDosyasi(betik);
  const procArgs = processor ? ["-processor", processor] : [];
  const runCmd = (argv: string[]) =>
    /\.py$/i.test(gercekBetik) ? calistir(pyghidraYolu(g.dizin), ["--headless", ...argv]) : calistir(g.bin, argv);

  const slot = getCacheSlot("ghidra", hedef, `${g.bin}:${processor ?? ""}`);
  if (slot.enabled) {
    const cachedProj = "rea_cached";
    const gprFile = join(slot.dir, `${cachedProj}.gpr`);
    const progName = slot.meta?.programName ?? basename(hedef);
    if (slot.ready && existsSync(gprFile)) {
      const hitArgv = [slot.dir, cachedProj, "-process", progName, "-noanalysis", "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini()];
      const out = runCmd(hitArgv);
      touchCacheHit(slot);
      return out;
    }
    mkdirSync(slot.dir, { recursive: true });
    const missArgv = [slot.dir, cachedProj, "-import", hedef, ...procArgs, "-overwrite", "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini()];
    const out = runCmd(missArgv);
    if (existsSync(gprFile)) {
      markCacheReady(slot, hedef, { extraKey: processor, programName: basename(hedef) });
    }
    return out;
  }

  const projeDizin = mkdtempSync(join(tmpdir(), "rea-ghidra-proj-"));
  try {
    const argv = [projeDizin, PROJE_ADI, "-import", hedef, ...procArgs, "-overwrite", "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini(), "-deleteProject"];
    return runCmd(argv);
  } finally {
    try { rmSync(projeDizin, { recursive: true, force: true }); } catch { /* temizlik */ }
  }
}
// Geçici çıktı: proje dizininden bağımsız klasörde tutulur, okunup silinir.
function geciciCikti(): string {
  const dizin = join(tmpdir(), "rea-ghidra-cikti");
  mkdirSync(dizin, { recursive: true });
  return join(dizin, `cikti-${process.pid}-${Date.now()}-${Math.floor(Math.random() * 1e6)}.json`);
}
// Geçici girdi: izole proje dizininden dışarıda durur.
function geciciGirdi(): string {
  const dizin = join(tmpdir(), "rea-ghidra-girdi");
  mkdirSync(dizin, { recursive: true });
  return join(dizin, `girdi-${process.pid}-${Date.now()}-${Math.floor(Math.random() * 1e6)}.json`);
}
function ciktiOku(yol: string): string {
  try { return readFileSync(yol, "utf8"); } finally { try { rmSync(yol, { force: true }); } catch { /* kalıntı sorun değil */ } }
}
// Analiz: betiksiz import (varsayılan analizörler çalışır; isteğe bağlı -processor dil geçersiz kılma), proje silinir.
export function rea_ghidra_analyze(hedef: string, processor?: string) {
  if (processor !== undefined && !GUVENLI_PROCESSOR.test(processor)) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz processor dil kimliği: ${processor}` };
  }
  const g = giris(hedef); if ("neden" in g) return g;
  const projeDizin = mkdtempSync(join(tmpdir(), "rea-ghidra-proj-"));
  try {
    const procArgs = processor ? ["-processor", processor] : [];
    const log = calistir(g.bin, [projeDizin, PROJE_ADI, "-import", hedef, ...procArgs, "-overwrite", "-deleteProject"]);
    return { ok: true as const, arac: "rea_ghidra_analyze", hedef, ...(processor ? { processor } : {}), log: log.slice(-2000) };
  } catch (e) { return hata("analyzeHeadless hatası", e); }
  finally { try { rmSync(projeDizin, { recursive: true, force: true }); } catch { /* temizlik */ } }
}
// Fonksiyon listesi: DumpFuncs.py JSON'unu parse eder.
export function rea_ghidra_funcs(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "DumpFuncs", [cikti]);
    const fonksiyonlar = JSON.parse(ciktiOku(cikti)) as unknown[];
    return { ok: true as const, arac: "rea_ghidra_funcs", hedef, fonksiyonlar };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpFuncs hatası", e); }
}
// Decompile: DumpDecompile.py pseudo-C metnini dosyaya yazar.
export function rea_ghidra_decompile(hedef: string, addr: string) {
  if (!addr || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "DumpDecompile", [addr.trim(), cikti]);
    return { ok: true as const, arac: "rea_ghidra_decompile", hedef, addr, kod: ciktiOku(cikti) };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpDecompile hatası", e); }
}
// Xref listesi: DumpXrefs.py getReferencesTo dökümü.
export function rea_ghidra_xrefs(hedef: string, addr: string) {
  if (!addr || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "DumpXrefs", [addr.trim(), cikti]);
    const xrefs = JSON.parse(ciktiOku(cikti)) as unknown[];
    return { ok: true as const, arac: "rea_ghidra_xrefs", hedef, addr, xrefs };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpXrefs hatası", e); }
}
// String listesi: DumpStrings.py tanımlı stringler (ilk 500).
export function rea_ghidra_strings(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "DumpStrings", [cikti]);
    const strings = JSON.parse(ciktiOku(cikti)) as unknown[];
    return { ok: true as const, arac: "rea_ghidra_strings", hedef, strings };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpStrings hatası", e); }
}
// Disas: DumpDisasm.py Listing getInstructions aralığını mnemonic+bytes JSON döker.
export function rea_ghidra_disasm(hedef: string, addr: string, len = 50) {
  if (!addr || !addr.trim() || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz veya boş addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const ham = Math.trunc(len);
  const sayi = Number.isFinite(ham) ? Math.min(Math.max(ham, 1), 500) : 50;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "DumpDisasm", [addr.trim(), String(sayi), cikti]);
    const talimatlar = JSON.parse(ciktiOku(cikti)) as { addr: string; mnemonic: string; bytes: string; length: number; text: string }[];
    const kod = talimatlar.map((t) => `${t.addr} ${t.mnemonic} ${t.text}`).join("\n");
    return { ok: true as const, arac: "rea_ghidra_disasm", hedef, addr, sayi, talimatlar, kod };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpDisasm hatası", e); }
}
// Sürüm farkı (vt): iki headless funcs dökümü + TS diff (eklenen/silinen/değişen isim+boyut).
export function rea_ghidra_vt(eskiYol: string, yeniYol: string) {
  const g1 = giris(eskiYol); if ("neden" in g1) return g1;
  const g2 = giris(yeniYol); if ("neden" in g2) return g2;
  const eskiR = rea_ghidra_funcs(eskiYol);
  if (!eskiR.ok) return eskiR;
  const yeniR = rea_ghidra_funcs(yeniYol);
  if (!yeniR.ok) return yeniR;
  type F = { name: string; entry: string; size: number };
  const eskiListe = eskiR.fonksiyonlar as F[];
  const yeniListe = yeniR.fonksiyonlar as F[];
  const eskiHarita = new Map(eskiListe.map((f) => [f.name, f]));
  const yeniHarita = new Map(yeniListe.map((f) => [f.name, f]));
  const eklenen = yeniListe.filter((f) => !eskiHarita.has(f.name)).map((f) => ({ name: f.name, entry: f.entry, size: f.size }));
  const silinen = eskiListe.filter((f) => !yeniHarita.has(f.name)).map((f) => ({ name: f.name, entry: f.entry, size: f.size }));
  const degisen = yeniListe.filter((f) => {
    const e = eskiHarita.get(f.name);
    return e !== undefined && (e.size !== f.size || e.entry !== f.entry);
  }).map((f) => {
    const e = eskiHarita.get(f.name) as F;
    return { name: f.name, eskiEntry: e.entry, yeniEntry: f.entry, eskiBoyut: e.size, yeniBoyut: f.size };
  });
  return { ok: true as const, arac: "rea_ghidra_vt", eski: eskiYol, yeni: yeniYol, eklenen, silinen, degisen, ozet: { eklenen: eklenen.length, silinen: silinen.length, degisen: degisen.length } };
}
// İz snapshot: adres->hex baytları ImportTrace.py ile TraceManager izine yazar, geri okuyup doğrular.
export function rea_ghidra_trace(hedef: string, kayitJson: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  let snapshot: unknown;
  try {
    const t = kayitJson.trim();
    // Dosya yolu da kabul edilir (köşeli parantez içermeyen mevcut yol).
    const ham = existsSync(t) && !t.startsWith("{") ? readFileSync(t, "utf8") : t;
    snapshot = JSON.parse(ham);
  } catch (e) { return hata("snapshot JSON parse hatası", e); }
  if (typeof snapshot !== "object" || snapshot === null || Array.isArray(snapshot)) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: "snapshot adres->hex sözlüğü olmalı" };
  }
  const girdiler = Object.entries(snapshot as Record<string, unknown>);
  if (girdiler.length === 0) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: "snapshot boş olmamalı" };
  }
  for (const [a, h] of girdiler) {
    if (typeof h !== "string" || h.length === 0 || h.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(h)) {
      return { ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz hex: ${a}` };
    }
  }
  const snapYol = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(snapYol, JSON.stringify(snapshot), "utf8");
    runHeadless(hedef, "ImportTrace", [snapYol, cikti]);
    const sonuc = JSON.parse(ciktiOku(cikti)) as { trace: string; bolge: string; yazilan: number; adresSayisi: number; dogrulama: Record<string, boolean>; tamam: boolean };
    return { ok: true as const, arac: "rea_ghidra_trace", hedef, sonuc };
  } catch (e) { return hata("ImportTrace hatası", e); }
  finally { try { rmSync(snapYol, { force: true }); } catch { /* yoksay */ } try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } }
}

// --- WP-31-C: imza uygulama, tip tanimi, toplu decompile ---
const ret = (neden: string): Engel => ({ ok: false, code: "capability_unsupported", neden });
const ADRES_DESENI = /^(0x[0-9a-fA-F]+|[0-9]+)$/;
const IDENT_DESENI = /^[A-Za-z_]\w*$/;

export function ghidraSignatureScript(addr: string, signature: string): string {
  return [
    "# ApplySignature (generated by rea-plus bridge)",
    "# addr=" + JSON.stringify(addr),
    "# signature=" + JSON.stringify(signature),
    "func = getFunctionContaining(toAddr(" + JSON.stringify(addr) + "))",
    "func.setName(<name-from-signature>, SourceType.USER_DEFINED)",
    "# prototype: " + signature,
    "# try: func.setPrototype(signature)  # FunctionSignature support varies by Ghidra version",
  ].join("\n");
}

function imzaDogruMu(addr: unknown, signature: unknown): string | null {
  if (typeof addr !== "string" || !ADRES_DESENI.test(addr)) return "geçersiz adres";
  if (typeof signature !== "string" || signature.length === 0 || signature.length > 512) return "geçersiz imza";
  if (/[;\n\r\0&|^%<>!"]/.test(signature)) return "imzada yasak karakter (; satır sonu veya shell metakarakteri)";
  if (!/^[^()]+\([^()]*\)\s*$/.test(signature.trim())) return "imza 'donus adi(parametreler)' biçiminde değil";
  return null;
}

export function rea_ghidra_apply_signature(hedef: string, addr: string, signature: string) {
  const bozuk = imzaDogruMu(addr, signature);
  if (bozuk) return ret(`imza reddedildi: ${bozuk}`);
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    runHeadless(hedef, "ApplySignature", [addr, signature.trim(), cikti]);
    const sonuc = JSON.parse(ciktiOku(cikti)) as unknown;
    return { ok: true as const, arac: "rea_ghidra_apply_signature", hedef, addr, sonuc };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("ApplySignature hatası", e); }
}

export type GhidraTypeSpec =
  | { kind: "struct"; name: string; fields: Array<{ name: string; type: string }> }
  | { kind: "typedef"; name: string; target: string }
  | { kind: "function"; name: string; signature: string };

function specDogruMu(spec: unknown): string | null {
  if (!spec || typeof spec !== "object") return "spec nesne değil";
  const s = spec as Record<string, unknown>;
  if (typeof s.name !== "string" || !IDENT_DESENI.test(s.name)) return "geçersiz tip adı";
  if (s.kind === "struct") {
    if (!Array.isArray(s.fields) || s.fields.length === 0 || s.fields.length > 64) return "struct fields 1..64 olmalı";
    for (const f of s.fields as Array<Record<string, unknown>>) {
      if (!f || typeof f.name !== "string" || !IDENT_DESENI.test(f.name)) return "geçersiz alan adı";
      if (typeof f.type !== "string" || f.type.length === 0 || f.type.length > 64 || /[;\n\r]/.test(f.type)) return "geçersiz alan tipi";
    }
    return null;
  }
  if (s.kind === "typedef") {
    return typeof s.target === "string" && s.target.length > 0 && s.target.length <= 64 ? null : "geçersiz typedef hedefi";
  }
  if (s.kind === "function") {
    return typeof s.signature === "string" && !/[;\n\r]/.test(s.signature) && s.signature.length <= 512 ? null : "geçersiz function imzası";
  }
  return "bilinmeyen tip türü";
}

export function ghidraDefineTypeScript(spec: GhidraTypeSpec): string {
  const bozuk = specDogruMu(spec);
  if (bozuk) throw new Error(bozuk);
  if (spec.kind === "struct") {
    const fields = spec.fields.map((f) => `struct.addField("${f.name}", dtm.getDataType("${f.type}"))`).join("\n");
    return ["# DefineType struct: " + spec.name, "struct = StructureDataType(" + JSON.stringify(spec.name) + ")", fields, "dtm.addDataType(\"\/" + spec.name + "\", struct)"].join("\n");
  }
  if (spec.kind === "typedef") {
    return "# DefineType typedef: " + spec.name + " -> " + spec.target + "\nTypedefDataType(" + JSON.stringify(spec.name) + ", target)";
  }
  return "# DefineType function (signature only): " + spec.name + " " + spec.signature + "\n# FunctionSignature dogrulamasi";
}

export function rea_ghidra_define_type(hedef: string, specJsonText: string) {
  let spec: unknown;
  try { spec = JSON.parse(specJsonText); } catch { return ret("tip tanımı JSON değil"); }
  const bozuk = specDogruMu(spec);
  if (bozuk) return ret(`tip tanımı reddedildi: ${bozuk}`);
  const g = giris(hedef); if ("neden" in g) return g;
  const girdi = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(girdi, JSON.stringify(spec), "utf8");
    runHeadless(hedef, "DefineType", [girdi, cikti]);
    const sonuc = JSON.parse(ciktiOku(cikti)) as unknown;
    return { ok: true as const, arac: "rea_ghidra_define_type", hedef, sonuc };
  } catch (e) {
    return hata("DefineType hatası", e);
  } finally {
    try { rmSync(girdi, { force: true }); } catch { /* yoksay */ }
    try { rmSync(cikti, { force: true }); } catch { /* yoksay */ }
  }
}

export function rea_ghidra_batch_decompile(hedef: string, addrsJsonText: string) {
  let parsed: unknown;
  try { parsed = JSON.parse(addrsJsonText); } catch { return ret("adres listesi JSON değil"); }
  if (!Array.isArray(parsed) || parsed.length === 0) return ret("adres listesi boş");
  if (parsed.length > 50) return ret("toplu decompile en fazla 50 adres");
  for (const a of parsed) {
    if (typeof a !== "string" || !ADRES_DESENI.test(a)) return ret(`geçersiz adres: ${String(a)}`);
  }
  const g = giris(hedef); if ("neden" in g) return g;
  // Tek import + tek analiz ile tüm adresleri decompile et (N kez import etmek yerine).
  const girdi = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(girdi, JSON.stringify(parsed), "utf8");
    runHeadless(hedef, "DumpBatchDecompile", [girdi, cikti]);
    const sonuclar = JSON.parse(ciktiOku(cikti)) as Array<{ addr: string; ok: boolean; kod?: string; hata?: string }>;
    return { ok: true as const, arac: "rea_ghidra_batch_decompile", hedef, sonuclar };
  } catch (e) {
    return hata("DumpBatchDecompile hatası", e);
  } finally {
    try { rmSync(girdi, { force: true }); } catch { /* yoksay */ }
    try { rmSync(cikti, { force: true }); } catch { /* yoksay */ }
  }
}


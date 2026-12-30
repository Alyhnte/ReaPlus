// Ghidra headless köprüsü: hedef çalıştırılmaz, salt-okunur analiz dökümleri.
// Kapı deseni GhidraProvider.ghidraDurumu'ndan gelir (aynen korunur).
import { execFileSync, spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { GHIDRA_TOOLS, ghidraDurumu } from "./GhidraProvider.js";
import { getCacheSlot, markCacheReady, touchCacheHit } from "../re-workbench/ProjectCache.js";
import { detectElfGhidraProfile, type ElfGhidraProfile } from "../binary-intel/BinaryIntel.js";
// Yeni araçlar Provider dosyasına dokunulmadan çalışırken listeye eklenir.
for (const ad of ["reaplus_ghidra_vt", "reaplus_ghidra_trace", "reaplus_ghidra_rename_comment"] as const) {
  if (!(GHIDRA_TOOLS as readonly string[]).includes(ad)) {
    (GHIDRA_TOOLS as unknown as string[]).push(ad);
  }
}
// Üst sınırlar: büyük binary analizinde takılmasın (300sn), çıktı sığsın (16MB).
const ZAMAN_ASIMI = 300_000;
const MAKS_TAMPON = 16 * 1024 * 1024;
const PROJE_ADI = "reaplus_tmp";
const CMD_GUVENSIZ = /[&|^%<>!"\r\n\0]/;
const GUVENLI_ADDR = /^[0-9A-Za-z_.:+\-]+$/;
const GUVENLI_PROCESSOR = /^[A-Za-z0-9:_-]{3,64}$/;
type Engel = { ok: false; code: "capability_unsupported" | "unsupported"; neden: string };
// Betik dizini modülün konumundan çözülür (cwd'den bağımsız): dist/.../scripts
// (copy-assets kopyalar), yoksa paket içindeki src/.../scripts.
export function betikDizini(): string {
  const burasi = dirname(fileURLToPath(import.meta.url));
  const yanda = join(burasi, "scripts");
  if (existsSync(yanda)) return yanda;
  return join(burasi, "..", "..", "..", "src", "rea-domains", "ghidra", "scripts");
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
// Windows'ta PyGhidra, pyghidraRun.bat atlanıp doğrudan Python ile başlatılır:
// cmd.exe batch'i parantez/boşluk taşıyan argüman ve yollarda bozuluyor.
function pythonKomutu(): string {
  const r = spawnSync("py", ["-3", "--version"], { stdio: "ignore" });
  return r.status === 0 ? "py" : "python";
}
function pyghidraCalistir(dizin: string, argv: string[]): string {
  const baslatici = join(dizin, "Ghidra", "Features", "PyGhidra", "support", "pyghidra_launcher.py");
  if (process.platform !== "win32" || !existsSync(baslatici)) {
    return calistir(pyghidraYolu(dizin), ["--headless", ...argv]);
  }
  const python = pythonKomutu();
  const on = python === "py" ? ["-3"] : [];
  return calistir(python, [...on, baslatici, dizin, "-Dsun.java2d.dpiaware=true", "--headless", ...argv]);
}
// Ortak çalıştırıcı: Windows .bat/.cmd cmd.exe üstünden koşar; cmd.exe metakarakterleri reddedilir.
function calistir(bin: string, argv: string[]): string {
  const secenekler = { encoding: "utf8" as const, env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" }, timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "pipe"] as ["ignore", "pipe", "pipe"] };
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
// Parse REA_GHIDRA_DISABLED_ANALYZERS supporting analyzer names with parentheses (#16074)
export function parseDisabledGhidraAnalyzers(raw: string | undefined = process.env["REA_GHIDRA_DISABLED_ANALYZERS"]): string[] {
  if (!raw || !raw.trim()) return [];
  const out: string[] = [];
  let cur = "";
  let depth = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "(") { depth++; cur += ch; }
    else if (ch === ")") { depth = Math.max(0, depth - 1); cur += ch; }
    else if ((ch === "," || ch === ";") && depth === 0) {
      const t = cur.trim();
      if (t && !out.includes(t)) out.push(t);
      cur = "";
    } else {
      cur += ch;
    }
  }
  const last = cur.trim();
  if (last && !out.includes(last)) out.push(last);
  // Allow alphanumerics, spaces, dots, commas, hyphens, underscores, slashes, and parentheses
  return out.filter((name) => /^[A-Za-z0-9 .,_\/\-()]{1,120}$/.test(name));
}

// Extract selected universal Mach-O slice while preserving original container offset metadata (#6392, #10768)
export function extractMachoSliceIfUniversal(
  hedef: string,
  preferredArch?: string,
): { targetPath: string; cleanupDir?: string; sliceInfo?: { arch: string; container_offset: number; size: number } } {
  let fd = -1;
  try {
    fd = openSync(hedef, "r");
    const hdr = Buffer.alloc(4096);
    const n = readSync(fd, hdr, 0, hdr.length, 0);
    if (n < 28) return { targetPath: hedef };
    const magic = hdr.readUInt32BE(0);
    const isFat32 = magic === 0xcafebabe || magic === 0xbebafeca;
    const isFat64 = magic === 0xcafebabf || magic === 0xbfbafeca;
    if (!isFat32 && !isFat64) return { targetPath: hedef };
    const le = magic === 0xbebafeca || magic === 0xbfbafeca;
    const nfat = le ? hdr.readUInt32LE(4) : hdr.readUInt32BE(4);
    // Avoid misidentifying Java class files (0xcafebabe + major 45..70)
    if (magic === 0xcafebabe && nfat > 32) return { targetPath: hedef };
    const step = isFat64 ? 32 : 20;
    if (nfat === 0 || 8 + nfat * step > n) return { targetPath: hedef };
    const cpuMap: Record<number, string> = { 0x0100000c: "arm64", 0x01000007: "x86_64", 12: "arm", 7: "x86" };
    const slices: Array<{ arch: string; offset: number; size: number }> = [];
    for (let i = 0; i < nfat; i++) {
      const o = 8 + i * step;
      const cputype = le ? hdr.readUInt32LE(o) : hdr.readUInt32BE(o);
      const off = isFat64 ? Number(le ? hdr.readBigUInt64LE(o + 8) : hdr.readBigUInt64BE(o + 8)) : (le ? hdr.readUInt32LE(o + 8) : hdr.readUInt32BE(o + 8));
      const sz = isFat64 ? Number(le ? hdr.readBigUInt64LE(o + 16) : hdr.readBigUInt64BE(o + 16)) : (le ? hdr.readUInt32LE(o + 12) : hdr.readUInt32BE(o + 12));
      slices.push({ arch: cpuMap[cputype] ?? `cpu_0x${cputype.toString(16)}`, offset: off, size: sz });
    }
    const picked = (preferredArch ? slices.find((s) => s.arch === preferredArch) : undefined) ?? slices.find((s) => s.arch === "arm64") ?? slices[0];
    if (!picked || picked.size <= 0 || picked.size > 128 * 1024 * 1024) return { targetPath: hedef };
    const sliceBuf = Buffer.alloc(picked.size);
    let readTotal = 0;
    while (readTotal < picked.size) {
      const k = readSync(fd, sliceBuf, readTotal, picked.size - readTotal, picked.offset + readTotal);
      if (k <= 0) break;
      readTotal += k;
    }
    if (readTotal !== picked.size) return { targetPath: hedef };
    const dir = mkdtempSync(join(tmpdir(), "rea-macho-slice-"));
    const sliceFile = join(dir, `${basename(hedef)}.${picked.arch}`);
    writeFileSync(sliceFile, sliceBuf);
    return { targetPath: sliceFile, cleanupDir: dir, sliceInfo: { arch: picked.arch, container_offset: picked.offset, size: picked.size } };
  } catch {
    return { targetPath: hedef };
  } finally {
    if (fd >= 0) { try { closeSync(fd); } catch { /* ok */ } }
  }
}

// Inspect target binary header (first 256 KiB) to derive ELF ABI/processor profile before Ghidra runs
export function inspectGhidraTargetProfile(hedef: string): ElfGhidraProfile | null {
  let fd = -1;
  try {
    fd = openSync(hedef, "r");
    const buf = Buffer.alloc(262144);
    const n = readSync(fd, buf, 0, buf.length, 0);
    if (n < 52) return null;
    return detectElfGhidraProfile(buf.subarray(0, n));
  } catch {
    return null;
  } finally {
    if (fd >= 0) { try { closeSync(fd); } catch { /* ok */ } }
  }
}

// Hata zarfı: headless/parse hatası + startup süresi + host-specific (WSL2) kurtarma rehberi (#6142, #19533, #19390)
function hata(neden: string, e: unknown, elapsedMs?: number, isElf?: boolean): Engel & { diagnostics?: Record<string, unknown> } {
  const msg = e instanceof Error ? e.message : String(e);
  const timedOut = /ETIMEDOUT|timed out|timeout/i.test(msg);
  const guidance: string[] = [];
  if (timedOut) {
    guidance.push(`Ghidra headless timed out after ${elapsedMs ?? ZAMAN_ASIMI} ms; set REA_GHIDRA_DISABLED_ANALYZERS or use reaplus_project_cache.`);
  }
  if (process.platform === "win32" && isElf) {
    guidance.push("Windows Ghidra ELF issue detected: consider running ELF analysis under WSL2 or passing explicit -processor.");
  }
  return {
    ok: false,
    code: "capability_unsupported",
    neden: `${neden}: ${msg}${guidance.length ? ` | ${guidance.join(" ")}` : ""}`,
    ...(elapsedMs !== undefined || guidance.length > 0 ? { diagnostics: { elapsed_ms: elapsedMs ?? null, timed_out: timedOut, host_platform: process.platform, recovery_guidance: guidance } } : {}),
  };
}
// Çekirdek koşucu: kalıcı SHA-256 proje önbelleği (REA_PROJECT_CACHE!=0) varsa
// ilk çağrıda import+analiz eder ve önbellekte saklar; sonraki çağrılar -process -noanalysis
// ile yeniden import/analiz yapmadan 10-30x hızlı koşar. Önbellek kapalıysa izole geçici
// proje açılıp -deleteProject ile temizlenir.
export interface HeadlessSecenek {
  /** Betik programı değiştirir: önbellekli projede -readOnly verilmez. */
  yazar?: boolean;
}
export function runHeadless(hedef: string, betik: string, betikArgumanlari: string[] = [], processor?: string, sliceArch?: string, secenek: HeadlessSecenek = {}): string {
  const g = giris(hedef);
  if ("neden" in g) throw new Error(`capability_unsupported: ${g.neden}`);
  if (processor !== undefined && !GUVENLI_PROCESSOR.test(processor)) {
    throw new Error(`capability_unsupported: geçersiz processor dil kimliği: ${processor}`);
  }
  const elfProfile = inspectGhidraTargetProfile(hedef);
  if (elfProfile && elfProfile.admission_status === "rejected" && !processor) {
    throw new Error(`capability_unsupported: ${elfProfile.admission_reason ?? "ELF ABI profile rejected"}`);
  }
  const effectiveProcessor = processor ?? (elfProfile && ["ARM", "MIPS32", "Xtensa"].includes(elfProfile.machine_name) ? elfProfile.processor ?? undefined : undefined);
  const effectiveCspec = elfProfile?.cspec && effectiveProcessor ? elfProfile.cspec : undefined;
  const disabledAnalyzers = parseDisabledGhidraAnalyzers();
  const slicePrep = extractMachoSliceIfUniversal(hedef, sliceArch);
  const actualTarget = slicePrep.targetPath;

  const gercekBetik = betikDosyasi(betik);
  const procArgs: string[] = [];
  if (effectiveProcessor) procArgs.push("-processor", effectiveProcessor);
  if (effectiveCspec && effectiveCspec !== "default") procArgs.push("-cspec", effectiveCspec);

  const runCmd = (argv: string[]) => {
    const prevEnv = process.env["REA_GHIDRA_DISABLED_ANALYZERS_JSON"];
    if (disabledAnalyzers.length > 0) {
      process.env["REA_GHIDRA_DISABLED_ANALYZERS_JSON"] = JSON.stringify(disabledAnalyzers);
    }
    try {
      return /\.py$/i.test(gercekBetik) ? pyghidraCalistir(g.dizin, argv) : calistir(g.bin, argv);
    } finally {
      if (prevEnv === undefined) delete process.env["REA_GHIDRA_DISABLED_ANALYZERS_JSON"];
      else process.env["REA_GHIDRA_DISABLED_ANALYZERS_JSON"] = prevEnv;
    }
  };

  try {
    const cacheExtra = `${g.bin}:${effectiveProcessor ?? ""}:${effectiveCspec ?? ""}:${elfProfile?.profile_key ?? ""}:${disabledAnalyzers.join("|")}:${slicePrep.sliceInfo?.arch ?? ""}`;
    const slot = getCacheSlot("ghidra", actualTarget, cacheExtra);
    if (slot.enabled) {
      const cachedProj = "reaplus_cached";
      const gprFile = join(slot.dir, `${cachedProj}.gpr`);
      const progName = slot.meta?.programName ?? basename(actualTarget);
      if (slot.ready && existsSync(gprFile)) {
        const hitArgv = [slot.dir, cachedProj, "-process", progName, "-noanalysis", ...(secenek.yazar ? [] : ["-readOnly"]), "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini()];
        const out = runCmd(hitArgv);
        touchCacheHit(slot);
        return out;
      }
      mkdirSync(slot.dir, { recursive: true });
      const missArgv = [slot.dir, cachedProj, "-import", actualTarget, ...procArgs, "-overwrite", "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini()];
      const out = runCmd(missArgv);
      if (existsSync(gprFile)) {
        markCacheReady(slot, actualTarget, { extraKey: cacheExtra, programName: basename(actualTarget) });
      }
      return out;
    }

    const projeDizin = mkdtempSync(join(tmpdir(), "rea-ghidra-proj-"));
    try {
      const argv = [projeDizin, PROJE_ADI, "-import", actualTarget, ...procArgs, "-overwrite", "-postScript", gercekBetik, ...betikArgumanlari, "-scriptPath", betikDizini(), "-deleteProject"];
      return runCmd(argv);
    } finally {
      try { rmSync(projeDizin, { recursive: true, force: true }); } catch { /* temizlik */ }
    }
  } finally {
    if (slicePrep.cleanupDir) {
      try { rmSync(slicePrep.cleanupDir, { recursive: true, force: true }); } catch { /* temizlik */ }
    }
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
// Headless çıkış kodu betik hatasında da 0 olabilir: çıktı dosyası yoksa
// betiğin log'daki hata satırı iletilir (ham ENOENT yerine).
export function betikHataSatiri(log: string): string {
  const satirlar = log.split(/\r?\n/).filter((l) => /(Exception|Error|Traceback)\b/.test(l) && !/^\s*at\s/.test(l));
  const ozel = satirlar.filter((l) => /(Adreste|Gecersiz|Imza|Hedef tip|Alan tipi|Kullanim|Snapshot|Decompile basarisiz)/.test(l));
  return (ozel.length > 0 ? ozel : satirlar).slice(-3).join(" | ").slice(0, 600);
}
function betikKos(hedef: string, betik: string, argumanlar: string[], cikti: string, secenek: HeadlessSecenek = {}): string {
  const log = runHeadless(hedef, betik, argumanlar, undefined, undefined, secenek);
  if (!existsSync(cikti)) throw new Error(`betik çıktı üretmedi: ${betikHataSatiri(log) || log.slice(-600)}`);
  return ciktiOku(cikti);
}
// Analiz: betiksiz import (varsayılan analizörler çalışır; ELF ABI oto-algılama + isteğe bağlı -processor), proje silinir.
export function reaplus_ghidra_analyze(hedef: string, processor?: string) {
  if (processor !== undefined && !GUVENLI_PROCESSOR.test(processor)) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz processor dil kimliği: ${processor}` };
  }
  const g = giris(hedef); if ("neden" in g) return g;
  const elfProfile = inspectGhidraTargetProfile(hedef);
  if (elfProfile && elfProfile.admission_status === "rejected" && !processor) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: elfProfile.admission_reason ?? "ELF ABI profile rejected" };
  }
  const effectiveProc = processor ?? (elfProfile && ["ARM", "MIPS32", "Xtensa"].includes(elfProfile.machine_name) ? elfProfile.processor ?? undefined : undefined);
  const projeDizin = mkdtempSync(join(tmpdir(), "rea-ghidra-proj-"));
  const startedAt = Date.now();
  try {
    const procArgs = effectiveProc ? ["-processor", effectiveProc] : [];
    const log = calistir(g.bin, [projeDizin, PROJE_ADI, "-import", hedef, ...procArgs, "-overwrite", "-deleteProject"]);
    return {
      ok: true as const,
      arac: "reaplus_ghidra_analyze",
      hedef,
      ...(effectiveProc ? { processor: effectiveProc } : {}),
      ...(elfProfile ? { abi_profile: elfProfile } : {}),
      elapsed_ms: Date.now() - startedAt,
      log: log.slice(-2000),
    };
  } catch (e) { return hata("analyzeHeadless hatası", e, Date.now() - startedAt, Boolean(elfProfile)); }
  finally { try { rmSync(projeDizin, { recursive: true, force: true }); } catch { /* temizlik */ } }
}
// Fonksiyon listesi: DumpFuncs.py JSON'unu parse eder.
export function reaplus_ghidra_funcs(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    const fonksiyonlar = JSON.parse(betikKos(hedef, "DumpFuncs", [cikti], cikti)) as unknown[];
    return { ok: true as const, arac: "reaplus_ghidra_funcs", hedef, fonksiyonlar };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpFuncs hatası", e); }
}
// Decompile: DumpDecompile.py pseudo-C metnini dosyaya yazar.
export function reaplus_ghidra_decompile(hedef: string, addr: string) {
  if (!addr || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    const kod = betikKos(hedef, "DumpDecompile", [addr.trim(), cikti], cikti);
    return { ok: true as const, arac: "reaplus_ghidra_decompile", hedef, addr, kod };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpDecompile hatası", e); }
}
// Xref listesi: DumpXrefs.py getReferencesTo dökümü.
export function reaplus_ghidra_xrefs(hedef: string, addr: string) {
  if (!addr || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    const xrefs = JSON.parse(betikKos(hedef, "DumpXrefs", [addr.trim(), cikti], cikti)) as unknown[];
    return { ok: true as const, arac: "reaplus_ghidra_xrefs", hedef, addr, xrefs };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpXrefs hatası", e); }
}
// String listesi: DumpStrings.py tanımlı stringler (ilk 500).
export function reaplus_ghidra_strings(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  const cikti = geciciCikti();
  try {
    const strings = JSON.parse(betikKos(hedef, "DumpStrings", [cikti], cikti)) as unknown[];
    return { ok: true as const, arac: "reaplus_ghidra_strings", hedef, strings };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpStrings hatası", e); }
}
// Disas: DumpDisasm.py Listing getInstructions aralığını mnemonic+bytes JSON döker.
export function reaplus_ghidra_disasm(hedef: string, addr: string, len = 50) {
  if (!addr || !addr.trim() || !GUVENLI_ADDR.test(addr.trim())) return { ok: false as const, code: "capability_unsupported" as const, neden: "geçersiz veya boş addr" };
  const g = giris(hedef); if ("neden" in g) return g;
  const ham = Math.trunc(len);
  const sayi = Number.isFinite(ham) ? Math.min(Math.max(ham, 1), 500) : 50;
  const cikti = geciciCikti();
  try {
    const talimatlar = JSON.parse(betikKos(hedef, "DumpDisasm", [addr.trim(), String(sayi), cikti], cikti)) as { addr: string; mnemonic: string; bytes: string; length: number; text: string }[];
    const kod = talimatlar.map((t) => `${t.addr} ${t.mnemonic} ${t.text}`).join("\n");
    return { ok: true as const, arac: "reaplus_ghidra_disasm", hedef, addr, sayi, talimatlar, kod };
  } catch (e) { try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } return hata("DumpDisasm hatası", e); }
}
// Sürüm farkı (vt): iki headless funcs dökümü + TS diff (eklenen/silinen/değişen isim+boyut).
export function reaplus_ghidra_vt(eskiYol: string, yeniYol: string) {
  const g1 = giris(eskiYol); if ("neden" in g1) return g1;
  const g2 = giris(yeniYol); if ("neden" in g2) return g2;
  const eskiR = reaplus_ghidra_funcs(eskiYol);
  if (!eskiR.ok) return eskiR;
  const yeniR = reaplus_ghidra_funcs(yeniYol);
  if (!yeniR.ok) return yeniR;
  const fark = ghidraFonksiyonFarki(eskiR.fonksiyonlar as GhidraFonksiyon[], yeniR.fonksiyonlar as GhidraFonksiyon[]);
  return { ok: true as const, arac: "reaplus_ghidra_vt", eski: eskiYol, yeni: yeniYol, ...fark };
}

export interface GhidraFonksiyon { name: string; entry: string; size: number; hash?: string }

// Ghidra'nın ürettiği adlar sürümler arasında anlam taşımaz; bunlar gövde özetiyle eşlenir.
const OTOMATIK_AD = /^(FUN|thunk_FUN|SUB)_[0-9a-fA-F]+$/;

export function ghidraFonksiyonFarki(eskiListe: GhidraFonksiyon[], yeniListe: GhidraFonksiyon[]) {
  const eskiKalan = new Set(eskiListe);
  const eslesen: Array<{ e: GhidraFonksiyon; y: GhidraFonksiyon; yontem: "ad" | "govde" }> = [];
  const yeniKalan: GhidraFonksiyon[] = [];
  const adla = new Map(eskiListe.filter((f) => !OTOMATIK_AD.test(f.name)).map((f) => [f.name, f]));
  for (const y of yeniListe) {
    const e = OTOMATIK_AD.test(y.name) ? undefined : adla.get(y.name);
    if (e && eskiKalan.has(e)) { eskiKalan.delete(e); eslesen.push({ e, y, yontem: "ad" }); }
    else yeniKalan.push(y);
  }
  const ozetle = new Map<string, GhidraFonksiyon[]>();
  for (const e of eskiKalan) {
    if (!e.hash) continue;
    const l = ozetle.get(e.hash) ?? [];
    l.push(e);
    ozetle.set(e.hash, l);
  }
  const eklenen: GhidraFonksiyon[] = [];
  for (const y of yeniKalan) {
    const e = y.hash ? ozetle.get(y.hash)?.shift() : undefined;
    if (e) { eskiKalan.delete(e); eslesen.push({ e, y, yontem: "govde" }); }
    else eklenen.push(y);
  }
  // Gövdesi değişmiş otomatik adlılar: aynı giriş adresindekiler "değişen" sayılır.
  const girisle = new Map([...eskiKalan].filter((f) => OTOMATIK_AD.test(f.name)).map((f) => [f.entry, f]));
  for (let i = eklenen.length - 1; i >= 0; i--) {
    const y = eklenen[i] as GhidraFonksiyon;
    const e = OTOMATIK_AD.test(y.name) ? girisle.get(y.entry) : undefined;
    if (e) { eskiKalan.delete(e); eslesen.push({ e, y, yontem: "ad" }); eklenen.splice(i, 1); }
  }
  const sade = (f: GhidraFonksiyon) => ({ name: f.name, entry: f.entry, size: f.size });
  const degisen = eslesen
    .filter(({ e, y }) => e.size !== y.size || (e.hash !== undefined && y.hash !== undefined && e.hash !== y.hash))
    .map(({ e, y }) => ({ name: y.name, eskiEntry: e.entry, yeniEntry: y.entry, eskiBoyut: e.size, yeniBoyut: y.size }));
  const tasinan = eslesen
    .filter(({ e, y, yontem }) => yontem === "govde" && (e.name !== y.name || e.entry !== y.entry))
    .map(({ e, y }) => ({ eskiAd: e.name, yeniAd: y.name, eskiEntry: e.entry, yeniEntry: y.entry }));
  const silinen = [...eskiKalan];
  return {
    eklenen: eklenen.map(sade),
    silinen: silinen.map(sade),
    degisen,
    tasinan,
    ozet: { eklenen: eklenen.length, silinen: silinen.length, degisen: degisen.length, tasinan: tasinan.length },
  };
}
// İz snapshot: adres->hex baytları ImportTrace.py ile TraceManager izine yazar, geri okuyup doğrular.
export function reaplus_ghidra_trace(hedef: string, kayitJson: string) {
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
    const sonuc = JSON.parse(betikKos(hedef, "ImportTrace", [snapYol, cikti], cikti)) as { trace: string; bolge: string; yazilan: number; adresSayisi: number; dogrulama: Record<string, boolean>; tamam: boolean };
    return { ok: true as const, arac: "reaplus_ghidra_trace", hedef, sonuc };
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

export function reaplus_ghidra_apply_signature(hedef: string, addr: string, signature: string) {
  const bozuk = imzaDogruMu(addr, signature);
  if (bozuk) return ret(`imza reddedildi: ${bozuk}`);
  const g = giris(hedef); if ("neden" in g) return g;
  const girdi = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(girdi, JSON.stringify({ addr, signature: signature.trim() }), "utf8");
    const sonuc = JSON.parse(betikKos(hedef, "ApplySignature", [girdi, cikti], cikti, { yazar: true })) as unknown;
    return { ok: true as const, arac: "reaplus_ghidra_apply_signature", hedef, addr, sonuc, kalici: onbellekAcikMi(hedef) };
  } catch (e) { return hata("ApplySignature hatası", e); }
  finally { try { rmSync(girdi, { force: true }); } catch { /* yoksay */ } try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } }
}

// Yazma araçlarının değişikliği yalnız proje önbelleği açıkken sonraki çağrılara taşınır.
function onbellekAcikMi(hedef: string): boolean {
  return getCacheSlot("ghidra", hedef, "").enabled;
}

// Kalıcı (önbellekli) projede fonksiyon/etiket adı ve yorum yazar.
export function reaplus_ghidra_rename_comment(hedef: string, addr: string, ad?: string, yorum?: string) {
  if (typeof addr !== "string" || !ADRES_DESENI.test(addr)) return ret("geçersiz adres");
  if (ad === undefined && yorum === undefined) return ret("name veya comment gerekli");
  if (ad !== undefined && !/^[A-Za-z_][\w:.$@~-]{0,255}$/.test(ad)) return ret("geçersiz ad");
  if (yorum !== undefined && (yorum.length > 4000 || yorum.includes("\0"))) return ret("yorum 4000 karakteri aşamaz");
  const g = giris(hedef); if ("neden" in g) return g;
  const girdi = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(girdi, JSON.stringify({ addr, name: ad ?? null, comment: yorum ?? null }), "utf8");
    const sonuc = JSON.parse(betikKos(hedef, "RenameComment", [girdi, cikti], cikti, { yazar: true })) as unknown;
    return { ok: true as const, arac: "reaplus_ghidra_rename_comment", hedef, addr, sonuc, kalici: onbellekAcikMi(hedef) };
  } catch (e) { return hata("RenameComment hatası", e); }
  finally { try { rmSync(girdi, { force: true }); } catch { /* yoksay */ } try { rmSync(cikti, { force: true }); } catch { /* yoksay */ } }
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

export function reaplus_ghidra_define_type(hedef: string, specJsonText: string) {
  let spec: unknown;
  try { spec = JSON.parse(specJsonText); } catch { return ret("tip tanımı JSON değil"); }
  const bozuk = specDogruMu(spec);
  if (bozuk) return ret(`tip tanımı reddedildi: ${bozuk}`);
  const g = giris(hedef); if ("neden" in g) return g;
  const girdi = geciciGirdi();
  const cikti = geciciCikti();
  try {
    writeFileSync(girdi, JSON.stringify(spec), "utf8");
    const sonuc = JSON.parse(betikKos(hedef, "DefineType", [girdi, cikti], cikti, { yazar: true })) as unknown;
    return { ok: true as const, arac: "reaplus_ghidra_define_type", hedef, sonuc };
  } catch (e) {
    return hata("DefineType hatası", e);
  } finally {
    try { rmSync(girdi, { force: true }); } catch { /* yoksay */ }
    try { rmSync(cikti, { force: true }); } catch { /* yoksay */ }
  }
}

export function reaplus_ghidra_batch_decompile(hedef: string, addrsJsonText: string) {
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
    const sonuclar = JSON.parse(betikKos(hedef, "DumpBatchDecompile", [girdi, cikti], cikti)) as Array<{ addr: string; ok: boolean; kod?: string; hata?: string }>;
    return { ok: true as const, arac: "reaplus_ghidra_batch_decompile", hedef, sonuclar };
  } catch (e) {
    return hata("DumpBatchDecompile hatası", e);
  } finally {
    try { rmSync(girdi, { force: true }); } catch { /* yoksay */ }
    try { rmSync(cikti, { force: true }); } catch { /* yoksay */ }
  }
}


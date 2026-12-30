// Managed (.NET) denetçi: metadata + CIL okuma iskeleti (hedef ASLA çalıştırılmaz).
import { execFileSync, spawnSync } from "node:child_process";
import { dugumKos } from "../unpack/AracKos.js";
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync, mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseDotnetDepsJson } from "../re-workbench/AppEcosystemIntel.js";
import { disassembleCil } from "../re-workbench/DeepDomainUpgrades.js";
import { derlemeBilgisi, ecmaAc, ilGovdesi, tipVeYontemler, tokenAdi } from "./Ecma335.js";
import { peExportlar, peAc } from "../winpe/PeTablolar.js";
import { elfFonksiyonlari } from "../binary-intel/ElfTablolar.js";

// Facade prefix kuralı: reaplus_ öneki zorunlu.
export const DOTNET_TOOLS = ["reaplus_dotnet_metadata", "reaplus_dotnet_cil"] as const;

// Metadata okuyucu var mı? (dotnet SDK veya monodis/ikdasm).
function okuyucuBul(): string | null {
  for (const bin of ["dotnet", "monodis", "ikdasm"]) {
    try {
      execFileSync(bin, ["--version"], { stdio: "ignore" });
      return bin;
    } catch { /* sonraki adaya geç */ }
  }
  return null;
}

// Gerçek .NET tespiti: PE optional header'daki CLR dizini (DataDirectory[14]) dolu mu?
// Yalnız MZ bakmak her native PE'yi .NET sanır; karar bu kontrole dayanır.
// KRİTİK: dosyanın tamamı belleğe alınmaz; yalnız başlık pencereleri okunur
// (GB'lık imajlarda OOM bitirir). Karar mantığı eski tam-okuma ile birebir.
function clrDurumu(yol: string): "dotnet" | "native" | "pe-degil" {
  let fd = -1;
  try {
    const boy = statSync(yol).size;
    fd = openSync(yol, "r");
    // [off, off+len) aralığını oku; menzil dışıysa null.
    const oku = (off: number, len: number): Buffer | null => {
      if (off < 0 || off >= boy || len <= 0) return null;
      const n = Math.min(len, boy - off);
      const buf = Buffer.alloc(n);
      let doldu = 0;
      while (doldu < n) {
        const k = readSync(fd, buf, doldu, n - doldu, off + doldu);
        if (k <= 0) break;
        doldu += k;
      }
      return doldu > 0 ? buf.subarray(0, doldu) : null;
    };
    const bas = oku(0, 0x40);
    if (!bas || bas.length < 0x40 || bas[0] !== 0x4d || bas[1] !== 0x5a) return "pe-degil"; // MZ yok
    const peOff = bas.readUInt32LE(0x3c);
    // COFF(20) + optional sihri + DataDirectory[14] için tek pencere (280B yeter).
    const pencere = oku(peOff, 280);
    if (!pencere || pencere.length < 24 || pencere.subarray(0, 4).toString("latin1") !== "PE\0\0") return "pe-degil";
    const optBoyu = pencere.readUInt16LE(20);
    const opt = peOff + 24;
    if (optBoyu < 2 || opt + optBoyu > boy) return "native";
    const magic = pencere.readUInt16LE(24);
    const dizinBas = magic === 0x20b ? opt + 112 : magic === 0x10b ? opt + 96 : -1; // PE32+ / PE32
    if (dizinBas < 0) return "native";
    // dizinBas görece ofsetleri pencere içine çevir (pencere peOff'ta başlar).
    const r32 = (mutlak: number): number | null => {
      const g = mutlak - peOff;
      return g >= 0 && g + 4 <= pencere.length ? pencere.readUInt32LE(g) : null;
    };
    const girdiSayisi = r32(dizinBas - 4);
    if (girdiSayisi === null) return "pe-degil"; // eski kod menzil dışında fırlatırdı
    if (girdiSayisi < 15) return "native"; // CLR girdisi (14) yok
    const clrRva = r32(dizinBas + 14 * 8);
    if (clrRva === null) return "pe-degil"; // eski kod menzil dışında fırlatırdı
    return clrRva !== 0 ? "dotnet" : "native";
  } catch {
    return "pe-degil";
  } finally {
    if (fd >= 0) { try { closeSync(fd); } catch { /* kapanmış */ } }
  }
}

// Assembly metadata: hedef çalıştırılmadan başlık okuma + kardeş .deps.json NuGet ilişkilendirmesi (#15793, #19155).
export function reaplus_dotnet_metadata(dllYolu: string) {
  if (dllYolu.toLowerCase().endsWith(".deps.json") && existsSync(dllYolu)) {
    const parsed = parseDotnetDepsJson(readFileSync(dllYolu, "utf8"));
    if (parsed) {
      return { ok: true as const, arac: "reaplus_dotnet_metadata", dosya: dllYolu, clr: true as const, deps_json: parsed, not: ".deps.json NuGet paket-DLL eşlemesi okundu" };
    }
  }
  const okuyucu = okuyucuBul(); // bilgi amaçlı; karar CLR kontrolünde, şart değil
  const durum = existsSync(dllYolu) ? clrDurumu(dllYolu) : "pe-degil";
  if (!existsSync(dllYolu)) return { ok: false as const, code: "capability_unsupported", neden: `Dosya yok: ${dllYolu}` };
  if (durum === "pe-degil") return { ok: false as const, code: "capability_unsupported", neden: "PE imzası yok (MZ/PE bulunamadı)" };
  if (durum === "native") return { ok: false as const, code: "capability_unsupported", neden: "CLR başlığı yok (native PE, .NET değil)" };
  // Kardeş *.deps.json varsa NuGet DLL-paket ilişkisini otomatik bağla
  const siblingDeps = dllYolu.replace(/\.(dll|exe)$/i, ".deps.json");
  let depsJson: Record<string, unknown> | undefined;
  if (siblingDeps !== dllYolu && existsSync(siblingDeps)) {
    try {
      const parsed = parseDotnetDepsJson(readFileSync(siblingDeps, "utf8"));
      if (parsed) depsJson = parsed;
    } catch { /* isteğe bağlı */ }
  }
  // Not: burada sadece bilgi okunur, assembly yüklenip çalıştırılmaz.
  const ecma = ecmaAc(readFileSync(dllYolu));
  let tablolar: Record<string, unknown> = {};
  if (ecma) {
    const adlar = tipVeYontemler(ecma);
    const methods: string[] = [];
    for (let i = 1; i <= Math.min(ecma.sayi(6), 500); i++) methods.push(`${adlar.sahip(i)}::${ecma.dize(ecma.satir(6, i)[3] ?? 0)}`);
    const d = derlemeBilgisi(ecma);
    tablolar = {
      assembly: d.ad, surum: d.surum, referanslar: d.referanslar, modul_referanslari: d.modul_referanslari,
      tip_sayisi: ecma.sayi(2), tipler: adlar.tipler.slice(0, 200),
      method_sayisi: ecma.sayi(6), methods: methods.slice(0, 200),
      truncated: ecma.sayi(2) > 200 || ecma.sayi(6) > 200,
    };
  }
  return {
    ok: true as const,
    arac: "reaplus_dotnet_metadata",
    dosya: dllYolu,
    clr: true as const,
    okuyucu,
    ...tablolar,
    ...(depsJson ? { deps_json: depsJson } : {}),
    not: "CLR dizini doğrulandı; yalnızca başlık/metadata, çalıştırma yok",
  };
}

// CIL dökümü: saf TS ECMA-335 okuma (tip adları + IL gövdeleri), kod yürütülmez.
export function reaplus_dotnet_cil(dllYolu: string, tipFiltre?: string, offset = 0, limit = 100) {
  const meta = reaplus_dotnet_metadata(dllYolu);
  if (!meta.ok) return meta;
  const ecma = existsSync(dllYolu) ? ecmaAc(readFileSync(dllYolu)) : null;
  if (!ecma) return { ok: false as const, code: "capability_unsupported", neden: "CIL okunamadı: metadata tabloları çözülemedi" };
  const adlar = tipVeYontemler(ecma);
  const coz = (t: number) => tokenAdi(ecma, t, adlar);
  const eslesen: { no: number; tip: string; ad: string }[] = [];
  for (let i = 1; i <= ecma.sayi(6); i++) {
    const ad = ecma.dize(ecma.satir(6, i)[3] ?? 0), tip = adlar.sahip(i);
    if (!tipFiltre || ad.includes(tipFiltre) || `${tip}::${ad}`.includes(tipFiltre)) eslesen.push({ no: i, tip, ad });
  }
  const bas = Math.max(0, Math.trunc(offset));
  const sayfa = eslesen.slice(bas, bas + Math.min(500, Math.max(1, Math.trunc(limit))));
  // IL gövdesi: filtreyle daralan sayfada en çok 40 yöntem, yöntem başına 200 komut.
  const govdeler = sayfa.slice(0, 40).map((y) => {
    const il = ilGovdesi(ecma, ecma.satir(6, y.no)[0] ?? 0);
    const komutlar = il ? disassembleCil(il, null, 201, coz) : [];
    return { tip: y.tip, ad: y.ad, il_boyu: il?.length ?? 0, il: komutlar.slice(0, 200), truncated: komutlar.length > 200 };
  });
  return {
    ok: true as const, arac: "reaplus_dotnet_cil", dosya: dllYolu, filtre: tipFiltre ?? null,
    assembly: derlemeBilgisi(ecma).ad ?? "", method_sayisi: ecma.sayi(6), methods: sayfa.map((y) => y.ad),
    eslesen: eslesen.length, offset: bas, truncated: bas + sayfa.length < eslesen.length, govdeler,
    not: "CIL salt-okunur, yürütme yok; govdeler sayfanın ilk 40 yöntemi",
  };
}

// --- Unity IL2CPP derinliği: global-metadata.dat saf TS başlık okuma (yürütme yok) ---
// Başlık düzeni (v16+ sabit ofsetler, LE u32): sürüm@4, methods sayı@52,
// typeDefinitions sayı@164, images sayı@172, assemblies sayı@180.
const IL2CPP_SIHIR = 0xfab11baf;
const IL2CPP_BASLIK_ENAZ = 216;
function il2cppKapi(neden: string) {
  return { ok: false as const, code: "capability_unsupported" as const, neden };
}
// Dış araç kapısı: önce env yolu, yoksa PATH (where/which). Çalıştırma yok, yalnız konum.
function disAracBul(envAd: string, adaylar: string[]): string | null {
  const ozel = process.env[envAd];
  if (ozel) return existsSync(ozel) ? ozel : null;
  const prob = process.platform === "win32" ? "where" : "which";
  for (const bin of adaylar) {
    try {
      const r = spawnSync(prob, [bin], { stdio: "ignore", timeout: 5000 });
      if (r.status === 0) return bin;
    } catch { /* sonraki aday */ }
  }
  return null;
}
export interface Il2cppBudgetOpts {
  max_file_bytes?: number;
  max_structures?: number;
  binary_path?: string;
  max_native_link_bytes?: number;
}

// Yerel ikili bağı: il2cpp_* dışa aktarımları gerçekten aranır. Yöntem→adres
// eşlemesi (CodeRegistration taraması) yapılmaz; onun için Il2CppDumper gerekir.
function il2cppIzleri(yol: string): { format: string; il2cpp_exports: string[]; il2cpp_export_sayisi: number; linked: boolean; not: string } {
  const buf = readFileSync(yol);
  let format = "bilinmeyen";
  let adlar: string[] = [];
  const pe = peAc(buf);
  if (pe) { format = "PE"; adlar = (peExportlar(pe)?.exports ?? []).map((s) => String(s.ad ?? "")); }
  else if (buf.length >= 4 && buf.readUInt32BE(0) === 0x7f454c46) { format = "ELF"; adlar = elfFonksiyonlari(buf).map((f) => f.ad); }
  const izler = adlar.filter((a) => a.startsWith("il2cpp_"));
  return {
    format, il2cpp_exports: izler.slice(0, 50), il2cpp_export_sayisi: izler.length, linked: izler.length > 0,
    not: izler.length > 0 ? "il2cpp dışa aktarımları bulundu; yöntem adres eşlemesi için reaplus_il2cpp_dump" : "il2cpp dışa aktarımı bulunamadı: bu ikili eşleşmiyor olabilir",
  };
}

// Metadata sayımı: sınıf (TypeDefinition) + metod (MethodDef) başlık sayıları + ayarlanabilir çağrı bütçeleri (#14872).
export function reaplus_il2cpp_metadata(datYolu: string, opts: Il2cppBudgetOpts = {}) {
  if (opts.max_native_link_bytes !== undefined && !opts.binary_path) {
    return { ok: false as const, code: "invalid_argument" as const, neden: "max_native_link_bytes requires binary_path" };
  }
  if (!existsSync(datYolu)) return il2cppKapi(`Dosya yok: ${datYolu}`);
  const maxFileBytes = opts.max_file_bytes ?? 512 * 1024 * 1024;
  const maxStructures = opts.max_structures ?? 5_000_000;
  // KRİTİK: yalnız başlık penceresi okunur (216B); ofset tutarlılığı stat boyuna göre.
  let bas: Buffer;
  let boy = 0;
  let fd = -1;
  try {
    boy = statSync(datYolu).size;
    if (boy > maxFileBytes) {
      return {
        ok: false as const,
        code: "resource_constraint" as const,
        refusal_kind: "adjustable_budget" as const,
        neden: `global-metadata.dat (${boy} B) exceeds max_file_bytes (${maxFileBytes} B)`,
        details: { limit: maxFileBytes, observed: boy, budget: "max_file_bytes" },
      };
    }
    if (boy < IL2CPP_BASLIK_ENAZ) return il2cppKapi("başlık çok kısa (global-metadata.dat değil?)");
    fd = openSync(datYolu, "r");
    bas = Buffer.alloc(IL2CPP_BASLIK_ENAZ);
    let doldu = 0;
    while (doldu < IL2CPP_BASLIK_ENAZ) {
      const k = readSync(fd, bas, doldu, IL2CPP_BASLIK_ENAZ - doldu, doldu);
      if (k <= 0) break;
      doldu += k;
    }
    if (doldu < IL2CPP_BASLIK_ENAZ) return il2cppKapi("başlık çok kısa (global-metadata.dat değil?)");
  } catch { return il2cppKapi(`Dosya okunamadı: ${datYolu}`); }
  finally { if (fd >= 0) { try { closeSync(fd); } catch { /* kapanmış */ } } }
  const buf = bas;
  if (buf.readUInt32LE(0) !== IL2CPP_SIHIR) return il2cppKapi("global-metadata.dat sihri yok (FAB11BAF bulunamadı)");
  const surum = buf.readUInt32LE(4);
  const metodOfset = buf.readUInt32LE(48);
  const metodHam = buf.readUInt32LE(52);
  const sinifOfset = buf.readUInt32LE(160);
  const sinifHam = buf.readUInt32LE(164);
  const goruntuOfset = buf.readUInt32LE(168);
  const goruntuHam = buf.readUInt32LE(172);
  const assemblyOfset = buf.readUInt32LE(176);
  const assemblyHam = buf.readUInt32LE(180);
  // Tutarlılık: ofsetler dosya içinde, sayılar makul aralıkta olmalı.
  const hamSayilar = [metodHam, sinifHam, goruntuHam, assemblyHam];
  if (!hamSayilar.every((n) => n <= 500_000_000)) return il2cppKapi("sayılar tutarsız (aşırı büyük sayaç)");
  if (metodOfset >= boy || sinifOfset >= boy) return il2cppKapi("ofsetler tutarsız (dosya dışında)");
  const baytBoyutuMu =
    metodHam >= IL2CPP_METHOD_GIRDI &&
    metodHam % IL2CPP_METHOD_GIRDI === 0 &&
    metodOfset + metodHam <= boy &&
    (metodOfset + metodHam * IL2CPP_METHOD_GIRDI > boy || (sinifOfset > metodOfset && metodOfset + metodHam <= sinifOfset));
  const metodSayisi = baytBoyutuMu ? Math.floor(metodHam / IL2CPP_METHOD_GIRDI) : metodHam;
  const sinifGirdi = surum >= 29 ? 88 : 92;
  const sinifSayisi =
    baytBoyutuMu && sinifHam >= sinifGirdi && sinifHam % sinifGirdi === 0 && sinifOfset + sinifHam <= boy
      ? Math.floor(sinifHam / sinifGirdi)
      : sinifHam;
  const goruntuSayisi =
    baytBoyutuMu && goruntuHam >= 40 && goruntuHam % 40 === 0 && goruntuOfset + goruntuHam <= boy
      ? Math.floor(goruntuHam / 40)
      : goruntuHam;
  const assemblySayisi =
    baytBoyutuMu && assemblyHam >= 64 && assemblyHam % 64 === 0 && assemblyOfset + assemblyHam <= boy
      ? Math.floor(assemblyHam / 64)
      : assemblyHam;

  const totalStructs = sinifSayisi + metodSayisi + goruntuSayisi + assemblySayisi;
  if (totalStructs > maxStructures) {
    return {
      ok: false as const,
      code: "resource_constraint" as const,
      refusal_kind: "adjustable_budget" as const,
      neden: `IL2CPP structures (${totalStructs}) exceed max_structures (${maxStructures})`,
      details: { limit: maxStructures, observed: totalStructs, budget: "max_structures", partial_findings: { surum, sinifSayisi, metodSayisi } },
    };
  }

  let nativeLink: Record<string, unknown> | undefined;
  if (opts.binary_path) {
    if (!existsSync(opts.binary_path)) return il2cppKapi(`binary_path yok: ${opts.binary_path}`);
    const nSize = statSync(opts.binary_path).size;
    const maxNative = opts.max_native_link_bytes ?? 512 * 1024 * 1024;
    if (nSize > maxNative) {
      return {
        ok: false as const,
        code: "resource_constraint" as const,
        refusal_kind: "adjustable_budget" as const,
        neden: `Native binary (${nSize} B) exceeds max_native_link_bytes (${maxNative} B)`,
        details: { limit: maxNative, observed: nSize, budget: "max_native_link_bytes", partial_findings: { surum, sinifSayisi, metodSayisi } },
      };
    }
    nativeLink = { binary_path: opts.binary_path, bytes: nSize, ...il2cppIzleri(opts.binary_path) };
  }

  return {
    ok: true as const, arac: "reaplus_il2cpp_metadata", dosya: datYolu, surum,
    sinifSayisi, metodSayisi, goruntuSayisi, assemblySayisi,
    ...(baytBoyutuMu ? { metodBaytBoyutu: metodHam } : {}),
    ...(nativeLink ? { native_link: nativeLink } : {}),
    ozet: `v${surum} sinif=${sinifSayisi} metod=${metodSayisi}`,
    not: "salt-okunur başlık sayımı, yürütme yok",
  };
}
// Il2CppDumper: araç yoksa dürüst kapı + kurulum ipucu; varsa timeout'lu gerçek çağrı.
export function reaplus_il2cpp_dump(metaYolu: string, assemblyYolu?: string) {
  if (!existsSync(metaYolu)) return il2cppKapi(`Dosya yok: ${metaYolu}`);
  const arac = disAracBul("REA_IL2CPPDUMPER_BIN", ["Il2CppDumper", "il2cppdumper"]);
  if (!arac) return il2cppKapi("Il2CppDumper yok (kurulum: https://github.com/Perfare/Il2CppDumper ; bulunan exe yolunu REA_IL2CPPDUMPER_BIN ile ver)");
  if (!assemblyYolu || !existsSync(assemblyYolu)) return il2cppKapi("GameAssembly gerekli (libil2cpp.so/GameAssembly.dll yolu binary_path ile verilmeli)");
  const cikti = mkdtempSync(join(tmpdir(), "il2cpp-dump-"));
  try {
    const log = dugumKos(arac, [assemblyYolu, metaYolu, cikti], 60000);
    const dosyalar = readdirSync(cikti);
    return { ok: true as const, arac: "reaplus_il2cpp_dump", dosya: metaYolu, cikti, dosyaSayisi: dosyalar.length, ozet: `${dosyalar.length} döküm dosyası`, log: String(log).slice(-2000) };
  } catch (e) {
    return il2cppKapi(`Il2CppDumper çalışmadı: ${(e as Error)?.message ?? e}`);
  }
}

// --- IL2CPP method imzaları: string tablosu + method girdisi eşlemesi (saf TS) ---
// Düzen (Perfare/Il2CppDumper MetadataClass.cs alan sırası): method girdisi
// nameIndex, declaringType, returnType, parameterStart, genericContainerIndex,
// token, flags, iflags, slot, parameterCount = 5*u32 + u32 + 4*u16 = 32 bayt;
// bu sıra sürüm 25-30 aralığında sabittir (24.1 ve altında ek alanlar, 31+ da
// returnParameterToken vardır). Başlıkta string tablosu @24/@28, methods @48/@52.
// Ad, string tablosundaki nameIndex karşılığıdır; tam prototip (dönüş/parametre
// tip adları) için Il2CppDumper gerekir — bu sınır `not` alanında belirtilir.
const IL2CPP_IMZA_SURUM_ENAZ = 25;
const IL2CPP_IMZA_SURUM_ENCOK = 30;
const IL2CPP_METHOD_GIRDI = 32;

export interface Il2cppImza { ad: string; nameIndex: number; declaringType: number; returnType: number; sinif: string | null }

export function reaplus_il2cpp_methods(datYolu: string, limit = 200, offset = 0) {
  const meta = reaplus_il2cpp_metadata(datYolu);
  if (!meta.ok) return meta;
  const surum = meta.surum;
  const metodSayisi = meta.metodSayisi;
  const bos = (imzalar: Il2cppImza[], sinirli: boolean, not: string) => ({
    ok: true as const, arac: "reaplus_il2cpp_methods", dosya: datYolu, surum, metodSayisi,
    imzalar, imzaSayisi: imzalar.length, sinirli, not,
  });
  if (surum < IL2CPP_IMZA_SURUM_ENAZ || surum > IL2CPP_IMZA_SURUM_ENCOK) {
    return bos([], true,
      `sürüm ${surum} imza düzeni desteklenmiyor (destek: ${IL2CPP_IMZA_SURUM_ENAZ}-${IL2CPP_IMZA_SURUM_ENCOK}; sınırlı: yalnız sayı; tam döküm için Il2CppDumper)`);
  }
  let buf: Buffer;
  try { buf = readFileSync(datYolu); }
  catch { return il2cppKapi(`Dosya okunamadı: ${datYolu}`); }
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u32 = (o: number): number | null =>
    (o >= 0 && o + 4 <= buf.length ? dv.getUint32(o, true) : null);
  const strOff = u32(24);
  const strBoy = u32(28);
  const metOff = u32(48);
  if (strOff === null || strBoy === null || metOff === null) return il2cppKapi("başlık penceresi okunamadı");
  if (strBoy > 200_000_000) return il2cppKapi("string tablosu tutarsız (aşırı büyük)");
  if (strOff + strBoy > buf.length) {
    return bos([], true, "string tablosu dosya dışında (sınırlı: yalnız sayı; tam döküm için Il2CppDumper)");
  }
  if (metOff + metodSayisi * IL2CPP_METHOD_GIRDI > buf.length) {
    return bos([], true, "method tablosu dosya dışında (sınırlı: yalnız sayı; tam döküm için Il2CppDumper)");
  }
  const lim = Math.max(0, limit);
  const imzalar: Il2cppImza[] = [];
  let cozulemeyen = 0;
  const basla = Math.max(0, Math.trunc(offset));
  const n = Math.min(metodSayisi, basla + lim);
  const dizeOku = (endeks: number): string | null => {
    if (endeks >= strBoy) return null;
    const bas = strOff + endeks;
    let bit = bas;
    const son = Math.min(bas + 512, strOff + strBoy);
    while (bit < son && buf[bit] !== 0) bit++;
    return bit >= son ? null : buf.subarray(bas, bit).toString("utf8");
  };
  // TypeDefinition girdisi: nameIndex@0, namespaceIndex@4; boy sürüme göre 88/92.
  const tipOff = u32(160) ?? 0;
  const tipHam = u32(164) ?? 0;
  const tipGirdi = [surum >= 27 ? 88 : 92, 88, 92].find((b) => tipHam % b === 0) ?? (surum >= 27 ? 88 : 92);
  const sinifAdi = (endeks: number): string | null => {
    const o = tipOff + endeks * tipGirdi;
    if (endeks < 0 || endeks >= meta.sinifSayisi || o + 8 > buf.length) return null;
    const ad = dizeOku(dv.getUint32(o, true));
    const ns = dizeOku(dv.getUint32(o + 4, true));
    return !ad ? null : ns ? `${ns}.${ad}` : ad;
  };
  for (let i = basla; i < n; i++) {
    const o = metOff + i * IL2CPP_METHOD_GIRDI;
    const adEndeksi = dv.getUint32(o, true);
    const ad = dizeOku(adEndeksi);
    if (!ad) { cozulemeyen++; continue; }
    imzalar.push({
      ad,
      sinif: sinifAdi(dv.getInt32(o + 4, true)),
      nameIndex: adEndeksi,
      declaringType: dv.getInt32(o + 4, true),
      returnType: dv.getInt32(o + 8, true),
    });
  }
  const arac = disAracBul("REA_IL2CPPDUMPER_BIN", ["Il2CppDumper", "il2cppdumper"]);
  const sonuc = bos(imzalar, false,
    "string tablosu + method nameIndex eşlemesi (saf okuma); tam prototip (dönüş/parametre tip adları) için Il2CppDumper");
  return { ...sonuc, offset: basla, truncated: n < metodSayisi, cozulemeyen, il2cppdumper: arac === null ? "yok" : "var" };
}

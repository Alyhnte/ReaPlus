// Yeni PE araçları: export tablosu, PDB sembolleri, fonksiyon sınırları,
// kaynak çıkarma ve Authenticode doğrulaması.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { peAc, peBolumler, peExportlar, peKaynaklar, pePdata, type PeGorunum } from "../winpe/PeTablolar.js";
import { msfAc, pdbSemboller, type PdbSembol } from "../typedef/Msf.js";
import { pdbButunlukKontrol, reaplus_pdb_yolu } from "../typedef/PdbReader.js";

const MAKS = 256 * 1024 * 1024;
const engel = (neden: string) => ({ ok: false as const, code: "capability_unsupported" as const, neden });
const hex = (n: number) => `0x${n.toString(16)}`;

function dosyaOku(yol: string): Buffer | { hata: string } {
  if (!yol || !existsSync(yol)) return { hata: `dosya yok: ${yol}` };
  const s = statSync(yol);
  if (!s.isFile()) return { hata: `dosya değil: ${yol}` };
  if (s.size > MAKS) return { hata: `dosya ${MAKS} bayttan büyük` };
  return readFileSync(yol);
}
function peYukle(yol: string): PeGorunum | { hata: string } {
  const b = dosyaOku(yol);
  if (!Buffer.isBuffer(b)) return b;
  return peAc(b) ?? { hata: "PE değil (PE başlığı çözülemedi)" };
}
function sayfa<T>(l: readonly T[], offset?: number, limit?: number, varsayilan = 200) {
  const o = Math.max(0, Math.trunc(offset ?? 0));
  const n = Math.min(Math.max(1, Math.trunc(limit ?? varsayilan)), 5000);
  const parca = l.slice(o, o + n);
  return { parca, toplam: l.length, offset: o, truncated: o + parca.length < l.length };
}

export function reaplus_pe_exports(yol: string, o: { offset?: number; limit?: number; filter?: string } = {}) {
  const g = peYukle(yol);
  if ("hata" in g) return engel(g.hata);
  const t = peExportlar(g);
  const f = o.filter?.toLowerCase();
  const tumu = (t?.exports ?? []).filter((e) => !f || (e.ad ?? "").toLowerCase().includes(f));
  const s = sayfa(tumu, o.offset, o.limit);
  return {
    ok: true as const, arac: "reaplus_pe_exports", dosya: yol, dll: t?.dll ?? null, ordinal_tabani: t?.taban ?? null,
    exports: s.parca.map((e) => ({ ordinal: e.ordinal, ad: e.ad, rva: hex(e.rva), forwarder: e.forwarder })),
    sayi: s.parca.length, toplam: s.toplam, offset: s.offset, truncated: s.truncated,
    ...(t ? {} : { not: "export dizini yok" }),
  };
}

function sembolOnbellegi(): string {
  if (process.env.REAPLUS_SYMBOL_CACHE) return process.env.REAPLUS_SYMBOL_CACHE;
  if (process.platform === "win32" && process.env.LOCALAPPDATA) return join(process.env.LOCALAPPDATA, "rea-plus", "symbols");
  return join(homedir(), ".cache", "rea-plus", "symbols");
}

/** PE'ye ait PDB: açık yol, yan dosya ya da reaplus_pdb_indir önbelleği; GUID doğrulanır. */
export function pePdbBul(peYolu: string, pdbYolu?: string): { yol: string; dogrulandi: boolean } | { hata: string } {
  const bilgi = reaplus_pdb_yolu(peYolu);
  if (pdbYolu) {
    const b = dosyaOku(pdbYolu);
    if (!Buffer.isBuffer(b)) return b;
    if (bilgi.ok && !pdbButunlukKontrol(b, bilgi.guid, bilgi.yas)) return { hata: "PDB bu PE'ye ait değil (GUID/yaş uyuşmuyor)" };
    return { yol: pdbYolu, dogrulandi: bilgi.ok };
  }
  if (!bilgi.ok) return { hata: bilgi.neden };
  const ad = bilgi.pdb.split(/[\\/]/).pop() ?? "";
  if (!/\.pdb$/i.test(ad) || ad.includes("..")) return { hata: `desteklenmeyen PDB adı: ${bilgi.pdb}` };
  const imza = bilgi.guid.replace(/-/g, "").toUpperCase() + (bilgi.yas >>> 0).toString(16).toUpperCase();
  for (const aday of [join(dirname(resolve(peYolu)), ad), join(sembolOnbellegi(), ad, imza, ad)]) {
    if (!existsSync(aday)) continue;
    const b = dosyaOku(aday);
    if (Buffer.isBuffer(b) && pdbButunlukKontrol(b, bilgi.guid, bilgi.yas)) return { yol: aday, dogrulandi: true };
  }
  return { hata: `eşleşen PDB bulunamadı (${ad}); reaplus_pdb_indir ile indirin ya da pdb_path verin` };
}

export function reaplus_pdb_symbols(yol: string, o: { pdb_path?: string; address?: string; filter?: string; offset?: number; limit?: number } = {}) {
  const ilk = dosyaOku(yol);
  if (!Buffer.isBuffer(ilk)) return engel(ilk.hata);
  let pdbYol = yol;
  let pdb = ilk;
  let dogrulandi = false;
  if (!msfAc(ilk)) {
    const bul = pePdbBul(yol, o.pdb_path);
    if ("hata" in bul) return engel(bul.hata);
    pdbYol = bul.yol;
    dogrulandi = bul.dogrulandi;
    pdb = readFileSync(pdbYol);
  }
  const r = pdbSemboller(pdb);
  if (r.hata) return engel(r.hata);
  const sade = (s: PdbSembol) => ({ ad: s.ad, rva: hex(s.rva), tur: s.tur, boyut: s.boyut });
  const taban = { ok: true as const, arac: "reaplus_pdb_symbols", dosya: yol, pdb: pdbYol, pe_eslesmesi_dogrulandi: dogrulandi, sembol_sayisi: r.semboller.length };
  if (o.address !== undefined) {
    const a = Number(o.address);
    if (!Number.isInteger(a) || a < 0) return engel("address RVA olmalı (0x.. ya da sayı)");
    // Aynı RVA'da prosedür kaydı (boyutlu) public kayda tercih edilir.
    let en: PdbSembol | null = null;
    for (const s of r.semboller) {
      if (s.rva > a) break;
      if (!en || s.rva > en.rva || s.boyut !== null) en = s;
    }
    const icinde = en && (en.boyut === null || a < en.rva + en.boyut);
    return { ...taban, adres: hex(a), eslesme: en && icinde ? { ...sade(en), ofset: a - en.rva } : null };
  }
  const f = o.filter?.toLowerCase();
  const s = sayfa(r.semboller.filter((x) => !f || x.ad.toLowerCase().includes(f)), o.offset, o.limit);
  return { ...taban, semboller: s.parca.map(sade), sayi: s.parca.length, toplam: s.toplam, offset: s.offset, truncated: s.truncated };
}

export interface FonksiyonKaydi { rva: number; boyut: number | null; ad: string | null; kaynak: string }

/** .pdata sınırları + export ve (varsa) PDB adları; dış araç gerektirmez. */
export function peFonksiyonlari(g: PeGorunum, semboller: PdbSembol[] = []): FonksiyonKaydi[] {
  const harita = new Map<number, FonksiyonKaydi>();
  for (const f of pePdata(g)) harita.set(f.basla, { rva: f.basla, boyut: f.bitis - f.basla, ad: null, kaynak: "pdata" });
  const calisir = peBolumler(g).filter((s) => s.calisir);
  const kodda = (rva: number) => calisir.some((s) => rva >= s.vaddr && rva < s.vaddr + Math.max(s.vsize, s.raw_boyut));
  const adEkle = (rva: number, ad: string, kaynak: string, boyut: number | null): void => {
    const k = harita.get(rva);
    if (k) { k.ad ??= ad; k.boyut ??= boyut; return; }
    if (kodda(rva)) harita.set(rva, { rva, boyut, ad, kaynak });
  };
  for (const s of semboller) adEkle(s.rva, s.ad, "pdb", s.boyut);
  for (const e of peExportlar(g)?.exports ?? []) if (!e.forwarder) adEkle(e.rva, e.ad ?? `ordinal_${e.ordinal}`, "export", null);
  const giris = g.h.entry;
  if (giris) adEkle(giris, "entry", "entry", null);
  return [...harita.values()].sort((a, b) => a.rva - b.rva);
}

export function reaplus_pe_functions(yol: string, o: { pdb_path?: string; filter?: string; offset?: number; limit?: number } = {}) {
  const g = peYukle(yol);
  if ("hata" in g) return engel(g.hata);
  let semboller: PdbSembol[] = [];
  let pdb: string | null = null;
  const bul = pePdbBul(yol, o.pdb_path);
  if (!("hata" in bul)) {
    pdb = bul.yol;
    semboller = pdbSemboller(readFileSync(bul.yol)).semboller;
  } else if (o.pdb_path) return engel(bul.hata);
  const f = o.filter?.toLowerCase();
  const tumu = peFonksiyonlari(g, semboller).filter((x) => !f || (x.ad ?? "").toLowerCase().includes(f));
  const s = sayfa(tumu, o.offset, o.limit);
  return {
    ok: true as const, arac: "reaplus_pe_functions", dosya: yol, pdb,
    fonksiyonlar: s.parca.map((x) => ({ rva: hex(x.rva), boyut: x.boyut, ad: x.ad, kaynak: x.kaynak })),
    sayi: s.parca.length, toplam: s.toplam, offset: s.offset, truncated: s.truncated,
    ...(pePdata(g).length === 0 ? { not: ".pdata yok (x86 ya da yaprak fonksiyonlar): liste yalnız export/PDB/entry kaynaklı" } : {}),
  };
}

const UZANTI: Record<string, string> = { MANIFEST: "xml", VERSION: "bin", HTML: "html", RCDATA: "bin", BITMAP: "dib", ICON: "ico.bin" };

function uzantiSez(tur: string, v: Buffer): string {
  if (v.length >= 2 && v[0] === 0x4d && v[1] === 0x5a) return "exe.bin";
  if (v.length >= 4 && v.readUInt32LE(0) === 0x04034b50) return "zip";
  if (v.length >= 8 && v.readUInt32BE(0) === 0x89504e47) return "png";
  return UZANTI[tur] ?? "bin";
}

/** RT_GROUP_ICON + RT_ICON girdilerinden kullanılabilir .ico dosyası kurar. */
function icoKur(grup: Buffer, ikonlar: Map<string, Buffer>): Buffer | null {
  if (grup.length < 6) return null;
  const n = grup.readUInt16LE(4);
  if (n === 0 || 6 + n * 14 > grup.length) return null;
  const basliklar: Buffer[] = [], veriler: Buffer[] = [];
  let ofset = 6 + n * 16;
  for (let i = 0; i < n; i++) {
    const g = grup.subarray(6 + i * 14, 20 + i * 14);
    const veri = ikonlar.get(`#${g.readUInt16LE(12)}`);
    if (!veri) return null;
    const e = Buffer.alloc(16);
    g.copy(e, 0, 0, 8);
    e.writeUInt32LE(veri.length, 8);
    e.writeUInt32LE(ofset, 12);
    ofset += veri.length;
    basliklar.push(e);
    veriler.push(veri);
  }
  const bas = Buffer.alloc(6);
  bas.writeUInt16LE(1, 2);
  bas.writeUInt16LE(n, 4);
  return Buffer.concat([bas, ...basliklar, ...veriler]);
}

export function reaplus_pe_resources_extract(yol: string, o: { out?: string; type?: string; offset?: number; limit?: number } = {}) {
  const g = peYukle(yol);
  if ("hata" in g) return engel(g.hata);
  const tumu = peKaynaklar(g);
  const tur = o.type?.toUpperCase().replace(/^RT_/, "");
  const secili = tumu.filter((r) => !tur || r.tur.toUpperCase() === tur);
  const s = sayfa(secili, o.offset, o.limit);
  const veri = (r: { ofset: number; boyut: number }): Buffer | null =>
    r.ofset >= 0 && r.ofset + r.boyut <= g.b.length ? g.b.subarray(r.ofset, r.ofset + r.boyut) : null;
  const ikonlar = new Map(tumu.filter((r) => r.tur === "ICON").map((r) => [r.ad, veri(r) ?? Buffer.alloc(0)]));
  if (o.out) mkdirSync(o.out, { recursive: true });
  let yazilan = 0;
  const kaynaklar = s.parca.map((r) => {
    const v = veri(r);
    let dosya: string | null = null;
    if (o.out && v) {
      const ico = r.tur === "GROUP_ICON" ? icoKur(v, ikonlar) : null;
      // Kaynak adları dosyadan gelir: yalnız güvenli karakterler dosya adına girer.
      const temiz = (x: string) => x.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 64);
      dosya = join(o.out, `${temiz(r.tur)}_${temiz(r.ad)}_${r.dil}_${r.rva.toString(16)}.${ico ? "ico" : uzantiSez(r.tur, v)}`);
      writeFileSync(dosya, ico ?? v);
      yazilan++;
    }
    return { tur: r.tur, ad: r.ad, dil: r.dil, rva: hex(r.rva), boyut: r.boyut, sha256: v ? createHash("sha256").update(v).digest("hex") : null, dosya };
  });
  return { ok: true as const, arac: "reaplus_pe_resources_extract", dosya: yol, kaynaklar, sayi: kaynaklar.length, toplam: s.toplam, offset: s.offset, truncated: s.truncated, yazilan, cikti_dizini: o.out ?? null };
}

const PS_BETIK = `
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath $env:REA_AUTH_PATH
function sertifika($c) { if ($null -eq $c) { return $null }
  [ordered]@{ subject = $c.Subject; issuer = $c.Issuer; thumbprint = $c.Thumbprint; not_before = $c.NotBefore.ToString('o'); not_after = $c.NotAfter.ToString('o') } }
$zincir = @(); $zincirGecerli = $null; $zincirDurum = @()
if ($s.SignerCertificate) {
  $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
  $ch.ChainPolicy.RevocationMode = 'NoCheck'
  $zincirGecerli = $ch.Build($s.SignerCertificate)
  foreach ($e in $ch.ChainElements) { $zincir += sertifika $e.Certificate }
  foreach ($d in $ch.ChainStatus) { $zincirDurum += [string]$d.Status }
}
[ordered]@{ status = [string]$s.Status; status_message = $s.StatusMessage; signature_type = [string]$s.SignatureType; is_os_binary = [bool]$s.IsOSBinary; signer = sertifika $s.SignerCertificate; timestamper = sertifika $s.TimeStamperCertificate; chain = @($zincir); chain_valid = $zincirGecerli; chain_status = @($zincirDurum) } | ConvertTo-Json -Depth 5 -Compress
`;

export function reaplus_authenticode_verify(yol: string) {
  if (!yol || !existsSync(yol)) return engel(`dosya yok: ${yol}`);
  if (process.platform !== "win32") return engel("Authenticode doğrulaması yalnız Windows'ta (WinVerifyTrust/Get-AuthenticodeSignature)");
  const env: NodeJS.ProcessEnv = { ...process.env, REA_AUTH_PATH: resolve(yol) };
  delete env.PSModulePath; // pwsh 7 ortamı Windows PowerShell modül yüklemesini bozar
  try {
    const ham = execFileSync(process.env.REA_POWERSHELL ?? "powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(PS_BETIK, "utf16le").toString("base64")], {
      encoding: "utf8", env, timeout: 90_000, maxBuffer: 4 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
    });
    const r = JSON.parse(ham.slice(ham.indexOf("{"))) as Record<string, unknown>;
    return { ok: true as const, arac: "reaplus_authenticode_verify", dosya: yol, gecerli: r.status === "Valid", dosya_adi: basename(yol), ...r, not: "iptal (revocation) zinciri NoCheck ile kuruldu" };
  } catch (e) {
    return engel(`Get-AuthenticodeSignature çalışmadı: ${String((e as Error).message).slice(0, 300)}`);
  }
}

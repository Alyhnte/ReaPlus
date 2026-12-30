// unpack: UPX + ILSpy gerçek exec (stub yok, hedef çalıştırılmaz).
import { execFileSync } from "node:child_process";
import { closeSync, existsSync, fstatSync, mkdirSync, openSync, readSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { resolveDerivedWorkspacePath, WorkspaceRootError } from "../../server/workspaceRoot.js";
// Facade uyumu: reaplus_ prefix zorunlu, 4 araç.
import { dugumKos } from "./AracKos.js";
export const UNPACK_TOOLS = ["reaplus_upx_info", "reaplus_upx_unpack", "reaplus_ilspy_decompile", "reaplus_unpack_try"] as const;
const ZAMAN = 120_000; // ilspy CoreLib ~20sn sürer, pay bırak.
const TAMPON = 16 * 1024 * 1024;
type Engel = { ok: false; code: "capability_unsupported"; neden: string };
function engel(neden: string): Engel { return { ok: false, code: "capability_unsupported", neden }; }
const UPX_YOK = "upx yok (PATH'e upx kurun veya REA_UPX_BIN tanımlayın)";
// UPX adayı: env (REA_UPX_BIN) öncelikli, sonra PATH. Makineye özel sabit yol yok.
function upxBin(): string | null {
  const aday = process.env.REA_UPX_BIN ? [process.env.REA_UPX_BIN, "upx"] : ["upx"];
  for (const b of aday) { try { execFileSync(b, ["--version"], { stdio: "ignore" }); return b; } catch { /* sıradaki */ } }
  return null;
}
// UPX kurulu mu? (`upx --version` çalışırsa tamam).
export function upxTamam(): boolean { return upxBin() !== null; }
// UPX liste: sıkışık mı? (`upx -l`, NotPacked => sıkışık değil bilgisi).
export function reaplus_upx_info(yol: string) {
  if (!yol) return engel("yol boş");
  const bin = upxBin(); if (!bin) return engel(UPX_YOK);
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  try { const ham = String(execFileSync(bin, ["-l", yol], { encoding: "utf8", timeout: ZAMAN, maxBuffer: TAMPON })); return { ok: true as const, arac: "reaplus_upx_info", dosya: yol, sikisik: true, cikti: ham.slice(0, 2000) }; }
  catch (e) { const m = String((e as Error)?.message ?? e) + String((e as { stderr?: unknown }).stderr ?? ""); if (m.toLowerCase().includes("not packed")) return { ok: true as const, arac: "reaplus_upx_info", dosya: yol, sikisik: false, not: "UPX ile sıkışık değil" }; return engel(`upx -l hatası: ${m.slice(0, 500)}`); }
}
// UPX aç: sıkışık değilse sessiz kapı (`upx -d -o`, fussuz unsupported).
export function reaplus_upx_unpack(yol: string, cikti: string) {
  if (!yol || !cikti) return engel("yol/cikti boş");
  const bin = upxBin(); if (!bin) return engel(UPX_YOK);
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  try { const ham = String(execFileSync(bin, ["-d", "-o", cikti, yol], { encoding: "utf8", timeout: ZAMAN, maxBuffer: TAMPON })); return { ok: true as const, arac: "reaplus_upx_unpack", dosya: yol, cikti, log: ham.slice(0, 1000) }; }
  catch (e) { return engel(`açılamadı (sıkışık değil olabilir): ${String((e as Error)?.message ?? e).slice(0, 500)}`); }
}
// Çıktıdaki .cs sayacı (recursive, ilspy -p projesi için).
function csSay(dizin: string): number { let n = 0; for (const g of readdirSync(dizin, { withFileTypes: true })) { const y = join(dizin, g.name); if (g.isDirectory()) n += csSay(y); else if (g.name.endsWith(".cs")) n++; } return n; }
// ILSpy decompile: managed dll -> C# projesi (`ilspycmd -o -p`, yürütme yok).
export function reaplus_ilspy_decompile(dllYolu: string, ciktiDir: string) {
  if (!dllYolu || !ciktiDir) return engel("dllYolu/ciktiDir boş");
  if (!existsSync(dllYolu)) return engel(`dosya yok: ${dllYolu}`);
  const ilspy = process.env.REA_ILSPYCMD_BIN || "ilspycmd";
  try { dugumKos(ilspy, ["--version"], 15000); }
  catch { return engel("ilspycmd yok (dotnet tool: dotnet tool install -g ilspycmd; ya da REA_ILSPYCMD_BIN)"); }
  // Dolu bir klasöre yazmak eski .cs dosyalarını sayıya karıştırır: uyarılır.
  const oncedenDolu = existsSync(ciktiDir) && readdirSync(ciktiDir).length > 0;
  try { mkdirSync(ciktiDir, { recursive: true }); dugumKos(ilspy, ["-o", ciktiDir, "-p", dllYolu], ZAMAN); const n = csSay(ciktiDir); return { ok: true as const, arac: "reaplus_ilspy_decompile", dosya: dllYolu, ciktiDir, cs_sayisi: n, not: "C# salt-okunur, yürütme yok", ...(oncedenDolu ? { uyari: "çıktı klasörü boş değildi: cs_sayisi ve dosyalar eski içerikle karışmış olabilir" } : {}) }; }
  catch (e) { return engel(`ilspy hatası: ${String((e as Error)?.message ?? e).slice(0, 500)}`); }
}
// .NET kararı CLR (COM descriptor) veri dizinine bakar; MZ + uzantı yetmez
// (native DLL/EXE'ler de öyle görünür). Yalnız başlık ve ilgili 16 bayt okunur.
export function dotnetDllMi(yol: string): boolean {
  let fd = -1;
  try {
    fd = openSync(yol, "r");
    const boyut = fstatSync(fd).size;
    const oku = (ofs: number, n: number): Buffer => { const b = Buffer.alloc(n); return b.subarray(0, readSync(fd, b, 0, n, ofs)); };
    const bas = oku(0, 4096);
    if (bas.length < 64 || bas.readUInt16LE(0) !== 0x5a4d) return false;
    const e = bas.readUInt32LE(0x3c);
    if (e + 24 > boyut || e > 1 << 20) return false;
    const pe = oku(e, 24 + 240 + 96 * 40);
    if (pe.length < 24 || pe.readUInt32LE(0) !== 0x4550) return false;
    const nsec = pe.readUInt16LE(6), optBoy = pe.readUInt16LE(20), is64 = pe.readUInt16LE(24) === 0x20b;
    const dizin = 24 + (is64 ? 112 : 96);
    if (pe.length < dizin + 15 * 8 || optBoy < (is64 ? 112 : 96) + 15 * 8 || pe.readUInt32LE(dizin - 4) <= 14) return false;
    const rva = pe.readUInt32LE(dizin + 14 * 8);
    if (!rva) return false;
    for (let i = 0; i < nsec && 24 + optBoy + (i + 1) * 40 <= pe.length; i++) {
      const o = 24 + optBoy + i * 40;
      const va = pe.readUInt32LE(o + 12), raw = pe.readUInt32LE(o + 16);
      if (rva >= va && rva < va + raw) {
        const cor = oku(pe.readUInt32LE(o + 20) + rva - va, 16);
        return cor.length === 16 && cor.readUInt32LE(0) === 72;
      }
    }
    // RVA bölümlere düşmüyorsa (kesik dosya) bildirilen boy COR başlığı boyu olmalı.
    return pe.readUInt32LE(dizin + 14 * 8 + 4) === 72;
  } catch { return false; }
  finally { if (fd >= 0) { try { closeSync(fd); } catch { /* kapanmış */ } } }
}
// Sıralı deneme: upx-info->upx-dene, dotnet ise ilspy öner, yoksa dump-hunt öner.
export function reaplus_unpack_try(yol: string) {
  if (!yol) return { yontem: "none" as const, sonuc: engel("yol boş") };
  if (!existsSync(yol)) return { yontem: "none" as const, sonuc: engel(`dosya yok: ${yol}`) };
  const bilgi = reaplus_upx_info(yol);
  if (bilgi.ok && bilgi.sikisik) {
    // Turev yazma ("${yol}.unpacked") kok tanimliysa yazmadan once ayni merkezi kuralla dogrulanir.
    let cikti: string;
    try { cikti = resolveDerivedWorkspacePath(yol, ".unpacked"); }
    catch (e) { if (e instanceof WorkspaceRootError) return { yontem: "upx" as const, sonuc: engel(e.message) }; throw e; }
    return { yontem: "upx" as const, sonuc: reaplus_upx_unpack(yol, cikti) };
  }
  if (dotnetDllMi(yol)) return { yontem: "ilspy" as const, sonuc: { ok: false as const, code: "capability_unsupported" as const, oneri: `dotnet DLL, ilspycmd -o <dir> -p ${yol} ile decompile önerilir` } };
  return { yontem: "dump-hunt" as const, sonuc: { ok: false as const, code: "capability_unsupported" as const, oneri: "UPX sıkışık değil + dotnet değil, dump-hunt (bellek dökümü) önerilir" } };
}

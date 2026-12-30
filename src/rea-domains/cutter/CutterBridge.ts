// Cutter köprüsü: Cutter = Rizin GUI, otomasyon rizin CLI üstünden yapılır.
// Hedef çalıştırılmaz; salt-okunur analiz komutları gömülü çalışır.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// Katalog/facade uyumu: reaplus_ prefix zorunlu, 6 araç.
export const CUTTER_TOOLS = ["reaplus_cutter_funcs", "reaplus_cutter_disasm", "reaplus_cutter_xrefs", "reaplus_cutter_strings", "reaplus_cutter_decompile", "reaplus_cutter_caps"] as const;
// Üst sınırlar: aaa takılmasın (30sn), çıktı sığsın (16MB).
const ZAMAN_ASIMI = 30_000;
const MAKS_TAMPON = 16 * 1024 * 1024;
// rizin veya riz-bin PATH'te mi? (-v çalışırsa tamam)
export function cutterTamam(): boolean { return rizinBin() !== null; }
// Binary seçimi: rizin öncelikli, yedek riz-bin.
function rizinBin(): string | null {
  for (const bin of ["rizin", "riz-bin"]) {
    try { execFileSync(bin, ["-v"], { stdio: "ignore", timeout: ZAMAN_ASIMI }); return bin; }
    catch { /* sonraki adaya geç */ }
  }
  return null;
}
type Engel = { ok: false; code: "capability_unsupported"; neden: string };
// Ortak giriş: kapı (binary) + hedef kontrolü; geçerse binary döner.
function giris(hedef: string): { bin: string } | Engel {
  const bin = rizinBin();
  if (!bin) return { ok: false, code: "capability_unsupported", neden: "rizin/riz-bin PATH'te yok (https://rizin.re)" };
  if (!existsSync(hedef)) return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${hedef}` };
  return { bin };
}
// Tek komut: rizin -q -c "<komut>;exit" hedef, çıktı metin döner.
function calistir(bin: string, hedef: string, komut: string): string {
  return execFileSync(bin, ["-e", "scr.color=0", "-q", "-c", `${komut};exit`, hedef], { encoding: "utf8", timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "pipe"] });
}
// aaa günlüğündeki "[x] ..." satırlarını atlayıp geçerli JSON değerini parse eder.
export function parseRizinJson<T>(ham: string): T {
  const trimmed = ham.trim();
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try { return JSON.parse(trimmed) as T; } catch { /* günlük önekli çıktıya düş */ }
  }
  const satirlar = ham.split(/\r?\n/);
  for (let i = 0; i < satirlar.length; i++) {
    const s = (satirlar[i] ?? "").trimStart();
    if (!s.startsWith("[") && !s.startsWith("{")) continue;
    // "[x] Analyze..." / "[*] ..." günlük satırlarını atla.
    if (/^\[[x*!+\-\s]\]/i.test(s)) continue;
    const aday = satirlar.slice(i).join("\n").trim();
    try { return JSON.parse(aday) as T; } catch { /* sonraki aday satıra geç */ }
  }
  const d = ham.indexOf("["); const o = ham.indexOf("{");
  const bas = d === -1 ? o : o === -1 ? d : Math.min(d, o);
  if (bas < 0) throw new Error("JSON çıktısı bulunamadı");
  return JSON.parse(ham.slice(bas)) as T;
}
function jsonAl<T>(ham: string): T {
  return parseRizinJson<T>(ham);
}
// Adres rizin komut dizisine gömülür: yalnız hex/sayı/sembol biçimi geçer (ayırıcı = enjeksiyon).
const ADRES_RE = /^(0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z0-9_.:]*)$/;
function adresKontrol(addr: string): Engel | null {
  return ADRES_RE.test(addr) ? null : { ok: false, code: "capability_unsupported", neden: `geçersiz adres: ${addr}` };
}
// Hata zarfı: rizin/parse hatası capability_unsupported olur.
function hata(neden: string, e: unknown): Engel {
  return { ok: false, code: "capability_unsupported", neden: `${neden}: ${e instanceof Error ? e.message : String(e)}` };
}
// Fonksiyon listesi: aaa + aflj (ad/offset/boyut).
export function reaplus_cutter_funcs(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  try {
    const dizi = jsonAl<{ name?: string; offset?: number; size?: number }[]>(calistir(g.bin, hedef, "aaa;aflj"));
    return { ok: true as const, arac: "reaplus_cutter_funcs", hedef, fonksiyonlar: dizi.map((f) => ({ ad: f.name, offset: f.offset, boyut: f.size })) };
  } catch (e) { return hata("aflj hatası", e); }
}
// Disas: pdfj @ addr, ilk len op (varsayılan 50). Düz ad ("main") rizin'de
// "sym.main" bayrağıdır; çözülemezse yedek ad denenir.
export function reaplus_cutter_disasm(hedef: string, addr: string, len = 50) {
  const ak = adresKontrol(addr); if (ak) return ak;
  const g = giris(hedef); if ("neden" in g) return g;
  const adaylar = /^(0x|[0-9])/.test(addr) || addr.includes(".") ? [addr] : [addr, `sym.${addr}`, `dbg.${addr}`];
  let son: unknown = new Error("adres bir fonksiyona çözülemedi");
  for (const aday of adaylar) {
    try {
      const obje = jsonAl<{ ops?: unknown[] }>(calistir(g.bin, hedef, `aaa;pdfj @ ${aday}`));
      if (Array.isArray(obje.ops) && obje.ops.length > 0) return { ok: true as const, arac: "reaplus_cutter_disasm", hedef, addr, ops: obje.ops.slice(0, len) };
    } catch (e) { son = e; }
  }
  return hata(`pdfj hatası: "${addr}" fonksiyon olarak bulunamadı (reaplus_cutter_funcs ile adları listeleyin)`, son);
}
// Xref listesi: axtj @ addr.
export function reaplus_cutter_xrefs(hedef: string, addr: string) {
  const ak = adresKontrol(addr); if (ak) return ak;
  const g = giris(hedef); if ("neden" in g) return g;
  try {
    const dizi = jsonAl<unknown[]>(calistir(g.bin, hedef, `aaa;axtj @ ${addr}`));
    return { ok: true as const, arac: "reaplus_cutter_xrefs", hedef, addr, xrefs: Array.isArray(dizi) ? dizi : [] };
  } catch (e) { return hata("axtj hatası", e); }
}
// String listesi: izj (rizin düz dizi, eski sürümler {strings:[]}), sayfalı.
export function reaplus_cutter_strings(hedef: string, len = 200, offset = 0) {
  const g = giris(hedef); if ("neden" in g) return g;
  try {
    const obje = jsonAl<unknown[] | { strings?: unknown[] }>(calistir(g.bin, hedef, "izj"));
    const tumu = Array.isArray(obje) ? obje : Array.isArray(obje.strings) ? obje.strings : [];
    const strings = tumu.slice(offset, offset + len);
    return { ok: true as const, arac: "reaplus_cutter_strings", hedef, strings, toplam: tumu.length, offset, truncated: offset + strings.length < tumu.length };
  } catch (e) { return hata("izj hatası", e); }
}
// radare2 kendi içinde pdc (sözde C) taşır; rizin'de eklenti yoksa buna düşülür.
function r2Pdc(hedef: string, addr: string): string | null {
  const adaylar = /^(0x|[0-9])/.test(addr) || addr.includes(".") ? [addr] : [`sym.${addr}`, addr];
  for (const bin of [process.env.REA_R2_BIN, "radare2"]) {
    if (!bin) continue;
    for (const aday of adaylar) {
      try {
        const ham = execFileSync(bin, ["-e", "scr.color=0", "-e", "bin.relocs.apply=true", "-q", "-c", `aaa;s ${aday};pdc;q`, hedef], { encoding: "utf8", timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "ignore"] });
        // Fonksiyon yoksa pdc yalnız boş iskelet döndürür; en az bir gövde satırı şart.
        if (ham.includes("{") && ham.trim().split("\n").length > 3) return ham.trim();
      } catch { break; }
    }
  }
  return null;
}
function gecerliKod(ham: string): boolean {
  return ham.length > 0 && !/does not exist|Invalid command|Unknown command|ERROR: Usage/i.test(ham);
}
// Decompile: rz-ghidra (pdg) > rizin pdc > radare2 pdc > disassembly (pdf).
export function reaplus_cutter_decompile(hedef: string, addr: string) {
  const ak = adresKontrol(addr); if (ak) return ak;
  const g = giris(hedef); if ("neden" in g) return g;
  const taban = { ok: true as const, arac: "reaplus_cutter_decompile", hedef, addr };
  const hedefAd = /^(0x|[0-9])/.test(addr) || addr.includes(".") ? addr : `sym.${addr}`;
  for (const komut of ["pdg", "pdc"] as const) {
    try {
      const ham = calistir(g.bin, hedef, `aaa;${komut} @ ${hedefAd}`).trim();
      if (gecerliKod(ham)) return { ...taban, kaynak: komut, kod: ham };
    } catch { /* sıradaki */ }
  }
  const r2 = r2Pdc(hedef, addr);
  if (r2) return { ...taban, kaynak: "r2-pdc" as const, kod: r2, not: "rizin decompiler eklentisi yok; radare2 pdc sözde kodu" };
  try {
    const yedek = calistir(g.bin, hedef, `aaa;pdf @ ${hedefAd}`).trim();
    if (!yedek) return { ok: false as const, code: "capability_unsupported" as const, neden: "decompiler ve pdf boş çıktı (adres bir fonksiyona çözülememiş olabilir)" };
    return { ...taban, kaynak: "pdf" as const, not: "decompiler yok (rz-ghidra/pdc/radare2 bulunamadı): çıktı disassembly metnidir, sözde kod değil", kod: yedek };
  } catch (e) { return hata("decompile hatası", e); }
}
// Yoklama hedefi: tek `ret` içeren en küçük ELF64 (gerçek dosyada gerçek çıktı aranır).
function yoklamaElf(): Buffer {
  const b = Buffer.alloc(0x80);
  b.write("\x7fELF\x02\x01\x01", 0, "latin1");
  b.writeUInt16LE(2, 16); b.writeUInt16LE(62, 18); b.writeUInt32LE(1, 20);
  b.writeBigUInt64LE(0x400078n, 24); b.writeBigUInt64LE(0x40n, 32);
  b.writeUInt16LE(64, 52); b.writeUInt16LE(56, 54); b.writeUInt16LE(1, 56);
  b.writeUInt32LE(1, 0x40); b.writeUInt32LE(5, 0x44);
  b.writeBigUInt64LE(0x400000n, 0x50); b.writeBigUInt64LE(0x80n, 0x60); b.writeBigUInt64LE(0x80n, 0x68);
  b.set([0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3], 0x78);
  return b;
}
// Yetenek: rizin sürümü + hangi sözde-kod motorunun gerçekten çıktı verdiği.
export function reaplus_cutter_caps() {
  const bin = rizinBin();
  if (!bin) return { ok: false as const, code: "capability_unsupported", neden: "rizin/riz-bin PATH'te yok (https://rizin.re)" };
  let surum = "";
  try {
    surum = execFileSync(bin, ["-v"], { encoding: "utf8", timeout: ZAMAN_ASIMI }).split("\n")[0]?.trim() ?? "";
  } catch (e) {
    return hata("rizin sürüm sorgusu başarısız", e);
  }
  const dizin = mkdtempSync(join(tmpdir(), "rea-cutter-caps-"));
  try {
    const hedef = join(dizin, "probe.elf");
    writeFileSync(hedef, yoklamaElf());
    const dene = (komut: string): boolean => {
      try { return gecerliKod(calistir(bin, hedef, `aaa;${komut} @ entry0`).trim()); } catch { return false; }
    };
    const pdg = dene("pdg"), pdc = dene("pdc"), r2_pdc = r2Pdc(hedef, "entry0") !== null;
    return { ok: true as const, arac: "reaplus_cutter_caps", surum, pdc: pdg || pdc || r2_pdc, motorlar: { pdg, pdc, r2_pdc } };
  } finally {
    try { rmSync(dizin, { recursive: true, force: true }); } catch { /* temizlik */ }
  }
}

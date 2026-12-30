// r2plus: radare2 6.2.2 gerçek exec (stub yok).
// Fixture: conduit mini_branch.elf (entry0=0x400200, 4 blok).
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, existsSync, openSync, readSync } from "node:fs";
import { getDebugEngine } from "../../conduit-core/engines/registry.js";
// Katalog uyumu: reaplus_ prefix zorunlu, 3 araç.
export const R2PLUS_TOOLS = ["reaplus_r2_callgraph", "reaplus_r2_esil", "reaplus_r2_debug"] as const;
// Üst sınırlar: aaa bitmesi için 60sn, çıktı için 16MB.
const ZAMAN_ASIMI = 60_000;
const MAKS_TAMPON = 16 * 1024 * 1024;
// Adres r2 komut dizisine gömülür: yalnız hex/sayı/sembol biçimi geçer (ayırıcı = enjeksiyon).
const ADRES_RE = /^(0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z0-9_.:]*)$/;
// cdb also takes module!name.
const DEBUG_ADRES_RE = /^(0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z0-9_.:!]*)$/;
// Binary seçimi: radare2 öncelikli (r2.bat execFileSync'te ENOENT verir).
function r2Bin(): string | null {
  const aday = process.env.REA_R2_BIN ? [process.env.REA_R2_BIN, "radare2", "r2"] : ["radare2", "r2"];
  for (const bin of aday) {
    try { execFileSync(bin, ["-v"], { stdio: "ignore", timeout: ZAMAN_ASIMI }); return bin; }
    catch { /* sonraki adaya geç */ }
  }
  return null;
}
// Kapı durumu (testler için): r2 bulunabiliyor mu?
export function r2Tamam(): boolean { return r2Bin() !== null; }
type Engel = { ok: false; code: "capability_unsupported"; neden: string };
// Ortak giriş: boş arg + binary + hedef kontrolü.
function giris(hedef: string): { bin: string } | Engel {
  if (!hedef) return { ok: false, code: "capability_unsupported", neden: "hedef boş" };
  const bin = r2Bin();
  if (!bin) return { ok: false, code: "capability_unsupported", neden: "radare2 PATH'te yok" };
  if (!existsSync(hedef)) return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${hedef}` };
  return { bin };
}
// İlk geçerli JSON değerini parse et ("[x] ..." günlük öneklerini atlar).
function jsonAl<T>(ham: string): T {
  const trimmed = ham.trim();
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try { return JSON.parse(trimmed) as T; } catch { /* günlük önekli çıktıya düş */ }
  }
  const satirlar = ham.split(/\r?\n/);
  for (let i = 0; i < satirlar.length; i++) {
    const s = (satirlar[i] ?? "").trimStart();
    if (!s.startsWith("[") && !s.startsWith("{")) continue;
    if (/^\[[x*!+\-\s]\]/i.test(s)) continue;
    const aday = satirlar.slice(i).join("\n").trim();
    try { return JSON.parse(aday) as T; } catch { /* sonraki satır */ }
  }
  const d = ham.indexOf("["); const o = ham.indexOf("{");
  const bas = d === -1 ? o : o === -1 ? d : Math.min(d, o);
  if (bas < 0) throw new Error("JSON çıktısı bulunamadı");
  return JSON.parse(ham.slice(bas)) as T;
}
// Yardımcı: r2 -q -c 'aaa; <komutlar>; exit' stdout'unu JSON parse eder.
export function r2Json<T>(hedef: string, komutlar: string): T {
  const g = giris(hedef);
  if ("neden" in g) throw new Error(g.neden);
  if (!komutlar) throw new Error("komut boş");
  const ham = execFileSync(g.bin, ["-e", "scr.color=0", "-e", "bin.relocs.apply=true", "-q", "-c", `aaa; ${komutlar}; q`, hedef], { encoding: "utf8", timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "pipe"] });
  return jsonAl<T>(String(ham));
}
// Hata zarfı: r2/parse hatası unsupported olur (debug hariç).
function hata(neden: string, e: unknown): Engel {
  return { ok: false, code: "capability_unsupported", neden: `${neden}: ${e instanceof Error ? e.message : String(e)}` };
}
// Çağrı grafı: aflj (tüm fonksiyonlar) + agCj (global çağrı kenarları).
export function reaplus_r2_callgraph(hedef: string) {
  const g = giris(hedef); if ("neden" in g) return g;
  try {
    const fns = r2Json<{ name?: string; addr?: number; offset?: number }[]>(hedef, "aflj");
    const kenarlar = r2Json<{ name?: string; imports?: string[] }[]>(hedef, "agCj");
    // agCj adları "dbg."/"sym." öneki bakımından aflj ile farklı olabilir.
    const sade = (ad: string) => ad.replace(/^(dbg|sym)\./, "");
    const cagri = new Map(kenarlar.map((k) => [sade(k.name ?? ""), k.imports ?? []]));
    const fonksiyonlar = fns.map((f) => ({ ad: f.name ?? "", addr: f.addr ?? f.offset, cagrilar: [...new Set(cagri.get(sade(f.name ?? "")) ?? [])] }));
    return { ok: true as const, arac: "reaplus_r2_callgraph", hedef, fonksiyonlar, kenar_sayisi: fonksiyonlar.reduce((n, f) => n + f.cagrilar.length, 0) };
  } catch (e) { return hata("callgraph hatası", e); }
}
// ESIL: aei;aeim (yığın);aeip + s addr + aes adım + aerj regs JSON.
export function reaplus_r2_esil(hedef: string, addr: string, adim = 20) {
  const g = giris(hedef); if ("neden" in g) return g;
  if (!addr || !ADRES_RE.test(addr)) return { ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz adres: ${addr}` };
  if (!Number.isInteger(adim) || adim < 1 || adim > 10_000) {
    return { ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz adım sayısı (1..10000): ${String(adim)}` };
  }
  try {
    const regs = r2Json<Record<string, number>>(hedef, `s ${addr}; aei; aeim; aeip; aes ${adim}; aerj`);
    return { ok: true as const, arac: "reaplus_r2_esil", hedef, addr, adim, regs };
  } catch (e) { return hata("esil hatası", e); }
}
// Toplu debug: kesme kur, calistir, isabette regs+yigin+kod. Windows PE icin cdb
// kullanilir; ok:true yalniz kesmeye gercekten ulasildiysa doner.
const DEBUG_ARAC = "reaplus_r2_debug";
const KESME_BEKLEME_MS = 15_000;

type DebugSonuc =
  | {
      ok: true; arac: string; hedef: string; bpAddr: string; cikti: string; not: string;
      motor: "cdb" | "r2"; reached: true; runtime_address: string; registers: Record<string, string>;
    }
  | { ok: false; code: "capability_unsupported" | "breakpoint_not_reached" | "invalid_argument" | "engine_error"; neden: string; cikti?: string };

/** Static VA and size of a PE image, from the file header. */
function peImage(hedef: string): { base: bigint; size: bigint } | null {
  const buf = Buffer.alloc(4096);
  const fd = openSync(hedef, "r");
  let n = 0;
  try { n = readSync(fd, buf, 0, buf.length, 0); } finally { closeSync(fd); }
  if (n < 0x40 || buf.readUInt16LE(0) !== 0x5a4d) return null;
  const pe = buf.readUInt32LE(0x3c);
  if (pe + 88 > n || buf.readUInt32LE(pe) !== 0x4550) return null;
  const opt = pe + 24;
  const base = buf.readUInt16LE(opt) === 0x20b ? buf.readBigUInt64LE(opt + 24) : BigInt(buf.readUInt32LE(opt + 28));
  return { base, size: BigInt(buf.readUInt32LE(opt + 56)) };
}

async function cdbIle(hedef: string, bpAddr: string): Promise<DebugSonuc> {
  const image = peImage(hedef);
  if (image === null) {
    return { ok: false, code: "capability_unsupported", neden: "not a Windows PE image; it cannot run here" };
  }
  const engine = getDebugEngine("cdb");
  if (engine.id !== "cdb") return { ok: false, code: "engine_error", neden: "cdb engine missing" };
  const session = `r2debug-${randomUUID()}`;
  try {
    await engine.open(session, hedef, { breakOnEntry: true });
    let adres = bpAddr;
    if (/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(bpAddr)) {
      const va = BigInt(bpAddr);
      const modul = await engine.moduleRange(session);
      // A static address of this file is moved to where ASLR loaded it.
      const calisma = va >= image.base && va < image.base + image.size ? BigInt(modul.start) + (va - image.base) : va;
      adres = `0x${calisma.toString(16)}`;
    }
    const bp = await engine.setBreakpoint(session, { address: adres, type: "software" });
    let stop = await engine.continue_(session, KESME_BEKLEME_MS);
    // The first stop of a launched target is its own entry point; go on from there.
    const giris = (await engine.entryPoint(session)).toLowerCase();
    if (stop.address.toLowerCase() === giris && giris !== bp.address.toLowerCase()) {
      stop = await engine.continue_(session, KESME_BEKLEME_MS);
    }
    if (stop.reason !== "breakpoint" || BigInt(stop.address) !== BigInt(bp.address)) {
      return {
        ok: false, code: "breakpoint_not_reached",
        neden: `the breakpoint at ${bp.address} was not reached (stop reason: ${stop.reason}, address ${stop.address})`,
      };
    }
    const regs = (await engine.registers(session)).general;
    const yigin = await engine.debuggerCommand(session, "k 16");
    const kod = await engine.debuggerCommand(session, `u ${bp.address} L8`);
    return {
      ok: true, arac: DEBUG_ARAC, hedef, bpAddr, motor: "cdb", reached: true, runtime_address: bp.address,
      registers: regs,
      cikti: `${kod.trim()}\n\n${yigin.trim()}`,
      not: "run under cdb; the target is stopped at the breakpoint and then terminated",
    };
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    return {
      ok: false,
      code: code === "engine_unavailable" || code === "capability_unsupported" ? "capability_unsupported"
        : code === "invalid_argument" ? "invalid_argument" : "engine_error",
      neden: e instanceof Error ? e.message : String(e),
    };
  } finally {
    await engine.close(session).catch(() => {});
  }
}

export async function reaplus_r2_debug(hedef: string, bpAddr: string): Promise<DebugSonuc> {
  if (!hedef) return { ok: false, code: "capability_unsupported", neden: "hedef boş" };
  if (!bpAddr || !DEBUG_ADRES_RE.test(bpAddr)) return { ok: false, code: "capability_unsupported", neden: `geçersiz adres: ${bpAddr}` };
  if (!existsSync(hedef)) return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${hedef}` };
  if (process.platform === "win32") return cdbIle(hedef, bpAddr);
  const g = giris(hedef); if ("neden" in g) return g;
  let cikti: string;
  try {
    cikti = String(execFileSync(g.bin, ["-d", "-q", "-e", "scr.color=0", "-c", `db ${bpAddr};dc;dr rip;dr;dk;exit`, hedef], { encoding: "utf8", timeout: ZAMAN_ASIMI, maxBuffer: MAKS_TAMPON, stdio: ["ignore", "pipe", "pipe"] }));
  } catch (e) {
    const err = e as { stdout?: unknown; stderr?: unknown; message?: string };
    return { ok: false, code: "engine_error", neden: err.message ?? "r2 -d failed", cikti: String(err.stdout ?? "") + String(err.stderr ?? "") };
  }
  const rip = /^0x[0-9a-fA-F]+$/m.exec(cikti)?.[0];
  if (rip === undefined || !/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(bpAddr) || BigInt(rip) !== BigInt(bpAddr)) {
    return { ok: false, code: "breakpoint_not_reached", neden: `r2 did not stop at ${bpAddr}`, cikti };
  }
  return { ok: true, arac: DEBUG_ARAC, hedef, bpAddr, motor: "r2", reached: true, runtime_address: rip, registers: { rip }, cikti, not: "run under r2 -d" };
}

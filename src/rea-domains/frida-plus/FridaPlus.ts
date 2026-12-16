// frida-plus: canlı Windows hedefte gerçek frida ajanları (stub yok).
// conduit-core DONUK: burası rea-domains katmanı, çekirdeğe dokunmaz.
import frida from "frida";
import { execFileSync } from "node:child_process";
// Katalog uyumu: rea_ önekli 5 araç.
export const FRIDAPLUS_TOOLS = ["rea_frida_step", "rea_frida_pause", "rea_frida_resume", "rea_frida_cond", "rea_frida_stalker"] as const;
// Makul üst sınırlar: ajan RPC 10sn, python askı 8sn.
const AJAN_SURE = 10_000;
const PYTHON_SURE = 8_000;
const RETRY_GECIKME = 500;

type FridaDevice = import("frida").Device;
type FridaSession = import("frida").Session;
type FridaScript = import("frida").Script;
type FridaPlusSonuç =
  | { ok: true; arac: string; pid: number; [alan: string]: unknown }
  | { ok: false; code: string; neden: string; arac?: string; cleanup_error?: string };

// Test kancası: gerçek frida aygıtı/PID kullanmadan timeout ve retry senaryoları.
export const __fridaPlusTestHooks: {
  getDevice?: () => Promise<FridaDevice>;
  attachTimeoutMs?: number;
  rpcTimeoutMs?: number;
  retryDelayMs?: number;
} = {};

// Boş/geçersiz pid kapısı (test: boş pid unsupported).
function pidKotu(pid: unknown): boolean { return !Number.isInteger(pid as number) || (pid as number) <= 0; }
function hataMetni(e: unknown): string { return e instanceof Error ? e.message : String(e); }
function destekYok(neden: string, cleanup_error?: string): FridaPlusSonuç {
  return { ok: false, code: "capability_unsupported", neden, ...(cleanup_error === undefined ? {} : { cleanup_error }) };
}
// RP-FRIDAPLUS-02: zaman aşımı artık capability_unsupported'a düzleştirilmez.
function zamanAsimi(arac: string, cleanup_error?: string): FridaPlusSonuç {
  return {
    ok: false, code: "engine_timeout", arac, neden: `${arac} frida zaman aşımı`,
    ...(cleanup_error === undefined ? {} : { cleanup_error }),
  };
}
// Zaman aşımını tipiyle ayırt edilebilir kılar (RP-FRIDAPLUS-01 retry, RP-FRIDAPLUS-02 hata cebi).
class FridaZamanAsimi extends Error {
  constructor() { super("frida zaman aşımı"); this.name = "FridaZamanAsimi"; }
}
const MAX_NODE_TIMER_DELAY_MS = 2_147_483_647;
// Sözü süreyle yarıştır (takılan ajan asılı kalmasın); kazanan yol timer'ı temizler ve 32-bit sınırı korunur.
function yarista<T>(soz: Promise<T>, ms: number): Promise<T> {
  const guvenliMs = Number.isFinite(ms) ? Math.min(MAX_NODE_TIMER_DELAY_MS, Math.max(1, Math.trunc(ms))) : AJAN_SURE;
  let t: NodeJS.Timeout | undefined;
  const zaman = new Promise<never>((_, red) => { t = setTimeout(() => red(new FridaZamanAsimi()), guvenliMs); });
  return Promise.race([soz, zaman]).finally(() => clearTimeout(t)) as Promise<T>;
}
function aygıtAl(): Promise<FridaDevice> {
  const hooks = __fridaPlusTestHooks;
  return (hooks.getDevice ?? (() => frida.getLocalDevice()))();
}
function ekSüre(taban: number): number {
  return __fridaPlusTestHooks.rpcTimeoutMs ?? taban;
}
// NtSuspend/Resume: python ctypes ile GERÇEK askı (frida çekirdekte yok).
function ntIslem(pid: number, op: "NtSuspendProcess" | "NtResumeProcess"): void {
  const py = ["import ctypes,sys", `k=ctypes.windll.kernel32`, `n=ctypes.windll.ntdll`, `h=k.OpenProcess(0x0800,False,${pid})`,
    `sys.exit(2 if not h else 0 if (n.${op}(h) or 0)==0 and (k.CloseHandle(h) or True) else 3)`].join("; ");
  execFileSync("python", ["-c", py], { stdio: "ignore", timeout: PYTHON_SURE });
}
// Bağlan: yeni spawn'da geçici attach hatası olursa 1 kez yeniden dene.
// RP-FRIDAPLUS-01: timeout sonrası geç gelen ilk oturum detach edilir; iki canlı oturum kalmaz.
async function baglan(dev: FridaDevice, pid: number): Promise<FridaSession> {
  const attachMs = __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE;
  let ilk: Promise<FridaSession> | null = null;
  try {
    const söz = dev.attach(pid);
    ilk = söz;
    const oturum = await yarista(söz, attachMs);
    ilk = null;
    return oturum;
  } catch {
    if (ilk !== null) {
      void ilk.then(
        (gec) => { void gec.detach().catch(() => {}); },
        () => { /* ilk attach zaten reddedildi, sahiplik yok */ },
      );
      ilk = null;
    }
    const gecikme = __fridaPlusTestHooks.retryDelayMs ?? RETRY_GECIKME;
    if (gecikme > 0) await new Promise((r) => setTimeout(r, Math.min(MAX_NODE_TIMER_DELAY_MS, gecikme)));
    const ikinci = dev.attach(pid);
    try {
      return await yarista(ikinci, attachMs);
    } catch (e) {
      void ikinci.then((gec) => { void gec.detach().catch(() => {}); }, () => {});
      throw e;
    }
  }
}
// Ortak temizlik: betik ve oturum tam bir kez kapatılır; tüm ikincil hatalar korunur.
async function temizle(betik: FridaScript | null, oturum: FridaSession | null): Promise<string | undefined> {
  const hatalar: string[] = [];
  if (betik !== null) {
    try { await betik.unload(); } catch (e) { hatalar.push(`script.unload: ${hataMetni(e)}`); }
  }
  if (oturum !== null) {
    try { await oturum.detach(); } catch (e) { hatalar.push(`session.detach: ${hataMetni(e)}`); }
  }
  return hatalar.length > 0 ? hatalar.join("; ") : undefined;
}
function sonuçla(sonuç: FridaPlusSonuç | null, cleanup_error: string | undefined, varsayilan: string): FridaPlusSonuç {
  if (sonuç === null) return destekYok(varsayilan, cleanup_error);
  if (cleanup_error !== undefined) return { ...sonuç, cleanup_error };
  return sonuç;
}
// Süreci duraklat (Windows NtSuspendProcess, gerçek).
export async function rea_frida_pause(pid: number) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  try { ntIslem(pid, "NtSuspendProcess"); return { ok: true as const, arac: "rea_frida_pause", pid, durum: "duraklatildi" }; }
  catch (e) { return destekYok(`pause başarısız: ${hataMetni(e)}`); }
}
// Ayrı resume (NtResumeProcess, gerçek).
export async function rea_frida_resume(pid: number) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  try { ntIslem(pid, "NtResumeProcess"); return { ok: true as const, arac: "rea_frida_resume", pid, durum: "sürdürüldü" }; }
  catch (e) { return destekYok(`resume başarısız: ${hataMetni(e)}`); }
}
// Tek-adım emülasyonu: Instruction.parse ile next PC + geçici bp + continue + hitte disarm.
export async function rea_frida_step(pid: number, adres?: string | number): Promise<FridaPlusSonuç> {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    const hedef = adres === undefined ? "" : String(adres);
    const kay = [
      `rpc.exports={async adim(h){`, `const m=Process.findModuleByName("kernel32.dll");`,
      `const taban=h?ptr(h):m.getExportByName("GetTickCount");`, `let ins; try{ins=Instruction.parse(taban);}catch(e){return{slot:false,adim:String(e)};}`,
      `const ileri=String(ins.next); let vurdu=false;`, `let d=null; try{d=Interceptor.attach(ins.next,{onEnter(){vurdu=true; try{d.detach();}catch(e){}}});}catch(e){return{slot:false,adim:String(e)};}`,
      `try{const f=new NativeFunction(m.getExportByName("GetTickCount"),"uint32",[]); f();}catch(e){}`,
      `await new Promise(r=>setTimeout(r,600)); try{d.detach();}catch(e){}`, `return{slot:true,adres:String(taban),sonraki:ileri,vurdu};}};`,
    ].join("\n");
    betik = await oturum.createScript(kay);
    await betik.load();
    const r = await yarista(betik.exports.adim(hedef) as Promise<{ slot: boolean; sonraki?: string; vurdu?: boolean; adres?: string; adim?: string }>, ekSüre(AJAN_SURE));
    if (!r.slot) {
      sonuç = { ok: false, code: "no_breakpoint_slot", neden: `geçici bp kurulamadı: ${r.adim ?? ""}` };
    } else {
      sonuç = { ok: true, arac: "rea_frida_step", pid, adres: r.adres, sonraki: r.sonraki, vurdu: r.vurdu };
    }
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("rea_frida_step") : destekYok(`step başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "step sonuç üretilemedi");
}
// Koşullu bp: hw bp yerine Interceptor + hitte regs oku + agentta koşul + tutmazsa continue.
export async function rea_frida_cond(pid: number, adres: string | number, kosulJs: string, maxHit = 50): Promise<FridaPlusSonuç> {
  if (pidKotu(pid) || adres === undefined || adres === "") return destekYok("geçersiz pid/adres");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    const kay = [
      `rpc.exports={async kosul(aStr,kosul,sinir){`, `const a=ptr(aStr); let hit=0, tuttu=false;`,
      `const d=Interceptor.attach(a,{onEnter:function(){hit++; try{const r={}; const c=this.context; for(const k in c){try{r[k]=String(c[k]);}catch(e){}}`,
      `let v=false; try{v=!!new Function("regs","return ("+kosul+");")(r);}catch(e){v=false;} if(v){tuttu=true;}}catch(e){}}});`,
      `try{const f=new NativeFunction(a,"uint32",[]); for(let i=0;i<3&&!tuttu;i++){try{f();}catch(e){}}}catch(e){}`,
      `const t0=Date.now(); while(Date.now()-t0<5000&&hit<sinir&&!tuttu){await new Promise(r=>setTimeout(r,100));}`,
      `try{d.detach();}catch(e){} return{tuttu,hitSayisi:hit};}};`,
    ].join("\n");
    betik = await oturum.createScript(kay);
    await betik.load();
    const r = await yarista(betik.exports.kosul(String(adres), kosulJs, maxHit) as Promise<{ tuttu: boolean; hitSayisi: number }>, ekSüre(AJAN_SURE));
    sonuç = { ok: true, arac: "rea_frida_cond", pid, adres: String(adres), tuttu: r.tuttu, hitSayisi: r.hitSayisi };
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("rea_frida_cond") : destekYok(`cond başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "cond sonuç üretilemedi");
}
// Stalker: call olaylarını izle, recv ile fonksiyon çağrı listesi topla.
export async function rea_frida_stalker(pid: number, tid?: number, sure_ms = 2000): Promise<FridaPlusSonuç> {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    const kay = [
      `rpc.exports={async izle(tidMs,sure){`, `const cagrilar=[]; const hedefTid=tidMs?Number(tidMs):Process.getCurrentThreadId();`,
      `Stalker.follow(hedefTid,{events:{call:true},onReceive(ev){try{const ps=Stalker.parse(ev); for(const p of ps){if(p[0]==="call")cagrilar.push(String(p[2]));}}catch(e){}}});`,
      `try{const m=Process.findModuleByName("kernel32.dll"); const f=new NativeFunction(m.getExportByName("GetTickCount"),"uint32",[]);`,
      `for(let i=0;i<40;i++){try{f();}catch(e){}}}catch(e){}`,
      `await new Promise(r=>setTimeout(r,Number(sure))); Stalker.unfollow(hedefTid); Stalker.flush();`,
      `await new Promise(r=>setTimeout(r,200)); return{cagrilar:cagrilar.slice(0,200),sayi:cagrilar.length};}};`,
    ].join("\n");
    betik = await oturum.createScript(kay);
    await betik.load();
    const r = await yarista(
      betik.exports.izle(tid ?? 0, Math.min(Math.max(sure_ms, 300), 8000)) as Promise<{ cagrilar: string[]; sayi: number }>,
      __fridaPlusTestHooks.rpcTimeoutMs ?? AJAN_SURE + 4000,
    );
    sonuç = { ok: true, arac: "rea_frida_stalker", pid, cagrilar: r.cagrilar, sayi: r.sayi };
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("rea_frida_stalker") : destekYok(`stalker başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "stalker sonuç üretilemedi");
}

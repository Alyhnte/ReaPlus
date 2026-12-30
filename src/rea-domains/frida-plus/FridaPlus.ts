// frida-plus: canlı Windows hedefte gerçek frida ajanları (stub yok).
// conduit-core DONUK: burası rea-domains katmanı, çekirdeğe dokunmaz.
import frida from "frida";
import { execFileSync } from "node:child_process";
// Katalog uyumu: reaplus_ önekli 5 araç.
export const FRIDAPLUS_TOOLS = ["reaplus_frida_step", "reaplus_frida_pause", "reaplus_frida_resume", "reaplus_frida_cond", "reaplus_frida_stalker"] as const;
// Makul üst sınırlar: ajan RPC 10sn, python askı 8sn.
const AJAN_SURE = 10_000;
const PYTHON_SURE = 8_000;
// Temizlik de sureyle sinirli: takilan unload/detach cagriyi asili birakmaz.
const TEMIZLIK_SURE = 5_000;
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
  try {
    execFileSync("python", ["-c", py], { stdio: "ignore", timeout: PYTHON_SURE });
  } catch (e) {
    const durum = (e as { status?: unknown; code?: unknown });
    if (durum.code === "ENOENT") throw new Error("python is not on PATH (needed for NtSuspendProcess)");
    if (durum.status === 2) throw new Error(`cannot open pid ${pid}: not running or access denied`);
    throw new Error(`${op} failed for pid ${pid}`);
  }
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
    try { await yarista(betik.unload(), TEMIZLIK_SURE); } catch (e) { hatalar.push(`script.unload: ${hataMetni(e)}`); }
  }
  if (oturum !== null) {
    try { await yarista(oturum.detach(), TEMIZLIK_SURE); } catch (e) { hatalar.push(`session.detach: ${hataMetni(e)}`); }
  }
  return hatalar.length > 0 ? hatalar.join("; ") : undefined;
}
function sonuçla(sonuç: FridaPlusSonuç | null, cleanup_error: string | undefined, varsayilan: string): FridaPlusSonuç {
  if (sonuç === null) return destekYok(varsayilan, cleanup_error);
  if (cleanup_error !== undefined) return { ...sonuç, cleanup_error };
  return sonuç;
}
// Süreci duraklat (Windows NtSuspendProcess, gerçek).
export async function reaplus_frida_pause(pid: number) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  try { ntIslem(pid, "NtSuspendProcess"); return { ok: true as const, arac: "reaplus_frida_pause", pid, durum: "duraklatildi" }; }
  catch (e) { return destekYok(`pause başarısız: ${hataMetni(e)}`); }
}
// Ayrı resume (NtResumeProcess, gerçek).
export async function reaplus_frida_resume(pid: number) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  try { ntIslem(pid, "NtResumeProcess"); return { ok: true as const, arac: "reaplus_frida_resume", pid, durum: "sürdürüldü" }; }
  catch (e) { return destekYok(`resume başarısız: ${hataMetni(e)}`); }
}
// Ajan tarafi: ortak yardimcilar.
const AJAN_ORTAK = [
  `function yazmaclar(c){const r={}; for(const k of ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","pc","sp"]){try{const v=c[k]; if(v!==undefined)r[k]=String(v);}catch(e){}} return r;}`,
  `function sembol(a){try{const m=Process.findModuleByAddress(a); if(m===null)return null; let en=null; for(const x of m.enumerateExports()){if(x.type==="function"&&x.address.compare(a)<=0&&(en===null||x.address.compare(en.address)>0))en=x;}`,
  `if(en!==null){const f=a.sub(en.address).toUInt32(); if(f<=0x4000)return m.name+"!"+en.name+(f?"+0x"+f.toString(16):"");} return m.name+"+0x"+a.sub(m.base).toString(16);}catch(e){return null;}}`,
].join("\n");

// Gercek tek adim: donanim kesmesi adrese vurunca TF kurulur; ardindan gelen
// istisna CPU'nun gercekten gittigi adrestir (jmp/call/ret/jcc dogru cozulur).
function adimKaynagi(): string {
  return [
    AJAN_ORTAK,
    `rpc.exports={async adim(h,sure){`,
    `if(Process.arch!=="x64"&&Process.arch!=="ia32")return{slot:false,adim:"only x86/x64 targets can be single stepped"};`,
    `const eflags=Process.arch==="x64"?0x44:0xC0;`,
    `const hedef=h?ptr(h):Process.getModuleByName("kernel32.dll").getExportByName("GetTickCount");`,
    `let komut; try{komut=Instruction.parse(hedef).toString();}catch(e){return{slot:false,adim:String(e)};}`,
    `let alan=0, sonuc=null; const adimda={};`,
    `Process.setExceptionHandler(function(d){`,
    `if(d.type!=="single-step"&&d.type!=="breakpoint")return false;`,
    `if(d.nativeContext===undefined)return false;`,
    `const f=d.nativeContext.add(eflags), tid=Process.getCurrentThreadId();`,
    `if(adimda[tid]!==undefined){f.writeU32((f.readU32()&~0x100)>>>0); sonuc={tid:tid,once:adimda[tid],sonra:yazmaclar(d.context),sonraki:String(d.address),sembol:sembol(d.address)}; delete adimda[tid]; return true;}`,
    `if(!d.address.equals(hedef))return false;`,
    // RF: ayni komut bir kez kesmesiz calisir. TF: yalniz ilk isabet adimlanir.
    `if(alan===0){alan=1; adimda[tid]=yazmaclar(d.context); f.writeU32((f.readU32()|0x10100)>>>0);} else {f.writeU32((f.readU32()|0x10000)>>>0);}`,
    `return true;});`,
    `const izler=Process.enumerateThreads(); let kurulan=0, hata="";`,
    `for(const t of izler){try{t.setHardwareBreakpoint(0,hedef); kurulan++;}catch(e){hata=String(e);}}`,
    `if(kurulan===0)return{slot:false,adim:hata||"no thread accepted a hardware breakpoint"};`,
    `const t0=Date.now(); while(Date.now()-t0<Number(sure)&&sonuc===null){await new Promise(r=>setTimeout(r,20));}`,
    `for(const t of Process.enumerateThreads()){try{t.unsetHardwareBreakpoint(0);}catch(e){}}`,
    // Yoldaki istisnalar islensin: isleyici kalkmadan once bekle.
    `await new Promise(r=>setTimeout(r,200));`,
    `if(sonuc===null)return{slot:true,adres:String(hedef),komut:komut,vurdu:false};`,
    `return{slot:true,adres:String(hedef),komut:komut,vurdu:true,sonraki:sonuc.sonraki,sonraki_sembol:sonuc.sembol,tid:sonuc.tid,once:sonuc.once,sonra:sonuc.sonra};}};`,
  ].join("\n");
}

type AdimYaniti = {
  slot: boolean; adres?: string; komut?: string; vurdu?: boolean; sonraki?: string; adim?: string;
  sonraki_sembol?: string | null; tid?: number; once?: Record<string, string>; sonra?: Record<string, string>;
};

// Tek adim: adrese ilk gelen is parcacigi bir komut yurutur; once/sonra yazmaclari doner.
export async function reaplus_frida_step(pid: number, adres?: string | number, sure_ms = 5000): Promise<FridaPlusSonuç> {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  const sure = Math.min(Math.max(sure_ms, 100), 60_000);
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    betik = await oturum.createScript(adimKaynagi());
    await betik.load();
    const r = await yarista(betik.exports.adim(adres === undefined ? "" : String(adres), sure) as Promise<AdimYaniti>, ekSüre(sure + 5000));
    if (!r.slot) {
      sonuç = { ok: false, code: "no_breakpoint_slot", neden: `geçici bp kurulamadı: ${r.adim ?? ""}` };
    } else if (r.vurdu !== true) {
      sonuç = { ok: false, code: "not_reached", arac: "reaplus_frida_step", neden: `no thread executed ${r.adres} within ${sure} ms` };
    } else {
      const { slot: _slot, ...kalan } = r;
      sonuç = { ok: true, arac: "reaplus_frida_step", pid, ...kalan };
    }
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("reaplus_frida_step") : destekYok(`step başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "step sonuç üretilemedi");
}

type KosulYaniti = {
  tuttu: boolean; hitSayisi: number; derleme_hatasi?: string; calisma_hatasi?: string | null;
  tid?: number | null; registers?: Record<string, string> | null;
};

// Koşullu gozlem: Interceptor + isabette yazmaclar + ajanda kosul. Hedef durdurulmaz.
// Kosul once derlenir; bozuk ifade hata doner.
// DİKKAT: kosulJs hedef süreçte JavaScript olarak çalıştırılır (tam Frida yetkisi).
export async function reaplus_frida_cond(pid: number, adres: string | number, kosulJs: string, maxHit = 50, sure_ms = 5000): Promise<FridaPlusSonuç> {
  if (pidKotu(pid) || adres === undefined || adres === "") return destekYok("geçersiz pid/adres");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  const sure = Math.min(Math.max(sure_ms, 100), 60_000);
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    const kay = [
      AJAN_ORTAK,
      `rpc.exports={async kosul(aStr,kosul,sinir,sure){`,
      `let fn; try{fn=new Function("regs","return ("+kosul+");");}catch(e){return{tuttu:false,hitSayisi:0,derleme_hatasi:String(e)};}`,
      `const a=ptr(aStr); let hit=0, tutan=null, hata=null;`,
      `const d=Interceptor.attach(a,{onEnter:function(){if(tutan!==null)return; hit++; const r=yazmaclar(this.context);`,
      `try{if(fn(r))tutan={tid:this.threadId,registers:r};}catch(e){if(hata===null)hata=String(e);}}});`,
      `const t0=Date.now(); while(Date.now()-t0<Number(sure)&&hit<sinir&&tutan===null){await new Promise(r=>setTimeout(r,50));}`,
      `d.detach(); return{tuttu:tutan!==null,hitSayisi:hit,calisma_hatasi:hata,tid:tutan?tutan.tid:null,registers:tutan?tutan.registers:null};}};`,
    ].join("\n");
    betik = await oturum.createScript(kay);
    await betik.load();
    const r = await yarista(betik.exports.kosul(String(adres), kosulJs, maxHit, sure) as Promise<KosulYaniti>, ekSüre(sure + 5000));
    if (r.derleme_hatasi !== undefined) {
      sonuç = { ok: false, code: "invalid_argument", arac: "reaplus_frida_cond", neden: `condition does not compile: ${r.derleme_hatasi}` };
    } else if (!r.tuttu && typeof r.calisma_hatasi === "string" && r.hitSayisi > 0) {
      sonuç = { ok: false, code: "invalid_argument", arac: "reaplus_frida_cond", neden: `condition failed while evaluating: ${r.calisma_hatasi}` };
    } else {
      sonuç = {
        ok: true, arac: "reaplus_frida_cond", pid, adres: String(adres), tuttu: r.tuttu, hitSayisi: r.hitSayisi,
        tid: r.tid ?? null, registers: r.registers ?? null,
      };
    }
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("reaplus_frida_cond") : destekYok(`cond başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "cond sonuç üretilemedi");
}

type IzYaniti = { cagrilar: string[]; sayi: number; tid?: number; ozet?: { adres: string; sembol: string | null; sayi: number }[] };

// Stalker: bir is parcaciginin call olaylari; hedef basina sayim ve sembol.
export async function reaplus_frida_stalker(pid: number, tid?: number, sure_ms = 2000, limit = 200): Promise<FridaPlusSonuç> {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  let oturum: FridaSession | null = null;
  let betik: FridaScript | null = null;
  let sonuç: FridaPlusSonuç | null = null;
  let cleanup_error: string | undefined;
  const sure = Math.min(Math.max(sure_ms, 300), 8000);
  const sinir = Math.min(Math.max(Math.floor(limit), 1), 2000);
  try {
    const dev = await yarista(aygıtAl(), __fridaPlusTestHooks.attachTimeoutMs ?? AJAN_SURE);
    oturum = await baglan(dev, pid);
    const kay = [
      AJAN_ORTAK,
      `rpc.exports={async izle(istenen,sure,sinir){`,
      `const hepsi=Process.enumerateThreads(); const hedefTid=istenen?Number(istenen):hepsi[0].id;`,
      `if(!hepsi.some(t=>t.id===hedefTid))throw new Error("no thread "+hedefTid+"; threads: "+hepsi.map(t=>t.id).join(", "));`,
      `const cagrilar=[], sayac={}; let sayi=0;`,
      `Stalker.follow(hedefTid,{events:{call:true},onReceive(ev){const ps=Stalker.parse(ev,{annotate:true,stringify:true}); for(const p of ps){if(p[0]!=="call")continue; sayi++; const h=String(p[2]); sayac[h]=(sayac[h]||0)+1; if(cagrilar.length<sinir)cagrilar.push(h);}}});`,
      `await new Promise(r=>setTimeout(r,Number(sure))); Stalker.unfollow(hedefTid); Stalker.flush();`,
      `await new Promise(r=>setTimeout(r,300)); Stalker.garbageCollect();`,
      `const ozet=Object.keys(sayac).sort((a,b)=>sayac[b]-sayac[a]).slice(0,50).map(a=>({adres:a,sembol:sembol(ptr(a)),sayi:sayac[a]}));`,
      `return{cagrilar:cagrilar,sayi:sayi,tid:hedefTid,ozet:ozet};}};`,
    ].join("\n");
    betik = await oturum.createScript(kay);
    await betik.load();
    const r = await yarista(
      betik.exports.izle(tid ?? 0, sure, sinir) as Promise<IzYaniti>,
      __fridaPlusTestHooks.rpcTimeoutMs ?? AJAN_SURE + sure,
    );
    sonuç = {
      ok: true, arac: "reaplus_frida_stalker", pid, cagrilar: r.cagrilar, sayi: r.sayi,
      tid: r.tid ?? null, ozet: r.ozet ?? [], kirpildi: r.sayi > r.cagrilar.length,
    };
  } catch (e) {
    sonuç = e instanceof FridaZamanAsimi ? zamanAsimi("reaplus_frida_stalker") : destekYok(`stalker başarısız: ${hataMetni(e)}`);
  } finally {
    cleanup_error = await temizle(betik, oturum);
  }
  return sonuçla(sonuç, cleanup_error, "stalker sonuç üretilemedi");
}

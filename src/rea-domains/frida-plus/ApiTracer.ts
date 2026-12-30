// api-tracer: canlı Windows hedefte gerçek frida API izi (stub yok).
// Hedefi öldürmez: kancalar çözülür, oturum detach edilir.
import frida from "frida";
// Katalog uyumu: tek reaplus_ aracı.
export const FRIDA_API_TOOLS = ["reaplus_frida_api"] as const;
// Ajan RPC üst sınırı (FridaPlus ile aynı desen).
const AJAN_SURE = 10_000;
const MAX_NODE_TIMER_DELAY_MS = 2_147_483_647;
// Boş/geçersiz pid kapısı (test: boş pid unsupported).
function pidKotu(pid: unknown): boolean { return !Number.isInteger(pid as number) || (pid as number) <= 0; }
function destekYok(neden: string, cleanup_error?: string) {
  return { ok: false as const, code: "capability_unsupported" as const, neden, ...(cleanup_error ? { cleanup_error } : {}) };
}
class ApiTracerZamanAsimi extends Error {
  constructor() { super("frida zaman aşımı"); this.name = "ApiTracerZamanAsimi"; }
}
// Sözü süreyle yarıştır (takılan ajan asılı kalmasın); 32-bit Node timer sınırı uygulanır.
function yarista<T>(soz: Promise<T>, ms: number): Promise<T> {
  const guvenliMs = Number.isFinite(ms) ? Math.min(MAX_NODE_TIMER_DELAY_MS, Math.max(1, Math.trunc(ms))) : AJAN_SURE;
  let t: NodeJS.Timeout | undefined;
  const zaman = new Promise<never>((_, red) => { t = setTimeout(() => red(new ApiTracerZamanAsimi()), guvenliMs); });
  return Promise.race([soz, zaman]).finally(() => clearTimeout(t)) as Promise<T>;
}
// Bağlan: geçici hatada 1 kez yeniden dene; timeout sonrası geç gelen oturumlar sızmaz (RP-FRIDAPLUS-01).
async function baglan(dev: import("frida").Device, pid: number): Promise<import("frida").Session> {
  let ilk: Promise<import("frida").Session> | null = null;
  try {
    ilk = dev.attach(pid);
    const oturum = await yarista(ilk, AJAN_SURE);
    ilk = null;
    return oturum;
  } catch {
    if (ilk !== null) {
      void ilk.then((gec) => { void gec.detach().catch(() => {}); }, () => {});
      ilk = null;
    }
    await new Promise((r) => setTimeout(r, 500));
    const ikinci = dev.attach(pid);
    try {
      return await yarista(ikinci, AJAN_SURE);
    } catch (e) {
      void ikinci.then((gec) => { void gec.detach().catch(() => {}); }, () => {});
      throw e;
    }
  }
}
// Enjekte edilen ajan yalnız kanca kurar; API'yi kendisi çağırmaz (test bu metni okur).
export function buildApiTracerSource(): string {
  return [
    `rpc.exports={async izle(des,lim,sure){`,
    `const cagrilar=[],kancalar=[];`, // izlenen çağrılar + temizlenecek kancalar
    `const esles=(a)=>des==="*"||des===""?true:des.endsWith("*")?a.toLowerCase().startsWith(des.slice(0,-1).toLowerCase()):a.toLowerCase()===String(des).toLowerCase();`,
    `let mods=[]; try{mods=Process.enumerateModules().filter((m)=>esles(m.name));}catch(e){}`, // desenle modül bul
    `mods.sort((a,b)=>(a.name.toLowerCase()==="kernel32.dll"?-1:0)-(b.name.toLowerCase()==="kernel32.dll"?-1:0));`, // kernel32 başa
    `if(mods.length===0){try{mods=[Process.getModuleByName(des)];}catch(e){}}`,
    `if(mods.length===0)return{cagrilar:[],sayi:0};`,
    `for(const m of mods.slice(0,2)){`, // şişmeyi önle: ilk 2 modül
    `let imp=[]; try{imp=m.enumerateImports();}catch(e){imp=[];}`, // şart: import keşfi (frida 17 örneklem API)
    `let exp=[]; try{exp=m.enumerateExports().filter((x)=>x.type==="function");}catch(e){exp=[];}`,
    `const liste=exp.slice(0,50).map((e)=>({n:e.name,a:e.address})).concat(imp.slice(0,70).map((e)=>({n:e.name,a:e.address})));`,
    `for(const e of liste){`, // her exporta kanca
    `try{if(e.a.isNull())continue; const isim=String(e.n);`,
    `const d=Interceptor.attach(e.a,{onEnter:function(args){try{if(cagrilar.length>2000)return; const ag=[];`, // taşmayı kes
    `for(let i=0;i<4;i++){try{ag.push(String(args[i]));}catch(g){ag.push("0x0");}}`, // ilk 4 arg hex, güvenli oku
    `this.kayit=cagrilar.length; cagrilar.push({api:isim,tid:Process.getCurrentThreadId(),args:ag,retval:"0x0"});}catch(g){}},`,
    `onLeave:function(r){try{cagrilar[this.kayit].retval=String(r);}catch(g){}}});`, // dönüş değeri
    `kancalar.push(d);}catch(g){}}`,
    `}`,
    `await new Promise((r)=>setTimeout(r,Number(sure)));`, // iz penceresi: ajan API çağırmaz, yalnız kancalar çalışır
    `for(const d of kancalar){try{d.detach();}catch(h){}}`, // öldürmez: kancaları çöz
    `const kes=cagrilar.slice(0,Number(lim)); return{cagrilar:kes,sayi:cagrilar.length};}};`,
  ].join("\n");
}
// API izi: eşleşen modüllerin import/exportlarına kanca, sonra yalnız bekler.
export async function reaplus_frida_api(pid: number, modulDeseni = "*", limit = 200, sure_ms = 5000) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  let oturum: import("frida").Session | null = null;
  let betik: import("frida").Script | null = null;
  let sonuc:
    | { ok: true; arac: "reaplus_frida_api"; pid: number; cagrilar: { api: string; tid: number; args: string[]; retval: string }[]; sayi: number; cleanup_error?: string }
    | { ok: false; code: "capability_unsupported" | "engine_timeout"; neden: string; cleanup_error?: string }
    | null = null;
  const temizlikHatalari: string[] = [];
  try {
    const dev = await yarista(frida.getLocalDevice(), AJAN_SURE);
    oturum = await baglan(dev, pid);
    const lim = Math.min(Math.max(Math.floor(limit) || 200, 1), 500);
    const sure = Math.min(Math.max(sure_ms, 300), 8000);
    const kay = buildApiTracerSource();
    betik = await yarista(oturum.createScript(kay), AJAN_SURE);
    await yarista(betik.load(), AJAN_SURE);
    const r = await yarista(betik.exports.izle(modulDeseni, lim, sure) as Promise<{ cagrilar: { api: string; tid: number; args: string[]; retval: string }[]; sayi: number }>, AJAN_SURE + 4000);
    sonuc = { ok: true as const, arac: "reaplus_frida_api", pid, cagrilar: r.cagrilar, sayi: r.sayi };
  } catch (e) {
    sonuc = e instanceof ApiTracerZamanAsimi
      ? { ok: false as const, code: "engine_timeout" as const, neden: "reaplus_frida_api frida zaman aşımı" }
      : destekYok(`api başarısız: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    if (betik !== null) {
      try { await betik.unload(); } catch (e) { temizlikHatalari.push(`script.unload: ${e instanceof Error ? e.message : String(e)}`); }
    }
    if (oturum !== null) {
      try { await oturum.detach(); } catch (e) { temizlikHatalari.push(`session.detach: ${e instanceof Error ? e.message : String(e)}`); }
    }
  }
  const cleanup_error = temizlikHatalari.length > 0 ? temizlikHatalari.join("; ") : undefined;
  if (!sonuc) return destekYok("api sonuç üretilemedi", cleanup_error);
  return cleanup_error ? { ...sonuc, cleanup_error } : sonuc;
}

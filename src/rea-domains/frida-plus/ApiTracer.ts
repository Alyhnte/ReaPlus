// api-tracer: canlı Windows hedefte gerçek frida API izi (stub yok).
// Hedefi öldürmez: kancalar çözülür, oturum detach edilir.
import frida from "frida";
// Katalog uyumu: iki reaplus_ aracı.
export const FRIDA_API_TOOLS = ["reaplus_frida_api", "reaplus_frida_hook"] as const;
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
// Ayni anda kurulacak kanca tavani; fazlasi "kirpildi" ile bildirilir.
const KANCA_TAVANI = 600;

// Enjekte edilen ajan yalnız kanca kurar; API'yi kendisi çağırmaz (test bu metni okur).
// Desen: "*" (ana programin import'lari), modul deseni, islev deseni ya da modul!islev; * joker.
export function buildApiTracerSource(): string {
  return [
    `rpc.exports={async izle(des,lim,sure,tavan){`,
    `const cagrilar=[],kancalar=[],gorulen={}; let toplam=0;`,
    `const joker=(p)=>{const g=String(p).split("*").map((x)=>x.replace(/[.+?^\${}()|[\\]\\\\]/g,"\\\\$&")).join(".*"); const re=new RegExp("^"+g+"$","i"); return (a)=>re.test(a);};`,
    `const mods=Process.enumerateModules(); const ana=mods[0];`,
    `const kok=(n)=>n.replace(/\\.(dll|exe)$/i,"");`,
    `let modDes="*", isDes="*"; const u=des.indexOf("!");`,
    `if(u>=0){modDes=des.slice(0,u)||"*"; isDes=des.slice(u+1)||"*";}`,
    `else if(des!=="*"&&des!==""){const e=joker(des); if(mods.some((m)=>e(m.name)||e(kok(m.name))))modDes=des; else isDes=des;}`,
    `const mEs=joker(modDes), iEs=joker(isDes); const modUyar=(m)=>mEs(m.name)||mEs(kok(m.name));`,
    `let ithal=[]; try{ithal=ana.enumerateImports().filter((x)=>x.type==="function"&&x.address);}catch(e){}`,
    `const adaylar=[]; const ekle=(mod,ad,adres)=>{const k=String(adres); if(gorulen[k]||adres.isNull())return; gorulen[k]=1; adaylar.push({m:mod,n:ad,a:adres});};`,
    // Programin gercekten cagirdigi import'lar once gelir.
    `for(const x of ithal){const m=Process.findModuleByAddress(x.address); const adi=x.module||(m?m.name:""); if(iEs(x.name)&&(mEs(adi)||mEs(kok(adi))||(m&&modUyar(m))))ekle(adi,x.name,x.address);}`,
    `if(!(modDes==="*"&&isDes==="*")){for(const m of mods){if(!modUyar(m))continue; if(modDes==="*"&&m.name.toLowerCase()==="ntdll.dll")continue;`,
    `let exp=[]; try{exp=m.enumerateExports();}catch(e){} for(const x of exp){if(x.type==="function"&&iEs(x.name))ekle(m.name,x.name,x.address);}}}`,
    `if(adaylar.length===0)return{cagrilar:[],sayi:0,eslesen:0,kanca:0};`,
    `for(const e of adaylar.slice(0,tavan)){`,
    `try{const isim=String(e.n), modul=String(e.m);`,
    `const d=Interceptor.attach(e.a,{onEnter:function(args){toplam++; this.kayit=null; if(cagrilar.length>=Number(lim))return; const ag=[];`,
    `for(let i=0;i<4;i++){try{ag.push(String(args[i]));}catch(g){ag.push("0x0");}}`,
    `this.kayit=cagrilar.length; cagrilar.push({api:isim,modul:modul,tid:this.threadId,args:ag,retval:"0x0"});},`,
    `onLeave:function(r){if(this.kayit!==null)cagrilar[this.kayit].retval=String(r);}});`,
    `kancalar.push(d);}catch(g){}}`,
    `await new Promise((r)=>setTimeout(r,Number(sure)));`, // iz penceresi: ajan API çağırmaz, yalnız kancalar çalışır
    `for(const d of kancalar){try{d.detach();}catch(h){}}`, // öldürmez: kancaları çöz
    `Interceptor.flush();`,
    `return{cagrilar:cagrilar,sayi:toplam,eslesen:adaylar.length,kanca:kancalar.length};}};`,
  ].join("\n");
}

type ApiCagri = { api: string; modul?: string; tid: number; args: string[]; retval: string };

type FridaHata = { ok: false; code: string; neden: string; cleanup_error?: string };

/** Attach, load one agent, call it once, always unload and detach. */
async function ajanla<T>(pid: number, arac: string, kaynak: string, cagir: (betik: import("frida").Script) => Promise<T>, sure: number): Promise<{ ok: true; veri: T; cleanup_error?: string } | FridaHata> {
  let oturum: import("frida").Session | null = null;
  let betik: import("frida").Script | null = null;
  let sonuc: { ok: true; veri: T } | FridaHata;
  const temizlikHatalari: string[] = [];
  try {
    const dev = await yarista(frida.getLocalDevice(), AJAN_SURE);
    oturum = await baglan(dev, pid);
    betik = await yarista(oturum.createScript(kaynak), AJAN_SURE);
    await yarista(betik.load(), AJAN_SURE);
    sonuc = { ok: true, veri: await yarista(cagir(betik), AJAN_SURE + sure) };
  } catch (e) {
    sonuc = e instanceof ApiTracerZamanAsimi
      ? { ok: false, code: "engine_timeout", neden: `${arac} frida zaman aşımı` }
      : destekYok(`${arac} başarısız: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    if (betik !== null) {
      try { await yarista(betik.unload(), 5000); } catch (e) { temizlikHatalari.push(`script.unload: ${e instanceof Error ? e.message : String(e)}`); }
    }
    if (oturum !== null) {
      try { await yarista(oturum.detach(), 5000); } catch (e) { temizlikHatalari.push(`session.detach: ${e instanceof Error ? e.message : String(e)}`); }
    }
  }
  return temizlikHatalari.length > 0 ? { ...sonuc, cleanup_error: temizlikHatalari.join("; ") } : sonuc;
}

// API izi: desene uyan islevlere kanca, sonra yalnız bekler.
export async function reaplus_frida_api(pid: number, modulDeseni = "*", limit = 200, sure_ms = 5000) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  const lim = Math.min(Math.max(Math.floor(limit) || 200, 1), 2000);
  const sure = Math.min(Math.max(sure_ms, 300), 30_000);
  const r = await ajanla(pid, "reaplus_frida_api", buildApiTracerSource(), (betik) =>
    betik.exports.izle(modulDeseni, lim, sure, KANCA_TAVANI) as Promise<{ cagrilar: ApiCagri[]; sayi: number; eslesen: number; kanca: number }>, sure);
  if (!r.ok) return r;
  const ek = r.cleanup_error === undefined ? {} : { cleanup_error: r.cleanup_error };
  if (r.veri.eslesen === 0) {
    return { ok: false as const, code: "not_found" as const, neden: `no function matches "${modulDeseni}" (use a module, a function or module!function; * is a wildcard)`, ...ek };
  }
  return {
    ok: true as const,
    arac: "reaplus_frida_api" as const,
    pid,
    cagrilar: r.veri.cagrilar,
    sayi: r.veri.sayi,
    eslesen_islev: r.veri.eslesen,
    kancali_islev: r.veri.kanca,
    kirpildi: r.veri.sayi > r.veri.cagrilar.length || r.veri.eslesen > r.veri.kanca,
    ...ek,
  };
}

export const HOOK_TYPES = ["int", "uint", "int64", "uint64", "bool", "pointer", "cstring", "wstring", "double_ptr", "void"] as const;
export type HookType = (typeof HOOK_TYPES)[number];

function hookSource(): string {
  return [
    `rpc.exports={async kanca(hedef,tipler,donus,lim,sure,yigin){`,
    `const u=hedef.indexOf("!"); let adres=null, ad=hedef;`,
    `if(u>0){const m=hedef.slice(0,u).toLowerCase(), f=hedef.slice(u+1); const mod=Process.enumerateModules().find((x)=>x.name.toLowerCase()===m||x.name.toLowerCase().replace(/\\.(dll|exe)$/,"")===m);`,
    `if(!mod)return{hata:"module not loaded: "+hedef.slice(0,u)}; adres=mod.findExportByName(f); if(adres===null){try{adres=DebugSymbol.fromName(f).address; if(adres.isNull())adres=null;}catch(e){}} if(adres===null)return{hata:mod.name+" has no function "+f};}`,
    `else{adres=ptr(hedef);}`,
    `const oku=(v,t)=>{try{switch(t){case "int":return v.toInt32(); case "uint":return v.toUInt32(); case "int64":return int64(v.toString()).toString(); case "uint64":return uint64(v.toString()).toString();`,
    `case "bool":return v.toInt32()!==0; case "cstring":return v.isNull()?null:v.readCString(512); case "wstring":return v.isNull()?null:v.readUtf16String(512);`,
    `case "double_ptr":return v.isNull()?null:v.readPointer().toString(); case "void":return null; default:return v.toString();}}catch(e){return "<unreadable "+v+">";}};`,
    `const cagrilar=[]; let sayi=0;`,
    `const d=Interceptor.attach(adres,{onEnter:function(args){sayi++; this.k=null; if(cagrilar.length>=lim)return;`,
    `const k={tid:this.threadId,args:tipler.map((t,i)=>oku(args[i],t)),retval:null,caller:String(this.returnAddress)};`,
    `if(yigin){k.backtrace=Thread.backtrace(this.context,Backtracer.ACCURATE).slice(0,12).map((a)=>{const m=Process.findModuleByAddress(a); return m?m.name+"+0x"+a.sub(m.base).toString(16):String(a);});}`,
    `this.k=k; cagrilar.push(k);},onLeave:function(r){if(this.k!==null)this.k.retval=oku(r,donus);}});`,
    `const t0=Date.now(); while(Date.now()-t0<sure&&sayi<lim){await new Promise((r)=>setTimeout(r,50));}`,
    `await new Promise((r)=>setTimeout(r,50)); d.detach(); Interceptor.flush();`,
    `return{adres:String(adres),cagrilar:cagrilar,sayi:sayi};}};`,
  ].join("\n");
}

type HookCagri = { tid: number; args: unknown[]; retval: unknown; caller: string; backtrace?: string[] };

// Tek islev kancasi: tipli argumanlar, donus degeri, sureli.
export async function reaplus_frida_hook(
  pid: number,
  hedef: string,
  opts: { args?: HookType[]; ret?: HookType; limit?: number; sure_ms?: number; backtrace?: boolean } = {},
) {
  if (pidKotu(pid)) return destekYok("geçersiz pid");
  if (!hedef) return { ok: false as const, code: "invalid_argument" as const, neden: "target is empty" };
  const lim = Math.min(Math.max(Math.floor(opts.limit ?? 20), 1), 500);
  const sure = Math.min(Math.max(opts.sure_ms ?? 3000, 100), 60_000);
  const r = await ajanla(pid, "reaplus_frida_hook", hookSource(), (betik) =>
    betik.exports.kanca(hedef, opts.args ?? [], opts.ret ?? "pointer", lim, sure, opts.backtrace === true) as Promise<{ hata?: string; adres?: string; cagrilar?: HookCagri[]; sayi?: number }>, sure);
  if (!r.ok) return r;
  if (r.veri.hata !== undefined) return { ok: false as const, code: "not_found" as const, neden: r.veri.hata };
  return {
    ok: true as const,
    arac: "reaplus_frida_hook" as const,
    pid,
    target: hedef,
    address: r.veri.adres ?? "",
    calls: r.veri.cagrilar ?? [],
    count: r.veri.sayi ?? 0,
    truncated: (r.veri.sayi ?? 0) > (r.veri.cagrilar?.length ?? 0),
    ...(r.cleanup_error === undefined ? {} : { cleanup_error: r.cleanup_error }),
  };
}

// TypeSpread: bilinen Windows API imzaları + register yayılımı (saf kural motoru).
export const TYPEDEF_SPREAD_TOOLS = ["reaplus_typedef_oner"] as const;
type Engel = { ok: false; code: "gecersiz_girdi"; neden: string };
const engel = (n: string): Engel => ({ ok: false, code: "gecersiz_girdi", neden: n });
// Bilinen imza tablosu: api (küçük harf) -> x64 arg sırası (rcx,rdx,r8,r9...).
const IMZA: Record<string, string[]> = {
  createfilew: ["lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes", "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile"],
  createfilea: ["lpFileName", "dwDesiredAccess", "dwShareMode", "lpSecurityAttributes", "dwCreationDisposition", "dwFlagsAndAttributes", "hTemplateFile"],
  readfile: ["hFile", "lpBuffer", "nNumberOfBytesToRead", "lpNumberOfBytesRead", "lpOverlapped"],
  writefile: ["hFile", "lpBuffer", "nNumberOfBytesToWrite", "lpNumberOfBytesWritten", "lpOverlapped"],
  regopenkeyexw: ["hKey", "lpSubKey", "ulOptions", "samDesired", "phkResult"],
  regopenkeyexa: ["hKey", "lpSubKey", "ulOptions", "samDesired", "phkResult"],
  messageboxw: ["hWnd", "lpText", "lpCaption", "uType"],
  messageboxa: ["hWnd", "lpText", "lpCaption", "uType"],
  virtualalloc: ["lpAddress", "dwSize", "flAllocationType", "flProtect"],
  createprocessw: ["lpApplicationName", "lpCommandLine", "lpProcessAttributes", "lpThreadAttributes", "bInheritHandles", "dwCreationFlags"],
};
// Kalan yaygın API'ler: "ad:arg,arg;..." ; A/W çiftleri aynı imzayı paylaşır.
const EK_IMZA = "createprocess:lpApplicationName,lpCommandLine,lpProcessAttributes,lpThreadAttributes,bInheritHandles,dwCreationFlags;closehandle:hObject;openprocess:dwDesiredAccess,bInheritHandle,dwProcessId;virtualallocex:hProcess,lpAddress,dwSize,flAllocationType,flProtect;virtualprotect:lpAddress,dwSize,flNewProtect,lpflOldProtect;virtualprotectex:hProcess,lpAddress,dwSize,flNewProtect,lpflOldProtect;virtualfree:lpAddress,dwSize,dwFreeType;writeprocessmemory:hProcess,lpBaseAddress,lpBuffer,nSize,lpNumberOfBytesWritten;readprocessmemory:hProcess,lpBaseAddress,lpBuffer,nSize,lpNumberOfBytesRead;createremotethread:hProcess,lpThreadAttributes,dwStackSize,lpStartAddress,lpParameter,dwCreationFlags,lpThreadId;createthread:lpThreadAttributes,dwStackSize,lpStartAddress,lpParameter,dwCreationFlags,lpThreadId;loadlibrary:lpLibFileName;loadlibraryex:lpLibFileName,hFile,dwFlags;getprocaddress:hModule,lpProcName;getmodulehandle:lpModuleName;getmodulefilename:hModule,lpFilename,nSize;regsetvalueex:hKey,lpValueName,Reserved,dwType,lpData,cbData;regqueryvalueex:hKey,lpValueName,lpReserved,lpType,lpData,lpcbData;regcreatekeyex:hKey,lpSubKey,Reserved,lpClass,dwOptions,samDesired,lpSecurityAttributes,phkResult,lpdwDisposition;regclosekey:hKey;deletefile:lpFileName;copyfile:lpExistingFileName,lpNewFileName,bFailIfExists;movefile:lpExistingFileName,lpNewFileName;getfilesize:hFile,lpFileSizeHigh;setfilepointer:hFile,lDistanceToMove,lpDistanceToMoveHigh,dwMoveMethod;waitforsingleobject:hHandle,dwMilliseconds;sleep:dwMilliseconds;heapalloc:hHeap,dwFlags,dwBytes;heapfree:hHeap,dwFlags,lpMem;winexec:lpCmdLine,uCmdShow;shellexecute:hwnd,lpOperation,lpFile,lpParameters,lpDirectory,nShowCmd;internetopen:lpszAgent,dwAccessType,lpszProxy,lpszProxyBypass,dwFlags;internetopenurl:hInternet,lpszUrl,lpszHeaders,dwHeadersLength,dwFlags,dwContext;internetreadfile:hFile,lpBuffer,dwNumberOfBytesToRead,lpdwNumberOfBytesRead;urldownloadtofile:pCaller,szURL,szFileName,dwReserved,lpfnCB;connect:s,name,namelen;send:s,buf,len,flags;recv:s,buf,len,flags;socket:af,type,protocol;cryptencrypt:hKey,hHash,Final,dwFlags,pbData,pdwDataLen,dwBufLen;cryptdecrypt:hKey,hHash,Final,dwFlags,pbData,pdwDataLen;setwindowshookex:idHook,lpfn,hmod,dwThreadId;getasynckeystate:vKey;memcpy:dest,src,count;memmove:dest,src,count;memset:dest,c,count;strcpy:strDestination,strSource;strncpy:strDest,strSource,count;strcmp:string1,string2;strlen:str;malloc:size;free:memblock;fopen:filename,mode;fread:buffer,size,count,stream;fwrite:buffer,size,count,stream;printf:format;sprintf:buffer,format";
for (const satir of EK_IMZA.split(";")) {
  const [api, args] = satir.split(":") as [string, string];
  for (const ek of ["", "a", "w"]) IMZA[`${api}${ek}`] ??= args.split(",");
}
// Girdi normalize: JSON string | {cagrilar} | ham dizi (bozukta null).
function girdiyiCoz(g: unknown): { api: string; fn: string; args: { reg: string }[] }[] | null {
  let v: unknown = typeof g === "string" ? null : g;
  if (typeof g === "string") { try { v = JSON.parse(g); } catch { return null; } }
  const d = (v as { cagrilar?: unknown[] }).cagrilar ?? v;
  if (!Array.isArray(d)) return null;
  return d.map((c) => {
    const r = c as { api?: unknown; args?: unknown };
    const args = Array.isArray(r.args) ? r.args.map((a) => typeof a === "string" ? { reg: a } : { reg: String((a as { reg?: unknown }).reg ?? "") }).filter((a) => a.reg) : [];
    const f = c as { fonksiyon?: unknown; func?: unknown; caller?: unknown };
    return { api: String(r.api ?? ""), fn: String(f.fonksiyon ?? f.func ?? f.caller ?? ""), args };
  }).filter((c) => c.api && c.args.length);
}
// Çağrılara struct/arg adı öner: önce imza tablosu, sonra aynı register->aynı ad yayılımı.
export function reaplus_typedef_oner(imzalarJson: string | unknown) {
  const cagrilar = girdiyiCoz(imzalarJson);
  if (!cagrilar || !cagrilar.length) return engel("çağrı listesi yok (cagrilar:[{api,args:[{reg}]}] beklenir)");
  const oneriler: { api: string; reg: string; oneri: string; kaynak: "imza" | "yayilim" }[] = [];
  const yay: Record<string, string> = {}; // fonksiyon + reg (küçük harf) -> ad
  for (const c of cagrilar) {
    const sig = IMZA[c.api.toLowerCase()];
    c.args.forEach((a, i) => {
      const ad = sig?.[i];
      if (ad) { oneriler.push({ api: c.api, reg: a.reg, oneri: ad, kaynak: "imza" }); yay[`${c.fn}\0${a.reg.toLowerCase()}`] ??= ad; }
    });
  }
  for (const c of cagrilar) {
    const sig = IMZA[c.api.toLowerCase()];
    c.args.forEach((a, i) => {
      if (sig?.[i]) return; // imza zaten önerdi
      const ad = yay[`${c.fn}\0${a.reg.toLowerCase()}`];
      if (ad) oneriler.push({ api: c.api, reg: a.reg, oneri: ad, kaynak: "yayilim" });
    });
  }
  if (!oneriler.length) return engel("öneri üretilemedi (bilinen imza ve yayılım yok)");
  return { ok: true as const, arac: "reaplus_typedef_oner", sayi: oneriler.length, oneriler };
}

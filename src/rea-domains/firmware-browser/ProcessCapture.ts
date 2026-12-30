// rea-domains/firmware-browser: süreç yakalama (process capture)
// Koşu çıktısı boru (pipe) ile alınır; karşılaştırma aracı ayrıca gerçek bir sözde
// konsolda (ConPTY) koşar. PTY yoksa sahte fark raporlanmaz.
// Pilot (progress/cancel): MCP reaplus_process_run araci asenkron cekirdegi
// (reaplus_process_run_async) kullanir; iptalde cocuk surec agaci oldurulur ve
// sonuc ok:false/code:"cancelled" doner (kayit katmaninda isError zarfina cevrilir).
// Senkron reaplus_process_run, mevcut senkron cagiranlar/testler icin aynen korunur.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { addAbortListener } from "node:events";
import { findRustMem, ptyRun } from "../memory/RustMemory.js";

const MAX_NODE_TIMER_DELAY_MS = 2_147_483_647;
function guvenliSureMs(ms: number | undefined, varsayilan: number): number {
  if (ms === undefined) return varsayilan;
  if (!Number.isFinite(ms)) return varsayilan;
  return Math.min(MAX_NODE_TIMER_DELAY_MS, Math.max(0, Math.trunc(ms)));
}

export type ProcCleanupOwner = "taskkill" | "group" | "direct";
export type ProcTemizlikHatası = { owner: ProcCleanupOwner; cause: string };
export type ProcTemizlikSonucu = { owner: ProcCleanupOwner; completed: boolean; failures: ProcTemizlikHatası[] };
export type ProcNeden = "timeout" | "output_limit" | "signal";

export type ReaProcSonuç =
  | { ok: true; tool: string; summary: string; kayıt: ProcKaydı; secondary_failures?: ProcTemizlikHatası[] }
  | { ok: false; code: "capability_unsupported"; reason: string }
  | { ok: false; code: "spawn_failed"; reason: string; kayıt: ProcKaydı }
  | { ok: false; code: "cancelled"; reason: string; kayıt: ProcKaydı; secondary_failures?: ProcTemizlikHatası[] };

// Tek koşu kaydı: komut + süre + çıkış + kullanılan kanal (şimdilik yalnız pipe).
// neden yalnız timeout / ENOBUFS / sinyal sonuçlarında eklenir; temiz çıkışta yoktur.
export interface ProcKaydı {
  komut: string;
  args: string[];
  kanal: "pty" | "pipe";
  süre_ms: number;
  çıkış_kodu: number | null;
  stdout_sha256_kısa: string;
  neden?: ProcNeden;
  stdout?: string;
  stderr?: string;
  stdout_truncated?: boolean;
  stderr_truncated?: boolean;
}

// İlerleme geri çağrısı: paced katman (server/progress.ts) bunu MCP bildirimine çevirir.
export type ProcProgress = (update: { progress: number; total?: number; message?: string }) => Promise<void> | void;

// Koşu seçenekleri: pty bayrağı ileride gerçek PTY gelirse diye durur (bugün etkisiz), zaman aşımı 15sn.
// signal/onProgress yalniz asenkron cekirdekte etkilidir; senkron cekirdek onlari yoksayar.
export interface ProcKoşuSeçenek {
  args?: string[];
  pty?: boolean;
  zaman_aşımı_ms?: number;
  signal?: AbortSignal;
  onProgress?: ProcProgress;
}

// spawnSync varsayilan maxBuffer'i (1 MiB): asenkron cekirdek ayni siniri akis basina korur.
const MAX_BUFFER_BYTES = 1024 * 1024;
const VARSAYILAN_ZAMAN_AŞIMI_MS = 15000;
// Cevaba giren cikti akis basina bu kadardir; fazlasi *_truncated ile bildirilir.
const CEVAP_ÇIKTI_BAYT = 32 * 1024;
// RP-PROC-01: taskkill asılı kalırsa sahiplik yine bırakılır (dakikalarca beklenmez).
const TASKKILL_TIMEOUT_MS = 3000;
// Kalp atisi: paced katman zaten ~20/sn tavani uygular; domain daha seyrek uretir.
const İLERLEME_ARALIĞI_MS = 200;

// Kısa özet hash'i: gerçek SHA-256'nın ilk 16 hanesi kanıta girer (alan adı bunu vaat eder).
function kısaHash(text: string): string {
  return createHash("sha256").update(text).digest("hex").slice(0, 16);
}

// rust/rea-supervise::cleanup_plan ile birebir aynı karar (Windows ağacı taskkill,
// POSIX detached grup, aksi halde doğrudan çocuk).
export function procCleanupPlan(platform: string, detached: boolean): ProcCleanupOwner {
  if (platform.toLowerCase() === "win32" || platform.toLowerCase() === "windows") return "taskkill";
  if (detached) return "group";
  return "direct";
}

// rust/rea-supervise::outcome_tag ile birebir aynı öncelik.
export function procSonuçNedeni(girdi: { zamanAşıldı: boolean; tamponAşıldı: boolean; sinyalli: boolean }): ProcNeden | undefined {
  if (girdi.zamanAşıldı) return "timeout";
  if (girdi.tamponAşıldı) return "output_limit";
  if (girdi.sinyalli) return "signal";
  return undefined;
}

// Test kancası: gerçek taskkill/SIGKILL yerine sahte temizlik (canlı süreç öldürme yok).
export const __procTestHooks: { treeKill?: (pid: number, child: ChildProcess) => Promise<ProcTemizlikSonucu> } = {};

// Süreç koşusu (senkron uyumluluk): spawnSync boru kanalı; pty istense bile kanal pipe raporlanır.
// NOT: Event-loop'u blokladigi icin calisirken iptal/progress isleyemez; pilot arac
// asenkron cekirdegi kullanir. Bu senkron yol yalniz eski dogrudan cagiranlar icin kalir.
export function reaplus_process_run(komut: string, opts: ProcKoşuSeçenek = {}): ReaProcSonuç {
  if (!komut) return { ok: false, code: "capability_unsupported", reason: "komut boş" };
  const args = opts.args ?? [];
  const kanal: "pty" | "pipe" = "pipe";
  const baş = Date.now();
  const r = spawnSync(komut, args, { timeout: opts.zaman_aşımı_ms ?? VARSAYILAN_ZAMAN_AŞIMI_MS, encoding: "utf8", shell: false });
  const hataKodu = (r.error as NodeJS.ErrnoException | undefined)?.code;
  const kod = hataKodu === "ETIMEDOUT" || hataKodu === "ENOBUFS" ? null : r.status;
  const neden = procSonuçNedeni({
    zamanAşıldı: hataKodu === "ETIMEDOUT",
    tamponAşıldı: hataKodu === "ENOBUFS",
    sinyalli: r.signal !== null && r.signal !== undefined,
  });
  const kayıt: ProcKaydı = {
    komut, args, kanal, süre_ms: Date.now() - baş,
    çıkış_kodu: kod, stdout_sha256_kısa: kısaHash(String(r.stdout ?? "")),
    ...(neden === undefined ? {} : { neden }),
  };
  return { ok: true, tool: "reaplus_process_run", summary: `${komut} [${kanal}] kod=${kod}`, kayıt };
}

// RP-PROC-01: sahiplik temizlik bitene kadar bırakılmaz. taskkill'ın stderr'i
// ve çıkış kodu ikincil hata olarak raporlanır; asılı kalırsa 3 sn sonra
// doğrudan çocuk kill ile son çare uygulanır. Hiçbir yol sessizce yutmaz.
function taskkillAğacı(pid: number, child: ChildProcess): Promise<ProcTemizlikSonucu> {
  return new Promise((resolve) => {
    const failures: ProcTemizlikHatası[] = [];
    let bitti = false;
    let taskkillBaşarılı = false;
    let zamanlayici: NodeJS.Timeout | undefined;
    const bitir = (): void => {
      if (bitti) return;
      bitti = true;
      if (zamanlayici !== undefined) clearTimeout(zamanlayici);
      // taskkill /T /F zaten ağacı bitirdiyse doğrudan ikinci kill gerekmez;
      // aksi halde son çare olarak çocuğu vururuz.
      if (!taskkillBaşarılı && child.exitCode === null && child.signalCode === null) {
        let doğrudan = false;
        try { doğrudan = child.kill("SIGKILL"); } catch { doğrudan = false; }
        if (!doğrudan) failures.push({ owner: "direct", cause: "doğrudan çocuk kill başarısız" });
      }
      resolve({ owner: "taskkill", completed: failures.length === 0, failures: [...failures] });
    };
    let tk: ChildProcess;
    try {
      tk = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: ["ignore", "ignore", "pipe"], windowsHide: true,
      });
    } catch (hata) {
      failures.push({ owner: "taskkill", cause: (hata as Error).message ?? String(hata) });
      bitir();
      return;
    }
    let stderr = "";
    tk.stderr?.on("data", (parça: Buffer) => { stderr = `${stderr}${parça.toString("utf8")}`.slice(-512); });
    tk.once("error", (hata: Error) => {
      if (bitti) return;
      failures.push({ owner: "taskkill", cause: hata.message });
      bitir();
    });
    tk.once("close", (code: number | null) => {
      if (bitti) return;
      if (code === 0) {
        taskkillBaşarılı = true;
      } else {
        failures.push({ owner: "taskkill", cause: stderr.trim() || `taskkill exit ${code}` });
      }
      bitir();
    });
    zamanlayici = setTimeout(() => {
      if (bitti) return;
      try { tk.kill("SIGKILL"); } catch { /* zaten ölü */ }
      failures.push({ owner: "taskkill", cause: "taskkill timeout" });
      bitir();
    }, TASKKILL_TIMEOUT_MS);
    zamanlayici.unref();
  });
}

async function ağacıÖldür(child: ChildProcess): Promise<ProcTemizlikSonucu> {
  const pid = child.pid;
  const sahip = procCleanupPlan(process.platform, process.platform !== "win32");
  if (pid === undefined || child.exitCode !== null || child.signalCode !== null) {
    return { owner: sahip, completed: true, failures: [] };
  }
  if (__procTestHooks.treeKill !== undefined) {
    try {
      return await __procTestHooks.treeKill(pid, child);
    } catch (hata) {
      return { owner: sahip, completed: false, failures: [{ owner: sahip, cause: (hata as Error).message ?? String(hata) }] };
    }
  }
  if (sahip === "taskkill") return taskkillAğacı(pid, child);
  try {
    process.kill(sahip === "group" ? -pid : pid, "SIGKILL");
    return { owner: sahip, completed: true, failures: [] };
  } catch {
    try {
      if (child.kill("SIGKILL")) return { owner: "direct", completed: true, failures: [] };
      return { owner: "direct", completed: false, failures: [{ owner: "direct", cause: "doğrudan çocuk kill başarısız" }] };
    } catch (hata) {
      return { owner: "direct", completed: false, failures: [{ owner: "direct", cause: (hata as Error).message ?? String(hata) }] };
    }
  }
}

// Süreç koşusu (asenkron pilot çekirdek): spawnSync ile ayni dönüş şekli ve varsayılanlar
// (15sn zaman aşımı, akış başına 1 MiB tampon, shell:false, kanal pipe). Calisan programin
// her bitisi (sifirdan farkli cikis, zaman aşımı) ok:true döner (çıkış_kodu null olabilir);
// baslatilamayan program ok:false/code:"spawn_failed" döner. stdout/stderr kayda girer. AbortSignal tetiklenirse süreç ağacı öldürülür ve
// ok:false/code:"cancelled" döner. onProgress önce 0 ile, sonra kalp atışıyla beslenir.
export function reaplus_process_run_async(komut: string, opts: ProcKoşuSeçenek = {}): Promise<ReaProcSonuç> {
  if (!komut) return Promise.resolve({ ok: false, code: "capability_unsupported", reason: "komut boş" });
  const args = opts.args ?? [];
  const kanal: "pty" | "pipe" = "pipe";
  const zamanAşımı = guvenliSureMs(opts.zaman_aşımı_ms, VARSAYILAN_ZAMAN_AŞIMI_MS);
  const signal = opts.signal;
  const baş = Date.now();

  const kayıtYap = (çıkışKodu: number | null, stdout: string): ProcKaydı => ({
    komut, args, kanal, süre_ms: Date.now() - baş,
    çıkış_kodu: çıkışKodu, stdout_sha256_kısa: kısaHash(stdout),
  });

  // Başlamadan iptal edilmiş sinyal: süreç hiç doğmadan cancelled zarfı.
  if (signal?.aborted) {
    return Promise.resolve({
      ok: false, code: "cancelled", reason: "iptal edildi (başlamadan önce)", kayıt: kayıtYap(null, ""),
    });
  }

  return new Promise<ReaProcSonuç>((resolve) => {
    let child: ChildProcess;
    try {
      child = spawn(komut, args, {
        shell: false,
        // stdin EOF: spawnSync'in bos girdisiyle ayni davranis (girdi bekleyen program asilmaz).
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
        // POSIX'te grup öldürme için yeni grup; Windows'ta taskkill /T ağacı gezer.
        detached: process.platform !== "win32",
      });
    } catch (hata) {
      resolve({ ok: false, code: "spawn_failed", reason: (hata as Error).message, kayıt: kayıtYap(null, "") });
      return;
    }
    let başlatmaHatası: string | null = null;

    const stdoutParçaları: Buffer[] = [];
    const stderrParçaları: Buffer[] = [];
    let stdoutBayt = 0;
    let stderrBayt = 0;
    let tamponAşıldı = false;
    let zamanAşıldı = false;
    let iptalEdildi = false;
    let bitti = false;
    let sinyalli = false;
    let ilerlemeSayacı = 0;
    // RP-PROC-01: sahiplik temizlik bitene kadar zarfı serbest bırakmaz.
    let temizlik: Promise<ProcTemizlikSonucu> | null = null;
    let temizlikSonuç: ProcTemizlikSonucu | null = null;
    let sonuçKodu: number | null | undefined;

    const ilerlemeGönder = (message: string): void => {
      if (!opts.onProgress) return;
      ilerlemeSayacı += 1;
      try {
        void Promise.resolve(opts.onProgress({ progress: ilerlemeSayacı, message })).catch(() => undefined);
      } catch { /* bildirim hatası koşuyu etkilemez */ }
    };

    const temizlikBaşlat = (): void => {
      if (temizlik !== null) return;
      const sahip = procCleanupPlan(process.platform, process.platform !== "win32");
      temizlik = ağacıÖldür(child).then(
        (sonuç) => {
          temizlikSonuç = sonuç;
          // sonuçKodu zaten alındıysa doğrudan sonuçlandır (bitir guard'ı yeniden girişi engeller).
          // Temizlik başarısızsa çocuk kapanmayabilir; null kodla zarfı yine döndür.
          if (sonuçKodu !== undefined) sonuçlandır();
          else if (!sonuç.completed) { sonuçKodu = null; sonuçlandır(); }
          return sonuç;
        },
        (hata: unknown) => {
          temizlikSonuç = {
            owner: sahip, completed: false,
            failures: [{ owner: sahip, cause: (hata as Error)?.message ?? String(hata) }],
          };
          if (sonuçKodu !== undefined) sonuçlandır();
          else { sonuçKodu = null; sonuçlandır(); }
          return temizlikSonuç;
        },
      );
    };

    const zamanlayıcı = setTimeout(() => {
      // Zaman aşımı: spawnSync gibi süreci bitir; sonuç ok:true/kod=null kalır.
      zamanAşıldı = true;
      temizlikBaşlat();
    }, Math.max(0, zamanAşımı));
    zamanlayıcı.unref();

    const kalp = setInterval(() => ilerlemeGönder(`çalışıyor (${Date.now() - baş}ms)`), İLERLEME_ARALIĞI_MS);
    kalp.unref();

    const iptalDinleyici = (): void => {
      iptalEdildi = true;
      temizlikBaşlat();
    };
    let abortDispose: Disposable | undefined;
    if (signal) {
      try { abortDispose = addAbortListener(signal, iptalDinleyici); }
      catch { signal.addEventListener("abort", iptalDinleyici, { once: true }); }
    }

    const topla = (hangi: "stdout" | "stderr") => (parça: Buffer): void => {
      const parçalar = hangi === "stdout" ? stdoutParçaları : stderrParçaları;
      let toplam = hangi === "stdout" ? stdoutBayt : stderrBayt;
      if (toplam >= MAX_BUFFER_BYTES) {
        if (!tamponAşıldı) { tamponAşıldı = true; temizlikBaşlat(); }
        return;
      }
      const kalan = MAX_BUFFER_BYTES - toplam;
      if (parça.length <= kalan) {
        parçalar.push(Buffer.from(parça));
        toplam += parça.length;
      } else {
        // spawnSync ENOBUFS davranisi: ilk 1 MiB korunur, süreç öldürülür, kod=null.
        parçalar.push(Buffer.from(parça.subarray(0, kalan)));
        toplam += kalan;
        tamponAşıldı = true;
        temizlikBaşlat();
      }
      if (hangi === "stdout") stdoutBayt = toplam; else stderrBayt = toplam;
    };
    child.stdout?.on("data", topla("stdout"));
    child.stderr?.on("data", topla("stderr"));

    const sonuçlandır = (): void => {
      if (bitti) return;
      bitti = true;
      clearTimeout(zamanlayıcı);
      clearInterval(kalp);
      if (abortDispose) { try { abortDispose[Symbol.dispose](); } catch { /* yoksay */ } }
      else signal?.removeEventListener("abort", iptalDinleyici);
      const stdout = Buffer.concat(stdoutParçaları, stdoutBayt).toString("utf8");
      const stderr = Buffer.concat(stderrParçaları, stderrBayt);
      const çıktılar = {
        stdout: Buffer.concat(stdoutParçaları, stdoutBayt).subarray(0, CEVAP_ÇIKTI_BAYT).toString("utf8"),
        stderr: stderr.subarray(0, CEVAP_ÇIKTI_BAYT).toString("utf8"),
        stdout_truncated: tamponAşıldı || stdoutBayt > CEVAP_ÇIKTI_BAYT,
        stderr_truncated: stderr.length > CEVAP_ÇIKTI_BAYT,
      };
      const ek = temizlikSonuç !== null && temizlikSonuç.failures.length > 0
        ? { secondary_failures: temizlikSonuç.failures }
        : {};
      if (iptalEdildi || signal?.aborted) {
        resolve({ ok: false, code: "cancelled", reason: "iptal edildi", kayıt: kayıtYap(null, stdout), ...ek });
        return;
      }
      // spawnSync, timeout/ENOBUFS'te status=null verir (sinyalle ölüm): aynı kod raporlanır.
      const kod = tamponAşıldı || zamanAşıldı ? null : sonuçKodu ?? null;
      const neden = procSonuçNedeni({ zamanAşıldı, tamponAşıldı, sinyalli });
      if (başlatmaHatası !== null) {
        resolve({
          ok: false, code: "spawn_failed",
          reason: `${başlatmaHatası} (cmd is one program; pass its arguments in args)`,
          kayıt: kayıtYap(null, ""),
        });
        return;
      }
      resolve({
        ok: true, tool: "reaplus_process_run", summary: `${komut} [${kanal}] kod=${kod}`,
        kayıt: { ...kayıtYap(kod, stdout), ...(neden === undefined ? {} : { neden }), ...çıktılar },
        ...ek,
      });
    };

    const bitir = (çıkışKodu: number | null): void => {
      if (sonuçKodu !== undefined) return;
      sonuçKodu = çıkışKodu;
      // RP-PROC-01: cleanup sürüyorsa zarfı erken döndürme; sonuç gelince sonuçlandır.
      if (temizlik !== null && temizlikSonuç === null) return;
      sonuçlandır();
    };

    // İlk ilerleme gecikmeden: süreç doğdu, koşu başladı.
    ilerlemeGönder("başladı");
    // Spawn hatasında (ENOENT vb.) close negatif/null kod verebilir: null'a normalize edilir.
    child.once("error", (hata: Error) => {
      // pid yoksa surec hic dogmadi; dogmussa bu bir kill/iletisim hatasidir.
      if (child.pid === undefined) başlatmaHatası = hata.message;
      bitir(null);
    });
    child.once("close", (code, signalKod) => {
      if (signalKod !== null && signalKod !== undefined) sinyalli = true;
      bitir(typeof code === "number" && code >= 0 ? code : null);
    });
  });
}

export interface ProcKarşılaştırma {
  ok: true;
  tool: "reaplus_process_compare";
  summary: string;
  details: {
    pipe: { exit_code: number | null; output: string; truncated: boolean; timed_out: boolean };
    pty: { exit_code: number | null; output: string; truncated: boolean; timed_out: boolean };
    same_exit_code: boolean;
    same_text: boolean;
  };
}

/** Console escape sequences and line endings out, so only the text is compared. */
export function düzMetin(çıktı: string): string {
  return çıktı
    .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-_]/g, "")
    .split(/\r?\n/)
    .map((satır) => satır.replace(/\r/g, "").trimEnd())
    .join("\n")
    .trim();
}

// Karşılaştırma: programi once boru, sonra Windows sozde konsolu (ConPTY, reaplus-mem)
// ile kosar. PTY yoksa fark uydurulmaz, capability_unsupported doner.
export async function reaplus_process_compare(
  komut: string,
  args: string[] = [],
  opts: { zaman_aşımı_ms?: number; signal?: AbortSignal } = {},
): Promise<ProcKarşılaştırma | { ok: false; code: string; reason: string }> {
  if (!komut) return { ok: false, code: "capability_unsupported", reason: "komut boş" };
  if (process.platform !== "win32") {
    return { ok: false, code: "capability_unsupported", reason: `PTY capture uses the Windows pseudo console (platform=${process.platform})` };
  }
  const süre = Math.min(60_000, guvenliSureMs(opts.zaman_aşımı_ms, VARSAYILAN_ZAMAN_AŞIMI_MS));
  const pipe = await reaplus_process_run_async(komut, { args, zaman_aşımı_ms: süre, ...(opts.signal ? { signal: opts.signal } : {}) });
  if (!pipe.ok) return { ok: false, code: pipe.code, reason: pipe.reason };
  const pty = await ptyRun({ program: komut, args, timeout_ms: süre }, { timeoutMs: süre + 10_000, ...(opts.signal ? { signal: opts.signal } : {}) });
  if (!pty.ok) return { ok: false, code: pty.code, reason: pty.reason };
  const boru = {
    exit_code: pipe.kayıt.çıkış_kodu,
    output: `${pipe.kayıt.stdout ?? ""}${pipe.kayıt.stderr ?? ""}`,
    truncated: Boolean(pipe.kayıt.stdout_truncated || pipe.kayıt.stderr_truncated),
    timed_out: pipe.kayıt.neden === "timeout",
  };
  // The console adds cursor and title sequences; the reply carries the text.
  const ptyMetni = düzMetin(pty.output);
  const uç = { exit_code: pty.exit_code, output: ptyMetni.slice(0, CEVAP_ÇIKTI_BAYT), truncated: pty.truncated || ptyMetni.length > CEVAP_ÇIKTI_BAYT, timed_out: pty.timed_out };
  const same_exit_code = boru.exit_code === uç.exit_code;
  const same_text = düzMetin(boru.output) === düzMetin(uç.output);
  return {
    ok: true,
    tool: "reaplus_process_compare",
    summary: `${komut}: exit code ${same_exit_code ? "same" : "differs"}, text ${same_text ? "same" : "differs"}`,
    details: { pipe: boru, pty: uç, same_exit_code, same_text },
  };
}

// Yetenek sorgusu: PTY ikilisi gercekten aranir.
export function reaplus_process_caps() {
  const pty = process.platform === "win32" && findRustMem() !== null;
  const kayıt: ProcKaydı = { komut: "caps", args: [], kanal: "pipe", süre_ms: 0, çıkış_kodu: 0, stdout_sha256_kısa: kısaHash(process.platform) };
  return {
    ok: true as const,
    tool: "reaplus_process_caps",
    summary: pty ? "pipe capture and ConPTY comparison available" : "pipe capture only (ConPTY needs Windows and the reaplus-mem binary)",
    kayıt,
    details: {
      platform: process.platform,
      pipe: true,
      pty,
      default_timeout_ms: VARSAYILAN_ZAMAN_AŞIMI_MS,
      max_buffer_bytes: MAX_BUFFER_BYTES,
      max_reply_bytes_per_stream: CEVAP_ÇIKTI_BAYT,
    },
  };
}

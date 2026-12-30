// angr / AFL++ / lldb / cdb koprüleri. Yerlesik test bicimleri (REAVM, REAFZ, REALDB, REATD)
// ResearchProbes'a gider; diger her dosya gercek motora verilir. Motor yoksa sayi uydurulmaz.
import { spawnSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, extname, join, resolve } from "node:path";
import { basOku } from "../basOku.js";
import { reaplus_angr_explore, reaplus_afl_fuzz, reaplus_lldb_script, reaplus_ttd_info } from "./ResearchProbes.js";

const engel = (neden: string) => ({ ok: false as const, code: "capability_unsupported" as const, neden });
const kirp = (s: string) => (s.length > 16_000 ? s.slice(-16_000) : s);

function sihirli(yol: string, sihir: string): boolean {
  try {
    return basOku(yol, sihir.length).toString("latin1") === sihir;
  } catch {
    return false;
  }
}

function kos(bin: string, args: string[], zamanMs: number) {
  const r = spawnSync(bin, args, { encoding: "utf8", timeout: zamanMs, maxBuffer: 16 * 1024 * 1024, windowsHide: true, input: "" });
  return {
    yok: (r.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT",
    zamanAsimi: (r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT",
    kod: r.status,
    cikti: `${r.stdout ?? ""}${r.stderr ?? ""}`,
  };
}

function ilkVar(adaylar: (string | undefined)[], yedek: string): string {
  return adaylar.find((a): a is string => !!a && existsSync(a)) ?? yedek;
}

// ---------------------------------------------------------------- angr
const ANGR_PY = `
import json, sys, logging
logging.disable(logging.CRITICAL)
try:
    import angr
except Exception as e:
    print("REA_JSON" + json.dumps({"missing": str(e)})); sys.exit(0)
path, find, avoid = sys.argv[1], sys.argv[2], sys.argv[3]
p = angr.Project(path, auto_load_libs=False)
sm = p.factory.simulation_manager(p.factory.entry_state())
if find:
    sm.explore(find=int(find, 16), avoid=int(avoid, 16) if avoid else None, n=2000)
else:
    sm.run(n=500)
states = [s for stash in sm.stashes.values() for s in stash]
main = p.loader.main_object
out = {"arch": p.arch.name, "entry": hex(p.entry), "paths": len(states), "pie": bool(main.pic), "image_base": hex(main.min_addr),
       "constraints": sum(len(s.solver.constraints) for s in states),
       "stashes": {k: len(v) for k, v in sm.stashes.items() if v}}
if find:
    out["found"] = bool(sm.found)
    if sm.found:
        out["found_stdin"] = sm.found[0].posix.dumps(0)[:256].hex()
print("REA_JSON" + json.dumps(out))
`;

export function angrExplore(yol: string, sec: { find?: string; avoid?: string; timeout_sec?: number } = {}) {
  if (sihirli(yol, "REAVM\0")) return reaplus_angr_explore(yol);
  if (!existsSync(yol)) return engel(`hedef yok: ${yol}`);
  const python = process.env["REA_ANGR_PYTHON"] ?? (process.platform === "win32" ? "python" : "python3");
  const r = kos(python, ["-I", "-c", ANGR_PY, resolve(yol), sec.find ?? "", sec.avoid ?? ""], (sec.timeout_sec ?? 120) * 1000);
  if (r.yok) return engel(`python bulunamadi: ${python}`);
  if (r.zamanAsimi) return engel("angr zaman asimi (timeout_sec artirin ya da find/avoid verin)");
  const satir = r.cikti.split(/\r?\n/).find((l) => l.startsWith("REA_JSON"));
  if (!satir) return engel(`angr calismadi: ${r.cikti.trim().slice(-600)}`);
  const veri = JSON.parse(satir.slice(8)) as Record<string, unknown>;
  if (veri["missing"]) return engel(`angr kurulu degil (pip install angr): ${String(veri["missing"])}`);
  // angr PIE ikiliyi 0x400000'e yükler; dosya içi ofset verilirse adres tutmaz.
  const note = veri["pie"] === true ? `PIE binary: find/avoid are load addresses (image_base ${String(veri["image_base"])} + file offset)` : undefined;
  return { ok: true as const, arac: "reaplus_angr_explore" as const, engine: "angr", ...veri, ...(note ? { note } : {}) };
}

// ---------------------------------------------------------------- AFL++
/** Seeds may be one file or a folder; AFL++ wants a folder with at least one file. */
export function prepareSeeds(inDir: string, seeds?: string): void {
  mkdirSync(inDir, { recursive: true });
  if (!seeds) writeFileSync(join(inDir, "seed"), "AAAAAAAA\n");
  else if (statSync(seeds).isDirectory()) cpSync(seeds, inDir, { recursive: true });
  else copyFileSync(seeds, join(inDir, basename(seeds)));
  if (readdirSync(inDir).length === 0) throw new Error("seed folder is empty");
}

/** First crashing inputs AFL++ saved, as hex (the work folder is deleted after). */
export function readCrashes(crashDir: string): Array<{ name: string; size: number; input_hex: string }> {
  if (!existsSync(crashDir)) return [];
  return readdirSync(crashDir).filter((n) => n.startsWith("id:") || n.startsWith("id_")).slice(0, 10).map((name) => {
    const data = readFileSync(join(crashDir, name));
    return { name, size: data.length, input_hex: data.subarray(0, 512).toString("hex") };
  });
}

export function aflFuzz(yol: string, sec: { seconds?: number; seeds?: string; args?: string[] } = {}) {
  if (sihirli(yol, "REAFZ\0")) return reaplus_afl_fuzz(yol);
  if (!existsSync(yol)) return engel(`hedef yok: ${yol}`);
  const uzanti = extname(yol).toLowerCase();
  const kaynak = [".c", ".cc", ".cpp"].includes(uzanti);
  if (!kaynak && basOku(yol, 4).toString("latin1") !== "\x7fELF") {
    return engel("AFL++ icin C/C++ kaynagi ya da Linux ELF gerekir (Windows PE desteklenmez)");
  }
  const yerel = !kos("afl-fuzz", ["-h"], 8000).yok;
  if (!yerel && kos("docker", ["image", "inspect", "aflplusplus/aflplusplus", "--format", "ok"], 15000).kod !== 0) {
    return engel("AFL++ yok: afl-fuzz kurun ya da Docker'i acip 'docker pull aflplusplus/aflplusplus' calistirin");
  }
  const saniye = sec.seconds ?? 30;
  const is = mkdtempSync(join(tmpdir(), "rea-afl-"));
  try {
    try {
      prepareSeeds(join(is, "in"), sec.seeds);
    } catch (e) {
      return engel(`seeds okunamadi: ${(e as Error).message}`);
    }
    const ad = kaynak ? `hedef${uzanti}` : "hedef";
    copyFileSync(yol, join(is, ad));
    const derleyici = uzanti === ".c" ? "afl-cc" : "afl-c++";
    const hazirla = kaynak ? `${derleyici} -O1 -o hedef ${ad}` : "chmod +x hedef";
    // Hedef argümanları kabuk metnine girmez; "$@" ile konumsal gider (@@ = girdi dosyası).
    const ekArgs = sec.args ?? [];
    const betik = `cd "$1" && shift && ${hazirla} && AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 timeout ${saniye + 30} afl-fuzz ${kaynak ? "" : "-Q "}-V ${saniye} -i in -o out -- ./hedef "$@"; cat out/default/fuzzer_stats`;
    const r = yerel
      ? kos("sh", ["-c", betik, "sh", is, ...ekArgs], (saniye + 90) * 1000)
      : kos("docker", ["run", "--rm", "--network", "none", "-v", `${is}:/work`, "aflplusplus/aflplusplus", "sh", "-c", betik, "sh", "/work", ...ekArgs], (saniye + 120) * 1000);
    const istatistik = join(is, "out", "default", "fuzzer_stats");
    if (!existsSync(istatistik)) return engel(`AFL++ calismadi: ${r.cikti.trim().slice(-800)}`);
    const deger = (k: string) => Number(new RegExp(`^${k}\\s*:\\s*(\\d+)`, "m").exec(readFileSync(istatistik, "utf8"))?.[1] ?? 0);
    return {
      ok: true as const,
      arac: "reaplus_afl_fuzz" as const,
      engine: yerel ? "afl++" : "afl++ (docker)",
      execs_done: deger("execs_done"),
      crashes: deger("saved_crashes"),
      hangs: deger("saved_hangs"),
      paths_found: deger("corpus_count"),
      crash_inputs: readCrashes(join(is, "out", "default", "crashes")),
    };
  } finally {
    rmSync(is, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- lldb
export function lldbScript(yol: string, betikYol?: string, komutlar?: string) {
  if ((betikYol === undefined) === (komutlar === undefined)) return engel("tam olarak biri gerekli: script (dosya yolu) ya da commands (metin)");
  if (komutlar !== undefined) {
    const dir = mkdtempSync(join(tmpdir(), "rea-lldb-"));
    try {
      writeFileSync(join(dir, "commands.lldb"), komutlar.endsWith("\n") ? komutlar : `${komutlar}\n`);
      return lldbDosya(yol, join(dir, "commands.lldb"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return lldbDosya(yol, betikYol!);
}

function lldbDosya(yol: string, betikYol: string) {
  if (sihirli(yol, "REALDB\0")) return reaplus_lldb_script(yol, betikYol);
  if (!existsSync(yol)) return engel(`hedef yok: ${yol}`);
  if (!existsSync(betikYol)) return engel("betik yok");
  const lldb = process.env["REA_LLDB_PATH"] ?? ilkVar([join(process.env["ProgramFiles"] ?? "", "LLVM", "bin", "lldb.exe")], "lldb");
  const r = kos(lldb, ["--batch", "--no-lldbinit", "-o", `target create "${resolve(yol).replace(/\\/g, "/")}"`, "-s", resolve(betikYol)], 120_000);
  if (r.yok) return engel("lldb bulunamadi (LLVM kurun ya da REA_LLDB_PATH verin)");
  if (r.zamanAsimi) return engel("lldb 120 sn icinde bitmedi");
  if (r.kod !== 0 || !r.cikti.includes("Current executable set to")) return engel(`lldb hedefi acamadi: ${r.cikti.trim().slice(-600)}`);
  return { ok: true as const, arac: "reaplus_lldb_script" as const, engine: `lldb (${basename(lldb)})`, output: kirp(r.cikti) };
}

// ---------------------------------------------------------------- TTD / dump
const TTD_QUERIES = [".echo ===LIFETIME===", "dx @$curprocess.TTD.Lifetime", ".echo ===EVENTS===", "dx -r2 @$curprocess.TTD.Events"];

export function ttdInfo(yol: string, calls?: string) {
  if (sihirli(yol, "REATD\0")) return reaplus_ttd_info(yol);
  if (!existsSync(yol)) return engel(`iz yok: ${yol}`);
  const iz = extname(yol).toLowerCase() === ".run";
  // cdb bir .exe'yi de açıp başlatır; bu araç yalnız iz ve dump okur.
  if (!iz && !sihirli(yol, "MDMP") && !sihirli(yol, "PAGEDU")) return engel("TTD izi (.run) ya da Windows dump (.dmp) gerekir");
  if (calls !== undefined && !/^[\w.]+![\w:*?]+$/.test(calls)) return engel("calls, module!function biciminde olmali");
  if (calls !== undefined && !iz) return engel("calls yalniz .run izinde sorgulanir");
  const pf = process.env["ProgramFiles(x86)"] ?? "";
  const cdb = process.env["REA_CDB_PATH"] ?? ilkVar([join(pf, "Windows Kits", "10", "Debuggers", "x64", "cdb.exe")], "cdb");
  const komutlar = ["lm1m", ...(iz ? TTD_QUERIES : []), ...(calls ? [".echo ===CALLS===", `dx -r2 @$cursession.TTD.Calls("${calls}").Take(100)`] : []), "q"].join(";");
  const r = kos(cdb, ["-z", resolve(yol), "-c", komutlar], 120_000);
  if (r.yok) return engel("cdb bulunamadi (Windows SDK Debugging Tools ya da WinDbg; REA_CDB_PATH)");
  const metin = r.cikti.replace(/\r\n/g, "\n");
  const blok = /command 'lm1m[^\n]*\n([\s\S]*?)\n(?:===LIFETIME===|quit:)/.exec(metin)?.[1] ?? "";
  const modules = blok.split("\n").map((l) => l.trim()).filter((l) => /^[\w.\-]+$/.test(l));
  if (modules.length === 0) return engel(`cdb dosyayi acamadi: ${r.cikti.trim().slice(-600)}`);
  const bolum = (ad: string) => (metin.split(new RegExp(`^===${ad}===$`, "m"))[1] ?? "").split(/^===\w+===$|^quit:/m)[0]!.trim();
  const olaylar = bolum("EVENTS");
  const ttdVar = iz && /MinPosition|MaxPosition/.test(bolum("LIFETIME"));
  return {
    ok: true as const,
    arac: "reaplus_ttd_info" as const,
    engine: "cdb",
    module_count: modules.length,
    modules,
    is_ttd_trace: ttdVar,
    ...(ttdVar
      ? { lifetime: bolum("LIFETIME"), events: kirp(olaylar), ...(calls ? { calls: kirp(bolum("CALLS")) } : {}) }
      : { note: iz ? "this cdb cannot query TTD data: set REA_CDB_PATH to the cdb.exe that ships with WinDbg" : "a crash dump has no time-travel data; use reaplus_dump_triage for the analysis" }),
  };
}

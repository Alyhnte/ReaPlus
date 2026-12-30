// angr / AFL++ / lldb / cdb koprüleri. Yerlesik test bicimleri (REAVM, REAFZ, REALDB, REATD)
// ResearchProbes'a gider; diger her dosya gercek motora verilir. Motor yoksa sayi uydurulmaz.
import { spawnSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
out = {"arch": p.arch.name, "entry": hex(p.entry), "paths": len(states),
       "constraints": sum(len(s.solver.constraints) for s in states),
       "stashes": {k: len(v) for k, v in sm.stashes.items() if v}}
if find and sm.found:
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
  return { ok: true as const, arac: "reaplus_angr_explore" as const, engine: "angr", ...veri };
}

// ---------------------------------------------------------------- AFL++
export function aflFuzz(yol: string, sec: { seconds?: number; seeds?: string } = {}) {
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
    mkdirSync(join(is, "in"));
    if (sec.seeds) cpSync(sec.seeds, join(is, "in"), { recursive: true });
    else writeFileSync(join(is, "in", "seed"), "AAAAAAAA\n");
    const ad = kaynak ? `hedef${uzanti}` : "hedef";
    copyFileSync(yol, join(is, ad));
    const derleyici = uzanti === ".c" ? "afl-cc" : "afl-c++";
    const hazirla = kaynak ? `${derleyici} -O1 -o hedef ${ad}` : "chmod +x hedef";
    const betik = `cd "$1" && ${hazirla} && AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 timeout ${saniye + 30} afl-fuzz ${kaynak ? "" : "-Q "}-V ${saniye} -i in -o out -- ./hedef; cat out/default/fuzzer_stats`;
    const r = yerel
      ? kos("sh", ["-c", betik, "sh", is], (saniye + 90) * 1000)
      : kos("docker", ["run", "--rm", "--network", "none", "-v", `${is}:/work`, "aflplusplus/aflplusplus", "sh", "-c", betik, "sh", "/work"], (saniye + 120) * 1000);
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
    };
  } finally {
    rmSync(is, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- lldb
export function lldbScript(yol: string, betikYol: string) {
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
export function ttdInfo(yol: string) {
  if (sihirli(yol, "REATD\0")) return reaplus_ttd_info(yol);
  if (!existsSync(yol)) return engel(`iz yok: ${yol}`);
  const pf = process.env["ProgramFiles(x86)"] ?? "";
  const cdb = process.env["REA_CDB_PATH"] ?? ilkVar([join(pf, "Windows Kits", "10", "Debuggers", "x64", "cdb.exe")], "cdb");
  const r = kos(cdb, ["-z", resolve(yol), "-c", "lm1m;q"], 120_000);
  if (r.yok) return engel("cdb bulunamadi (Windows SDK Debugging Tools ya da WinDbg; REA_CDB_PATH)");
  const blok = /command 'lm1m;q'\r?\n([\s\S]*?)\r?\nquit:/.exec(r.cikti)?.[1] ?? "";
  const modules = blok.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^[\w.\-]+$/.test(l));
  if (modules.length === 0) return engel(`cdb dosyayi acamadi: ${r.cikti.trim().slice(-600)}`);
  return { ok: true as const, arac: "reaplus_ttd_info" as const, engine: "cdb", module_count: modules.length, modules };
}

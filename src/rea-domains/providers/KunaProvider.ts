// Kuna (caller-installed static analysis engine) capability probe.
// Honest by design: absent binary => kurulu:false with an install hint;
// present binary => version banner read from `--version` stdout. No
// analysis is faked through this probe.
import { basOku } from "../basOku.js";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";

export const KUNA_TOOLS = ["reaplus_kuna_caps", "reaplus_kuna_selection"] as const;

/** REA_KUNA_BIN env first, then PATH `kuna` (only if it actually runs). */
export function kunaYolu(env: NodeJS.ProcessEnv = process.env): string | null {
  const aday = (env.REA_KUNA_BIN ?? "").trim();
  if (aday) return existsSync(aday) ? aday : null;
  try {
    execFileSync("kuna", ["--version"], { stdio: "ignore", timeout: 10_000 });
    return "kuna";
  } catch {
    return null;
  }
}

export function reaplus_kuna_caps() {
  const yol = kunaYolu();
  if (!yol) {
    return {
      ok: true as const, arac: "reaplus_kuna_caps", kurulu: false, yol: null, surum: null,
      neden: "REA_KUNA_BIN tanımlı değil ve PATH'te çalışan kuna yok; Kuna caller-installed bir motordur",
    };
  }
  try {
    const args = ["--version"];
    const out = yol.endsWith(".js")
      ? execFileSync(process.execPath, [yol, ...args], { encoding: "utf8", timeout: 15_000 })
      : execFileSync(yol, args, { encoding: "utf8", timeout: 15_000 });
    return {
      ok: true as const, arac: "reaplus_kuna_caps", kurulu: true, yol, surum: out.trim().split("\n")[0] ?? null, neden: "",
    };
  } catch (e) {
    return {
      ok: true as const, arac: "reaplus_kuna_caps", kurulu: false, yol, surum: null,
      neden: `kuna --version çalışmadı: ${e instanceof Error ? e.message : String(e)}`,
    };
  }
}

// WP-33-D: motor secimi (karar mantigi; analiz kosusu YOK). Kuna yalniz PE
// hedefinde secilir iddiasiyla sunulur; diger turlerde undecided doner.
export function reaplus_kuna_selection(hedefYol: string, env: NodeJS.ProcessEnv = process.env) {
  const yol = kunaYolu(env);
  const kurulu = yol !== null;
  let hedef_turu: "pe" | "elf" | "unknown" = "unknown";
  if (hedefYol && existsSync(hedefYol)) {
    try {
      const bas = basOku(hedefYol, 4);
      if (bas[0] === 0x4d && bas[1] === 0x5a) hedef_turu = "pe";
      else if (bas[0] === 0x7f && bas[1] === 0x45 && bas[2] === 0x4c && bas[3] === 0x46) hedef_turu = "elf";
    } catch { hedef_turu = "unknown"; }
  }
  let secilen: "kuna" | "fallback" | "undecided";
  let neden: string;
  if (!kurulu) {
    secilen = "fallback";
    neden = "Kuna kurulu degil (REA_KUNA_BIN/PATH); PE hedefinde yedek motor Ghidra araclaridir";
  } else if (hedef_turu === "pe") {
    secilen = "kuna";
    neden = "Kuna kurulu ve hedef PE; secim kuna";
  } else {
    secilen = "undecided";
    neden = `Kuna kurulu ama hedef turu ${hedef_turu}; bu secici yalniz PE icin karar verir, format destegi iddia edilmez`;
  }
  return {
    ok: true as const, arac: "reaplus_kuna_selection" as const, kurulu, yol,
    hedef: hedefYol, hedef_turu, secilen,
    fallback_engine: secilen === "fallback" ? "ghidra" : null,
    neden,
  };
}

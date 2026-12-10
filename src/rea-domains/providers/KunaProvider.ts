// Kuna (caller-installed static analysis engine) capability probe.
// Honest by design: absent binary => kurulu:false with an install hint;
// present binary => version banner read from `--version` stdout. No
// analysis is faked through this probe.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";

export const KUNA_TOOLS = ["rea_kuna_caps"] as const;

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

export function rea_kuna_caps() {
  const yol = kunaYolu();
  if (!yol) {
    return {
      ok: true as const, arac: "rea_kuna_caps", kurulu: false, yol: null, surum: null,
      neden: "REA_KUNA_BIN tanımlı değil ve PATH'te çalışan kuna yok; Kuna caller-installed bir motordur",
    };
  }
  try {
    const args = ["--version"];
    const out = yol.endsWith(".js")
      ? execFileSync(process.execPath, [yol, ...args], { encoding: "utf8", timeout: 15_000 })
      : execFileSync(yol, args, { encoding: "utf8", timeout: 15_000 });
    return {
      ok: true as const, arac: "rea_kuna_caps", kurulu: true, yol, surum: out.trim().split("\n")[0] ?? null, neden: "",
    };
  } catch (e) {
    return {
      ok: true as const, arac: "rea_kuna_caps", kurulu: false, yol, surum: null,
      neden: `kuna --version çalışmadı: ${e instanceof Error ? e.message : String(e)}`,
    };
  }
}

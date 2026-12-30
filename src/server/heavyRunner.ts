import { fork, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// Uzun surebilen, disariya surec acan arac aileleri.
const AGIR = /^reaplus_(ghidra|jadx|apktool|ida|r2|cutter|kuna|managed|macho|unpack|adb|flutter|go|pcap|angr|afl|lldb|ttd)_/;

export function agirMi(ad: string): boolean {
  return process.env["REA_HEAVY_CHILD"] !== "1" && process.env["REA_WORKERS"] !== "0" && AGIR.test(ad);
}

export function isciIleKos(ad: string, args: unknown, signal?: AbortSignal): Promise<unknown> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error("iptal edildi"));
    const cocuk = fork(fileURLToPath(new URL("./heavyWorker.js", import.meta.url)), [], {
      env: { ...process.env, REA_HEAVY_CHILD: "1" },
      // stdout MCP kanali degildir; alt surecin ciktisi protokole karismaz.
      stdio: ["ignore", "ignore", "inherit", "ipc"],
    });
    let bitti = false;
    const bitir = (is: () => void): void => {
      if (bitti) return;
      bitti = true;
      signal?.removeEventListener("abort", iptal);
      is();
    };
    const iptal = (): void =>
      bitir(() => {
        if (process.platform === "win32" && cocuk.pid) spawnSync("taskkill", ["/PID", String(cocuk.pid), "/T", "/F"], { timeout: 3000 });
        else cocuk.kill("SIGKILL");
        reject(new Error("iptal edildi"));
      });
    signal?.addEventListener("abort", iptal, { once: true });
    cocuk.once("message", (m: { json?: string; hata?: string }) =>
      bitir(() => (m.hata !== undefined ? reject(new Error(m.hata)) : resolve(m.json === undefined ? undefined : JSON.parse(m.json)))),
    );
    cocuk.once("error", (e) => bitir(() => reject(e)));
    cocuk.once("exit", (kod) => bitir(() => reject(new Error(`arac alt sureci sonuc vermeden cikti (${kod})`))));
    cocuk.send({ ad, args }, (e) => {
      if (e) bitir(() => reject(e));
    });
  });
}

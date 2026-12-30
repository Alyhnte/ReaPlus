// setup.sh ve uretilen setup.ps1: Node eksik/eskiyse kurar. Kurucular (brew, curl, winget) sahtedir.
import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const kok = dirname(dirname(fileURLToPath(import.meta.url)));
const gecici = mkdtempSync(join(tmpdir(), "rea-setup-"));
after(() => rmSync(gecici, { recursive: true, force: true }));
const win = process.platform === "win32";
const sh = win ? "C:/Program Files/Git/usr/bin/sh.exe" : "/bin/sh";
const posix = (p) => (win ? p.replace(/\\/g, "/").replace(/^(\w):/, (_, d) => `/${d.toLowerCase()}`) : p);
const betik = (yol, govde) => { writeFileSync(yol, `#!/bin/sh\n${govde}\n`); chmodSync(yol, 0o755); };
// node taklidi: surumu durum dosyasindan okur, setup.mjs calistirilinca argumanlari yazar.
const nodeTaklidi = (durum) => `if [ "$1" = "-p" ]; then cat "${durum}"; else shift; echo "sihirbaz $*"; fi`;

function ortam(ad) {
  const d = join(gecici, ad), bin = join(d, "bin"), ev = join(d, "home");
  mkdirSync(bin, { recursive: true });
  mkdirSync(ev, { recursive: true });
  const durum = posix(join(d, "surum"));
  writeFileSync(join(d, "surum"), "20\n");
  betik(join(bin, "node"), nodeTaklidi(durum));
  betik(join(bin, "curl"), `while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
case "$url" in */setup.mjs) echo "// sahte" > "$out" ;; *) cp "${posix(d)}/sunucu/\${url##*/}" "$out" ;; esac`);
  return { d, bin, ev, durum };
}
const kos = (o) => spawnSync(sh, ["-c", `PATH="${posix(o.bin)}:/usr/bin:/bin"; export PATH; sh "${posix(join(kok, "setup.sh"))}" --yes`], {
  encoding: "utf8", timeout: 60_000, env: { ...process.env, HOME: posix(o.ev) },
});

describe("setup.sh", { skip: existsSync(sh) ? false : "sh yok" }, () => {
  it("eski Node'u brew ile yukseltir, sonra sihirbazi calistirir", () => {
    const o = ortam("brew");
    betik(join(o.bin, "brew"), `echo "brew $*" >> "${posix(o.d)}/brew.log"; echo 26 > "${o.durum}"`);
    const r = kos(o);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /sihirbaz --yes/);
    assert.match(readFileSync(join(o.d, "brew.log"), "utf8"), /install node/);
  });

  it("ozet tutmazsa hicbir sey kurmaz", () => {
    const o = ortam("ozet");
    betik(join(o.bin, "uname"), `[ "$1" = "-s" ] && echo Linux || echo x86_64`);
    mkdirSync(join(o.d, "sunucu"));
    writeFileSync(join(o.d, "sunucu", "SHASUMS256.txt"), `${"0".repeat(64)}  node-v26.0.0-linux-x64.tar.gz\n`);
    writeFileSync(join(o.d, "sunucu", "node-v26.0.0-linux-x64.tar.gz"), "bozuk");
    const r = kos(o);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /Checksum mismatch/);
    assert.equal(existsSync(join(o.ev, ".local", "share", "rea-plus", "node")), false);
  });
});

describe("setup.ps1", { skip: win ? false : "yalniz Windows" }, () => {
  it("eski Node varsa winget ile LTS yukseltir", () => {
    const paket = spawnSync(process.execPath, [join(kok, "scripts", "setup-paketle.mjs")], { encoding: "utf8", timeout: 60_000 });
    assert.equal(paket.status, 0, paket.stderr);
    const d = join(gecici, "ps");
    mkdirSync(d);
    copyFileSync(join(kok, "dist-release", "setup.ps1"), join(d, "setup.ps1"));
    writeFileSync(join(d, "setup.mjs"), 'console.log("sihirbaz", process.argv.slice(2).join(" "));\n');
    writeFileSync(join(d, "node.cmd"), "@echo v20.0.0\r\n");
    writeFileSync(join(d, "winget.cmd"), `@echo %*>>"${join(d, "winget.log")}"\r\n`);
    const env = { ...process.env, PATHEXT: ".CMD;.EXE" };
    for (const k of Object.keys(env)) if (k.toUpperCase() === "PATH") delete env[k];
    env.Path = [d, join(process.env.SystemRoot, "System32")].join(delimiter);
    const r = spawnSync(join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", join(d, "setup.ps1"), "--list"], { encoding: "utf8", timeout: 60_000, env });
    assert.ok(existsSync(join(d, "winget.log")), `status=${r.status}\n${r.stdout}\n${r.stderr}`);
    assert.match(readFileSync(join(d, "winget.log"), "utf8"), /upgrade -e --id OpenJS\.NodeJS\.LTS/, r.stderr);
  });
});

// Which analysis engines are installed here: env override, PATH and well-known
// locations. Finding an engine never runs it; only `versions: true` does.
import { execFileSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { delimiter, join } from "node:path";

type Platform = "win32" | "linux" | "darwin";

export interface EngineSpec {
  id: string;
  env?: string;
  /** What the env variable holds (default: the executable itself). */
  envKind?: "file" | "dir" | "url";
  /** Paths below an env directory that prove the install. */
  inDir?: string[];
  bins?: string[];
  versionArgs?: string[];
  pythonModule?: string;
  nodeModule?: string;
  wellKnown?: () => string[];
  url: string;
  install: Record<Platform, string>;
}

const all = (cmd: string): Record<Platform, string> => ({ win32: cmd, linux: cmd, darwin: cmd });
const per = (win32: string, linux: string, darwin: string): Record<Platform, string> => ({ win32, linux, darwin });
const programFiles = (...tail: string[]) =>
  [process.env["ProgramFiles"], process.env["ProgramFiles(x86)"]].filter((d): d is string => !!d).map((d) => join(d, ...tail));
const download = (url: string) => all(`download from ${url}`);
const tool = (id: string, env: string | undefined, bins: string[], url: string, install: Record<Platform, string>, extra: Partial<EngineSpec> = {}): EngineSpec => ({
  id,
  ...(env ? { env } : {}),
  bins,
  url,
  install,
  versionArgs: ["--version"],
  ...extra,
});

export const ENGINES: readonly EngineSpec[] = [
  tool("adb", "REA_ADB_BIN", ["adb"], "https://developer.android.com/tools/releases/platform-tools", per("winget install Google.PlatformTools", "sudo apt install adb", "brew install android-platform-tools"), { versionArgs: ["version"] }),
  tool("afl", undefined, ["afl-fuzz"], "https://github.com/AFLplusplus/AFLplusplus", per("AFL++ needs Linux (use WSL: sudo apt install afl++)", "sudo apt install afl++", "brew install afl++"), { versionArgs: ["-h"] }),
  tool("angr", "REA_ANGR_PYTHON", [], "https://angr.io", all("pip install angr"), { pythonModule: "angr" }),
  tool("apktool", "REA_APKTOOL_BIN", ["apktool"], "https://apktool.org", per("download from https://apktool.org", "sudo apt install apktool", "brew install apktool")),
  tool("binwalk", "REA_BINWALK_BIN", ["binwalk"], "https://github.com/ReFirmLabs/binwalk", per("cargo install binwalk", "sudo apt install binwalk", "brew install binwalk"), { versionArgs: ["-h"] }),
  tool("blutter", "REA_BLUTTER_BIN", ["blutter"], "https://github.com/worawit/blutter", download("https://github.com/worawit/blutter")),
  tool("cdb", "REA_CDB_PATH", ["cdb"], "https://learn.microsoft.com/windows-hardware/drivers/debugger/", all("Windows SDK: install Debugging Tools for Windows (or set CDB_DIR)"), {
    versionArgs: ["-version"],
    wellKnown: () => [process.env["CDB_DIR"], ...programFiles("Windows Kits", "10", "Debuggers")].filter((d): d is string => !!d).flatMap((d) => ["x64", "x86", "arm64"].map((a) => join(d, a, "cdb.exe"))),
  }),
  tool("cutter", undefined, ["rizin", "cutter"], "https://cutter.re", per("winget install Rizin.Cutter", "sudo apt install rizin", "brew install rizin")),
  tool("docker", undefined, ["docker"], "https://docs.docker.com/get-docker/", download("https://docs.docker.com/get-docker/")),
  tool("dot", undefined, ["dot"], "https://graphviz.org/download/", per("winget install Graphviz.Graphviz", "sudo apt install graphviz", "brew install graphviz"), { versionArgs: ["-V"] }),
  tool("dotnet", undefined, ["dotnet"], "https://dotnet.microsoft.com/download", per("winget install Microsoft.DotNet.SDK.8", "sudo apt install dotnet-sdk-8.0", "brew install dotnet")),
  tool("floss", "REA_FLOSS_BIN", ["floss"], "https://github.com/mandiant/flare-floss", download("https://github.com/mandiant/flare-floss/releases")),
  tool("frida", undefined, ["frida"], "https://frida.re", all("npm install frida (or pip install frida-tools)"), { nodeModule: "frida" }),
  tool("gcc", undefined, ["gcc"], "https://gcc.gnu.org", per("winget install MSYS2.MSYS2", "sudo apt install gcc", "xcode-select --install")),
  tool("gdb", undefined, ["gdb"], "https://sourceware.org/gdb/", per("winget install MSYS2.MSYS2", "sudo apt install gdb", "brew install gdb")),
  tool("ghidra", "REA_GHIDRA_DIR", ["analyzeHeadless"], "https://github.com/NationalSecurityAgency/ghidra/releases", download("https://github.com/NationalSecurityAgency/ghidra/releases (needs Java 17+)"), { envKind: "dir", inDir: ["support/analyzeHeadless", "support/analyzeHeadless.bat"], versionArgs: [] }),
  tool("goresym", "REA_GORESYM_BIN", ["GoReSym"], "https://github.com/mandiant/GoReSym", download("https://github.com/mandiant/GoReSym/releases")),
  tool("hopper", "REA_HOPPER_PATH", ["hopper"], "https://www.hopperapp.com", download("https://www.hopperapp.com"), { versionArgs: [] }),
  tool("ida", "REA_IDA_PATH", ["ida64", "idat64", "ida"], "https://hex-rays.com", download("https://hex-rays.com (licensed)"), { versionArgs: [] }),
  tool("il2cppdumper", "REA_IL2CPPDUMPER_BIN", ["Il2CppDumper"], "https://github.com/Perfare/Il2CppDumper", download("https://github.com/Perfare/Il2CppDumper/releases"), { versionArgs: [] }),
  tool("ilspy", "REA_ILSPYCMD_BIN", ["ilspycmd"], "https://github.com/icsharpcode/ILSpy", all("dotnet tool install -g ilspycmd")),
  tool("jadx", "REA_JADX_BIN", ["jadx"], "https://github.com/skylot/jadx", per("winget install Skylot.jadx", "sudo apt install jadx", "brew install jadx")),
  tool("java", undefined, ["java"], "https://adoptium.net/temurin/releases", per("winget install EclipseAdoptium.Temurin.21.JDK", "sudo apt install openjdk-21-jdk", "brew install --cask temurin"), { versionArgs: ["-version"] }),
  tool("jeb", "REA_JEB_MCP_URL", [], "https://www.pnfsoftware.com", download("https://www.pnfsoftware.com (licensed)"), { envKind: "url" }),
  tool("lldb", "REA_LLDB_PATH", ["lldb"], "https://lldb.llvm.org", per("winget install LLVM.LLVM", "sudo apt install lldb", "xcode-select --install")),
  tool("python", undefined, ["python3", "python"], "https://www.python.org/downloads/", per("winget install Python.Python.3.12", "sudo apt install python3", "brew install python")),
  tool("r2", "REA_R2_BIN", ["radare2", "r2"], "https://github.com/radareorg/radare2/releases", per("winget install radare2", "sudo apt install radare2", "brew install radare2"), { versionArgs: ["-v"] }),
  tool("tshark", "REA_TSHARK_PATH", ["tshark"], "https://www.wireshark.org", per("winget install WiresharkFoundation.Wireshark", "sudo apt install tshark", "brew install wireshark"), { wellKnown: () => programFiles("Wireshark", "tshark.exe") }),
  tool("unblob", undefined, ["unblob"], "https://unblob.org", all("pip install unblob (Linux/macOS)")),
  tool("upx", "REA_UPX_BIN", ["upx"], "https://upx.github.io", per("winget install UPX.UPX", "sudo apt install upx-ucl", "brew install upx")),
  tool("wabt", "REA_WABT_BIN", ["wasm2wat"], "https://github.com/WebAssembly/wabt/releases", per("download from https://github.com/WebAssembly/wabt/releases", "sudo apt install wabt", "brew install wabt")),
  tool("x64dbg", "X64DBG_DIR", ["x64dbg", "headless"], "https://x64dbg.com", download("https://github.com/x64dbg/x64dbg/releases"), {
    envKind: "dir",
    inDir: ["x64/x64dbg.exe", "x64/headless.exe", "release/x64/x64dbg.exe", "release/x64/headless.exe", "x32/x32dbg.exe"],
    versionArgs: [],
    wellKnown: () => (process.env["USERPROFILE"] ? [join(process.env["USERPROFILE"], "Tools", "x64dbg", "x64", "x64dbg.exe")] : []),
  }),
  tool("yara", "REA_YARA_BIN", ["yr", "yara"], "https://github.com/VirusTotal/yara-x/releases", per("winget install VirusTotal.YARA-X", "sudo apt install yara", "brew install yara-x")),
];

const ALIASES: Record<string, string> = {
  radare2: "r2", rizin: "cutter", yr: "yara", "yara-x": "yara", wasm2wat: "wabt", graphviz: "dot", "afl-fuzz": "afl", "afl++": "afl",
  analyzeheadless: "ghidra", idapro: "ida", ilspycmd: "ilspy", "x32dbg": "x64dbg", tshark: "tshark", wireshark: "tshark", python3: "python",
};

export function findEngine(name: string): EngineSpec | undefined {
  const key = name.trim().toLowerCase();
  const id = ALIASES[key] ?? key;
  return ENGINES.find((e) => e.id === id || e.env === name.trim());
}

const isFile = (p: string) => {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
};

/** PATH lookup without spawning anything. */
export function whichBin(name: string): string | null {
  const exts = process.platform === "win32" ? ["", ...(process.env["PATHEXT"] ?? ".EXE;.CMD;.BAT").split(";")] : [""];
  for (const dir of (process.env["PATH"] ?? "").split(delimiter).filter(Boolean)) {
    for (const ext of exts) {
      // A bare name is not executable on Windows.
      if (process.platform === "win32" && !ext && !/\.\w+$/.test(name)) continue;
      const candidate = join(dir, name + ext.toLowerCase());
      if (isFile(candidate)) return candidate;
    }
  }
  return null;
}

function run(file: string, args: string[]): { ok: boolean; output: string } {
  try {
    const shell = /\.(cmd|bat)$/i.test(file);
    // Batch wrappers need a shell; the arguments are the fixed version flags above.
    const output = execFileSync(shell ? [`"${file}"`, ...args].join(" ") : file, shell ? [] : args, { shell, timeout: 10_000, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    return { ok: true, output };
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string };
    return { ok: false, output: `${err.stdout ?? ""}${err.stderr ?? ""}` };
  }
}

export interface EngineStatus {
  id: string;
  installed: boolean;
  path: string | null;
  source: "env" | "path" | "well-known" | "module" | null;
  env: string | null;
  version?: string;
  note?: string;
  install?: string;
}

export function installHint(spec: EngineSpec, platform: string = process.platform): string {
  return spec.install[platform === "win32" || platform === "darwin" ? platform : "linux"];
}

export function probeEngine(spec: EngineSpec, withVersion = false): EngineStatus {
  const status: EngineStatus = { id: spec.id, installed: false, path: null, source: null, env: spec.env ?? null };
  const found = (path: string, source: EngineStatus["source"]) => Object.assign(status, { installed: true, path, source });
  const value = spec.env ? process.env[spec.env]?.trim() : undefined;
  if (value) {
    if (spec.pythonModule) {
      // handled with the module check below
    } else if (spec.envKind === "url") found(value, "env");
    else if (spec.envKind === "dir") {
      const hit = spec.inDir?.map((t) => join(value, t)).find(isFile);
      if (hit) found(hit, "env");
      else status.note = `${spec.env} is set but holds no ${spec.id} install`;
    } else if (existsSync(value)) found(value, "env");
    else status.note = `${spec.env} points to a missing file`;
  }
  if (!status.installed) {
    for (const bin of spec.bins ?? []) {
      const hit = whichBin(bin);
      if (hit) { found(hit, "path"); break; }
    }
  }
  if (!status.installed) {
    const hit = spec.wellKnown?.().find(isFile);
    if (hit) found(hit, "well-known");
  }
  if (!status.installed && spec.nodeModule) {
    try {
      found(createRequire(import.meta.url).resolve(spec.nodeModule), "module");
    } catch {
      /* optional module absent */
    }
  }
  if (spec.pythonModule) {
    // A Python package can only be confirmed by asking the interpreter.
    const python = value || whichBin("python3") || whichBin("python");
    if (python && withVersion) {
      const r = run(python, ["-I", "-c", `import importlib.metadata as m;print(m.version("${spec.pythonModule}"))`]);
      if (r.ok) Object.assign(found(python, value ? "env" : "path"), { version: r.output.trim() });
      else status.note = `${spec.pythonModule} is not importable by ${python}`;
    } else if (value && existsSync(value)) found(value, "env");
    else status.note = `call with versions: true to check the Python package ${spec.pythonModule}`;
  }
  if (withVersion && status.installed && !status.version && status.source !== "module" && spec.envKind !== "url" && spec.versionArgs?.length && status.path) {
    const line = run(status.path, spec.versionArgs).output.split(/\r?\n/).map((l) => l.trim()).find((l) => /\d+\.\d+/.test(l));
    if (line) status.version = line.slice(0, 160);
  }
  if (!status.installed) status.install = installHint(spec);
  return status;
}

export const isInstalled = (name: string): boolean => {
  const spec = findEngine(name);
  return spec ? probeEngine(spec).installed : whichBin(name) !== null;
};

export const installedEngines = (): string[] => ENGINES.filter((e) => probeEngine(e).installed).map((e) => e.id);

export function reaplus_doctor_probe(input: { engines?: string[] | undefined; versions?: boolean | undefined } = {}) {
  const unknown = (input.engines ?? []).filter((n) => !findEngine(n));
  if (unknown.length) {
    return { ok: false as const, code: "invalid_input", reason: `unknown engine: ${unknown.join(", ")} (known: ${ENGINES.map((e) => e.id).join(", ")})` };
  }
  const specs = input.engines?.length ? [...new Set(input.engines.map((n) => findEngine(n)!))] : ENGINES;
  const engines = specs.map((s) => probeEngine(s, input.versions === true));
  const installed = engines.filter((e) => e.installed).map((e) => e.id);
  const missing = engines.filter((e) => !e.installed).map((e) => e.id);
  return {
    ok: true as const,
    tool: "reaplus_doctor_probe" as const,
    summary: `${installed.length}/${engines.length} engine(s) found`,
    details: { platform: process.platform, engines, installed, missing },
  };
}

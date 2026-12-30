/**
 * Bridge to the `reaplus-mem` Rust program: `reaplus-mem <command>`, one JSON request on
 * stdin, one JSON reply on stdout. See docs/RUST-BELLEK-PLANI.md.
 * A missing binary or a broken reply is reported as a failure, never as success.
 */
import { spawn } from "node:child_process";
import { statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export type RustMemCode =
  | "invalid_argument"
  | "capability_unsupported"
  | "not_found"
  | "access_denied"
  | "read_failed"
  | "os_error";

export interface RustMemFailure {
  ok: false;
  code: RustMemCode;
  reason: string;
}

export type RustMemResult<T> = ({ ok: true } & T) | RustMemFailure;

export interface RustMemOptions {
  /** Kill the program after this long. Default 30 s. */
  timeoutMs?: number;
  signal?: AbortSignal;
}

const MAX_OUTPUT = 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;
/** The same depth from src/ and dist/: rea-domains/memory is two levels below. */
const PACKAGE_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const BUILD_HINT = "build it with `cargo build --release` in rust/reaplus-mem, or set REA_MEM_PATH";

function fail(code: RustMemCode, reason: string): RustMemFailure {
  return { ok: false, code, reason };
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * REA_MEM_PATH, when set, is the only candidate: a wrong value must not silently
 * run some other binary. Otherwise the cargo release directory, then bin/.
 */
export function findRustMem(): string | null {
  const override = process.env.REA_MEM_PATH;
  if (override) return isFile(override) ? override : null;
  const name = process.platform === "win32" ? "reaplus-mem.exe" : "reaplus-mem";
  const candidates = [join(PACKAGE_ROOT, "rust", "reaplus-mem", "target", "release", name), join(PACKAGE_ROOT, "bin", name)];
  return candidates.find(isFile) ?? null;
}

function parseReply<T>(text: string, exitCode: number | null, stderr: string): RustMemResult<T> {
  let reply: unknown;
  try {
    reply = JSON.parse(text);
  } catch {
    reply = undefined;
  }
  if (typeof reply === "object" && reply !== null) {
    const r = reply as { ok?: unknown; code?: unknown; reason?: unknown };
    if (r.ok === false && typeof r.code === "string") {
      return fail(r.code as RustMemCode, typeof r.reason === "string" ? r.reason : "");
    }
    if (r.ok === true && exitCode === 0) return reply as { ok: true } & T;
  }
  const detail = stderr.trim().slice(0, 500);
  return fail("os_error", `reaplus-mem gave no valid reply (exit code ${exitCode})${detail ? `: ${detail}` : ""}`);
}

function call<T>(command: string, request: object, options: RustMemOptions = {}): Promise<RustMemResult<T>> {
  const { signal, timeoutMs = DEFAULT_TIMEOUT_MS } = options;
  if (signal?.aborted) return Promise.resolve(fail("os_error", "aborted before reaplus-mem started"));

  const input = JSON.stringify(request);
  if (Buffer.byteLength(input) > MAX_OUTPUT) return Promise.resolve(fail("invalid_argument", "request exceeds 1 MiB"));

  const binary = findRustMem();
  if (!binary) {
    const where = process.env.REA_MEM_PATH ? `REA_MEM_PATH is not a file: ${process.env.REA_MEM_PATH}` : "reaplus-mem binary not found";
    return Promise.resolve(fail("capability_unsupported", `${where}; ${BUILD_HINT}`));
  }
  // A JavaScript stand-in (REA_MEM_PATH) runs under this Node; Windows cannot spawn it directly.
  const script = /\.[cm]?js$/i.test(binary);
  const file = script ? process.execPath : binary;
  const args = script ? [binary, command] : [command];

  const spawnFailure = (e: NodeJS.ErrnoException) => {
    const code = e.code === "ENOENT" ? "capability_unsupported" : e.code === "EACCES" || e.code === "EPERM" ? "access_denied" : "os_error";
    return fail(code, `cannot run reaplus-mem: ${e.message}; ${BUILD_HINT}`);
  };

  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(file, args, { shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    } catch (e) {
      resolve(spawnFailure(e as NodeJS.ErrnoException));
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let stderr = "";
    let settled = false;

    const done = (result: RustMemResult<T>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      resolve(result);
    };
    const stop = (reason: string) => {
      child.kill("SIGKILL");
      child.stdout.destroy();
      child.stderr.destroy();
      done(fail("os_error", reason));
    };
    const onAbort = () => stop("aborted; reaplus-mem was killed");
    const timer = setTimeout(() => stop(`reaplus-mem timed out after ${timeoutMs} ms and was killed`), timeoutMs);
    signal?.addEventListener("abort", onAbort, { once: true });

    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      // +2: the newline reaplus-mem prints after a reply of exactly 1 MiB.
      if (size > MAX_OUTPUT + 2) stop("reaplus-mem output exceeds 1 MiB");
      else chunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderr.length < 4096) stderr += chunk.toString("utf8");
    });
    child.on("error", (e) => done(spawnFailure(e)));
    child.on("close", (exitCode) => done(parseReply<T>(Buffer.concat(chunks).toString("utf8"), exitCode, stderr)));
    // The program may exit without reading its input; the reply decides the outcome.
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
}

/** Addresses are "0x.." strings and bytes are hex strings throughout. */
export interface MemoryRegion {
  base: string;
  size: number;
  protect: string;
  type: "image" | "mapped" | "private";
  guard?: boolean;
}

export interface DumpModule {
  name: string;
  base: string;
  size: number;
}

export interface ProcessModule extends DumpModule {
  path: string;
}

export interface Matches {
  matches: string[];
  truncated: boolean;
}

export interface ScanMatches extends Matches {
  scanned_bytes: number;
  skipped_bytes: number;
}

export interface PointerChain {
  /** Set when the chain starts inside a module (a static address). */
  base: { module: string; offset: number } | null;
  address: string;
  offsets: number[];
}

export interface DumpInfo {
  modules: DumpModule[];
  threads: number;
  regions: number;
  bytes: number;
  arch: string;
}

export function regions(args: { pid: number }, options?: RustMemOptions) {
  return call<{ regions: MemoryRegion[]; truncated: boolean }>("regions", args, options);
}

export function modules(args: { pid: number }, options?: RustMemOptions) {
  return call<{ modules: ProcessModule[]; truncated: boolean }>("modules", args, options);
}

/** `length` is at most 64 KiB; the reply is shorter when the range runs into unreadable memory. */
export function read(
  args: { pid: number; address: string; length: number; as?: "hex" | "strings"; min_len?: number },
  options?: RustMemOptions,
) {
  return call<{ address: string; hex?: string; strings?: { address: string; encoding: string; text: string }[]; length: number }>("read", args, options);
}

/** Bytes to look for: `pattern`, or `value` with `type`. */
export interface Needle {
  pattern?: string;
  value?: number | string;
  type?: "i32" | "u32" | "i64" | "u64" | "f32" | "f64" | "utf8" | "utf16";
}

export interface ProcessRow {
  pid: number;
  parent_pid: number;
  name: string;
  threads: number;
  /** Null when the process refuses the query (protected or another user's). */
  path: string | null;
  arch: "x64" | "x86" | null;
}

export function processes(args: { name?: string; limit?: number } = {}, options?: RustMemOptions) {
  return call<{ processes: ProcessRow[]; total: number; truncated: boolean }>("processes", args, options);
}

/** Start at `address` or module+offset/export, then dereference once per offset and add it. */
export function resolve(
  args: { pid: number; address?: string; module?: string; offset?: number; export?: string; offsets?: number[] },
  options?: RustMemOptions,
) {
  return call<{ address: string; module: DumpModule | null; steps: string[] }>("resolve", args, options);
}

export interface DiffEntry {
  address: string;
  value: string;
  previous?: string;
}

/** Stateless: pass the returned entries back as `previous` to narrow them. */
export function scanDiff(
  args: {
    pid: number;
    type: "i32" | "u32" | "i64" | "u64" | "f32" | "f64";
    address?: string;
    length?: number;
    addresses?: string[];
    previous?: { address: string; value: string }[];
    mode?: "changed" | "unchanged" | "increased" | "decreased";
    tolerance?: number;
    limit?: number;
  },
  options?: RustMemOptions,
) {
  return call<{ mode: string; type: string; entries: DiffEntry[]; unreadable: number; truncated: boolean }>("scan-diff", args, options);
}

export function ptyRun(args: { program: string; args?: string[]; timeout_ms?: number }, options?: RustMemOptions) {
  return call<{ exit_code: number | null; output: string; truncated: boolean; timed_out: boolean }>("pty-run", args, options);
}

/** Nothing is sent to reaplus-mem unless `onay` is exactly `true`. */
export function dumpCreate(
  args: { pid: number; path: string; full?: boolean; overwrite?: boolean; onay?: boolean },
  options?: RustMemOptions,
): Promise<RustMemResult<{ path: string; pid: number; name: string; bytes: number; full: boolean }>> {
  if (args.onay !== true) return Promise.resolve(fail("invalid_argument", "dump create requires onay:true"));
  if (isOwnProcess(args.pid)) {
    return Promise.resolve(fail("access_denied", "refusing to dump the MCP server process or its parent"));
  }
  process.stderr.write(`[rea-plus] memory dump requested: pid=${args.pid} path=${args.path}\n`);
  return call("dump-create", { ...args }, options);
}

/** `addresses` narrows an earlier result instead of sweeping memory again. */
export function scan(
  args: Needle & { pid: number; protect?: string; module?: string; addresses?: string[]; tolerance?: number; limit?: number },
  options?: RustMemOptions,
) {
  return call<ScanMatches>("scan", args, options);
}

export function pointers(args: { pid: number; address: string; depth?: number; max_offset?: number; limit?: number }, options?: RustMemOptions) {
  return call<{ chains: PointerChain[]; truncated: boolean }>("pointers", args, options);
}

export function dumpInfo(args: { path: string }, options?: RustMemOptions) {
  return call<DumpInfo>("dump-info", args, options);
}

export function dumpScan(args: Needle & { path: string; limit?: number }, options?: RustMemOptions) {
  return call<Matches>("dump-scan", args, options);
}

/**
 * True when `pid` opens this process or its parent. Windows ignores the two low
 * bits of a process id in OpenProcess, so pid+1..pid+3 name the same process.
 */
function isOwnProcess(pid: number): boolean {
  const key = (n: number) => (process.platform === "win32" ? n >>> 2 : n);
  return key(pid) === key(process.pid) || key(pid) === key(process.ppid);
}

/** Nothing is sent to reaplus-mem unless `onay` is exactly `true`. */
export function write(
  args: { pid: number; address: string; hex: string; onay?: boolean },
  options?: RustMemOptions,
): Promise<RustMemResult<{ address: string; old: string; new: string }>> {
  if (args.onay !== true) return Promise.resolve(fail("invalid_argument", "write requires onay:true"));
  if (isOwnProcess(args.pid)) {
    return Promise.resolve(fail("access_denied", "refusing to write into the MCP server process or its parent"));
  }
  // Denetim izi: baytlar degil yalniz hedef, adres ve uzunluk; stdout MCP kanali oldugu icin stderr.
  process.stderr.write(`[rea-plus] memory write requested: pid=${args.pid} address=${args.address} length=${args.hex.replace(/\s/g, "").length / 2}\n`);
  return call("write", { pid: args.pid, address: args.address, hex: args.hex, onay: true }, options);
}

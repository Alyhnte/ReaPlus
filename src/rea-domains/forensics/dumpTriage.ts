// Crash dump triage with the Windows debugger: !analyze -v, the faulting stack
// and modules. The dump is only read; no symbol server unless asked.
import { execFile } from "node:child_process";
import { mkdtempSync, openSync, readSync, closeSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveCdbExe } from "../../conduit-core/engines/cdb.js";
import { fail } from "./evidenceIo.js";

const SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols";

function magic(path: string): string {
  const fd = openSync(path, "r");
  try {
    const b = Buffer.alloc(8);
    readSync(fd, b, 0, 8, 0);
    return b.toString("latin1");
  } finally {
    closeSync(fd);
  }
}

const section = (out: string, label: string, max: number) => {
  const m = new RegExp(`^${label}:[^\\n]*\\n((?:[^\\n]+\\n){0,${max}})`, "m").exec(out);
  return m ? m[1]!.split("\n").map((l) => l.trimEnd()).filter(Boolean) : [];
};
const field = (out: string, label: string) => new RegExp(`^\\s*${label}:\\s*(.+)$`, "m").exec(out)?.[1]?.trim() ?? null;

export function parseAnalyze(out: string) {
  const text = out.replace(/\r\n/g, "\n");
  const code = /ExceptionCode:\s*([0-9a-f]+)(?:\s*\(([^)]*)\))?/i.exec(text);
  return {
    exception_code: code ? `0x${code[1]!.toLowerCase()}` : null,
    exception_name: code?.[2] ?? null,
    exception_address: field(text, "ExceptionAddress"),
    bugcheck_code: field(text, "BUGCHECK_CODE"),
    process_name: field(text, "PROCESS_NAME"),
    module_name: field(text, "MODULE_NAME"),
    image_name: field(text, "IMAGE_NAME"),
    symbol_name: field(text, "SYMBOL_NAME"),
    failure_bucket: field(text, "FAILURE_BUCKET_ID"),
    stack: section(text, "STACK_TEXT", 40),
  };
}

export async function reaplus_dump_triage(input: { path: string; symbols?: string | undefined; symbol_server?: boolean | undefined; timeout_ms?: number | undefined }) {
  let kind: string;
  try {
    if (!statSync(input.path).isFile()) return fail("dump is not a file");
    kind = magic(input.path);
  } catch (e) {
    return fail(`dump could not be read: ${(e as Error).message}`);
  }
  if (!/^(MDMP|PAGEDU|PAGEDUMP)/.test(kind)) return fail("not a Windows dump (MDMP or kernel PAGEDUMP header expected)");
  if (input.symbols && /[;"*]/.test(input.symbols)) return fail("symbols must be one local folder");
  let cdb: string;
  try {
    cdb = await resolveCdbExe("x64");
  } catch (e) {
    return fail((e as Error).message, "engine_unavailable");
  }
  const work = mkdtempSync(join(tmpdir(), "rea-dump-"));
  try {
    const symbols = input.symbol_server ? `srv*${join(tmpdir(), "rea-symbols")}*${SYMBOL_SERVER}` : input.symbols || work;
    // -sins ignores _NT_SYMBOL_PATH, so nothing is downloaded behind the caller's back.
    const args = ["-z", input.path, "-sins", "-y", symbols, "-c", ".ecxr; !analyze -v; .echo ===STACK===; .ecxr; kn 40; .echo ===MODULES===; lm; q"];
    const timeout = Math.min(Math.max(10_000, Math.trunc(input.timeout_ms ?? 180_000)), 600_000);
    const out = await new Promise<string>((resolve, reject) => {
      const child = execFile(cdb, args, { timeout, maxBuffer: 16 * 1024 * 1024, windowsHide: true }, (error, stdout) => {
        if (error && !stdout.includes("===MODULES===")) reject(new Error(error.killed ? `cdb timed out after ${timeout} ms` : `cdb failed: ${error.message}`));
        else resolve(stdout);
      });
      child.stdin?.end();
    });
    const analysis = parseAnalyze(out);
    // Without symbols !analyze fills these with placeholders that look like facts.
    const noSymbols = /WRONG_SYMBOLS/.test(analysis.failure_bucket ?? "");
    if (noSymbols) Object.assign(analysis, { bugcheck_code: null, process_name: null, module_name: null, image_name: null, symbol_name: null, failure_bucket: null, stack: [] });
    // The markers also appear inside cdb's echo of the command line: match whole lines.
    const after = (marker: string) => (out.replace(/\r\n/g, "\n").split(new RegExp(`^===${marker}===$`, "m"))[1] ?? "").split(/^===\w+===$|^quit:/m)[0]!.split("\n").map((l) => l.trimEnd()).filter(Boolean);
    const stack = after("STACK").slice(0, 60);
    const modules = after("MODULES").filter((l) => /^[0-9a-f`]{8,}\s+[0-9a-f`]{8,}\s/i.test(l)).map((l) => l.split(/\s+/)[2]!).slice(0, 300);
    return {
      ok: true as const,
      tool: "reaplus_dump_triage" as const,
      summary: `${analysis.exception_name ?? analysis.exception_code ?? (analysis.bugcheck_code ? `bugcheck ${analysis.bugcheck_code}` : "no exception recorded")}${analysis.failure_bucket ? `; ${analysis.failure_bucket}` : ""}; ${modules.length} module(s)`,
      details: {
        ...analysis,
        current_stack: stack,
        modules,
        symbols_from_server: input.symbol_server === true,
        ...(noSymbols ? { note: "symbols are missing: pass symbols (local folder) or symbol_server: true for bucket and module names" } : {}),
        output_tail: out.length > 8000 ? out.slice(-8000) : out,
      },
    };
  } catch (e) {
    return fail((e as Error).message, "engine_error");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

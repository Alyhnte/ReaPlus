/**
 * Module, export and symbol lookup on a live debug session, one branch per
 * engine. Used by debug_modules, debug_watch and explain.
 */
import { CdbError } from "./engines/cdb.js";
import { FridaError } from "./engines/frida.js";
import type { LiveDebugEngine } from "./engines/registry.js";

export interface LiveModule {
  name: string;
  base: string;
  size: number;
  path: string | null;
}

export interface LiveExport {
  name: string;
  address: string;
}

export interface LiveSymbol {
  address: string;
  module: string | null;
  offset: string | null;
  symbol: string | null;
}

const SAFE_NAME = /^[0-9A-Za-z_.$@?*-]{1,200}$/;

function hex(value: string): string {
  return `0x${BigInt(value.startsWith("0x") ? value : `0x${value.replace(/`/g, "")}`).toString(16)}`;
}

function record(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

function text(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

export async function listModules(engine: LiveDebugEngine, sessionId: string): Promise<LiveModule[]> {
  switch (engine.id) {
    case "cdb":
      return engine.listModules(sessionId);
    case "frida":
      return engine.callAgent<LiveModule[]>(sessionId, "listModules", []);
    case "x64dbg": {
      const raw = record(await engine.bridgeCall(sessionId, "analysis.getModules", {}));
      const rows = Array.isArray(raw.modules) ? raw.modules : [];
      return rows.map((row) => {
        const rec = record(row);
        return {
          name: text(rec.name) ?? "",
          base: text(rec.base) ?? "0x0",
          size: Number(text(rec.size) ?? 0),
          path: text(rec.path),
        };
      });
    }
  }
}

function moduleStem(name: string): string {
  // cdb turns every other character of a file name into "_".
  return name.replace(/\.(exe|dll|sys)$/i, "").replace(/[^0-9A-Za-z_]/g, "_").toLowerCase();
}

async function cdbModuleName(engine: LiveDebugEngine & { id: "cdb" }, sessionId: string, wanted: string): Promise<string> {
  const modules = await engine.listModules(sessionId);
  const stem = moduleStem(wanted);
  const found = modules.find((row) => moduleStem(row.name) === stem);
  if (found === undefined) {
    throw new CdbError("invalid_argument", `module not loaded: ${wanted}`);
  }
  return found.name;
}

export async function listExports(
  engine: LiveDebugEngine,
  sessionId: string,
  moduleName: string,
  filter: string,
  limit: number,
): Promise<{ module: string; total: number; exports: LiveExport[] }> {
  switch (engine.id) {
    case "cdb": {
      const pattern = filter === "" ? "*" : filter;
      if (!SAFE_NAME.test(pattern)) {
        throw new CdbError("invalid_argument", "filter may hold letters, digits, _ . $ @ ? * and -");
      }
      const name = await cdbModuleName(engine, sessionId, moduleName);
      const body = await engine.debuggerCommand(sessionId, `x ${name}!${pattern}`);
      const rows: LiveExport[] = [];
      for (const line of body.split("\n")) {
        const match = /^\s*([0-9a-fA-F`]{8,17})\s+[^!\s]+!(\S+)/.exec(line);
        if (match?.[1] !== undefined && match[2] !== undefined) {
          rows.push({ name: match[2], address: hex(match[1]) });
        }
      }
      return { module: name, total: rows.length, exports: rows.slice(0, limit) };
    }
    case "frida":
      return engine.callAgent(sessionId, "listExports", [moduleName, filter, limit]);
    case "x64dbg": {
      const raw = record(
        await engine.bridgeCall(sessionId, "analysis.moduleExports", { module: moduleName, filter, limit }),
      );
      return {
        module: text(raw.module) ?? moduleName,
        total: typeof raw.total === "number" ? raw.total : 0,
        exports: Array.isArray(raw.exports) ? (raw.exports as LiveExport[]) : [],
      };
    }
  }
}

/** `module!export` to an address. */
export async function resolveSymbol(
  engine: LiveDebugEngine,
  sessionId: string,
  expression: string,
): Promise<{ address: string }> {
  const bang = expression.indexOf("!");
  const moduleName = expression.slice(0, bang);
  const name = expression.slice(bang + 1);
  if (bang <= 0 || name === "") {
    throw new CdbError("invalid_argument", "symbol must look like module!name");
  }
  switch (engine.id) {
    case "cdb": {
      if (!SAFE_NAME.test(name)) {
        throw new CdbError("invalid_argument", "symbol name has unsupported characters");
      }
      const stem = await cdbModuleName(engine, sessionId, moduleName);
      const body = await engine.debuggerCommand(sessionId, `? ${stem}!${name}`);
      const match = /=\s*([0-9a-fA-F`]{4,})/.exec(body);
      if (match?.[1] === undefined) {
        throw new CdbError("invalid_argument", `cdb could not resolve ${expression}`, { excerpt: body.slice(0, 300) });
      }
      return { address: hex(match[1]) };
    }
    case "frida":
      return engine.callAgent(sessionId, "resolveSymbol", [expression]);
    case "x64dbg": {
      const raw = record(await engine.bridgeCall(sessionId, "analysis.resolve", { expression }));
      const address = text(raw.address);
      if (address === null) {
        throw new FridaError("invalid_argument", `could not resolve ${expression}`);
      }
      return { address };
    }
  }
}

export async function symbolAt(engine: LiveDebugEngine, sessionId: string, address: string): Promise<LiveSymbol> {
  switch (engine.id) {
    case "cdb": {
      const at = hex(address);
      const body = await engine.debuggerCommand(sessionId, `.printf "[%y]\\n", ${at}`);
      // `%y` prints `module!name+0x1c (00007ff6`...)` or just the number.
      const match = /\[\s*([^\[\]\s(!]+)!(.+?)\s*\([0-9a-fA-F`]+\)\s*\]/.exec(body);
      const modules = await engine.listModules(sessionId);
      const value = BigInt(at);
      const owner = modules.find((row) => value >= BigInt(row.base) && value < BigInt(row.base) + BigInt(row.size));
      return {
        address: at,
        module: owner?.name ?? null,
        offset: owner === undefined ? null : `0x${(value - BigInt(owner.base)).toString(16)}`,
        symbol:
          match?.[1] !== undefined && match[2] !== undefined
            ? `${match[1]}!${match[2]}`
            : owner === undefined
              ? null
              : `${owner.name}+0x${(value - BigInt(owner.base)).toString(16)}`,
      };
    }
    case "frida": {
      const found = await engine.callAgent<LiveSymbol>(sessionId, "symbolAt", [address]);
      return found.symbol === null && found.module !== null
        ? { ...found, symbol: `${found.module}+${found.offset ?? "0x0"}` }
        : found;
    }
    case "x64dbg": {
      const raw = record(await engine.bridgeCall(sessionId, "analysis.symbolAt", { address }));
      return {
        address: text(raw.address) ?? address,
        module: text(raw.module),
        offset: text(raw.offset),
        symbol: text(raw.symbol),
      };
    }
  }
}

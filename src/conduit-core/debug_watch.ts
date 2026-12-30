/**
 * "Who writes this address": a hardware data breakpoint that records its hits
 * and resumes by itself. cdb and x64dbg stop on each hit and are resumed here;
 * frida records inside the target and never stops it.
 */
import { resolveSymbol, symbolAt } from "./debug_symbols.js";
import { CdbError } from "./engines/cdb.js";
import type { LiveDebugEngine } from "./engines/registry.js";

export interface WatchOptions {
  address: string | number;
  size: 1 | 2 | 4 | 8;
  access: "write" | "readwrite";
  maxHits: number;
  timeoutMs: number;
}

export interface WatchHit {
  /** Instruction after the one that touched the address (data breakpoints trap late). */
  ip: string;
  symbol: string | null;
  thread_id: number | null;
  value_hex: string | null;
  frames: Array<{ address: string; function?: string | null; module?: string | null }>;
}

export interface WatchReport {
  address: string;
  size: number;
  access: string;
  hits: WatchHit[];
  total_hits: number;
  /** hit_limit, timeout, exited, or other_stop. */
  ended: string;
  target_state: string;
}

async function numeric(engine: LiveDebugEngine, sessionId: string, value: string | number): Promise<string> {
  if (typeof value === "number") return `0x${value.toString(16)}`;
  const trimmed = value.trim();
  if (/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(trimmed)) return `0x${BigInt(trimmed).toString(16)}`;
  if (trimmed.includes("!")) return (await resolveSymbol(engine, sessionId, trimmed)).address;
  throw new CdbError("invalid_argument", "address must be hex, decimal or module!export");
}

export async function watchAddress(engine: LiveDebugEngine, sessionId: string, opts: WatchOptions): Promise<WatchReport> {
  const address = await numeric(engine, sessionId, opts.address);
  if (BigInt(address) % BigInt(opts.size) !== 0n) {
    throw new CdbError("invalid_argument", `a ${opts.size}-byte watch needs an address aligned to ${opts.size}`);
  }
  const base = { address, size: opts.size, access: opts.access };
  if (engine.id === "frida") {
    return { ...base, ...(await fridaWatch(engine, sessionId, address, opts)) };
  }
  const type = opts.access === "write" ? "hardware_write" : "hardware_access";
  // Debug registers are set from a stopped target.
  if ((await engine.state(sessionId)).state === "running") await engine.pause(sessionId);
  const set = await engine.setBreakpoint(sessionId, { address, type, size: opts.size });
  const hits: WatchHit[] = [];
  const deadline = Date.now() + opts.timeoutMs;
  let ended = "timeout";
  let targetState = "running";
  try {
    while (hits.length < opts.maxHits) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const stop = await engine.continue_(sessionId, remaining);
      if (stop.reason === "running") break;
      if (stop.reason === "exited") {
        ended = "exited";
        targetState = "terminated";
        break;
      }
      if (stop.reason !== "breakpoint") {
        ended = "other_stop";
        targetState = "paused";
        break;
      }
      hits.push(await describeHit(engine, sessionId, stop.address, address, opts.size));
      if (hits.length === opts.maxHits) ended = "hit_limit";
    }
  } finally {
    if (targetState !== "terminated") {
      // A breakpoint can only be removed from a stopped target.
      const wasRunning = targetState === "running" && (await engine.state(sessionId)).state === "running";
      if (wasRunning) await engine.pause(sessionId);
      await engine.removeBreakpoint(sessionId, set.address);
      if (targetState === "running") await engine.continueNoWait(sessionId);
    }
  }
  return { ...base, hits, total_hits: hits.length, ended, target_state: targetState };
}

async function describeHit(
  engine: LiveDebugEngine,
  sessionId: string,
  ip: string,
  address: string,
  size: number,
): Promise<WatchHit> {
  const stack = await engine.callStack(sessionId, 16);
  let value: string | null = null;
  if (engine.id === "cdb") {
    const body = await engine.debuggerCommand(sessionId, `db ${address} L${size.toString(16)}`);
    const bytes = /^\s*[0-9a-fA-F`]{8,17}\s+((?:[0-9a-fA-F]{2}[ -])+)/m.exec(body)?.[1];
    value = bytes === undefined ? null : bytes.replace(/[ -]/g, "").toLowerCase();
  } else if (engine.id === "x64dbg") {
    const raw = (await engine.bridgeCall(sessionId, "memory.read", { address, size })) as { hex?: unknown };
    value = typeof raw.hex === "string" ? raw.hex : null;
  }
  return {
    ip,
    symbol: (await symbolAt(engine, sessionId, ip)).symbol,
    thread_id: stack.threadId,
    value_hex: value,
    frames: stack.frames.map((frame) => ({
      address: frame.address,
      ...(frame.function !== undefined ? { function: frame.function } : {}),
      ...(frame.module !== undefined ? { module: frame.module } : {}),
    })),
  };
}

async function fridaWatch(
  engine: LiveDebugEngine & { id: "frida" },
  sessionId: string,
  address: string,
  opts: WatchOptions,
): Promise<Pick<WatchReport, "hits" | "total_hits" | "ended" | "target_state">> {
  const armed = await engine.callAgent<{ slot: number }>(sessionId, "watch", [address, opts.size, opts.access, opts.maxHits]);
  const deadline = Date.now() + opts.timeoutMs;
  let ended = "timeout";
  let targetState = "running";
  await engine.continueNoWait(sessionId);
  for (;;) {
    if (!engine.isOpen(sessionId)) {
      return { hits: [], total_hits: 0, ended: "exited", target_state: "terminated" };
    }
    const seen = await engine.callAgent<{ hits: unknown[] }>(sessionId, "watchResult", [armed.slot]);
    if (seen.hits.length >= opts.maxHits) {
      ended = "hit_limit";
      break;
    }
    if ((await engine.state(sessionId)).state !== "running") {
      ended = "other_stop";
      targetState = "paused";
      break;
    }
    if (Date.now() >= deadline) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  const result = await engine.callAgent<{ hits: WatchHit[]; seen: number }>(sessionId, "unwatch", [armed.slot]);
  const hits = result.hits.map((hit) => ({
    ip: hit.ip,
    symbol: hit.symbol,
    thread_id: hit.thread_id,
    value_hex: hit.value_hex,
    frames: hit.frames.map((frame) => ({ address: frame.address, function: frame.function, module: frame.module })),
  }));
  return { hits, total_hits: result.seen, ended, target_state: targetState };
}

import { cdbEngine, type CdbEngine } from "./cdb.js";
import { fridaEngine, type FridaEngine } from "./frida.js";
import { x64dbgEngine, type X64dbgEngine } from "./x64dbg.js";
import type { DebugEngineId } from "./types.js";

/** Registered debug-engine instances, keyed by id. */
export type LiveDebugEngine = X64dbgEngine | CdbEngine | FridaEngine;

const debugEngines = {
  x64dbg: x64dbgEngine,
  cdb: cdbEngine,
  frida: fridaEngine,
} as const satisfies Record<DebugEngineId, LiveDebugEngine>;

export function getDebugEngine(id: DebugEngineId): LiveDebugEngine {
  switch (id) {
    case "x64dbg":
      return debugEngines.x64dbg;
    case "cdb":
      return debugEngines.cdb;
    case "frida":
      return debugEngines.frida;
    default: {
      const unreachable: never = id;
      return unreachable;
    }
  }
}

/** One teardown failure: which engine and why. Nothing is silently dropped. */
export type EngineCleanupFailure = { owner: DebugEngineId; cause: string };

/** Teardown of every registered debug engine; all failures are returned. */
export async function closeRegisteredDebugEngines(
  sessionId: string,
  engines: Record<DebugEngineId, Pick<LiveDebugEngine, "close">> = debugEngines,
): Promise<EngineCleanupFailure[]> {
  const failures: EngineCleanupFailure[] = [];
  for (const [id, engine] of Object.entries(engines) as Array<[DebugEngineId, Pick<LiveDebugEngine, "close">]>) {
    try {
      await engine.close(sessionId);
    } catch (error) {
      failures.push({
        owner: id,
        cause: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return failures;
}

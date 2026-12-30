import type { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

import { symbolAt } from "./debug_symbols.js";
import { disassemble as disassembleDebug, instructionPointer, readMemory } from "./dynamic_tools.js";
import { explainRegion, type ExplainInsn } from "./explain.js";
import { radare2Engine } from "./engines/radare2.js";
import { getDebugEngine, type LiveDebugEngine } from "./engines/registry.js";
import { engineKind, isDebugEngineId } from "./engines/types.js";
import { checkPrerequisites } from "./prereq.js";
import { registry } from "./registry.js";

type ToolContent = { type: "text"; text: string };
type ToolResult = { content: ToolContent[]; isError?: boolean };

function jsonResult(value: unknown, isError = false): ToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(value) }],
    ...(isError ? { isError: true } : {}),
  };
}

const sessionIdSchema = z.uuid().describe("Application session id. Not an MCP protocol session.");
const confirmSchema = z
  .boolean()
  .optional()
  .describe("Required only when explain itself disassembles a live debug session. Pasted instructions skip this.");

const insnSchema = z.object({
  address: z.string().optional(),
  opcode: z.string().optional(),
  mnemonic: z.string().optional(),
  operands: z.string().optional(),
  type: z.string().optional(),
  jump: z.string().optional(),
  fail: z.string().optional(),
  comment: z.string().optional(),
});

function confirmation(tool: string, session_id: string, engine: string, detail: Record<string, unknown>): ToolResult {
  return jsonResult(
    {
      error: "confirmation_required",
      tool,
      session_id,
      engine,
      action: "explain",
      message: "Onay gerekli. Bu çağrı hata ayıklayıcıya ulaşmadı. Aynı çağrıyı confirm:true ile tekrarlayın.",
      detail,
    },
    true,
  );
}

/** Address the CPU would read the call target from, or the target itself. */
function callOperand(row: { address: string; bytes: string; operands: string }): { direct?: bigint; slot?: bigint } {
  const operands = row.operands.replace(/`/g, "");
  // cdb annotates the effective address: [app+0xb2d0 (00007ff6...)]
  const annotated = /\(([0-9a-fA-F]{8,16})\)/.exec(operands)?.[1];
  if (annotated !== undefined) {
    const value = BigInt(`0x${annotated}`);
    return operands.includes("[") ? { slot: value } : { direct: value };
  }
  const relative = /\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|[0-9]+)\]/i.exec(operands);
  if (relative?.[2] !== undefined && row.bytes.length > 0) {
    const next = BigInt(row.address) + BigInt(row.bytes.length / 2);
    const delta = BigInt(relative[2]);
    return { slot: relative[1] === "-" ? next - delta : next + delta };
  }
  // x64dbg writes a segment before the bracket: qword ptr ds:[0x...]
  const plain = /^(?:qword ptr |dword ptr )?(?:[cdes]s:)?(\[)?\s*(0x[0-9a-fA-F]+)\s*\]?$/i.exec(operands.trim());
  if (plain?.[2] !== undefined) {
    return plain[1] === undefined ? { direct: BigInt(plain[2]) } : { slot: BigInt(plain[2]) };
  }
  return {};
}

const VOLATILE_REGISTER = /^(?:[re]?ax|[re]?cx|[re]?dx|r8|r9|r10|r11)$/i;

/** For `call reg`: the earlier `mov reg, [slot]` in the window that loaded it, if nothing replaced it since. */
function loadedFrom<T extends { mnemonic: string; operands: string }>(rows: T[], index: number): T | null {
  const register = rows[index]?.operands.trim() ?? "";
  if (!/^(?:[re][a-z]{2}|r\d{1,2})$/i.test(register)) return null;
  for (let i = index - 1; i >= 0; i -= 1) {
    const row = rows[i] as T;
    const mnemonic = row.mnemonic.toLowerCase();
    if (mnemonic === "call" && VOLATILE_REGISTER.test(register)) return null;
    const comma = row.operands.indexOf(",");
    if (comma < 0 || row.operands.slice(0, comma).trim().toLowerCase() !== register.toLowerCase()) continue;
    const source = row.operands.slice(comma + 1).trim();
    return mnemonic === "mov" && source.includes("[") ? { ...row, operands: source } : null;
  }
  return null;
}

/** module!name for each call in the window, keyed by instruction address. */
async function callSymbols(
  engine: LiveDebugEngine,
  sessionId: string,
  rows: Array<{ address: string; bytes: string; mnemonic: string; operands: string }>,
): Promise<Map<string, string>> {
  const names = new Map<string, string>();
  for (const [index, row] of rows.entries()) {
    if (row.mnemonic.toLowerCase() !== "call") continue;
    try {
      const found = callOperand(loadedFrom(rows, index) ?? row);
      let target = found.direct;
      if (found.slot !== undefined) {
        const memory = await readMemory(engine, sessionId, `0x${found.slot.toString(16)}`, 8);
        target = BigInt(`0x${(memory.hex.match(/../g) ?? []).reverse().join("")}`);
      }
      if (target === undefined) continue;
      const symbol = (await symbolAt(engine, sessionId, `0x${target.toString(16)}`)).symbol;
      if (symbol !== null) names.set(row.address, symbol);
    } catch {
      // An unreadable or unresolved target simply stays unnamed.
    }
  }
  return names;
}

async function instructionsFromSession(
  sessionId: string,
  confirm: boolean | undefined,
  address: string | undefined,
  count: number,
): Promise<{ source: string; instructions: ExplainInsn[] } | ToolResult> {
  const session = registry.get(sessionId);
  if (session === undefined) {
    return jsonResult({ error: "session_not_found", tool: "explain", session_id: sessionId }, true);
  }
  if (!isDebugEngineId(session.engine)) {
    if (session.engine !== "radare2") {
      return jsonResult(
        {
          error: "capability_unsupported",
          tool: "explain",
          session_id: sessionId,
          engine: session.engine,
          detail: `explain needs radare2 or a debug session; this session is ${session.engine} (${engineKind(session.engine)})`,
        },
        true,
      );
    }
    const result = await radare2Engine.disassemble(sessionId, {
      ...(address !== undefined ? { address } : {}),
      count,
    });
    return {
      source: "radare2",
      instructions: result.ops.map((op) => ({
        address: op.address,
        opcode: op.opcode,
        type: op.type,
        ...(op.jump !== undefined ? { jump: op.jump } : {}),
        ...(op.fail !== undefined ? { fail: op.fail } : {}),
      })),
    };
  }
  if (confirm !== true) {
    return confirmation("explain", sessionId, session.engine, { address: address ?? "cip", count });
  }
  const engine: LiveDebugEngine = getDebugEngine(session.engine);
  const at = address ?? (await instructionPointer(engine, sessionId));
  const rows = await disassembleDebug(engine, sessionId, at, count);
  const names = await callSymbols(engine, sessionId, rows);
  return {
    source: engine.id,
    instructions: rows.map((row) => ({
      ...(names.has(row.address) ? { comment: names.get(row.address) as string } : {}),
      address: row.address,
      mnemonic: row.mnemonic,
      operands: row.operands,
      opcode: `${row.mnemonic} ${row.operands}`.trim(),
    })),
  };
}

/**
 * Turkish assembly reading, and a prerequisite report with download hints.
 * explain does not touch a debugger when the caller passes instructions.
 */
export function registerGuideTools(server: McpServer): void {
  server.registerTool(
    "explain",
    {
      description:
        "Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. " +
        "Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. " +
        "Call this when the user asks what the assembly means.",
      inputSchema: z.object({
        session_id: sessionIdSchema.optional(),
        confirm: confirmSchema,
        address: z.union([z.string(), z.number()]).optional().describe("Address to disassemble when instructions are omitted."),
        count: z.number().int().min(1).max(32).optional().describe("How many instructions to read (default 16)."),
        instructions: z.array(insnSchema).max(64).optional().describe("Already fetched ops. When set, the debugger is not called."),
      }),
    },
    async ({ session_id, confirm, address, count, instructions }) => {
      try {
        const limit = count ?? 16;
        let source = "verilen_komutlar";
        let rows: ExplainInsn[] = instructions ?? [];
        if (rows.length === 0) {
          if (session_id === undefined) {
            return jsonResult(
              { error: "invalid_argument", tool: "explain", detail: "instructions or session_id is required" },
              true,
            );
          }
          const fetched = await instructionsFromSession(
            session_id,
            confirm,
            address === undefined ? undefined : String(address),
            limit,
          );
          if ("content" in fetched) {
            return fetched;
          }
          source = fetched.source;
          rows = fetched.instructions;
        }
        if (rows.length === 0) {
          return jsonResult({ error: "engine_error", tool: "explain", detail: "disassembly returned no instructions" }, true);
        }
        const usable = rows.filter((row) => (row.opcode ?? row.mnemonic ?? "").trim() !== "");
        if (usable.length === 0) {
          return jsonResult(
            { error: "invalid_argument", tool: "explain", detail: "each instruction needs opcode or mnemonic" },
            true,
          );
        }
        return jsonResult({ kaynak: source, ...explainRegion(usable) });
      } catch (error) {
        const code =
          error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : "engine_error";
        return jsonResult(
          {
            error: code,
            tool: "explain",
            ...(session_id !== undefined ? { session_id } : {}),
            detail: error instanceof Error ? error.message : String(error),
          },
          true,
        );
      }
    },
  );

  server.registerTool(
    "prerequisites",
    {
      description:
        "Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). " +
        "Missing ones include a download URL and where to put the files. The bridge does not download them. " +
        "Call this when a tool is missing or before choosing an engine.",
      inputSchema: z.object({}),
    },
    async () => jsonResult(await checkPrerequisites()),
  );
}

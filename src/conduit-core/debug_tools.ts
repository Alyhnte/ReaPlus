import type { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

import { CdbError } from "./engines/cdb.js";
import { FridaError } from "./engines/frida.js";
import { getDebugEngine, type LiveDebugEngine } from "./engines/registry.js";
import { engineKind, isDebugEngineId } from "./engines/types.js";
import { X64dbgError } from "./engines/x64dbg.js";
import { registry, type DebugSession } from "./registry.js";
import { watchAddress } from "./debug_watch.js";
import { clearCheckpoints } from "./snapshots.js";
import { listExports, listModules, resolveSymbol, symbolAt } from "./debug_symbols.js";
import { applyWorkspaceRoot, WorkspaceRootError } from "../server/workspaceRoot.js";

type ToolContent = { type: "text"; text: string };

function jsonResult(value: unknown, isError = false): { content: ToolContent[]; isError?: boolean } {
  return {
    content: [{ type: "text", text: JSON.stringify(value) }],
    ...(isError ? { isError: true } : {}),
  };
}

const sessionIdSchema = z.uuid().describe("Application session id. Not an MCP protocol session.");

/** Hex string ("0x..."), decimal string, x64dbg symbol/expression, or a plain number. */
const addressSchema = z
  .union([z.string(), z.number()])
  .describe('Breakpoint address as hex ("0x140001000"), decimal, or x64dbg expression ("entry", "cip").');

type DebugGate =
  | { session: DebugSession; engine: LiveDebugEngine; error?: undefined }
  | { session?: undefined; engine?: undefined; error: ReturnType<typeof jsonResult> };

/**
 * Debug-tool precondition: the session must exist and belong to a debug
 * engine that has a registered instance. Static sessions and debug ids
 * without an adapter are capability errors, never stubs.
 */
function requireDebugSession(session_id: string, tool: string): DebugGate {
  const session = registry.get(session_id);
  if (session === undefined) {
    return { error: jsonResult({ error: "session_not_found", tool, session_id }, true) };
  }
  if (!isDebugEngineId(session.engine)) {
    return {
      error: jsonResult(
        {
          error: "capability_unsupported",
          tool,
          session_id,
          engine: session.engine,
          required: { kind: "debug" },
          detail:
            `tool '${tool}' needs a debug session (kind "debug"); ` +
            `session '${session_id}' belongs to '${session.engine}' (${engineKind(session.engine)})`,
        },
        true,
      ),
    };
  }
  return { session, engine: getDebugEngine(session.engine) };
}

type WorkspaceGate = { path: string; error?: undefined } | { path?: undefined; error: ReturnType<typeof jsonResult> };

/**
 * REA_WORKSPACE_ROOT gate: same central rule as the reaplus_* surface. Runs before
 * any engine call; with no root configured the path passes through unchanged.
 */
function workspacePathGate(tool: string, session_id: string, path: string): WorkspaceGate {
  try {
    return { path: applyWorkspaceRoot(tool, { path }).path };
  } catch (error) {
    if (error instanceof WorkspaceRootError) {
      return { error: jsonResult({ error: "workspace_root", tool, session_id, detail: error.message }, true) };
    }
    throw error;
  }
}

function x64Failure(error: unknown, tool: string, session_id: string): ReturnType<typeof jsonResult> {
  if (error instanceof X64dbgError || error instanceof CdbError || error instanceof FridaError) {
    return jsonResult(
      { error: error.code, tool, session_id, detail: error.message, ...(error.data ?? {}) },
      true,
    );
  }
  // Unexpected failures (bugs, runtime faults) keep the tool contract: they
  // are answered as engine_error payloads, never MCP protocol errors.
  return jsonResult(
    {
      error: "engine_error",
      tool,
      session_id,
      detail: error instanceof Error ? error.message : String(error),
    },
    true,
  );
}

/**
 * Forward async bridge pushes (stateChange frames from the debugger) into
 * the session ring buffer, where `events_pull` serves them with its
 * `after` cursor. The lookup is lazy so pushes after `session_close`
 * are dropped instead of throwing.
 */
function subscribeBridgePushes(session_id: string, engine: LiveDebugEngine): void {
  engine.onPush(session_id, (type, payload) => {
    const session = registry.get(session_id);
    if (session === undefined) {
      return;
    }
    // debug_pause records its own debug.paused; do not log the same stop twice.
    if ((payload as { foreground?: unknown } | null | undefined)?.foreground === true) {
      return;
    }
    session.events.push(type === "stateChange" ? "debug.state_changed" : "debug.event", payload ?? null);
  });
}

function continueEvent(reason: string): string {
  if (reason === "breakpoint") {
    return "debug.breakpoint_hit";
  }
  if (reason === "exited") {
    return "debug.exited";
  }
  if (reason === "running") {
    return "debug.continued";
  }
  return "debug.paused";
}

/**
 * Live-debug tools. Each call dispatches to the session's registered
 * debug engine; async debugger activity lands in the session event buffer
 * (`events_pull`).
 */
export function registerDebugTools(server: McpServer): void {
  server.registerTool(
    "debug_open",
    {
      description:
        "Open a PE target for live debugging on this session's debug engine (cdb, frida or x64dbg). Auto-detects x86/x64. With break_on_entry the debuggee stays paused: x64dbg on the entry point, cdb on the loader breakpoint (first debug_continue reaches the entry), frida suspended.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        path: z.string().min(1).describe("Filesystem path of the PE binary to debug."),
        break_on_entry: z.boolean().default(true).describe("Stop at the entry point after loading."),
        auto_analyze: z.boolean().default(false).describe("Run x64dbg auto-analysis after loading (slower). x64dbg only."),
        command_line_args: z.string().optional().describe("Command line arguments for the debuggee."),
      }),
    },
    async ({ session_id, path, break_on_entry, auto_analyze, command_line_args }) => {
      const ws = workspacePathGate("debug_open", session_id, path);
      if (ws.error !== undefined) {
        return ws.error;
      }
      const gate = requireDebugSession(session_id, "debug_open");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        clearCheckpoints(session_id); // re-open: eski hedefin checkpoint'ları yeniye yazılamaz
        const info = await gate.engine.open(session_id, ws.path, {
          breakOnEntry: break_on_entry,
          autoAnalyze: auto_analyze,
          ...(command_line_args ? { commandLineArgs: command_line_args } : {}),
        });
        subscribeBridgePushes(session_id, gate.engine);
        const openedPath = gate.engine.openPath(session_id) ?? ws.path;
        gate.session.events.push("target.opened", { path: openedPath, mode: "debug" });
        gate.session.events.push("debug.loaded", {
          pid: info.pid,
          architecture: info.architecture,
          entry_point: info.entryPoint,
          module_base: info.moduleBase,
          module_entry: info.moduleEntry,
        });
        return jsonResult({
          opened: true,
          session_id,
          engine: gate.engine.id,
          mode: "debug",
          attached: false,
          path: openedPath,
          pid: info.pid,
          architecture: info.architecture,
          entry_point: info.entryPoint,
          module_base: info.moduleBase,
          module_entry: info.moduleEntry,
        });
      } catch (error) {
        return x64Failure(error, "debug_open", session_id);
      }
    },
  );

  server.registerTool(
    "debug_attach",
    {
      description:
        "Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). cdb and x64dbg pause on attach (break_on_entry=false resumes); frida cannot suspend, so the target keeps running and the reply says so. The target keeps running after debug_close.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        pid: z.number().int().min(1).optional().describe("Live process id. Required unless gadget or usb is set."),
        gadget: z
          .string()
          .min(1)
          .optional()
          .describe("Frida Gadget listen address host:port. For targets that cannot be attached by pid."),
        package: z
          .string()
          .min(1)
          .optional()
          .describe("Process or mobile package name. Defaults to Gadget. Required with usb."),
        usb: z.boolean().optional().describe("Use the USB Frida device (phone or tablet) instead of a host:port Gadget."),
        break_on_entry: z.boolean().default(true).describe("Pause the debuggee right after attaching."),
        auto_analyze: z.boolean().default(false).describe("Run x64dbg auto-analysis after attaching (slower)."),
      }),
    },
    async ({ session_id, pid, gadget, package: packageName, usb, break_on_entry, auto_analyze }) => {
      const gate = requireDebugSession(session_id, "debug_attach");
      if (gate.error !== undefined) {
        return gate.error;
      }
      const remote = gadget !== undefined || usb === true || packageName !== undefined;
      if (remote && gate.engine.id !== "frida") {
        return jsonResult(
          {
            error: "capability_unsupported",
            tool: "debug_attach",
            session_id,
            engine: gate.engine.id,
            detail: "gadget listen address and usb package attach are implemented for frida only",
          },
          true,
        );
      }
      if (remote && pid !== undefined) {
        return jsonResult(
          {
            error: "invalid_argument",
            tool: "debug_attach",
            session_id,
            detail: "pass pid or gadget/usb, not both",
          },
          true,
        );
      }
      if (!remote && pid === undefined) {
        return jsonResult(
          {
            error: "invalid_argument",
            tool: "debug_attach",
            session_id,
            detail: "pid is required unless gadget or usb is set",
          },
          true,
        );
      }
      try {
        const engine = gate.engine;
        clearCheckpoints(session_id); // re-attach: eski hedefin checkpoint'ları yeniye yazılamaz
        const info = await (async () => {
          if (remote) {
            if (engine.id !== "frida") {
              throw new Error("unreachable frida remote attach");
            }
            return engine.attachRemote(session_id, {
              ...(gadget !== undefined ? { gadget } : {}),
              ...(usb === true ? { usb: true } : {}),
              ...(packageName !== undefined ? { packageName } : {}),
            });
          }
          return engine.attach(session_id, pid ?? 0, {
            // frida has no suspend-on-attach; the reply reports that break_on_entry was not applied.
            breakOnEntry: engine.id === "frida" ? true : break_on_entry,
            autoAnalyze: auto_analyze,
          });
        })();
        subscribeBridgePushes(session_id, gate.engine);
        const attachedPath = gate.engine.openPath(session_id) ?? `<attached-pid-${info.pid}>`;
        gate.session.events.push("target.opened", { path: attachedPath, mode: "debug", attached: true });
        gate.session.events.push("debug.attached", {
          pid: info.pid,
          architecture: info.architecture,
          entry_point: info.entryPoint,
          module_base: info.moduleBase,
          module_entry: info.moduleEntry,
        });
        return jsonResult({
          ...(gate.engine.id === "frida" && break_on_entry
            ? { break_on_entry_applied: false, note: "frida cannot suspend an attached process; it is still running" }
            : {}),
          attached: true,
          session_id,
          engine: gate.engine.id,
          mode: "debug",
          path: attachedPath,
          pid: info.pid,
          architecture: info.architecture,
          entry_point: info.entryPoint,
          module_base: info.moduleBase,
          module_entry: info.moduleEntry,
        });
      } catch (error) {
        return x64Failure(error, "debug_attach", session_id);
      }
    },
  );

  server.registerTool(
    "debug_close",
    {
      description:
        "Close the session's debug target (cdb, frida or x64dbg). Launched targets are stopped; attached targets are detached and left running. Breakpoints are removed first.",
      inputSchema: z.object({ session_id: sessionIdSchema }),
    },
    async ({ session_id }) => {
      const gate = requireDebugSession(session_id, "debug_close");
      if (gate.error !== undefined) {
        return gate.error;
      }
      const wasOpen = gate.engine.isOpen(session_id);
      try {
        await gate.engine.close(session_id);
      } catch (error) {
        return x64Failure(error, "debug_close", session_id);
      }
      if (wasOpen) {
        gate.session.events.push("target.closed", {});
      }
      clearCheckpoints(session_id);
      return jsonResult({ closed: wasOpen, session_id });
    },
  );

  server.registerTool(
    "debug_state",
    {
      description: "Report live debug state (running/paused/terminated + pause reason) and the open target, if any.",
      inputSchema: z.object({ session_id: sessionIdSchema }),
    },
    async ({ session_id }) => {
      const gate = requireDebugSession(session_id, "debug_state");
      if (gate.error !== undefined) {
        return gate.error;
      }
      if (!gate.engine.isOpen(session_id)) {
        return jsonResult({ session_id, engine: gate.engine.id, open: false, target: null });
      }
      try {
        const state = await gate.engine.state(session_id);
        return jsonResult({
          session_id,
          engine: gate.engine.id,
          capabilities: gate.engine.capabilities,
          open: state.open,
          target: state.target,
          arch: state.arch,
          pid: state.pid,
          attached: state.attached,
          entry_point: state.entryPoint,
          module_base: state.moduleBase,
          module_entry: state.moduleEntry,
          opened_at: state.openedAt,
          state: state.state,
          pause_reason: state.pauseReason,
          termination_reason: state.terminationReason,
        });
      } catch (error) {
        return x64Failure(error, "debug_state", session_id);
      }
    },
  );

  server.registerTool(
    "debug_breakpoint",
    {
      description:
        "Set, remove, or list breakpoints. address: hex, decimal, module!export, or an engine expression. Default type: software (cdb, x64dbg), hardware_execute (frida, its only type, main thread, 4 slots). condition: cdb uses MASM (@rcx==0x32), frida JavaScript over regs (parseInt(regs.rcx)===50), x64dbg its own expressions. size applies to data breakpoints.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        action: z.enum(["set", "remove", "list"]).default("set"),
        address: addressSchema.optional().describe("Required for set/remove; ignored for list."),
        type: z
          .enum([
            "software",
            "hardware_execute",
            "hardware_read",
            "hardware_write",
            "hardware_access",
            "memory_read",
            "memory_write",
            "memory_access",
          ])
          .optional(),
        size: z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]).optional().describe("Watched bytes for hardware_read/write/access (default 1)."),
        condition: z.string().max(200).optional().describe("Break condition expression (set only)."),
        name: z.string().max(100).optional().describe("Breakpoint name (set only)."),
        log_text: z.string().max(200).optional().describe("Log text on hit (set only)."),
      }),
    },
    async ({ session_id, action, address, type: requested, size, condition, name, log_text }) => {
      const gate = requireDebugSession(session_id, "debug_breakpoint");
      if (gate.error !== undefined) {
        return gate.error;
      }
      const type = requested ?? (gate.engine.id === "frida" ? "hardware_execute" : "software");
      try {
        if (action === "list") {
          const list = await gate.engine.listBreakpoints(session_id);
          return jsonResult({ session_id, ...list });
        }
        if (address === undefined) {
          return jsonResult(
            { error: "invalid_argument", tool: "debug_breakpoint", session_id, detail: `"address" is required for action "${action}"` },
            true,
          );
        }
        if (action === "remove") {
          const removed = await gate.engine.removeBreakpoint(session_id, address);
          gate.session.events.push("debug.breakpoint_removed", { address: String(address) });
          return jsonResult({ session_id, action, address: String(address), ...removed });
        }
        const set = await gate.engine.setBreakpoint(session_id, {
          address,
          type,
          ...(size !== undefined ? { size } : {}),
          ...(condition !== undefined ? { condition } : {}),
          ...(name !== undefined ? { name } : {}),
          ...(log_text !== undefined ? { logText: log_text } : {}),
        });
        gate.session.events.push("debug.breakpoint_set", { address: set.address, type });
        return jsonResult({ session_id, action, type, ...set });
      } catch (error) {
        return x64Failure(error, "debug_breakpoint", session_id);
      }
    },
  );

  server.registerTool(
    "debug_continue",
    {
      description:
        "Resume the debuggee until the next breakpoint or exit. reason=running means no stop arrived within timeout_ms and the target is still running (use debug_wait or debug_pause). wait=false returns at once. Stops are also posted to events_pull.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        wait: z.boolean().optional().describe("Block until a stop (default true)."),
        timeout_ms: z.number().int().min(100).max(600_000).optional().describe("How long to wait for a stop."),
      }),
    },
    async ({ session_id, wait, timeout_ms }) => {
      const gate = requireDebugSession(session_id, "debug_continue");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result =
          wait === false
            ? await gate.engine.continueNoWait(session_id)
            : await gate.engine.continue_(session_id, timeout_ms);
        gate.session.events.push(continueEvent(result.reason), {
          reason: result.reason,
          address: result.address,
        });
        return jsonResult({ session_id, ...result });
      } catch (error) {
        return x64Failure(error, "debug_continue", session_id);
      }
    },
  );

  server.registerTool(
    "debug_wait",
    {
      description:
        "Wait for the next stop of a running debuggee without resuming a stopped one. Returns reason=running if none arrives within timeout_ms; an already stopped target is reported at once.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        timeout_ms: z.number().int().min(0).max(600_000).optional().describe("Wait window (default 10000)."),
      }),
    },
    async ({ session_id, timeout_ms }) => {
      const gate = requireDebugSession(session_id, "debug_wait");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result = await gate.engine.waitForStop(session_id, timeout_ms ?? 10_000);
        if (result.reason !== "running") {
          gate.session.events.push(continueEvent(result.reason), { reason: result.reason, address: result.address });
        }
        return jsonResult({ session_id, ...result });
      } catch (error) {
        return x64Failure(error, "debug_wait", session_id);
      }
    },
  );

  server.registerTool(
    "debug_modules",
    {
      description:
        "Modules and symbols of the live target. list: loaded modules. exports: exports of `module` matching `filter` (* wildcard). resolve: `symbol` as module!name to an address. symbol: which module and symbol an `address` belongs to.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        action: z.enum(["list", "exports", "resolve", "symbol"]).default("list"),
        module: z.string().min(1).max(260).optional().describe("Module name for exports."),
        filter: z.string().max(200).optional().describe("Name pattern with * wildcards."),
        symbol: z.string().max(300).optional().describe("module!name for resolve."),
        address: addressSchema.optional().describe("Address for symbol."),
        limit: z.number().int().min(1).max(2000).optional().describe("Max rows (default 200)."),
      }),
    },
    async ({ session_id, action, module, filter, symbol, address, limit }) => {
      const gate = requireDebugSession(session_id, "debug_modules");
      if (gate.error !== undefined) {
        return gate.error;
      }
      const missing = (field: string) =>
        jsonResult(
          { error: "invalid_argument", tool: "debug_modules", session_id, detail: `"${field}" is required for action "${action}"` },
          true,
        );
      const max = limit ?? 200;
      try {
        if (action === "list") {
          const all = await listModules(gate.engine, session_id);
          const needle = (filter ?? "").replace(/\*/g, "").toLowerCase();
          const rows = all.filter((row) => row.name.toLowerCase().includes(needle));
          return jsonResult({ session_id, action, total: rows.length, modules: rows.slice(0, max), truncated: rows.length > max });
        }
        if (action === "exports") {
          if (module === undefined) return missing("module");
          const found = await listExports(gate.engine, session_id, module, filter ?? "*", max);
          return jsonResult({ session_id, action, ...found, truncated: found.total > found.exports.length });
        }
        if (action === "resolve") {
          if (symbol === undefined) return missing("symbol");
          const found = await resolveSymbol(gate.engine, session_id, symbol);
          return jsonResult({ session_id, action, symbol, address: found.address });
        }
        if (address === undefined) return missing("address");
        const at = typeof address === "number" ? `0x${address.toString(16)}` : address.trim();
        if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(at)) {
          return jsonResult(
            { error: "invalid_argument", tool: "debug_modules", session_id, detail: "address must be hex or decimal" },
            true,
          );
        }
        return jsonResult({ session_id, action, ...(await symbolAt(gate.engine, session_id, `0x${BigInt(at).toString(16)}`)) });
      } catch (error) {
        return x64Failure(error, "debug_modules", session_id);
      }
    },
  );

  server.registerTool(
    "debug_watch",
    {
      description:
        "Who touches this address: arm a hardware data breakpoint, resume, record up to max_hits accesses (instruction after the access, symbol, thread, stack, new value), resume after each, then remove it. Leaves the target running unless it stopped for something else. Requires confirm:true.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        confirm: z.boolean().optional().describe("Must be true; otherwise confirmation_required."),
        address: addressSchema.describe("Watched address (size-aligned)."),
        size: z.union([z.literal(1), z.literal(2), z.literal(4), z.literal(8)]).optional().describe("Watched bytes (default 4)."),
        access: z.enum(["write", "readwrite"]).optional().describe("Default write."),
        max_hits: z.number().int().min(1).max(100).optional().describe("Stop after this many hits (default 5)."),
        timeout_ms: z.number().int().min(100).max(120_000).optional().describe("Observation window (default 5000)."),
      }),
    },
    async ({ session_id, confirm, address, size, access, max_hits, timeout_ms }) => {
      const gate = requireDebugSession(session_id, "debug_watch");
      if (gate.error !== undefined) {
        return gate.error;
      }
      if (confirm !== true) {
        return jsonResult(
          {
            error: "confirmation_required",
            tool: "debug_watch",
            session_id,
            engine: gate.engine.id,
            message: "debug_watch changes debug registers and resumes the target; repeat with confirm:true.",
          },
          true,
        );
      }
      try {
        const report = await watchAddress(gate.engine, session_id, {
          address,
          size: size ?? 4,
          access: access ?? "write",
          maxHits: max_hits ?? 5,
          timeoutMs: timeout_ms ?? 5000,
        });
        gate.session.events.push("debug.watch", { address: report.address, hits: report.hits.length });
        return jsonResult({ session_id, engine: gate.engine.id, ...report });
      } catch (error) {
        return x64Failure(error, "debug_watch", session_id);
      }
    },
  );

  server.registerTool(
    "debug_step",
    {
      description: "Single-step the debuggee (into or over calls) and report the new location.",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        kind: z.enum(["into", "over"]).default("into"),
        count: z.number().int().min(1).max(1000).optional().describe("Steps to take (default 1)."),
      }),
    },
    async ({ session_id, kind, count }) => {
      const gate = requireDebugSession(session_id, "debug_step");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result = await gate.engine.step(session_id, kind, count ?? 1);
        gate.session.events.push("debug.stepped", { kind, address: result.address });
        return jsonResult({ session_id, kind, ...result });
      } catch (error) {
        return x64Failure(error, "debug_step", session_id);
      }
    },
  );

  server.registerTool(
    "debug_pause",
    {
      description: "Asynchronously break a running debuggee. Idempotent when already paused.",
      inputSchema: z.object({ session_id: sessionIdSchema }),
    },
    async ({ session_id }) => {
      const gate = requireDebugSession(session_id, "debug_pause");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result = await gate.engine.pause(session_id);
        gate.session.events.push("debug.paused", { reason: result.reason, address: result.address });
        return jsonResult({ session_id, ...result });
      } catch (error) {
        return x64Failure(error, "debug_pause", session_id);
      }
    },
  );

  server.registerTool(
    "debug_registers",
    {
      description: "Read debuggee registers (general + flags; segment/debug optionally).",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        include_segment: z.boolean().optional().describe("Include segment registers."),
        include_debug: z.boolean().optional().describe("Include debug registers."),
      }),
    },
    async ({ session_id, include_segment, include_debug }) => {
      const gate = requireDebugSession(session_id, "debug_registers");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result = await gate.engine.registers(session_id, {
          ...(include_segment ? { includeSegment: true } : {}),
          ...(include_debug ? { includeDebug: true } : {}),
        });
        return jsonResult({ session_id, ...result });
      } catch (error) {
        return x64Failure(error, "debug_registers", session_id);
      }
    },
  );

  server.registerTool(
    "debug_callstack",
    {
      description: "Read the current thread's call stack (address, module, function per frame).",
      inputSchema: z.object({
        session_id: sessionIdSchema,
        max_frames: z.number().int().min(1).max(500).optional().describe("Max frames returned (default 50)."),
      }),
    },
    async ({ session_id, max_frames }) => {
      const gate = requireDebugSession(session_id, "debug_callstack");
      if (gate.error !== undefined) {
        return gate.error;
      }
      try {
        const result = await gate.engine.callStack(session_id, max_frames ?? 50);
        return jsonResult({ session_id, ...result });
      } catch (error) {
        return x64Failure(error, "debug_callstack", session_id);
      }
    },
  );
}

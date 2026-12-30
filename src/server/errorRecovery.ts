// server/errorRecovery.ts:
// Deterministic self-healing error recovery contract for MCP tool failures.
// Enriches capability_unsupported, session_not_found, and unknown_tool envelopes with
// actionable offline fallbacks (try_instead), required call sequences, and stop conditions.

export interface RecoveryGuidance {
  root_cause: string;
  try_instead?: {
    tool: string;
    arguments: Record<string, unknown>;
    reason: string;
  };
  required_sequence?: string[];
  safe_retry: string;
  stop_condition: string;
}

const SESSION_REQUIRED_TOOLS = new Set([
  "open_target",
  "close_target",
  "static_info",
  "disassemble",
  "get_cfg",
  "xrefs",
  "strings",
  "dump",
  "explain",
  "debug_open",
  "debug_attach",
  "debug_continue",
  "debug_step",
  "debug_regs",
  "debug_mem",
  "debug_bp_set",
  "debug_bp_clear",
  "events_pull",
]);

function extractPath(args: unknown): string {
  if (args && typeof args === "object" && !Array.isArray(args)) {
    const a = args as Record<string, unknown>;
    const cand = a.path ?? a.input ?? a.file ?? a.target;
    if (typeof cand === "string" && cand.trim()) return cand.trim();
  }
  return "<TARGET_PATH>";
}

export function buildErrorRecovery(
  toolName: string,
  errorBody: Record<string, unknown>,
  rawArgs?: unknown,
): RecoveryGuidance | null {
  const code = String(errorBody.code ?? "");
  const reason = String(errorBody.reason ?? errorBody.neden ?? errorBody.error ?? "");
  const targetPath = extractPath(rawArgs);

  // 1) Unknown tool -> suggest reaplus_route_intent or reaplus_autopilot
  if (code === "unknown_tool") {
    const suggestions = Array.isArray(errorBody.suggestions) ? (errorBody.suggestions as string[]) : [];
    return {
      root_cause: `Tool '${toolName}' does not exist on this MCP server.`,
      try_instead: suggestions.length > 0
        ? { tool: suggestions[0]!, arguments: {}, reason: "Closest matching registered tool name." }
        : { tool: "reaplus_route_intent", arguments: { question: toolName.replaceAll("_", " ") }, reason: "Route your intent to the right ReaPlus tool with pre-filled arguments." },
      safe_retry: "Call reaplus_route_intent(question) or reaplus_autopilot(path) instead of guessing tool names.",
      stop_condition: "If reaplus_route_intent returns no match, ask the user to clarify the target format or goal.",
    };
  }

  // 2) Conduit session-dependent tools called without session_open
  if (SESSION_REQUIRED_TOOLS.has(toolName) && /session|oturum|not found|required/i.test(`${code} ${reason}`)) {
    if (toolName === "strings") {
      return {
        root_cause: "Conduit 'strings' requires an active radare2 session_id.",
        try_instead: {
          tool: "reaplus_file_strings",
          arguments: { path: targetPath, limit: 100 },
          reason: "Instant zero-dependency offline ASCII + UTF-16LE + IOC string extractor (no session needed).",
        },
        required_sequence: ["session_open", "open_target", "strings"],
        safe_retry: "Use reaplus_file_strings(path) for instant offline strings, or open a session first.",
        stop_condition: "Stop if the target file does not exist.",
      };
    }
    if (toolName === "dump") {
      return {
        root_cause: "Conduit 'dump' requires an active radare2 session_id.",
        try_instead: {
          tool: "reaplus_raw_bytes_inspect",
          arguments: { path: targetPath, offset: 0, length: 256 },
          reason: "Instant offline file-offset hex+ASCII dump and byte pattern search (no session needed).",
        },
        required_sequence: ["session_open", "open_target", "dump"],
        safe_retry: "Use reaplus_raw_bytes_inspect(path) for offline hex inspection, or call session_open first.",
        stop_condition: "Stop if the file path is invalid.",
      };
    }
    if (toolName === "static_info") {
      return {
        root_cause: "Conduit 'static_info' requires an active radare2 session_id.",
        try_instead: {
          tool: "reaplus_autopilot",
          arguments: { path: targetPath },
          reason: "Runs all safe offline header, hardening, packer, toolchain, and IOC tools in one call without a session.",
        },
        required_sequence: ["session_open", "open_target", "static_info"],
        safe_retry: "Call reaplus_autopilot(path) for sessionless triage, or follow required_sequence.",
        stop_condition: "Stop if the target file is missing.",
      };
    }
    return {
      root_cause: `Tool '${toolName}' requires an open Conduit session.`,
      required_sequence: ["session_open", "open_target", toolName],
      safe_retry: "Call session_open(), then open_target(session_id, path), then retry.",
      stop_condition: "If radare2/debugger backend is unavailable, fall back to reaplus_autopilot(path).",
    };
  }

  // 3) External-tool-backed Rea tools -> direct zero-dep offline ReaPlus equivalent!
  if (toolName === "reaplus_jadx_manifest" || toolName === "reaplus_apktool_info") {
    return {
      root_cause: reason || `${toolName} requires external Java/JADX/apktool.`,
      try_instead: {
        tool: "reaplus_android_axml_inspect",
        arguments: { path: targetPath },
        reason: "Zero-Java pure-TS AndroidManifest.xml (AXML) + resources.arsc decoder works offline in milliseconds.",
      },
      safe_retry: "Call reaplus_android_axml_inspect(path) immediately; no Java installation required.",
      stop_condition: "Stop if the file is not a valid APK, AXML, or ARSC.",
    };
  }
  if (toolName === "reaplus_ghidra_strings" || toolName === "reaplus_cutter_strings") {
    return {
      root_cause: reason || `${toolName} requires external Ghidra or Rizin/Cutter.`,
      try_instead: {
        tool: "reaplus_file_strings",
        arguments: { path: targetPath, limit: 100 },
        reason: "Fast built-in zero-dep ASCII + UTF-16LE + IOC extractor works offline without Ghidra/Rizin.",
      },
      safe_retry: "Call reaplus_file_strings(path) instead.",
      stop_condition: "Stop if target file is unreadable.",
    };
  }
  if (toolName === "reaplus_upx_info") {
    return {
      root_cause: reason || "UPX CLI is not installed or binary is not UPX-packed.",
      try_instead: {
        tool: "reaplus_packer_identify",
        arguments: { path: targetPath },
        reason: "Detects UPX plus 20+ other packers/protectors offline without requiring the upx CLI.",
      },
      safe_retry: "Call reaplus_packer_identify(path) instead.",
      stop_condition: "Stop if target file is unreadable.",
    };
  }
  if (toolName.startsWith("reaplus_ghidra_") && !reason.includes("processor")) {
    return {
      root_cause: reason || "Ghidra headless is not installed or configured (GHIDRA_INSTALL_DIR).",
      try_instead: {
        tool: "reaplus_autopilot",
        arguments: { path: targetPath, goal: "reverse" },
        reason: "Runs all offline binary intelligence tools (PE/ELF/Mach-O headers, hardening, Rich header, strings, toolchain) without Ghidra.",
      },
      safe_retry: "Run reaplus_autopilot(path) for offline analysis or check reaplus_missing_reason(eksik: 'ghidra').",
      stop_condition: "Decompilation requires Ghidra or Cutter/Rizin to be installed.",
    };
  }
  if (toolName === "reaplus_investigate" && /desteklenmiyor|unsupported/i.test(reason)) {
    return {
      root_cause: reason,
      try_instead: {
        tool: "reaplus_autopilot",
        arguments: { path: targetPath },
        reason: "reaplus_autopilot handles 25+ formats (including .dmp, .evtx, .whl, .onnx, firmware, game archives, directories, and unknown blobs).",
      },
      safe_retry: "Call reaplus_autopilot(path) instead of reaplus_investigate(path).",
      stop_condition: "Stop if the target path does not exist.",
    };
  }

  if (code === "capability_unsupported" || code === "tool_error") {
    // Autopilot only helps when there is a target file; a bad JSON or text argument needs the input fixed.
    if (targetPath === "<TARGET_PATH>") {
      return {
        root_cause: reason || "Tool rejected its input.",
        safe_retry: `Correct the arguments of ${toolName} (see its input schema) and call it again.`,
        stop_condition: "Do not retry the same failing call with identical arguments.",
      };
    }
    return {
      root_cause: reason || "Tool reported capability_unsupported or runtime error.",
      try_instead: {
        tool: "reaplus_autopilot",
        arguments: { path: targetPath },
        reason: "Let ReaPlus auto-identify the target and run every compatible offline tool safely.",
      },
      safe_retry: "Verify the file path exists or run reaplus_route_intent(question, path) to pick the right tool.",
      stop_condition: "Do not retry the same failing call with identical arguments.",
    };
  }

  return null;
}

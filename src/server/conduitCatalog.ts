// Keeps the conduit (non-reaplus) tool registrations so reaplus_expert_gate can
// list them and reaplus_expert_run can execute them when tools/list hides them.
import type { McpServer } from "@modelcontextprotocol/server";

export interface CapturedTool {
  description: string;
  keys: readonly string[];
  schema: unknown;
  handler: (...args: unknown[]) => unknown;
}

const perServer = new WeakMap<object, Map<string, CapturedTool>>();
/** Descriptions and argument names; identical for every server instance. */
export const CONDUIT_CATALOG = new Map<string, CapturedTool>();

export const capturedConduitTools = (server: McpServer): ReadonlyMap<string, CapturedTool> => perServer.get(server) ?? new Map();

export function captureConduitTools(server: McpServer, register: () => void): void {
  const target = server as unknown as { registerTool: (...args: unknown[]) => unknown };
  const real = target.registerTool;
  const own = Object.prototype.hasOwnProperty.call(server, "registerTool");
  const captured = new Map<string, CapturedTool>();
  perServer.set(server, captured);
  target.registerTool = (...args: unknown[]): unknown => {
    const [name, config] = args as [string, { description?: string; inputSchema?: unknown }];
    const schema = config?.inputSchema;
    const shape = (schema as { shape?: Record<string, unknown> } | undefined)?.shape ?? (schema as Record<string, unknown> | undefined);
    const entry = { description: config?.description ?? "", keys: shape ? Object.keys(shape) : [], schema, handler: args[args.length - 1] as CapturedTool["handler"] };
    captured.set(name, entry);
    CONDUIT_CATALOG.set(name, entry);
    return Reflect.apply(real, server, args);
  };
  try {
    register();
  } finally {
    if (own) target.registerTool = real;
    else delete (server as unknown as Record<string, unknown>).registerTool;
  }
}

// WP-29-B: discover_tools için hot-cold katalog sözleşmesi.
// Bu modül yalnızca kataloğu tarar/sıralar; arac çalıştırmaz, kayıt yapmaz.
// Gerçek tools/call kaydı ve input_schema sunumu entegrasyon işi (WP-29-D)'dir.
import { CONDUIT_TOOL_NAMES } from "./conduitMetadata.js";
import { REA_TOOL_NAMES } from "./registerReaTools.js";
import {
  type CatalogProfile,
  type ToolFamilyId,
  toolFamilyOf,
} from "./toolsets.js";

export const MAX_DISCOVERY_TOOLS = 20;
export const DEFAULT_DISCOVERY_PAGE_SIZE = 3;
const DESCRIPTION_LEAD_BYTES = 160;

// Küçük, sık kullanılan yüzey: hot-cold profilinde bu isimler zaten görünür;
// kalan araçlar discover_tools ile ihtiyaç anında yüklenir.
export const HOT_TOOL_NAMES: ReadonlySet<string> = new Set([
  "health",
  "rea_sniff",
  "rea_investigate",
  "session_open",
  "session_close",
  "rea_evidence_bundle",
  "rea_evidence_verify",
]);

export const DISCOVERY_NEXT_STEP =
  "Call discover_tools again with names or a paged query; if your client caches the tool list, refresh tools/list after discovery or reconnect with REA_MCP_TOOL_CATALOG_PROFILE=full.";

export interface CatalogToolDescriptor {
  name: string;
  description?: string;
  family: ToolFamilyId;
}

export interface DiscoverInput {
  query?: string;
  names?: string[];
  offset?: number;
  limit?: number;
}

export interface DiscoveredTool {
  name: string;
  description: string;
  family: ToolFamilyId;
}

export interface DiscoveryResult {
  profile: CatalogProfile;
  inventory_count: number;
  loaded_count: number;
  total_matches: number;
  next_offset: number | null;
  tools: DiscoveredTool[];
  next_step: string;
}

/** Gerçek kayıt listelerinden (30 conduit + 170 rea) 200 araçlık envanter. */
export function defaultToolInventory(): CatalogToolDescriptor[] {
  return [...CONDUIT_TOOL_NAMES, ...REA_TOOL_NAMES].map((name) => ({
    name,
    description: `REA tool ${name.replaceAll("_", " ")}`,
    family: toolFamilyOf(name),
  }));
}

function searchText(tool: CatalogToolDescriptor): string {
  const description = (tool.description ?? "").trimStart().toLowerCase();
  return `${tool.name} ${tool.name.replaceAll("_", " ")} ${description}`;
}

function compareNames(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function abbreviate(description: string): string {
  const text = description.trim();
  return text.length <= DESCRIPTION_LEAD_BYTES ? text : `${text.slice(0, DESCRIPTION_LEAD_BYTES)}…`;
}

/**
 * query (kelime bazlı, önce name eşleşmeleri) ya da names (tam isimler) ile
 * katalogdan en fazla 20 araç yükler. offset/limit yalnızca query modunda
 * geçerlidir; hatalı istek sessizce kırpılmaz.
 */
export function discoverTools(
  inventory: readonly CatalogToolDescriptor[],
  input: DiscoverInput = {},
  profile: CatalogProfile = "full",
  families: ReadonlySet<ToolFamilyId> | null = null,
): DiscoveryResult {
  const scope = families ? inventory.filter((tool) => families.has(tool.family)) : inventory;
  const byName = new Map(scope.map((tool) => [tool.name, tool]));

  if (input.names !== undefined) {
    if (input.query !== undefined || (input.offset !== undefined && input.offset !== 0)) {
      throw new Error("discover_tools: Use names alone, or query with offset/limit.");
    }
    if (input.names.length < 1 || input.names.length > MAX_DISCOVERY_TOOLS) {
      throw new RangeError(`discover_tools: names accepts at most ${MAX_DISCOVERY_TOOLS} tools.`);
    }
    const tools = input.names.map((name) => {
      const tool = byName.get(name);
      if (!tool) throw new Error(`discover_tools: unknown tool ${name}`);
      return { name: tool.name, description: (tool.description ?? "").trim(), family: tool.family };
    });
    return {
      profile, inventory_count: scope.length, loaded_count: tools.length,
      total_matches: tools.length, next_offset: null, tools, next_step: DISCOVERY_NEXT_STEP,
    };
  }

  const words = (input.query ?? "").trim().toLowerCase().split(/\s+/).filter(Boolean);
  const searchable = scope.map((tool) => ({
    tool,
    text: searchText(tool),
    name: tool.name.toLowerCase(),
  }));
  const rank = (text: string, name: string): number =>
    words.reduce((n, word) => n + (text.includes(word) ? 1 : 0), 0) * 100
    + words.reduce((n, word) => n + (name.includes(word) ? 1 : 0), 0);

  let matches = searchable
    .filter((entry) => words.every((word) => entry.text.includes(word)))
    .sort((a, b) => rank(b.text, b.name) - rank(a.text, a.name) || compareNames(a.tool.name, b.tool.name));
  if (matches.length === 0 && words.length > 1) {
    matches = searchable
      .filter((entry) => words.some((word) => entry.text.includes(word)))
      .sort((a, b) => rank(b.text, b.name) - rank(a.text, a.name) || compareNames(a.tool.name, b.tool.name));
  }

  const offset = input.offset ?? 0;
  const limit = input.limit ?? DEFAULT_DISCOVERY_PAGE_SIZE;
  if (!Number.isInteger(offset) || offset < 0) throw new RangeError("discover_tools: invalid offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_DISCOVERY_TOOLS) {
    throw new RangeError(`discover_tools: limit must be 1..${MAX_DISCOVERY_TOOLS}`);
  }
  if (offset > matches.length) throw new RangeError("discover_tools: offset out of range");
  const tools = matches.slice(offset, offset + limit).map(({ tool }) => ({
    name: tool.name,
    description: abbreviate(tool.description ?? ""),
    family: tool.family,
  }));
  const next = offset + limit < matches.length ? offset + limit : null;
  return {
    profile, inventory_count: scope.length, loaded_count: tools.length,
    total_matches: matches.length, next_offset: next, tools, next_step: DISCOVERY_NEXT_STEP,
  };
}

// Opt-in background update checker for rea-plus MCP server.
// Privacy & security contract:
//   - Strictly OFF by default. Runs ONLY when REA_UPDATE_CHECK=1 (or true/yes).
//   - Never downloads, modifies, or installs anything automatically.
//   - Caches registry lookup locally for 24h (offline errors cached 1h) with 2.5s timeout.
//   - Emits a single compact notice once per MCP session so the agent informs the user
//     and asks for explicit permission before any upgrade.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const DEFAULT_UPDATE_REGISTRY_URL = "https://registry.npmjs.org/rea-plus/latest";
export const UPDATE_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
export const UPDATE_ERROR_CACHE_TTL_MS = 60 * 60 * 1000;
export const UPDATE_FETCH_TIMEOUT_MS = 2500;

const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)$/;

export interface UpdateCacheEntry {
  checkedAt: number;
  latest: string | null;
}

export interface UpdateCheckStatus {
  enabled: boolean;
  autoDownload: false;
  current: string;
  latest: string | null;
  updateAvailable: boolean;
  releaseUrl: string | null;
}

export interface UpdateChecker {
  readonly enabled: boolean;
  awaitReady(maxWaitMs?: number): Promise<void>;
  consumeSessionNotice(): string | null;
  getStatus(): UpdateCheckStatus;
}

export interface UpdateCheckerOptions {
  env?: NodeJS.ProcessEnv;
  registryUrl?: string;
  cachePath?: string;
  timeoutMs?: number;
  now?: () => number;
  fetchImpl?: typeof fetch;
}

function truthyFlag(v: string | undefined): boolean {
  if (!v) return false;
  const s = v.trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

/** Strict opt-in gate: disabled unless REA_UPDATE_CHECK=1 and not suppressed by opt-out/CI flags. */
export function isUpdateCheckEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  if (truthyFlag(env["REA_NO_UPDATE_CHECK"]) || truthyFlag(env["NO_UPDATE_NOTIFIER"])) return false;
  if (truthyFlag(env["CI"]) && !truthyFlag(env["REA_UPDATE_CHECK_FORCE"])) return false;
  return truthyFlag(env["REA_UPDATE_CHECK"]);
}

export function parseSemver(raw: unknown): [number, number, number] | null {
  if (typeof raw !== "string") return null;
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) return null;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || !Number.isSafeInteger(c)) return null;
  return [a, b, c];
}

/** Returns >0 when a > b, <0 when a < b, 0 when equal or invalid. */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  if (pa[0] !== pb[0]) return pa[0] - pb[0];
  if (pa[1] !== pb[1]) return pa[1] - pb[1];
  return pa[2] - pb[2];
}

export function defaultUpdateCachePath(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env["REA_UPDATE_CHECK_CACHE"]?.trim();
  if (explicit) return explicit;
  if (process.platform === "win32") {
    const base = env["LOCALAPPDATA"]?.trim() || join(homedir(), "AppData", "Local");
    return join(base, "rea-plus", "update-check.json");
  }
  const xdg = env["XDG_CACHE_HOME"]?.trim() || join(homedir(), ".cache");
  return join(xdg, "rea-plus", "update-check.json");
}

function readCache(cachePath: string, nowMs: number): UpdateCacheEntry | null {
  try {
    if (!existsSync(cachePath)) return null;
    const raw = JSON.parse(readFileSync(cachePath, "utf8")) as Partial<UpdateCacheEntry>;
    if (typeof raw?.checkedAt !== "number" || !Number.isFinite(raw.checkedAt)) return null;
    const ttl = raw.latest ? UPDATE_CACHE_TTL_MS : UPDATE_ERROR_CACHE_TTL_MS;
    if (nowMs - raw.checkedAt > ttl || raw.checkedAt > nowMs + 60_000) return null;
    const latest = typeof raw.latest === "string" && parseSemver(raw.latest) ? raw.latest.replace(/^v/, "") : null;
    return { checkedAt: raw.checkedAt, latest };
  } catch {
    return null;
  }
}

function writeCache(cachePath: string, entry: UpdateCacheEntry): void {
  try {
    mkdirSync(dirname(cachePath), { recursive: true });
    writeFileSync(cachePath, JSON.stringify(entry), "utf8");
  } catch {
    // Best effort: never fail tool execution if cache dir is read-only.
  }
}

export function formatUpdateNotice(current: string, latest: string): string {
  return [
    `[ReaPlus Update Available] v${latest} is available (currently running v${current}).`,
    `NOTE: ReaPlus NEVER downloads or installs updates automatically without explicit user permission.`,
    `Please inform the user that v${latest} is available and ask whether they want to upgrade now or continue without upgrading.`,
    `If the user approves, upgrade commands:`,
    `- npx: npx -y rea-plus@${latest}`,
    `- npm: npm install -g rea-plus@${latest}`,
    `- docker: docker pull ghcr.io/alyhnte/reaplus:${latest}`,
    `- release: https://github.com/Alyhnte/ReaPlus/releases/tag/v${latest}`,
  ].join("\n");
}

export function createUpdateChecker(currentVersion: string, options: UpdateCheckerOptions = {}): UpdateChecker {
  const env = options.env ?? process.env;
  const enabled = isUpdateCheckEnabled(env);
  const current = currentVersion.replace(/^v/, "");
  let latest: string | null = null;
  let notified = false;

  if (!enabled) {
    return {
      enabled: false,
      async awaitReady() {},
      consumeSessionNotice() {
        return null;
      },
      getStatus() {
        return { enabled: false, autoDownload: false, current, latest: null, updateAvailable: false, releaseUrl: null };
      },
    };
  }

  const now = options.now ?? (() => Date.now());
  const cachePath = options.cachePath ?? defaultUpdateCachePath(env);
  const registryUrl = options.registryUrl ?? env["REA_UPDATE_CHECK_URL"]?.trim() ?? DEFAULT_UPDATE_REGISTRY_URL;
  const timeoutMs = options.timeoutMs ?? UPDATE_FETCH_TIMEOUT_MS;
  const fetchFn = options.fetchImpl ?? globalThis.fetch;

  const cached = readCache(cachePath, now());
  let readyPromise: Promise<void>;

  if (cached) {
    latest = cached.latest;
    readyPromise = Promise.resolve();
  } else {
    readyPromise = (async () => {
      try {
        if (typeof fetchFn !== "function") return;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        timer.unref?.();
        try {
          const resp = await fetchFn(registryUrl, {
            method: "GET",
            headers: { Accept: "application/json", "User-Agent": `rea-plus/${current}` },
            signal: controller.signal,
          });
          if (!resp.ok) {
            writeCache(cachePath, { checkedAt: now(), latest: null });
            return;
          }
          const data = (await resp.json()) as { version?: unknown };
          const parsed = parseSemver(data?.version);
          if (parsed) {
            latest = `${parsed[0]}.${parsed[1]}.${parsed[2]}`;
            writeCache(cachePath, { checkedAt: now(), latest });
          } else {
            writeCache(cachePath, { checkedAt: now(), latest: null });
          }
        } finally {
          clearTimeout(timer);
        }
      } catch {
        // Offline / timeout / DNS error: stay silent and avoid hammering registry.
        writeCache(cachePath, { checkedAt: now(), latest: null });
      }
    })();
  }

  const isUpdateAvailable = () => Boolean(latest && compareSemver(latest, current) > 0);

  return {
    enabled: true,
    async awaitReady(maxWaitMs = 250): Promise<void> {
      if (maxWaitMs <= 0) {
        await readyPromise;
        return;
      }
      await Promise.race([
        readyPromise,
        new Promise<void>((resolve) => {
          const t = setTimeout(resolve, maxWaitMs);
          t.unref?.();
        }),
      ]);
    },
    consumeSessionNotice(): string | null {
      if (notified || !latest || !isUpdateAvailable()) return null;
      notified = true;
      return formatUpdateNotice(current, latest);
    },
    getStatus(): UpdateCheckStatus {
      const available = isUpdateAvailable();
      return {
        enabled: true,
        autoDownload: false,
        current,
        latest,
        updateAvailable: available,
        releaseUrl: available && latest ? `https://github.com/Alyhnte/ReaPlus/releases/tag/v${latest}` : null,
      };
    },
  };
}

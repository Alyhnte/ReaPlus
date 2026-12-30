// One time-ordered view over several evidence files.
import { fail } from "./evidenceIo.js";
import { loadEvents, parseTime, type SourceEvent } from "./eventSources.js";

export function reaplus_timeline_merge(input: {
  paths: string[];
  from?: string | undefined;
  to?: string | undefined;
  contains?: string | undefined;
  offset?: number | undefined;
  limit?: number | undefined;
}) {
  const limit = Math.min(Math.max(1, Math.trunc(input.limit ?? 200)), 2000);
  const offset = Math.max(0, Math.trunc(input.offset ?? 0));
  const from = input.from === undefined ? null : parseTime(input.from);
  const to = input.to === undefined ? null : parseTime(input.to);
  if ((input.from !== undefined && from === null) || (input.to !== undefined && to === null)) return fail("from/to must be ISO-8601 or epoch values");
  if (!input.paths.length) return fail("paths is empty");
  const sources: Array<{ path: string; kind: string; events: number }> = [];
  let all: Array<SourceEvent & { file: number }> = [];
  for (const [file, path] of input.paths.entries()) {
    try {
      const loaded = loadEvents(path);
      sources.push({ path, kind: loaded.kind, events: loaded.events.length });
      all = all.concat(loaded.events.map((e) => ({ ...e, file })));
    } catch (e) {
      return fail(`${path}: ${(e as Error).message}`);
    }
  }
  const needle = input.contains?.toLowerCase();
  const timed = all.filter((e) => e.time !== null && (from === null || e.time >= from) && (to === null || e.time <= to)
    && (!needle || e.summary.toLowerCase().includes(needle) || Object.values(e.fields).some((v) => v.toLowerCase().includes(needle))));
  timed.sort((a, b) => a.time! - b.time!);
  const page = timed.slice(offset, offset + limit).map((e) => ({ time: new Date(e.time!).toISOString(), source: e.source, file: e.file, id: e.id, summary: e.summary }));
  return {
    ok: true as const,
    tool: "reaplus_timeline_merge" as const,
    summary: `${timed.length} event(s) from ${sources.length} source(s), showing ${page.length}`,
    details: {
      sources,
      total: timed.length,
      untimed: all.filter((e) => e.time === null).length,
      first: timed.length ? new Date(timed[0]!.time!).toISOString() : null,
      last: timed.length ? new Date(timed[timed.length - 1]!.time!).toISOString() : null,
      events: page,
      next_offset: offset + limit < timed.length ? offset + limit : null,
    },
  };
}

import { randomUUID } from "node:crypto";

import type { EngineId } from "./engines/types.js";

export interface BridgeEvent {
  seq: number;
  at: string;
  kind: string;
  data: unknown;
}

export interface EventSnapshotOptions {
  after?: number;
  limit?: number;
  tail?: boolean;
}

export interface EventSnapshot {
  after: number;
  limit: number;
  tail: boolean;
  retainedFrom: number | null;
  latestSeq: number | null;
  events: BridgeEvent[];
  total_after: number;
  next_after: number | null;
  truncated: boolean;
  gap: boolean;
}

/**
 * Fixed-capacity ring of events for one application session.
 * Overflow drops the oldest event. Clients pull; nothing is pushed.
 * A gap between `after` and `retainedFrom` means those events are gone.
 */
export class EventBuffer {
  private readonly slots: Array<BridgeEvent | undefined>;
  private head = 0;
  private size = 0;
  private nextSeq = 1;

  constructor(readonly capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new Error("EventBuffer capacity must be a positive integer");
    }
    this.slots = new Array<BridgeEvent | undefined>(capacity);
  }

  push(kind: string, data: unknown = null): BridgeEvent {
    const event: BridgeEvent = {
      seq: this.nextSeq,
      at: new Date().toISOString(),
      kind,
      data,
    };
    this.nextSeq += 1;
    this.slots[this.head] = event;
    this.head = (this.head + 1) % this.capacity;
    if (this.size < this.capacity) {
      this.size += 1;
    }
    return event;
  }

  /** Smallest sequence still stored, or null when the buffer is empty. */
  retainedFrom(): number | null {
    if (this.size === 0) {
      return null;
    }
    const start = (this.head - this.size + this.capacity) % this.capacity;
    return this.slots[start]?.seq ?? null;
  }

  /** WP-33-A: sequence-bounded, paged snapshot (tail or oldest-first). */
  snapshot(sec: EventSnapshotOptions = {}): EventSnapshot {
    const after = sec.after ?? 0;
    const limit = sec.limit ?? 100;
    const tail = sec.tail ?? false;
    if (!Number.isSafeInteger(after) || after < 0) throw new RangeError("invalid snapshot after");
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw new RangeError("invalid snapshot limit");
    const retained = this.pull(0, this.capacity);
    const latestSeq = retained.length > 0 ? retained[retained.length - 1]!.seq : null;
    const available = retained.filter((e) => e.seq > after);
    const events = tail ? available.slice(-limit) : available.slice(0, limit);
    const son = events.length > 0 ? events[events.length - 1]!.seq : null;
    return {
      after, limit, tail,
      retainedFrom: this.retainedFrom(), latestSeq,
      events,
      total_after: available.length,
      next_after: !tail && available.length > events.length ? son : null,
      truncated: available.length > events.length,
      gap: this.size > 0 && after < ((this.retainedFrom() ?? 1) - 1),
    };
  }

  /** Events with `seq > after`, oldest first, capped by `limit`. */
  pull(after = 0, limit = 100): BridgeEvent[] {
    const out: BridgeEvent[] = [];
    if (this.size === 0 || limit < 1) {
      return out;
    }
    const start = (this.head - this.size + this.capacity) % this.capacity;
    for (let i = 0; i < this.size && out.length < limit; i += 1) {
      const event = this.slots[(start + i) % this.capacity];
      if (event !== undefined && event.seq > after) {
        out.push(event);
      }
    }
    return out;
  }
}

export interface DebugSession {
  id: string;
  engine: EngineId;
  createdAt: string;
  events: EventBuffer;
}

/** Bounded, immutable-shape view over a live session (no persistence claims). */
export function sessionSnapshot(session: DebugSession, sec: EventSnapshotOptions = {}) {
  return {
    session_id: session.id,
    engine: session.engine,
    createdAt: session.createdAt,
    event: session.events.snapshot(sec),
  };
}

export class SessionNotFoundError extends Error {
  readonly sessionId: string;

  constructor(sessionId: string) {
    super(`session not found: ${sessionId}`);
    this.name = "SessionNotFoundError";
    this.sessionId = sessionId;
  }
}

/** An expired session was live once; it is removed before this error is thrown. */
export class SessionExpiredError extends Error {
  readonly code = "session_expired";
  readonly sessionId: string;

  constructor(sessionId: string) {
    super(`session expired: ${sessionId}`);
    this.name = "SessionExpiredError";
    this.sessionId = sessionId;
  }
}

/**
 * In-process application sessions. The MCP transport stays stateless:
 * callers pass `session_id` on each tool call. There is no Mcp-Session-Id.
 */
export class SessionRegistry {
  private readonly sessions = new Map<string, DebugSession>();
  private ttlMs = 0;
  private onExpire?: (session: DebugSession) => void;

  constructor(private readonly eventCapacity = 256) {}

  /** Register an expiry cleanup callback so evicted sessions tear down live engines (MCP-03). */
  setOnExpire(handler: ((session: DebugSession) => void) | undefined): void {
    this.onExpire = handler;
  }

  private evictExpired(session: DebugSession): void {
    this.sessions.delete(session.id);
    if (this.onExpire) {
      try { this.onExpire(session); } catch { /* cleanup failure never crashes registry lookup */ }
    }
  }

  /** 0 keeps the legacy no-expiry behavior; positive values enforce TTL on get/require. */
  configureTtl(ttlMs: number): void {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 0) {
      throw new Error("session TTL must be 0 or a positive integer of milliseconds");
    }
    this.ttlMs = ttlMs;
  }

  open(engine: EngineId): DebugSession {
    const session: DebugSession = {
      id: randomUUID(),
      engine,
      createdAt: new Date().toISOString(),
      events: new EventBuffer(this.eventCapacity),
    };
    session.events.push("session.opened", { engine });
    this.sessions.set(session.id, session);
    return session;
  }

  private expired(session: DebugSession): boolean {
    if (this.ttlMs <= 0) return false;
    const created = Date.parse(session.createdAt);
    return !Number.isFinite(created) || Date.now() - created > this.ttlMs;
  }

  get(sessionId: string): DebugSession | undefined {
    const session = this.sessions.get(sessionId);
    if (session !== undefined && this.expired(session)) {
      this.evictExpired(session);
      return undefined;
    }
    return session;
  }

  require(sessionId: string): DebugSession {
    const session = this.sessions.get(sessionId);
    if (session === undefined) {
      throw new SessionNotFoundError(sessionId);
    }
    if (this.expired(session)) {
      this.evictExpired(session);
      throw new SessionExpiredError(sessionId);
    }
    return session;
  }

  close(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  list(): DebugSession[] {
    return [...this.sessions.values()].filter((session) => {
      if (this.expired(session)) {
        this.evictExpired(session);
        return false;
      }
      return true;
    });
  }

  get size(): number {
    return this.sessions.size;
  }
}

/** Process-wide registry shared by stdio and every stateless HTTP request. */
export const registry = new SessionRegistry();

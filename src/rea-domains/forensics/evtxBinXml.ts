// Windows EVTX BinXML decoder (templates, substitutions, typed values).
// All offsets inside a record are relative to its 64 KiB chunk.

export interface XmlElement {
  name: string;
  attrs: Record<string, string>;
  children: XmlElement[];
  text: string;
}

export interface EvtxEvent {
  event_id: number | null;
  provider: string | null;
  channel: string | null;
  computer: string | null;
  level: number | null;
  data: Record<string, string>;
}

type Raw = { type: number; start: number; size: number };
type Part = string | { sub: number; optional: boolean };
type Node =
  | { kind: "el"; name: string; attrs: Array<[string, Part[]]>; content: Array<Node | Part> }
  | { kind: "inst"; def: Node[]; values: Raw[] };

const MAX_DEPTH = 32;
const MAX_NODES = 20_000;

export class BinXmlChunk {
  private templates = new Map<number, Node[]>();
  private nodes = 0;

  constructor(private readonly buf: Buffer) {}

  /** Decode the BinXML fragment of one record: [start, end) inside the chunk. */
  decode(start: number, end: number): XmlElement[] {
    this.nodes = 0;
    return this.build(this.parse(start, end, 0).nodes, [], 0);
  }

  private utf16(at: number, chars: number): string {
    if (at < 0 || at + chars * 2 > this.buf.length) throw new RangeError("string out of chunk");
    return this.buf.toString("utf16le", at, at + chars * 2);
  }

  /** Name record: next(4) hash(2) length(2) chars NUL(2). Returns the bytes it occupies when inline. */
  private name(offset: number, here: number): { name: string; inline: number } {
    const chars = this.buf.readUInt16LE(offset + 6);
    return { name: this.utf16(offset + 8, chars), inline: offset === here ? 10 + chars * 2 : 0 };
  }

  private parse(pos: number, end: number, depth: number): { nodes: Node[]; pos: number } {
    const nodes: Node[] = [];
    while (pos < end) {
      const token = this.buf.readUInt8(pos);
      const kind = token & 0x0f;
      if (kind === 0x00) return { nodes, pos: pos + 1 };
      if (kind === 0x0f) { pos += 4; continue; }
      if (kind === 0x0c) {
        const inst = this.instance(pos, depth);
        nodes.push(inst.node);
        pos = inst.pos;
      } else if (kind === 0x01) {
        const el = this.element(pos, depth);
        nodes.push(el.node);
        pos = el.pos;
      } else throw new RangeError(`unexpected BinXML token 0x${token.toString(16)}`);
    }
    return { nodes, pos };
  }

  private element(pos: number, depth: number): { node: Node; pos: number } {
    if (depth > MAX_DEPTH || ++this.nodes > MAX_NODES) throw new RangeError("BinXML too large");
    const token = this.buf.readUInt8(pos);
    const nameOffset = this.buf.readUInt32LE(pos + 7);
    pos += 11;
    const tag = this.name(nameOffset, pos);
    pos += tag.inline;
    const node: Node = { kind: "el", name: tag.name, attrs: [], content: [] };
    if (token & 0x40) {
      const listEnd = pos + 4 + this.buf.readUInt32LE(pos);
      pos += 4;
      while (pos < listEnd) {
        const t = this.buf.readUInt8(pos) & 0x0f;
        if (t !== 0x06) throw new RangeError("attribute expected");
        const offset = this.buf.readUInt32LE(pos + 1);
        pos += 5;
        const attr = this.name(offset, pos);
        pos += attr.inline;
        const parts: Part[] = [];
        while (pos < listEnd && (this.buf.readUInt8(pos) & 0x0f) !== 0x06) {
          const p = this.part(pos);
          parts.push(p.part);
          pos = p.pos;
        }
        node.attrs.push([attr.name, parts]);
      }
    }
    const close = this.buf.readUInt8(pos) & 0x0f;
    pos += 1;
    if (close === 0x03) return { node, pos };
    if (close !== 0x02) throw new RangeError("element close expected");
    for (;;) {
      const t = this.buf.readUInt8(pos) & 0x0f;
      if (t === 0x04) return { node, pos: pos + 1 };
      if (t === 0x01) {
        const child = this.element(pos, depth + 1);
        node.content.push(child.node);
        pos = child.pos;
      } else if (t === 0x0c) {
        const inst = this.instance(pos, depth + 1);
        node.content.push(inst.node);
        pos = inst.pos;
      } else if (t === 0x0a) {
        const offset = this.buf.readUInt32LE(pos + 1);
        pos += 5 + this.name(offset, pos + 5).inline;
      } else if (t === 0x0b) {
        pos += 3 + this.buf.readUInt16LE(pos + 1) * 2;
      } else {
        const p = this.part(pos);
        node.content.push(p.part);
        pos = p.pos;
      }
    }
  }

  /** Text-like token: value, substitution, CDATA, character or entity reference. */
  private part(pos: number): { part: Part; pos: number } {
    const t = this.buf.readUInt8(pos) & 0x0f;
    if (t === 0x05) {
      if (this.buf.readUInt8(pos + 1) !== 0x01) throw new RangeError("unsupported inline value type");
      const chars = this.buf.readUInt16LE(pos + 2);
      return { part: this.utf16(pos + 4, chars), pos: pos + 4 + chars * 2 };
    }
    if (t === 0x0d || t === 0x0e) return { part: { sub: this.buf.readUInt16LE(pos + 1), optional: t === 0x0e }, pos: pos + 4 };
    if (t === 0x07) {
      const chars = this.buf.readUInt16LE(pos + 1);
      return { part: this.utf16(pos + 3, chars), pos: pos + 3 + chars * 2 };
    }
    if (t === 0x08) return { part: String.fromCharCode(this.buf.readUInt16LE(pos + 1)), pos: pos + 3 };
    if (t === 0x09) {
      const offset = this.buf.readUInt32LE(pos + 1);
      const ref = this.name(offset, pos + 5);
      const entities: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
      return { part: entities[ref.name] ?? `&${ref.name};`, pos: pos + 5 + ref.inline };
    }
    throw new RangeError(`unexpected BinXML content token ${t}`);
  }

  private instance(pos: number, depth: number): { node: Node; pos: number } {
    if (depth > MAX_DEPTH) throw new RangeError("BinXML too deep");
    const offset = this.buf.readUInt32LE(pos + 6);
    pos += 10;
    // Definition: next(4) guid(16) size(4) body; inline on first use in the chunk.
    const size = this.buf.readUInt32LE(offset + 20);
    let def = this.templates.get(offset);
    if (!def) {
      def = this.parse(offset + 24, Math.min(offset + 24 + size, this.buf.length), depth + 1).nodes;
      this.templates.set(offset, def);
    }
    if (offset === pos) pos += 24 + size;
    const count = this.buf.readUInt32LE(pos);
    pos += 4;
    if (count > 4096) throw new RangeError("too many substitutions");
    const values: Raw[] = [];
    let data = pos + count * 4;
    for (let i = 0; i < count; i++) {
      const len = this.buf.readUInt16LE(pos + i * 4);
      values.push({ type: this.buf.readUInt8(pos + i * 4 + 2), start: data, size: len });
      data += len;
    }
    if (data > this.buf.length) throw new RangeError("substitution values out of chunk");
    return { node: { kind: "inst", def, values }, pos: data };
  }

  private build(nodes: Node[], values: Raw[], depth: number): XmlElement[] {
    if (depth > MAX_DEPTH) throw new RangeError("BinXML too deep");
    const out: XmlElement[] = [];
    for (const node of nodes) {
      if (node.kind === "inst") {
        out.push(...this.build(node.def, node.values, depth + 1));
        continue;
      }
      const el: XmlElement = { name: node.name, attrs: {}, children: [], text: "" };
      for (const [name, parts] of node.attrs) {
        // An attribute whose optional value is null does not exist.
        if (parts.every((p) => typeof p !== "string" && p.optional && (values[p.sub]?.type ?? 0) === 0)) continue;
        el.attrs[name] = parts.map((p) => (typeof p === "string" ? p : this.text(values[p.sub]))).join("");
      }
      for (const item of node.content) {
        if (typeof item === "string") el.text += item;
        else if ("sub" in item) {
          const raw = values[item.sub];
          if (raw?.type === 0x21) {
            el.children.push(...this.build(this.parse(raw.start, raw.start + raw.size, depth + 1).nodes, [], depth + 1));
          } else el.text += this.text(raw);
        } else el.children.push(...this.build([item], values, depth + 1));
      }
      out.push(el);
    }
    return out;
  }

  private text(raw: Raw | undefined): string {
    if (!raw || raw.type === 0 || raw.size === 0) return "";
    const b = this.buf.subarray(raw.start, raw.start + raw.size);
    if (raw.type & 0x80) {
      const base = raw.type & 0x7f;
      if (base === 1) return b.toString("utf16le").split("\0").filter(Boolean).join(", ");
      const width = ({ 3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 17: 8, 20: 4, 21: 8 } as Record<number, number>)[base];
      if (!width) return b.toString("hex");
      const items: string[] = [];
      for (let i = 0; i + width <= b.length; i += width) items.push(this.scalar(base, b.subarray(i, i + width)));
      return items.join(", ");
    }
    return this.scalar(raw.type, b);
  }

  private scalar(type: number, b: Buffer): string {
    const hex = (i: number, n: number) => b.toString("hex", i, i + n);
    switch (type) {
      case 1: return b.toString("utf16le").replace(/\0+$/, "");
      case 2: return b.toString("latin1").replace(/\0+$/, "");
      case 3: return String(b.readInt8(0));
      case 4: return String(b.readUInt8(0));
      case 5: return String(b.readInt16LE(0));
      case 6: return String(b.readUInt16LE(0));
      case 7: return String(b.readInt32LE(0));
      case 8: return String(b.readUInt32LE(0));
      case 9: return String(b.readBigInt64LE(0));
      case 10: return String(b.readBigUInt64LE(0));
      case 11: return String(b.readFloatLE(0));
      case 12: return String(b.readDoubleLE(0));
      case 13: return b.readUInt32LE(0) ? "true" : "false";
      case 15: {
        const le = (i: number, n: number) => Buffer.from(b.subarray(i, i + n)).reverse().toString("hex");
        return `{${le(0, 4)}-${le(4, 2)}-${le(6, 2)}-${hex(8, 2)}-${hex(10, 6)}}`;
      }
      case 16: return b.length === 8 ? `0x${b.readBigUInt64LE(0).toString(16)}` : `0x${b.readUInt32LE(0).toString(16)}`;
      case 17: return filetime(b.readBigUInt64LE(0));
      case 18: {
        const [y, mo, , d, h, mi, s, ms] = Array.from({ length: 8 }, (_, i) => b.readUInt16LE(i * 2));
        const p = (n: number, w = 2) => String(n).padStart(w, "0");
        return `${p(y!, 4)}-${p(mo!)}-${p(d!)}T${p(h!)}:${p(mi!)}:${p(s!)}.${p(ms!, 3)}Z`;
      }
      case 19: {
        const count = b.readUInt8(1);
        let sid = `S-${b.readUInt8(0)}-${b.readUIntBE(2, 6)}`;
        for (let i = 0; i < count; i++) sid += `-${b.readUInt32LE(8 + i * 4)}`;
        return sid;
      }
      case 20: return `0x${b.readUInt32LE(0).toString(16)}`;
      case 21: return `0x${b.readBigUInt64LE(0).toString(16)}`;
      default: return b.toString("hex");
    }
  }
}

function filetime(ft: bigint): string {
  const ms = Number(ft / 10000n - 11644473600000n);
  return Number.isFinite(ms) && Math.abs(ms) < 8.64e15 ? new Date(ms).toISOString() : String(ft);
}

const child = (el: XmlElement | undefined, name: string) => el?.children.find((c) => c.name === name);

/** The fields an analyst reads first, from a decoded <Event> tree. */
export function summarizeEvent(roots: XmlElement[]): EvtxEvent {
  const event = roots.find((r) => r.name === "Event");
  if (!event) throw new RangeError("no <Event> element");
  const system = child(event, "System");
  const int = (v: string | undefined) => (v !== undefined && /^\d+$/.test(v) ? Number(v) : null);
  const data: Record<string, string> = {};
  let fields = 0;
  const add = (key: string, value: string) => {
    if (fields >= 64) return;
    let name = key;
    for (let i = 2; name in data; i++) name = `${key}_${i}`;
    data[name] = value.length > 2048 ? `${value.slice(0, 2048)}…` : value;
    fields++;
  };
  const walk = (el: XmlElement, path: string) => {
    if (!el.children.length) {
      if (el.text) add(path, el.text);
      return;
    }
    for (const c of el.children) walk(c, path ? `${path}.${c.name}` : c.name);
  };
  for (const c of child(event, "EventData")?.children ?? []) add(c.attrs["Name"] || c.name, c.text);
  for (const c of child(event, "UserData")?.children ?? []) walk(c, c.name);
  return {
    event_id: int(child(system, "EventID")?.text),
    provider: child(system, "Provider")?.attrs["Name"] ?? null,
    channel: child(system, "Channel")?.text || null,
    computer: child(system, "Computer")?.text || null,
    level: int(child(system, "Level")?.text),
    data,
  };
}

const FILE_MAGIC = "ElfFile\0";
const CHUNK_MAGIC = "ElfChnk\0";
const CHUNK = 65536;

/** Every record of an EVTX file; undecodable records are yielded without `event`. */
export function* evtxRecords(buf: Buffer): Generator<{ record_id: number; time: number; event?: EvtxEvent }> {
  if (buf.length < 4096 || buf.toString("latin1", 0, 8) !== FILE_MAGIC) throw new Error("not an EVTX file");
  for (let at = 4096; at + 512 <= buf.length; at += CHUNK) {
    if (buf.toString("latin1", at, at + 8) !== CHUNK_MAGIC) continue;
    const chunk = buf.subarray(at, Math.min(at + CHUNK, buf.length));
    const xml = new BinXmlChunk(chunk);
    const end = Math.min(chunk.readUInt32LE(48), chunk.length);
    for (let off = 512; off + 28 <= end; ) {
      const size = chunk.readUInt32LE(off + 4);
      if (chunk.readUInt32LE(off) !== 0x2a2a || size < 28 || off + size > end) break;
      let event: EvtxEvent | undefined;
      try {
        event = summarizeEvent(xml.decode(off + 24, off + size - 4));
      } catch {
        /* reported by the absent event */
      }
      yield {
        record_id: Number(chunk.readBigUInt64LE(off + 8)),
        time: Number(chunk.readBigUInt64LE(off + 16) / 10000n - 11644473600000n),
        ...(event ? { event } : {}),
      };
      off += size;
    }
  }
}

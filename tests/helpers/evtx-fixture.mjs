// Builds a minimal but structurally real EVTX file: every record is a BinXML
// template instance (inline on first use) with substitutions, like Windows writes.
const u8 = (n) => Buffer.from([n]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b; };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const wide = (s) => Buffer.from(s, "utf16le");

function template(at, fields) {
  const parts = [];
  let pos = at;
  const put = (...bufs) => { for (const b of bufs) { parts.push(b); pos += b.length; } };
  const name = (s) => put(u32(0), u16(0), u16(s.length), wide(s), u16(0));
  const value = (v) => (typeof v === "number" ? put(u8(0x0e), u16(v), u8(1)) : put(u8(0x05), u8(1), u16(v.length), wide(v)));
  const el = (tag, attrs, children) => {
    put(u8(attrs.length ? 0x41 : 0x01), u16(0xffff), u32(0), u32(pos + 11));
    name(tag);
    if (attrs.length) {
      const sizeIndex = parts.length;
      put(u32(0));
      const start = pos;
      for (const [k, v] of attrs) {
        put(u8(0x06), u32(pos + 5));
        name(k);
        value(v);
      }
      parts[sizeIndex] = u32(pos - start);
    }
    if (children === null) return put(u8(0x03));
    put(u8(0x02));
    for (const c of children) Array.isArray(c) ? el(...c) : value(c);
    put(u8(0x04));
  };
  put(u8(0x0f), u8(1), u8(1), u8(0));
  el("Event", [], [
    ["System", [], [["Provider", [["Name", 0]], null], ["EventID", [], [1]], ["Channel", [], [2]], ["Computer", [], ["host1"]]]],
    ["EventData", [], fields.map((f, i) => ["Data", [["Name", f]], [3 + i]])],
  ]);
  put(u8(0x00));
  return Buffer.concat(parts);
}

/** events: [{ time: ms, provider, id, channel, data: {name: value} }] */
export function buildEvtx(events) {
  const chunk = Buffer.alloc(65536);
  chunk.write("ElfChnk\0", 0, "ascii");
  let off = 512;
  events.forEach((ev, index) => {
    const names = Object.keys(ev.data ?? {});
    const values = [[1, wide(ev.provider ?? "Test")], [6, u16(ev.id)], [1, wide(ev.channel ?? "Security")], ...names.map((n) => [1, wide(String(ev.data[n]))])];
    const bodyStart = off + 24;
    const defOffset = bodyStart + 4 + 10;
    const body = template(defOffset + 24, names);
    const binxml = Buffer.concat([
      u8(0x0f), u8(1), u8(1), u8(0),
      u8(0x0c), u8(1), u32(1), u32(defOffset),
      u32(0), Buffer.alloc(16), u32(body.length), body,
      u32(values.length), ...values.map(([type, b]) => Buffer.concat([u16(b.length), u8(type), u8(0)])), ...values.map(([, b]) => b),
    ]);
    const size = 24 + binxml.length + 4;
    const filetime = 116444736000000000n + BigInt(ev.time) * 10000n;
    Buffer.concat([u32(0x2a2a), u32(size), u64(index + 1), u64(filetime), binxml, u32(size)]).copy(chunk, off);
    off += size;
  });
  chunk.writeUInt32LE(off, 48);
  const header = Buffer.alloc(4096);
  header.write("ElfFile\0", 0, "ascii");
  header.writeUInt32LE(128, 32);
  header.writeUInt16LE(1, 36);
  header.writeUInt16LE(3, 38);
  header.writeUInt16LE(1, 42);
  return Buffer.concat([header, chunk]);
}

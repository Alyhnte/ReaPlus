// Apple property list: ikili (bplist00) ve XML.
export type PlistValue = null | boolean | number | string | PlistValue[] | { [k: string]: PlistValue };

function binary(b: Buffer): PlistValue {
  if (b.length < 40) throw new Error("kesik bplist");
  const t = b.subarray(b.length - 32);
  const offSize = t[6]!, refSize = t[7]!;
  const n = Number(t.readBigUInt64BE(8)), top = Number(t.readBigUInt64BE(16)), table = Number(t.readBigUInt64BE(24));
  const uint = (o: number, len: number) => {
    let v = 0;
    for (let i = 0; i < len; i++) v = v * 256 + b[o + i]!;
    return v;
  };
  if (!offSize || !refSize || n > 200_000 || table + n * offSize > b.length) throw new Error("bozuk bplist trailer");
  let butce = 500_000;
  const obj = (ref: number, depth: number): PlistValue => {
    if (ref >= n || depth > 32 || --butce < 0) throw new Error("bozuk/aşırı büyük bplist");
    let p = uint(table + ref * offSize, offSize);
    const marker = b[p++]!;
    const type = marker >> 4;
    let len = marker & 0x0f;
    if (type === 0) return len === 8 ? false : len === 9 ? true : null;
    if (type === 1) { const w = 1 << len; return w === 8 ? Number(b.readBigInt64BE(p)) : uint(p, Math.min(w, 8)); }
    if (type === 2) return len === 2 ? b.readFloatBE(p) : b.readDoubleBE(p);
    if (type === 3) return new Date(Date.UTC(2001, 0, 1) + b.readDoubleBE(p) * 1000).toISOString();
    if (type === 8) return uint(p, len + 1);
    if (len === 0x0f) {
      const w = 1 << (b[p]! & 0x0f);
      len = uint(p + 1, w);
      p += 1 + w;
    }
    if (type === 4) return b.toString("base64", p, p + len);
    if (type === 5) return b.toString("latin1", p, p + len);
    if (type === 6) return Buffer.from(b.subarray(p, p + len * 2)).swap16().toString("utf16le");
    if (type === 0xa || type === 0xc) return Array.from({ length: len }, (_, i) => obj(uint(p + i * refSize, refSize), depth + 1));
    if (type === 0xd) {
      const out: { [k: string]: PlistValue } = {};
      for (let i = 0; i < len; i++) out[String(obj(uint(p + i * refSize, refSize), depth + 1))] = obj(uint(p + (len + i) * refSize, refSize), depth + 1);
      return out;
    }
    throw new Error(`bilinmeyen bplist türü ${type}`);
  };
  return obj(top, 0);
}

const xmlMetin = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");

function xml(text: string): PlistValue {
  const body = text.replace(/<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>/g, "");
  const tokens = body.match(/<[^>]+>|[^<]+/g) ?? [];
  let i = 0;
  const skip = () => { while (i < tokens.length && !tokens[i]!.startsWith("<")) i++; };
  const value = (depth: number): PlistValue => {
    skip();
    const tag = tokens[i++];
    if (!tag || depth > 32) throw new Error("bozuk XML plist");
    const name = /^<([a-zA-Z]+)/.exec(tag)?.[1];
    const empty = tag.endsWith("/>");
    if (name === "plist") return value(depth + 1);
    if (name === "true" || name === "false") { if (!empty) i++; return name === "true"; }
    if (name === "dict" || name === "array") {
      const arr: PlistValue[] = [];
      const dict: { [k: string]: PlistValue } = {};
      if (!empty) {
        for (;;) {
          skip();
          if (i >= tokens.length) throw new Error("kapanmamış plist öğesi");
          if (tokens[i]!.startsWith("</")) { i++; break; }
          if (name === "array") arr.push(value(depth + 1));
          else {
            const k = value(depth + 1);
            dict[String(k)] = value(depth + 1);
          }
        }
      }
      return name === "array" ? arr : dict;
    }
    let s = "";
    if (!empty) {
      while (i < tokens.length && !tokens[i]!.startsWith("</")) s += tokens[i++];
      i++;
    }
    s = xmlMetin(s);
    return name === "integer" || name === "real" ? Number(s) : s;
  };
  return value(0);
}

export function parsePlist(b: Buffer): PlistValue {
  return b.toString("latin1", 0, 8) === "bplist00" ? binary(b) : xml(b.toString("utf8"));
}

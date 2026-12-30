// Android ikili XML (AXML) ağaç çözücüsü ve resources.arsc'den kimlik -> değer okuması.

export type XmlNode = { tag: string; attrs: Record<string, string | number | boolean>; children: XmlNode[] };

export function parseStringPoolAll(buf: Buffer, off: number, size: number): string[] {
  if (off + 28 > buf.length || size < 28) return [];
  const count = buf.readUInt32LE(off + 8);
  const utf8 = (buf.readUInt32LE(off + 16) & 0x100) !== 0;
  const start = off + buf.readUInt32LE(off + 20);
  const base = off + buf.readUInt16LE(off + 2);
  const end = Math.min(buf.length, off + size);
  const out: string[] = [];
  for (let i = 0; i < count && base + i * 4 + 4 <= end; i++) {
    let p = start + buf.readUInt32LE(base + i * 4);
    if (p + 2 > end) { out.push(""); continue; }
    if (utf8) {
      if ((buf[p++] as number) & 0x80) p++;
      let n = buf[p++] as number;
      if (n & 0x80) n = ((n & 0x7f) << 8) | (buf[p++] as number);
      out.push(buf.toString("utf8", p, Math.min(end, p + n)));
    } else {
      let n = buf.readUInt16LE(p); p += 2;
      if (n & 0x8000) { n = ((n & 0x7fff) << 16) | buf.readUInt16LE(p); p += 2; }
      out.push(buf.toString("utf16le", p, Math.min(end, p + n * 2)));
    }
  }
  return out;
}

// Ad havuzu silinmiş (obfuscate) manifestlerde öznitelik adı kaynak kimliğinden gelir.
const ATTR_IDS: Record<number, string> = {
  0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission",
  0x01010007: "readPermission", 0x01010008: "writePermission", 0x01010009: "protectionLevel", 0x0101000f: "debuggable",
  0x01010010: "exported", 0x01010018: "authorities", 0x0101001b: "grantUriPermissions", 0x01010026: "mimeType",
  0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002a: "path", 0x0101002b: "pathPrefix",
  0x0101002c: "pathPattern", 0x0101020c: "minSdkVersion", 0x0101021b: "versionCode", 0x0101021c: "versionName",
  0x01010270: "targetSdkVersion", 0x01010272: "testOnly", 0x01010280: "allowBackup", 0x010104ea: "extractNativeLibs",
  0x010104ec: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
};

export function parseAxml(buf: Buffer): XmlNode | null {
  if (buf.length < 8 || buf.readUInt16LE(0) !== 0x0003) return null;
  const fileSize = Math.min(buf.readUInt32LE(4), buf.length);
  let pos = buf.readUInt16LE(2);
  let strings: string[] = [];
  let ids: number[] = [];
  const root: XmlNode = { tag: "#root", attrs: {}, children: [] };
  const stack: XmlNode[] = [root];
  while (pos + 8 <= fileSize) {
    const type = buf.readUInt16LE(pos);
    const header = buf.readUInt16LE(pos + 2);
    const size = buf.readUInt32LE(pos + 4);
    if (size < 8 || pos + size > fileSize) break;
    if (type === 0x0001) strings = parseStringPoolAll(buf, pos, size);
    else if (type === 0x0180) {
      ids = [];
      for (let p = pos + header; p + 4 <= pos + size; p += 4) ids.push(buf.readUInt32LE(p));
    } else if (type === 0x0102 && header + 20 <= size) {
      const ext = pos + header;
      const node: XmlNode = { tag: strings[buf.readUInt32LE(ext + 4)] ?? "", attrs: {}, children: [] };
      const attrStart = buf.readUInt16LE(ext + 8);
      const attrSize = buf.readUInt16LE(ext + 10);
      const attrCount = buf.readUInt16LE(ext + 12);
      for (let a = 0; a < attrCount && attrSize >= 20; a++) {
        const o = ext + attrStart + a * attrSize;
        if (o + 20 > pos + size) break;
        const nameIdx = buf.readUInt32LE(o + 4);
        const raw = buf.readInt32LE(o + 8);
        const valType = buf[o + 15] as number;
        const data = buf.readInt32LE(o + 16);
        const name = strings[nameIdx] || ATTR_IDS[ids[nameIdx] ?? 0] || "";
        if (!name) continue;
        if (valType === 0x03) node.attrs[name] = strings[data] ?? strings[raw] ?? "";
        else if (raw >= 0 && raw < strings.length) node.attrs[name] = strings[raw] as string;
        else if (valType === 0x12) node.attrs[name] = data !== 0;
        else if (valType === 0x01) node.attrs[name] = `@0x${(data >>> 0).toString(16).padStart(8, "0")}`;
        else node.attrs[name] = data;
      }
      (stack[stack.length - 1] as XmlNode).children.push(node);
      stack.push(node);
    } else if (type === 0x0103 && stack.length > 1) stack.pop();
    pos += size;
  }
  return root.children[0] ?? null;
}

// resources.arsc: verilen kimliğin dizge değeri (varsayılan yapılandırma öncelikli).
export function arscString(arsc: Buffer, resId: number): string | null {
  if (arsc.length < 12 || arsc.readUInt16LE(0) !== 0x0002) return null;
  const wantPkg = resId >>> 24;
  const wantType = (resId >>> 16) & 0xff;
  const wantEntry = resId & 0xffff;
  let global: string[] = [];
  let found: string | null = null;
  let pos = arsc.readUInt16LE(2);
  while (pos + 8 <= arsc.length) {
    const type = arsc.readUInt16LE(pos);
    const size = arsc.readUInt32LE(pos + 4);
    if (size < 8 || pos + size > arsc.length) break;
    if (type === 0x0001 && !global.length) global = parseStringPoolAll(arsc, pos, size);
    else if (type === 0x0200 && arsc.readUInt32LE(pos + 8) === wantPkg) {
      let c = pos + arsc.readUInt16LE(pos + 2);
      while (c + 8 <= pos + size) {
        const ct = arsc.readUInt16LE(c);
        const ch = arsc.readUInt16LE(c + 2);
        const cs = arsc.readUInt32LE(c + 4);
        if (cs < 8 || c + cs > pos + size) break;
        if (ct === 0x0201 && arsc[c + 8] === wantType) {
          const flags = arsc[c + 9] as number;
          const count = arsc.readUInt32LE(c + 12);
          const entriesStart = c + arsc.readUInt32LE(c + 16);
          let rel = -1;
          if (flags & 0x01) {
            // sparse: (idx u16, offset/4 u16) çiftleri
            for (let i = 0; i < count; i++) if (arsc.readUInt16LE(c + ch + i * 4) === wantEntry) rel = arsc.readUInt16LE(c + ch + i * 4 + 2) * 4;
          } else if (wantEntry < count) {
            if (flags & 0x02) {
              const v = arsc.readUInt16LE(c + ch + wantEntry * 2);
              if (v !== 0xffff) rel = v * 4;
            } else {
              const v = arsc.readUInt32LE(c + ch + wantEntry * 4);
              if (v !== 0xffffffff) rel = v;
            }
          }
          if (rel >= 0) {
            const e = entriesStart + rel;
            const eflags = arsc.readUInt16LE(e + 2);
            let dataType = -1;
            let data = 0;
            if (eflags & 0x08) { dataType = eflags >>> 8; data = arsc.readUInt32LE(e + 4); }
            else if (!(eflags & 0x01)) { const v = e + arsc.readUInt16LE(e); dataType = arsc[v + 3] as number; data = arsc.readUInt32LE(v + 4); }
            if (dataType === 0x03 && global[data] !== undefined) {
              // Yapılandırma baytları sıfırsa varsayılan tablo.
              const isDefault = arsc.subarray(c + 24, c + ch).every((x) => x === 0);
              if (isDefault) return global[data] as string;
              found ??= global[data] as string;
            }
          }
        }
        c += cs;
      }
    }
    pos += size;
  }
  return found;
}

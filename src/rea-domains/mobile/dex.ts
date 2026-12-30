// Java gerektirmeyen DEX okuyucu: sınıf/metot/dizgi tabloları ve bayt kodundan
// gerçek çağrı (invoke-*) ile dizgi (const-string) referansları.

export type DexMethodDef = { sig: string; cls: string; name: string; codeOff: number; access: number };
export type DexRef = { caller: string; target: string; kind: "invoke" | "const-string"; offset: number };
export type Dex = {
  strings: string[];
  classes: { name: string; superclass: string | null; access: number; methods: DexMethodDef[] }[];
  methodRefs: string[];
  refs(visit: (r: DexRef) => void): void;
};

const PRIM: Record<string, string> = { V: "void", Z: "boolean", B: "byte", S: "short", C: "char", I: "int", J: "long", F: "float", D: "double" };
export function javaType(d: string): string {
  let n = 0;
  while (d[n] === "[") n++;
  const t = d.slice(n);
  return (PRIM[t] ?? (t.startsWith("L") && t.endsWith(";") ? t.slice(1, -1).replace(/\//g, ".") : t)) + "[]".repeat(n);
}

// Dalvik komut genişlikleri (16 bitlik birim), opcode 0x00..0xff.
const WIDTH: number[] = (() => {
  const w = new Array<number>(256).fill(1);
  const set = (a: number, b: number, v: number) => { for (let i = a; i <= b; i++) w[i] = v; };
  for (const [a, b] of [[0x02, 0x02], [0x05, 0x05], [0x08, 0x08], [0x13, 0x13], [0x15, 0x16], [0x19, 0x1a], [0x1c, 0x1c], [0x1f, 0x20], [0x22, 0x23], [0x29, 0x29], [0x2d, 0x3d], [0x44, 0x6d], [0x90, 0xaf], [0xd0, 0xe2], [0xfe, 0xff]] as const) set(a, b, 2);
  for (const [a, b] of [[0x03, 0x03], [0x06, 0x06], [0x09, 0x09], [0x14, 0x14], [0x17, 0x17], [0x1b, 0x1b], [0x24, 0x26], [0x2a, 0x2c], [0x6e, 0x72], [0x74, 0x78], [0xfc, 0xfd]] as const) set(a, b, 3);
  set(0xfa, 0xfb, 4);
  w[0x18] = 5;
  return w;
})();

export function parseDex(b: Buffer): Dex {
  if (b.length < 0x70 || b.toString("latin1", 0, 4) !== "dex\n") throw new Error("DEX sihri yok");
  const u32 = (o: number) => b.readUInt32LE(o);
  const table = (countOff: number, itemSize: number) => {
    const n = u32(countOff);
    const off = u32(countOff + 4);
    if (n > 4_000_000 || (n > 0 && off + n * itemSize > b.length)) throw new Error("bozuk DEX tablosu");
    return { n, off };
  };
  const uleb = (p: number): [number, number] => {
    let v = 0, shift = 0, c: number;
    do {
      if (p >= b.length || shift > 28) throw new Error("bozuk uleb128");
      c = b[p++]!;
      v |= (c & 0x7f) << shift;
      shift += 7;
    } while (c & 0x80);
    return [v >>> 0, p];
  };
  const sIds = table(56, 4), tIds = table(64, 4), pIds = table(72, 12), mIds = table(88, 8), cDefs = table(96, 32);
  const strings: string[] = new Array<string>(sIds.n);
  for (let i = 0; i < sIds.n; i++) {
    const [, p] = uleb(u32(sIds.off + i * 4));
    const end = b.indexOf(0, p);
    // MUTF-8: BMP içinde UTF-8 ile aynıdır.
    strings[i] = b.toString("utf8", p, end < 0 ? b.length : end);
  }
  const type = (i: number) => strings[u32(tIds.off + i * 4)] ?? "?";
  const protos: string[] = [];
  for (let i = 0; i < pIds.n; i++) {
    const o = pIds.off + i * 12;
    const params: string[] = [];
    const list = u32(o + 8);
    if (list) for (let k = 0; k < Math.min(u32(list), 255); k++) params.push(javaType(type(b.readUInt16LE(list + 4 + k * 2))));
    protos.push(`(${params.join(",")})${javaType(type(u32(o + 4)))}`);
  }
  const methodRefs: string[] = new Array<string>(mIds.n);
  const methodParts: { cls: string; name: string }[] = new Array(mIds.n);
  for (let i = 0; i < mIds.n; i++) {
    const o = mIds.off + i * 8;
    const cls = javaType(type(b.readUInt16LE(o)));
    const name = strings[u32(o + 4)] ?? "?";
    methodParts[i] = { cls, name };
    methodRefs[i] = `${cls}.${name}${protos[b.readUInt16LE(o + 2)] ?? "()"}`;
  }
  const classes: Dex["classes"] = [];
  for (let i = 0; i < cDefs.n; i++) {
    const o = cDefs.off + i * 32;
    const sup = u32(o + 8);
    const methods: DexMethodDef[] = [];
    let p = u32(o + 24);
    if (p) {
      let sf: number, inf: number, dm: number, vm: number;
      [sf, p] = uleb(p); [inf, p] = uleb(p); [dm, p] = uleb(p); [vm, p] = uleb(p);
      for (let k = 0; k < sf + inf; k++) { [, p] = uleb(p); [, p] = uleb(p); }
      for (const n of [dm, vm]) {
        let idx = 0;
        for (let k = 0; k < n; k++) {
          let diff: number, access: number, codeOff: number;
          [diff, p] = uleb(p); [access, p] = uleb(p); [codeOff, p] = uleb(p);
          idx += diff;
          if (idx >= mIds.n) throw new Error("bozuk metot indeksi");
          methods.push({ sig: methodRefs[idx]!, ...methodParts[idx]!, codeOff, access });
        }
      }
    }
    classes.push({ name: javaType(type(u32(o))), superclass: sup === 0xffffffff ? null : javaType(type(sup)), access: u32(o + 4), methods });
  }

  const refs: Dex["refs"] = (visit) => {
    for (const c of classes) for (const m of c.methods) {
      if (!m.codeOff || m.codeOff + 16 > b.length) continue;
      const n = u32(m.codeOff + 12);
      const start = m.codeOff + 16;
      if (start + n * 2 > b.length) continue;
      for (let i = 0; i < n;) {
        const unit = b.readUInt16LE(start + i * 2);
        const op = unit & 0xff;
        const at = (k: number) => b.readUInt16LE(start + (i + k) * 2);
        let width = WIDTH[op]!;
        if (unit === 0x0100 && i + 2 <= n) width = at(1) * 2 + 4;
        else if (unit === 0x0200 && i + 2 <= n) width = at(1) * 4 + 2;
        else if (unit === 0x0300 && i + 4 <= n) width = Math.floor((at(1) * (at(2) + at(3) * 65536) + 1) / 2) + 4;
        if (i + width > n) break;
        if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
          const t = methodRefs[at(1)];
          if (t) visit({ caller: m.sig, target: t, kind: "invoke", offset: i });
        } else if (op === 0x1a || op === 0x1b) {
          const t = strings[op === 0x1a ? at(1) : at(1) + at(2) * 65536];
          if (t !== undefined) visit({ caller: m.sig, target: t, kind: "const-string", offset: i });
        }
        i += width;
      }
    }
  };
  return { strings, classes, methodRefs, refs };
}

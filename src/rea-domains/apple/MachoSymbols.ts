// Mach-O LC_SYMTAB sembol adları (ince ya da FAT'in ilk dilimi), salt okuma.
export function machoSymbols(b: Buffer, maks = 20_000): string[] {
  let taban = 0;
  if (b.length < 32) return [];
  const fat = b.readUInt32BE(0);
  if (fat === 0xcafebabe || fat === 0xbebafeca) {
    const n = b.readUInt32BE(4);
    if (n === 0 || n > 32) return [];
    taban = b.readUInt32BE(16);
  }
  if (taban + 32 > b.length) return [];
  const m = b.readUInt32BE(taban);
  const le = m === 0xcffaedfe || m === 0xcefaedfe;
  const is64 = m === 0xcffaedfe || m === 0xfeedfacf;
  if (!le && m !== 0xfeedfacf && m !== 0xfeedface) return [];
  const u32 = (o: number) => (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const ncmds = Math.min(u32(taban + 16), 4096);
  let o = taban + (is64 ? 32 : 28);
  for (let i = 0; i < ncmds && o + 8 <= b.length; i++) {
    const cmd = u32(o), boy = u32(o + 4);
    if (boy < 8) break;
    if (cmd === 2 && o + 24 <= b.length) { // LC_SYMTAB
      const symoff = taban + u32(o + 8), nsyms = u32(o + 12), stroff = taban + u32(o + 16), strsize = u32(o + 20);
      const adim = is64 ? 16 : 12;
      const out: string[] = [];
      for (let k = 0; k < nsyms && out.length < maks && symoff + (k + 1) * adim <= b.length; k++) {
        const x = u32(symoff + k * adim);
        if (!x || x >= strsize) continue;
        const s = stroff + x;
        const e = b.indexOf(0, s);
        if (e > s && e - s < 512) out.push(b.subarray(s, e).toString("utf8").replace(/^_/, ""));
      }
      return out;
    }
    o += boy;
  }
  return [];
}

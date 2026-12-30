// reaplus_binary_gadgets: ELF/PE yürütülebilir bölümlerinden x86/x86-64 ROP/JOP
// gadget taraması. Kısıtlı bir komut çözücü kullanır: yalnız tanıdığı komutlardan
// oluşan dizileri raporlar (tanımadığı komut içeren aday atılır, uydurulmaz).
import { closeSync, existsSync, fstatSync, openSync, readFileSync } from "node:fs";

const R64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const R32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];

interface Komut { metin: string; boy: number; bitis: boolean }

const ALU: Record<number, string> = { 0x01: "add", 0x09: "or", 0x21: "and", 0x29: "sub", 0x31: "xor", 0x39: "cmp", 0x85: "test", 0x87: "xchg", 0x89: "mov" };

export function x86Coz(b: Buffer, o: number, x64: boolean): Komut | null {
  let p = o, rex = 0;
  if (x64 && p < b.length && ((b[p] as number) & 0xf0) === 0x40) rex = b[p++] as number;
  const op = b[p++];
  if (op === undefined) return null;
  const w = (rex & 8) !== 0, R = (rex & 4) << 1, B = (rex & 1) << 3;
  const yigin = x64 ? R64 : R32;
  const genis = w ? R64 : R32;
  const k = (metin: string, bitis = false): Komut | null => (p <= b.length ? { metin, boy: p - o, bitis } : null);
  if (op >= 0x58 && op <= 0x5f) return k(`pop ${yigin[(op - 0x58) | B]}`);
  if (op >= 0x50 && op <= 0x57) return k(`push ${yigin[(op - 0x50) | B]}`);
  if (op === 0xc3) return k("ret", true);
  if (op === 0xc2) { if (p + 2 > b.length) return null; const n = b.readUInt16LE(p); p += 2; return k(`ret 0x${n.toString(16)}`, true); }
  if (op === 0x90) return k(rex & 1 ? `xchg ${genis[8]}, ${genis[0]}` : "nop");
  if (op >= 0x91 && op <= 0x97) return k(`xchg ${genis[0]}, ${genis[(op - 0x90) | B]}`);
  if (op === 0xc9) return k("leave");
  if (op === 0xf4) return k("hlt");
  if (op === 0xcd) { const n = b[p++]; return n === 0x80 ? k("int 0x80", true) : null; }
  if (op === 0x0f) return b[p++] === 0x05 ? k("syscall", true) : null;
  if (!x64 && op >= 0x40 && op <= 0x4f) return k(`${op < 0x48 ? "inc" : "dec"} ${R32[op & 7]}`);
  const modrm = (): { mod: number; reg: number; rm: string; kayitMi: boolean; ham: number } | null => {
    const m = b[p++];
    if (m === undefined) return null;
    const mod = m >> 6, reg = ((m >> 3) & 7) | R, ham = m & 7;
    if (mod === 3) return { mod, reg, rm: genis[ham | B] as string, kayitMi: true, ham: ham | B };
    let taban = ham;
    let indeks = "";
    if (ham === 4) {
      const sib = b[p++];
      if (sib === undefined) return null;
      taban = sib & 7;
      const i = ((sib >> 3) & 7) | ((rex & 2) << 2);
      if (i !== 4) indeks = ` + ${yigin[i]}*${1 << (sib >> 6)}`;
    }
    if (mod === 0 && taban === 5) return null; // rip/mutlak göreli: gadget değeri yok
    let ek = 0;
    if (mod === 1) { if (p >= b.length) return null; ek = b.readInt8(p); p += 1; }
    else if (mod === 2) { if (p + 4 > b.length) return null; ek = b.readInt32LE(p); p += 4; }
    const kaydirma = ek ? ` ${ek < 0 ? "-" : "+"} 0x${Math.abs(ek).toString(16)}` : "";
    return { mod, reg, rm: `[${yigin[taban | B]}${indeks}${kaydirma}]`, kayitMi: false, ham: taban | B };
  };
  if (ALU[op] || op === 0x8b || op === 0x03 || op === 0x0b || op === 0x23 || op === 0x2b || op === 0x33 || op === 0x8d) {
    const m = modrm();
    if (!m) return null;
    const reg = genis[m.reg] as string;
    if (op === 0x8d) return m.kayitMi ? null : k(`lea ${reg}, ${m.rm}`);
    const ters: Record<number, string> = { 0x8b: "mov", 0x03: "add", 0x0b: "or", 0x23: "and", 0x2b: "sub", 0x33: "xor" };
    return ters[op] ? k(`${ters[op]} ${reg}, ${m.rm}`) : k(`${ALU[op]} ${m.rm}, ${reg}`);
  }
  if (op === 0x83 || op === 0x81) {
    const m = modrm();
    if (!m || !m.kayitMi) return null;
    const ad = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"][m.reg & 7];
    const boy = op === 0x83 ? 1 : 4;
    if (p + boy > b.length) return null;
    const n = boy === 1 ? b.readInt8(p) : b.readInt32LE(p);
    p += boy;
    return k(`${ad} ${m.rm}, ${n < 0 ? "-" : ""}0x${Math.abs(n).toString(16)}`);
  }
  if (op === 0xff) {
    const m = modrm();
    if (!m) return null;
    const alt = m.reg & 7;
    const hedef = x64 && m.kayitMi ? (R64[m.ham] as string) : m.rm;
    if (alt === 0) return k(`inc ${m.rm}`);
    if (alt === 1) return k(`dec ${m.rm}`);
    if (alt === 2) return k(`call ${hedef}`, true);
    if (alt === 4) return k(`jmp ${hedef}`, true);
    return null;
  }
  return null;
}

interface Bolge { ofset: number; boy: number; adres: number }

function calisanBolgeler(b: Buffer): { x64: boolean; format: string; bolgeler: Bolge[] } | string {
  const bolgeler: Bolge[] = [];
  if (b.length > 64 && b.readUInt32BE(0) === 0x7f454c46) {
    if (b[5] !== 1) return "big-endian ELF desteklenmiyor";
    const x64 = b[4] === 2, mak = b.readUInt16LE(18);
    if (mak !== 62 && mak !== 3) return `yalnız x86/x86-64 desteklenir (e_machine=${mak})`;
    const phoff = x64 ? Number(b.readBigUInt64LE(32)) : b.readUInt32LE(28);
    const boy = b.readUInt16LE(x64 ? 54 : 42), n = Math.min(b.readUInt16LE(x64 ? 56 : 44), 512);
    for (let i = 0; i < n && phoff + (i + 1) * boy <= b.length; i++) {
      const h = phoff + i * boy;
      if (b.readUInt32LE(h) !== 1 || !(b.readUInt32LE(h + (x64 ? 4 : 24)) & 1)) continue;
      const u = (a64: number, a32: number) => x64 ? Number(b.readBigUInt64LE(h + a64)) : b.readUInt32LE(h + a32);
      bolgeler.push({ ofset: u(8, 4), adres: u(16, 8), boy: u(32, 16) });
    }
    return { x64, format: "ELF", bolgeler };
  }
  if (b.length > 0x100 && b.readUInt16LE(0) === 0x5a4d) {
    const pe = b.readUInt32LE(0x3c);
    if (pe + 24 + 112 > b.length || b.readUInt32LE(pe) !== 0x4550) return "geçersiz PE";
    const mak = b.readUInt16LE(pe + 4);
    if (mak !== 0x8664 && mak !== 0x14c) return `yalnız x86/x86-64 desteklenir (machine=0x${mak.toString(16)})`;
    const opt = pe + 24, x64 = b.readUInt16LE(opt) === 0x20b;
    const taban = x64 ? Number(b.readBigUInt64LE(opt + 24)) : b.readUInt32LE(opt + 28);
    for (let i = 0, o = opt + b.readUInt16LE(pe + 20); i < b.readUInt16LE(pe + 6) && o + 40 <= b.length; i++, o += 40) {
      if (!(b.readUInt32LE(o + 36) & 0x20000000)) continue;
      bolgeler.push({ ofset: b.readUInt32LE(o + 20), adres: taban + b.readUInt32LE(o + 12), boy: Math.min(b.readUInt32LE(o + 8) || Infinity, b.readUInt32LE(o + 16)) });
    }
    return { x64, format: "PE", bolgeler };
  }
  return "ELF ya da PE değil";
}

export interface GadgetSecenek { filtre?: string; max_insns?: number; offset?: number; limit?: number }

export function reaplus_binary_gadgets(yol: string, secenek: GadgetSecenek = {}) {
  const engel = (reason: string) => ({ ok: false as const, code: "capability_unsupported" as const, reason });
  if (!yol || !existsSync(yol)) return engel("dosya yok");
  const fd = openSync(yol, "r");
  let b: Buffer;
  try {
    if (fstatSync(fd).size > 256 * 1024 * 1024) return engel("dosya 256 MiB sınırını aşıyor");
    b = readFileSync(fd);
  } finally { closeSync(fd); }
  const r = calisanBolgeler(b);
  if (typeof r === "string") return engel(r);
  const enCok = Math.min(8, Math.max(1, secenek.max_insns ?? 5));
  const gorulen = new Map<string, number>();
  let kesildi = false;
  for (const bolge of r.bolgeler) {
    const son = Math.min(b.length, bolge.ofset + bolge.boy);
    for (let bas = bolge.ofset; bas < son && !kesildi; bas++) {
      let p = bas;
      const metin: string[] = [];
      for (let i = 0; i < enCok && p < son; i++) {
        const k = x86Coz(b, p, r.x64);
        if (!k || p + k.boy > son) break;
        metin.push(k.metin);
        p += k.boy;
        if (k.bitis) {
          const g = metin.join("; ");
          if (!gorulen.has(g)) gorulen.set(g, bolge.adres + bas - bolge.ofset);
          if (gorulen.size >= 200_000) kesildi = true;
          break;
        }
      }
    }
  }
  const filtre = secenek.filtre?.toLowerCase();
  const hepsi = [...gorulen].filter(([m]) => !filtre || m.includes(filtre)).sort((a, c) => a[0].split(";").length - c[0].split(";").length || a[1] - c[1]);
  const offset = Math.max(0, secenek.offset ?? 0);
  const limit = Math.min(1000, Math.max(1, secenek.limit ?? 100));
  const gadgets = hepsi.slice(offset, offset + limit).map(([text, adres]) => ({ address: `0x${adres.toString(16)}`, text }));
  return {
    ok: true as const, tool: "reaplus_binary_gadgets",
    summary: `${hepsi.length} benzersiz gadget (${r.format} ${r.x64 ? "x86-64" : "x86"})`,
    details: {
      format: r.format, arch: r.x64 ? "x86-64" : "x86", n: hepsi.length, offset, gadgets,
      truncated: kesildi || offset + gadgets.length < hepsi.length,
      not: "kısıtlı komut kümesi çözücüsü (pop/push/ret/mov/ALU/xchg/leave/syscall/jmp|call reg); diğer komutları içeren gadget'lar listelenmez",
    },
  };
}

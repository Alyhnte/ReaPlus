// rea-domains/wasm-evm: Go metin taraması + saf ELF/gadget okuma (pwntools yok).
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { goBuildinfo, pclntabAc, type GoFonksiyon } from "./GoIkili.js";
import { reaplus_binary_gadgets } from "./Gadget.js";
import { dugumKos } from "../unpack/AracKos.js";
export type ReaGpResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string }
  | { ok: false; code: "resource_constraint"; resource: "file"; reason: string; maxBytes: number; size: number };

type GoEngel = Extract<ReaGpResult, { ok: false }>;
function destekYok(reason: string): GoEngel {
  return { ok: false, code: "capability_unsupported", reason };
}

// U-02: metin tabanlı Go okuyucuları için açık bayt tavanı. Varsayılan 256 MiB;
// REA_GO_MAX_BYTES ile düşürülebilir (testler ve operatör). Sınır aşımında
// sessiz kırpma YOK: resource_constraint + gerçek boyut/limit döner.
export const GO_OKU_SINIRI = 256 * 1024 * 1024;
function goOkumaSiniri(): number {
  const raw = process.env.REA_GO_MAX_BYTES;
  if (raw === undefined || raw.trim() === "") return GO_OKU_SINIRI;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : GO_OKU_SINIRI;
}

// fstat + fd'den sabit tampon: dosya büyükse hiç okuma/allocation yapılmaz;
// okuma sırasında küçülürse kısmi metin sessizce kabul edilmez.
function sinirliMetinOku(yol: string): { metin: string } | GoEngel {
  let fd = -1;
  try {
    fd = openSync(yol, "r");
    const boy = fstatSync(fd).size;
    const sinir = goOkumaSiniri();
    if (boy > sinir) {
      return {
        ok: false, code: "resource_constraint", resource: "file",
        reason: `dosya okuma sınırı aşıldı: ${boy} > ${sinir} bayt (REA_GO_MAX_BYTES)`,
        maxBytes: sinir, size: boy,
      };
    }
    const tampon = Buffer.allocUnsafe(boy);
    let doldu = 0;
    while (doldu < boy) {
      const k = readSync(fd, tampon, doldu, boy - doldu, doldu);
      if (k <= 0) break;
      doldu += k;
    }
    if (doldu !== boy) return destekYok("dosya okunurken değişti (kısmi okuma kabul edilmez)");
    return { metin: tampon.toString("latin1") };
  } catch (e) {
    return destekYok(`dosya okunamadı: ${(e as Error).message}`);
  } finally {
    if (fd >= 0) { try { closeSync(fd); } catch { /* zaten kapalı */ } }
  }
}

// Go.mod özeti: module, go/toolchain, require (indirect işaretli) ve replace.
export function reaplus_go_module(gomod: string): ReaGpResult {
  const mod = gomod.match(/^module\s+(\S+)/m)?.[1];
  const ver = gomod.match(/^go\s+(\S+)/m)?.[1];
  if (!mod) return { ok: false, code: "capability_unsupported", reason: "go.mod parse edilemedi" };
  const require: { yol: string; surum: string; dolayli: boolean }[] = [];
  const replace: { eski: string; yeni: string }[] = [];
  let blok = "";
  for (const ham of gomod.split(/\r?\n/)) {
    const yorum = ham.indexOf("//");
    const dolayli = yorum >= 0 && ham.slice(yorum).includes("indirect");
    const s = (yorum >= 0 ? ham.slice(0, yorum) : ham).trim();
    if (!s) continue;
    if (s === ")") { blok = ""; continue; }
    const ac = s.match(/^(require|replace|exclude|retract)\s*\($/);
    if (ac) { blok = ac[1] as string; continue; }
    const tek = s.match(/^(require|replace)\s+(.+)$/);
    const tur = tek ? tek[1] : blok;
    const govde = tek ? (tek[2] as string) : s;
    if (tur === "require") {
      const [y, v] = govde.split(/\s+/);
      if (y && v) require.push({ yol: y, surum: v, dolayli });
    } else if (tur === "replace" && govde.includes("=>")) {
      const [a, b] = govde.split("=>");
      replace.push({ eski: (a as string).trim(), yeni: (b as string).trim() });
    }
  }
  return { ok: true, tool: "reaplus_go_module", summary: `${mod} (go ${ver ?? "?"}) require=${require.length}`, details: { mod, ver, require, replace } };
}

// Go sürümü: verilen metinde "go1.x" ya da ikili dosyanın buildinfo bloğu.
export function reaplus_go_version(binHead: string, yol?: string): ReaGpResult {
  if (yol) {
    if (!existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
    const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
    const bilgi = goBuildinfo(Buffer.from(okuma.metin, "latin1"));
    binHead = bilgi?.surum ?? okuma.metin;
  }
  const m = binHead.match(/go1\.\d+(\.\d+)?/);
  if (!m) return { ok: false, code: "capability_unsupported", reason: "go version izi yok" };
  return { ok: true, tool: "reaplus_go_version", summary: m[0], details: { version: m[0] } };
}

// sniff.ts ile aynı kanonik adlar; import döngüsü olmasın diye kopya.
const ELF_MACHINE: Readonly<Record<number, string>> = {
  2: "sparc", 3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390",
  40: "arm", 43: "sparcv9", 62: "x86-64", 164: "hexagon", 183: "aarch64",
  243: "risc-v", 247: "bpf", 258: "loongarch",
};
const ET_NAME: Readonly<Record<number, string>> = { 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE" };
const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_GNU_STACK = 0x6474e551;
const PT_GNU_RELRO = 0x6474e552;
const PF_X = 1;
const DT_NULL = 0n;
const DT_FLAGS = 30n;
const DT_FLAGS_1 = 0x6ffffffbn;
const DF_BIND_NOW = 0x8n;
const DF_1_NOW = 0x1n;
// Gerçek ELF'lerde birkaç düzine program başlığı olur; PN_XNUM (0xffff) ve
// daha büyük sayılar burada section header'dan çözülmez.
const MAX_PHNUM = 512;

function readU(buf: Buffer, off: number, size: number, be: boolean): bigint | null {
  if (off < 0 || off + size > buf.length) return null;
  if (size === 2) return BigInt(be ? buf.readUInt16BE(off) : buf.readUInt16LE(off));
  if (size === 4) return BigInt(be ? buf.readUInt32BE(off) : buf.readUInt32LE(off));
  if (size === 8) {
    const hi = be ? buf.readUInt32BE(off) : buf.readUInt32LE(off + 4);
    const lo = be ? buf.readUInt32BE(off + 4) : buf.readUInt32LE(off);
    return (BigInt(hi) << 32n) | BigInt(lo);
  }
  return null;
}

interface Phdr { type: number; flags: number; offset: number; filesz: number; vaddr: number }

function readPhdr(buf: Buffer, off: number, elf64: boolean, be: boolean): Phdr | null {
  if (elf64) {
    const type = readU(buf, off, 4, be);
    const flags = readU(buf, off + 4, 4, be);
    const offset = readU(buf, off + 8, 8, be);
    const vaddr = readU(buf, off + 16, 8, be);
    const filesz = readU(buf, off + 32, 8, be);
    if (type === null || flags === null || offset === null || vaddr === null || filesz === null) return null;
    if (offset > BigInt(Number.MAX_SAFE_INTEGER) || vaddr > BigInt(Number.MAX_SAFE_INTEGER) || filesz > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return { type: Number(type), flags: Number(flags), offset: Number(offset), filesz: Number(filesz), vaddr: Number(vaddr) };
  }
  const type = readU(buf, off, 4, be);
  const offset = readU(buf, off + 4, 4, be);
  const vaddr = readU(buf, off + 8, 4, be);
  const filesz = readU(buf, off + 16, 4, be);
  const flags = readU(buf, off + 24, 4, be);
  if (type === null || flags === null || offset === null || vaddr === null || filesz === null) return null;
  return { type: Number(type), flags: Number(flags), offset: Number(offset), filesz: Number(filesz), vaddr: Number(vaddr) };
}

// BIND_NOW yoksa false; segment okunamazsa null (tam RELRO uydurulmaz).
function dynamicBindNow(buf: Buffer, ph: Phdr, elf64: boolean, be: boolean): boolean | null {
  const step = elf64 ? 16 : 8;
  if (ph.filesz < step || ph.offset < 0 || ph.offset + ph.filesz > buf.length) return null;
  const end = ph.offset + ph.filesz;
  for (let at = ph.offset; at + step <= end; at += step) {
    const tag = readU(buf, at, elf64 ? 8 : 4, be);
    const val = readU(buf, at + (elf64 ? 8 : 4), elf64 ? 8 : 4, be);
    if (tag === null || val === null) return null;
    if (tag === DT_NULL) break;
    if (tag === DT_FLAGS && (val & DF_BIND_NOW) !== 0n) return true;
    if (tag === DT_FLAGS_1 && (val & DF_1_NOW) !== 0n) return true;
  }
  return false;
}

// ELF başlığı + program başlıkları: PIE/NX/RELRO tahmin edilmez, bayttan okunur.
export function reaplus_pwn_elf_layout(elfPath: string): ReaGpResult {
  if (!elfPath) return destekYok("elf yolu boş");
  if (!existsSync(elfPath)) return destekYok("dosya yok");
  let buf: Buffer;
  try { buf = readFileSync(elfPath); } catch (e) { return destekYok(`elf okunamadı: ${(e as Error).message}`); }
  if (buf.length < 4 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return destekYok("not an ELF file");
  if (buf.length < 16) return destekYok("truncated ELF header");
  const cls = buf[4];
  const data = buf[5];
  if (cls !== 1 && cls !== 2) return destekYok("unsupported ELF class");
  if (data !== 1 && data !== 2) return destekYok("unsupported ELF endian");
  const elf64 = cls === 2;
  const be = data === 2;
  const headerSize = elf64 ? 64 : 52;
  const phentsizeOff = elf64 ? 54 : 42;
  const phnumOff = elf64 ? 56 : 44;
  const phoffOff = elf64 ? 32 : 28;
  const phoffSize = elf64 ? 8 : 4;
  if (buf.length < headerSize) return destekYok("truncated ELF header");
  const eType = Number(readU(buf, 16, 2, be));
  const eMachine = Number(readU(buf, 18, 2, be));
  const phoff = readU(buf, phoffOff, phoffSize, be);
  const phentsize = Number(readU(buf, phentsizeOff, 2, be));
  let phnum = Number(readU(buf, phnumOff, 2, be));
  if (phoff === null) return destekYok("truncated ELF header");
  // ELF gABI PN_XNUM (0xffff): gerçek phnum section header 0'ın sh_info alanındadır (#14074).
  if (phnum === 0xffff) {
    const shoff = readU(buf, elf64 ? 40 : 32, elf64 ? 8 : 4, be);
    const shentsize = Number(readU(buf, elf64 ? 58 : 46, 2, be));
    const minShent = elf64 ? 64 : 40;
    if (shoff === null || shentsize < minShent || shoff < BigInt(headerSize) || shoff + BigInt(shentsize) > BigInt(buf.length)) {
      return destekYok("truncated ELF program header: section header 0 missing for PN_XNUM");
    }
    const shInfoOff = Number(shoff) + (elf64 ? 44 : 28);
    const shInfo = readU(buf, shInfoOff, 4, be);
    if (shInfo === null) return destekYok("truncated ELF program header: section header 0 missing for PN_XNUM");
    phnum = Number(shInfo);
  }
  if (phnum > MAX_PHNUM) return destekYok(`program header count ${phnum} is absurd`);
  const expectEnt = elf64 ? 56 : 32;
  if (phentsize < expectEnt) return destekYok("truncated ELF program header");
  if (phoff > BigInt(Number.MAX_SAFE_INTEGER)) return destekYok("truncated ELF program header");
  const tableEnd = phoff + BigInt(phnum) * BigInt(phentsize);
  // P-07: tablo ELF başlığının içine işaret edemez; aksi halde e_ident/e_entry
  // baytları PT_LOAD olarak okunup loads/nx/relro uydurulur. phnum=0'da tablo
  // yoktur ve e_phoff=0 meşgudur; kapı yalnız gerçek tabloya uygulanır.
  if (phnum > 0 && phoff < BigInt(headerSize))
    return destekYok("truncated ELF program header: table inside ELF header");
  if (phnum > 0 && (phoff < 0n || tableEnd > BigInt(buf.length))) return destekYok("truncated ELF program header");
  const phdrs: Phdr[] = [];
  for (let i = 0; i < phnum; i++) {
    const ph = readPhdr(buf, Number(phoff) + i * phentsize, elf64, be);
    if (!ph) return destekYok("truncated ELF program header");
    phdrs.push(ph);
  }
  const loads = phdrs.filter((p) => p.type === PT_LOAD).length;
  const stacks = phdrs.filter((p) => p.type === PT_GNU_STACK);
  const nx = stacks.length === 0 ? null : !stacks.some((p) => (p.flags & PF_X) !== 0);
  const relroSeg = phdrs.some((p) => p.type === PT_GNU_RELRO);
  let relro: "full" | "partial" | "none" | "unknown" = "none";
  if (relroSeg) {
    const dynamics = phdrs.filter((p) => p.type === PT_DYNAMIC);
    if (dynamics.length === 0) relro = "partial";
    else {
      let bind = false;
      let unread = false;
      for (const d of dynamics) {
        const got = dynamicBindNow(buf, d, elf64, be);
        if (got === null) unread = true;
        else if (got) bind = true;
      }
      relro = bind ? "full" : unread ? "unknown" : "partial";
    }
  }

  // --- WP-31-A: PT_NOTE envanteri, DT_NEEDED ve eh_frame_hdr ozeti ---
  const PT_NOTE = 4;
  const PT_GNU_EH_FRAME = 0x6474e550;
  const u32At = (off: number) => { const v = readU(buf, off, 4, be); return v === null ? null : Number(v); };
  const vaToOff = (va: number): number => {
    for (const ph of phdrs) {
      if (ph.type !== PT_LOAD) continue;
      if (va >= ph.vaddr && va < ph.vaddr + ph.filesz) return ph.offset + (va - ph.vaddr);
    }
    return -1;
  };
  const notes: Array<{ name: string; type: number; desc_size: number }> = [];
  for (const ph of phdrs) {
    if (ph.type !== PT_NOTE) continue;
    let p = ph.offset;
    const end = Math.min(ph.offset + ph.filesz, buf.length);
    while (p + 12 <= end && notes.length < 128) {
      const namesz = u32At(p), descsz = u32At(p + 4), ntype = u32At(p + 8);
      if (namesz === null || descsz === null || ntype === null) break;
      const nameEnd = p + 12 + namesz;
      if (nameEnd > end) break;
      const name = buf.subarray(p + 12, Math.min(nameEnd, p + 12 + 256)).toString("latin1").replace(/\0.*$/, "");
      notes.push({ name, type: ntype, desc_size: descsz });
      p = p + 12 + Math.ceil(namesz / 4) * 4 + Math.ceil(descsz / 4) * 4;
    }
  }
  const needed: string[] = [];
  for (const ph of phdrs) {
    if (ph.type !== PT_DYNAMIC) continue;
    const step = elf64 ? 16 : 8;
    const wordSize = elf64 ? 8 : 4;
    if (ph.filesz < step || ph.offset < 0 || ph.offset + ph.filesz > buf.length) continue;
    let strOff = -1;
    let strSz = -1;
    const offs: number[] = [];
    for (let at = ph.offset; at + step <= ph.offset + ph.filesz; at += step) {
      const tag = readU(buf, at, wordSize, be), val = readU(buf, at + wordSize, wordSize, be);
      if (tag === null || val === null) break;
      if (tag === 0n) break;
      if (tag === 5n) strOff = vaToOff(Number(val));
      else if (tag === 10n) strSz = Number(val);
      else if (tag === 1n && offs.length < 128) offs.push(Number(val));
    }
    if (strOff >= 0 && strOff < buf.length) {
      const strEnd = strSz > 0 ? Math.min(buf.length, strOff + strSz) : buf.length;
      for (const o of offs) {
        const start = strOff + o;
        if (o < 0 || start < strOff || start >= strEnd) continue;
        const limit = Math.min(strEnd, start + 512);
        const s = buf.indexOf(0, start);
        if (s >= start && s <= limit) needed.push(buf.subarray(start, s).toString("latin1"));
      }
    }
    break;
  }
  let unwind: { present: boolean; offset: number | null; size: number | null; fde_count: number | null } =
    { present: false, offset: null, size: null, fde_count: null };
  const eh = phdrs.find((x) => x.type === PT_GNU_EH_FRAME);
  if (eh && eh.offset + 12 <= buf.length && eh.offset + eh.filesz <= buf.length) {
    let fdeCount: number | null = null;
    if (buf[eh.offset] === 1 && buf[eh.offset + 1] === 0x1b && buf[eh.offset + 2] === 0x03 && buf[eh.offset + 3] === 0x3b) {
      fdeCount = u32At(eh.offset + 8);
    }
    unwind = { present: true, offset: eh.offset, size: eh.filesz, fde_count: fdeCount };
  }
  const eName = ET_NAME[eType] ?? "unknown";
  const machine = ELF_MACHINE[eMachine];
  const elfClass = elf64 ? 64 : 32;
  const details: Record<string, unknown> = {
    class: elfClass,
    endian: be ? "big" : "little",
    e_type: eName,
    e_machine: eMachine,
    ...(machine ? { machine } : {}),
    pie: eType === 3,
    nx,
    relro,
    loads,
    notes,
    needed,
    unwind,
  };
  return { ok: true, tool: "reaplus_pwn_elf_layout", summary: `${eName} class=${elfClass} pie=${eType === 3} nx=${nx} relro=${relro} loads=${loads}`, details };
}

const RET_MNEM = /^(ret|retn|retf)$/i;

function retIleBiter(ins: string): boolean {
  const parts = ins.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return false;
  return RET_MNEM.test(parts[0]) || RET_MNEM.test(parts[parts.length - 1]);
}

// Harf-only mnemonic'i yutmamak için adres jetonunda rakam veya 0x şart.
function adresSoy(line: string): string {
  return line.replace(/^(?:0x[0-9a-fA-F]+|[0-9a-fA-F]*[0-9][0-9a-fA-F]*)(?::\s*|\s+)/i, "");
}

// Gadget: ret/retn/retf ile biten 1..5 komut. "gadget:" satırı tek başına sayılmaz.
export function reaplus_pwn_gadgets(hintText: string, yol?: string): ReaGpResult {
  if (yol) {
    const r = reaplus_binary_gadgets(yol, { limit: 32 });
    if (!r.ok) return r;
    return { ok: true, tool: "reaplus_pwn_gadgets", summary: r.summary, details: { n: r.details.n, gadgets: r.details.gadgets, truncated: r.details.truncated } };
  }
  const ins: string[] = [];
  for (const raw of String(hintText ?? "").split(/\r?\n/)) {
    const line = adresSoy(raw.trim());
    if (!line) continue;
    for (const part of line.split(";")) {
      const p = part.trim();
      if (p) ins.push(p);
    }
  }
  const gadgets: { text: string }[] = [];
  let start = 0;
  for (let i = 0; i < ins.length; i++) {
    if (!retIleBiter(ins[i])) continue;
    const from = Math.max(start, i - 4);
    gadgets.push({ text: ins.slice(from, i + 1).join("; ") });
    start = i + 1;
  }
  if (!gadgets.length) return destekYok("no ret-terminated gadget in the disassembly text");
  return {
    ok: true, tool: "reaplus_pwn_gadgets", summary: `${gadgets.length} gadget`,
    details: { n: gadgets.length, gadgets: gadgets.slice(0, 32) },
  };
}

// Go pclntab izi: buildid + pclnametab + fonksiyon tahmini (tamamen offline).
export function reaplus_go_pclntab(yol: string): ReaGpResult {
  // Yoksa erken kapı: dosya erişimi şart.
  if (!yol || !existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
  // Ham baytı latin1 metne çevir: Go izleri ASCII'dir (bayt sınırı zorunlu).
  const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
  const metin = okuma.metin;
  // Buildid kalıbı: go1.21 / go1.22.1 gibi.
  const buildid = metin.match(/go1\.\d+(\.\d+)?/)?.[0];
  // pclntab/funcnametab bayrakları: Go runtime tablo adları.
  const pclntab = metin.includes("gopclntab") || metin.includes("pclntab");
  const pclnametab = metin.includes("pclnametab") || metin.includes("funcnametab");
  // Üçü de yoksa Go izi yoktur.
  if (!buildid && !pclntab && !pclnametab) return { ok: false, code: "capability_unsupported", reason: "go pclntab izi yok" };
  // Fonksiyon tahmini: .func sembolleri + .go: satırları + func sayımı.
  const funcs = metin.match(/[A-Za-z0-9_/.@-]+\.func[A-Za-z0-9_.]*/g) ?? [];
  const gosat = metin.match(/\.go:\d+/g) ?? [];
  const tahmin = Math.max(funcs.length, gosat.length, metin.split("func").length - 1);
  return { ok: true, tool: "reaplus_go_pclntab", summary: `${buildid ?? "?"} pclntab=${pclntab ? "var" : "yok"} ~${tahmin} func`, details: { buildid, pclntab, pclnametab, tahminiFonksiyon: tahmin } };
}

// Go vendor/modül yolları: ilk 100 benzersiz yol (tamamen offline).
export function reaplus_go_vendor(yol: string): ReaGpResult {
  // Yoksa erken kapı.
  if (!yol || !existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
  // latin1 metin: vendor öneki ve bilinen domain kalıpları aranır.
  const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
  const metin = okuma.metin;
  const ham = [...metin.matchAll(/(?:vendor\/|github\.com\/|golang\.org\/|gopkg\.in\/)[A-Za-z0-9_\-/.]+/g)].map((m) => m[0]);
  // Tekille + ilk 100 ile kırp.
  const yollar = [...new Set(ham)].slice(0, 100);
  if (!yollar.length) return { ok: false, code: "capability_unsupported", reason: "vendor/modül yolu yok" };
  return { ok: true, tool: "reaplus_go_vendor", summary: `${yollar.length} yol`, details: { yollar, sayi: yollar.length } };
}

// --- Go derinliği: pclntab fonksiyon + dosya:satır eşlemesi (saf TS, yürütme yok) ---
// Go sinyali: go1.x dizesi ya da pclntab/funcnametab tablo adları.
function goSinyalVarMi(metin: string): boolean {
  return /go1\.\d+/.test(metin) || metin.includes("gopclntab") || metin.includes("pclntab") || metin.includes("funcnametab");
}
// Dış araç kapısı: önce env yolu, yoksa PATH (where/which). Çalıştırma yok, yalnız konum.
function goAracBul(envAd: string, adaylar: string[]): string | null {
  const ozel = process.env[envAd];
  if (ozel) return existsSync(ozel) ? ozel : null;
  const prob = process.platform === "win32" ? "where" : "which";
  for (const bin of adaylar) {
    try {
      const r = spawnSync(prob, [bin], { stdio: "ignore", timeout: 5000 });
      if (r.status === 0) return bin;
    } catch { /* sonraki aday */ }
  }
  return null;
}
export interface GoEsleme { fonksiyon: string | null; dosya: string; satir: number }
// Fonksiyon + dosya:satır: ofsetli tarama, her satır en yakın önceki func ile eşlenir
// (4KB yakınlık heuristic; sembol tablosu çözümü değil, notta belirtilir).
export function reaplus_go_funclines(yol: string, secenek: { filtre?: string; offset?: number; limit?: number } = {}): ReaGpResult {
  if (!yol || !existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
  const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
  const metin = okuma.metin;
  const tablo = pclntabAc(Buffer.from(metin, "latin1"));
  if (tablo) {
    const eslesen: GoFonksiyon[] = [];
    for (let i = 0; i < tablo.fonksiyonSayisi; i++) {
      const f = tablo.fonksiyon(i);
      if (f && (!secenek.filtre || f.ad.includes(secenek.filtre) || f.dosya?.includes(secenek.filtre))) eslesen.push(f);
    }
    const offset = Math.max(0, secenek.offset ?? 0);
    const sayfa = eslesen.slice(offset, offset + Math.min(2000, Math.max(1, secenek.limit ?? 200)));
    return {
      ok: true, tool: "reaplus_go_funclines", summary: `${eslesen.length} func (pclntab ${tablo.surum})`,
      details: {
        fonksiyonlar: sayfa.map((f) => f.ad),
        dosyaSatir: [...new Set(sayfa.filter((f) => f.dosya).map((f) => `${f.dosya}:${f.satir}`))],
        esleme: sayfa.filter((f) => f.dosya && f.satir !== null).map((f) => ({ fonksiyon: f.ad, dosya: f.dosya, satir: f.satir, adres: `0x${f.adres.toString(16)}` })),
        eslemeNotu: "pclntab ayrıştırması: satır, fonksiyon girişinin kaynak satırıdır",
        toplam: eslesen.length, offset, truncated: offset + sayfa.length < eslesen.length,
      },
    };
  }
  if (!goSinyalVarMi(metin)) return { ok: false, code: "capability_unsupported", reason: "go sinyali yok (go1.x/pclntab bulunamadı)" };
  const funclar: { ad: string; at: number }[] = [];
  for (const m of metin.matchAll(/[A-Za-z0-9_/.@-]+\.func[A-Za-z0-9_.]*/g)) funclar.push({ ad: m[0], at: m.index ?? 0 });
  const satirlar: { dosya: string; satir: number; at: number }[] = [];
  for (const m of metin.matchAll(/([A-Za-z0-9_/.@-]+\.go):(\d+)/g))
    satirlar.push({ dosya: m[1] as string, satir: Number(m[2]), at: m.index ?? 0 });
  if (!funclar.length && !satirlar.length) return { ok: false, code: "capability_unsupported", reason: "go satır izi yok" };
  const fonksiyonlar = [...new Set(funclar.map((f) => f.ad))].slice(0, 200);
  const dosyaSatir = [...new Set(satirlar.map((s) => `${s.dosya}:${s.satir}`))].slice(0, 200);
  const esleme: GoEsleme[] = satirlar.slice(0, 200).map((s) => {
    let once: { ad: string; at: number } | null = null;
    for (const f of funclar) if (f.at <= s.at && s.at - f.at <= 4096 && (!once || f.at > once.at)) once = f;
    return { fonksiyon: once?.ad ?? null, dosya: s.dosya, satir: s.satir };
  });
  return {
    ok: true, tool: "reaplus_go_funclines", summary: `${fonksiyonlar.length} func ${esleme.length} eşleme`,
    details: { fonksiyonlar, dosyaSatir, esleme, eslemeNotu: "yakınlık heuristic (4KB pencere), sembol tablosu çözümü değil" },
  };
}
// GoReSym: araç yoksa dürüst kapı; varsa `GoReSym -p <dosya>` JSON çıktısı ayrıştırılır.
export function reaplus_go_goresym(yol: string, secenek: { filtre?: string; standart?: boolean; limit?: number } = {}): ReaGpResult {
  if (!yol || !existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
  const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
  if (!goSinyalVarMi(okuma.metin)) return { ok: false, code: "capability_unsupported", reason: "go sinyali yok (go1.x/pclntab bulunamadı)" };
  const arac = goAracBul("REA_GORESYM_BIN", ["GoReSym", "goresym"]);
  if (!arac) return { ok: false, code: "capability_unsupported", reason: "GoReSym yok (kurulum: https://github.com/mandiant/GoReSym ; bulunan exe yolunu REA_GORESYM_BIN ile ver)" };
  let cikti: string;
  try { cikti = dugumKos(arac, ["-p", ...(secenek.standart ? ["-d"] : []), yol], 60000); }
  catch (e) {
    const out = String((e as { stdout?: unknown }).stdout ?? "").slice(0, 300);
    return { ok: false, code: "capability_unsupported", reason: `GoReSym çalışmadı: ${out || ((e as Error)?.message ?? e)}` };
  }
  let veri: Record<string, unknown>;
  try { veri = JSON.parse(cikti) as Record<string, unknown>; }
  catch { return { ok: true, tool: "reaplus_go_goresym", summary: "goresym çıktısı (JSON değil)", details: { cikti: cikti.slice(0, 4000) } }; }
  const lim = Math.min(2000, Math.max(1, secenek.limit ?? 200));
  const liste = (ad: string) => {
    const hepsi = (Array.isArray(veri[ad]) ? veri[ad] : []) as { FullName?: string; Start?: number; End?: number }[];
    const eslesen = secenek.filtre ? hepsi.filter((f) => f.FullName?.includes(secenek.filtre as string)) : hepsi;
    return { toplam: eslesen.length, ilk: eslesen.slice(0, lim).map((f) => ({ ad: f.FullName ?? "", start: f.Start ?? null, end: f.End ?? null })) };
  };
  const kullanici = liste("UserFunctions");
  const std = liste("StdFunctions");
  return {
    ok: true, tool: "reaplus_go_goresym",
    summary: `go ${String(veri.Version ?? "?")} kullanıcı=${kullanici.toplam}`,
    details: {
      cikti: cikti.slice(0, 4000), surum: veri.Version ?? null, buildid: veri.BuildId ?? null, arch: veri.Arch ?? null, os: veri.OS ?? null,
      kullanici_fonksiyonlari: kullanici.ilk, kullanici_sayisi: kullanici.toplam,
      standart_sayisi: std.toplam, ...(secenek.standart ? { standart_fonksiyonlar: std.ilk } : {}),
      dosyalar: (Array.isArray(veri.Files) ? veri.Files : []).slice(0, lim),
      truncated: kullanici.toplam > lim || std.toplam > lim,
    },
  };
}

// --- Go buildinfo derinliği: build-id + modül bağımlılık listesi (saf metin okuma) ---
// Biçim (Go debug/buildinfo): "Go buildinf:" işaretinden sonra tab-ayraçlı satırlar:
//   path\t<ana paket yolu> | mod\t<yol>\t<surum>[\t<ozet>] | dep\t<yol>\t<surum>\t<ozet>.
// Blok ilk yabancı satırda biter; "=>" (replace) satırları atlanır. ELF not/sembol
// çözümü değildir — bu sınır `not` alanında belirtilir.
export interface GoModul { yol: string; surum: string }
function buildinfoSonucu(surum: string, modinfo: string): ReaGpResult {
  let modul: string | null = null;
  let anaModul: GoModul | null = null;
  const moduller: (GoModul & { yerine?: string })[] = [];
  const ayarlar: Record<string, string> = {};
  for (const satir of modinfo.split("\n")) {
    const [bas, a = "", b = ""] = satir.split("\t");
    if (bas === "path") modul = a || null;
    else if (bas === "mod") anaModul = { yol: a, surum: b };
    else if (bas === "dep") moduller.push({ yol: a, surum: b });
    else if (bas === "=>" && moduller.length) (moduller[moduller.length - 1] as { yerine?: string }).yerine = `${a} ${b}`.trim();
    else if (bas === "build") {
      const i = a.indexOf("=");
      if (i > 0) ayarlar[a.slice(0, i)] = a.slice(i + 1);
    }
  }
  const kisa = surum.match(/go1\.\d+(\.\d+)?/)?.[0] ?? surum;
  return {
    ok: true, tool: "reaplus_go_buildinfo", summary: `${kisa} modul=${moduller.length}`,
    details: {
      buildid: kisa, goSurumu: kisa, modul, anaModul, moduller: moduller.slice(0, 500), modulSayisi: moduller.length,
      ayarlar, sinirli: !modinfo, not: modinfo ? "debug/buildinfo bloğu ayrıştırıldı" : "buildinfo bloğunda modül bilgisi yok (GOPATH ya da -buildvcs=false derlemesi)",
    },
  };
}
export function reaplus_go_buildinfo(yol: string): ReaGpResult {
  if (!yol || !existsSync(yol)) return { ok: false, code: "capability_unsupported", reason: "dosya yok" };
  const okuma = sinirliMetinOku(yol); if (!("metin" in okuma)) return okuma;
  const metin = okuma.metin;
  const bilgi = goBuildinfo(Buffer.from(metin, "latin1"));
  if (bilgi) return buildinfoSonucu(bilgi.surum, bilgi.modinfo);
  if (!goSinyalVarMi(metin)) return { ok: false, code: "capability_unsupported", reason: "go sinyali yok (go1.x/pclntab bulunamadı)" };
  const surum = metin.match(/go1\.\d+(\.\d+)?/)?.[0] ?? null;
  const sinirliNot = "tam modül grafiği için `go version -m` ya da GoReSym";
  const isaret = metin.indexOf("Go buildinf:");
  if (isaret < 0) {
    return {
      ok: true, tool: "reaplus_go_buildinfo", summary: `${surum ?? "?"} buildinfo yok (sınırlı)`,
      details: {
        buildid: surum, goSurumu: surum, modul: null, anaModul: null,
        moduller: [] as GoModul[], modulSayisi: 0, sinirli: true,
        not: `buildinfo bölümü yok (sınırlı: yalnız sürüm izi); ${sinirliNot}`,
      },
    };
  }
  const satirlar = metin.slice(isaret).split("\n").slice(1, 502);
  let modul: string | null = null;
  let anaModul: GoModul | null = null;
  const moduller: GoModul[] = [];
  const gorulen = new Set<string>();
  let blokBozuk = false;
  let satirGordu = false;
  for (const ham of satirlar) {
    const satir = ham.replace(/[\0\r]+$/g, "");
    if (!satir) continue;
    const parca = satir.split("\t");
    const bas = parca[0];
    if (bas !== "path" && bas !== "mod" && bas !== "dep" && bas !== "=>") break; // blok bitti
    satirGordu = true;
    if (bas === "path") {
      if (modul === null) modul = (parca[1] ?? "").trim() || null;
    } else if (bas === "mod") {
      if (!anaModul) anaModul = { yol: (parca[1] ?? "").trim(), surum: (parca[2] ?? "").trim() };
    } else if (bas === "dep") {
      const y = (parca[1] ?? "").trim();
      const s = (parca[2] ?? "").trim();
      if (!y) { blokBozuk = true; continue; }
      if (!gorulen.has(y)) {
        gorulen.add(y);
        moduller.push({ yol: y, surum: s });
        if (moduller.length >= 200) break;
      }
    }
    // "=>" (replace) satırları blok akışını bozmaz, kayda alınmaz.
  }
  const sinirli = !satirGordu || blokBozuk;
  return {
    ok: true, tool: "reaplus_go_buildinfo",
    summary: `${surum ?? "?"} modul=${moduller.length}${sinirli ? " sinirli" : ""}`,
    details: {
      buildid: surum, goSurumu: surum, modul, anaModul, moduller,
      modulSayisi: moduller.length, sinirli,
      not: sinirli
        ? `buildinfo işareti var ama blok çözülemedi (sınırlı); ${sinirliNot}`
        : `metin taraması (ELF not/sembol çözümü değil); ${sinirliNot}`,
    },
  };
}

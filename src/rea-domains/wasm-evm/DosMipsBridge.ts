// rea-domains/wasm-evm: 16-bit DOS + MIPS/PSP köprü iskeleti (offline)
// DOS MZ başlığı ve MIPS/PSP profili saf TS ile taranır, harici disassembler yok.
export type ReaDosMipsResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };
// Ortam kapısı: DOS profili için ham bayt erişimi gerekir.
function needBytes(buf: Uint8Array, enAz = 2): ReaDosMipsResult | null {
  if (!buf || buf.length < enAz) {
    return { ok: false, code: "capability_unsupported", reason: "ham bayt yok/çok kısa" };
  }
  return null;
}

// MZ başlığı: DOS alanları (CS:IP, SS:SP, relocation) ve varsa e_lfanew.
export function reaplus_dos_mz(buf: Uint8Array): ReaDosMipsResult {
  const gate = needBytes(buf, 28);
  if (gate) return gate;
  if (buf[0] !== 0x4d || buf[1] !== 0x5a) {
    return { ok: false, code: "capability_unsupported", reason: "MZ imzası yok" };
  }
  const w = (o: number) => oku16(buf, o, false);
  const relocSayisi = w(6), basParagraf = w(8), relocOfset = w(24);
  const relocations: string[] = [];
  for (let i = 0; i < Math.min(relocSayisi, 64) && relocOfset + i * 4 + 4 <= buf.length; i++) {
    relocations.push(`${w(relocOfset + i * 4 + 2).toString(16)}:${w(relocOfset + i * 4).toString(16)}`);
  }
  let eLfanew: number | null = null;
  let imza: string | null = null;
  if (buf.length >= 64) {
    const v = oku32(buf, 0x3c, false);
    if (v >= 28 && v + 2 <= buf.length) {
      eLfanew = v;
      const s = String.fromCharCode(buf[v] as number, buf[v + 1] as number);
      imza = ["PE", "NE", "LE", "LX"].includes(s) ? s : null;
    }
  }
  const sayfa = w(4), sonSayfa = w(2);
  const details = {
    eLfanew, yeni_baslik: imza,
    cs_ip: `${w(22).toString(16)}:${w(20).toString(16)}`,
    ss_sp: `${w(14).toString(16)}:${w(16).toString(16)}`,
    baslik_bayt: basParagraf * 16,
    imaj_bayt: sayfa ? (sayfa - 1) * 512 + (sonSayfa || 512) : 0,
    min_paragraf: w(10), max_paragraf: w(12),
    reloc_sayisi: relocSayisi, relocations,
  };
  return { ok: true, tool: "reaplus_dos_mz", summary: `MZ${imza ? `+${imza}` : ""} CS:IP=${details.cs_ip} reloc=${relocSayisi}`, details };
}

// INT 21h taraması: CD 21 konumları ve çağrıdan hemen önce yüklenen AH değeri.
export function reaplus_dos_int21(buf: Uint8Array): ReaDosMipsResult {
  const gate = needBytes(buf);
  if (gate) return gate;
  let hits = 0;
  const cagrilar: { offset: number; ah: string | null }[] = [];
  for (let i = 0; i + 1 < buf.length; i++) {
    if (buf[i] !== 0xcd || buf[i + 1] !== 0x21) continue;
    hits++;
    if (cagrilar.length >= 200) continue;
    let ah: number | null = null;
    for (let j = i - 2; j >= Math.max(0, i - 8) && ah === null; j--) {
      if (buf[j] === 0xb4) ah = buf[j + 1] as number;                       // mov ah, imm8
      else if (buf[j] === 0xb8 && j + 3 <= i) ah = buf[j + 2] as number;    // mov ax, imm16
    }
    cagrilar.push({ offset: i, ah: ah === null ? null : `0x${ah.toString(16).padStart(2, "0")}` });
  }
  if (!hits) return { ok: false, code: "capability_unsupported", reason: "INT 21h bulunamadı" };
  return { ok: true, tool: "reaplus_dos_int21", summary: `${hits} INT 21h`, details: { hits, cagrilar, truncated: hits > cagrilar.length } };
}

// ELF32'de çalıştırılabilir bölümler (yoksa dosyanın tamamı taranır).
function mipsBolgeleri(buf: Uint8Array, be: boolean): { ofset: number; boy: number; adres: number }[] {
  const out: { ofset: number; boy: number; adres: number }[] = [];
  const phoff = oku32(buf, 28, be), boy = oku16(buf, 42, be), n = Math.min(oku16(buf, 44, be), 128);
  for (let i = 0; i < n && phoff + (i + 1) * boy <= buf.length; i++) {
    const h = phoff + i * boy;
    if (oku32(buf, h, be) !== 1 || !(oku32(buf, h + 24, be) & 1)) continue;
    out.push({ ofset: oku32(buf, h + 4, be), adres: oku32(buf, h + 8, be), boy: oku32(buf, h + 16, be) });
  }
  return out;
}

function mipsTara(buf: Uint8Array, be: boolean, bolgeler: { ofset: number; boy: number; adres: number }[]) {
  let jal = 0, jrRa = 0;
  const hedefler = new Set<number>();
  for (const b of bolgeler) {
    const son = Math.min(buf.length, b.ofset + b.boy);
    for (let i = b.ofset; i + 3 < son; i += 4) {
      const k = oku32(buf, i, be);
      if (k >>> 26 === 3) {
        jal++;
        if (hedefler.size < 500) hedefler.add((((b.adres + i - b.ofset + 4) & 0xf0000000) | ((k & 0x3ffffff) << 2)) >>> 0);
      } else if (k === 0x03e00008) jrRa++;
    }
  }
  return { jal, jrRa, hedefler };
}

// MIPS fonksiyon ön-taraması: JAL hedefleri. Endian ELF başlığından, ham blob'da
// jr $ra / JAL sayısından seçilir.
export function reaplus_mips_funcs(buf: Uint8Array): ReaDosMipsResult {
  const gate = needBytes(buf, 4);
  if (gate) return gate;
  if (buf[0] === 0x4d && buf[1] === 0x5a) return { ok: false, code: "capability_unsupported", reason: "MZ/PE dosyası: MIPS kodu değil" };
  const elf = okuElfMips(buf);
  if (!elf && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46 && oku16(buf, 18, buf[5] === 2) !== 8) {
    return { ok: false, code: "capability_unsupported", reason: "ELF mimarisi MIPS değil" };
  }
  const tum = [{ ofset: 0, boy: buf.length, adres: 0 }];
  let endian: "be" | "le";
  let s: ReturnType<typeof mipsTara>;
  if (elf) {
    endian = elf.endian;
    const b = mipsBolgeleri(buf, endian === "be");
    s = mipsTara(buf, endian === "be", b.length ? b : tum);
  } else {
    const be = mipsTara(buf, true, tum), le = mipsTara(buf, false, tum);
    const leSec = le.jrRa > be.jrRa || (le.jrRa === be.jrRa && le.jal > be.jal);
    endian = leSec ? "le" : "be";
    s = leSec ? le : be;
  }
  if (!s.jal) return { ok: false, code: "capability_unsupported", reason: "MIPS JAL yok" };
  const fonksiyonlar = [...s.hedefler].sort((a, c) => a - c).map((a) => `0x${a.toString(16)}`);
  return { ok: true, tool: "reaplus_mips_funcs", summary: `${s.jal} JAL adayı (${endian})`, details: { jal: s.jal, endian, jr_ra: s.jrRa, fonksiyonlar, kaynak: elf ? "elf" : "ham" } };
}

function oku16(buf: Uint8Array, o: number, be: boolean): number {
  const a = buf[o] ?? 0;
  const b = buf[o + 1] ?? 0;
  return be ? (a << 8) | b : a | (b << 8);
}

function oku32(buf: Uint8Array, o: number, be: boolean): number {
  const a = buf[o] ?? 0;
  const b = buf[o + 1] ?? 0;
  const c = buf[o + 2] ?? 0;
  const d = buf[o + 3] ?? 0;
  return (be ? (a * 0x1000000 + b * 0x10000 + c * 0x100 + d) : (a + b * 0x100 + c * 0x10000 + d * 0x1000000)) >>> 0;
}

// ELF32, e_machine EM_MIPS (8). e_entry ve e_flags dosyanin kendi endian degerinden okunur.
export function okuElfMips(buf: Uint8Array): { machine: number; entry: number; flags: number; endian: "le" | "be" } | null {
  if (!buf || buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) return null;
  if (buf[4] !== 1) return null;
  const be = buf[5] === 2;
  if (buf[5] !== 1 && !be) return null;
  const machine = oku16(buf, 18, be);
  if (machine !== 8) return null;
  return { machine, entry: oku32(buf, 24, be), flags: oku32(buf, 36, be), endian: be ? "be" : "le" };
}

// PSP profil özeti: DOS + MIPS bulgularını tek kayda indirger.
// ELF basligi varsa machine/entry/flags dosyadan gelir. JAL listesi fonksiyon degildir; iskelet true kalir.
export function reaplus_mips_psp_profile(buf: Uint8Array): ReaDosMipsResult {
  const dos = reaplus_dos_int21(buf);
  const mips = reaplus_mips_funcs(buf);
  const elf = okuElfMips(buf);
  if (!dos.ok && !mips.ok && !elf) {
    return { ok: false, code: "capability_unsupported", reason: "DOS+MIPS sinyali yok" };
  }
  return {
    ok: true,
    tool: "reaplus_mips_psp_profile",
    summary: "DOS/MIPS profil iskeleti",
    details: { dos, mips, iskelet: true, ...(elf ? { elf } : {}) },
  };
}

// rea-domains/wasm-evm: kayıtlı crash register/signal timeline iskeleti (offline)
// rr/panda kaydı yoksa saf metin olay listesinden timeline kurulur.
export type ReaCrashResult =
  | { ok: true; tool: string; summary: string; details?: unknown }
  | { ok: false; code: "capability_unsupported"; reason: string };

// Crash olayı: sinyal + program sayacı + isteğe bağlı register anlığı ve zaman.
export interface CrashEvent {
  // SIGSEGV/SIGABRT/0xC0000005 gibi sinyal ya da istisna adı (boş olamaz).
  signal: string;
  // Program sayacı (pc/ep) 16'lık metin ya da sayı.
  pc: string | number;
  // Register anlığı: ad -> değer eşlemesi.
  regs?: Record<string, string | number>;
  // Zaman (epoch sayısı ya da ISO metin); hepsinde varsa timeline buna göre sıralanır.
  time?: string | number;
  zaman?: string | number;
  // İsteğe bağlı not (ör. "heap overflow şüphesi").
  note?: string;
}

const kapali = (reason: string): ReaCrashResult => ({ ok: false, code: "capability_unsupported", reason });

// Kapı: liste boşsa ya da bir olay sinyal/pc taşımıyorsa timeline kurulamaz.
function needEvents(events: CrashEvent[]): ReaCrashResult | null {
  if (!Array.isArray(events) || !events.length) return kapali("crash kaydı yok (olay dizisi bekleniyor)");
  for (const [i, e] of events.entries()) {
    if (!e || typeof e !== "object" || !e.signal || e.pc === undefined || e.pc === "") {
      return kapali(`olay ${i}: sinyal/pc eksik ({signal, pc, regs?, time?})`);
    }
    if (e.regs !== undefined && (e.regs === null || typeof e.regs !== "object" || Array.isArray(e.regs))) {
      return kapali(`olay ${i}: regs bir nesne olmalı`);
    }
  }
  return null;
}

// Olay ekleme: sinyal/pc doğrulanır, güncellenmiş liste döner (saf fonksiyon).
export function reaplus_crash_append(events: CrashEvent[], ev: CrashEvent): ReaCrashResult {
  if (!Array.isArray(events)) return kapali("olaylar bir dizi olmalı (ilk olay için [])");
  const gate = needEvents([ev]);
  if (gate) return gate;
  const next = [...events, ev];
  return { ok: true, tool: "reaplus_crash_append", summary: `${next.length} olay`, details: { count: next.length, olaylar: next } };
}

const zamanNo = (v: string | number | undefined): number | null => {
  if (v === undefined || v === "") return null;
  const n = typeof v === "number" ? v : /^-?\d+(\.\d+)?$/.test(v.trim()) ? Number(v) : Date.parse(v);
  return Number.isFinite(n) ? n : null;
};

// Timeline kurma: hepsi zamanlıysa zamana göre, değilse verildikleri sırayla.
export function reaplus_crash_timeline(events: CrashEvent[]): ReaCrashResult {
  const gate = needEvents(events);
  if (gate) return gate;
  const times = events.map((e) => zamanNo(e.time ?? e.zaman));
  const sirali = times.every((t) => t !== null)
    ? events.map((e, i) => ({ e, t: times[i] as number })).sort((a, b) => a.t - b.t).map((x) => x.e)
    : events;
  const lines = sirali.map((e, i) => {
    const t = e.time ?? e.zaman;
    return `${i}: ${t !== undefined ? `[${t}] ` : ""}${e.signal} @ ${e.pc} (${Object.keys(e.regs ?? {}).length} reg)`;
  });
  return { ok: true, tool: "reaplus_crash_timeline", summary: `${events.length} olaylı timeline`, details: { lines } };
}

const POISON: ReadonlyArray<[RegExp, string]> = [
  [/(41){4,}|(42){4,}/, "register/pc holds an input-like fill pattern (0x41/0x42): attacker data reached it, likely a buffer overflow"],
  [/feeefeee|(dd){4}/, "freed-heap fill pattern: use-after-free"],
  [/(cd){4}/, "uninitialised MSVC heap pattern (0xCDCDCDCD): uninitialised read"],
  [/(cc){4}/, "uninitialised stack pattern (0xCCCCCCCC): uninitialised stack variable"],
  [/baadf00d/, "0xBAADF00D: uninitialised LocalAlloc memory"],
  [/deadbeef/, "0xDEADBEEF sentinel: deliberately poisoned memory"],
];

const toNum = (v: unknown): bigint | null => {
  const s = String(v ?? "").trim().replace(/`/g, "");
  return /^(0x[0-9a-f]+|\d+)$/i.test(s) ? BigInt(s) : null;
};

function hintsFor(e: CrashEvent): string[] {
  const out: string[] = [];
  const sig = String(e.signal).toUpperCase();
  const pc = toNum(e.pc);
  const regs = Object.fromEntries(Object.entries(e.regs ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const fault = toNum(regs["fault"] ?? regs["fault_addr"] ?? regs["cr2"] ?? regs["far"] ?? regs["si_addr"]);
  const access = /SEGV|BAD_ACCESS|0XC0000005|ACCESS.?VIOLATION/.test(sig);
  if (pc !== null && pc < 0x10000n) out.push("pc is at or near null: call or return through a null or uninitialised function pointer");
  if (access && fault !== null && fault < 0x10000n) out.push("fault address is below 0x10000: null pointer dereference (small value = field offset)");
  if (pc !== null && pc > 0x00007fffffffffffn && pc < 0xffff800000000000n) out.push("pc is non-canonical: corrupted return address or function pointer");
  if (/SIGABRT/.test(sig)) out.push("abort: failed assertion, unhandled C++ exception or allocator corruption check; read the frames below abort()");
  if (/SIGFPE|0XC0000094/.test(sig)) out.push("arithmetic fault: integer division by zero or INT_MIN / -1");
  if (/SIGILL|0XC000001D/.test(sig)) out.push("illegal instruction: jumped into data, or the CPU lacks an instruction set extension");
  if (/SIGBUS|DATATYPE_MISALIGNMENT/.test(sig)) out.push("bus error: misaligned access or a truncated memory mapping");
  if (/SIGTRAP|0X80000003/.test(sig)) out.push("trap: breakpoint instruction, __builtin_trap or a sanitizer check");
  if (/SIGSYS/.test(sig)) out.push("bad system call: seccomp filter");
  if (/0XC00000FD|STACK.?OVERFLOW/.test(sig)) out.push("stack exhaustion: unbounded recursion or a huge stack buffer");
  if (/0XC0000409/.test(sig)) out.push("fail-fast: /GS stack cookie or CRT invalid-parameter check (stack buffer overflow is likely)");
  if (/0XC0000374/.test(sig)) out.push("heap corruption detected by the heap manager: the faulting frame is after the real write");
  const values = [e.pc, ...Object.values(regs)].map((v) => String(v).toLowerCase().replace(/`/g, ""));
  for (const [re, hint] of POISON) if (values.some((v) => re.test(v))) out.push(hint);
  if (access && out.length === 0) out.push("access violation on a non-null address: use-after-free, out-of-bounds index or a corrupted pointer; compare the fault address with the registers");
  return out;
}

// Kök-neden ipucu: en sık sinyal+pc çifti ve onun sinyal/register ipuçları.
export function reaplus_crash_hint(events: CrashEvent[]): ReaCrashResult {
  const gate = needEvents(events);
  if (gate) return gate;
  const freq = new Map<string, { n: number; e: CrashEvent }>();
  for (const e of events) {
    const key = `${e.signal}@${e.pc}`;
    freq.set(key, { n: (freq.get(key)?.n ?? 0) + 1, e });
  }
  let top = "", topN = 0, sample = events[0]!;
  for (const [k, v] of freq) if (v.n > topN) { top = k; topN = v.n; sample = v.e; }
  const ipuclari = hintsFor(sample);
  if (topN >= 2) ipuclari.push(`${top} repeats ${topN} of ${events.length} times: deterministic crash at one site`);
  else if (events.length > 1) ipuclari.push(`${freq.size} distinct crash sites in ${events.length} events: memory corruption or a race is more likely than one bad instruction`);
  if (ipuclari.length === 0) return kapali("bu sinyal/register kümesi için ipucu yok");
  return { ok: true, tool: "reaplus_crash_hint", summary: `baskın: ${top} x${topN}: ${ipuclari[0]}`, details: { top, topN, ipuclari } };
}

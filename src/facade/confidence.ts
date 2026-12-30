// facade/confidence.ts: hedef tip + motor -> 0-100 güven skoru (saf).
// Skorlar sabit tablodan gelir; bilinmeyen eşleşme düşük güvene düşer.

// Bilinen tip+motor güven tablosu (0-100).
const TABLO: Record<string, number> = {
  "apk+jadx": 95,
  "apk+apktool": 70,
  "elf+radare2": 90,
  "elf+ghidra": 85,
  "evm+keccak": 100,
  "wasm+wabt": 90,
  "firmware+binwalk": 80,
  "browser+playwright": 85,
  "pe+x64dbg": 85,
  "pe+ghidra": 85,
  "pe+ida": 90,
  "pe+radare2": 80,
  "pe+ilspy": 60,
  "elf+ida": 90,
  "macho+hopper": 90,
  "macho+ida": 90,
  "macho+ghidra": 80,
  "macho+radare2": 70,
  "dex+jadx": 95,
  "dex+jeb": 90,
  "apk+jeb": 90,
};

// best_motor'un kabul ettiği motor adları.
export const MOTORLAR: ReadonlySet<string> = new Set([
  "jadx", "jeb", "apktool", "radare2", "r2", "ghidra", "ida", "hopper", "cutter", "binja", "x64dbg", "cdb", "lldb", "gdb",
  "keccak", "wabt", "wasm", "binwalk", "unblob", "playwright", "ilspy", "frida", "angr",
]);

// Tekil skor: bilinmiyor her zaman 10, tabloda yoksa 20.
export function scoreTarget(tip: string, motor: string): number {
  if (tip === "bilinmiyor") return 10;
  return TABLO[`${tip}+${motor}`] ?? 20;
}

// Adayları skora göre sıralayıp en iyisini döndürür (boşsa "").
export function bestMotor(tip: string, adaylar: string[]): string {
  return [...adaylar].sort((a, b) => scoreTarget(tip, b) - scoreTarget(tip, a))[0] ?? "";
}

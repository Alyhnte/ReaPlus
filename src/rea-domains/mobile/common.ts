// Yeni mobil araçların ortak sonuç zarfı ve APK yardımcıları.
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { openZip, type Zip } from "./zip.js";

export type Sonuc = { ok: true; tool: string; summary: string; details: Record<string, unknown> } | { ok: false; code: string; reason: string };
export const tamam = (tool: string, summary: string, details: Record<string, unknown>): Sonuc => ({ ok: true, tool, summary, details });
export const engel = (reason: string, code = "capability_unsupported"): Sonuc => ({ ok: false, code, reason });

export function dosyaMi(yol: string): boolean {
  try { return existsSync(yol) && statSync(yol).isFile(); } catch { return false; }
}

// Arşivi açar, fn'i çalıştırır, hataları dürüst kapıya çevirir.
export function arsivle(yol: string, fn: (z: Zip) => Sonuc): Sonuc {
  if (!dosyaMi(yol)) return engel(`dosya yok: ${yol}`);
  let z: Zip | null = null;
  try {
    z = openZip(yol);
    return fn(z);
  } catch (e) {
    return engel(`çözülemedi: ${(e as Error).message}`);
  } finally {
    z?.close();
  }
}

export const DEX_ADI = /^classes\d*\.dex$/;

// .dex dosyası ya da APK/JAR/ZIP içindeki tüm classes*.dex.
export function dexleriOku(yol: string): { ad: string; veri: Buffer }[] {
  const bas = Buffer.alloc(4);
  const fd = openSync(yol, "r");
  try { readSync(fd, bas, 0, 4, 0); } finally { closeSync(fd); }
  if (bas.toString("latin1") === "dex\n") return [{ ad: yol, veri: readFileSync(yol) }];
  const z = openZip(yol);
  try {
    let toplam = 0;
    return z.entries.filter((e) => DEX_ADI.test(e.name)).slice(0, 64).map((e) => {
      toplam += e.size;
      if (toplam > 512 * 1024 * 1024) throw new Error("toplam DEX boyutu sınırı aşıyor");
      return { ad: e.name, veri: z.read(e) };
    });
  } finally {
    z.close();
  }
}

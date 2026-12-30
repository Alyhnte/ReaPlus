// b64/metin isteyen araçlar için dosya yolu seçeneği.
import { closeSync, fstatSync, openSync, readFileSync } from "node:fs";

const SINIR = 64 * 1024 * 1024;

export function dosyaBaytlari(yol: string): Buffer {
  const fd = openSync(yol, "r");
  try {
    const boy = fstatSync(fd).size;
    if (boy > SINIR) throw new Error(`dosya ${boy} bayt: ${SINIR} sınırını aşıyor`);
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

export const bayt = (b64: string | undefined, yol: string | undefined): Buffer =>
  yol ? dosyaBaytlari(yol) : Buffer.from(b64 ?? "", "base64");

/** Base64 isteyen işleyicilere path desteği. */
export const b64Girdi = (b64: string | undefined, yol: string | undefined): string =>
  yol ? dosyaBaytlari(yol).toString("base64") : (b64 ?? "");

/** hex parametresi ya da dosya (hex metni veya ham bytecode). */
export function hexGirdi(hex: string | undefined, yol: string | undefined): string {
  if (!yol) return hex ?? "";
  const b = dosyaBaytlari(yol);
  const metin = b.toString("latin1").trim();
  return /^(0x)?[0-9a-fA-F]+$/.test(metin) ? metin : b.toString("hex");
}

export const metinGirdi = (metin: string | undefined, yol: string | undefined): string =>
  yol ? dosyaBaytlari(yol).toString("latin1") : (metin ?? "");

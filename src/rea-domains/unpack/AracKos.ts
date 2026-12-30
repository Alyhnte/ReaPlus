// Harici araç çalıştırıcısı: .js/.mjs verilen yol node ile koşulur (sarmalayıcı
// betikler ve testler için), diğerleri doğrudan.
import { execFileSync } from "node:child_process";

export function dugumKos(arac: string, args: string[], zaman: number): string {
  const betik = /\.(c|m)?js$/i.test(arac);
  return String(execFileSync(betik ? process.execPath : arac, betik ? [arac, ...args] : args, {
    encoding: "utf8", timeout: zaman, maxBuffer: 16 * 1024 * 1024, windowsHide: true,
  }));
}

// rea-plus facade: MCP yapılandırma önerisi (saf fonksiyonlar)
// Girdi yalnız araç/env adıdır; kullanıcı yolu ve token gömülmez.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { findEngine, installedEngines } from "./doctorProbe.js";

// Bu kurulumun sunucu girişi: göreli yol istemcinin cwd'sine göre kırılırdı.
const SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "server.js");

// Araç/env adını gerçek env anahtarına çevirir; env'i olmayan araca anahtar uydurulmaz.
function envAdı(girdi: string): string | null {
  if (girdi.startsWith("REA_") || girdi === "X64DBG_DIR") return girdi;
  return findEngine(girdi)?.env ?? null;
}
const envListesi = (adlar: string[]) => [...new Set(adlar.map(envAdı).filter((a): a is string => a !== null))].sort();

// Bulunanlara göre MCP JSON snippet'i üretir; liste verilmezse makine yoklanır.
export function suggestConfig(bulunan: string[] = installedEngines()): string {
  const env: Record<string, string> = {};
  for (const ad of envListesi(bulunan)) env[ad] = "";
  // Değerler boş bırakılır; kullanıcı kendi yolunu yazar.
  const snippet = { mcpServers: { "rea-plus": { command: "node", args: [SERVER], env } } };
  return JSON.stringify(snippet, null, 2);
}
// Eksiklere göre kabuk satırları üretir (win32: setx, diğer: export).
export function suggestEnv(eksikler: string[], platform: string = process.platform): string {
  // Platform parametrelidir; test iki biçimi de aynı girdide dener.
  const adlar = envListesi(eksikler);
  if (platform === "win32") return adlar.map((a) => `setx ${a} ""`).join("\n");
  return adlar.map((a) => `export ${a}=""`).join("\n");
}

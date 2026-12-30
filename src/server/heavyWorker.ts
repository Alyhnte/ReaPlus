// Senkron surec cagiran araclar bu alt surecte kosar; ana olay dongusu bloklanmaz.
// Is parcacigi degil surec: yerel eklentiler (frida) parcacik kapatilirken cokebiliyor.
import { runReaHandler } from "./registerReaTools.js";

process.once("message", async (m: { ad: string; args: unknown }) => {
  let yanit: { json?: string; hata?: string };
  try {
    yanit = { json: JSON.stringify(await runReaHandler(m.ad, m.args)) };
  } catch (e) {
    yanit = { hata: e instanceof Error ? e.message : String(e) };
  }
  process.send?.(yanit, undefined, undefined, () => process.exit(0));
});

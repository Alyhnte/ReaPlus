// JEB statik provider iskeleti (WP4a): MCP istemcisini ÇAĞIRAN başlatır.
// Provider içinde spawn/fetch yok; sadece URL doğrulanır, yönlendirme döner.
import { existsSync, readFileSync } from "node:fs";
import { request as httpIstek } from "node:http";
import { request as httpsIstek } from "node:https";
import type { Capabilities } from "../../conduit-core/engines/types.js";

// Facade prefix kuralı: rea_ öneki zorunlu.
export const JEB_TOOLS = ["rea_jeb_ac", "rea_jeb_siniflar", "rea_jeb_sorgu", "rea_jeb_units"] as const;

export interface StatikSaglayici {
  readonly id: string;
  readonly capabilities: Capabilities;
  open(oturumId: string, hedefYol: string): Promise<void>;
  close(oturumId: string): Promise<void>;
}

// MCP uç adresi: yalnızca env (varsayılan yazılmaz, yanlış hedefe saplanmaz).
export function jebMcpUrl(env = process.env): string | null {
  const aday = (env.REA_JEB_MCP_URL ?? "").trim();
  if (!aday) return null;
  try {
    const u = new URL(aday);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return aday;
  } catch {
    return null;
  }
}

// Ortak kapı: URL yoksa ya da hedef yoksa capability_unsupported.
export function jebDurumu(hedefYol: string, env = process.env) {
  const url = jebMcpUrl(env);
  if (!url) return { tamam: false as const, neden: "REA_JEB_MCP_URL tanımlı değil ya da http(s) değil" };
  if (!existsSync(hedefYol)) return { tamam: false as const, neden: `Hedef yok: ${hedefYol}` };
  return { tamam: true as const, url };
}

export class JebProvider implements StatikSaglayici {
  readonly id = "jeb";
  readonly capabilities: Capabilities = {
    kind: "static",
    disassembly: true,
    symbols: true,
    readMemory: false,
    writeMemory: false,
    breakpoints: false,
    registers: false,
    modules: false,
    threads: false,
  };

  // Not: MCP bağlantısını çağıran (facade) başlatır; provider client üretmez.
  async open(oturumId: string, hedefYol: string): Promise<void> {
    void oturumId;
    const durum = jebDurumu(hedefYol);
    if (!durum.tamam) throw new Error(`capability_unsupported: ${durum.neden}`);
  }

  // Kapatma: bizim açtığımız soket yok, no-op.
  async close(oturumId: string): Promise<void> {
    void oturumId;
  }
}

// Çağıranın MCP ucuna GERÇEK HTTP POST (fetch yok, node:http/https).
// hazirUrl: çağıranın verdiği tam uç adresi; yontem: MCP yöntem adı;
// govdeJson: gönderilecek JSON gövde (string). URL yoksa unsupported.
export function rea_jeb_sorgu(hazirUrl: string, yontem: string, govdeJson = ""): Promise<
  | { ok: true; arac: "rea_jeb_sorgu"; url: string; yontem: string; durum: number; govde: string }
  | { ok: false; code: "capability_unsupported"; neden: string }
> {
  return new Promise((coz) => {
    if (!hazirUrl || !hazirUrl.trim()) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: "hazirUrl yok — fallback: REA_JEB_MCP_URL tanımlayıp çağıran MCP ucunu başlatın" });
      return;
    }
    let u: URL;
    try {
      u = new URL(hazirUrl);
      if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("protokol");
    } catch {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: `geçersiz MCP URL: ${hazirUrl}` });
      return;
    }
    // SSRF kapısı: çağıran kontrollü URL varsayılanla yalnız loopback'e gidebilir;
    // uzak hedef işletmecinin açık opt-in'i (REA_JEB_ALLOW_REMOTE=1) ister, link-local/metadata her durumda engelli.
    const host = u.hostname.toLowerCase();
    const yerel = host === "localhost" || host === "::1" || host.startsWith("127.");
    const linkLocal = host.startsWith("169.254.") || host === "metadata.google.internal";
    if (linkLocal || (!yerel && process.env.REA_JEB_ALLOW_REMOTE !== "1")) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: `hedef host engelli (yalnız loopback; uzak için REA_JEB_ALLOW_REMOTE=1): ${host}` });
      return;
    }
    if (!yontem || !yontem.trim()) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: "yontem boş" });
      return;
    }
    const govde = govdeJson ?? "";
    const gonder = u.protocol === "https:" ? httpsIstek : httpIstek;
    const varsayilanPort = u.protocol === "https:" ? 443 : 80;
    const istek = gonder(
      { hostname: u.hostname, port: u.port ? Number(u.port) : varsayilanPort, path: `${u.pathname}${u.search}`, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(govde) }, timeout: 15_000 },
      (yanit) => {
        let ham = "";
        yanit.setEncoding("utf8");
        yanit.on("data", (parca) => { ham += parca; });
        yanit.on("end", () => coz({ ok: true as const, arac: "rea_jeb_sorgu" as const, url: hazirUrl, yontem, durum: yanit.statusCode ?? 0, govde: ham.slice(0, 16_000) }));
      },
    );
    istek.on("timeout", () => istek.destroy(new Error("zaman aşımı")));
    istek.on("error", (e) => coz({ ok: false as const, code: "capability_unsupported" as const, neden: `JEB MCP isteği başarısız: ${e.message}` }));
    istek.write(govde);
    istek.end();
  });
}

// --- WP-33-C: JEB birim envanteri (script ciktisi metni/JSON) ---
export type JebUnit = { name: string; type: string };
export type JebUnitBilgi = { ifade: string; reason: string };

export function parseJebUnits(metin: string, sec: { offset?: number; limit?: number } = {}) {
  const offset = sec.offset ?? 0;
  const limit = sec.limit ?? 100;
  if (!Number.isInteger(offset) || offset < 0) throw new Error("geçersiz offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new Error("geçersiz limit");
  const units: JebUnit[] = [];
  const unknown: JebUnitBilgi[] = [];
  let jsonOk = false;
  try {
    const j = JSON.parse(metin) as { units?: unknown };
    if (Array.isArray(j.units)) {
      jsonOk = true;
      for (const u of j.units as Array<Record<string, unknown>>) {
        if (u && typeof u.name === "string" && typeof u.type === "string") units.push({ name: u.name, type: u.type });
        else unknown.push({ ifade: JSON.stringify(u).slice(0, 120), reason: "unit name/type yok" });
      }
    }
  } catch { /* metin biçimine düş */ }
  if (!jsonOk) {
    for (const line of metin.split(/\r?\n/)) {
      const m = line.match(/^unit:\s*(\S+)\s*\(([^)]+)\)/);
      if (m) units.push({ name: m[1] as string, type: m[2] as string });
      else if (line.trim()) unknown.push({ ifade: line.trim().slice(0, 160), reason: "çözümlenemeyen satır" });
    }
  }
  const total = units.length;
  const dilim = units.slice(offset, offset + limit);
  return {
    units: dilim,
    unknown,
    truncated: offset + limit < total,
    page: { items: dilim, offset, limit, total, next_offset: offset + limit < total ? offset + limit : null },
  };
}

export function rea_jeb_units(ciktiYolu: string, sec: { offset?: number; limit?: number } = {}) {
  const neden = (n: string) => ({ ok: false as const, code: "capability_unsupported" as const, neden: n });
  if (!ciktiYolu || !existsSync(ciktiYolu)) return neden(`çıktı dosyası yok: ${ciktiYolu}`);
  let metin = "";
  try { metin = readFileSync(ciktiYolu, "utf8"); } catch (e) { return neden(`çıktı okunamadı: ${(e as Error).message}`); }
  if (!metin.trim()) return neden("çıktı boş");
  const parsed = parseJebUnits(metin, sec);
  return {
    ok: true as const, tool: "rea_jeb_units" as const,
    summary: `${parsed.page.total} birim`,
    details: parsed,
  };
}


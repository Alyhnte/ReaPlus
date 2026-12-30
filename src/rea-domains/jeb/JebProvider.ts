// JEB statik provider iskeleti (WP4a): MCP istemcisini ÇAĞIRAN başlatır.
// Provider içinde spawn/fetch yok; sadece URL doğrulanır, yönlendirme döner.
import { existsSync, readFileSync } from "node:fs";
import { request as httpIstek } from "node:http";
import { request as httpsIstek } from "node:https";
import type { Capabilities } from "../../conduit-core/engines/types.js";

// Facade prefix kuralı: reaplus_ öneki zorunlu.
export const JEB_TOOLS = ["reaplus_jeb_ac", "reaplus_jeb_siniflar", "reaplus_jeb_sorgu", "reaplus_jeb_units"] as const;

export interface StatikSaglayici {
  readonly id: string;
  readonly capabilities: Capabilities;
  open(oturumId: string, hedefYol: string): Promise<void>;
  close(oturumId: string): Promise<void>;
}

const IPV4_LOOPBACK = /^127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6_LOOPBACK = new Set(["::1", "[::1]", "[0:0:0:0:0:0:0:1]", "0:0:0:0:0:0:0:1"]);
const MAKS_YANIT_BAYT = 65_536;

export function jebHostEngelliMi(hostname: string, allowRemote: boolean): boolean {
  const host = hostname.toLowerCase();
  const ciplak = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const linkLocal =
    ciplak.startsWith("169.254.") ||
    ciplak === "metadata.google.internal" ||
    ciplak === "100.100.100.200" ||
    ciplak === "0.0.0.0" ||
    ciplak === "::" ||
    ciplak.startsWith("fe80:") ||
    ciplak === "fd00:ec2::254" ||
    ciplak.startsWith("::ffff:169.254.") ||
    ciplak.startsWith("::ffff:a9fe:") ||
    ciplak.startsWith("::ffff:0:a9fe:");
  if (linkLocal) return true;
  const yerel = ciplak === "localhost" || IPV6_LOOPBACK.has(host) || IPV4_LOOPBACK.test(ciplak);
  return !yerel && !allowRemote;
}

// MCP uç adresi: yalnızca env (varsayılan yazılmaz, yanlış hedefe saplanmaz).
export function jebMcpUrl(env = process.env): string | null {
  const aday = (env.REA_JEB_MCP_URL ?? "").trim();
  if (!aday || aday.includes("\0") || /%00/i.test(aday)) return null;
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
export function reaplus_jeb_sorgu(hazirUrl: string, yontem: string, govdeJson = ""): Promise<
  | { ok: true; arac: "reaplus_jeb_sorgu"; url: string; yontem: string; durum: number; govde: string }
  | { ok: false; code: "capability_unsupported"; neden: string }
> {
  return new Promise((coz) => {
    if (!hazirUrl || !hazirUrl.trim() || hazirUrl.includes("\0") || /%00/i.test(hazirUrl)) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: "hazirUrl yok veya geçersiz (NUL) — fallback: REA_JEB_MCP_URL tanımlayıp çağıran MCP ucunu başlatın" });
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
    if (jebHostEngelliMi(host, process.env.REA_JEB_ALLOW_REMOTE === "1")) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: `hedef host engelli (yalnız loopback; uzak için REA_JEB_ALLOW_REMOTE=1): ${host}` });
      return;
    }
    if (!yontem || !yontem.trim()) {
      coz({ ok: false as const, code: "capability_unsupported" as const, neden: "yontem boş" });
      return;
    }
    const govde = govdeJson ?? "";
    // Önce gerçek MCP (Streamable HTTP, JSON-RPC) el sıkışması; uç MCP değilse ham POST.
    void mcpSorgu(u, yontem.trim(), govde).then((mcp) => {
      if (mcp) coz({ ok: true as const, arac: "reaplus_jeb_sorgu" as const, url: hazirUrl, yontem, ...mcp });
      else hamPost();
    });
    const hamPost = () => {
    const gonder = u.protocol === "https:" ? httpsIstek : httpIstek;
    const varsayilanPort = u.protocol === "https:" ? 443 : 80;
    let bitti = false;
    const bitir = (sonuc: { ok: true; arac: "reaplus_jeb_sorgu"; url: string; yontem: string; durum: number; govde: string } | { ok: false; code: "capability_unsupported"; neden: string }) => {
      if (bitti) return;
      bitti = true;
      coz(sonuc);
    };
    const istek = gonder(
      { hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port ? Number(u.port) : varsayilanPort, path: `${u.pathname}${u.search}`, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(govde), "x-rea-jeb-method": yontem.trim() }, timeout: 15_000 },
      (yanit) => {
        const parcalar: Buffer[] = [];
        let toplam = 0;
        yanit.on("data", (parca: Buffer) => {
          const buf = Buffer.isBuffer(parca) ? parca : Buffer.from(parca);
          if (toplam < MAKS_YANIT_BAYT) {
            const kalan = MAKS_YANIT_BAYT - toplam;
            parcalar.push(buf.length > kalan ? buf.subarray(0, kalan) : buf);
            toplam += Math.min(buf.length, kalan);
          }
          if (toplam >= MAKS_YANIT_BAYT) {
            yanit.destroy();
            bitir({ ok: true as const, arac: "reaplus_jeb_sorgu" as const, url: hazirUrl, yontem, durum: yanit.statusCode ?? 0, govde: Buffer.concat(parcalar).toString("utf8").slice(0, 16_000) });
          }
        });
        yanit.on("end", () => bitir({ ok: true as const, arac: "reaplus_jeb_sorgu" as const, url: hazirUrl, yontem, durum: yanit.statusCode ?? 0, govde: Buffer.concat(parcalar).toString("utf8").slice(0, 16_000) }));
      },
    );
    istek.on("timeout", () => istek.destroy(new Error("zaman aşımı")));
    istek.on("error", (e) => bitir({ ok: false as const, code: "capability_unsupported" as const, neden: `JEB MCP isteği başarısız: ${e.message}` }));
    istek.write(govde);
    istek.end();
    };
  });
}

interface McpYanit { durum: number; oturum: string | null; mesaj: Record<string, unknown> | null }

// Tek JSON-RPC POST; yanıt application/json ya da text/event-stream olabilir.
function rpc(u: URL, govde: Record<string, unknown>, oturum: string | null): Promise<McpYanit | null> {
  return new Promise((coz) => {
    const veri = JSON.stringify(govde);
    let bitti = false;
    const bitir = (s: McpYanit | null) => { if (!bitti) { bitti = true; coz(s); } };
    const istek = (u.protocol === "https:" ? httpsIstek : httpIstek)(
      {
        hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80,
        path: `${u.pathname}${u.search}`, method: "POST", timeout: 15_000,
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "content-length": Buffer.byteLength(veri), ...(oturum ? { "mcp-session-id": oturum } : {}) },
      },
      (yanit) => {
        const kimlik = (yanit.headers["mcp-session-id"] as string | undefined) ?? oturum;
        const sse = String(yanit.headers["content-type"] ?? "").includes("text/event-stream");
        let metin = "";
        const coz1 = (s: string): Record<string, unknown> | null => {
          try {
            const o = JSON.parse(s) as Record<string, unknown>;
            return o && o.jsonrpc === "2.0" && o.id === govde.id ? o : null;
          } catch { return null; }
        };
        const son = (mesaj: Record<string, unknown> | null) => bitir({ durum: yanit.statusCode ?? 0, oturum: kimlik, mesaj });
        yanit.setEncoding("utf8");
        yanit.on("data", (p: string) => {
          if (metin.length >= MAKS_YANIT_BAYT) return;
          metin += p;
          if (!sse) return;
          for (const satir of metin.split("\n")) {
            const m = satir.startsWith("data:") ? coz1(satir.slice(5).trim()) : null;
            if (m) { son(m); istek.destroy(); return; }
          }
        });
        yanit.on("end", () => son(sse ? null : coz1(metin)));
      },
    );
    istek.on("timeout", () => istek.destroy(new Error("zaman aşımı")));
    istek.on("error", () => bitir(null));
    istek.end(veri);
  });
}

// initialize -> notifications/initialized -> yöntem. Uç MCP konuşmuyorsa null.
async function mcpSorgu(u: URL, yontem: string, govde: string): Promise<{ durum: number; govde: string; protokol: "mcp" } | null> {
  let params: unknown = {};
  if (govde.trim()) {
    try { params = JSON.parse(govde); } catch { return null; }
  }
  const ac = await rpc(u, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "reaplus", version: "1" } } }, null);
  if (!ac?.mesaj?.result) return null;
  await rpc(u, { jsonrpc: "2.0", method: "notifications/initialized" }, ac.oturum);
  const r = await rpc(u, { jsonrpc: "2.0", id: 2, method: yontem, params }, ac.oturum);
  if (!r?.mesaj) return null;
  return { durum: r.durum, govde: JSON.stringify(r.mesaj.result ?? { error: r.mesaj.error }).slice(0, 16_000), protokol: "mcp" };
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

export function reaplus_jeb_units(ciktiYolu: string, sec: { offset?: number; limit?: number } = {}) {
  const neden = (n: string) => ({ ok: false as const, code: "capability_unsupported" as const, neden: n });
  if (!ciktiYolu || !existsSync(ciktiYolu)) return neden(`çıktı dosyası yok: ${ciktiYolu}`);
  let metin = "";
  try { metin = readFileSync(ciktiYolu, "utf8"); } catch (e) { return neden(`çıktı okunamadı: ${(e as Error).message}`); }
  if (!metin.trim()) return neden("çıktı boş");
  let parsed: ReturnType<typeof parseJebUnits>;
  try {
    parsed = parseJebUnits(metin, sec);
  } catch (e) {
    return neden(e instanceof Error ? e.message : String(e));
  }
  return {
    ok: true as const, tool: "reaplus_jeb_units" as const,
    summary: `${parsed.page.total} birim`,
    details: parsed,
  };
}


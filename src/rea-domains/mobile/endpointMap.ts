// HAR veya pcap/pcapng'den uç nokta haritası. Parametre ve kimlik bilgisi DEĞERLERİ
// çıktıya yazılmaz; yalnız adlar ve şema.
import { readFileSync, statSync } from "node:fs";
import { CaptureParser, cerceveAyristir, tcpBirlestir, type Segment } from "../behavior/PcapCore.js";
import { dosyaMi, engel, tamam, type Sonuc } from "./common.js";

type Istek = { method: string; url: string; headers: [string, string][]; body: string; status: number | null; mime: string | null };
const MAX_DOSYA = 128 * 1024 * 1024;

function harIstekleri(text: string): Istek[] {
  const j = JSON.parse(text.replace(/^\uFEFF/, "")) as { log?: { entries?: unknown[] } };
  if (!Array.isArray(j.log?.entries)) throw new Error("HAR log.entries yok");
  return j.log.entries.slice(0, 50_000).flatMap((ham) => {
    const e = ham as { request?: { method?: string; url?: string; headers?: { name?: string; value?: string }[]; postData?: { text?: string; params?: { name?: string }[] } }; response?: { status?: number; content?: { mimeType?: string } } };
    if (!e.request?.url) return [];
    const post = e.request.postData;
    return [{
      method: e.request.method ?? "GET", url: e.request.url,
      headers: (e.request.headers ?? []).map((h): [string, string] => [String(h.name ?? "").toLowerCase(), String(h.value ?? "")]),
      body: post?.text ?? (post?.params ?? []).map((p) => `${encodeURIComponent(p.name ?? "")}=`).join("&"),
      status: e.response?.status ?? null, mime: e.response?.content?.mimeType?.split(";")[0] ?? null,
    }];
  });
}

// Bir yöndeki HTTP/1.x iletilerini sırayla ayırır.
function httpIletileri(veri: Buffer): { line: string; headers: [string, string][]; body: string }[] {
  const out: { line: string; headers: [string, string][]; body: string }[] = [];
  let p = 0;
  while (p < veri.length && out.length < 1000) {
    const son = veri.indexOf("\r\n\r\n", p);
    if (son < 0 || son - p > 64 * 1024) break;
    const satirlar = veri.toString("latin1", p, son).split("\r\n");
    const line = satirlar[0]!;
    if (!/^(?:[A-Z]{3,10} \S+ HTTP\/1\.\d|HTTP\/1\.\d \d{3})/.test(line)) break;
    const headers = satirlar.slice(1).map((s): [string, string] => { const i = s.indexOf(":"); return [s.slice(0, i).trim().toLowerCase(), s.slice(i + 1).trim()]; });
    const h = (ad: string) => headers.find(([k]) => k === ad)?.[1];
    let bas = son + 4;
    let govde = "";
    if (/chunked/i.test(h("transfer-encoding") ?? "")) {
      for (;;) {
        const nl = veri.indexOf("\r\n", bas);
        const n = nl < 0 ? NaN : parseInt(veri.toString("latin1", bas, nl), 16);
        if (!Number.isFinite(n)) { bas = veri.length; break; }
        if (n === 0) { const t = veri.indexOf("\r\n\r\n", nl); bas = t < 0 ? veri.length : t + 4; break; }
        govde += veri.toString("utf8", nl + 2, Math.min(veri.length, nl + 2 + Math.min(n, 65536)));
        bas = nl + 2 + n + 2;
        if (bas >= veri.length) break;
      }
    } else {
      const n = Number(h("content-length") ?? 0) || 0;
      govde = veri.toString("utf8", bas, Math.min(veri.length, bas + Math.min(n, 256 * 1024)));
      bas += n;
    }
    out.push({ line, headers, body: govde });
    p = bas;
  }
  return out;
}

function pcapIstekleri(veri: Buffer): Istek[] {
  const cozucu = new CaptureParser();
  const akislar = new Map<string, { segs: Segment[]; syn?: number; ters: string; port: number; host: string }>();
  for (const k of cozucu.push(veri)) {
    const c = cerceveAyristir(k.data, k.linktype);
    if (c.family !== "TCP") continue;
    const anahtar = `${c.srcIp}:${c.srcPort}>${c.dstIp}:${c.dstPort}`;
    let a = akislar.get(anahtar);
    if (!a) akislar.set(anahtar, (a = { segs: [], ters: `${c.dstIp}:${c.dstPort}>${c.srcIp}:${c.srcPort}`, port: c.dstPort!, host: c.dstIp! }));
    if ((c.flags ?? 0) & 0x02) a.syn = c.seq!;
    if (c.payload.length) a.segs.push({ seq: c.seq!, data: c.payload });
  }
  const out: Istek[] = [];
  for (const a of akislar.values()) {
    const istekler = httpIletileri(tcpBirlestir(a.segs, a.syn).veri).filter((m) => !m.line.startsWith("HTTP/"));
    if (!istekler.length) continue;
    const t = akislar.get(a.ters);
    const yanitlar = t ? httpIletileri(tcpBirlestir(t.segs, t.syn).veri).filter((m) => m.line.startsWith("HTTP/")) : [];
    istekler.forEach((m, i) => {
      const [method, hedef] = m.line.split(" ") as [string, string];
      const host = m.headers.find(([k]) => k === "host")?.[1] ?? `${a.host}:${a.port}`;
      const y = yanitlar[i];
      out.push({
        method, url: /^https?:\/\//i.test(hedef) ? hedef : `http://${host}${hedef}`, headers: m.headers, body: m.body,
        status: y ? Number(y.line.split(" ")[1]) : null, mime: y?.headers.find(([k]) => k === "content-type")?.[1]?.split(";")[0] ?? null,
      });
    });
  }
  return out;
}

// Kimlik, sayı ve rastgele görünen yol parçaları yer tutucuya çevrilir (sızıntı da önlenir).
function yolSablonu(yol: string): string {
  return yol.split("/").map((p) => {
    if (/^\d+$/.test(p)) return "{id}";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(p)) return "{uuid}";
    if (/^[0-9a-f]{16,}$/i.test(p)) return "{hex}";
    if (p.length >= 20 && /\d/.test(p) && /[A-Za-z]/.test(p) && /^[\w.~%=+-]+$/.test(p)) return "{token}";
    return p;
  }).join("/");
}

const API_ANAHTARI = /^(?:x-)?(?:api[-_]?key|auth[-_]?token|access[-_]?token|session[-_]?token|csrf[-_]?token|xsrf[-_]?token)$|^x-(?:auth|api)/i;
const SORGU_KIMLIK = /^(?:api[_-]?key|access_token|token|auth|sig|signature|jwt|key|session(?:id)?)$/i;

function kimlik(headers: [string, string][], sorgu: string[]): string[] {
  const out = new Set<string>();
  for (const [ad, deger] of headers) {
    if (ad === "authorization" || ad === "proxy-authorization") {
      const sema = /^([A-Za-z][\w-]*)\s/.exec(deger)?.[1];
      const jwt = /\beyJ[\w-]+\.[\w-]+\.[\w-]*/.test(deger) ? " (JWT)" : "";
      out.add(`${ad}: ${sema ?? "şemasız"}${jwt}`);
    } else if (ad === "cookie") {
      for (const c of deger.split(";")) { const n = c.split("=")[0]!.trim(); if (n) out.add(`cookie: ${n.slice(0, 60)}`); }
    } else if (API_ANAHTARI.test(ad)) out.add(`header: ${ad}`);
  }
  for (const s of sorgu) if (SORGU_KIMLIK.test(s)) out.add(`query: ${s}`);
  return [...out];
}

function govdeAlanlari(body: string, tur: string): string[] {
  const t = body.trim();
  if (!t) return [];
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      const j = JSON.parse(t) as unknown;
      const o = Array.isArray(j) ? j[0] : j;
      return o && typeof o === "object" ? Object.keys(o).slice(0, 100).map((k) => k.slice(0, 80)) : [];
    } catch { return []; }
  }
  if (/x-www-form-urlencoded/i.test(tur) || /^[\w.%+-]+=[^&\s]*(?:&[\w.%+-]+=[^&\s]*)*$/.test(t)) return [...new URLSearchParams(t).keys()].slice(0, 100).map((k) => k.slice(0, 80));
  return [];
}

export function reaplus_har_endpoint_map(yol: string, offset = 0, limit = 100): Sonuc {
  if (!dosyaMi(yol)) return engel(`dosya yok: ${yol}`);
  if (statSync(yol).size > MAX_DOSYA) return engel("dosya 128 MiB sınırını aşıyor");
  let istekler: Istek[];
  let kaynak: "har" | "pcap";
  try {
    const veri = readFileSync(yol);
    const bas = veri.length >= 4 ? veri.readUInt32LE(0) : 0;
    kaynak = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(bas) ? "pcap" : "har";
    istekler = kaynak === "pcap" ? pcapIstekleri(veri) : harIstekleri(veri.toString("utf8"));
  } catch (e) {
    return engel(`çözülemedi (HAR ya da pcap beklenir): ${(e as Error).message}`);
  }
  type Uc = { method: string; scheme: string; host: string; path: string; count: number; query_params: Set<string>; body_params: Set<string>; auth: Set<string>; statuses: Set<number>; response_types: Set<string> };
  const uclar = new Map<string, Uc>();
  let atlanan = 0;
  for (const i of istekler) {
    let u: URL;
    try { u = new URL(i.url); } catch { atlanan++; continue; }
    const yolAd = yolSablonu(u.pathname);
    const anahtar = `${i.method} ${u.protocol}//${u.host}${yolAd}`;
    let uc = uclar.get(anahtar);
    if (!uc) uclar.set(anahtar, (uc = { method: i.method, scheme: u.protocol.slice(0, -1), host: u.host, path: yolAd, count: 0, query_params: new Set(), body_params: new Set(), auth: new Set(), statuses: new Set(), response_types: new Set() }));
    uc.count++;
    const sorgu = [...u.searchParams.keys()];
    for (const s of sorgu) uc.query_params.add(s.slice(0, 80));
    for (const s of govdeAlanlari(i.body, i.headers.find(([k]) => k === "content-type")?.[1] ?? "")) uc.body_params.add(s);
    for (const s of kimlik(i.headers, sorgu)) uc.auth.add(s);
    if (u.username || u.password) uc.auth.add("url: userinfo");
    if (i.status) uc.statuses.add(i.status);
    if (i.mime) uc.response_types.add(i.mime);
  }
  const liste = [...uclar.values()]
    .sort((a, b) => `${a.host}${a.path}${a.method}`.localeCompare(`${b.host}${b.path}${b.method}`))
    .map((u) => ({ ...u, query_params: [...u.query_params], body_params: [...u.body_params], auth: [...u.auth], statuses: [...u.statuses], response_types: [...u.response_types] }));
  const sayfa = liste.slice(offset, offset + limit);
  return tamam("reaplus_har_endpoint_map", `${istekler.length} istek, ${liste.length} uç nokta (${kaynak})`, {
    source: kaynak, requests: istekler.length, skipped: atlanan,
    hosts: [...new Set(liste.map((u) => u.host))].slice(0, 200),
    auth_schemes: [...new Set(liste.flatMap((u) => u.auth))].slice(0, 100),
    endpoints: sayfa, total: liste.length, offset, next_offset: offset + sayfa.length < liste.length ? offset + sayfa.length : null,
    ...(kaynak === "pcap" ? { note: "pcap: yalnız şifresiz HTTP/1.x çözülür" } : {}),
  });
}

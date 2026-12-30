// Arşivden (ZIP ailesi, ASAR) güvenli çıkarma: var olan hedefin üzerine yazılmaz,
// girdi adları hedef dizinin dışına çıkamaz.
import { createHash } from "node:crypto";
import { closeSync, copyFileSync, existsSync, fstatSync, mkdirSync, openSync, readSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import { arsivle, dosyaMi, engel, tamam, type Sonuc } from "./common.js";

// Göreli, ".." ve sürücü/kök içermeyen ad; Windows aygıt adları ve ':' reddedilir.
export function guvenliAd(ad: string): boolean {
  if (!ad || ad.startsWith("/") || ad.includes("\\") || ad.includes("\0")) return false;
  return ad.split("/").every((p) => p !== "" && p !== "." && p !== ".." && !/[:<>"|?*]/.test(p) && !/[. ]$/.test(p) && !/^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(p));
}

export function reaplus_archive_extract(yol: string, entry: string, out: string): Sonuc {
  const AD = "reaplus_archive_extract";
  return arsivle(yol, (z) => {
    const e = z.entries.find((x) => x.name === entry);
    if (!e) {
      const benzer = z.entries.filter((x) => x.name.toLowerCase().includes(entry.toLowerCase())).slice(0, 20).map((x) => x.name);
      return engel(`girdi yok: ${entry}${benzer.length ? ` (benzer: ${benzer.join(", ")})` : ""}`);
    }
    if (!guvenliAd(e.name.replace(/\/$/, ""))) return engel(`güvensiz girdi adı reddedildi: ${e.name}`);
    if (e.name.endsWith("/")) return engel("girdi bir dizin");
    let hedef = resolve(out);
    if (existsSync(hedef) && statSync(hedef).isDirectory()) hedef = join(hedef, basename(e.name));
    if (existsSync(hedef)) return engel(`çıktı zaten var, üzerine yazılmıyor: ${hedef}`);
    const veri = z.read(e);
    mkdirSync(dirname(hedef), { recursive: true });
    writeFileSync(hedef, veri, { flag: "wx" });
    return tamam(AD, `${e.name} -> ${hedef} (${veri.length} bayt)`, { entry: e.name, out: hedef, size: veri.length, sha256: createHash("sha256").update(veri).digest("hex") });
  });
}

type AsarNode = { files?: Record<string, AsarNode>; size?: number; offset?: string; unpacked?: boolean; link?: string };
const MAX_TOPLAM = 1024 * 1024 * 1024;

export function reaplus_asar_extract(yol: string, out: string, entry?: string): Sonuc {
  const AD = "reaplus_asar_extract";
  if (!dosyaMi(yol)) return engel(`dosya yok: ${yol}`);
  let fd = -1;
  try {
    fd = openSync(yol, "r");
    const size = fstatSync(fd).size;
    const bas = Buffer.alloc(16);
    readSync(fd, bas, 0, 16, 0);
    const headerSize = bas.readUInt32LE(4);
    const jsonLen = bas.readUInt32LE(12);
    if (bas.readUInt32LE(0) !== 4 || jsonLen > 64 * 1024 * 1024 || 16 + jsonLen > size || 8 + headerSize > size) return engel("ASAR başlığı değil");
    const json = Buffer.alloc(jsonLen);
    readSync(fd, json, 0, jsonLen, 16);
    const root = JSON.parse(json.toString("utf8")) as AsarNode;
    const taban = 8 + headerSize;
    const dosyalar: { ad: string; node: AsarNode }[] = [];
    const atlanan: { path: string; reason: string }[] = [];
    const gez = (n: AsarNode, onek: string, derinlik: number) => {
      if (derinlik > 64) throw new Error("ASAR ağacı çok derin");
      for (const [k, v] of Object.entries(n.files ?? {})) {
        const ad = onek ? `${onek}/${k}` : k;
        if (!guvenliAd(k) || k.includes("/")) atlanan.push({ path: ad, reason: "güvensiz ad" });
        else if (v.files) gez(v, ad, derinlik + 1);
        else if (v.link !== undefined) atlanan.push({ path: ad, reason: "sembolik bağ" });
        else dosyalar.push({ ad, node: v });
        if (dosyalar.length > 100_000) throw new Error("ASAR dosya sayısı sınırı aşıyor");
      }
    };
    gez(root, "", 0);
    const secili = entry === undefined ? dosyalar : dosyalar.filter((d) => d.ad === entry.replace(/^\/+/, ""));
    if (entry !== undefined && !secili.length) return engel(`girdi yok: ${entry}`);
    const kok = resolve(out);
    if (existsSync(kok)) return engel(`çıktı zaten var, üzerine yazılmıyor: ${kok}`);
    let toplam = 0;
    let yazilan = 0;
    const yazilanlar: string[] = [];
    for (const { ad, node } of secili) {
      const hedef = entry === undefined ? join(kok, ...ad.split("/")) : kok;
      if (entry === undefined && !hedef.startsWith(kok + sep)) { atlanan.push({ path: ad, reason: "dizin dışı" }); continue; }
      const boyut = node.size ?? 0;
      if ((toplam += boyut) > MAX_TOPLAM) throw new Error("çıkarma boyutu 1 GiB sınırını aşıyor");
      mkdirSync(dirname(hedef), { recursive: true });
      if (node.unpacked) {
        const dis = join(`${yol}.unpacked`, ...ad.split("/"));
        if (!dosyaMi(dis)) { atlanan.push({ path: ad, reason: "unpacked dosya yok" }); continue; }
        copyFileSync(dis, hedef);
      } else {
        const off = taban + Number(node.offset);
        if (!Number.isSafeInteger(off) || boyut < 0 || off + boyut > size) { atlanan.push({ path: ad, reason: "bozuk offset/boyut" }); continue; }
        const veri = Buffer.alloc(boyut);
        readSync(fd, veri, 0, boyut, off);
        writeFileSync(hedef, veri, { flag: "wx" });
      }
      yazilan++;
      if (yazilanlar.length < 200) yazilanlar.push(ad);
    }
    return tamam(AD, `${yazilan} dosya -> ${kok}${atlanan.length ? `, ${atlanan.length} atlandı` : ""}`, { out: kok, files_written: yazilan, files: yazilanlar, skipped: atlanan.slice(0, 200), skipped_count: atlanan.length });
  } catch (e) {
    return engel(`ASAR çıkarılamadı: ${(e as Error).message}`);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

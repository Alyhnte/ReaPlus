// Electron fuse teli: sentinel sonrasi surum + belgelenmis V1 baytlari.
// Kaynak: @electron/fuses FuseV1Options sirasi ve FuseState (0x30 kapali, 0x31 acik).
// Electron kurulmaz, pencere acilmaz.
import { existsSync, readFileSync, statSync } from "node:fs";

export const ELECTRON_FUSE_TOOLS = ["rea_electron_fuses"] as const;

export const FUSE_SENTINEL = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";

// Teldeki bayt sirasi Electron'un acik FuseV1Options sirasidir.
export const FUSE_V1_NAMES = [
  "runAsNode",
  "enableCookieEncryption",
  "enableNodeOptionsEnvironmentVariable",
  "enableNodeCliInspectArguments",
  "enableEmbeddedAsarIntegrityValidation",
  "onlyLoadAppFromAsar",
  "loadBrowserProcessSpecificV8Snapshot",
  "grantFileProtocolExtraPrivileges",
] as const;

type Engel = { ok: false; code: "capability_unsupported"; neden: string };
const engel = (neden: string): Engel => ({ ok: false, code: "capability_unsupported", neden });
type FuseDurum = "on" | "off" | "unknown";
type FuseKayit = { ad: string; durum: FuseDurum; bayt?: number };

export function rea_electron_fuses(yol: string) {
  if (!yol) return engel("yol boş");
  if (!existsSync(yol)) return engel(`dosya yok: ${yol}`);
  let bilgi;
  try { bilgi = statSync(yol); } catch { return engel(`dosya yok: ${yol}`); }
  if (!bilgi.isFile()) return engel("fuse dosyası değil");
  const b = readFileSync(yol);
  const ix = b.indexOf(FUSE_SENTINEL);
  if (ix < 0) return engel("fuse sentinel yok");
  const bas = ix + FUSE_SENTINEL.length;
  // ELEC-2: yalnız sürüm baytını ister; eksik kalan sigortalar uydurulmaz.
  if (bas + 1 > b.length) return engel("fuse teli eksik (sürüm baytı yok)");
  const surum = b[bas] as number;
  // ELEC-1: sürüm 2 kanıt olarak okunur; çalışma zamanı etkileri unknown kalır.
  if (surum !== 1 && surum !== 2) return engel(`fuse sürümü desteklenmiyor: ${surum}`);
  // Pinned tel tablosu: bayt sayısı sürüm için bilinen en fazla sigorta kadardır.
  // Kuyruk (sonraki dosya verisi) ASLA sigorta baytı sanılmaz.
  const son = Math.min(bas + 1 + FUSE_V1_NAMES.length, b.length);
  const fuses: FuseKayit[] = [];
  for (let i = 0; i < FUSE_V1_NAMES.length; i++) {
    const p = bas + 1 + i;
    if (p >= son) break;
    const bayt = b[p] as number;
    // Geçersiz state baytı telin sonudur: kuyruk verisi sigorta sanılmaz.
    if (bayt !== 0x30 && bayt !== 0x31) break;
    if (surum === 1) {
      fuses.push({ ad: FUSE_V1_NAMES[i], durum: bayt === 0x31 ? "on" : "off" });
    } else {
      // Sürüm 2 semantiği belirsiz: ham baytı koru, runtime anlamını uydurma.
      fuses.push({ ad: FUSE_V1_NAMES[i], durum: "unknown", bayt });
    }
  }
  const eksikFuseler = FUSE_V1_NAMES.slice(fuses.length);
  return {
    ok: true as const, arac: "rea_electron_fuses" as const, dosya: yol, surum,
    fuses, kapsama: eksikFuseler.length ? "partial" as const : "full" as const,
    ...(eksikFuseler.length ? { eksikFuseler } : {}),
    ...(surum === 2
      ? { not: "fuse sürümü 2: çalışma zamanı etkileri unknown; baytlar ham olarak raporlanır" }
      : {}),
  };
}

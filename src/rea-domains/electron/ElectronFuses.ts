// Electron fuse teli: sentinel sonrasi surum + belgelenmis V1 baytlari.
// Kaynak: @electron/fuses FuseV1Options sirasi ve FuseState (0x30 kapali, 0x31 acik).
// Electron kurulmaz, pencere acilmaz.
import { existsSync, readFileSync, statSync } from "node:fs";

export const ELECTRON_FUSE_TOOLS = ["reaplus_electron_fuses"] as const;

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

export const FUSE_V1_ALL_NAMES = [
  ...FUSE_V1_NAMES,
  "wasmTrapHandlers",
] as const;

type Engel = { ok: false; code: "capability_unsupported"; neden: string };
const engel = (neden: string): Engel => ({ ok: false, code: "capability_unsupported", neden });
type FuseDurum = "on" | "off" | "removed" | "unknown";
type FuseKayit = { ad: string; durum: FuseDurum; bayt?: number };

export function reaplus_electron_fuses(yol: string) {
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
  // Gerçek @electron/fuses tel düzeni: sentinel + [wire_version, declared_length, ...fuse_bytes].
  // declared_length (1..32) ASCII '0'(0x30)/'1'(0x31)/'r'(0x72) veya '-'(0x2d) ile çakışmaz;
  // böylece hem gerçek Electron binary'leri hem uzunluksuz kısa test telleri doğru okunur.
  const sonraki = bas + 1 < b.length ? (b[bas + 1] as number) : -1;
  const uzunlukluTel = sonraki >= 1 && sonraki <= 32;
  const bildirilenUzunluk = uzunlukluTel ? sonraki : null;
  const veriBas = uzunlukluTel ? bas + 2 : bas + 1;
  const hedefAdlar: readonly string[] =
    bildirilenUzunluk !== null && bildirilenUzunluk > FUSE_V1_NAMES.length
      ? FUSE_V1_ALL_NAMES.slice(0, Math.min(bildirilenUzunluk, FUSE_V1_ALL_NAMES.length))
      : bildirilenUzunluk !== null
        ? FUSE_V1_ALL_NAMES.slice(0, bildirilenUzunluk)
        : FUSE_V1_NAMES;
  const azamiBayt = bildirilenUzunluk ?? hedefAdlar.length;
  const son = Math.min(veriBas + azamiBayt, b.length);
  const fuses: FuseKayit[] = [];
  for (let i = 0; i < azamiBayt; i++) {
    const p = veriBas + i;
    if (p >= son) break;
    const bayt = b[p] as number;
    const ad = FUSE_V1_ALL_NAMES[i] ?? `fuse_${i}`;
    // Geçersiz state baytı telin sonudur: kuyruk verisi sigorta sanılmaz.
    if (bayt !== 0x30 && bayt !== 0x31 && bayt !== 0x72) {
      if (uzunlukluTel) {
        fuses.push({ ad, durum: "unknown", bayt });
        continue;
      }
      break;
    }
    if (surum === 1) {
      const durum: FuseDurum = bayt === 0x31 ? "on" : bayt === 0x30 ? "off" : "removed";
      fuses.push({ ad, durum });
    } else {
      // Sürüm 2 semantiği belirsiz: ham baytı koru, runtime anlamını uydurma.
      fuses.push({ ad, durum: "unknown", bayt });
    }
  }
  const beklenenSayi = bildirilenUzunluk ?? FUSE_V1_NAMES.length;
  const eksikFuseler = hedefAdlar.slice(fuses.length);
  const eksikMi = fuses.length < beklenenSayi || eksikFuseler.length > 0;
  return {
    ok: true as const, arac: "reaplus_electron_fuses" as const, dosya: yol, surum,
    ...(bildirilenUzunluk !== null ? { declaredLength: bildirilenUzunluk } : {}),
    fuses, kapsama: eksikMi ? "partial" as const : "full" as const,
    ...(eksikFuseler.length ? { eksikFuseler } : {}),
    ...(surum === 2
      ? { not: "fuse sürümü 2: çalışma zamanı etkileri unknown; baytlar ham olarak raporlanır" }
      : {}),
  };
}

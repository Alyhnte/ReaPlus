import { reaplus_apk_signature } from "../forensics/ForensicsIntel.js";
import { dexleriOku, dosyaMi, engel, tamam, type Sonuc } from "./common.js";
import { parseDex } from "./dex.js";
import { manifestOku } from "./manifest.js";

const fark = (a: Iterable<string>, b: Iterable<string>, limit: number) => {
  const A = new Set(a), B = new Set(b);
  const added = [...B].filter((x) => !A.has(x)).sort();
  const removed = [...A].filter((x) => !B.has(x)).sort();
  return { added: added.slice(0, limit), removed: removed.slice(0, limit), added_count: added.length, removed_count: removed.length };
};

function apkOzeti(yol: string) {
  const { m, zip } = manifestOku(yol);
  if (!zip) throw new Error(`APK değil: ${yol}`);
  try {
    const siniflar = new Set<string>();
    const metotlar = new Set<string>();
    for (const d of dexleriOku(yol)) for (const c of parseDex(d.veri).classes) {
      siniflar.add(c.name);
      for (const x of c.methods) metotlar.add(x.sig);
    }
    const dosyalar = new Map(zip.entries.filter((e) => !e.name.endsWith("/")).map((e) => [e.name, `${e.crc}:${e.size}`]));
    const imza = reaplus_apk_signature(yol) as { ok: boolean; details?: { certificate_sha256?: string[] } };
    return { m, siniflar, metotlar, dosyalar, sertifikalar: imza.ok ? imza.details?.certificate_sha256 ?? [] : [] };
  } finally {
    zip.close();
  }
}

export function reaplus_apk_diff(a: string, b: string, limit = 200): Sonuc {
  for (const y of [a, b]) if (!dosyaMi(y)) return engel(`dosya yok: ${y}`);
  let A: ReturnType<typeof apkOzeti>, B: ReturnType<typeof apkOzeti>;
  try { A = apkOzeti(a); B = apkOzeti(b); } catch (e) { return engel(`APK okunamadı: ${(e as Error).message}`); }
  const bilesen = (x: typeof A) => x.m.components.map((c) => `${c.type}:${c.name}`);
  const acik = (x: typeof A) => x.m.components.filter((c) => c.exported).map((c) => `${c.type}:${c.name}`);
  const kutuphane = (x: typeof A) => [...x.dosyalar.keys()].filter((n) => /^lib\/.+\.so$/.test(n));
  const degisen = [...A.dosyalar].filter(([n, v]) => B.dosyalar.has(n) && B.dosyalar.get(n) !== v).map(([n]) => n).sort();
  const meta = (x: typeof A) => ({ package: x.m.package, version_code: x.m.version_code, version_name: x.m.version_name, min_sdk: x.m.min_sdk, target_sdk: x.m.target_sdk });
  const izin = fark(A.m.uses_permissions, B.m.uses_permissions, limit);
  const comp = fark(bilesen(A), bilesen(B), limit);
  const cls = fark(A.siniflar, B.siniflar, limit);
  const signer = { a: A.sertifikalar, b: B.sertifikalar, changed: A.sertifikalar.join() !== B.sertifikalar.join() };
  return tamam("reaplus_apk_diff",
    `izin +${izin.added_count}/-${izin.removed_count}, bileşen +${comp.added_count}/-${comp.removed_count}, sınıf +${cls.added_count}/-${cls.removed_count}${signer.changed ? ", İMZACI DEĞİŞTİ" : ""}`,
    {
      a: meta(A), b: meta(B), permissions: izin, components: comp, exported_components: fark(acik(A), acik(B), limit),
      classes: cls, methods: fark(A.metotlar, B.metotlar, limit),
      native_libs: { ...fark(kutuphane(A), kutuphane(B), limit), changed: degisen.filter((n) => /^lib\/.+\.so$/.test(n)) },
      files: { ...fark(A.dosyalar.keys(), B.dosyalar.keys(), limit), changed: degisen.slice(0, limit), changed_count: degisen.length },
      signer,
    });
}

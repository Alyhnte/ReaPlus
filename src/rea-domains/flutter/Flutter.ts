// rea-domains/flutter: Flutter/Dart ELF iz taraması (offline)
// ELF baytları node:fs ile okunur, Dart snapshot ve engine rev metin taramasıyla bulunur.
import { existsSync, readFileSync, mkdtempSync, readdirSync, statSync } from "node:fs";
import { execFile, execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
export type ReaFlutterResult =
  | { ok: true; tool: string; summary: string; dartMi: boolean; tur: string; buildId: string | null; motor: string | null }
  | { ok: false; code: "capability_unsupported"; reason: string };
export type ReaFlutterPayload =
  | { ok: true; tool: string; summary: string; izler: string[] }
  | { ok: false; code: "capability_unsupported"; reason: string };
export type DartSnapshotBasligi = {
  version: null; // sayısal sürüm yoktur; sürüm kimliği version_hash'tir
  snapshot_kind: number | null; snapshot_kind_name: string | null;
  version_hash: string | null; features: string[]; simulator: boolean | null;
};
export type ReaFlutterBuildIdentity = {
  artifacts: string[];
  aot_header: DartSnapshotBasligi | null;
  unknown_fields: string[];
};
export type ReaFlutterSnapshot =
  | { ok: true; tool: string; summary: string; dartMi: boolean; tur: string; magic: string[]; izolasyon: { vm: boolean; isolate: boolean; talimat: boolean }; dartSurumu: string | null; details: { build_identity: ReaFlutterBuildIdentity } }
  | { ok: false; code: "capability_unsupported"; reason: string };
export type ReaFlutterAotHeader =
  | { ok: true; tool: string; summary: string; details: DartSnapshotBasligi & { magic: string; magic_kind: string; offset: number; unknown_fields: string[] } }
  | { ok: false; code: "capability_unsupported"; reason: string };
// Ortam kapısı: dosya yoksa ya da okunamazsa analiz yapılamaz.
function hamOku(yol: string): Buffer | null {
  // node:fs yokluğunda ya da silinmiş hedefte null döner.
  try { if (!existsSync(yol)) return null; return readFileSync(yol); }
  catch { return null; }
}
// Ham metin: baytları latin1'e çevirip string araması yapılır.
function metin(buf: Buffer): string { return buf.toString("latin1"); }
// Build-id: ELF GNU notu (namesz=4, descsz, type=NT_GNU_BUILD_ID, "GNU\0", desc).
// SHA1 build-id 20 bayttır; uzunluk notun kendi descsz alanından okunur.
function buildIdBul(buf: Buffer): string | null {
  for (let i = buf.indexOf("GNU\0"); i >= 0; i = buf.indexOf("GNU\0", i + 1)) {
    if (i < 12 || buf.readUInt32LE(i - 12) !== 4 || buf.readUInt32LE(i - 4) !== 3) continue;
    const n = buf.readUInt32LE(i - 8);
    if (n >= 8 && n <= 64 && i + 4 + n <= buf.length) return buf.subarray(i + 4, i + 4 + n).toString("hex");
  }
  return null;
}
// Motor rev: "flutter/" yolundan sonraki rev/hash parçasını alır.
function motorBul(txt: string): string | null {
  // Örn: flutter/abc123def... ya da .../flutter/engine_rev
  const m = txt.match(/flutter\/[A-Za-z0-9_.\-]{4,64}/);
  return m ? m[0] : null;
}
// ELF + Dart taraması: snapshot türü, libapp/libflutter ayrımı, build-id, motor.
export function reaplus_flutter_scan(yol: string): ReaFlutterResult {
  const buf = hamOku(yol);
  // Dosya yoksa ya da okunamazsa kapıdan geçemez.
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  // ELF sihri (7F 45 4C 46) yoksa Flutter ELF analizi yapılamaz.
  if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46)
    return { ok: false, code: "capability_unsupported", reason: "ELF imzası yok/çok kısa" };
  const txt = metin(buf);
  // Snapshot sinyalleri: VM ve isolate veri sembolleri Dart kanıtıdır.
  const vm = txt.includes("kDartVmSnapshotData");
  const iso = txt.includes("kDartIsolateSnapshotData");
  const dartMi = vm || iso || txt.includes("Dart_") || txt.includes("libflutter");
  // Dart izi yoksa Flutter olarak raporlanamaz.
  if (!dartMi) return { ok: false, code: "capability_unsupported", reason: "Dart izi yok" };
  // Tür: yol adı + içerik birlikte libapp/libflutter ayrımı yapar.
  const tur = yol.includes("libapp.so") || txt.includes("libapp.so") ? "libapp.so"
    : yol.includes("libflutter") || txt.includes("libflutter.so") ? "libflutter.so"
    : vm && iso ? "vm+isolate" : vm ? "vm" : iso ? "isolate" : "dart-iz";
  const buildId = buildIdBul(buf);
  const motor = motorBul(txt);
  return { ok: true, tool: "reaplus_flutter_scan", summary: `dart tur=${tur}`, dartMi: true, tur, buildId, motor };
}
// Yük izleri: bilinen Dart/Flutter stringlerinin bulunan alt kümesi.
export function reaplus_flutter_payload(yol: string): ReaFlutterPayload {
  const buf = hamOku(yol);
  // Dosya yoksa iz listesi çıkarılamaz.
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  if (buf.length < 16) return { ok: false, code: "capability_unsupported", reason: "dosya çok kısa" };
  const txt = metin(buf);
  // Aday izler: snapshot sembolleri, engine yolu, so adları, build-id.
  const aday = ["kDartVmSnapshotData", "kDartIsolateSnapshotData", "Dart_", "flutter/", "libflutter.so", "libapp.so", "build-id", ".note.gnu.build-id"];
  const izler = aday.filter((a) => txt.includes(a));
  // flutter/<rev> gibi dinamik yolu da ekle.
  const motor = motorBul(txt);
  if (motor && !izler.includes(motor)) izler.push(motor);
  // Hiç iz yoksa kapı dışıdır.
  if (izler.length === 0) return { ok: false, code: "capability_unsupported", reason: "Flutter izi yok" };
  return { ok: true, tool: "reaplus_flutter_payload", summary: `${izler.length} iz`, izler };
}

// --- Dart AOT derinliği: snapshot magic + izolasyon bilgisi (saf TS, yürütme yok) ---
// Magic: kDartVm/IsolateSnapshot(Data|Instructions) sembol dörtlüsü.
const DART_MAGIC = ["kDartVmSnapshotData", "kDartVmSnapshotInstructions", "kDartIsolateSnapshotData", "kDartIsolateSnapshotInstructions"];
// Dış araç kapısı: önce env yolu, yoksa PATH (where/which). Çalıştırma yok, yalnız konum.
function flutterAracBul(envAd: string, adaylar: string[]): string | null {
  const ozel = process.env[envAd];
  if (ozel) return existsSync(ozel) ? ozel : null;
  const prob = process.platform === "win32" ? "where" : "which";
  for (const bin of adaylar) {
    try {
      const r = spawnSync(prob, [bin], { stdio: "ignore", timeout: 5000 });
      if (r.status === 0) return bin;
    } catch { /* sonraki aday */ }
  }
  return null;
}
// Snapshot profili: magic alt kümesi + vm/isolate ayrımı + Dart sürüm dizesi.
export function reaplus_flutter_snapshot(yol: string): ReaFlutterSnapshot {
  const buf = hamOku(yol);
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  if (buf.length < 64 || buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46)
    return { ok: false, code: "capability_unsupported", reason: "ELF imzası yok/çok kısa" };
  const txt = metin(buf);
  const magic = DART_MAGIC.filter((m) => txt.includes(m));
  const vm = txt.includes("kDartVmSnapshotData") || txt.includes("kDartVmSnapshotInstructions");
  const isolate = txt.includes("kDartIsolateSnapshotData") || txt.includes("kDartIsolateSnapshotInstructions");
  // Snapshot sembolü yoksa Dart AOT profili çıkarılamaz.
  if (!vm && !isolate) return { ok: false, code: "capability_unsupported", reason: "Dart snapshot izi yok" };
  const tur = vm && isolate ? "vm+isolate" : vm ? "vm" : "isolate";
  const dartSurumu = txt.match(/Dart (?:VM )?version[: ]+([0-9][\w.+-]*)/)?.[1] ?? null;
  const izolasyon = { vm, isolate, talimat: txt.includes("Instructions") };
  const buildIdentity = flutterBuildIdentity(buf, txt);
  return { ok: true, tool: "reaplus_flutter_snapshot", summary: `dart snapshot tur=${tur} magic=${magic.length}`, dartMi: true, tur, magic, izolasyon, dartSurumu, details: { build_identity: buildIdentity } };
}
// blutter `blutter <lib/abi dizini | apk> <çıktı>` bekler; libapp.so verilirse dizinine çevrilir.
function blutterHazirla(yol: string): { arac: string; girdi: string; cikti: string } | { ok: false; code: "capability_unsupported"; reason: string } {
  const engel = (reason: string) => ({ ok: false as const, code: "capability_unsupported" as const, reason });
  if (!existsSync(yol)) return engel(`dosya yok/okunamadı: ${yol}`);
  let girdi = yol;
  if (statSync(yol).isDirectory()) {
    if (!existsSync(join(yol, "libapp.so"))) return engel(`dizinde libapp.so yok: ${yol}`);
  } else if (!/\.apk$/i.test(yol)) {
    const txt = metin(readFileSync(yol));
    if (!(DART_MAGIC.some((m) => txt.includes(m)) || txt.includes("Dart_") || txt.includes("libflutter"))) return engel("Flutter izi yok");
    if (basename(yol) === "libapp.so" && existsSync(join(dirname(yol), "libflutter.so"))) girdi = dirname(yol);
  }
  const arac = flutterAracBul("REA_BLUTTER_BIN", ["blutter"]);
  if (!arac) return engel("blutter yok (kurulum: https://github.com/worawit/blutter ; bulunan exe yolunu REA_BLUTTER_BIN ile ver)");
  return { arac, girdi, cikti: mkdtempSync(join(tmpdir(), "blutter-")) };
}

function blutterSonucu(cikti: string, log: string): ReaFlutterPayload {
  const dosyalar = readdirSync(cikti);
  return { ok: true, tool: "reaplus_flutter_blutter", summary: `${dosyalar.length} blutter çıktısı: ${cikti}`, izler: dosyalar.slice(0, 50).concat([log.slice(-500)]) };
}

export function reaplus_flutter_blutter(yol: string, sureSn = 600): ReaFlutterPayload {
  const h = blutterHazirla(yol);
  if ("ok" in h) return h;
  try {
    const log = execFileSync(h.arac, [h.girdi, h.cikti], { encoding: "utf8", timeout: sureSn * 1000, maxBuffer: 8 * 1024 * 1024 });
    return blutterSonucu(h.cikti, String(log));
  } catch (e) {
    return { ok: false, code: "capability_unsupported", reason: `blutter çalışmadı: ${(e as Error)?.message ?? e}` };
  }
}

// Sunucu yolu: olay döngüsünü kilitlemez (blutter dakikalar sürebilir).
export async function reaplus_flutter_blutter_async(yol: string, sureSn = 600): Promise<ReaFlutterPayload> {
  const h = blutterHazirla(yol);
  if ("ok" in h) return h;
  return new Promise((coz) => {
    execFile(h.arac, [h.girdi, h.cikti], { encoding: "utf8", timeout: sureSn * 1000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }, (e, stdout) => {
      coz(e ? { ok: false, code: "capability_unsupported", reason: `blutter çalışmadı: ${e.message}` } : blutterSonucu(h.cikti, String(stdout)));
    });
  });
}

// --- Dart snapshot başlığı: [0..4]=f5 f5 dc dc, [4..12]=u64 uzunluk, [12..20]=u64 tür,
// [20..52]=32 karakterlik sürüm özeti, ardından NUL ile biten özellik dizgesi.
const DART_SNAPSHOT_MAGIC = Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]);
const SNAPSHOT_TURLERI = ["full", "full-core", "full-jit", "full-aot", "none"];

function dartSnapshotBul(buf: Buffer): { offset: number; baslik: DartSnapshotBasligi; unknown_fields: string[] } | null {
  let ilk = -1;
  let secili = -1;
  // Sürüm özeti taşıyan ilk sihir esas alınır (rastgele eşleşmeler elenir).
  for (let i = buf.indexOf(DART_SNAPSHOT_MAGIC); i >= 0; i = buf.indexOf(DART_SNAPSHOT_MAGIC, i + 4)) {
    if (ilk < 0) ilk = i;
    if (i + 52 <= buf.length && /^[0-9a-f]{32}$/.test(buf.toString("latin1", i + 20, i + 52))) { secili = i; break; }
  }
  const off = secili >= 0 ? secili : ilk;
  if (off < 0) return null;
  const unknown_fields: string[] = [];
  let kind: number | null = null;
  if (off + 20 <= buf.length && buf.readBigUInt64LE(off + 12) <= 16n) kind = Number(buf.readBigUInt64LE(off + 12));
  else unknown_fields.push("snapshot_kind");
  let hash: string | null = null;
  let features: string[] = [];
  if (secili >= 0) {
    hash = buf.toString("latin1", off + 20, off + 52);
    const son = buf.indexOf(0, off + 52);
    features = buf.toString("latin1", off + 52, son < 0 || son > off + 1076 ? off + 52 : son).split(" ").filter(Boolean);
  } else unknown_fields.push("version_hash");
  let simulator: boolean | null = null;
  if (features.length) simulator = features.includes("use_simulator");
  else unknown_fields.push("simulator", "features");
  return {
    offset: off, unknown_fields,
    baslik: { version: null, snapshot_kind: kind, snapshot_kind_name: kind === null ? null : SNAPSHOT_TURLERI[kind] ?? null, version_hash: hash, features, simulator },
  };
}
export function flutterBuildIdentity(buf: Buffer, txt: string): ReaFlutterBuildIdentity {
  const artifacts = ["libapp.so", "app.dill", "flutter_assets"].filter((a) => txt.includes(a));
  const bulunan = dartSnapshotBul(buf);
  return { artifacts, aot_header: bulunan?.baslik ?? null, unknown_fields: bulunan?.unknown_fields ?? ["aot_header"] };
}
export function reaplus_flutter_aot_header(yol: string): ReaFlutterAotHeader {
  const buf = hamOku(yol);
  if (!buf) return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${yol}` };
  const b = dartSnapshotBul(buf);
  if (!b) return { ok: false, code: "capability_unsupported", reason: "Dart snapshot sihri yok (f5f5dcdc)" };
  return {
    ok: true, tool: "reaplus_flutter_aot_header",
    summary: `dart snapshot@${b.offset} kind=${b.baslik.snapshot_kind_name ?? b.baslik.snapshot_kind} hash=${b.baslik.version_hash} simulator=${b.baslik.simulator}`,
    details: { magic: "f5f5dcdc", magic_kind: "dart_snapshot_f5f5dcdc", offset: b.offset, ...b.baslik, unknown_fields: b.unknown_fields },
  };
}

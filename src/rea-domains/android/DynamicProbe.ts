// Dinamik reçete için gerçek ön yoklama: paket adı APK manifestinden, araçlar PATH'ten.
// Yalnız salt okunur: `adb devices`, `emulator -list-avds`; cihaza hiçbir şey gönderilmez.
import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { delimiter, join } from "node:path";
import { parseAxml } from "../mobile/axml.js";
import { withZip } from "../mobile/zip.js";
import { adbIkili } from "./AdbPull.js";
import { parseAdbDevices } from "./AdbBridge.js";
import { reaplus_android_dinamik_recete } from "./DynamicRecipe.js";

export function pathBul(ad: string): string | null {
  const uzantilar = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const d of (process.env.PATH ?? "").split(delimiter).filter(Boolean)) {
    for (const uz of uzantilar) {
      const p = join(d, `${ad}${uz}`);
      try { if (statSync(p).isFile()) return p; } catch { /* sonraki */ }
    }
  }
  return null;
}

function emulatorBul(): string | null {
  const sdk = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
  if (sdk) {
    const p = join(sdk, "emulator", process.platform === "win32" ? "emulator.exe" : "emulator");
    if (existsSync(p)) return p;
  }
  return pathBul("emulator");
}

function cikti(bin: string, args: string[]): string | null {
  const js = /\.(?:c|m)?js$/i.test(bin);
  const r = spawnSync(js ? process.execPath : bin, js ? [bin, ...args] : args, { encoding: "utf8", timeout: 15_000, windowsHide: true });
  return r.status === 0 ? r.stdout : null;
}

export function apkPaketi(apkYolu: string): { paket: string | null; neden?: string } {
  try {
    return withZip(apkYolu, (z) => {
      const e = z.entries.find((x) => x.name === "AndroidManifest.xml");
      if (!e) return { paket: null, neden: "APK içinde AndroidManifest.xml yok" };
      const paket = parseAxml(z.read(e, 8 * 1024 * 1024))?.attrs.package;
      return typeof paket === "string" ? { paket } : { paket: null, neden: "manifestte package okunamadı" };
    });
  } catch (e) {
    return { paket: null, neden: (e as Error).message };
  }
}

export function reaplus_android_dinamik_recete_yoklamali(apkYolu: string) {
  if (!existsSync(apkYolu)) return { ok: false as const, code: "capability_unsupported", neden: `APK yok: ${apkYolu}` };
  const { paket, neden } = apkPaketi(apkYolu);
  if (!paket) return { ok: false as const, code: "capability_unsupported", neden: `APK çözülemedi: ${neden}` };
  const adb = adbIkili();
  const liste = adb ? cikti(adb, ["devices"]) : null;
  const cihazlar = liste ? parseAdbDevices(liste) : [];
  const emulator = emulatorBul();
  const avdler = emulator ? (cikti(emulator, ["-list-avds"]) ?? "").split(/\r?\n/).map((s) => s.trim()).filter((s) => /^[\w.-]+$/.test(s)) : [];
  const frida = pathBul("frida") !== null;
  const objection = pathBul("objection") !== null;
  const sonuc = reaplus_android_dinamik_recete({
    apkYolu, paket, emulator: emulator !== null, adb: adb !== null, frida, objection,
    ...(avdler[0] ? { avd: avdler[0] } : {}),
    ...(cihazlar[0] ? { seri: cihazlar[0] } : {}),
  });
  return { ...sonuc, yoklama: { paket, adb: adb !== null, emulator: emulator !== null, avdler: avdler.slice(0, 20), bagli_cihazlar: cihazlar.slice(0, 20), frida, objection } };
}

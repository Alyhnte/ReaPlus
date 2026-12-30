// Cihazdaki bir paketin salt okunur özeti (pm path / dumpsys package / pidof).
import { adb, cihazKapi } from "../android/AdbBridge.js";
import { engel, tamam, type Sonuc } from "./common.js";

export function reaplus_adb_app_info(paket: string, seri?: string): Sonuc {
  if (!/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$/.test(paket)) return engel("geçersiz paket adı");
  const kapi = cihazKapi(seri);
  if (kapi) return engel(String((kapi as { neden?: string }).neden ?? "cihaz yok"));
  const shell = (...args: string[]): string | null => {
    try { return adb([...(seri ? ["-s", seri] : []), "shell", ...args], { maxBuffer: 16 * 1024 * 1024 }).toString(); } catch { return null; }
  };
  const yollar = (shell("pm", "path", paket) ?? "").split(/\r?\n/).map((s) => s.trim()).filter((s) => s.startsWith("package:")).map((s) => s.slice(8));
  if (!yollar.length) return engel(`paket kurulu değil: ${paket}`);
  const dump = shell("dumpsys", "package", paket) ?? "";
  // "Packages:" bölümündeki ilgili paket bloğu.
  const bas = dump.indexOf(`Package [${paket}]`);
  const blok = bas < 0 ? dump : dump.slice(bas, ((n) => (n < 0 ? undefined : n))(dump.indexOf("\n  Package [", bas + 10)));
  const al = (re: RegExp) => re.exec(blok)?.[1] ?? null;
  const bayraklar = (al(/^\s*(?:pkgFlags|flags)=\[\s*([^\]]*)\]/m) ?? "").split(/\s+/).filter(Boolean);
  const izinler = new Map<string, { name: string; granted: boolean | null }>();
  let bolum = "";
  for (const satir of blok.split(/\r?\n/)) {
    const baslik = /^\s*(requested permissions|install permissions|runtime permissions|declared permissions):\s*$/.exec(satir);
    if (baslik) { bolum = baslik[1]!; continue; }
    const m = /^\s+([A-Za-z][\w.]*\.[\w.]+)(?::\s*(.*))?$/.exec(satir);
    if (!m) { if (/^\s*\S.*:\s*$/.test(satir)) bolum = ""; continue; }
    if (!bolum || bolum === "declared permissions") continue;
    const granted = /granted=(true|false)/.exec(m[2] ?? "")?.[1];
    const onceki = izinler.get(m[1]!);
    izinler.set(m[1]!, { name: m[1]!, granted: granted === undefined ? onceki?.granted ?? null : granted === "true" });
  }
  const pid = (shell("pidof", paket) ?? "").trim().split(/\s+/).map(Number).filter((n) => Number.isInteger(n) && n > 0);
  const surum = al(/versionName=(\S+)/);
  return tamam("reaplus_adb_app_info", `${paket} ${surum ?? "?"}: ${yollar.length} APK, pid=${pid.join(",") || "yok"}`, {
    package: paket,
    version_name: surum,
    version_code: al(/versionCode=(\d+)/),
    min_sdk: al(/minSdk=(\d+)/),
    target_sdk: al(/targetSdk=(\d+)/),
    apk_paths: yollar,
    split: yollar.length > 1,
    pids: pid,
    debuggable: bayraklar.length ? bayraklar.includes("DEBUGGABLE") : null,
    flags: bayraklar,
    installer: al(/installerPackageName=(\S+)/),
    permissions: [...izinler.values()].slice(0, 500),
  });
}

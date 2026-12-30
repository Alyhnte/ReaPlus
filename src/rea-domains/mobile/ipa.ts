// IPA çevrimdışı incelemesi: Info.plist, entitlements, Mach-O şifreleme, frameworkler.
import { arsivle, tamam, engel, type Sonuc } from "./common.js";
import { parsePlist, type PlistValue } from "./plist.js";

type Dilim = { arch: string; filetype: number; pie: boolean; encrypted: boolean | null; dylibs: string[]; entitlements: PlistValue | null };
const CPU: Record<number, string> = { 7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000c: "arm64", 0x0200000c: "arm64_32" };

function dilim(b: Buffer): Dilim | null {
  if (b.length < 32) return null;
  const magic = b.readUInt32LE(0);
  if (magic !== 0xfeedface && magic !== 0xfeedfacf) return null;
  const cpu = b.readUInt32LE(4);
  const ncmds = b.readUInt32LE(16);
  const out: Dilim = { arch: CPU[cpu] ?? `cpu_${cpu}`, filetype: b.readUInt32LE(12), pie: (b.readUInt32LE(24) & 0x200000) !== 0, encrypted: null, dylibs: [], entitlements: null };
  let p = magic === 0xfeedfacf ? 32 : 28;
  for (let i = 0; i < Math.min(ncmds, 2000) && p + 8 <= b.length; i++) {
    const cmd = b.readUInt32LE(p), size = b.readUInt32LE(p + 4);
    if (size < 8 || p + size > b.length) break;
    if ((cmd === 0x21 || cmd === 0x2c) && size >= 20) out.encrypted = b.readUInt32LE(p + 16) !== 0;
    else if (cmd === 0xc || cmd === 0x80000018 || cmd === 0x8000001f) {
      const start = p + b.readUInt32LE(p + 8);
      const end = b.indexOf(0, start);
      out.dylibs.push(b.toString("utf8", start, end < 0 || end > p + size ? p + size : end));
    } else if (cmd === 0x1d && size >= 16) {
      // Kod imzası SuperBlob'u: tip 5 = XML entitlements.
      const off = b.readUInt32LE(p + 8);
      if (off + 12 <= b.length && b.readUInt32BE(off) === 0xfade0cc0) {
        for (let k = 0; k < Math.min(b.readUInt32BE(off + 8), 64) && off + 20 + k * 8 <= b.length; k++) {
          const blob = off + b.readUInt32BE(off + 16 + k * 8);
          if (blob + 8 <= b.length && b.readUInt32BE(blob) === 0xfade7171) {
            try { out.entitlements = parsePlist(b.subarray(blob + 8, blob + b.readUInt32BE(blob + 4))); } catch { /* bozuk blob */ }
          }
        }
      }
    }
    p += size;
  }
  return out;
}

export function machoDilimleri(b: Buffer): Dilim[] {
  if (b.length >= 8 && b.readUInt32BE(0) === 0xcafebabe) {
    const n = Math.min(b.readUInt32BE(4), 16);
    const out: Dilim[] = [];
    for (let i = 0; i < n && 8 + (i + 1) * 20 <= b.length; i++) {
      const off = b.readUInt32BE(8 + i * 20 + 8), size = b.readUInt32BE(8 + i * 20 + 12);
      const d = dilim(b.subarray(off, off + size));
      if (d) out.push(d);
    }
    return out;
  }
  const d = dilim(b);
  return d ? [d] : [];
}

export function reaplus_ipa_inspect(yol: string): Sonuc {
  return arsivle(yol, (z) => {
    const info = z.entries.find((e) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(e.name));
    if (!info) return engel("Payload/*.app/Info.plist yok (IPA değil)");
    const app = info.name.slice(0, -"Info.plist".length);
    const plist = parsePlist(z.read(info, 4 * 1024 * 1024)) as Record<string, PlistValue>;
    const exeAd = typeof plist.CFBundleExecutable === "string" ? plist.CFBundleExecutable : app.split("/")[1]!.replace(/\.app$/, "");
    const exe = z.entries.find((e) => e.name === app + exeAd);
    const dilimler = exe ? machoDilimleri(z.read(exe, 512 * 1024 * 1024)) : [];
    // embedded.mobileprovision: CMS zarfı içinde XML plist.
    let profil: Record<string, PlistValue> | null = null;
    const prov = z.entries.find((e) => e.name === `${app}embedded.mobileprovision`);
    if (prov) {
      const b = z.read(prov, 4 * 1024 * 1024);
      const bas = b.indexOf("<?xml"), son = b.indexOf("</plist>");
      if (bas >= 0 && son > bas) profil = parsePlist(b.subarray(bas, son + 8)) as Record<string, PlistValue>;
    }
    const entitlements = dilimler.find((d) => d.entitlements)?.entitlements ?? profil?.Entitlements ?? null;
    const frameworks = [...new Set(z.entries.map((e) => (e.name.startsWith(`${app}Frameworks/`) ? e.name.slice(app.length + 11).split("/")[0]! : "")).filter(Boolean))].sort();
    const sifreli = dilimler.some((d) => d.encrypted === true) ? true : dilimler.length ? false : null;
    const ats = plist.NSAppTransportSecurity as Record<string, PlistValue> | undefined;
    const urlTurleri = Array.isArray(plist.CFBundleURLTypes) ? plist.CFBundleURLTypes : [];
    return tamam("reaplus_ipa_inspect", `${String(plist.CFBundleIdentifier ?? "?")} ${String(plist.CFBundleShortVersionString ?? "")}: ${frameworks.length} framework, şifreli=${sifreli === null ? "bilinmiyor" : sifreli}`, {
      app_path: app,
      bundle_id: plist.CFBundleIdentifier ?? null,
      version: plist.CFBundleShortVersionString ?? null,
      build: plist.CFBundleVersion ?? null,
      minimum_os: plist.MinimumOSVersion ?? null,
      executable: exe ? exe.name : null,
      url_schemes: urlTurleri.flatMap((t) => (t as Record<string, PlistValue>)?.CFBundleURLSchemes ?? []),
      usage_descriptions: Object.fromEntries(Object.entries(plist).filter(([k]) => k.endsWith("UsageDescription"))),
      allows_arbitrary_loads: ats?.NSAllowsArbitraryLoads === true,
      info_plist: plist,
      entitlements,
      provisioning: profil ? { name: profil.Name ?? null, team: profil.TeamName ?? null, expires: profil.ExpirationDate ?? null, provisions_all_devices: profil.ProvisionsAllDevices === true, device_count: Array.isArray(profil.ProvisionedDevices) ? profil.ProvisionedDevices.length : 0 } : null,
      macho: dilimler.map(({ entitlements: _e, ...d }) => d),
      encrypted: sifreli,
      frameworks,
    });
  });
}

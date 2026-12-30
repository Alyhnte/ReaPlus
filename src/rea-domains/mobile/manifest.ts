// APK (veya ikili AndroidManifest.xml) manifest modeli ve güvenlik denetimi.
import { readFileSync } from "node:fs";
import { arscString, parseAxml, type XmlNode } from "./axml.js";
import { COMPONENT_TAGS, deepLinks, intentFilters } from "./manifestModel.js";
import { dosyaMi, engel, tamam, type Sonuc } from "./common.js";
import { openZip, type Zip } from "./zip.js";

export type Bilesen = { type: string; name: string; exported: boolean; exported_source: "explicit" | "implicit"; permission: string | null; grant_uri: boolean };
export type Manifest = {
  package: string; version_code: string | null; version_name: string | null; min_sdk: number | null; target_sdk: number | null;
  uses_permissions: string[]; declared_permissions: { name: string; protection: string }[]; components: Bilesen[];
  app: XmlNode | null; filters: ReturnType<typeof intentFilters>;
};

const sayi = (v: unknown): number | null => (v === undefined || Number.isNaN(Number(v)) ? null : Number(v));
const KORUMA = ["normal", "dangerous", "signature", "signatureOrSystem"];

export function manifestModeli(root: XmlNode, coz: (v: string) => string): Manifest {
  const metin = (v: unknown): string | null => (v === undefined ? null : coz(String(v)));
  const child = (tag: string) => root.children.filter((c) => c.tag === tag);
  const sdk = child("uses-sdk")[0];
  const pkg = String(root.attrs.package ?? "");
  const app = child("application")[0] ?? null;
  const minSdk = sayi(sdk?.attrs.minSdkVersion);
  const targetSdk = sayi(sdk?.attrs.targetSdkVersion) ?? minSdk;
  const tam = (ad: string) => (ad.startsWith(".") ? pkg + ad : ad.includes(".") ? ad : `${pkg}.${ad}`);
  const components: Bilesen[] = (app?.children ?? []).filter((c) => COMPONENT_TAGS.includes(c.tag)).map((c) => {
    const acik = typeof c.attrs.exported === "boolean" ? c.attrs.exported : null;
    // Belirtilmemişse: provider yalnız targetSdk<17'de; diğerleri intent-filter varsa dışa açık.
    const ortuk = c.tag === "provider" ? (targetSdk ?? 34) < 17 : c.children.some((x) => x.tag === "intent-filter");
    const perm = c.attrs.permission ?? app?.attrs.permission ?? (c.tag === "provider" ? c.attrs.readPermission ?? c.attrs.writePermission : undefined);
    return {
      type: c.tag, name: tam(String(c.attrs.name ?? "")), exported: acik ?? ortuk, exported_source: acik === null ? "implicit" : "explicit",
      permission: perm === undefined ? null : String(perm), grant_uri: c.attrs.grantUriPermissions === true,
    };
  });
  return {
    package: pkg, version_code: metin(root.attrs.versionCode), version_name: metin(root.attrs.versionName), min_sdk: minSdk, target_sdk: targetSdk,
    uses_permissions: [...child("uses-permission"), ...child("uses-permission-sdk-23")].map((p) => String(p.attrs.name ?? "")).filter(Boolean).sort(),
    declared_permissions: child("permission").map((p) => ({ name: String(p.attrs.name ?? ""), protection: KORUMA[Number(p.attrs.protectionLevel ?? 0) & 0x0f] ?? "normal" })),
    components, app, filters: app ? intentFilters(app) : [],
  };
}

export function manifestOku(yol: string): { m: Manifest; zip: Zip | null; arsc: Buffer | null } {
  const bas = readFileSync(yol);
  let zip: Zip | null = null;
  let axml: Buffer = bas;
  let arsc: Buffer | null = null;
  try {
    if (bas.length > 4 && bas.readUInt32LE(0) === 0x04034b50) {
      zip = openZip(yol);
      const e = zip.entries.find((x) => x.name === "AndroidManifest.xml");
      if (!e) throw new Error("AndroidManifest.xml yok");
      axml = zip.read(e, 16 * 1024 * 1024);
      const r = zip.entries.find((x) => x.name === "resources.arsc");
      arsc = r ? zip.read(r) : null;
    }
    const root = parseAxml(axml);
    if (!root || root.tag !== "manifest") throw new Error("ikili AndroidManifest çözülemedi (düz metin XML desteklenmez)");
    const coz = (v: string) => (v.startsWith("@0x") && arsc ? arscString(arsc, parseInt(v.slice(1), 16)) ?? v : v);
    return { m: manifestModeli(root, coz), zip, arsc };
  } catch (e) {
    zip?.close();
    throw e;
  }
}

type Bulgu = { id: string; severity: "high" | "medium" | "low" | "info"; component: string | null; detail: string };

// network_security_config kaynağını APK içinden çözer.
function nscBulgulari(ref: string, zip: Zip, arsc: Buffer, ekle: (id: string, s: Bulgu["severity"], d: string) => void): Record<string, unknown> | null {
  const yol = ref.startsWith("@0x") ? arscString(arsc, parseInt(ref.slice(1), 16)) : ref;
  const e = yol ? zip.entries.find((x) => x.name === yol) : undefined;
  const root = e ? parseAxml(zip.read(e, 1024 * 1024)) : null;
  if (!root) {
    ekle("nsc_unreadable", "info", `network security config çözülemedi: ${ref}`);
    return null;
  }
  const domains: string[] = [];
  let pins = false;
  const gez = (n: XmlNode, kapsam: string) => {
    const k = n.tag === "domain-config" ? `domain-config(${n.children.filter((c) => c.tag === "domain").length} domain)` : n.tag === "base-config" || n.tag === "debug-overrides" ? n.tag : kapsam;
    if (n.attrs.cleartextTrafficPermitted === true) ekle("nsc_cleartext", "medium", `${k}: cleartextTrafficPermitted=true`);
    if (n.tag === "certificates" && n.attrs.src === "user") ekle("nsc_user_ca", k === "debug-overrides" ? "info" : "high", `${k}: kullanıcı CA'larına güveniliyor (MITM)`);
    if (n.tag === "certificates" && n.attrs.overridePins === true) ekle("nsc_override_pins", "medium", `${k}: overridePins=true`);
    if (n.tag === "pin-set") pins = true;
    for (const c of n.children) {
      // Ayrıştırıcı metin düğümü tutmaz; alan adları sayı olarak raporlanır.
      if (c.tag === "domain") domains.push(k);
      gez(c, k);
    }
  };
  gez(root, "network-security-config");
  return { file: yol, domain_entries: domains.length, pinning: pins };
}

export function reaplus_android_manifest_audit(yol: string): Sonuc {
  if (!dosyaMi(yol)) return engel(`dosya yok: ${yol}`);
  let okunan: ReturnType<typeof manifestOku>;
  try { okunan = manifestOku(yol); } catch (e) { return engel(`manifest okunamadı: ${(e as Error).message}`); }
  const { m, zip, arsc } = okunan;
  try {
    const bulgular: Bulgu[] = [];
    const ekle = (id: string, severity: Bulgu["severity"], detail: string, component: string | null = null) => bulgular.push({ id, severity, component, detail });
    const a = m.app?.attrs ?? {};
    const target = m.target_sdk ?? 0;
    if (a.debuggable === true) ekle("debuggable", "high", "android:debuggable=true");
    if (a.testOnly === true) ekle("test_only", "medium", "android:testOnly=true");
    if (a.allowBackup !== false) ekle("allow_backup", "medium", a.allowBackup === true ? "android:allowBackup=true" : "allowBackup belirtilmemiş (varsayılan true)");
    let nsc: Record<string, unknown> | null = null;
    if (a.networkSecurityConfig !== undefined) {
      if (zip && arsc) nsc = nscBulgulari(String(a.networkSecurityConfig), zip, arsc, (id, s, d) => ekle(id, s, d));
      else ekle("nsc_unreadable", "info", "network security config yalnız APK girdisinde çözülür");
    }
    if (a.usesCleartextTraffic === true) ekle("cleartext", "medium", "android:usesCleartextTraffic=true");
    else if (a.usesCleartextTraffic === undefined && a.networkSecurityConfig === undefined && target < 28) ekle("cleartext", "medium", `targetSdk ${target}: cleartext varsayılan olarak açık`);
    const zayif = new Set(m.declared_permissions.filter((p) => p.protection === "normal" || p.protection === "dangerous").map((p) => p.name));
    for (const c of m.components) {
      if (!c.exported) continue;
      const launcher = m.filters.some((f) => f.component && c.name.endsWith(f.component) && f.categories.includes("android.intent.category.LAUNCHER"));
      if (launcher) continue;
      if (!c.permission) ekle("exported_unprotected", c.type === "provider" || c.type === "service" ? "high" : "medium", `izinsiz dışa açık ${c.type}${c.exported_source === "implicit" ? " (örtük)" : ""}`, c.name);
      else if (zayif.has(c.permission)) ekle("exported_weak_permission", "medium", `${c.permission} izni signature düzeyinde değil`, c.name);
      if (c.grant_uri) ekle("grant_uri", "medium", "grantUriPermissions=true", c.name);
    }
    const links = deepLinks(m.filters);
    for (const l of links) {
      const http = /^https?:/.test(l.uri);
      if (http && !l.auto_verify) ekle("deeplink_unverified", "low", `${l.uri} autoVerify yok`, l.component);
      else if (!http) ekle("deeplink_custom_scheme", "low", `${l.uri} özel şema (başka uygulama üstlenebilir)`, l.component);
    }
    const sira = ["high", "medium", "low", "info"];
    bulgular.sort((x, y) => sira.indexOf(x.severity) - sira.indexOf(y.severity));
    const say = (s: string) => bulgular.filter((b) => b.severity === s).length;
    return tamam("reaplus_android_manifest_audit", `${m.package}: ${say("high")} high, ${say("medium")} medium, ${say("low")} low`, {
      package: m.package, version_name: m.version_name, min_sdk: m.min_sdk, target_sdk: m.target_sdk,
      findings: bulgular.slice(0, 500), exported_components: m.components.filter((c) => c.exported).slice(0, 300),
      deep_links: links.slice(0, 200), permissions: m.uses_permissions, network_security_config: nsc,
    });
  } finally {
    zip?.close();
  }
}

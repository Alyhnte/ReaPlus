// Mobil/paket araçlarının kayıt satırları ve çıktı şemaları (registerReaTools ve
// toolMetadata bu tabloları kendi listelerine ekler).
import * as z from "zod/v4";
import { reaplus_adb_app_info } from "../rea-domains/mobile/appInfo.js";
import { reaplus_apk_diff } from "../rea-domains/mobile/apkDiff.js";
import { reaplus_dex_search } from "../rea-domains/mobile/dexSearch.js";
import { reaplus_har_endpoint_map } from "../rea-domains/mobile/endpointMap.js";
import { reaplus_archive_extract, reaplus_asar_extract } from "../rea-domains/mobile/extract.js";
import { reaplus_ipa_inspect } from "../rea-domains/mobile/ipa.js";
import { reaplus_android_manifest_audit } from "../rea-domains/mobile/manifest.js";

const PATH = z.string().min(1);
const OFFSET = z.number().int().min(0).optional();
const LIMIT = z.number().int().min(1).max(1000).optional();

export const MOBILE_TOOL_ENTRIES: Array<[string, string, any, (a: any) => unknown]> = [
  ["reaplus_archive_extract", "Extract one entry from an APK/HAP/IPA/VSIX/wheel/ZIP to a new path (zip-slip safe, never overwrites).", z.object({ path: PATH, entry: z.string().min(1), out: PATH }), (a) => reaplus_archive_extract(a.path, a.entry, a.out)],
  ["reaplus_asar_extract", "Extract an Electron ASAR (one entry to a file, or everything into a new directory); traversal and links are skipped.", z.object({ path: PATH, out: PATH, entry: z.string().min(1).optional() }), (a) => reaplus_asar_extract(a.path, a.out, a.entry)],
  ["reaplus_dex_search", "Java-free DEX search in an APK or .dex: classes, methods, strings, and bytecode xrefs (invoke / const-string).", z.object({ path: PATH, query: z.string().min(1), kind: z.enum(["class", "method", "string", "xref"]).optional(), offset: OFFSET, limit: LIMIT }), (a) => reaplus_dex_search(a.path, a.query, a.kind, a.offset, a.limit)],
  ["reaplus_android_manifest_audit", "Manifest risk list for an APK: exported components, deep links, network security config, cleartext, debuggable, backup.", z.object({ path: PATH }), (a) => reaplus_android_manifest_audit(a.path)],
  ["reaplus_apk_diff", "Diff two APKs: permissions, components, DEX classes/methods, native libs, files and signer certificates.", z.object({ a: PATH, b: PATH, limit: LIMIT }), (x) => reaplus_apk_diff(x.a, x.b, x.limit)],
  ["reaplus_ipa_inspect", "IPA offline: Info.plist, entitlements, provisioning profile, Mach-O encryption flag and frameworks.", z.object({ path: PATH }), (a) => reaplus_ipa_inspect(a.path)],
  ["reaplus_adb_app_info", "Installed app on a device (read-only): version, APK paths incl. splits, pid, debuggable, permission states.", z.object({ paket: z.string().min(1), seri: z.string().optional() }), (a) => reaplus_adb_app_info(a.paket, a.seri)],
  ["reaplus_har_endpoint_map", "Endpoint map from a HAR or pcap/pcapng: paths, parameter names, auth schemes. Values are never returned.", z.object({ path: PATH, offset: OFFSET, limit: LIMIT }), (a) => reaplus_har_endpoint_map(a.path, a.offset, a.limit)],
];

const ZARF = z.object({ ok: z.literal(true), tool: z.string(), summary: z.string(), details: z.record(z.string(), z.unknown()) });
export const MOBILE_OUTPUT_SCHEMAS = Object.fromEntries(MOBILE_TOOL_ENTRIES.map(([ad]) => [ad, ZARF]));
export const MOBILE_READ_ONLY = ["reaplus_dex_search", "reaplus_android_manifest_audit", "reaplus_apk_diff", "reaplus_ipa_inspect", "reaplus_har_endpoint_map"];
export const MOBILE_DESTRUCTIVE = ["reaplus_archive_extract", "reaplus_asar_extract"];
export const MOBILE_OPEN_WORLD = ["reaplus_adb_app_info"];

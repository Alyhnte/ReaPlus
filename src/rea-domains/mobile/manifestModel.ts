// AndroidManifest ağacından intent filtresi, deeplink ve bileşen modeli.
import type { XmlNode } from "./axml.js";

export type IntentFilter = {
  component: string; type: string; actions: string[]; categories: string[]; auto_verify: boolean;
  data: { scheme?: string; host?: string; port?: string; path?: string; path_prefix?: string; path_pattern?: string; mime_type?: string }[];
};
export const COMPONENT_TAGS = ["activity", "activity-alias", "service", "receiver", "provider"];
const str = (v: unknown): string | undefined => (v === undefined ? undefined : String(v));

export function intentFilters(application: XmlNode): IntentFilter[] {
  const out: IntentFilter[] = [];
  for (const c of application.children) {
    if (!COMPONENT_TAGS.includes(c.tag)) continue;
    for (const f of c.children.filter((x) => x.tag === "intent-filter")) {
      const named = (tag: string) => f.children.filter((x) => x.tag === tag).map((x) => str(x.attrs.name) ?? "").filter(Boolean);
      const data = f.children.filter((x) => x.tag === "data").map((d) => {
        const item: IntentFilter["data"][number] = {};
        const set = (key: keyof typeof item, v: unknown) => { const s = str(v); if (s !== undefined) item[key] = s; };
        set("scheme", d.attrs.scheme); set("host", d.attrs.host); set("port", d.attrs.port); set("path", d.attrs.path);
        set("path_prefix", d.attrs.pathPrefix); set("path_pattern", d.attrs.pathPattern); set("mime_type", d.attrs.mimeType);
        return item;
      });
      out.push({ component: str(c.attrs.name) ?? "", type: c.tag, actions: named("action"), categories: named("category"), auto_verify: f.attrs.autoVerify === true, data });
    }
  }
  return out;
}

// VIEW + BROWSABLE filtreleri: aynı filtredeki data öğeleri birleşik geçerlidir.
export function deepLinks(filters: IntentFilter[]): { component: string; uri: string; auto_verify: boolean }[] {
  const out: { component: string; uri: string; auto_verify: boolean }[] = [];
  for (const f of filters) {
    if (!f.actions.includes("android.intent.action.VIEW") || !f.categories.includes("android.intent.category.BROWSABLE")) continue;
    const uniq = (xs: (string | undefined)[]) => [...new Set(xs.filter((x): x is string => x !== undefined))];
    const schemes = uniq(f.data.map((d) => d.scheme));
    const hosts = uniq(f.data.map((d) => (d.host === undefined ? undefined : d.port ? `${d.host}:${d.port}` : d.host)));
    const paths = uniq(f.data.map((d) => d.path ?? (d.path_prefix !== undefined ? `${d.path_prefix}*` : d.path_pattern)));
    for (const s of schemes) for (const h of hosts.length ? hosts : [""]) for (const p of paths.length ? paths : [""]) {
      out.push({ component: f.component, uri: `${s}://${h}${p}`, auto_verify: f.auto_verify });
    }
  }
  return out;
}

// WP-33-D: release exposure tarayici (offline, salt-okunur).
// Kural: gizli deger ve kullanici adi ASLA donmez; yalniz kind + ad (credential
// anahtar adi) + redakte edilmis excerpt. Tarama sinirli ve truncated aciktir.
import { closeSync, existsSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import {
  analyzeSupabaseAndBaas,
  detectShippedDesktopServices,
  parseDotnetDepsJson,
  parseGradleMetadata,
  type ShippedServiceFinding,
} from "../re-workbench/AppEcosystemIntel.js";

export const RELEASE_EXPOSURE_TOOLS = ["reaplus_release_exposure"] as const;

export interface ReleaseExposureSec {
  offset?: number;
  limit?: number;
  max_files?: number;
  max_bytes_per_file?: number;
}

export interface ReleaseExposureBulgu {
  kind: string;
  name: string | null;
  file: string | null;
  line: number;
  offset: number;
  redacted: string;
}

type Sonuc =
  | {
      ok: true;
      tool: "reaplus_release_exposure";
      summary: string;
      details: {
        findings: ReleaseExposureBulgu[];
        counts: Record<string, number>;
        truncated_scan: boolean;
        scanned_files: number;
        no_exposure_observed_in_assessed_checks: boolean | null;
        baas_intel?: Record<string, unknown>;
        shipped_services?: ShippedServiceFinding[];
        package_metadata?: Array<Record<string, unknown>>;
        page: { items: ReleaseExposureBulgu[]; offset: number; limit: number; total: number; next_offset: number | null };
      };
    }
  | { ok: false; code: "invalid_argument" | "capability_unsupported"; reason: string };

const MAX_TEXT_BYTES = 2 * 1024 * 1024;

function satirBul(metin: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < metin.length; i++) if (metin[i] === "\n") line++;
  return line;
}

function kirp(s: string, n = 96): string {
  const t = s.replace(/[\r\n\t]+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
}

function winRedakt(raw: string): string {
  // C:\Users\<kullanici>\... -> kullanici adi redakte edilir.
  const p = raw.replace(/([\\/]Users[\\/])[^\\/]+/i, "$1<redacted>");
  return kirp(p);
}

function unixRedakt(raw: string): string {
  const p = raw.replace(/\/(?:home|Users)\/[^/]+/i, (m) => `${m.split("/").slice(0, 2).join("/")}/<redacted>`);
  return kirp(p);
}

function bulgulariTara(metin: string, file: string | null, out: ReleaseExposureBulgu[]): void {
  const ekle = (kind: string, name: string | null, offset: number, redacted: string) =>
    out.push({ kind, name, file, line: satirBul(metin, offset), offset, redacted });

  for (const m of metin.matchAll(/\b[A-Za-z]:\\[^\s"'<>|]+/g)) {
    ekle("absolute_windows_path", null, m.index ?? 0, winRedakt(m[0]));
  }
  for (const m of metin.matchAll(/\/(?:home|Users)\/[^/\s"':]+(?:\/[^\s"']*)?/g)) {
    ekle("home_path", null, m.index ?? 0, unixRedakt(m[0]));
  }
  for (const m of metin.matchAll(/["']?(authorization|x-api-key|api[_-]?key|access[_-]?key|client[_-]?secret|password|passwd|secret|token)["']?\s*[:=]/gi)) {
    ekle("credential_name", m[1] as string, m.index ?? 0, kirp(`<credential:${m[1]}>`));
  }
  for (const m of metin.matchAll(/-----BEGIN ([A-Z0-9 -]*?)PRIVATE KEY( BLOCK)?-----/g)) {
    const name = `${(m[1] ?? "").trim()} PRIVATE KEY${m[2] ?? ""}`.trim();
    ekle("credential_name", name, m.index ?? 0, kirp(`<credential:${name}>`));
  }
  for (const m of metin.matchAll(/["']?(signedBy|signature|signing|authenticode|certificate|codeSign|provenance)["']?\s*[:=]/gi)) {
    ekle("signing_field", m[1] as string, m.index ?? 0, kirp(`<signing:${m[1]}>`));
  }
}

function dizinDosyalari(kok: string, azami: number): { dosyalar: string[]; truncated: boolean } {
  const bulunan: string[] = [];
  const gez = (dir: string): boolean => {
    let girisler;
    try {
      girisler = readdirSync(dir, { withFileTypes: true });
    } catch {
      return false;
    }
    girisler.sort((a, b) => a.name.localeCompare(b.name));
    for (const g of girisler) {
      const tam = join(dir, g.name);
      if (g.isDirectory()) {
        if (gez(tam)) return true;
      } else if (g.isFile()) {
        if (bulunan.length >= azami) return true;
        bulunan.push(tam);
      }
    }
    return false;
  };
  const truncated = gez(kok);
  return { dosyalar: bulunan, truncated };
}

export function reaplus_release_exposure(
  girdi: { path?: string; text?: string } & ReleaseExposureSec,
): Sonuc {
  const offset = girdi.offset ?? 0;
  const limit = girdi.limit ?? 100;
  if (!Number.isInteger(offset) || offset < 0) throw new Error("geçersiz offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new Error("geçersiz limit");
  const maxFiles = girdi.max_files ?? 100;
  if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > 500) throw new Error("geçersiz max_files");
  const maxBytes = girdi.max_bytes_per_file ?? 1024 * 1024;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1024 || maxBytes > 4 * 1024 * 1024) {
    throw new Error("geçersiz max_bytes_per_file");
  }

  const hasPath = typeof girdi.path === "string" && girdi.path.length > 0;
  const hasText = typeof girdi.text === "string";
  if (!hasPath && !hasText) {
    return { ok: false, code: "invalid_argument", reason: "path veya text girdilerinden biri gerekli" };
  }
  if (hasPath && hasText) {
    return { ok: false, code: "invalid_argument", reason: "path ve text ayni anda verilmemeli" };
  }

  const findings: ReleaseExposureBulgu[] = [];
  let truncatedScan = false;
  let scannedFiles = 0;
  const allServices: ShippedServiceFinding[] = [];
  const packageMetadata: Array<Record<string, unknown>> = [];
  let combinedBaasText = "";

  const enrichChunk = (metin: string, label: string | null) => {
    bulgulariTara(metin, label, findings);
    if (combinedBaasText.length < 2 * 1024 * 1024) {
      combinedBaasText += (combinedBaasText ? "\n" : "") + metin.slice(0, 512 * 1024);
    }
    const svcs = detectShippedDesktopServices(metin);
    for (const s of svcs) {
      allServices.push(s);
      if (s.security_risk) {
        findings.push({
          kind: "insecure_updater",
          name: s.vendor,
          file: label,
          line: 1,
          offset: 0,
          redacted: kirp(`${s.vendor}: ${s.security_risk}`),
        });
      }
    }
    if (label && /\.deps\.json$/i.test(label)) {
      const parsed = parseDotnetDepsJson(metin);
      if (parsed && packageMetadata.length < 16) packageMetadata.push({ file: label, ...parsed });
    } else if (label && (/\.(?:module|gradle|gradle\.kts)$/i.test(label))) {
      const parsed = parseGradleMetadata(metin, label);
      if (parsed && packageMetadata.length < 16) packageMetadata.push({ file: label, ...parsed });
    }
  };

  if (hasText) {
    let metin = girdi.text as string;
    if (Buffer.byteLength(metin, "utf8") > MAX_TEXT_BYTES) {
      metin = Buffer.from(metin, "utf8").subarray(0, MAX_TEXT_BYTES).toString("utf8");
      truncatedScan = true;
    }
    enrichChunk(metin, null);
  } else {
    const yol = girdi.path as string;
    if (!existsSync(yol)) {
      return { ok: false, code: "capability_unsupported", reason: `yol yok: ${yol}` };
    }
    let st;
    try {
      st = statSync(yol);
    } catch (e) {
      return { ok: false, code: "capability_unsupported", reason: `yol okunamadi: ${(e as Error).message}` };
    }
    const dosyalar = st.isDirectory() ? dizinDosyalari(yol, maxFiles) : { dosyalar: [yol], truncated: false };
    if (dosyalar.truncated) truncatedScan = true;
    for (const f of dosyalar.dosyalar) {
      let buf: Buffer;
      let truncatedFile = false;
      let fd = -1;
      try {
        fd = openSync(f, "r");
        const tmp = Buffer.allocUnsafe(maxBytes + 1);
        let dolan = 0;
        while (dolan < tmp.length) {
          const n = readSync(fd, tmp, dolan, tmp.length - dolan, dolan);
          if (n <= 0) break;
          dolan += n;
        }
        truncatedFile = dolan > maxBytes;
        buf = tmp.subarray(0, Math.min(dolan, maxBytes));
      } catch {
        continue;
      } finally {
        if (fd >= 0) {
          try { closeSync(fd); } catch { /* kapalı */ }
        }
      }
      scannedFiles++;
      if (truncatedFile) truncatedScan = true;
      const label = st.isDirectory() ? relative(yol, f) : f;
      enrichChunk(buf.toString("utf8"), label);
    }
  }

  const baasIntel = combinedBaasText ? analyzeSupabaseAndBaas(combinedBaasText) : null;
  if (baasIntel) {
    for (const jwt of baasIntel.jwt_audits) {
      if (jwt.severity === "critical") {
        findings.push({
          kind: "supabase_service_role_jwt",
          name: jwt.role,
          file: null,
          line: 1,
          offset: 0,
          redacted: kirp(jwt.warning ?? "CRITICAL: Supabase service_role JWT detected"),
        });
      }
    }
  }

  findings.sort((a, b) => a.offset - b.offset || a.kind.localeCompare(b.kind));
  const counts: Record<string, number> = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
  const total = findings.length;
  const dilim = findings.slice(offset, offset + limit);
  const assessedChecks = hasText ? 1 : scannedFiles;
  // #15133: sıfır kontrol değerlendirildiyse null (sahte "temiz" iddiası yok).
  const noExposureObserved = assessedChecks === 0 ? null : total === 0;
  const hasBaas = Boolean(baasIntel && (baasIntel.supabase_detected || baasIntel.other_baas.length > 0 || baasIntel.jwt_audits.length > 0));
  return {
    ok: true,
    tool: "reaplus_release_exposure",
    summary: `${total} bulgu (taranan dosya: ${scannedFiles}${allServices.length ? `, ${allServices.length} servis` : ""}${baasIntel?.supabase_detected ? ", Supabase" : ""})`,
    details: {
      findings: dilim,
      counts,
      truncated_scan: truncatedScan,
      scanned_files: scannedFiles,
      no_exposure_observed_in_assessed_checks: noExposureObserved,
      ...(hasBaas && baasIntel ? { baas_intel: baasIntel } : {}),
      ...(allServices.length > 0 ? { shipped_services: allServices.slice(0, 64) } : {}),
      ...(packageMetadata.length > 0 ? { package_metadata: packageMetadata } : {}),
      page: { items: dilim, offset, limit, total, next_offset: offset + limit < total ? offset + limit : null },
    },
  };
}

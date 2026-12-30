// rea-domains/firmware-browser: firmware çıkarma (yalnız Linux)
// Araç yoklaması ve devir her platformda çalışır; çıkarma binwalk/unblob ister.
import { execFileSync } from "child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readSync, statSync } from "fs";
import { delimiter, join } from "node:path";
import { resolveDerivedWorkspacePath, WorkspaceRootError } from "../../server/workspaceRoot.js";
import { reaFirmwareFsInspect } from "../nextgen/FirmwareHardwareNext.js";
export type ReaFwResult =
  | { ok: true; tool: string; summary: string; handoff?: string; details?: Record<string, unknown> }
  | { ok: false; code: "capability_unsupported"; reason: string; handoff?: string };
function linuxOnly(tool: string): ReaFwResult | null {
  // Windows/macOS'ta native koşmaz, handoff gerekir.
  if (process.platform !== "linux") {
    return { ok: false, code: "capability_unsupported", reason: `${tool} yalnız Linux (platform=${process.platform})`, handoff: "native:binwalk/unblob" };
  }
  return null;
}
function resolveBin(tool: string): string {
  // Önce env'deki yol, yoksa PATH'teki isim.
  return process.env[`REA_${tool.toUpperCase()}_BIN`] || tool;
}
function binBul(tool: string): string | null {
  const bin = resolveBin(tool);
  if (bin !== tool) return existsSync(bin) ? bin : null;
  for (const d of (process.env.PATH ?? "").split(delimiter).filter(Boolean)) {
    for (const uz of process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""]) {
      try { if (statSync(join(d, tool + uz)).isFile()) return join(d, tool + uz); } catch { /* sonraki */ }
    }
  }
  return null;
}
// Firmware çıkarma: gerçek binwalk/unblob çağrısı (varsayılan 300sn, çıktı dir).
export function reaplus_firmware_extract(imagePath: string, tool: "binwalk" | "unblob" = "unblob", sureSn = 300): ReaFwResult {
  const gate = linuxOnly(tool);
  if (gate) return gate;
  if (!imagePath) return { ok: false, code: "capability_unsupported", reason: "image yolu boş", handoff: "native:binwalk/unblob" };
  const bin = resolveBin(tool);
  // Turev cikti dizini ("${imagePath}.extracted") kok tanimliysa mkdir/exec oncesi dogrulanir.
  let outDir: string;
  try { outDir = resolveDerivedWorkspacePath(imagePath, ".extracted"); }
  catch (e) { if (e instanceof WorkspaceRootError) return { ok: false, code: "capability_unsupported", reason: e.message, handoff: "native:binwalk/unblob" }; throw e; }
  try {
    mkdirSync(outDir, { recursive: true }); // Çıktı dizinini hazırla.
    const args = tool === "binwalk" ? ["-e", "-C", outDir, imagePath] : ["--extract-dir", outDir, imagePath];
    execFileSync(bin, args, { timeout: sureSn * 1000, stdio: "pipe", encoding: "utf8", maxBuffer: 32 * 1024 * 1024 }); // Gerçek çıkarma.
    return { ok: true, tool: `reaplus_firmware_${tool}`, summary: `${imagePath} -> ${outDir}` };
  } catch (e) {
    // İkili yoksa/zaman aşımında handoff'a düş.
    const msg = e instanceof Error ? e.message.split("\n")[0] : String(e);
    return { ok: false, code: "capability_unsupported", reason: `${bin} çalışmadı: ${msg}`, handoff: "native:binwalk/unblob" };
  }
}
// Native handoff: hedef doğrulanır ve devralacak ajan için özet üretilir.
export function reaplus_firmware_handoff(imagePath: string, reason: string): ReaFwResult {
  if (!imagePath) return { ok: false, code: "capability_unsupported", reason: "image yolu boş" };
  let boyut: number;
  const ozet = createHash("sha256");
  try {
    if (!statSync(imagePath).isFile()) return { ok: false, code: "capability_unsupported", reason: `dosya değil: ${imagePath}` };
    boyut = statSync(imagePath).size;
    const fd = openSync(imagePath, "r");
    try {
      const b = Buffer.alloc(1024 * 1024);
      for (let n = readSync(fd, b, 0, b.length, null); n > 0; n = readSync(fd, b, 0, b.length, null)) ozet.update(b.subarray(0, n));
    } finally { closeSync(fd); }
  } catch {
    return { ok: false, code: "capability_unsupported", reason: `dosya yok/okunamadı: ${imagePath}` };
  }
  const fsOzeti = reaFirmwareFsInspect(imagePath, 1);
  const formatlar = fsOzeti.ok ? (fsOzeti.details.detected_formats as string[]) : [];
  const sha256 = ozet.digest("hex");
  return {
    ok: true, tool: "reaplus_firmware_handoff",
    summary: `handoff: ${reason} | ${boyut} bayt, sha256=${sha256.slice(0, 16)}…, formatlar=${formatlar.join(",") || "bilinmiyor"}`,
    handoff: imagePath,
    details: { size: boyut, sha256, detected_formats: formatlar, suggested_command: `unblob --extract-dir <out> ${JSON.stringify(imagePath)}` },
  };
}
// Destek matrisi: araçlar gerçekten yoklanır; her platformda rapor döner.
export function reaplus_firmware_caps(): ReaFwResult {
  const linux = process.platform === "linux";
  const binwalk = binBul("binwalk");
  const unblob = binBul("unblob");
  const cikarma = linux && Boolean(binwalk || unblob);
  return {
    ok: true, tool: "reaplus_firmware_caps",
    summary: cikarma ? `çıkarma hazır: ${[binwalk && "binwalk", unblob && "unblob"].filter(Boolean).join(", ")}`
      : linux ? "binwalk/unblob PATH'te yok" : `bu hostta (${process.platform}) çıkarma yok, Linux'a devret`,
    details: {
      platform: process.platform, extraction_available: cikarma, binwalk, unblob,
      offline_readers: ["romfs", "cpio(+gzip)", "squashfs-4.0-le", "iso9660", "trx", "uefi"],
    },
  };
}

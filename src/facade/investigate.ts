// rea-plus soruşturma orkestrasyonu: 6+ çağrıyı 1'e indirir.
// sniff -> confidence -> fallback -> canlı çevrimdışı istihbarat (entropi/hardening/toolchain) -> plan.
import { existsSync, statSync } from "node:fs";
import { baslikOku, sniffBytes } from "./sniff.js";
import { scoreTarget, bestMotor } from "./confidence.js";
import { resolveChain } from "./fallback.js";
import { reaplus_binary_hardening, reaplus_byte_entropy, reaplus_toolchain_identify } from "../rea-domains/binary-intel/BinaryIntel.js";
import { reaplus_packer_identify } from "../rea-domains/nextgen/WindowsNativeNext.js";

export const INVESTIGATE_TOOLS = ["reaplus_investigate"] as const;

// Tip -> aday motorlar (skor tablosuyla uyumlu).
const ADAYLAR: Readonly<Record<string, readonly string[]>> = {
  elf: ["radare2", "ghidra", "cutter"],
  apk: ["jadx", "apktool"],
  dex: ["jadx"],
  pe: ["cutter", "ghidra", "x64dbg"],
  macho: ["hopper", "ghidra", "cutter"],
  wasm: ["wabt"],
  evm: ["keccak"],
  firmware: ["binwalk", "unblob"],
  dotnet: ["dotnet"],
  js: ["js"],
};

export interface SorusturmaIstihbarat {
  entropy?: number;
  entropy_verdict?: string;
  hardening_score?: number;
  hardening_grade?: string;
  primary_toolchain?: string;
  packers?: string[];
  recommended_tools: string[];
}

export interface SorusturmaPlani {
  ok: true;
  arac: string;
  tip: string;
  motor: string;
  skor: number;
  yedekler: string[];
  plan: Array<{ adim: number; tool: string; neden: string }>;
  intelligence?: SorusturmaIstihbarat;
}

const MAX_AUTO_INTEL_BYTES = 16 * 1024 * 1024;

export function reaplus_investigate(yol: string, soru = ""): SorusturmaPlani | { ok: false; code: "capability_unsupported"; neden: string } {
  if (!yol || !existsSync(yol)) {
    return { ok: false, code: "capability_unsupported", neden: `hedef yok: ${yol}` };
  }
  // KRİTİK: dosyanın tamamı belleğe alınmaz; yalnız ilk 4KB penceresi okunur.
  let buf: Uint8Array;
  try {
    const bas = baslikOku(yol, 4096);
    if (!bas) return { ok: false, code: "capability_unsupported", neden: `okunamadı: ${yol}` };
    buf = new Uint8Array(bas.buffer, bas.byteOffset, bas.byteLength);
  } catch {
    return { ok: false, code: "capability_unsupported", neden: `okunamadı: ${yol}` };
  }
  const b = sniffBytes(buf);
  const tip = b.tip;
  const adaylar = [...(ADAYLAR[tip] ?? [])];
  if (adaylar.length === 0) {
    return { ok: false, code: "capability_unsupported", neden: `tip desteklenmiyor: ${tip}` };
  }
  const motor = bestMotor(tip, adaylar);
  const skor = scoreTarget(tip, motor);
  const yedekler = resolveChain(motor, new Set(adaylar.filter((a) => a !== motor)));
  const plan = [
    { adim: 1, tool: motor, neden: `birincil motor (skor ${skor})` },
    ...yedekler.map((y, i) => ({ adim: i + 2, tool: y, neden: "yedek zincir" })),
    { adim: yedekler.length + 2, tool: "reaplus_evidence_bundle", neden: "kanıt paketi" },
    { adim: yedekler.length + 3, tool: "reaplus_readiness", neden: "hazırlık skoru" },
  ];

  // Çevrimdışı hızlı istihbarat zenginleştirmesi (<=16 MiB dosyalarda milisaniyeler içinde).
  let intelligence: SorusturmaIstihbarat | undefined;
  try {
    const sz = statSync(yol).size;
    if (sz > 0 && sz <= MAX_AUTO_INTEL_BYTES) {
      const recommended: string[] = [];
      const intel: SorusturmaIstihbarat = { recommended_tools: recommended };
      const ent = reaplus_byte_entropy(yol);
      if (ent.ok) {
        intel.entropy = ent.details.overall_entropy;
        intel.entropy_verdict = ent.details.verdict;
        if (ent.details.verdict === "packed_upx") recommended.push("reaplus_upx_info", "reaplus_upx_unpack");
        else if (ent.details.verdict === "likely_packed_or_encrypted") recommended.push("reaplus_unpack_hunt", "reaplus_byte_entropy");
      }
      if (tip === "pe" || tip === "elf" || tip === "macho") {
        const hard = reaplus_binary_hardening(yol);
        if (hard.ok) {
          intel.hardening_score = hard.details.score;
          intel.hardening_grade = hard.details.grade;
        }
        const tc = reaplus_toolchain_identify(yol);
        if (tc.ok) intel.primary_toolchain = tc.details.primary_toolchain;
        const pk = reaplus_packer_identify(yol);
        if (pk.ok && Array.isArray(pk.details.detections) && pk.details.detections.length > 0) {
          intel.packers = pk.details.detections.map((p) => p.name);
          recommended.push("reaplus_packer_identify");
        }
        if (tip === "pe") recommended.push("reaplus_pe_deep", "reaplus_binary_hardening", "reaplus_file_strings", "reaplus_legacy_native_inspect");
        if (tip === "elf") recommended.push("reaplus_elf_deep", "reaplus_binary_hardening", "reaplus_file_strings", "reaplus_web3_deep_inspect");
        if (tip === "macho") recommended.push("reaplus_macho_info", "reaplus_binary_hardening", "reaplus_file_strings");
      } else if (tip === "apk") {
        recommended.push("reaplus_android_axml_inspect", "reaplus_apk_signature", "reaplus_jadx_manifest", "reaplus_apk_splits");
      } else if ((tip as string) === "firmware") {
        recommended.push("reaplus_firmware_fs_inspect", "reaplus_firmware_mmio_scan");
      } else if ((tip as string) === "evm") {
        recommended.push("reaplus_web3_deep_inspect");
      }
      intel.recommended_tools = [...new Set(recommended)];
      intelligence = intel;
    }
  } catch {
    // Zenginleştirme isteğe bağlıdır; ana plan asla kırılmaz.
  }

  void soru;
  return { ok: true, arac: "reaplus_investigate", tip, motor, skor, yedekler, plan, ...(intelligence ? { intelligence } : {}) };
}

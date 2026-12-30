// rea-plus soruşturma orkestrasyonu: 6+ çağrıyı 1'e indirir.
// sniff -> confidence -> fallback -> canlı çevrimdışı istihbarat (entropi/hardening/toolchain) -> plan.
import { existsSync, statSync } from "node:fs";
import { extname } from "node:path";
import { isInstalled } from "./doctorProbe.js";
import { reaplus_route_intent } from "./intentRouter.js";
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
  motor_kurulu: boolean;
  plan: Array<{ adim: number; tool: string; neden: string; args?: Record<string, unknown> }>;
  intelligence?: SorusturmaIstihbarat;
}

// Tip -> bağımlılıksız ilk adım.
const ILK_ADIM: Readonly<Record<string, readonly [string, string]>> = {
  pe: ["reaplus_pe_deep", "path"],
  elf: ["reaplus_elf_deep", "path"],
  macho: ["reaplus_macho_info", "path"],
  apk: ["reaplus_android_manifest_audit", "path"],
  dex: ["reaplus_jadx_classes", "apk_path"],
  wasm: ["reaplus_wasm_sections", "path"],
  evm: ["reaplus_web3_deep_inspect", "input"],
  firmware: ["reaplus_firmware_fs_inspect", "path"],
  js: ["reaplus_js_deobfuscate", "path"],
};
// Motor kuruluysa eklenen derin adım.
const MOTOR_ADIMI: Readonly<Record<string, readonly [string, string]>> = {
  ghidra: ["reaplus_ghidra_analyze", "path"],
  cutter: ["reaplus_cutter_funcs", "path"],
  radare2: ["reaplus_r2_callgraph", "path"],
  jadx: ["reaplus_jadx_manifest", "apk_path"],
  hopper: ["reaplus_hopper_tara", "path"],
  binwalk: ["reaplus_firmware_extract", "path"],
  unblob: ["reaplus_firmware_extract", "path"],
  dotnet: ["reaplus_dotnet_metadata", "path"],
};

// sniff'in tanımadığı hedefler: firmware sihirleri, EVM bytecode metni, JavaScript.
function ekTip(yol: string, bas: Uint8Array): string | null {
  const b = Buffer.from(bas);
  const sihir = b.length >= 4 ? b.readUInt32BE(0) : 0;
  if (sihir === 0x27051956 || b.subarray(0, 4).toString("latin1") === "hsqs" || b.subarray(0, 4).toString("latin1") === "UBI#") return "firmware";
  if (/^(0x)?60[0-9a-f]{2}60[0-9a-f]{2}[0-9a-f]*\s*$/i.test(b.toString("latin1"))) return "evm";
  return [".js", ".mjs", ".cjs"].includes(extname(yol).toLowerCase()) ? "js" : null;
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
  const tip: string = b.tip === "bilinmiyor" ? ekTip(yol, buf) ?? b.tip : b.tip;
  const adaylar = [...(ADAYLAR[tip] ?? [])];
  if (adaylar.length === 0) {
    return { ok: false, code: "capability_unsupported", neden: `tip desteklenmiyor: ${tip}` };
  }
  const kurulular = adaylar.filter((a) => isInstalled(a));
  const motor = bestMotor(tip, kurulular.length > 0 ? kurulular : adaylar);
  const motor_kurulu = kurulular.includes(motor);
  const skor = scoreTarget(tip, motor);
  const yedekler = resolveChain(motor, new Set(adaylar.filter((a) => a !== motor)));
  const plan: SorusturmaPlani["plan"] = [];
  const ekle = (tool: string, neden: string, args?: Record<string, unknown>) => {
    if (!plan.some((x) => x.tool === tool)) plan.push({ adim: plan.length + 1, tool, neden, ...(args ? { args } : {}) });
  };
  const ilk = ILK_ADIM[tip];
  if (ilk) ekle(ilk[0], `${tip} için bağımlılıksız ilk inceleme`, { [ilk[1]]: yol });
  if (soru.trim()) {
    const yonlendirme = reaplus_route_intent(soru, yol, 3);
    if (yonlendirme.ok) {
      for (const r of yonlendirme.details.recommendations) {
        if (r.matched_keywords[0] !== "default_front_door") ekle(r.tool, `soru ile eşleşti: ${r.matched_keywords.join(", ")}`, r.arguments);
      }
    }
  }
  for (const aday of [motor, ...yedekler]) {
    const adim = MOTOR_ADIMI[aday];
    if (adim && kurulular.includes(aday)) {
      ekle(adim[0], `kurulu motor: ${aday} (skor ${scoreTarget(tip, aday)})`, { [adim[1]]: yol });
      break;
    }
  }
  ekle("reaplus_evidence_bundle", "kanıt paketi");
  ekle("reaplus_readiness", "hazırlık skoru");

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
      } else if (tip === "firmware") {
        recommended.push("reaplus_firmware_fs_inspect", "reaplus_firmware_mmio_scan");
      } else if (tip === "evm") {
        recommended.push("reaplus_web3_deep_inspect");
      }
      intel.recommended_tools = [...new Set(recommended)];
      intelligence = intel;
    }
  } catch {
    // Zenginleştirme isteğe bağlıdır; ana plan asla kırılmaz.
  }

  return { ok: true, arac: "reaplus_investigate", tip, motor, skor, motor_kurulu, yedekler, plan, ...(intelligence ? { intelligence } : {}) };
}

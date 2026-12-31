// facade/autopilot.ts:
// Server-side autonomous multi-tool triage & agent-escalation engine (0 LLM tokens during triage).
// Recognizes 25+ file, archive, bytecode, firmware, ML, mobile, game, crash, and directory scenarios,
// executes only safe read-only offline tools automatically, correlates findings into a 0-100 risk score,
// and raises explicit structured escalations (`needs_agent_decision`) whenever human/LLM reasoning,
// decompilation, decryption, or destructive/live permission is genuinely required.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { baslikOku } from "./sniff.js";
import { reaplus_authenticode_verify } from "../rea-domains/static-plus/PeAraclari.js";
import { buildEvidenceBundle } from "./evidenceBundle.js";
import { reaplus_pe_info, reaplus_pe_imports, reaplus_pe_sections, reaplus_pe_overlay } from "../rea-domains/winpe/PeReader.js";
import {
  reaplus_binary_hardening,
  reaplus_byte_entropy,
  reaplus_file_strings,
  reaplus_toolchain_identify,
  reaplus_pe_deep,
  reaplus_elf_deep,
} from "../rea-domains/binary-intel/BinaryIntel.js";
import {
  reaplus_apk_signature,
  reaplus_model_inspect,
  reaplus_wheel_inspect,
  reaplus_evtx_inspect,
} from "../rea-domains/forensics/ForensicsIntel.js";
import {
  reaplus_minidump_inspect,
  reaplus_packer_identify,
  reaplus_legacy_native_inspect,
  reaplus_raw_bytes_inspect,
} from "../rea-domains/nextgen/WindowsNativeNext.js";
import {
  reaplus_android_axml_inspect,
  reaplus_android_forensics_inspect,
  reaplus_evidence_markdown,
} from "../rea-domains/nextgen/AndroidMobileNext.js";
import {
  reaFirmwareFsInspect,
  reaFirmwareMmioScan,
} from "../rea-domains/nextgen/FirmwareHardwareNext.js";
import {
  reaWeb3DeepInspect,
  reaGameArchiveInspect,
} from "../rea-domains/nextgen/Web3GameProvidersNext.js";
import { reaplus_deb_inspect, reaplus_pkg_inspect } from "../rea-domains/artifact/DebPkgTools.js";
import { reaplus_vsix_inspect, reaplus_oci_inspect } from "../rea-domains/artifact/VsixOciTools.js";
import { reaplus_uefi_inspect, reaplus_uefi_nvram_inspect } from "../rea-domains/artifact/UefiTools.js";
import { reaplus_gpu_header_inspect, reaplus_beam_inspect, reaplus_pyc_inspect } from "../rea-domains/artifact/HeaderTools.js";
import {
  reaplus_rom_inspect,
  reaplus_auditlog_inspect,
  reaplus_devicetree_inspect,
  reaplus_fwimage_inspect,
} from "../rea-domains/artifact/FirmwareImageTools.js";
import { reaplus_pwn_elf_layout, reaplus_go_buildinfo } from "../rea-domains/wasm-evm/GoPwnBridge.js";
import { reaplus_wasm_sections, reaplus_wasm_imports } from "../rea-domains/wasm-evm/WasmInfo.js";
import { reaplus_evm_stats, reaplus_evm_selectors } from "../rea-domains/wasm-evm/EvmInfo.js";
import { reaplus_macho_info, reaplus_macho_loads, reaplus_macho_function_starts } from "../rea-domains/apple/MachoBridge.js";
import { reaplus_crypto_constants, reaplus_anti_analysis_scan } from "../rea-domains/re-workbench/CoreReIntel.js";
import { reaplus_capability_matrix } from "../rea-domains/apex-re/CapabilityMatrix.js";
import { computeBinaryFingerprint } from "../rea-domains/apex-re/HookYaraSynth.js";
import { reaplus_android_jni_map, reaplus_pcap_streams_ja3, reaplus_dotnet_cil_inspect, reaplus_js_deobfuscate, isHermesBytecode } from "../rea-domains/re-workbench/DeepDomainUpgrades.js";
import { reaplus_apple_plist, reaplus_apple_bundle } from "../rea-domains/apple/Apple.js";
import { reaplus_flutter_scan } from "../rea-domains/flutter/Flutter.js";
import { reaplus_hap_liste, reaplus_hap_manifest } from "../rea-domains/harmony/Harmony.js";
import { reaplus_sqlite_snapshot } from "../rea-domains/sqlite/SqliteSnapshot.js";
import { reaplus_electron_fuses } from "../rea-domains/electron/ElectronFuses.js";
import { reaplus_release_exposure } from "../rea-domains/application/ReleaseExposure.js";
import { reaplus_scan_repo } from "../rea-domains/reposcan/RepoScan.js";
import { reaplus_dwarf_ozet } from "../rea-domains/typedef/DwarfReader.js";
import { reaplus_pdb_yolu } from "../rea-domains/typedef/PdbReader.js";
import { reaplus_pcap_packets } from "../rea-domains/behavior/PcapBridge.js";
import { reaplus_crash_kayit_parse, reaplus_crash_ozet } from "../rea-domains/crash/RecordedCrash.js";

export const AUTOPILOT_TOOLS = ["reaplus_autopilot"] as const;

export type AutopilotGoal = "triage" | "security" | "malware" | "crash" | "supply_chain" | "release" | "firmware" | "reverse";

export interface AutopilotOptions {
  path: string;
  goal?: string;
  svd_xml?: string;
  max_dir_targets?: number;
  include_evidence?: boolean;
}

export function normalizeAutopilotGoal(raw?: string): AutopilotGoal {
  if (!raw || typeof raw !== "string") return "triage";
  const g = raw.trim().toLowerCase();
  const exact: readonly AutopilotGoal[] = ["triage", "security", "malware", "crash", "supply_chain", "release", "firmware", "reverse"];
  if ((exact as readonly string[]).includes(g)) return g as AutopilotGoal;
  if (/malware|ransom|trojan|pack|zararli|zararlı|virus/.test(g)) return "malware";
  if (/crash|dump|bsod|exception|coku|çök/.test(g)) return "crash";
  if (/supply|wheel|pip|tamper|sbom|tedarik/.test(g)) return "supply_chain";
  if (/release|leak|secret|yayin|yayın|sızıntı|sizinti/.test(g)) return "release";
  if (/firmware|bios|uefi|mmio|svd|fpga|ifd|router|iot/.test(g)) return "firmware";
  if (/security|audit|vuln|hardening|guvenlik|güvenlik|permission|izin/.test(g)) return "security";
  if (/reverse|decompile|disasm|func|logic|kod/.test(g)) return "reverse";
  return "triage";
}

function recommendedExpertsForScenario(scenario: ScenarioId, subtypes: string[]): string[] {
  switch (scenario) {
    case "pe_binary":
      return subtypes.includes("dotnet") ? ["pe-windows", "dotnet-managed", "decompile-native"] : ["pe-windows", "unpack-malware", "decompile-native"];
    case "elf_binary":
      return subtypes.includes("solana-sbpf") ? ["web3-game", "elf-linux"] : ["elf-linux", "decompile-native"];
    case "macho_binary":
    case "directory_macos_app":
      return ["apple-macho", "decompile-native"];
    case "android_apk":
    case "android_axml_arsc":
      return subtypes.includes("native-jni") ? ["android-apk", "elf-linux"] : ["android-apk"];
    case "android_backup_or_bugreport":
      return ["android-apk", "crash-forensics"];
    case "windows_minidump":
    case "windows_evtx":
      return ["crash-forensics", "pe-windows"];
    case "python_wheel":
    case "pyinstaller_bundle":
    case "ml_model":
    case "package_deb_pkg_vsix_hap":
    case "directory_oci":
      return ["ml-supply-chain"];
    case "firmware_container":
    case "uefi_firmware":
    case "devicetree_or_fwimage":
      return ["firmware-hw", "decompile-native"];
    case "evm_hex":
    case "game_archive":
    case "wasm_module":
    case "beam_or_pyc":
    case "gpu_or_rom":
      return ["web3-game"];
    case "sqlite_db":
    case "pcap_capture":
      return ["web-electron-db"];
    case "plist_or_audit_or_crash_text":
      return ["crash-forensics", "apple-macho"];
    case "directory_workspace":
      return subtypes.includes("electron-app") ? ["web-electron-db", "ml-supply-chain"] : ["ml-supply-chain", "pe-windows"];
    default:
      return ["unpack-malware", "firmware-hw"];
  }
}

function extractApkDeepMetadata(apkPath: string, zipEntries: string[]): {
  native_libs: Record<string, string[]>;
  dex_files: string[];
  android_libraries: string[];
  app_metadata: Record<string, string> | null;
  native_elf_audit: Array<Record<string, unknown>>;
} {
  const nativeMap = new Map<string, Set<string>>();
  const dexFiles: string[] = [];
  const versionEntryNames: string[] = [];
  let hasAppMeta = false;

  for (const name of zipEntries) {
    const libM = name.match(/^lib\/([^/]+)\/([^/]+\.so)$/i);
    if (libM) {
      const abi = libM[1]!;
      const soName = libM[2]!;
      let set = nativeMap.get(soName);
      if (!set) { set = new Set<string>(); nativeMap.set(soName, set); }
      set.add(abi);
    } else if (/^classes\d*\.dex$/i.test(name)) {
      dexFiles.push(name);
    } else if (/^META-INF\/[^/]+\.version$/i.test(name)) {
      versionEntryNames.push(name);
    } else if (/^META-INF\/com\/android\/build\/gradle\/app-metadata\.properties$/i.test(name)) {
      hasAppMeta = true;
    }
  }

  const nativeLibsObj: Record<string, string[]> = {};
  for (const [so, abis] of nativeMap.entries()) {
    nativeLibsObj[so] = [...abis].sort();
  }

  // Bounded read of tiny metadata entries + up to 2 uncompressed arm64-v8a .so files for instant ELF hardening
  const androidLibraries: string[] = [];
  let appMetadata: Record<string, string> | null = null;
  const nativeElfAudit: Array<Record<string, unknown>> = [];

  try {
    const st = fs.statSync(apkPath);
    if (st.size <= 32 * 1024 * 1024) {
      const buf = fs.readFileSync(apkPath);
      const minOff = Math.max(0, buf.length - 65557);
      let cdOff = -1, cdSize = 0;
      for (let i = buf.length - 22; i >= minOff; i--) {
        if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
          const cLen = buf.readUInt16LE(i + 20);
          if (i + 22 + cLen <= buf.length) {
            cdSize = buf.readUInt32LE(i + 12);
            cdOff = buf.readUInt32LE(i + 16);
            if (cdOff + cdSize <= i) break;
          }
        }
      }
      if (cdOff >= 0) {
        const readEntry = (localOff: number, method: number, compSize: number, uncompSize: number): Buffer | null => {
          if (uncompSize > 4 * 1024 * 1024 || localOff + 30 > buf.length || buf.readUInt32LE(localOff) !== 0x04034b50) return null;
          const ds = localOff + 30 + buf.readUInt16LE(localOff + 26) + buf.readUInt16LE(localOff + 28);
          if (ds + compSize > buf.length) return null;
          const raw = buf.subarray(ds, ds + compSize);
          if (method === 0) return raw;
          if (method === 8) {
            try { return zlib.inflateRawSync(raw, { maxOutputLength: 4 * 1024 * 1024 }); } catch { return null; }
          }
          return null;
        };

        const wantVersions = new Set(versionEntryNames.slice(0, 20));
        const elfSamples: Array<{ name: string; data: Buffer }> = [];
        let p = cdOff;
        const end = cdOff + cdSize;
        while (p + 46 <= end) {
          if (buf.readUInt32LE(p) !== 0x02014b50) break;
          const method = buf.readUInt16LE(p + 10);
          const compSize = buf.readUInt32LE(p + 20);
          const uncompSize = buf.readUInt32LE(p + 24);
          const nLen = buf.readUInt16LE(p + 28);
          const eLen = buf.readUInt16LE(p + 30);
          const cLen = buf.readUInt16LE(p + 32);
          const localOff = buf.readUInt32LE(p + 42);
          if (p + 46 + nLen + eLen + cLen > end) break;
          const name = buf.subarray(p + 46, p + 46 + nLen).toString("utf8");
          if (wantVersions.has(name) && uncompSize <= 256) {
            const d = readEntry(localOff, method, compSize, uncompSize);
            if (d) androidLibraries.push(`${name.slice(9, -8)}=${d.toString("utf8").trim()}`);
          } else if (hasAppMeta && /app-metadata\.properties$/i.test(name) && uncompSize <= 4096) {
            const d = readEntry(localOff, method, compSize, uncompSize);
            if (d) {
              const kv: Record<string, string> = {};
              for (const line of d.toString("utf8").split(/\r?\n/)) {
                const eq = line.indexOf("=");
                if (eq > 0) kv[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
              }
              if (Object.keys(kv).length > 0) appMetadata = kv;
            }
          } else if (elfSamples.length < 2 && /^lib\/arm64-v8a\/[^/]+\.so$/i.test(name) && uncompSize <= 4 * 1024 * 1024) {
            const d = readEntry(localOff, method, compSize, uncompSize);
            if (d && d.length >= 64 && d[0] === 0x7f && d[1] === 0x45 && d[2] === 0x4c && d[3] === 0x46) {
              elfSamples.push({ name, data: d });
            }
          }
          p += 46 + nLen + eLen + cLen;
        }

        if (elfSamples.length > 0) {
          const tmpSoDir = fs.mkdtempSync(path.join(os.tmpdir(), "rea-apk-so-"));
          try {
            for (const s of elfSamples) {
              const tmpSo = path.join(tmpSoDir, path.basename(s.name));
              fs.writeFileSync(tmpSo, s.data);
              const h = reaplus_binary_hardening(tmpSo);
              const ed = reaplus_elf_deep(tmpSo);
              nativeElfAudit.push({
                entry: s.name,
                size: s.data.length,
                hardening_score: h.ok ? h.details.score : null,
                hardening_grade: h.ok ? h.details.grade : null,
                build_id: ed.ok ? (ed.details.notes as { build_id?: string } | undefined)?.build_id ?? null : null,
                compiler: ed.ok ? (Array.isArray(ed.details.comments) ? ed.details.comments[0] ?? null : null) : null,
              });
            }
          } finally {
            try { fs.rmSync(tmpSoDir, { recursive: true, force: true }); } catch { /* ok */ }
          }
        }
      }
    }
  } catch {
    // non-fatal enrichment
  }

  return { native_libs: nativeLibsObj, dex_files: dexFiles.sort(), android_libraries: androidLibraries.sort(), app_metadata: appMetadata, native_elf_audit: nativeElfAudit };
}

export interface EscalationOption {
  label: string;
  tool: string;
  arguments: Record<string, unknown>;
  safe_offline: boolean;
}

export interface AgentEscalation {
  id: string;
  code:
    | "packed_or_obfuscated"
    | "needs_decompilation"
    | "needs_secret_or_key"
    | "critical_security_finding"
    | "ambiguous_format"
    | "external_tool_or_live_required"
    | "directory_has_more_targets"
    | "supply_chain_tampering"
    | "needs_sql_or_query"
    | "needs_svd_context";
  severity: "info" | "medium" | "high" | "critical";
  why_automation_stopped: string;
  question_for_agent: string;
  options: EscalationOption[];
}

export interface ExecutedToolTrace {
  tool: string;
  ok: boolean;
  ms: number;
  summary: string;
}

type ScenarioId =
  | "evm_hex"
  | "pe_binary"
  | "elf_binary"
  | "macho_binary"
  | "android_apk"
  | "android_axml_arsc"
  | "android_backup_or_bugreport"
  | "windows_minidump"
  | "windows_evtx"
  | "python_wheel"
  | "pyinstaller_bundle"
  | "ml_model"
  | "firmware_container"
  | "uefi_firmware"
  | "devicetree_or_fwimage"
  | "game_archive"
  | "package_deb_pkg_vsix_hap"
  | "wasm_module"
  | "beam_or_pyc"
  | "gpu_or_rom"
  | "sqlite_db"
  | "pcap_capture"
  | "plist_or_audit_or_crash_text"
  | "directory_oci"
  | "directory_macos_app"
  | "directory_workspace"
  | "unknown_blob";

const SUSPICIOUS_WIN_APIS = new Set([
  "VirtualAllocEx",
  "WriteProcessMemory",
  "CreateRemoteThread",
  "NtUnmapViewOfSection",
  "SetWindowsHookExA",
  "SetWindowsHookExW",
  "IsDebuggerPresent",
  "CheckRemoteDebuggerPresent",
  "CryptEncrypt",
  "WinExec",
  "ShellExecuteA",
  "ShellExecuteW",
  "URLDownloadToFileA",
  "URLDownloadToFileW",
  "InternetOpenUrlA",
  "InternetOpenUrlW",
  "OpenProcess",
  "AdjustTokenPrivileges",
]);

function readHeadAndTail(filePath: string, headLen = 65536, tailLen = 4096): { head: Buffer; tail: Buffer; size: number } {
  const st = fs.statSync(filePath);
  const size = st.size;
  const fd = fs.openSync(filePath, "r");
  try {
    const hLen = Math.min(size, headLen);
    const head = Buffer.alloc(hLen);
    let r = 0;
    while (r < hLen) {
      const k = fs.readSync(fd, head, r, hLen - r, r);
      if (k <= 0) break;
      r += k;
    }
    const tLen = Math.min(size, tailLen);
    const tail = Buffer.alloc(tLen);
    const tOff = Math.max(0, size - tLen);
    let tr = 0;
    while (tr < tLen) {
      const k = fs.readSync(fd, tail, tr, tLen - tr, tOff + tr);
      if (k <= 0) break;
      tr += k;
    }
    return { head: head.subarray(0, r), tail: tail.subarray(0, tr), size };
  } finally {
    fs.closeSync(fd);
  }
}

function listZipEntryNamesBounded(filePath: string): string[] {
  try {
    const st = fs.statSync(filePath);
    if (st.size < 22 || st.size > 64 * 1024 * 1024) return [];
    const buf = fs.readFileSync(filePath);
    const minOff = Math.max(0, buf.length - 65557);
    let cdOff = -1;
    let cdSize = 0;
    for (let i = buf.length - 22; i >= minOff; i--) {
      if (buf[i] === 0x50 && buf[i + 1] === 0x4b && buf[i + 2] === 0x05 && buf[i + 3] === 0x06) {
        const cLen = buf.readUInt16LE(i + 20);
        if (i + 22 + cLen <= buf.length) {
          cdSize = buf.readUInt32LE(i + 12);
          cdOff = buf.readUInt32LE(i + 16);
          if (cdOff + cdSize <= i) break;
        }
      }
    }
    if (cdOff < 0) return [];
    const names: string[] = [];
    let p = cdOff;
    const end = cdOff + cdSize;
    while (p + 46 <= end && names.length < 512) {
      if (buf.readUInt32LE(p) !== 0x02014b50) break;
      const nLen = buf.readUInt16LE(p + 28);
      const eLen = buf.readUInt16LE(p + 30);
      const cLen = buf.readUInt16LE(p + 32);
      if (p + 46 + nLen + eLen + cLen > end) break;
      names.push(buf.subarray(p + 46, p + 46 + nLen).toString("utf8"));
      p += 46 + nLen + eLen + cLen;
    }
    return names;
  } catch {
    return [];
  }
}

function classifyScenario(target: string): {
  scenario: ScenarioId;
  subtypes: string[];
  size: number;
  isDirectory: boolean;
  zipEntries?: string[];
} {
  const trimmed = target.trim();
  if (/^0x[0-9a-fA-F]{6,}$/.test(trimmed) && trimmed.length % 2 === 0) {
    return { scenario: "evm_hex", subtypes: ["evm-bytecode"], size: (trimmed.length - 2) / 2, isDirectory: false };
  }

  const st = fs.statSync(trimmed);
  if (st.isDirectory()) {
    if (fs.existsSync(path.join(trimmed, "oci-layout")) && fs.existsSync(path.join(trimmed, "index.json"))) {
      return { scenario: "directory_oci", subtypes: ["oci-layout"], size: 0, isDirectory: true };
    }
    if (fs.existsSync(path.join(trimmed, "Contents", "Info.plist")) || trimmed.toLowerCase().endsWith(".app")) {
      return { scenario: "directory_macos_app", subtypes: ["macos-app-bundle"], size: 0, isDirectory: true };
    }
    const subtypes: string[] = ["directory"];
    if (fs.existsSync(path.join(trimmed, "resources", "app.asar"))) subtypes.push("electron-app");
    if (fs.existsSync(path.join(trimmed, "AndroidManifest.xml"))) subtypes.push("android-project");
    return { scenario: "directory_workspace", subtypes, size: 0, isDirectory: true };
  }

  const ext = path.extname(trimmed).toLowerCase();
  const baseName = path.basename(trimmed);
  const { head, tail, size } = readHeadAndTail(trimmed);
  const headAscii = head.subarray(0, Math.min(head.length, 4096)).toString("latin1");

  // 1) PE (MZ) + PyInstaller check
  if (head.length >= 64 && head[0] === 0x4d && head[1] === 0x5a) {
    const subtypes: string[] = ["pe"];
    if (tail.includes(Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]))) subtypes.push("pyinstaller");
    if (headAscii.includes("mscoree.dll") || headAscii.includes("BSJB")) subtypes.push("dotnet");
    return { scenario: "pe_binary", subtypes, size, isDirectory: false };
  }

  // 2) ELF
  if (head.length >= 20 && head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
    const isLe = head[5] === 1;
    const eMachine = isLe ? head.readUInt16LE(18) : head.readUInt16BE(18);
    const subtypes: string[] = ["elf"];
    if (eMachine === 247 || eMachine === 263) subtypes.push("solana-sbpf");
    return { scenario: "elf_binary", subtypes, size, isDirectory: false };
  }

  // 3) Mach-O / Fat Mach-O
  if (head.length >= 28) {
    const m = head.readUInt32BE(0);
    const isMacho =
      m === 0xcffaedfe || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xfeedface ||
      m === 0xbebafeca || m === 0xcafebabf || m === 0xbfbafeca ||
      (m === 0xcafebabe && head.readUInt32BE(4) <= 32);
    if (isMacho) return { scenario: "macho_binary", subtypes: ["macho"], size, isDirectory: false };
  }

  // 4) Windows Minidump (MDMP) & EVTX
  if (head.length >= 32 && head.subarray(0, 4).toString("ascii") === "MDMP") {
    return { scenario: "windows_minidump", subtypes: ["mdmp"], size, isDirectory: false };
  }
  if (head.length >= 64 && head.subarray(0, 8).toString("ascii") === "ElfFile\0") {
    return { scenario: "windows_evtx", subtypes: ["evtx"], size, isDirectory: false };
  }
  if (headAscii.includes('"audit.k8s.io/')) {
    return { scenario: "windows_evtx", subtypes: ["k8s-audit"], size, isDirectory: false };
  }

  // 5) ZIP-based containers (disambiguate APK / Wheel / PyTorch / VSIX / HAP / Generic ZIP)
  if (head.length >= 4 && head[0] === 0x50 && head[1] === 0x4b && (head[2] === 0x03 || head[2] === 0x05)) {
    const entries = listZipEntryNamesBounded(trimmed);
    const has = (re: RegExp) => entries.some((n) => re.test(n));
    if (has(/^AndroidManifest\.xml$/i) || has(/^classes\d*\.dex$/i) || has(/^resources\.arsc$/i) || ext === ".apk") {
      const sub: string[] = ["apk"];
      if (has(/libflutter\.so|libapp\.so/i)) sub.push("flutter");
      if (has(/global-metadata\.dat|libil2cpp\.so/i)) sub.push("unity-il2cpp");
      if (has(/index\.android\.bundle|libhermes\.so/i)) sub.push("react-native");
      if (has(/^lib\/[^/]+\/.+\.so$/i)) sub.push("native-jni");
      return { scenario: "android_apk", subtypes: sub, size, isDirectory: false, zipEntries: entries };
    }
    if (has(/\.dist-info\/(METADATA|WHEEL|RECORD)$/i) || ext === ".whl") {
      return { scenario: "python_wheel", subtypes: ["python-wheel"], size, isDirectory: false, zipEntries: entries };
    }
    if (has(/\.pkl$/i) || has(/(^|\/)data\.pkl$/i) || ext === ".pt" || ext === ".pth") {
      return { scenario: "ml_model", subtypes: ["pytorch-zip"], size, isDirectory: false, zipEntries: entries };
    }
    if (has(/^extension\.vsixmanifest$/i) || ext === ".vsix") {
      return { scenario: "package_deb_pkg_vsix_hap", subtypes: ["vsix"], size, isDirectory: false, zipEntries: entries };
    }
    if (has(/^(module\.json|config\.json|pack\.info)$/i) || ext === ".hap") {
      return { scenario: "package_deb_pkg_vsix_hap", subtypes: ["harmony-hap"], size, isDirectory: false, zipEntries: entries };
    }
  }

  // 6) Standalone Android AXML / resources.arsc / .ab / Bugreport
  if (head.length >= 12 && (head.readUInt16LE(0) === 0x0003 || head.readUInt16LE(0) === 0x0002)) {
    return {
      scenario: "android_axml_arsc",
      subtypes: [head.readUInt16LE(0) === 0x0003 ? "axml" : "resources-arsc"],
      size,
      isDirectory: false,
    };
  }
  if (headAscii.startsWith("ANDROID BACKUP\n") || headAscii.includes("== dumpstate:") || headAscii.includes("DUMP OF SERVICE")) {
    return {
      scenario: "android_backup_or_bugreport",
      subtypes: [headAscii.startsWith("ANDROID BACKUP\n") ? "android-backup" : "android-bugreport"],
      size,
      isDirectory: false,
    };
  }

  // 7) ML Models (GGUF, Safetensors, Raw Pickle, ORT, ONNX)
  if (
    (head.length >= 4 && head.subarray(0, 4).toString("ascii") === "GGUF") ||
    (head.length >= 16 && head.subarray(4, 8).toString("ascii") === "ORTM") ||
    (head.length >= 2 && head[0] === 0x80 && head[1]! >= 2 && head[1]! <= 5) ||
    ext === ".safetensors" ||
    ext === ".onnx" ||
    ext === ".ort" ||
    ext === ".pkl" ||
    ext === ".gguf"
  ) {
    return { scenario: "ml_model", subtypes: [ext.replace(/^\./, "") || "ml-artifact"], size, isDirectory: false };
  }

  // 8) PyInstaller standalone cookie
  if (tail.includes(Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]))) {
    return { scenario: "pyinstaller_bundle", subtypes: ["pyinstaller"], size, isDirectory: false };
  }

  // 9) Packages: .deb (ar), .pkg (xar)
  if (headAscii.startsWith("!<arch>\n") || ext === ".deb") {
    return { scenario: "package_deb_pkg_vsix_hap", subtypes: ["deb"], size, isDirectory: false };
  }
  if (head.length >= 4 && head.subarray(0, 4).toString("ascii") === "xar!") {
    return { scenario: "package_deb_pkg_vsix_hap", subtypes: ["macos-pkg"], size, isDirectory: false };
  }

  // 10) Firmware & Hardware containers (incl. Linux romfs & ISO 9660)
  const hasRomfs = headAscii.startsWith("-rom1fs-");
  const hasIso = ext === ".iso" || (head.length >= 32774 && head.subarray(32769, 32774).toString("ascii") === "CD001");
  const hasSquash = headAscii.startsWith("hsqs") || headAscii.startsWith("sqsh");
  const hasCpio = headAscii.startsWith("070701") || headAscii.startsWith("070702") || (head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b && (ext === ".cpio" || baseName.includes("initramfs") || baseName.includes("initrd")));
  const hasIfd = (head.length >= 0x40 && head.readUInt32LE(0x10) === 0x0ff0a55a) || (head.length >= 0x30 && head.readUInt32LE(0x00) === 0x0ff0a55a);
  const hasCoreboot = head.includes(Buffer.from("__FMAP__", "latin1")) || head.includes(Buffer.from("LARCHIVE", "latin1"));
  const hasTrx = headAscii.startsWith("HDR0");
  const hasOta = head.length >= 4 && (head.readUInt32LE(0) === 0x0beef11e || head.readUInt32LE(0) === 0x1beef11e);
  const hasFpga = head.includes(Buffer.from([0xaa, 0x99, 0x55, 0x66])) || head.includes(Buffer.from([0x7e, 0xaa, 0x99, 0x7e]));
  const hasChromiumPak = ext === ".pak" && head.length >= 16 && (head.readUInt32LE(0) === 4 || head.readUInt32LE(0) === 5);

  if (hasRomfs || hasIso || hasSquash || hasCpio || hasIfd || hasCoreboot || hasTrx || hasOta || hasFpga || hasChromiumPak) {
    return { scenario: "firmware_container", subtypes: [hasRomfs ? "linux-romfs" : hasIso ? "iso9660" : "firmware-container"], size, isDirectory: false };
  }
  if (head.includes(Buffer.from("_FVH", "ascii")) || ext === ".fd" || ext === ".fv" || ext === ".vars") {
    return { scenario: "uefi_firmware", subtypes: ["uefi"], size, isDirectory: false };
  }
  if (
    (head.length >= 4 && head.readUInt32BE(0) === 0xd00dfeed) ||
    headAscii.startsWith("UBI#") ||
    headAscii.startsWith("UBI!") ||
    ext === ".dtb" ||
    ext === ".dtbo"
  ) {
    return { scenario: "devicetree_or_fwimage", subtypes: ["dtb-or-fwimage"], size, isDirectory: false };
  }

  // 11) Game Archives (Unreal .pak footer, UnityFS, Addressables JSON, PSP PBP/SFO)
  const hasUnrealTail = tail.includes(Buffer.from([0xe1, 0x12, 0x6f, 0x5a]));
  const hasUnity = headAscii.startsWith("UnityFS\0") || headAscii.startsWith("UnityWeb") || headAscii.startsWith("UnityRaw") || (ext === ".json" && headAscii.includes("m_LocatorId"));
  const hasPsp = head.length >= 4 && head[0] === 0x00 && (head.subarray(1, 4).toString("ascii") === "PBP" || head.subarray(1, 4).toString("ascii") === "PSF");
  if (hasUnrealTail || hasUnity || hasPsp) {
    return { scenario: "game_archive", subtypes: ["game-archive"], size, isDirectory: false };
  }

  // 12) WASM / BEAM / .pyc / GPU / Console ROM
  if (head.length >= 8 && head[0] === 0x00 && head[1] === 0x61 && head[2] === 0x73 && head[3] === 0x6d) {
    return { scenario: "wasm_module", subtypes: ["wasm"], size, isDirectory: false };
  }
  if ((head.length >= 12 && headAscii.startsWith("FOR1") && head.subarray(8, 12).toString("ascii") === "BEAM") || (ext === ".pyc" && head.length >= 16 && head[2] === 0x0d && head[3] === 0x0a)) {
    return { scenario: "beam_or_pyc", subtypes: [headAscii.startsWith("FOR1") ? "beam" : "pyc"], size, isDirectory: false };
  }
  if (headAscii.startsWith("DDS ") || headAscii.startsWith("glTF") || headAscii.startsWith("NES\x1a") || ext === ".gba" || ext === ".ktx2") {
    return { scenario: "gpu_or_rom", subtypes: ["gpu-or-rom"], size, isDirectory: false };
  }

  // 13) SQLite & PCAP
  if (headAscii.startsWith("SQLite format 3\0") || ext === ".sqlite" || ext === ".db") {
    if (headAscii.startsWith("SQLite format 3\0")) {
      return { scenario: "sqlite_db", subtypes: ["sqlite"], size, isDirectory: false };
    }
  }
  if (head.length >= 4) {
    const m = head.readUInt32BE(0);
    if (m === 0xa1b2c3d4 || m === 0xd4c3b2a1 || m === 0xa1b23c4d || m === 0x4d3cb2a1 || m === 0x0a0d0d0a) {
      return { scenario: "pcap_capture", subtypes: ["pcap"], size, isDirectory: false };
    }
  }

  // 14) Hermes HBC / React Native .jsbundle / Amiga Hunk / Plist / Auditd / Crash text / Squirrel RELEASES
  if (isHermesBytecode(head) || ext === ".jsbundle" || ext === ".hbc" || (head.length >= 24 && head.readUInt32BE(0) === 0x000003f3)) {
    const sub = isHermesBytecode(head) || ext === ".hbc" ? "hermes-bytecode" : ext === ".jsbundle" ? "react-native-jsbundle" : "amiga-hunk";
    return { scenario: "plist_or_audit_or_crash_text", subtypes: [sub], size, isDirectory: false };
  }
  if (
    headAscii.startsWith("bplist00") ||
    headAscii.includes("<plist") ||
    headAscii.includes("type=SYSCALL") ||
    headAscii.includes("type=EXECVE") ||
    /ExceptionCode|SIGSEGV|Access violation|Faulting application/i.test(headAscii) ||
    baseName === "RELEASES" ||
    baseName.endsWith(".deps.json")
  ) {
    return { scenario: "plist_or_audit_or_crash_text", subtypes: [baseName.endsWith(".deps.json") ? "dotnet-deps-json" : "structured-text-or-plist"], size, isDirectory: false };
  }

  // 15) Raw firmware extension fallback (.bin/.fw/.rom)
  if (ext === ".fw" || ext === ".rom" || (ext === ".bin" && size >= 64 && size <= 16 * 1024 * 1024)) {
    return { scenario: "firmware_container", subtypes: ["raw-firmware-candidate"], size, isDirectory: false };
  }

  return { scenario: "unknown_blob", subtypes: ["unknown"], size, isDirectory: false };
}

function clampRisk(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

function riskLevel(score: number): "clean" | "low" | "medium" | "high" | "critical" {
  if (score >= 80) return "critical";
  if (score >= 55) return "high";
  if (score >= 30) return "medium";
  if (score >= 10) return "low";
  return "clean";
}

function redactUserPath(s: string): string {
  return s.replace(/([\\/]Users[\\/]|\/home\/)[^\\/\s"']+/gi, "$1<redacted>");
}

export async function reaplus_autopilot(opts: AutopilotOptions) {
  const target = opts.path?.trim();
  if (!target) {
    return { ok: false as const, code: "invalid_argument" as const, reason: "path is required" };
  }

  const goal: AutopilotGoal = normalizeAutopilotGoal(opts.goal);
  const isHex = /^0x[0-9a-fA-F]{6,}$/.test(target) && target.length % 2 === 0;
  if (!isHex && !fs.existsSync(target)) {
    return {
      ok: false as const,
      code: "capability_unsupported" as const,
      reason: `target not found: ${target}`,
    };
  }

  const startedAt = Date.now();
  const classification = classifyScenario(target);
  const executed: ExecutedToolTrace[] = [];
  const digest: Record<string, unknown> = {};
  const highlights: string[] = [];
  const escalations: AgentEscalation[] = [];
  let riskScore = 0;

  const addRisk = (delta: number, highlight?: string) => {
    riskScore = clampRisk(riskScore + delta);
    if (highlight && !highlights.includes(highlight)) highlights.push(highlight);
  };

  const runTool = <T extends Record<string, unknown>>(name: string, fn: () => T): T | null => {
    const t0 = Date.now();
    try {
      const res = fn();
      const ok = (res as { ok?: boolean }).ok !== false;
      const summary =
        typeof (res as { summary?: unknown }).summary === "string"
          ? String((res as { summary?: unknown }).summary)
          : ok
            ? "ok"
            : String((res as { reason?: unknown; neden?: unknown }).reason ?? (res as { neden?: unknown }).neden ?? "unsupported");
      executed.push({ tool: name, ok, ms: Date.now() - t0, summary: summary.slice(0, 180) });
      return ok ? res : null;
    } catch (e) {
      executed.push({ tool: name, ok: false, ms: Date.now() - t0, summary: (e as Error).message.slice(0, 140) });
      return null;
    }
  };

  const addEsc = (esc: Omit<AgentEscalation, "id">) => {
    escalations.push({ id: `esc_${escalations.length + 1}`, ...esc });
  };

  // =========================================================================
  // SCENARIO EXECUTION PIPELINES (ALL 100% SAFE READ-ONLY OFFLINE)
  // =========================================================================

  switch (classification.scenario) {
    case "pe_binary": {
      const info = runTool("reaplus_pe_info", () => reaplus_pe_info(target) as Record<string, unknown>);
      const imports = runTool("reaplus_pe_imports", () => reaplus_pe_imports(target) as Record<string, unknown>);
      const sections = runTool("reaplus_pe_sections", () => reaplus_pe_sections(target) as Record<string, unknown>);
      const deep = runTool("reaplus_pe_deep", () => reaplus_pe_deep(target) as Record<string, unknown>);
      const hard = runTool("reaplus_binary_hardening", () => reaplus_binary_hardening(target) as Record<string, unknown>);
      const pack = runTool("reaplus_packer_identify", () => reaplus_packer_identify(target) as Record<string, unknown>);
      const tc = runTool("reaplus_toolchain_identify", () => reaplus_toolchain_identify(target) as Record<string, unknown>);
      const legacy = runTool("reaplus_legacy_native_inspect", () => reaplus_legacy_native_inspect(target) as Record<string, unknown>);
      const strs = runTool("reaplus_file_strings", () => reaplus_file_strings(target, { limit: 40 }) as Record<string, unknown>);
      const pdb = runTool("reaplus_pdb_yolu", () => reaplus_pdb_yolu(target) as Record<string, unknown>);
      const overlay = runTool("reaplus_pe_overlay", () => reaplus_pe_overlay(target) as Record<string, unknown>);

      // Check Electron fuses or PyInstaller if markers present
      const fuses = classification.size <= 32 * 1024 * 1024 ? runTool("reaplus_electron_fuses", () => reaplus_electron_fuses(target) as Record<string, unknown>) : null;
      const pyi = classification.subtypes.includes("pyinstaller")
        ? runTool("reaplus_wheel_inspect", () => reaplus_wheel_inspect(target) as Record<string, unknown>)
        : null;

      // Build compact digest
      const deepD = (deep?.details ?? {}) as Record<string, unknown>;
      // Windows dosyalarinin cogu gomulu degil katalog imzalidir; "imzasiz" demeden once Windows'a sorulur.
      const imza = deepD.cert_status === "unsigned" && process.platform === "win32"
        ? runTool("reaplus_authenticode_verify", () => reaplus_authenticode_verify(target) as Record<string, unknown>) as { gecerli?: boolean; status?: string; signature_type?: string; signer?: { subject?: string } | null } | null
        : null;
      const katalogImzali = imza?.gecerli === true && imza.signature_type === "Catalog";
      const hardD = (hard?.details ?? {}) as Record<string, unknown>;
      const packD = (pack?.details ?? {}) as Record<string, unknown>;
      const tcD = (tc?.details ?? {}) as Record<string, unknown>;
      const strD = (strs?.details ?? {}) as Record<string, unknown>;

      const importList: string[] = [];
      const impArr = (imports as { fonksiyonlar?: string[]; imports?: Array<{ name?: string }> } | null);
      if (Array.isArray(impArr?.fonksiyonlar)) importList.push(...impArr.fonksiyonlar);
      const suspiciousApis = importList.filter((fn) => {
        const bare = fn.includes("!") ? fn.split("!").pop()! : fn;
        return SUSPICIOUS_WIN_APIS.has(bare);
      });

      const packerNames = Array.isArray(packD.detections)
        ? (packD.detections as Array<{ name: string }>).map((d) => d.name)
        : [];
      const likelyPacked = Boolean(packD.likely_packed);

      const cryptoScan = runTool("reaplus_crypto_constants", () => reaplus_crypto_constants(target, { max_hits: 30 }) as Record<string, unknown>);
      const antiScan = runTool("reaplus_anti_analysis_scan", () => reaplus_anti_analysis_scan(target) as Record<string, unknown>);
      const capScan = runTool("reaplus_capability_matrix", () => reaplus_capability_matrix(target) as Record<string, unknown>);
      const fpPe = computeBinaryFingerprint(target);
      const cryptoAlgos = ((cryptoScan?.details as { algorithms?: string[] } | undefined)?.algorithms) ?? [];
      const antiScore = Number((antiScan?.details as { anti_analysis_score?: number } | undefined)?.anti_analysis_score ?? 0);
      const attackTechniques = ((capScan?.details as { attack_techniques?: string[] } | undefined)?.attack_techniques) ?? [];
      const behaviorScore = Number((capScan?.details as { behavior_score?: number } | undefined)?.behavior_score ?? 0);
      const dotnetCil = (tcD.primary_toolchain === "dotnet-clr" || classification.subtypes.includes("dotnet"))
        ? runTool("reaplus_dotnet_cil_inspect", () => reaplus_dotnet_cil_inspect(target, { max_methods: 15, max_us_strings: 25 }) as Record<string, unknown>)
        : null;

      digest.pe = {
        format: deepD.format ?? (info as { bit?: number } | null)?.bit ?? "PE",
        imphash: fpPe.imphash,
        fuzzy_hash: fpPe.fuzzy_hash,
        cert_status: katalogImzali ? "catalog-signed" : deepD.cert_status ?? "unknown",
        ...(katalogImzali ? { catalog_signer: imza.signer?.subject ?? null } : {}),
        rich_header: deepD.rich_header
          ? {
              entry_count: (deepD.rich_header as Record<string, unknown>).entry_count,
              rich_hash_md5: (deepD.rich_header as Record<string, unknown>).rich_hash_md5,
            }
          : null,
        hardening: hardD.score !== undefined ? { score: hardD.score, grade: hardD.grade } : null,
        primary_toolchain: tcD.primary_toolchain ?? "unknown",
        packers: packerNames,
        likely_packed: likelyPacked,
        overall_entropy: packD.overall_entropy ?? null,
        crypto_algorithms: cryptoAlgos,
        anti_analysis_score: antiScore,
        attack_techniques: attackTechniques,
        behavior_score: behaviorScore,
        legacy_families: (legacy?.details as { families?: string[] } | undefined)?.families ?? [],
        section_count: Array.isArray((sections as { bolumler?: unknown[] } | null)?.bolumler)
          ? (sections as { bolumler: unknown[] }).bolumler.length
          : null,
        import_count: importList.length,
        suspicious_apis: suspiciousApis.slice(0, 20),
        pdb_path: (pdb as { pdb?: string } | null)?.pdb ?? null,
        has_overlay: Boolean((overlay as { overlayVar?: boolean; details?: { overlay_bytes?: number } } | null)?.overlayVar || ((overlay as { details?: { overlay_bytes?: number } } | null)?.details?.overlay_bytes ?? 0) > 0),
        iocs: strD.iocs ?? null,
        ...(fuses ? { electron_fuses: fuses.details ?? fuses } : {}),
        ...(pyi ? { pyinstaller: pyi.details } : {}),
        ...(dotnetCil ? { dotnet_cil: dotnetCil.details } : {}),
      };
      if (antiScore >= 20) addRisk(Math.min(20, Math.round(antiScore / 2)), `Static anti-analysis indicators detected (score=${antiScore}/100)`);

      // Correlated risk scoring & smart escalations
      if (deepD.cert_status === "unsigned" && !katalogImzali) {
        addRisk(12, imza?.status === "NotSigned" ? "PE binary is unsigned" : "PE binary has no embedded signature (catalog signature not confirmed)");
      }
      if (typeof hardD.score === "number" && hardD.score < 50) {
        addRisk(18, `Weak binary hardening (score ${hardD.score}/100, grade ${String(hardD.grade)})`);
      }
      if (likelyPacked || packerNames.length > 0) {
        addRisk(28, `Packed/protected binary detected (${packerNames.join(", ") || "high entropy"})`);
        const isUpx = packerNames.some((n) => /upx/i.test(n));
        addEsc({
          code: "packed_or_obfuscated",
          severity: "high",
          why_automation_stopped: `Binary appears packed/protected (${packerNames.join(", ") || `entropy=${String(packD.overall_entropy)}`}); static strings and code are likely obfuscated.`,
          question_for_agent: isUpx
            ? "Unpack a working copy with UPX before deep static analysis?"
            : "This packer cannot be auto-unpacked safely offline. Proceed with OEP/unpack guidance or YARA scanning?",
          options: isUpx
            ? [
                { label: "Inspect UPX metadata", tool: "reaplus_upx_info", arguments: { path: target }, safe_offline: true },
                { label: "Unpack UPX (work on copy first!)", tool: "reaplus_upx_unpack", arguments: { path: target }, safe_offline: false },
              ]
            : [
                { label: "Get guided OEP unpack recipe", tool: "reaplus_unpack_hunt", arguments: { path: target }, safe_offline: true },
                { label: "Inspect raw bytes at entry/overlay", tool: "reaplus_raw_bytes_inspect", arguments: { path: target, offset: 0, length: 256 }, safe_offline: true },
              ],
        });
      }
      if (suspiciousApis.length > 0) {
        addRisk(Math.min(35, suspiciousApis.length * 10), `Suspicious Windows APIs imported: ${suspiciousApis.slice(0, 6).join(", ")}`);
        addEsc({
          code: "needs_decompilation",
          severity: suspiciousApis.length >= 3 ? "high" : "medium",
          why_automation_stopped: `Found ${suspiciousApis.length} high-interest API import(s) (${suspiciousApis.slice(0, 5).join(", ")}); understanding intent requires code/xref inspection.`,
          question_for_agent: "Decompile or list functions referencing these APIs?",
          options: [
            { label: "List functions via Cutter/Rizin", tool: "reaplus_cutter_funcs", arguments: { path: target }, safe_offline: true },
            { label: "List functions via Ghidra headless", tool: "reaplus_ghidra_funcs", arguments: { path: target }, safe_offline: true },
            { label: "Extract full IOC strings", tool: "reaplus_file_strings", arguments: { path: target, limit: 200 }, safe_offline: true },
          ],
        });
      }
      if (tcD.primary_toolchain === "dotnet-clr" || classification.subtypes.includes("dotnet")) {
        addEsc({
          code: "needs_decompilation",
          severity: "info",
          why_automation_stopped: ".NET managed assembly detected; IL metadata & C# decompilation require managed tools.",
          question_for_agent: "Inspect .NET types/methods or decompile C# sources?",
          options: [
            { label: "Inspect .NET assembly metadata", tool: "reaplus_dotnet_metadata", arguments: { path: target }, safe_offline: true },
            { label: "Dump CIL methods", tool: "reaplus_dotnet_cil", arguments: { path: target }, safe_offline: true },
          ],
        });
      }
      break;
    }

    case "elf_binary": {
      const elfDeep = runTool("reaplus_elf_deep", () => reaplus_elf_deep(target) as Record<string, unknown>);
      const layout = runTool("reaplus_pwn_elf_layout", () => reaplus_pwn_elf_layout(target) as Record<string, unknown>);
      const hard = runTool("reaplus_binary_hardening", () => reaplus_binary_hardening(target) as Record<string, unknown>);
      const tc = runTool("reaplus_toolchain_identify", () => reaplus_toolchain_identify(target) as Record<string, unknown>);
      const pack = runTool("reaplus_packer_identify", () => reaplus_packer_identify(target) as Record<string, unknown>);
      const dwarf = runTool("reaplus_dwarf_ozet", () => reaplus_dwarf_ozet(target) as Record<string, unknown>);
      const strs = runTool("reaplus_file_strings", () => reaplus_file_strings(target, { limit: 40 }) as Record<string, unknown>);

      const solana = classification.subtypes.includes("solana-sbpf")
        ? runTool("reaplus_web3_deep_inspect", () => reaWeb3DeepInspect(target) as Record<string, unknown>)
        : null;
      const tcPrimary = String((tc?.details as { primary_toolchain?: string } | undefined)?.primary_toolchain ?? "unknown");
      const goInfo = tcPrimary === "go"
        ? runTool("reaplus_go_buildinfo", () => reaplus_go_buildinfo(target) as Record<string, unknown>)
        : null;

      const hardD = (hard?.details ?? {}) as Record<string, unknown>;
      const packD = (pack?.details ?? {}) as Record<string, unknown>;
      const elfD = (elfDeep?.details ?? {}) as Record<string, unknown>;

      digest.elf = {
        hardening: hardD.score !== undefined ? { score: hardD.score, grade: hardD.grade } : null,
        layout: (layout as { details?: unknown } | null)?.details ?? layout,
        build_id: (elfD.notes as { build_id?: string } | undefined)?.build_id ?? null,
        rpath: elfD.rpath ?? null,
        runpath: elfD.runpath ?? null,
        primary_toolchain: tcPrimary,
        cargo_crates: Array.isArray((tc?.details as { cargo_auditable_deps?: unknown[] } | undefined)?.cargo_auditable_deps)
          ? ((tc?.details as { cargo_auditable_deps: unknown[] }).cargo_auditable_deps).length
          : 0,
        packers: Array.isArray(packD.detections) ? (packD.detections as Array<{ name: string }>).map((d) => d.name) : [],
        has_dwarf: Boolean(dwarf),
        iocs: (strs?.details as { iocs?: unknown } | undefined)?.iocs ?? null,
        ...(solana ? { solana_sbpf: solana.details } : {}),
        ...(goInfo ? { go_buildinfo: goInfo } : {}),
      };

      if (typeof hardD.score === "number" && hardD.score < 50) {
        addRisk(22, `Weak ELF mitigations (score ${hardD.score}/100, grade ${String(hardD.grade)})`);
      }
      if (elfD.rpath) addRisk(15, `ELF sets legacy DT_RPATH (${String(elfD.rpath)})`);
      if (packD.likely_packed) {
        addRisk(28, "Packed or high-entropy ELF binary");
      }
      if (!dwarf && goal === "reverse") {
        addEsc({
          code: "needs_decompilation",
          severity: "medium",
          why_automation_stopped: "ELF has no DWARF debug info; recovering function logic requires disassembly/decompilation.",
          question_for_agent: "List/decompile functions with Cutter or Ghidra?",
          options: [
            { label: "List ELF functions (Cutter/Rizin)", tool: "reaplus_cutter_funcs", arguments: { path: target }, safe_offline: true },
            { label: "Analyze with Ghidra headless", tool: "reaplus_ghidra_funcs", arguments: { path: target }, safe_offline: true },
          ],
        });
      }
      break;
    }

    case "macho_binary": {
      const mInfo = runTool("reaplus_macho_info", () => reaplus_macho_info(target) as Record<string, unknown>);
      const mLoads = runTool("reaplus_macho_loads", () => reaplus_macho_loads(target) as Record<string, unknown>);
      const mFuncs = runTool("reaplus_macho_function_starts", () => reaplus_macho_function_starts(target) as Record<string, unknown>);
      const hard = runTool("reaplus_binary_hardening", () => reaplus_binary_hardening(target) as Record<string, unknown>);
      const tc = runTool("reaplus_toolchain_identify", () => reaplus_toolchain_identify(target) as Record<string, unknown>);
      const strs = runTool("reaplus_file_strings", () => reaplus_file_strings(target, { limit: 40 }) as Record<string, unknown>);

      const hardD = (hard?.details ?? {}) as Record<string, unknown>;
      digest.macho = {
        info: mInfo?.details ?? mInfo,
        load_commands_summary: mLoads?.summary ?? null,
        function_starts_summary: mFuncs?.summary ?? null,
        hardening: hardD.score !== undefined ? { score: hardD.score, grade: hardD.grade } : null,
        primary_toolchain: (tc?.details as { primary_toolchain?: string } | undefined)?.primary_toolchain ?? "unknown",
        iocs: (strs?.details as { iocs?: unknown } | undefined)?.iocs ?? null,
      };
      if (typeof hardD.score === "number" && hardD.score < 50) {
        addRisk(20, `Weak Mach-O hardening (score ${hardD.score}/100)`);
      }
      break;
    }

    case "android_apk": {
      const axml = runTool("reaplus_android_axml_inspect", () => reaplus_android_axml_inspect(target) as Record<string, unknown>);
      const sig = runTool("reaplus_apk_signature", () => reaplus_apk_signature(target) as Record<string, unknown>);
      const jniMap = runTool("reaplus_android_jni_map", () => reaplus_android_jni_map(target) as Record<string, unknown>);
      const flt = classification.subtypes.includes("flutter")
        ? runTool("reaplus_flutter_scan", () => reaplus_flutter_scan(target) as Record<string, unknown>)
        : null;

      const axmlD = (axml?.details ?? {}) as Record<string, unknown>;
      const manifest = (axmlD.manifest ?? {}) as Record<string, unknown>;
      const secFlags = (manifest.security_flags ?? {}) as Record<string, unknown>;
      const perms = Array.isArray(manifest.permissions) ? (manifest.permissions as string[]) : [];
      const exported = Array.isArray(manifest.exported_components) ? (manifest.exported_components as unknown[]) : [];
      const sigD = (sig?.details ?? {}) as Record<string, unknown>;
      const anomalies = Array.isArray(sigD.anomalies) ? (sigD.anomalies as string[]) : [];
      const deepMeta = extractApkDeepMetadata(target, classification.zipEntries ?? []);

      digest.android_apk = {
        package: manifest.package ?? null,
        version_name: manifest.version_name ?? null,
        version_code: manifest.version_code ?? null,
        min_sdk: manifest.min_sdk ?? null,
        target_sdk: manifest.target_sdk ?? null,
        app_metadata: deepMeta.app_metadata,
        permissions_count: perms.length,
        permissions_sample: perms.slice(0, 20),
        security_flags: secFlags,
        exported_components_count: exported.length,
        exported_components_sample: exported.slice(0, 10),
        arsc_packages: ((axmlD.resources as { packages?: unknown[] } | undefined)?.packages ?? []).slice(0, 5),
        signed: sigD.signed ?? false,
        active_schemes: sigD.active_schemes ?? [],
        signing_block_ids: sigD.signing_block_ids ?? [],
        signers: Array.isArray(sigD.signers) ? sigD.signers : [],
        anomalies,
        unaccounted_zip_bytes: sigD.unaccounted_zip_bytes ?? 0,
        dex_files: deepMeta.dex_files,
        native_libs: deepMeta.native_libs,
        native_elf_audit: deepMeta.native_elf_audit,
        jni_map_summary: jniMap?.summary ?? null,
        android_libraries: deepMeta.android_libraries,
        subtypes: classification.subtypes,
        ...(flt ? { flutter: flt } : {}),
      };

      if (secFlags.debuggable === true) addRisk(25, "APK has android:debuggable=true");
      if (secFlags.allowBackup === true) addRisk(12, "APK has android:allowBackup=true");
      if (secFlags.usesCleartextTraffic === true) addRisk(15, "APK allows cleartext HTTP traffic");
      if (!sigD.signed) addRisk(25, "APK is unsigned");
      if (anomalies.length > 0) addRisk(25, `APK signature/ZIP anomalies: ${anomalies.join("; ")}`);
      if (exported.length > 0) {
        addRisk(Math.min(20, exported.length * 4), `${exported.length} exported Android component(s) exposed`);
        addEsc({
          code: "needs_decompilation",
          severity: secFlags.debuggable === true ? "high" : "medium",
          why_automation_stopped: `Zero-Java manifest & signature audit finished. Found ${exported.length} exported component(s); auditing their handler logic requires DEX/Java decompilation.`,
          question_for_agent: "Decompile specific classes with JADX or inspect native JNI/Flutter layers?",
          options: [
            { label: "List APK classes via JADX", tool: "reaplus_jadx_classes", arguments: { path: target }, safe_offline: true },
            { label: "Scan JNI bindings", tool: "reaplus_android_jni", arguments: { path: target }, safe_offline: true },
            ...(classification.subtypes.includes("flutter")
              ? [{ label: "Inspect Flutter Dart snapshot", tool: "reaplus_flutter_snapshot", arguments: { path: target }, safe_offline: true }]
              : []),
          ],
        });
      }
      break;
    }

    case "android_axml_arsc": {
      const axml = runTool("reaplus_android_axml_inspect", () => reaplus_android_axml_inspect(target) as Record<string, unknown>);
      digest.android_binary_xml = axml?.details ?? null;
      const flags = ((axml?.details as { manifest?: { security_flags?: Record<string, unknown> } } | undefined)?.manifest?.security_flags) ?? {};
      if (flags.debuggable === true) addRisk(25, "Manifest sets debuggable=true");
      if (flags.usesCleartextTraffic === true) addRisk(15, "Manifest sets usesCleartextTraffic=true");
      break;
    }

    case "android_backup_or_bugreport": {
      const af = runTool("reaplus_android_forensics_inspect", () => reaplus_android_forensics_inspect(target, 60) as Record<string, unknown>);
      const d = (af?.details ?? {}) as Record<string, unknown>;
      digest.android_forensics = d;
      if (d.format === "android-backup" && d.encryption && d.encryption !== "none") {
        addRisk(15, `Android backup is encrypted (${String(d.encryption)})`);
        addEsc({
          code: "needs_secret_or_key",
          severity: "medium",
          why_automation_stopped: `Android .ab backup uses ${String(d.encryption)} encryption; offline TAR listing cannot decrypt without user password.`,
          question_for_agent: "Inform the user that the backup is encrypted and ask whether an unencrypted copy or device backup password is available.",
          options: [],
        });
      }
      if (Array.isArray(d.crash_highlights) && d.crash_highlights.length > 0) {
        addRisk(20, `Bugreport contains ${d.crash_highlights.length} crash highlight(s)`);
      }
      break;
    }

    case "windows_minidump": {
      const dmp = runTool("reaplus_minidump_inspect", () => reaplus_minidump_inspect(target, 64) as Record<string, unknown>);
      const d = (dmp?.details ?? {}) as Record<string, unknown>;
      digest.minidump = d;
      const exc = d.exception as { code_name?: string; faulting_module?: { name?: string; rva?: string } | null } | null;
      if (exc?.code_name) {
        addRisk(35, `Crash exception ${exc.code_name}${exc.faulting_module ? ` in ${exc.faulting_module.name}+${exc.faulting_module.rva}` : ""}`);
        addEsc({
          code: "needs_decompilation",
          severity: "high",
          why_automation_stopped: `Minidump pinpointed ${exc.code_name}${exc.faulting_module ? ` at ${exc.faulting_module.name} + ${exc.faulting_module.rva}` : ""}. Disassembling the crashing instruction requires the faulting module binary.`,
          question_for_agent: "If the faulting binary is available on disk, disassemble around the faulting RVA or fetch its PDB?",
          options: [
            { label: "Generate crash timeline hint", tool: "reaplus_crash_hint", arguments: { text: JSON.stringify([{ code: exc.code_name, module: exc.faulting_module?.name ?? "unknown" }]) }, safe_offline: true },
          ],
        });
      }
      break;
    }

    case "windows_evtx": {
      const evtx = runTool("reaplus_evtx_inspect", () => reaplus_evtx_inspect(target, 100) as Record<string, unknown>);
      const d = (evtx?.details ?? {}) as Record<string, unknown>;
      digest.evtx = d;
      const secHits = Array.isArray(d.security_hits) ? d.security_hits : [];
      if (secHits.length > 0) {
        addRisk(Math.min(60, 20 + secHits.length * 8), `EVTX contains ${secHits.length} high-interest Security/Sysmon event(s)`);
      }
      break;
    }

    case "python_wheel": {
      const whl = runTool("reaplus_wheel_inspect", () => reaplus_wheel_inspect(target) as Record<string, unknown>);
      const d = (whl?.details ?? {}) as Record<string, unknown>;
      digest.python_wheel = d;
      const rv = (d.record_verification ?? {}) as Record<string, unknown>;
      const mismatched = Array.isArray(rv.mismatched) ? rv.mismatched : [];
      const sizeMis = Array.isArray(rv.size_mismatches) ? rv.size_mismatches : [];
      const unlisted = Array.isArray(rv.unlisted_in_record) ? rv.unlisted_in_record : [];
      const trailing = typeof d.unaccounted_zip_bytes === "number" ? d.unaccounted_zip_bytes : 0;

      if (mismatched.length > 0 || sizeMis.length > 0 || trailing > 0) {
        addRisk(75, `Wheel integrity violation: hash_mismatches=${mismatched.length}, size_mismatches=${sizeMis.length}, trailing_zip_bytes=${trailing}`);
        addEsc({
          code: "supply_chain_tampering",
          severity: "critical",
          why_automation_stopped: "Python wheel failed cryptographic RECORD digest, declared file size, or ZIP boundary integrity checks.",
          question_for_agent: "Alert the user immediately about potential supply-chain tampering and inspect the modified entries.",
          options: [
            { label: "Inspect raw trailing bytes", tool: "reaplus_raw_bytes_inspect", arguments: { path: target, offset: Math.max(0, classification.size - 256), length: 256 }, safe_offline: true },
          ],
        });
      }
      if (unlisted.length > 0) addRisk(25, `${unlisted.length} file(s) in wheel not listed in RECORD`);
      break;
    }

    case "pyinstaller_bundle": {
      const pyi = runTool("reaplus_wheel_inspect", () => reaplus_wheel_inspect(target) as Record<string, unknown>);
      const strs = runTool("reaplus_file_strings", () => reaplus_file_strings(target, { limit: 40 }) as Record<string, unknown>);
      digest.pyinstaller = { ...(pyi?.details as Record<string, unknown> | undefined), iocs: (strs?.details as { iocs?: unknown } | undefined)?.iocs ?? null };
      break;
    }

    case "ml_model": {
      const mdl = runTool("reaplus_model_inspect", () => reaplus_model_inspect(target) as Record<string, unknown>);
      const d = (mdl?.details ?? {}) as Record<string, unknown>;
      digest.ml_model = d;
      if (d.risk === "critical") {
        addRisk(95, `CRITICAL ML Pickle RCE risk: ${Array.isArray(d.findings) ? (d.findings as string[]).slice(0, 3).join("; ") : "dangerous opcodes"}`);
        addEsc({
          code: "critical_security_finding",
          severity: "critical",
          why_automation_stopped: "Static Pickle opcode audit detected dangerous code-execution imports (e.g., os/subprocess/eval). Loading this file executes arbitrary code!",
          question_for_agent: "Warn the user NOT to load this model with torch.load/pickle.load; recommend converting to Safetensors or quarantining.",
          options: [
            { label: "Inspect raw strings/IOCs offline", tool: "reaplus_file_strings", arguments: { path: target, limit: 80 }, safe_offline: true },
          ],
        });
      } else if (d.risk === "high") {
        addRisk(60, "High-risk Pickle REDUCE/BUILD opcodes detected");
      }
      break;
    }

    case "firmware_container": {
      const fw = runTool("reaplus_firmware_fs_inspect", () => reaFirmwareFsInspect(target, 80) as Record<string, unknown>);
      const mmio = (goal === "firmware" || classification.subtypes.includes("raw-firmware-candidate") || Boolean(opts.svd_xml))
        ? runTool("reaplus_firmware_mmio_scan", () => reaFirmwareMmioScan(target, opts.svd_xml, 60) as Record<string, unknown>)
        : null;
      const fwD = (fw?.details ?? {}) as Record<string, unknown>;
      const parsers = Array.isArray(fwD.parsers) ? (fwD.parsers as Array<Record<string, unknown>>) : [];
      digest.firmware = { ...fwD, ...(mmio ? { mmio: mmio.details } : {}) };

      for (const p of parsers) {
        if (p.format === "intel_ifd" && Array.isArray(p.security_findings) && p.security_findings.length > 0) {
          addRisk(75, `Intel SPI IFD security findings: ${(p.security_findings as string[]).join("; ")}`);
          addEsc({
            code: "critical_security_finding",
            severity: "high",
            why_automation_stopped: "Intel SPI Flash Descriptor has unlocked Host/BIOS write permissions to ME or Descriptor region.",
            question_for_agent: "Report the unlocked SPI flash regions and confirm whether BIOS/ME region extraction or UEFI FV audit is needed.",
            options: [
              { label: "Audit embedded UEFI volumes", tool: "reaplus_uefi_inspect", arguments: { path: target }, safe_offline: true },
            ],
          });
        }
        if ((p.format === "cpio_newc" || p.format === "initramfs_cpio_gzip") && typeof p.suid_count === "number" && p.suid_count > 0) {
          addRisk(25, `Initramfs/cpio contains ${p.suid_count} SUID executable(s)`);
        }
      }
      if (mmio && !opts.svd_xml && ((mmio.details as { total_unique_candidates?: number } | undefined)?.total_unique_candidates ?? 0) > 0) {
        addEsc({
          code: "needs_svd_context",
          severity: "info",
          why_automation_stopped: "Detected raw MMIO peripheral addresses, but no CMSIS-SVD XML was supplied to name registers.",
          question_for_agent: "If you know the target MCU (e.g., STM32F4, nRF52, ESP32), provide its CMSIS-SVD XML to map exact register/bitfield names.",
          options: [
            { label: "Re-scan MMIO with SVD XML", tool: "reaplus_firmware_mmio_scan", arguments: { path: target, svd_xml: "<device>...</device>" }, safe_offline: true },
          ],
        });
      }
      break;
    }

    case "uefi_firmware": {
      const fv = runTool("reaplus_uefi_inspect", () => reaplus_uefi_inspect(target) as Record<string, unknown>);
      const nv = runTool("reaplus_uefi_nvram_inspect", () => reaplus_uefi_nvram_inspect(target) as Record<string, unknown>);
      const fsCheck = runTool("reaplus_firmware_fs_inspect", () => reaFirmwareFsInspect(target, 50) as Record<string, unknown>);
      digest.uefi = { fv: fv?.details ?? null, nvram: nv?.details ?? null, container: fsCheck?.details ?? null };
      break;
    }

    case "devicetree_or_fwimage": {
      const dtb = runTool("reaplus_devicetree_inspect", () => reaplus_devicetree_inspect(target) as Record<string, unknown>);
      const fwi = runTool("reaplus_fwimage_inspect", () => reaplus_fwimage_inspect(target) as Record<string, unknown>);
      digest.firmware_image = { devicetree: dtb?.details ?? null, fwimage: fwi?.details ?? null };
      break;
    }

    case "evm_hex": {
      const w3 = runTool("reaplus_web3_deep_inspect", () => reaWeb3DeepInspect(target) as Record<string, unknown>);
      const stats = runTool("reaplus_evm_stats", () => reaplus_evm_stats(target) as Record<string, unknown>);
      const sels = runTool("reaplus_evm_selectors", () => reaplus_evm_selectors(target) as Record<string, unknown>);
      const w3D = (w3?.details ?? {}) as Record<string, unknown>;
      digest.web3 = { deep: w3D, stats: stats?.details ?? null, selectors: sels?.details ?? null };
      const proxy = w3D.eip1167_minimal_proxy as { detected?: boolean; implementation?: string } | undefined;
      if (proxy?.detected) {
        addRisk(15, `EIP-1167 minimal proxy delegating to ${proxy.implementation}`);
        addEsc({
          code: "needs_decompilation",
          severity: "medium",
          why_automation_stopped: `Bytecode is an EIP-1167 minimal proxy pointing to ${proxy.implementation}. Actual business logic lives in the implementation contract.`,
          question_for_agent: "Fetch or inspect the implementation contract bytecode, or disassemble this bytecode with reaplus_evm_disasm?",
          options: [
            { label: "Disassemble EVM opcodes", tool: "reaplus_evm_disasm", arguments: { hex: target }, safe_offline: true },
          ],
        });
      }
      break;
    }

    case "game_archive": {
      const ga = runTool("reaplus_game_archive_inspect", () => reaGameArchiveInspect(target, 80) as Record<string, unknown>);
      digest.game_archive = ga?.details ?? null;
      if ((ga?.details as { encrypted_index?: boolean } | undefined)?.encrypted_index === true) {
        addRisk(20, "Unreal Engine .pak index is encrypted");
        addEsc({
          code: "needs_secret_or_key",
          severity: "medium",
          why_automation_stopped: "Unreal .pak footer indicates an encrypted index; entry paths cannot be listed without the AES key.",
          question_for_agent: "Inform the user that the .pak index is encrypted.",
          options: [],
        });
      }
      break;
    }

    case "package_deb_pkg_vsix_hap": {
      const sub = classification.subtypes[0];
      if (sub === "deb") digest.package = runTool("reaplus_deb_inspect", () => reaplus_deb_inspect(target) as Record<string, unknown>)?.details ?? null;
      else if (sub === "macos-pkg") digest.package = runTool("reaplus_pkg_inspect", () => reaplus_pkg_inspect(target) as Record<string, unknown>)?.details ?? null;
      else if (sub === "vsix") digest.package = runTool("reaplus_vsix_inspect", () => reaplus_vsix_inspect(target) as Record<string, unknown>)?.details ?? null;
      else if (sub === "harmony-hap") {
        const list = runTool("reaplus_hap_liste", () => reaplus_hap_liste(target) as Record<string, unknown>);
        const man = runTool("reaplus_hap_manifest", () => reaplus_hap_manifest(target) as Record<string, unknown>);
        digest.package = { files: list, manifest: man };
      }
      break;
    }

    case "wasm_module": {
      const raw = baslikOku(target, 8 * 1024 * 1024);
      if (raw) {
        const b64 = raw.toString("base64");
        const sec = runTool("reaplus_wasm_sections", () => reaplus_wasm_sections(b64) as Record<string, unknown>);
        const imp = runTool("reaplus_wasm_imports", () => reaplus_wasm_imports(b64) as Record<string, unknown>);
        digest.wasm = { sections: sec?.details ?? null, imports: imp?.details ?? null };
      }
      break;
    }

    case "beam_or_pyc": {
      if (classification.subtypes[0] === "beam") {
        digest.beam = runTool("reaplus_beam_inspect", () => reaplus_beam_inspect(target) as Record<string, unknown>)?.details ?? null;
      } else {
        digest.pyc = runTool("reaplus_pyc_inspect", () => reaplus_pyc_inspect(target) as Record<string, unknown>)?.details ?? null;
      }
      break;
    }

    case "gpu_or_rom": {
      const gpu = runTool("reaplus_gpu_header_inspect", () => reaplus_gpu_header_inspect(target) as Record<string, unknown>);
      const rom = gpu ? null : runTool("reaplus_rom_inspect", () => reaplus_rom_inspect(target) as Record<string, unknown>);
      digest.media_or_rom = gpu?.details ?? rom?.details ?? null;
      break;
    }

    case "sqlite_db": {
      const sq = runTool("reaplus_sqlite_snapshot", () => reaplus_sqlite_snapshot(target) as Record<string, unknown>);
      digest.sqlite = sq?.details ?? null;
      addEsc({
        code: "needs_sql_or_query",
        severity: "info",
        why_automation_stopped: "Enumerated SQLite tables/schema safely. Extracting specific rows depends on what the user is looking for.",
        question_for_agent: "Run a read-only SELECT query on any table of interest?",
        options: [
          { label: "Run read-only SQL query", tool: "reaplus_sqlite_query", arguments: { path: target, sql: "SELECT name FROM sqlite_master WHERE type='table' LIMIT 20" }, safe_offline: true },
        ],
      });
      break;
    }

    case "pcap_capture": {
      const pc = runTool("reaplus_pcap_packets", () => reaplus_pcap_packets(target, { limit: 50 }) as Record<string, unknown>);
      const ja3 = runTool("reaplus_pcap_streams_ja3", () => reaplus_pcap_streams_ja3(target, { max_packets: 2000, max_streams: 20 }) as Record<string, unknown>);
      digest.pcap = { packets: pc?.details ?? pc, streams_and_ja3: ja3?.details ?? null };
      break;
    }

    case "plist_or_audit_or_crash_text": {
      const base = path.basename(target);
      if (classification.subtypes[0] === "hermes-bytecode" || classification.subtypes[0] === "react-native-jsbundle") {
        const js = runTool("reaplus_js_deobfuscate", () => reaplus_js_deobfuscate(target) as Record<string, unknown>);
        const exp = runTool("reaplus_release_exposure", () => reaplus_release_exposure({ path: target, limit: 30 }) as Record<string, unknown>);
        digest.javascript = js?.details ?? null;
        digest.release_exposure = exp?.details ?? null;
      } else if (classification.subtypes[0] === "amiga-hunk") {
        digest.amiga_hunk = runTool("reaplus_legacy_native_inspect", () => reaplus_legacy_native_inspect(target) as Record<string, unknown>)?.details ?? null;
      } else if (classification.subtypes[0] === "dotnet-deps-json") {
        digest.release_exposure = runTool("reaplus_release_exposure", () => reaplus_release_exposure({ path: target, limit: 30 }) as Record<string, unknown>)?.details ?? null;
      } else if (base === "RELEASES") {
        digest.squirrel = runTool("reaplus_legacy_native_inspect", () => reaplus_legacy_native_inspect(target) as Record<string, unknown>)?.details ?? null;
      } else {
        const pl = runTool("reaplus_apple_plist", () => reaplus_apple_plist(target) as Record<string, unknown>);
        const aud = pl ? null : runTool("reaplus_auditlog_inspect", () => reaplus_auditlog_inspect(target) as Record<string, unknown>);
        if (pl) digest.plist = pl;
        else if (aud) digest.auditlog = aud.details;
        else {
          const txt = fs.readFileSync(target, "utf8").slice(0, 256 * 1024);
          const parsed = runTool("reaplus_crash_kayit_parse", () => reaplus_crash_kayit_parse(txt) as Record<string, unknown>);
          const ozet = runTool("reaplus_crash_ozet", () => reaplus_crash_ozet(txt) as Record<string, unknown>);
          digest.crash_log = { parsed, summary: ozet };
        }
      }
      break;
    }

    case "directory_oci": {
      const oci = runTool("reaplus_oci_inspect", () => reaplus_oci_inspect(target) as Record<string, unknown>);
      const exp = runTool("reaplus_release_exposure", () => reaplus_release_exposure({ path: target, limit: 30, max_files: 60 }) as Record<string, unknown>);
      digest.oci = oci?.details ?? null;
      digest.release_exposure = exp?.details ?? null;
      break;
    }

    case "directory_macos_app": {
      const bundle = runTool("reaplus_apple_bundle", () => reaplus_apple_bundle(target) as Record<string, unknown>);
      const exp = runTool("reaplus_release_exposure", () => reaplus_release_exposure({ path: target, limit: 30, max_files: 60 }) as Record<string, unknown>);
      digest.macos_app = bundle;
      digest.release_exposure = exp?.details ?? null;
      break;
    }

    case "directory_workspace": {
      const maxTargets = Math.max(1, Math.min(10, Math.trunc(opts.max_dir_targets ?? 5)));
      const t0 = Date.now();
      let scanRes: Record<string, unknown> | null = null;
      try {
        scanRes = (await reaplus_scan_repo(target)) as unknown as Record<string, unknown>;
        executed.push({ tool: "reaplus_scan_repo", ok: scanRes.ok !== false, ms: Date.now() - t0, summary: `scanned directory` });
      } catch (e) {
        executed.push({ tool: "reaplus_scan_repo", ok: false, ms: Date.now() - t0, summary: (e as Error).message.slice(0, 120) });
      }
      const exp = runTool("reaplus_release_exposure", () => reaplus_release_exposure({ path: target, limit: 30, max_files: 80 }) as Record<string, unknown>);
      const expFindings = Array.isArray((exp?.details as { findings?: unknown[] } | undefined)?.findings)
        ? ((exp?.details as { findings: Array<{ kind?: string; name?: string }> }).findings)
        : [];
      const credHits = expFindings.filter((f) => f.kind === "credential_name");
      if (credHits.length > 0) {
        addRisk(Math.min(50, 20 + credHits.length * 10), `Release exposure found ${credHits.length} credential/private-key indicator(s)`);
      }

      // Discover highest-value artifacts inside the directory (bounded walk depth 3)
      const highValueExts = new Set([".exe", ".dll", ".sys", ".so", ".dylib", ".apk", ".whl", ".dmp", ".evtx", ".onnx", ".pkl", ".pt", ".gguf", ".safetensors", ".sqsh", ".pak", ".ab", ".sqlite", ".db", ".wasm", ".beam", ".deb", ".pkg", ".vsix", ".hbc", ".jsbundle", ".iso", ".romfs"]);
      const candidates: string[] = [];
      const walk = (dir: string, depth: number) => {
        if (depth > 3 || candidates.length >= 60) return;
        let entries: fs.Dirent[];
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
        entries.sort((a, b) => a.name.localeCompare(b.name));
        for (const e of entries) {
          if (e.name === "node_modules" || e.name === ".git" || e.name === "target" || e.name === "dist") continue;
          const full = path.join(dir, e.name);
          if (e.isDirectory()) walk(full, depth + 1);
          else if (e.isFile() && highValueExts.has(path.extname(e.name).toLowerCase())) {
            candidates.push(full);
          }
        }
      };
      walk(target, 0);

      const subReports: Array<Record<string, unknown>> = [];
      for (const file of candidates.slice(0, maxTargets)) {
        const sub = await reaplus_autopilot({ path: file, goal, include_evidence: false });
        if (sub.ok) {
          subReports.push({
            file: path.relative(target, file),
            scenario: sub.details.detected.scenario,
            risk: sub.details.risk,
            escalations_count: sub.details.needs_agent_decision.length,
          });
          if (sub.details.risk.score > riskScore) {
            addRisk(sub.details.risk.score - riskScore, `High-risk artifact in directory: ${path.relative(target, file)} (risk=${sub.details.risk.score})`);
          }
        }
      }

      digest.directory = {
        repo_scan: scanRes ? { ok: scanRes.ok, summary: scanRes.ozet ?? scanRes.summary ?? null } : null,
        release_exposure_counts: (exp?.details as { counts?: unknown } | undefined)?.counts ?? {},
        high_value_artifacts_found: candidates.length,
        auto_triaged_artifacts: subReports,
      };

      if (candidates.length > maxTargets) {
        addEsc({
          code: "directory_has_more_targets",
          severity: "info",
          why_automation_stopped: `Directory contains ${candidates.length} high-value artifacts; auto-triaged top ${maxTargets} to keep token output compact.`,
          question_for_agent: "Run reaplus_autopilot on any remaining specific artifact of interest?",
          options: candidates.slice(maxTargets, maxTargets + 3).map((c) => ({
            label: `Auto-triage ${path.basename(c)}`,
            tool: "reaplus_autopilot",
            arguments: { path: c, goal },
            safe_offline: true,
          })),
        });
      }
      break;
    }

    default: {
      // Unknown / raw binary blob: extract maximum safe signal before escalating to agent
      const ent = runTool("reaplus_byte_entropy", () => reaplus_byte_entropy(target) as Record<string, unknown>);
      const raw = runTool("reaplus_raw_bytes_inspect", () => reaplus_raw_bytes_inspect(target, { offset: 0, length: 256 }) as Record<string, unknown>);
      const strs = runTool("reaplus_file_strings", () => reaplus_file_strings(target, { limit: 30 }) as Record<string, unknown>);
      const pack = runTool("reaplus_packer_identify", () => reaplus_packer_identify(target) as Record<string, unknown>);
      const tc = runTool("reaplus_toolchain_identify", () => reaplus_toolchain_identify(target) as Record<string, unknown>);

      const entVal = (ent?.details as { overall_entropy?: number } | undefined)?.overall_entropy ?? null;
      digest.unknown_blob = {
        entropy: entVal,
        entropy_verdict: (ent?.details as { verdict?: string } | undefined)?.verdict ?? null,
        head_hexdump: (raw?.details as { hexdump?: string } | undefined)?.hexdump ?? null,
        primary_toolchain: (tc?.details as { primary_toolchain?: string } | undefined)?.primary_toolchain ?? "unknown",
        packers: (pack?.details as { detections?: unknown[] } | undefined)?.detections ?? [],
        iocs: (strs?.details as { iocs?: unknown } | undefined)?.iocs ?? null,
        top_strings: Array.isArray((strs?.details as { strings?: unknown[] } | undefined)?.strings)
          ? ((strs?.details as { strings: unknown[] }).strings).slice(0, 15)
          : [],
      };
      if (typeof entVal === "number" && entVal > 7.2) {
        addRisk(30, `Unknown file has high entropy (${entVal}) — possibly encrypted or compressed`);
      }
      addEsc({
        code: "ambiguous_format",
        severity: "medium",
        why_automation_stopped: "File did not match a known structured header. Collected entropy, first 256B hex dump, and top strings for agent inspection.",
        question_for_agent: "Inspect the hex dump/strings to identify custom format, scan with YARA, or check MMIO if this is raw firmware.",
        options: [
          { label: "Scan for MCU MMIO addresses", tool: "reaplus_firmware_mmio_scan", arguments: { path: target }, safe_offline: true },
          { label: "Run custom YARA rules", tool: "reaplus_yara_scan", arguments: { path: target, rules: "rule custom { strings: $a = \"http\" condition: $a }" }, safe_offline: true },
          { label: "Search hex/ASCII patterns", tool: "reaplus_raw_bytes_inspect", arguments: { path: target, offset: 0, length: 512 }, safe_offline: true },
        ],
      });
      break;
    }
  }

  // Optional verified evidence bundle + redacted Markdown in the same single call
  let evidenceOut: Record<string, unknown> | null = null;
  if (opts.include_evidence) {
    try {
      const items = executed
        .filter((t) => t.ok)
        .map((t) => ({ ad: t.tool, ozet: redactUserPath(t.summary) }));
      const bundle = buildEvidenceBundle(items, []);
      const md = reaplus_evidence_markdown(JSON.stringify(bundle), `Autopilot Triage: ${path.basename(target)}`);
      evidenceOut = {
        digest: bundle.digest,
        tools_sha256: bundle.tools_sha256,
        item_count: items.length,
        markdown: md.ok ? md.details.markdown : null,
      };
    } catch {
      evidenceOut = null;
    }
  }

  const finalScore = clampRisk(riskScore);
  const level = riskLevel(finalScore);
  const totalMs = Date.now() - startedAt;
  const recommendedExperts = recommendedExpertsForScenario(classification.scenario, classification.subtypes);

  return {
    ok: true as const,
    tool: "reaplus_autopilot" as const,
    summary: `Autopilot [${classification.scenario}] ran ${executed.length} offline tool(s) in ${totalMs}ms: risk=${finalScore}/100 (${level}), escalations=${escalations.length}, experts=[${recommendedExperts.join(",")}].`,
    details: {
      goal,
      target: isHex ? `${target.slice(0, 18)}… (${classification.size}B)` : redactUserPath(target),
      detected: {
        scenario: classification.scenario,
        subtypes: classification.subtypes,
        size: classification.size,
        is_directory: classification.isDirectory,
      },
      risk: {
        score: finalScore,
        level,
        highlights,
      },
      executed_tools: executed,
      recommended_experts: recommendedExperts,
      moe_hint: `Need deeper domain tools? Call reaplus_expert_gate({ experts: ${JSON.stringify(recommendedExperts)} }) then reaplus_expert_run({ tool, arguments }).`,
      automation_status: escalations.length > 0 ? "completed_with_agent_escalations" : "completed_autonomously",
      needs_agent_decision: escalations,
      digest,
      ...(evidenceOut ? { evidence: evidenceOut } : {}),
    },
  };
}

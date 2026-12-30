// server/moeRouter.ts:
// Mixture-of-Experts (MoE-MCP) Gating Network for ReaPlus.
// Mirrors Qwen-style Sparse MoE:
//   - Shared Expert (always active in REA_TOOLSETS=moe): 8 core tools (~9 KB / ~2.2K tokens/turn)
//   - 14 Domain Experts covering ALL 296 ReaPlus capabilities (PE, ELF, Mach-O, Android APK/JADX,
//     Android Device/ADB, Native Decompilers, .NET/IL2CPP, Firmware/Hardware, ML/Supply-Chain,
//     Crash/Forensics, Web3/Game, Web/Electron/DB, Unpack/Malware, Live Debug/Session)
//   - Top-K Gating (`rea_expert_gate`) returns ONLY the active expert tool schemas for the task,
//     and `rea_expert_run` executes any expert tool through the full security/recovery/spillover pipeline.
import fs from "node:fs";
import path from "node:path";
import { sniffFile } from "../facade/sniff.js";

export const MOE_ROUTER_TOOLS = ["rea_expert_gate", "rea_expert_run"] as const;

export interface ExpertPack {
  id: string;
  title: string;
  summary: string;
  keywords: string[];
  formats?: string[];
  tools: readonly string[];
}

export const MOE_EXPERTS: readonly ExpertPack[] = [
  {
    id: "pe-windows",
    title: "Windows PE & Native Binary Expert",
    summary: "PE headers, imports, sections, Authenticode, Rich Header, Load Config, hardening, legacy AutoIt/Delphi/VB6/Nuitka, PDB, strings.",
    keywords: ["pe", "exe", "dll", "sys", "windows", "authenticode", "rich header", "pdb", "autoit", "delphi", "vb6", "nuitka", "squirrel", "imports", "sections"],
    formats: ["pe"],
    tools: [
      "rea_pe_info", "rea_pe_imports", "rea_pe_sections", "rea_pe_overlay", "rea_pe_deep",
      "rea_binary_hardening", "rea_packer_identify", "rea_toolchain_identify", "rea_legacy_native_inspect",
      "rea_pdb_yolu", "rea_file_strings", "rea_raw_bytes_inspect",
      "rea_crypto_constants", "rea_anti_analysis_scan", "rea_string_deobfuscate",
      "rea_capability_matrix", "rea_patch_diff", "rea_api_hash_emu", "rea_hook_yara_synth",
    ],
  },
  {
    id: "elf-linux",
    title: "Linux ELF, Go & Rust Binary Expert",
    summary: "ELF notes, build-id, CET/BTI/PAC, RPATH, hardening, pwn layout/gadgets, DWARF, Go buildinfo/funclines, Rust cargo-auditable/UniFFI.",
    keywords: ["elf", "linux", "so", "shared library", "build-id", "rpath", "dwarf", "golang", "go", "rust", "cargo", "uniffi", "pwn", "pie", "relro", "nx", "hardening"],
    formats: ["elf"],
    tools: [
      "rea_elf_deep", "rea_pwn_elf_layout", "rea_pwn_gadgets", "rea_binary_hardening",
      "rea_toolchain_identify", "rea_dwarf_ozet", "rea_go_buildinfo", "rea_go_funclines",
      "rea_go_goresym", "rea_file_strings",
      "rea_crypto_constants", "rea_anti_analysis_scan", "rea_string_deobfuscate",
      "rea_capability_matrix", "rea_patch_diff", "rea_hook_yara_synth",
    ],
  },
  {
    id: "apple-macho",
    title: "macOS / iOS Mach-O & Apple Bundle Expert",
    summary: "Mach-O headers, load commands, function starts, ObjC/Swift metadata, plists, .app bundles, .pkg installers.",
    keywords: ["macho", "mach-o", "macos", "ios", "apple", "dylib", "objc", "swift", "plist", "app bundle", "pkg", "otool"],
    formats: ["macho"],
    tools: [
      "rea_macho_info", "rea_macho_loads", "rea_macho_function_starts", "rea_macho_objc",
      "rea_macho_classdump", "rea_apple_plist", "rea_apple_bundle", "rea_pkg_inspect",
      "rea_binary_hardening", "rea_toolchain_identify",
    ],
  },
  {
    id: "android-apk",
    title: "Android APK, DEX/JADX, Apktool & Flutter Expert",
    summary: "Zero-Java AXML/ARSC, v1-v3.1 signatures, JADX full/class/method/xrefs decompilation, apktool decode/resources, JNI, Flutter snapshots, .ab/bugreport.",
    keywords: ["android", "apk", "dex", "jadx", "apktool", "manifest", "axml", "arsc", "permissions", "izin", "smali", "jni", "flutter", "dart", "bugreport", "ab backup"],
    formats: ["apk", "dex"],
    tools: [
      "rea_android_axml_inspect", "rea_android_jni_map", "rea_apk_signature", "rea_apk_splits",
      "rea_jadx_manifest", "rea_jadx_classes", "rea_jadx_full", "rea_jadx_decompile",
      "rea_jadx_xrefs", "rea_jadx_class_view", "rea_jadx_method_view", "rea_jadx_read",
      "rea_android_jni", "rea_apktool_decode", "rea_apktool_resources",
      "rea_flutter_scan", "rea_flutter_snapshot", "rea_android_forensics_inspect",
      "rea_anti_analysis_scan", "rea_capability_matrix", "rea_hook_yara_synth", "rea_project_cache",
    ],
  },
  {
    id: "android-device",
    title: "Android Live Device (ADB) Expert",
    summary: "Connected ADB devices, installed packages, logcat, pull, screenshot, dynamic recipes.",
    keywords: ["adb", "device", "emulator", "logcat", "screencap", "install apk", "pull", "cihaz"],
    tools: [
      "rea_adb_devices", "rea_adb_packages", "rea_adb_ls", "rea_adb_pull",
      "rea_adb_logcat", "rea_adb_screencap", "rea_adb_install",
      "rea_android_dinamik_recete", "rea_android_recete_dogrula",
    ],
  },
  {
    id: "decompile-native",
    title: "Native Decompiler & Binary Diff Expert (Ghidra / Cutter / BinDiff)",
    summary: "Headless Ghidra decompile/funcs/xrefs/batch/vt, Cutter/Rizin funcs/decompile/disasm, binary diff, FLOSS/Unicorn/Binja bridges.",
    keywords: ["ghidra", "cutter", "rizin", "decompile", "pseudocode", "xrefs", "disasm", "bindiff", "diff", "patch", "yama", "floss", "unicorn", "binary ninja", "kb", "knowledge base", "annotate", "rename", "export ida", "export ghidra", "cache"],
    formats: ["pe", "elf", "macho"],
    tools: [
      "rea_ghidra_analyze", "rea_ghidra_funcs", "rea_ghidra_decompile", "rea_ghidra_xrefs",
      "rea_ghidra_disasm", "rea_ghidra_vt", "rea_ghidra_batch_decompile",
      "rea_cutter_funcs", "rea_cutter_decompile", "rea_cutter_disasm", "rea_cutter_xrefs",
      "rea_bindiff_fonksiyonlar", "rea_bindiff_karsilastir", "rea_patch_diff", "rea_pro_bridges_caps",
      "rea_kb_annotate", "rea_kb_export", "rea_project_cache",
    ],
  },
  {
    id: "dotnet-managed",
    title: ".NET / CLR / ILSpy / Unity IL2CPP Expert",
    summary: ".NET metadata, CIL methods, ILSpy C# decompile, NativeAOT detection, Unity IL2CPP metadata & method dump.",
    keywords: ["dotnet", ".net", "csharp", "c#", "cil", "ilspy", "il2cpp", "clr", "managed", "nativeaot", "assembly"],
    formats: ["pe"],
    tools: [
      "rea_dotnet_cil_inspect", "rea_dotnet_metadata", "rea_dotnet_cil", "rea_ilspy_decompile",
      "rea_il2cpp_metadata", "rea_il2cpp_dump", "rea_il2cpp_methods",
      "rea_aot_detect", "rea_aot_profile", "rea_managed_compare", "rea_managed_verify",
    ],
  },
  {
    id: "firmware-hw",
    title: "Firmware, BIOS/UEFI, SPI Flash & Hardware MMIO Expert",
    summary: "SquashFS, cpio/initramfs, Intel SPI IFD (ME lock), Coreboot FMAP/CBFS, TRX, Zigbee/Matter OTA, FPGA, UEFI FV/NVRAM, DTB, ARM64/CMSIS-SVD MMIO.",
    keywords: ["firmware", "bios", "uefi", "spi", "ifd", "me lock", "me kilidi", "squashfs", "cpio", "initramfs", "coreboot", "cbfs", "fmap", "trx", "zigbee", "matter", "ota", "fpga", "xilinx", "ice40", "dtb", "devicetree", "mmio", "svd", "mcu", "iot", "router", "nvram"],
    formats: ["firmware"],
    tools: [
      "rea_firmware_fs_inspect", "rea_firmware_mmio_scan", "rea_uefi_inspect", "rea_uefi_extract",
      "rea_uefi_nvram_inspect", "rea_devicetree_inspect", "rea_fwimage_inspect",
      "rea_firmware_extract", "rea_firmware_caps", "rea_raw_bytes_inspect",
    ],
  },
  {
    id: "ml-supply-chain",
    title: "ML Model Safety & Software Supply-Chain Expert",
    summary: "GGUF/Safetensors/Pickle RCE/ONNX/ORT audit, Python .whl RECORD SHA-256 & PyInstaller, .deb/.pkg/.vsix/OCI, secret/release exposure, YARA.",
    keywords: ["ml", "model", "ai", "pickle", "pkl", "pytorch", "gguf", "safetensors", "onnx", "ort", "wheel", "whl", "pip", "pyinstaller", "deb", "vsix", "oci", "docker", "supply chain", "tedarik", "secret", "leak", "sizinti", "release"],
    formats: ["onnx", "whl", "dir"],
    tools: [
      "rea_model_inspect", "rea_wheel_inspect", "rea_deb_inspect", "rea_pkg_inspect",
      "rea_vsix_inspect", "rea_oci_inspect", "rea_release_exposure", "rea_yara_scan",
      "rea_pyc_inspect", "rea_scan_repo",
    ],
  },
  {
    id: "crash-forensics",
    title: "Crash Dump, Event Log & Forensics Expert",
    summary: "Windows Minidump (.dmp MDMP), Windows EVTX, Linux auditd, Android .ab/bugreport, crash timelines, filesystem snapshots.",
    keywords: ["minidump", "dmp", "mdmp", "crash", "bsod", "cokme", "evtx", "event log", "sysmon", "auditd", "forensics", "adli", "snapshot", "timeline", "bugreport"],
    formats: ["dmp", "evtx"],
    tools: [
      "rea_minidump_inspect", "rea_evtx_inspect", "rea_auditlog_inspect",
      "rea_crash_kayit_parse", "rea_crash_ozet", "rea_crash_timeline", "rea_crash_hint",
      "rea_android_forensics_inspect", "rea_behavior_timeline", "rea_fs_snapshot",
      "rea_mem_dump_info", "rea_mem_dump_scan",
    ],
  },
  {
    id: "web3-game",
    title: "Web3 (EVM / Solana), Game Archives & VM Bytecode Expert",
    summary: "Solana sBPF ELF, EVM EIP-1167/ERC-1967/CBOR/disasm, WASM, Unreal .pak, UnityFS/Addressables, PSP PBP/SFO, GPU DDS/KTX2/GLB, Console ROMs, Erlang BEAM.",
    keywords: ["web3", "evm", "solidity", "smart contract", "proxy", "solana", "sbpf", "anchor", "wasm", "webassembly", "unreal", "unity", "unityfs", "addressables", "pak", "psp", "pbp", "sfo", "game", "oyun", "rom", "gpu", "dds", "glb", "beam", "erlang", "elixir"],
    formats: ["web3", "game", "wasm"],
    tools: [
      "rea_web3_deep_inspect", "rea_evm_disasm", "rea_evm_stats", "rea_evm_selectors", "rea_evm_selector",
      "rea_wasm_sections", "rea_wasm_imports", "rea_wasm_exports", "rea_wasm_decode",
      "rea_game_archive_inspect", "rea_gpu_header_inspect", "rea_rom_inspect", "rea_beam_inspect",
    ],
  },
  {
    id: "web-electron-db",
    title: "Web, Electron, JavaScript, SQLite & Network Expert",
    summary: "Electron fuses/IPC/windows, JS bundles/sourcemaps/exports, SQLite schema/read-only queries, PCAP packets, HAR captures, browser automation.",
    keywords: ["electron", "asar", "fuse", "ipc", "javascript", "js", "deobfuscate", "sourcemap", "vlq", "bundle", "sqlite", "database", "veritabani", "sql", "pcap", "pcapng", "ja3", "sni", "tcp stream", "protobuf", "grpc", "har", "network", "browser", "web"],
    formats: ["sqlite"],
    tools: [
      "rea_js_deobfuscate", "rea_electron_fuses", "rea_electron_ipc", "rea_electron_window",
      "rea_js_bundle", "rea_js_sourcemap", "rea_js_require", "rea_js_export_shape",
      "rea_sqlite_snapshot", "rea_sqlite_query", "rea_pcap_streams_ja3", "rea_pcap_packets",
      "rea_protobuf_wire_decode", "rea_protocol_infer", "rea_browser_har_import", "rea_browser_caps",
    ],
  },
  {
    id: "unpack-malware",
    title: "Packer, Entropy, Unpack & Malware Triage Expert",
    summary: "20+ static packers/protectors, sliding-window entropy, UPX unpack, OEP hunt, YARA-X/YARA-Lite scanning, IOC strings, FLOSS.",
    keywords: ["packer", "packed", "upx", "themida", "vmprotect", "vmp", "entropy", "entropi", "unpack", "oep", "malware", "zararli", "yara", "imphash", "fuzzy", "capa", "att&ck", "mitre", "api hash", "ror13", "emulate", "ioc", "strings", "obfuscated", "findcrypt", "crypto", "aes", "chacha", "sbox", "anti-debug", "anti-vm", "anti-frida", "xor", "stack string", "deobfuscate"],
    formats: ["pe", "elf"],
    tools: [
      "rea_capability_matrix", "rea_api_hash_emu", "rea_hook_yara_synth",
      "rea_packer_identify", "rea_crypto_constants", "rea_anti_analysis_scan", "rea_string_deobfuscate",
      "rea_byte_entropy", "rea_upx_info", "rea_upx_unpack",
      "rea_unpack_try", "rea_unpack_hunt", "rea_yara_scan", "rea_file_strings",
      "rea_legacy_native_inspect", "rea_pro_bridges_caps",
    ],
  },
  {
    id: "live-debug-session",
    title: "Live Debugging, Frida & Radare2 Session Expert (VM/CI Only)",
    summary: "Interactive Conduit radare2/x64dbg/LLDB/GDB sessions, Frida API/Stalker tracing, r2 ESIL/callgraph, live process memory read/scan/write.",
    keywords: ["frida", "stalker", "hook", "debug", "debugger", "breakpoint", "registers", "x64dbg", "lldb", "gdb", "radare2", "r2", "esil", "session", "memory", "bellek", "pointer scan"],
    tools: [
      "rea_frida_api", "rea_frida_stalker", "rea_frida_pause", "rea_frida_resume",
      "rea_r2_callgraph", "rea_r2_esil", "rea_r2_debug",
      "rea_mem_regions", "rea_mem_modules", "rea_mem_read", "rea_mem_scan", "rea_mem_pointers", "rea_mem_write",
    ],
  },
];

function normText(s: string): string {
  return s
    .toLowerCase()
    .replace(/ğ/g, "g").replace(/ü/g, "u").replace(/ş/g, "s")
    .replace(/ı/g, "i").replace(/ö/g, "o").replace(/ç/g, "c")
    .replace(/[^a-z0-9._\-\s/]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function sniffExpertFormat(targetPath?: string): string | null {
  if (!targetPath || !targetPath.trim()) return null;
  const trimmed = targetPath.trim();
  if (/^0x[0-9a-fA-F]{6,}$/.test(trimmed)) return "web3";
  if (!fs.existsSync(trimmed)) return null;
  const st = fs.statSync(trimmed);
  if (st.isDirectory()) return "dir";
  const ext = path.extname(trimmed).toLowerCase();
  if (ext === ".dmp") return "dmp";
  if (ext === ".evtx") return "evtx";
  if (ext === ".whl") return "whl";
  if ([".onnx", ".ort", ".gguf", ".pkl", ".safetensors", ".pt", ".pth"].includes(ext)) return "onnx";
  if ([".sqsh", ".trx", ".ota", ".bit", ".cpio", ".dtb", ".fd", ".fv"].includes(ext)) return "firmware";
  if ([".pak", ".pbp", ".sfo"].includes(ext)) return "game";
  if ([".sqlite", ".db"].includes(ext)) return "sqlite";
  if (ext === ".apk") return "apk";
  const s = sniffFile(trimmed);
  return s.tip !== "bilinmiyor" ? s.tip : null;
}

export interface ExpertGateInput {
  intent?: string;
  path?: string;
  experts?: string[];
  top_k?: number;
}

export function routeMoeExperts(
  input: ExpertGateInput,
  toolDescriptions: ReadonlyMap<string, string>,
  toolInputKeys: ReadonlyMap<string, readonly string[]>,
) {
  const topK = Math.max(1, Math.min(4, Math.trunc(input.top_k ?? 2)));
  const byId = new Map(MOE_EXPERTS.map((e) => [e.id, e]));

  let selected: Array<{ expert: ExpertPack; score: number; matched: string[] }> = [];

  if (Array.isArray(input.experts) && input.experts.length > 0) {
    for (const id of input.experts.slice(0, 4)) {
      const exp = byId.get(id.trim());
      if (exp) selected.push({ expert: exp, score: 100, matched: ["explicit_expert"] });
    }
    if (selected.length === 0) {
      return {
        ok: false as const,
        code: "invalid_argument" as const,
        reason: `Unknown expert ID(s). Available experts: ${MOE_EXPERTS.map((e) => e.id).join(", ")}`,
      };
    }
  } else {
    const q = normText(input.intent ?? "");
    const tokens = q.split(" ").filter((t) => t.length >= 2);
    const fmt = sniffExpertFormat(input.path);

    selected = MOE_EXPERTS.map((expert) => {
      let score = 0;
      const matched: string[] = [];
      for (const kw of expert.keywords) {
        const kNorm = normText(kw);
        if (!kNorm) continue;
        if (q && q.includes(kNorm)) {
          score += kNorm.includes(" ") ? 30 : 20;
          matched.push(kw);
        } else if (tokens.length > 0) {
          for (const tok of tokens) {
            if (tok.length >= 4 && kNorm.length >= 4 && (tok.startsWith(kNorm) || kNorm.startsWith(tok))) {
              score += 10;
              matched.push(kw);
              break;
            }
          }
        }
      }
      if (fmt && expert.formats?.includes(fmt)) {
        score += 25;
        matched.push(`format:${fmt}`);
      }
      return { expert, score, matched: [...new Set(matched)] };
    })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || (a.expert.id < b.expert.id ? -1 : 1))
      .slice(0, topK);

    // Default fallback experts if nothing matched
    if (selected.length === 0) {
      selected = [
        { expert: byId.get("pe-windows")!, score: 5, matched: ["default"] },
        { expert: byId.get("unpack-malware")!, score: 5, matched: ["default"] },
      ].slice(0, topK);
    }
  }

  const seenTools = new Set<string>();
  const activeTools: Array<{ name: string; expert: string; args: readonly string[]; description: string }> = [];
  for (const { expert } of selected) {
    for (const tName of expert.tools) {
      if (seenTools.has(tName)) continue;
      seenTools.add(tName);
      activeTools.push({
        name: tName,
        expert: expert.id,
        args: toolInputKeys.get(tName) ?? [],
        description: (toolDescriptions.get(tName) ?? "").slice(0, 140),
      });
    }
  }

  return {
    ok: true as const,
    tool: "rea_expert_gate" as const,
    summary: `MoE Gate activated Top-${selected.length} expert(s): [${selected.map((s) => s.expert.id).join(", ")}] -> ${activeTools.length} tools ready via rea_expert_run.`,
    details: {
      total_experts_in_pool: MOE_EXPERTS.length,
      activated_experts: selected.map(({ expert, score, matched }) => ({
        id: expert.id,
        title: expert.title,
        score,
        matched,
        tool_count: expert.tools.length,
      })),
      active_tools: activeTools,
      how_to_invoke: "Call rea_expert_run({ tool: '<tool_name>', arguments: { ... } }) to execute any active expert tool without bloating tools/list.",
      all_expert_ids: MOE_EXPERTS.map((e) => e.id),
    },
  };
}

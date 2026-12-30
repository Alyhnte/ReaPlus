// server/moeRouter.ts:
// Mixture-of-Experts (MoE-MCP) Gating Network for ReaPlus.
// Mirrors Qwen-style Sparse MoE:
//   - Shared Expert (always active in REA_TOOLSETS=moe): 8 core tools (~9 KB / ~2.2K tokens/turn)
//   - Domain experts that together list EVERY tool of the server, conduit tools included
//     (tests/routing-coverage.test.mjs fails when a new tool belongs to no pack)
//   - Top-K Gating (`reaplus_expert_gate`) returns ONLY the active expert tool schemas for the task,
//     and `reaplus_expert_run` executes any expert tool through the full security/recovery/spillover pipeline.
import fs from "node:fs";
import path from "node:path";
import { sniffFile } from "../facade/sniff.js";

export const MOE_ROUTER_TOOLS = ["reaplus_expert_gate", "reaplus_expert_run"] as const;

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
      "reaplus_pe_exports", "reaplus_pe_functions", "reaplus_pe_resources_extract", "reaplus_authenticode_verify", "reaplus_pdb_indir", "reaplus_pdb_symbols", "reaplus_pyinstaller_extract", "reaplus_binary_gadgets", "reaplus_dos_mz", "reaplus_dos_int21", "reaplus_dos_com", "reaplus_dos_psp", "reaplus_typedef_oner",
      "reaplus_pe_info", "reaplus_pe_imports", "reaplus_pe_sections", "reaplus_pe_overlay", "reaplus_pe_deep",
      "reaplus_binary_hardening", "reaplus_packer_identify", "reaplus_toolchain_identify", "reaplus_legacy_native_inspect",
      "reaplus_pdb_yolu", "reaplus_file_strings", "reaplus_raw_bytes_inspect",
      "reaplus_crypto_constants", "reaplus_anti_analysis_scan", "reaplus_string_deobfuscate",
      "reaplus_capability_matrix", "reaplus_patch_diff", "reaplus_api_hash_emu", "reaplus_hook_yara_synth",
    ],
  },
  {
    id: "elf-linux",
    title: "Linux ELF, Go & Rust Binary Expert",
    summary: "ELF notes, build-id, CET/BTI/PAC, RPATH, hardening, pwn layout/gadgets, DWARF, Go buildinfo/funclines, Rust cargo-auditable/UniFFI.",
    keywords: ["elf", "linux", "so", "shared library", "build-id", "rpath", "dwarf", "golang", "go", "rust", "cargo", "uniffi", "pwn", "pie", "relro", "nx", "hardening"],
    formats: ["elf"],
    tools: [
      "reaplus_go_module", "reaplus_go_version", "reaplus_binary_gadgets", "reaplus_mips_funcs", "reaplus_mips_psp_profile",
      "reaplus_elf_deep", "reaplus_pwn_elf_layout", "reaplus_pwn_gadgets", "reaplus_binary_hardening",
      "reaplus_toolchain_identify", "reaplus_dwarf_ozet", "reaplus_go_buildinfo", "reaplus_go_funclines",
      "reaplus_go_goresym", "reaplus_file_strings",
      "reaplus_crypto_constants", "reaplus_anti_analysis_scan", "reaplus_string_deobfuscate",
      "reaplus_capability_matrix", "reaplus_patch_diff", "reaplus_hook_yara_synth",
    ],
  },
  {
    id: "apple-macho",
    title: "macOS / iOS Mach-O & Apple Bundle Expert",
    summary: "Mach-O headers, load commands, function starts, ObjC/Swift metadata, plists, .app bundles, .pkg installers.",
    keywords: ["macho", "mach-o", "macos", "ios", "apple", "dylib", "objc", "swift", "plist", "app bundle", "pkg", "otool"],
    formats: ["macho"],
    tools: [
      "reaplus_apple_macho", "reaplus_macho_otool", "reaplus_aot_objc", "reaplus_aot_swift", "reaplus_hap_liste", "reaplus_hap_manifest",
      "reaplus_macho_info", "reaplus_macho_loads", "reaplus_macho_function_starts", "reaplus_macho_objc",
      "reaplus_macho_classdump", "reaplus_apple_plist", "reaplus_apple_bundle", "reaplus_ipa_inspect", "reaplus_pkg_inspect",
      "reaplus_binary_hardening", "reaplus_toolchain_identify",
    ],
  },
  {
    id: "android-apk",
    title: "Android APK, DEX/JADX, Apktool & Flutter Expert",
    summary: "Zero-Java AXML/ARSC, v1-v3.1 signatures, JADX full/class/method/xrefs decompilation, apktool decode/resources, JNI, Flutter snapshots, .ab/bugreport.",
    keywords: ["android", "apk", "dex", "jadx", "apktool", "manifest", "axml", "arsc", "permissions", "izin", "smali", "jni", "flutter", "dart", "bugreport", "ab backup"],
    formats: ["apk", "dex"],
    tools: [
      "reaplus_jadx_methods", "reaplus_apktool_info", "reaplus_apktool_build", "reaplus_apktool_framework", "reaplus_apktool_caps", "reaplus_flutter_payload", "reaplus_flutter_blutter", "reaplus_flutter_aot_header", "reaplus_jeb_sorgu", "reaplus_jeb_units",
      "reaplus_android_axml_inspect", "reaplus_android_jni_map", "reaplus_apk_signature", "reaplus_apk_splits",
      "reaplus_dex_search", "reaplus_android_manifest_audit", "reaplus_apk_diff", "reaplus_archive_extract",
      "reaplus_jadx_manifest", "reaplus_jadx_classes", "reaplus_jadx_full", "reaplus_jadx_decompile",
      "reaplus_jadx_xrefs", "reaplus_jadx_class_view", "reaplus_jadx_method_view", "reaplus_jadx_read",
      "reaplus_android_jni", "reaplus_apktool_decode", "reaplus_apktool_resources",
      "reaplus_flutter_scan", "reaplus_flutter_snapshot", "reaplus_android_forensics_inspect",
      "reaplus_anti_analysis_scan", "reaplus_capability_matrix", "reaplus_hook_yara_synth", "reaplus_project_cache",
    ],
  },
  {
    id: "android-device",
    title: "Android Live Device (ADB) Expert",
    summary: "Connected ADB devices, installed packages, logcat, pull, screenshot, dynamic recipes.",
    keywords: ["adb", "device", "emulator", "logcat", "screencap", "install apk", "pull", "cihaz"],
    tools: [
      "reaplus_adb_devices", "reaplus_adb_packages", "reaplus_adb_app_info", "reaplus_adb_ls", "reaplus_adb_pull",
      "reaplus_adb_logcat", "reaplus_adb_screencap", "reaplus_adb_install",
      "reaplus_android_dinamik_recete", "reaplus_android_recete_dogrula",
    ],
  },
  {
    id: "decompile-native",
    title: "Native Decompiler & Binary Diff Expert (Ghidra / Cutter / BinDiff)",
    summary: "Headless Ghidra decompile/funcs/xrefs/batch/vt, Cutter/Rizin funcs/decompile/disasm, binary diff, FLOSS/Unicorn/Binja bridges.",
    keywords: ["ghidra", "cutter", "rizin", "decompile", "pseudocode", "xrefs", "disasm", "bindiff", "diff", "patch", "yama", "floss", "unicorn", "binary ninja", "kb", "knowledge base", "annotate", "rename", "export ida", "export ghidra", "cache"],
    formats: ["pe", "elf", "macho"],
    tools: [
      "reaplus_ghidra_strings", "reaplus_ghidra_trace", "reaplus_ghidra_apply_signature", "reaplus_ghidra_define_type", "reaplus_ghidra_rename_comment", "reaplus_cutter_strings", "reaplus_cutter_caps", "reaplus_kuna_caps", "reaplus_kuna_selection", "reaplus_ida_hexrays_caps", "reaplus_ida_idb", "reaplus_ida_flirt", "reaplus_hopper_istek", "reaplus_hopper_tara", "reaplus_recon_funcs", "reaplus_recon_harness", "reaplus_recon_tag", "reaplus_diff_match", "reaplus_diff_summary", "reaplus_typedef_oner", "open_target", "close_target", "static_info", "disassemble", "get_cfg", "xrefs", "strings", "dump",
      "reaplus_ghidra_analyze", "reaplus_ghidra_funcs", "reaplus_ghidra_decompile", "reaplus_ghidra_xrefs",
      "reaplus_ghidra_disasm", "reaplus_ghidra_vt", "reaplus_ghidra_batch_decompile",
      "reaplus_cutter_funcs", "reaplus_cutter_decompile", "reaplus_cutter_disasm", "reaplus_cutter_xrefs",
      "reaplus_bindiff_fonksiyonlar", "reaplus_bindiff_karsilastir", "reaplus_patch_diff", "reaplus_pro_bridges_caps",
      "reaplus_kb_annotate", "reaplus_kb_export", "reaplus_project_cache",
    ],
  },
  {
    id: "dotnet-managed",
    title: ".NET / CLR / ILSpy / Unity IL2CPP Expert",
    summary: ".NET metadata, CIL methods, ILSpy C# decompile, NativeAOT detection, Unity IL2CPP metadata & method dump.",
    keywords: ["dotnet", ".net", "csharp", "c#", "cil", "ilspy", "il2cpp", "clr", "managed", "nativeaot", "assembly"],
    formats: ["pe"],
    tools: [
      "reaplus_managed_import",
      "reaplus_dotnet_cil_inspect", "reaplus_dotnet_metadata", "reaplus_dotnet_cil", "reaplus_ilspy_decompile",
      "reaplus_il2cpp_metadata", "reaplus_il2cpp_dump", "reaplus_il2cpp_methods",
      "reaplus_aot_detect", "reaplus_aot_profile", "reaplus_managed_compare", "reaplus_managed_verify",
    ],
  },
  {
    id: "firmware-hw",
    title: "Firmware, BIOS/UEFI, SPI Flash & Hardware MMIO Expert",
    summary: "SquashFS, cpio/initramfs, Intel SPI IFD (ME lock), Coreboot FMAP/CBFS, TRX, Zigbee/Matter OTA, FPGA, UEFI FV/NVRAM, DTB, ARM64/CMSIS-SVD MMIO.",
    keywords: ["firmware", "bios", "uefi", "spi", "ifd", "me lock", "me kilidi", "squashfs", "cpio", "initramfs", "coreboot", "cbfs", "fmap", "trx", "zigbee", "matter", "ota", "fpga", "xilinx", "ice40", "dtb", "devicetree", "mmio", "svd", "mcu", "iot", "router", "nvram"],
    formats: ["firmware"],
    tools: [
      "reaplus_firmware_handoff", "reaplus_dos_int21",
      "reaplus_firmware_fs_inspect", "reaplus_firmware_mmio_scan", "reaplus_uefi_inspect", "reaplus_uefi_extract",
      "reaplus_uefi_nvram_inspect", "reaplus_devicetree_inspect", "reaplus_fwimage_inspect",
      "reaplus_firmware_extract", "reaplus_firmware_caps", "reaplus_raw_bytes_inspect",
    ],
  },
  {
    id: "ml-supply-chain",
    title: "ML Model Safety & Software Supply-Chain Expert",
    summary: "GGUF/Safetensors/Pickle RCE/ONNX/ORT audit, Python .whl RECORD SHA-256 & PyInstaller, .deb/.pkg/.vsix/OCI, secret/release exposure, YARA.",
    keywords: ["ml", "model", "ai", "pickle", "pkl", "pytorch", "gguf", "safetensors", "onnx", "ort", "wheel", "whl", "pip", "pyinstaller", "deb", "vsix", "oci", "docker", "supply chain", "tedarik", "secret", "leak", "sizinti", "release"],
    formats: ["onnx", "whl", "dir"],
    tools: [
      "reaplus_v8cache_inspect", "reaplus_scan_repo_paralel",
      "reaplus_model_inspect", "reaplus_wheel_inspect", "reaplus_deb_inspect", "reaplus_pkg_inspect",
      "reaplus_vsix_inspect", "reaplus_oci_inspect", "reaplus_release_exposure", "reaplus_yara_scan",
      "reaplus_pyc_inspect", "reaplus_scan_repo",
    ],
  },
  {
    id: "crash-forensics",
    title: "Crash Dump, Event Log & Forensics Expert",
    summary: "Windows Minidump (.dmp MDMP), Windows EVTX, Linux auditd, Android .ab/bugreport, crash timelines, filesystem snapshots.",
    keywords: ["minidump", "dmp", "mdmp", "crash", "bsod", "cokme", "evtx", "event log", "sysmon", "auditd", "forensics", "adli", "snapshot", "timeline", "bugreport"],
    formats: ["dmp", "evtx"],
    tools: [
      "reaplus_crash_append", "reaplus_evtx_inspect", "reaplus_registry_hive_inspect", "reaplus_prefetch_lnk_inspect", "reaplus_sigma_scan", "reaplus_timeline_merge", "reaplus_dump_triage", "reaplus_case", "reaplus_ioc_export", "reaplus_dosya_izi", "reaplus_registry_izi", "reaplus_behavior_full", "reaplus_fs_diff", "reaplus_evidence_markdown", "reaplus_ttd_info",
      "reaplus_minidump_inspect", "reaplus_evtx_inspect", "reaplus_auditlog_inspect",
      "reaplus_crash_kayit_parse", "reaplus_crash_ozet", "reaplus_crash_timeline", "reaplus_crash_hint",
      "reaplus_android_forensics_inspect", "reaplus_behavior_timeline", "reaplus_fs_snapshot",
      "reaplus_mem_dump_info", "reaplus_mem_dump_scan",
    ],
  },
  {
    id: "web3-game",
    title: "Web3 (EVM / Solana), Game Archives & VM Bytecode Expert",
    summary: "Solana sBPF ELF, EVM EIP-1167/ERC-1967/CBOR/disasm, WASM, Unreal .pak, UnityFS/Addressables, PSP PBP/SFO, GPU DDS/KTX2/GLB, Console ROMs, Erlang BEAM.",
    keywords: ["web3", "evm", "solidity", "smart contract", "proxy", "solana", "sbpf", "anchor", "wasm", "webassembly", "unreal", "unity", "unityfs", "addressables", "pak", "psp", "pbp", "sfo", "game", "oyun", "rom", "gpu", "dds", "glb", "beam", "erlang", "elixir"],
    formats: ["web3", "game", "wasm"],
    tools: [
      "reaplus_web3_deep_inspect", "reaplus_evm_disasm", "reaplus_evm_stats", "reaplus_evm_selectors", "reaplus_evm_selector",
      "reaplus_wasm_sections", "reaplus_wasm_imports", "reaplus_wasm_exports", "reaplus_wasm_decode",
      "reaplus_game_archive_inspect", "reaplus_gpu_header_inspect", "reaplus_rom_inspect", "reaplus_beam_inspect",
    ],
  },
  {
    id: "web-electron-db",
    title: "Web, Electron, JavaScript, SQLite & Network Expert",
    summary: "Electron fuses/IPC/windows, JS bundles/sourcemaps/exports, SQLite schema/read-only queries, PCAP packets, HAR captures, browser automation.",
    keywords: ["electron", "asar", "fuse", "ipc", "javascript", "js", "deobfuscate", "sourcemap", "vlq", "bundle", "sqlite", "database", "veritabani", "sql", "pcap", "pcapng", "ja3", "sni", "tcp stream", "protobuf", "grpc", "har", "network", "browser", "web"],
    formats: ["sqlite"],
    tools: [
      "reaplus_net_capture", "reaplus_pcap_oku", "reaplus_browser_nav", "reaplus_browser_click", "reaplus_browser_shot", "reaplus_browser_targets", "reaplus_browser_compare", "reaplus_browser_scenario", "reaplus_storage_dump", "reaplus_console_yakala", "reaplus_js_runtime_observe", "reaplus_js_source_bundle",
      "reaplus_js_deobfuscate", "reaplus_electron_fuses", "reaplus_electron_ipc", "reaplus_electron_window",
      "reaplus_js_bundle", "reaplus_js_sourcemap", "reaplus_js_require", "reaplus_js_export_shape",
      "reaplus_sqlite_snapshot", "reaplus_sqlite_query", "reaplus_pcap_streams_ja3", "reaplus_pcap_packets",
      "reaplus_protobuf_wire_decode", "reaplus_protocol_infer", "reaplus_browser_har_import", "reaplus_browser_caps", "reaplus_asar_extract", "reaplus_har_endpoint_map",
    ],
  },
  {
    id: "unpack-malware",
    title: "Packer, Entropy, Unpack & Malware Triage Expert",
    summary: "20+ static packers/protectors, sliding-window entropy, UPX unpack, OEP hunt, YARA-X/YARA-Lite scanning, IOC strings, FLOSS.",
    keywords: ["packer", "packed", "upx", "themida", "vmprotect", "vmp", "entropy", "entropi", "unpack", "oep", "malware", "zararli", "yara", "imphash", "fuzzy", "capa", "att&ck", "mitre", "api hash", "ror13", "emulate", "ioc", "strings", "obfuscated", "findcrypt", "crypto", "aes", "chacha", "sbox", "anti-debug", "anti-vm", "anti-frida", "xor", "stack string", "deobfuscate"],
    formats: ["pe", "elf"],
    tools: [
      "reaplus_capability_matrix", "reaplus_api_hash_emu", "reaplus_hook_yara_synth",
      "reaplus_packer_identify", "reaplus_crypto_constants", "reaplus_anti_analysis_scan", "reaplus_string_deobfuscate",
      "reaplus_byte_entropy", "reaplus_upx_info", "reaplus_upx_unpack",
      "reaplus_unpack_try", "reaplus_unpack_hunt", "reaplus_yara_scan", "reaplus_file_strings",
      "reaplus_legacy_native_inspect", "reaplus_pro_bridges_caps",
    ],
  },
  {
    id: "live-debug-session",
    title: "Live Debugging, Frida & Radare2 Session Expert (VM/CI Only)",
    summary: "Interactive Conduit radare2/x64dbg/LLDB/GDB sessions, Frida API/Stalker tracing, r2 ESIL/callgraph, live process memory read/scan/write.",
    keywords: ["frida", "stalker", "hook", "debug", "debugger", "breakpoint", "registers", "x64dbg", "lldb", "gdb", "radare2", "r2", "esil", "session", "memory", "bellek", "pointer scan"],
    tools: [
      "reaplus_frida_step", "reaplus_frida_cond", "reaplus_lldb_script", "reaplus_ttd_info", "reaplus_process_run", "reaplus_process_compare", "reaplus_process_caps", "session_open", "session_close", "session_list", "events_pull", "debug_open", "debug_attach", "debug_close", "debug_state", "debug_breakpoint", "debug_continue", "debug_wait", "debug_modules", "debug_watch", "debug_step", "debug_pause", "debug_registers", "debug_callstack", "debug_memory", "debug_code", "debug_thread", "debug_plugin", "debug_time",
      "reaplus_frida_api", "reaplus_frida_stalker", "reaplus_frida_pause", "reaplus_frida_resume", "reaplus_frida_hook",
      "reaplus_r2_callgraph", "reaplus_r2_esil", "reaplus_r2_debug",
      "reaplus_mem_regions", "reaplus_mem_modules", "reaplus_mem_read", "reaplus_mem_scan", "reaplus_mem_pointers", "reaplus_mem_write",
      "reaplus_process_list", "reaplus_mem_resolve", "reaplus_mem_scan_diff", "reaplus_mem_dump_create",
    ],
  },
  {
    id: "fuzz-symbolic",
    title: "Fuzzing, Symbolic Execution & Harness Expert",
    summary: "angr exploration, AFL++ fuzzing, LLDB scripts, TTD queries, recon harnesses and crash triage of what they find.",
    keywords: ["fuzz", "fuzzing", "afl", "angr", "symbolic", "sembolik", "harness", "seed", "path explosion", "ttd", "time travel"],
    tools: [
      "reaplus_angr_explore", "reaplus_afl_fuzz", "reaplus_lldb_script", "reaplus_ttd_info", "reaplus_recon_harness", "reaplus_crash_kayit_parse", "reaplus_crash_hint", "reaplus_yara_scan",
    ],
  },
  {
    id: "research-evidence",
    title: "Research Workflow, Evidence & Reporting Expert",
    summary: "Autopilot and investigation plans, cases, evidence bundles, obligation ledgers, coverage/readiness, IOC export, guided workflows, stored artifacts.",
    keywords: ["investigate", "autopilot", "sorusturma", "evidence", "kanit", "obligation", "readiness", "coverage", "report", "rapor", "case", "vaka", "ioc", "stix", "workflow", "is akisi", "artifact", "settings"],
    tools: [
      "reaplus_autopilot", "reaplus_investigate", "reaplus_case", "reaplus_evidence_bundle", "reaplus_evidence_verify", "reaplus_evidence_markdown", "reaplus_ioc_export", "reaplus_obligation_ledger", "reaplus_obligation_advance", "reaplus_obligation_verify", "reaplus_obligation_close", "reaplus_obligation_summary", "reaplus_app_graph", "reaplus_session_snapshot", "reaplus_readiness", "reaplus_coverage", "reaplus_release_exposure", "reaplus_analysis_settings", "reaplus_analysis_settings_validate", "reaplus_guided_workflows", "reaplus_artifact_query", "reaplus_scan_repo", "reaplus_scan_repo_paralel", "reaplus_route_intent",
    ],
  },
  {
    id: "setup-meta",
    title: "Server Setup, Discovery & Routing Expert",
    summary: "Which engines are installed, how to configure them, file type sniffing, tool routing and health.",
    keywords: ["doctor", "install", "kurulum", "config", "yapilandirma", "setup", "engine", "motor", "missing", "which tool", "hangi arac", "health", "prerequisites"],
    tools: [
      "reaplus_doctor_probe", "reaplus_config_suggest", "reaplus_missing_reason", "reaplus_fallback", "reaplus_best_motor", "reaplus_sniff", "reaplus_wasm_validate", "reaplus_route_intent", "reaplus_expert_gate", "reaplus_expert_run", "health", "explain", "prerequisites",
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
    tool: "reaplus_expert_gate" as const,
    summary: `MoE Gate activated Top-${selected.length} expert(s): [${selected.map((s) => s.expert.id).join(", ")}] -> ${activeTools.length} tools ready via reaplus_expert_run.`,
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
      how_to_invoke: "Call reaplus_expert_run({ tool: '<tool_name>', arguments: { ... } }) to execute any active expert tool without bloating tools/list.",
      all_expert_ids: MOE_EXPERTS.map((e) => e.id),
    },
  };
}

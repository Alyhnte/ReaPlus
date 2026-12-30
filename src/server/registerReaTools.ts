// rea-plus merkezi rea kayıtları: TÜMÜ gerçek bağlı (hopper/ida/jeb hariç kapılı).
// Conduit 30 ismi donduruldu; rea kökenliler qualifyReaTool ile korunur.
import { sniffFile } from "../facade/sniff.js";
import { readFileSync, statSync } from "node:fs";
import { CONDUIT_CATALOG, capturedConduitTools } from "./conduitCatalog.js";
import { readArtifact } from "./artifactStore.js";
import { reaplus_registry_hive_inspect } from "../rea-domains/forensics/registryHive.js";
import { reaplus_prefetch_lnk_inspect } from "../rea-domains/forensics/shellArtifacts.js";
import { reaplus_sigma_scan } from "../rea-domains/forensics/sigma.js";
import { reaplus_timeline_merge } from "../rea-domains/forensics/timelineMerge.js";
import { reaplus_dump_triage } from "../rea-domains/forensics/dumpTriage.js";
import { reaplus_ioc_export } from "../rea-domains/forensics/iocExport.js";
import { reaplus_case } from "../facade/caseFile.js";
import { installedEngines, isInstalled, reaplus_doctor_probe } from "../facade/doctorProbe.js";
import type { JSONObject, McpServer, ServerContext } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { assertNoCollision, qualifyReaTool } from "../facade/toolNamespace.js";
import { sniffBytes } from "../facade/sniff.js";
import { bestMotor, MOTORLAR } from "../facade/confidence.js";
import { resolveChain } from "../facade/fallback.js";
import { missingReason } from "../facade/missingReasons.js";
import { suggestConfig } from "../facade/configSuggest.js";
import { reaplus_evm_selector, reaplus_wasm_exports, reaplus_wasm_decode } from "../rea-domains/wasm-evm/WasmEvmBridge.js";
import { reaplus_wasm_validate, reaplus_evm_disasm } from "../rea-domains/wasm-evm/EvmTools.js";
import { reaplus_cutter_funcs, reaplus_cutter_disasm, reaplus_cutter_xrefs, reaplus_cutter_strings, reaplus_cutter_decompile, reaplus_cutter_caps } from "../rea-domains/cutter/CutterBridge.js";
import { reaplus_ghidra_analyze, reaplus_ghidra_funcs, reaplus_ghidra_decompile, reaplus_ghidra_xrefs, reaplus_ghidra_strings, reaplus_ghidra_disasm, reaplus_ghidra_vt, reaplus_ghidra_trace, reaplus_ghidra_apply_signature, reaplus_ghidra_define_type, reaplus_ghidra_batch_decompile } from "../rea-domains/ghidra/GhidraBridge.js";
import { reaplus_android_jni } from "../rea-domains/android/JadxBridge.js";
import { reaplus_jadx_manifest, reaplus_jadx_classes, reaplus_jadx_decompile, reaplus_jadx_full, reaplus_jadx_full_async, reaplus_jadx_methods, reaplus_jadx_xrefs, reaplus_jadx_read, reaplus_jadx_class_view, reaplus_jadx_method_view } from "../rea-domains/android/JadxBridge.js";
import { reaplus_apktool_decode, reaplus_apktool_info, reaplus_apktool_build, reaplus_apktool_framework, reaplus_apktool_caps, reaplus_apktool_resources } from "../rea-domains/android/ApktoolBridge.js";
import { reaplus_adb_devices, reaplus_adb_packages, reaplus_adb_install, reaplus_adb_logcat, reaplus_adb_screencap, reaplus_adb_ls } from "../rea-domains/android/AdbBridge.js";
import { reaplus_adb_pull } from "../rea-domains/android/AdbPull.js";
import { reaplus_apk_splits } from "../rea-domains/android/ApkSplits.js";
import { reaplus_electron_fuses } from "../rea-domains/electron/ElectronFuses.js";
import { reaplus_electron_ipc } from "../rea-domains/electron/ElectronIpc.js";
import { reaplus_electron_window } from "../rea-domains/electron/ElectronWindow.js";
import { reaplus_sqlite_snapshot, reaplus_sqlite_query } from "../rea-domains/sqlite/SqliteSnapshot.js";
import { reaplus_binary_hardening, reaplus_byte_entropy, reaplus_file_strings, reaplus_toolchain_identify, reaplus_pe_deep, reaplus_elf_deep } from "../rea-domains/binary-intel/BinaryIntel.js";
import { reaplus_apk_signature, reaplus_model_inspect, reaplus_wheel_inspect, reaplus_evtx_inspect, reaplus_yara_scan } from "../rea-domains/forensics/ForensicsIntel.js";
import { reaplus_minidump_inspect_native, reaplus_packer_identify, reaplus_legacy_native_inspect, reaplus_raw_bytes_inspect } from "../rea-domains/nextgen/WindowsNativeNext.js";
import { reaplus_android_axml_inspect, reaplus_android_forensics_inspect, reaplus_evidence_markdown } from "../rea-domains/nextgen/AndroidMobileNext.js";
import { reaFirmwareFsInspect, reaFirmwareMmioScan } from "../rea-domains/nextgen/FirmwareHardwareNext.js";
import { reaWeb3DeepInspect, reaGameArchiveInspect, reaProBridgesCaps } from "../rea-domains/nextgen/Web3GameProvidersNext.js";
import { reaplus_deb_inspect, reaplus_pkg_inspect } from "../rea-domains/artifact/DebPkgTools.js";
import { reaplus_vsix_inspect, reaplus_oci_inspect } from "../rea-domains/artifact/VsixOciTools.js";
import { reaplus_uefi_inspect, reaplus_uefi_extract, reaplus_uefi_nvram_inspect } from "../rea-domains/artifact/UefiTools.js";
import { reaplus_gpu_header_inspect, reaplus_beam_inspect, reaplus_pyc_inspect, reaplus_v8cache_inspect } from "../rea-domains/artifact/HeaderTools.js";
import { reaplus_rom_inspect, reaplus_auditlog_inspect, reaplus_devicetree_inspect, reaplus_fwimage_inspect } from "../rea-domains/artifact/FirmwareImageTools.js";
import { angrExplore, aflFuzz, lldbScript, ttdInfo } from "../rea-domains/research/ExternalEngines.js";
import { agirMi, isciIleKos } from "./heavyRunner.js";
import { reaplus_dotnet_metadata, reaplus_dotnet_cil, reaplus_il2cpp_metadata, reaplus_il2cpp_dump, reaplus_il2cpp_methods } from "../rea-domains/dotnet/ManagedInspector.js";
import { reaplus_r2_callgraph, reaplus_r2_esil, reaplus_r2_debug } from "../rea-domains/r2plus/R2Plus.js";
import { reaplus_frida_pause, reaplus_frida_resume, reaplus_frida_step, reaplus_frida_cond, reaplus_frida_stalker } from "../rea-domains/frida-plus/FridaPlus.js";
import { reaplus_frida_api, reaplus_frida_hook, HOOK_TYPES } from "../rea-domains/frida-plus/ApiTracer.js";
import { reaplus_upx_info, reaplus_upx_unpack, reaplus_ilspy_decompile, reaplus_unpack_try } from "../rea-domains/unpack/Unpack.js";
import { reaplus_unpack_hunt } from "../rea-domains/unpack/UnpackHunt.js";
import { reaplus_net_capture } from "../rea-domains/behavior/NetCapture.js";
import { reaplus_behavior_timeline } from "../rea-domains/behavior/BehaviorTimeline.js";
import { reaplus_browser_scenario, reaplus_browser_har_import, reaplus_browser_caps, reaplus_browser_nav, reaplus_browser_click, reaplus_browser_shot, reaplus_browser_targets, reaplus_browser_compare } from "../rea-domains/firmware-browser/BrowserBridge.js";
import { reaplus_process_run_async, reaplus_process_compare, reaplus_process_caps } from "../rea-domains/firmware-browser/ProcessCapture.js";
import { pilotContextFromCtx, onAbort, toolStageProgress } from "./progress.js";
import { reaplus_js_sourcemap, reaplus_js_bundle, reaplus_js_runtime_observe, reaplus_js_source_bundle } from "../rea-domains/javascript/JsAnalyzer.js";
import { registry, sessionSnapshot, SessionExpiredError, SessionNotFoundError } from "../conduit-core/registry.js";
import { reaplus_diff_match, reaplus_diff_summary } from "../rea-domains/javascript/BinaryDiff.js";
import { reaplus_recon_funcs, reaplus_recon_harness, reaplus_recon_tag } from "../rea-domains/javascript/ReconHarness.js";
import { reaplus_crash_append, reaplus_crash_timeline, reaplus_crash_hint } from "../rea-domains/wasm-evm/CrashTimeline.js";
import { reaplus_dos_mz, reaplus_dos_int21, reaplus_mips_funcs, reaplus_mips_psp_profile } from "../rea-domains/wasm-evm/DosMipsBridge.js";
import { reaplus_aot_detect, reaplus_aot_objc, reaplus_aot_swift, reaplus_aot_profile } from "../rea-domains/wasm-evm/NativeAotBridge.js";
import { reaplus_go_module, reaplus_go_version, reaplus_go_funclines, reaplus_go_goresym, reaplus_go_buildinfo, reaplus_pwn_elf_layout, reaplus_pwn_gadgets } from "../rea-domains/wasm-evm/GoPwnBridge.js";
import { reaplus_firmware_extract, reaplus_firmware_handoff, reaplus_firmware_caps } from "../rea-domains/firmware-browser/FirmwareBridge.js";
import { buildEvidenceBundle, verifyEvidenceBundleDetailed } from "../facade/evidenceBundle.js";
import { projectApplicationGraph } from "../facade/appGraph.js";
import { defaultToolInventory, discoverTools, MAX_DISCOVERY_TOOLS } from "./catalogDiscovery.js";
import { parseCatalogProfile, toolFamiliesFromEnv } from "./toolsets.js";
import { build_reconstruction_obligation_ledger, advanceObligation, verifyObligationChain, closeObligationLedger, summarizeObligationLedger } from "../facade/obligationLedger.js";
import { reaplus_flutter_scan, reaplus_flutter_payload, reaplus_flutter_snapshot, reaplus_flutter_blutter_async, reaplus_flutter_aot_header } from "../rea-domains/flutter/Flutter.js";
import { reaplus_apple_macho, reaplus_apple_plist, reaplus_apple_bundle } from "../rea-domains/apple/Apple.js";
import { reaplus_macho_info, reaplus_macho_loads, reaplus_macho_otool, reaplus_macho_objc, reaplus_macho_classdump, reaplus_macho_function_starts } from "../rea-domains/apple/MachoBridge.js";
import { reaplus_bindiff_fonksiyonlar, reaplus_bindiff_karsilastir } from "../rea-domains/diff/BinaryDiff.js";
import { reaplus_hap_liste, reaplus_hap_manifest } from "../rea-domains/harmony/Harmony.js";
import { reaplus_pe_info, reaplus_pe_imports, reaplus_pe_sections, reaplus_pe_overlay } from "../rea-domains/winpe/PeReader.js";
import { reaplus_wasm_sections, reaplus_wasm_imports } from "../rea-domains/wasm-evm/WasmInfo.js";
import { reaplus_evm_stats, reaplus_evm_selectors } from "../rea-domains/wasm-evm/EvmInfo.js";
import { reaplus_dos_com, reaplus_dos_psp } from "../rea-domains/dos/DosCom.js";
import { b64Girdi, bayt, hexGirdi, metinGirdi } from "../rea-domains/static-plus/Girdi.js";
import { reaplus_managed_compare, reaplus_managed_verify, reaplus_managed_import } from "../rea-domains/dotnet/ManagedWorkflow.js";
import { reaplus_readiness, reaplus_coverage } from "../facade/readiness.js";
import { reaplus_hopper_istek, reaplus_hopper_tara } from "../rea-domains/hopper/HopperProvider.js";
import { reaplus_ida_idb, reaplus_ida_flirt, reaplus_ida_hexrays_caps } from "../rea-domains/ida/IdaProvider.js";
import { reaplus_kuna_caps, reaplus_kuna_selection } from "../rea-domains/providers/KunaProvider.js";
import { reaplus_release_exposure } from "../rea-domains/application/ReleaseExposure.js";
import { reaplus_guided_workflows } from "../rea-domains/application/GuidedWorkflows.js";
import { reaplus_analysis_settings, reaplus_analysis_settings_validate } from "../facade/analysisSettings.js";
import { reaplus_jeb_sorgu, reaplus_jeb_units } from "../rea-domains/jeb/JebProvider.js";
import { reaplus_crash_kayit_parse, reaplus_crash_ozet } from "../rea-domains/crash/RecordedCrash.js";
import { reaplus_fs_snapshot, reaplus_fs_diff } from "../rea-domains/process/FsJournal.js";
import { reaplus_storage_dump, reaplus_console_yakala } from "../rea-domains/browser/BrowserDepth.js";
import { reaplus_js_require, reaplus_js_export_shape } from "../rea-domains/javascript/JsDepth.js";
import { reaplus_investigate } from "../facade/investigate.js";
import { reaplus_autopilot } from "../facade/autopilot.js";
import { reaplus_route_intent } from "../facade/intentRouter.js";
import { buildErrorRecovery } from "./errorRecovery.js";
import { compactToolPayload } from "./responseCompactor.js";
import { maybeSpillLargeResponse, maybeSpillPreservingShape, reaplus_artifact_query } from "./artifactStore.js";
import { routeMoeExperts } from "./moeRouter.js";
import { normalizeToolArgs } from "./argNormalizer.js";
import { reaplus_dosya_izi, reaplus_registry_izi } from "../rea-domains/behavior/FileRegProfiles.js";
import { reaplus_behavior_full } from "../rea-domains/behavior/BehaviorFull.js";
import { reaplus_behavior_run } from "../rea-domains/behavior/BehaviorRun.js";
import type { DavranışOlay } from "../rea-domains/behavior/BehaviorTimeline.js";
import type { ApiOlay } from "../rea-domains/behavior/FileRegProfiles.js";
import { reaplus_pdb_yolu, reaPdbIndirKayitHandler, REA_PDB_INDIR_ACIKLAMA } from "../rea-domains/typedef/PdbReader.js";
import { reaplus_dwarf_ozet } from "../rea-domains/typedef/DwarfReader.js";
import { reaplus_typedef_oner } from "../rea-domains/typedef/TypeSpread.js";
import { reaplus_scan_repo, reaplus_scan_repo_paralel } from "../rea-domains/reposcan/RepoScan.js";
import { pcapAkislar, reaplus_pcap_packets } from "../rea-domains/behavior/PcapBridge.js";
import { reaplus_android_recete_dogrula } from "../rea-domains/android/DynamicRecipe.js";
import { reaplus_android_dinamik_recete_yoklamali } from "../rea-domains/android/DynamicProbe.js";
import { reaplus_crypto_constants, reaplus_anti_analysis_scan, reaplus_string_deobfuscate, reaplus_protobuf_wire_decode } from "../rea-domains/re-workbench/CoreReIntel.js";
import { reaplus_project_cache } from "../rea-domains/re-workbench/ProjectCache.js";
import { reaplus_kb_annotate, reaplus_kb_export } from "../rea-domains/re-workbench/KnowledgeBase.js";
import { reaplus_dotnet_cil_inspect, reaplus_js_deobfuscate, reaplus_android_jni_map, reaplus_pcap_streams_ja3 } from "../rea-domains/re-workbench/DeepDomainUpgrades.js";
import { reaplus_capability_matrix } from "../rea-domains/apex-re/CapabilityMatrix.js";
import { reaplus_patch_diff } from "../rea-domains/apex-re/PatchDiff.js";
import { reaplus_api_hash_emu } from "../rea-domains/apex-re/ApiHashEmu.js";
import { reaplus_hook_yara_synth } from "../rea-domains/apex-re/HookYaraSynth.js";
import { reaplus_protocol_infer } from "../rea-domains/apex-re/ProtocolInfer.js";
import * as rustMem from "../rea-domains/memory/RustMemory.js";
import { applyWorkspaceRoot } from "./workspaceRoot.js";
import { enforceInputBudget, resourceConstraintResult } from "../facade/compactSchema.js";
import { parseOutputSchemaProfile, shouldAdvertiseOutputSchema } from "./conduitMetadata.js";
import { existsSync } from "node:fs";
import { reaToolMetadata } from "./toolMetadata.js";
import { STATIC_PLUS } from "../rea-domains/static-plus/registry.js";
import { ASYNC_JOB_TOOLS, getSharedAsyncJobManager, asyncJobsEnabled } from "./asyncJobs.js";

const P = z.object({ path: z.string().min(1) });
const J = z.object({ text: z.string().min(1) });
const O = z.object({});
// J, with the expected JSON shape spelled out for the caller.
const jm = (shape: string) => z.object({ text: z.string().min(1).describe(shape) });
const B64 = z.object({ b64: z.string().min(1) });
// b64/metin ya da dosya yolu (büyük girdiler için).
const Y = z.string().min(1).optional();
const BP = z.object({ b64: Y, path: Y });
const HP = z.object({ hex: Y, path: Y });
const TP = z.object({ text: Y, path: Y });
const AOT = z.object({ b64dosya: Y, path: Y, metin: z.string().optional() });
// Adres: köprü komut dizilerine (r2/rizin) gömülür; ayırıcı/boşluk içeren girdi enjeksiyondur.
const ADRES = z.string().regex(/^(0x[0-9a-fA-F]+|[0-9]+|[A-Za-z_][A-Za-z0-9_.:]*)$/, "adres hex (0x..), sayı veya sembol adı olmalı");
const ADDR = z.object({ path: z.string().min(1), addr: ADRES });

type C = { type: "text"; text: string };
type Zarf = {
  content: C[];
  isError?: true;
  structuredContent?: JSONObject;
};
// Düz JSON nesnesi: dizi/sınıf örneği değil, yalın prototipli nesne.
function duzNesne(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const p = Object.getPrototypeOf(v) as unknown;
  return p === Object.prototype || p === null;
}
// structuredContent, text JSON'undan parse edilerek türetilir: iki kanal birebir aynı değeri taşır.
function yapi(text: string): JSONObject | undefined {
  try {
    const v: unknown = JSON.parse(text);
    return duzNesne(v) ? (v as JSONObject) : undefined;
  } catch {
    return undefined;
  }
}
// Tek zarf kurucu: text her zaman korunur; sonuç düz JSON nesnesiyse structuredContent da eklenir.
function zarfYap(v: unknown, isError?: true): Zarf {
  const text = JSON.stringify(v) as string;
  const z: Zarf = { content: [{ type: "text", text }] };
  if (isError) z.isError = true;
  const s = typeof text === "string" ? yapi(text) : undefined;
  if (s) z.structuredContent = s;
  return z;
}
// Sonuç zarfı: hazır MCP zarfı (kapı) aynen geçer; ok:false isError'a çevrilir; başarı ok() ile sarılır.
function zarf(v: unknown): Zarf {
  if (v && typeof v === "object" && "content" in (v as Record<string, unknown>)) {
    const hazir = v as Zarf;
    if (hazir.structuredContent === undefined) {
      const ilk = Array.isArray(hazir.content) ? hazir.content.find((c) => c.type === "text") : undefined;
      const s = ilk ? yapi(ilk.text) : undefined;
      if (s) return { ...hazir, structuredContent: s };
    }
    return hazir;
  }
  if (v && typeof v === "object" && (v as Record<string, unknown>).ok === false) {
    return zarfYap(v, true);
  }
  return ok(v);
}
// Fırlayan handler hatası: protokol hatası yerine isError zarfı (yalnız mesaj, stack yok).
function hataZarfi(tool: string, e: unknown): Zarf & { isError: true } {
  const neden = e instanceof Error ? e.message : String(e);
  return zarfYap({ ok: false, code: "tool_error", tool, reason: neden }, true) as Zarf & { isError: true };
}
function ok(v: unknown): Zarf {
  return zarfYap(v);
}
function kapı(tool: string, neden: string): Zarf & { isError: true } {
  return zarfYap({ ok: false, code: "capability_unsupported", tool, reason: neden }, true) as Zarf & { isError: true };
}

// WP-29-D: yapılandırılmış hata/kurtarma sözleşmesi. Ajana yalnız kod değil,
// failure_kind, alan seviyesi issues/ suggestions ve retry verilir.
export type TypedFailureKind = "invalid_request" | "integrity_mismatch" | "unknown_tool" | "capacity" | "cancelled";

export interface TypedFailureEnvelope {
  ok: false;
  code: TypedFailureKind;
  failure_kind: TypedFailureKind;
  retry: string | null;
  details: {
    reason: string;
    issues?: readonly { field: string; reason: string }[];
    suggestions?: readonly string[];
  };
}

const FAILURE_KINDS: ReadonlySet<string> = new Set<TypedFailureKind>([
  "invalid_request", "integrity_mismatch", "unknown_tool", "capacity", "cancelled",
]);

const DEFAULT_RETRY: Readonly<Record<TypedFailureKind, string>> = {
  invalid_request: "Correct the field-level issues in details.issues and retry.",
  integrity_mismatch: "Rebuild the evidence bundle from the retained record and retry.",
  unknown_tool: "Check tools/list or call discover_tools to find an in-scope tool, then retry.",
  capacity: "Reduce the request size or page the result, then retry.",
  cancelled: "Resolve the cancel provenance in details.reason before retrying.",
};

export function typedFailureEnvelope(
  kind: TypedFailureKind,
  options: {
    reason: string;
    issues?: readonly { field: string; reason: string }[];
    suggestions?: readonly string[];
    retry?: string | null;
  },
): TypedFailureEnvelope {
  if (!FAILURE_KINDS.has(kind)) throw new Error(`invalid failure kind: ${String(kind)}`);
  return {
    ok: false,
    code: kind,
    failure_kind: kind,
    retry: options.retry === undefined ? DEFAULT_RETRY[kind] : options.retry,
    details: {
      reason: options.reason,
      ...(options.issues ? { issues: options.issues } : {}),
      ...(options.suggestions ? { suggestions: options.suggestions } : {}),
    },
  };
}

// Aynı tick'te iş ve iptal yarışınca sonuç çöpe atılmasın: iptal kazansa bile
// o ana kadar tamamlanmış değer korunur. İş daha sonra biterse beklemeyiz;
// kullanıcı iptali yine "cancelled" döner, geciken sonuç sessizce atılmaz.
export interface RaceResult<T> {
  cancelled: boolean;
  hasValue: boolean;
  value?: T;
  error?: unknown;
}

export async function raceWithCancellation<T>(
  work: Promise<T>,
  cancellation: Promise<unknown>,
): Promise<RaceResult<T>> {
  let hasValue = false;
  let value: T | undefined;
  let failure: { error: unknown } | undefined;
  const watched = work.then(
    (v) => { hasValue = true; value = v; },
    (e) => { failure = { error: e }; },
  );
  const winner = await Promise.race([
    watched.then(() => "work" as const),
    cancellation.then((c) => ({ cancelled: true as const, reason: c })),
  ]);
  if (typeof winner === "object") {
    if (hasValue) return { cancelled: true, hasValue: true, value };
    if (failure) throw failure.error;
    return { cancelled: true, hasValue: false };
  }
  if (failure) throw failure.error;
  return { cancelled: false, hasValue: true, value };
}
function jsonParse<T>(tool: string, s: string): { v: T } | { err: ReturnType<typeof kapı> } {
  try {
    return { v: JSON.parse(s) as T };
  } catch {
    return { err: kapı(tool, "geçersiz JSON girdisi") };
  }
}
const b64 = (s: string): Uint8Array => Buffer.from(s, "base64");

// ---------------------------------------------------------------------------
// Dalga E/2: genellenen progress/iptal sarmalayicilari (kayit tablosu disi,
// davranis degisikligi yok; yalniz bu uc nokta export edilir).
// Kurallar: SAHTE progress YOK (timer/otomatik emit yok; advance yalniz gercek
// kilometre tasinda), dinleyici sizintisi YOK (onAbort birakma finally'de),
// iptal hukumleri: baslamadan-iptal hic ise baslamaz, kosu-sirasi abort is-yuzu
// cancelled dondurur, geciken sonuc atilir.
// ---------------------------------------------------------------------------

// Iptal zarf govdesi (duz nesne): calistir()'daki zarf() bunu isError+MCP
// icerigine cevirir; async job yoneticisi icerikteki code:"cancelled"i gorup
// durumu cancelled isaretler (pilotla ayni sozlesme).
function iptalGovde(tool: string, reason: string): Record<string, unknown> {
  return { ok: false, code: "cancelled", reason, tool };
}

// reaplus_scan_repo: asenkron parcaki salt-okur tarama. Abort yarisi kazanirsa aninda
// cancelled doner; artik tarama sozu kendi halinde biter (surec/timer/acik dosya
// uretmez, yalniz bellek ici okuma).
export async function reaScanRepoStaged(a: any, ctx?: ServerContext): Promise<unknown> {
  const arac = "reaplus_scan_repo";
  const pilot = pilotContextFromCtx(ctx);
  const signal = pilot.signal;
  const asama = toolStageProgress(pilot.onProgress, arac);
  const IPTAL = { iptal: true } as const;
  let iptalCoz!: (v: typeof IPTAL) => void;
  const iptalSozu = new Promise<typeof IPTAL>((coz) => { iptalCoz = coz; });
  const birak = onAbort(signal, () => { iptalCoz(IPTAL); });
  try {
    if (signal?.aborted) return iptalGovde(arac, "iptal edildi (baslamadan once)");
    const yol = typeof a?.path === "string" ? (a.path as string) : "";
    if (!yol || !existsSync(yol)) {
      // Girdi dogrulanamadi: hicbir asama ilerlemez, domain kapisi aynen doner.
      return reaplus_scan_repo(yol);
    }
    await asama.advance("girdi", "girdi dogrulandi");
    const tarama = reaplus_scan_repo(yol);
    const yarisan = signal ? await raceWithCancellation<unknown>(tarama, iptalSozu) : { cancelled: false, hasValue: true, value: await tarama as unknown };
    if (!yarisan.hasValue) return iptalGovde(arac, "iptal edildi");
    const sonuc = yarisan.value;
    await asama.advance("tarama", "tarama bitti");
    const govde = sonuc as { ok?: unknown; details?: { dosyalar?: unknown } };
    if (govde?.ok === true && Array.isArray(govde?.details?.dosyalar)) {
      await asama.advance("rapor", "rapor dogrulandi");
    }
    // Tamamlanmış sonuç geç iptal nedeniyle atılmaz; iptal yalnızca
    // henüz bir değer yoksa görünür olur.
    return sonuc;
  } finally {
    birak();
  }
}

// reaplus_jadx_full: jadx ayri surecte asenkron kosar; iptal yalniz o surec agacini
// oldurur. jadx ara-ilerleme vermedigi icin yalniz kaba asama progress baglanir.
export async function reaJadxFullStaged(a: any, ctx?: ServerContext): Promise<unknown> {
  const arac = "reaplus_jadx_full";
  const pilot = pilotContextFromCtx(ctx);
  const signal = pilot.signal;
  const asama = toolStageProgress(pilot.onProgress, arac);
  let iptal = false;
  const birak = onAbort(signal, () => { iptal = true; });
  try {
    if (signal?.aborted || iptal) return iptalGovde(arac, "iptal edildi (baslamadan once)");
    const apk = typeof a?.apk_path === "string" ? (a.apk_path as string) : "";
    const out = typeof a?.out === "string" ? (a.out as string) : "";
    if (!apk || !existsSync(apk)) {
      // Girdi yok: hizli kapi, bildirim uretilmez (gerceklesmeyen asama yok).
      return reaplus_jadx_full(apk, out);
    }
    await asama.advance("girdi", "girdi dogrulandi");
    const sonuc = await reaplus_jadx_full_async(apk, out, signal); // jadx ara-ilerleme uretmez
    await asama.advance("decompile", "decompile dondu");
    if ((sonuc as { ok?: unknown })?.ok === true) {
      await asama.advance("dogrula", "cikti dogrulandi");
    }
    if (iptal || signal?.aborted) return iptalGovde(arac, "iptal edildi (sonuc atildi)");
    return sonuc;
  } finally {
    birak();
  }
}

// reaplus_behavior_run: async-OZEL kosucu (senkron yuzeyde kayit YOK: kapaliyken 171
// korunur). Argumanlar job arguments'tan alinir; abort yarisini kazanirsa aninda
// cancelled doner, artik hedef surec kosunun kendi zaman asimi temizligiyle olur.
export async function reaBehaviorJob(girdi: unknown, signal: AbortSignal | undefined): Promise<unknown> {
  const arac = "reaplus_behavior_run";
  const a = (girdi ?? {}) as Record<string, unknown>;
  const cmd = typeof a.cmd === "string" ? a.cmd : "";
  if (!cmd.trim()) {
    return { ok: false, code: "capability_unsupported", reason: "komut bos", tool: arac };
  }
  if (signal?.aborted) return iptalGovde(arac, "iptal edildi (baslamadan once)");
  let args: string[] | undefined;
  if (a.args !== undefined) {
    if (!Array.isArray(a.args) || !(a.args as unknown[]).every((x) => typeof x === "string")) {
      return { ok: false, code: "capability_unsupported", reason: "args string dizisi olmali", tool: arac };
    }
    args = [...(a.args as string[])];
  }
  const timeout_ms = typeof a.timeout_ms === "number" && Number.isFinite(a.timeout_ms)
    ? (a.timeout_ms as number)
    : undefined;
  const api = Array.isArray(a.api) ? (a.api as ApiOlay[]) : undefined;
  const net = Array.isArray(a.net) ? (a.net as DavranışOlay[]) : undefined;
  const IPTAL = { iptal: true } as const;
  let iptalCoz!: (v: typeof IPTAL) => void;
  const iptalSozu = new Promise<typeof IPTAL>((coz) => { iptalCoz = coz; });
  const birak = onAbort(signal, () => { iptalCoz(IPTAL); });
  try {
    const kosu = reaplus_behavior_run(cmd, {
      ...(args ? { args } : {}),
      ...(timeout_ms !== undefined ? { timeout_ms } : {}),
      ...(api ? { apiOlaylari: api } : {}),
      ...(net ? { netOlaylari: net } : {}),
      ...(signal ? { signal } : {}),
    });
    const yarisan = signal ? await raceWithCancellation<unknown>(kosu, iptalSozu) : { cancelled: false, hasValue: true, value: await kosu as unknown };
    if (!yarisan.hasValue) return iptalGovde(arac, "iptal edildi");
    return yarisan.value;
  } finally {
    birak();
  }
}

// Senkron yuzeyde kaydi OLMAYAN async-ozel kosucular (ad -> handler-tipi deger).
// Whitelist disi ad buraya da giremez: job_start once ASYNC_JOB_TOOLS'a bakar.
export const ASYNC_EXTRA_RUNNERS: Record<string, (girdi: unknown, signal: AbortSignal) => Promise<unknown>> = {
  reaplus_behavior_run: (girdi, signal) => reaBehaviorJob(girdi, signal),
};

// Ikinci arguman yalniz pilot araca gecirilir (PILOT_CTX); diger handler'lar tek argumanla cagrilir.
type H = (a: any, ctx?: ServerContext) => Promise<unknown> | unknown;
// Progress/cancel pilotu + Dalga E/2'de baglanan uzun araclar: SDK ctx
// (AbortSignal + paced progress) yalniz PILOT_CTX uyelerine ulasir; pilot satiri degismez.
const PILOT_CTX = new Set(["reaplus_process_run", "reaplus_scan_repo", "reaplus_jadx_full", "reaplus_mem_scan", "reaplus_mem_pointers", "reaplus_mem_dump_scan"]);
// reaplus-mem girdileri (Rust bellek programi); sinirlar rust/reaplus-mem ile aynidir.
const PID = z.number().int().min(1).max(0xffffffff);
const HEX_ADRES = z.string().regex(/^0x[0-9a-fA-F]{1,16}$/, "address must look like 0x1a2b");
const KALIP = z.string().min(1).max(1024);
const SINIR = z.number().int().min(1).max(10_000).optional();
const DEGER = z.union([z.number(), z.string().min(1).max(256)]).optional();
const TUR = z.enum(["i32", "u32", "i64", "u64", "f32", "f64", "utf8", "utf16"]).optional();
// Tarama komutlari buyuk hedefte 30 sn varsayilanini asabilir.
const taramaSecenegi = (ctx?: ServerContext) => ({ timeoutMs: 120_000, ...(ctx?.mcpReq?.signal ? { signal: ctx.mcpReq.signal } : {}) });
import { MOBILE_TOOL_ENTRIES } from "./mobileTools.js";

// ZIP sihri her arşivde aynıdır: yalnız AndroidManifest taşıyan APK'dır.
function sniffPath(path: string) {
  if (!existsSync(path) || !statSync(path).isFile()) return { ok: false as const, code: "invalid_input", reason: `not a file: ${path}` };
  const found = sniffFile(path);
  if (found.tip !== "apk" || statSync(path).size > 256 * 1024 * 1024) return found;
  return readFileSync(path).includes("AndroidManifest.xml") ? found : { ...found, tip: "zip" };
}

// Snapshot argümanı: JSON metni, onu tutan dosya ya da artifact kimliği.
function snapshotMetni(value: string): string {
  if (/^art_[0-9a-f]{12}$/.test(value)) return readArtifact(value)?.serialized ?? "";
  const t = value.trimStart();
  if (t.startsWith("{") || !existsSync(value)) return value;
  return readFileSync(value, "utf8");
}

const R: Array<[string, string, any, H]> = [
  ["reaplus_evm_selector", "EVM 4-byte selector (keccak, offline); parameter names are stripped and uint/int canonicalized.", z.object({ sig: z.string().min(1) }), (a) => reaplus_evm_selector(a.sig)],
  ["reaplus_wasm_exports", "Export list from WAT text or a .wat/.wasm file (offline).", z.object({ wat: z.string().min(1).optional(), path: z.string().min(1).optional() }), (a) => reaplus_wasm_exports(a.wat ?? "", a.path)],
  ["reaplus_wasm_decode", "WASM (wabt wasm2wat) or WAT text, paged by lines; writes nothing.", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(5000).optional() }), (a) => reaplus_wasm_decode(a.path, a.offset, a.limit)],
  ["reaplus_wasm_validate", "Validate a .wasm module with wasm-validate (WABT).", P, (a) => reaplus_wasm_validate(a.path)],
  ["reaplus_evm_disasm", "EVM bytecode disassembly (hex, or path to hex/raw bytecode).", HP, (a) => reaplus_evm_disasm(hexGirdi(a.hex, a.path))],
  ["reaplus_sniff", "Identify a file type by magic bytes and suggest an engine. Give path or base64 bytes.", z.object({ path: z.string().min(1).optional(), b64dosya: z.string().min(1).optional().describe("First bytes, base64") }), (a) => {
    if ((a.path === undefined) === (a.b64dosya === undefined)) return { ok: false, code: "invalid_input", reason: "give exactly one of path or b64dosya" };
    return a.path === undefined ? sniffBytes(b64(a.b64dosya!)) : sniffPath(a.path);
  }],
  ["reaplus_best_motor", "Pick the best engine for a target type (pe, elf, macho, apk, dex, wasm, evm, firmware, browser) from the candidates, by a fixed score table. Unknown engine names are rejected.", z.object({ tip: z.string().min(1).describe("Target type, e.g. pe"), adaylar: z.array(z.string()).min(1).describe("Candidate engine names, e.g. [\"ghidra\",\"ida\"]") }), (a) => {
    const bilinmeyen = a.adaylar.filter((m: string) => !MOTORLAR.has(m));
    return bilinmeyen.length ? { ok: false, code: "invalid_input", reason: `unknown engine: ${bilinmeyen.join(", ")} (known: ${[...MOTORLAR].join(", ")})` } : bestMotor(a.tip, a.adaylar);
  }],
  ["reaplus_fallback", "Chain to try when an engine is missing. Without mevcut, installed engines are detected on this machine.", z.object({ birincil: z.string().min(1).describe("Preferred engine, e.g. ghidra"), mevcut: z.array(z.string()).optional().describe("Available engines; omit to probe") }), (a) => resolveChain(a.birincil, new Set(a.mevcut ?? installedEngines()))],
  ["reaplus_missing_reason", "Why an engine is needed, how to install it on this platform, the fallback, and whether it is installed now.", z.object({ eksik: z.string().min(1).describe("Engine name, e.g. jadx"), platform: z.string().optional() }), (a) => ({ ...missingReason(a.eksik, (a.platform ?? process.platform)), kurulu: isInstalled(a.eksik) })],
  ["reaplus_config_suggest", "MCP client config for this server: absolute server path and the env variables of the given (or detected) engines.", z.object({ bulunan: z.array(z.string()).optional().describe("Engine or env names; omit to probe this machine") }), (a) => ({ snippet: suggestConfig(a.bulunan) })],
  ["reaplus_doctor_probe", "Which analysis engines are installed (env override, PATH, known folders) and how to install the missing ones. Runs nothing unless versions is true.", z.object({ engines: z.array(z.string()).optional().describe("Engine names; omit for all"), versions: z.boolean().optional().describe("Also run each engine's version command") }), (a) => reaplus_doctor_probe(a)],
  ["reaplus_ghidra_analyze", "Ghidra headless import and analysis (with optional -processor language ID).", z.object({ path: z.string().min(1), processor: z.string().min(3).max(64).optional() }), (a) => reaplus_ghidra_analyze(a.path, a.processor)],
  ["reaplus_ghidra_funcs", "List the functions of a binary with headless Ghidra.", P, (a) => reaplus_ghidra_funcs(a.path)],
  ["reaplus_ghidra_decompile", "Ghidra pseudo-code of the function at addr.", ADDR, (a) => reaplus_ghidra_decompile(a.path, a.addr)],
  ["reaplus_ghidra_xrefs", "Cross-references to addr, via headless Ghidra.", ADDR, (a) => reaplus_ghidra_xrefs(a.path, a.addr)],
  ["reaplus_ghidra_strings", "[HEAVY/EXTERNAL] Ghidra headless string list (prefer reaplus_file_strings for fast offline strings).", P, (a) => reaplus_ghidra_strings(a.path)],
  ["reaplus_ghidra_disasm", "Ghidra disassembly at addr.", ADDR, (a) => reaplus_ghidra_disasm(a.path, a.addr)],
  ["reaplus_ghidra_vt", "Function diff of two binaries: matched by name, then by address-independent body hash (stripped builds).", z.object({ eski: z.string().min(1), yeni: z.string().min(1) }), (a) => reaplus_ghidra_vt(a.eski, a.yeni)],
  ["reaplus_ghidra_trace", "Snapshot -> Ghidra Trace import.", z.object({ path: z.string().min(1), kayit: z.string().min(1) }), (a) => reaplus_ghidra_trace(a.path, a.kayit)],
  ["reaplus_ghidra_apply_signature", "Apply a function prototype/name in the Ghidra project (kept for later calls when the project cache is on).", z.object({ path: z.string().min(1), addr: z.string().min(1), signature: z.string().min(1) }), (a) => reaplus_ghidra_apply_signature(a.path, a.addr, a.signature)],
  ["reaplus_ghidra_define_type", "Define a struct/typedef/function type in the Ghidra project from a JSON spec (kept when the project cache is on).", z.object({ path: z.string().min(1), spec: z.string().min(1) }), (a) => reaplus_ghidra_define_type(a.path, a.spec)],
  ["reaplus_ghidra_batch_decompile", "Batch-decompile up to 50 addresses in one call (bounded headless runs).", z.object({ path: z.string().min(1), addrs: z.string().min(1) }), (a) => reaplus_ghidra_batch_decompile(a.path, a.addrs)],
  ["reaplus_kuna_caps", "Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).", O, () => reaplus_kuna_caps()],
  ["reaplus_kuna_selection", "Kuna engine selection for a target (decision only; no analysis run).", z.object({ path: z.string().min(1) }), (a) => reaplus_kuna_selection(a.path)],
  ["reaplus_ida_hexrays_caps", "Hex-Rays readiness: whether idat is present; probe=true runs idat on a temporary database and asks the decompiler plugin.", z.object({ probe: z.boolean().optional() }), (a) => reaplus_ida_hexrays_caps(a.probe)],
  ["reaplus_cutter_funcs", "List the functions of a binary with Rizin/Cutter.", P, (a) => reaplus_cutter_funcs(a.path)],
  ["reaplus_cutter_disasm", "Rizin/Cutter disassembly at addr.", ADDR, (a) => reaplus_cutter_disasm(a.path, a.addr)],
  ["reaplus_cutter_xrefs", "Cross-references to addr, via Rizin/Cutter.", ADDR, (a) => reaplus_cutter_xrefs(a.path, a.addr)],
  ["reaplus_cutter_strings", "[EXTERNAL] Cutter/rizin string list, paged (prefer reaplus_file_strings for fast offline strings).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(5000).optional() }), (a) => reaplus_cutter_strings(a.path, a.limit, a.offset)],
  ["reaplus_cutter_decompile", "Pseudo-code via rz-ghidra/pdc/radare2 pdc; falls back to disassembly (see kaynak).", ADDR, (a) => reaplus_cutter_decompile(a.path, a.addr)],
  ["reaplus_cutter_caps", "Check whether Rizin/Cutter is available.", O, () => reaplus_cutter_caps()],
  ["reaplus_jadx_manifest", "[NEEDS JAVA/JADX] APK manifest summary (prefer reaplus_android_axml_inspect for instant zero-Java offline decoding).", z.object({ apk_path: z.string().min(1) }), (a) => reaplus_jadx_manifest(a.apk_path)],
  ["reaplus_jadx_classes", "APK class list (paged; optional name filter).", z.object({ apk_path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(5000).optional(), filtre: z.string().max(200).optional() }), (a) => reaplus_jadx_classes(a.apk_path, a.limit, a.offset, a.filtre)],
  ["reaplus_jadx_decompile", "Decompile a single APK class.", z.object({ apk_path: z.string().min(1), sinif: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_jadx_decompile(a.apk_path, a.sinif, a.out)],
  ["reaplus_jadx_full", "Decompile a whole APK with JADX into the out folder.", z.object({ apk_path: z.string().min(1), out: z.string().min(1) }), (a, ctx) => reaJadxFullStaged(a, ctx)],
  ["reaplus_jadx_methods", "Method declarations in decompile output (paged; optional class filter).", z.object({ dir: z.string().min(1), sinif: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(5000).optional() }), (a) => reaplus_jadx_methods(a.dir, a.sinif, a.limit, a.offset)],
  ["reaplus_jadx_xrefs", "Plain text search across decompile output (not a call graph; reaplus_dex_search gives call xrefs).", z.object({ dir: z.string().min(1), terim: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_jadx_xrefs(a.dir, a.terim, a.limit, a.offset)],
  ["reaplus_jadx_read", "Read a decompiled class by exact name (400-line pages).", z.object({ dir: z.string().min(1), sinif: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_jadx_read(a.dir, a.sinif, a.offset, a.limit)],
  ["reaplus_jadx_class_view", "Bounded class view over existing jadx output (fields/methods pages).", z.object({ ciktiDir: z.string().min(1), sinif: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_jadx_class_view(a.ciktiDir, a.sinif, { offset: a.offset, limit: a.limit })],
  ["reaplus_jadx_method_view", "Bounded method body view over existing jadx output.", z.object({ ciktiDir: z.string().min(1), sinif: z.string().min(1), yontem: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_jadx_method_view(a.ciktiDir, a.sinif, a.yontem, { offset: a.offset, limit: a.limit })],
  ["reaplus_android_jni", "Extract static JNI bindings from native source text (offline).", z.object({ text: z.string().min(1), dosya: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_android_jni(a.text, { dosya: a.dosya, offset: a.offset, limit: a.limit })],
  ["reaplus_apktool_decode", "APK decode (resources + smali). Overwrites an existing out directory (-f).", z.object({ apk_path: z.string().min(1), out: z.string().min(1), frame_dir: z.string().min(1).optional() }), (a) => reaplus_apktool_decode(a.apk_path, a.out, a.frame_dir)],
  ["reaplus_apktool_info", "Versions of the installed apktool and aapt2.", O, () => reaplus_apktool_info()],
  ["reaplus_apktool_build", "Rebuild an APK from a decoded directory. The output is UNSIGNED (sign before installing).", z.object({ dir: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_apktool_build(a.dir, a.out)],
  ["reaplus_apktool_framework", "Install a framework APK (system package id). App APKs are refused unless frame_dir isolates the install.", z.object({ path: z.string().min(1), frame_dir: z.string().min(1).optional() }), (a) => reaplus_apktool_framework(a.path, a.frame_dir)],
  ["reaplus_apktool_caps", "Check whether apktool is available.", O, () => reaplus_apktool_caps()],
  ["reaplus_apktool_resources", "List apktool res/values locale tables with bounded paging.", z.object({ projeDir: z.string().min(1), locale: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_apktool_resources(a.projeDir, { locale: a.locale, offset: a.offset, limit: a.limit })],
  ["reaplus_adb_devices", "List of connected devices (bounded paging).", z.object({ limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => reaplus_adb_devices(a.limit, a.offset)],
  ["reaplus_adb_packages", "List of installed packages (scope + bounded paging).", z.object({ seri: z.string().optional(), filtre: z.string().optional(), scope: z.enum(["all", "third-party", "system"]).optional(), limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => reaplus_adb_packages(a.seri, a.filtre, { scope: a.scope, limit: a.limit, offset: a.offset })],
  ["reaplus_adb_install", "Install an APK on a connected device (adb install -r). Changes the device.", z.object({ apk_path: z.string().min(1), seri: z.string().optional() }), (a) => reaplus_adb_install(a.apk_path, a.seri)],
  ["reaplus_adb_logcat", "Device logcat: newest lines by default (offset reads from the start); filter by package, pid or level.", z.object({ seri: z.string().optional(), satir: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional(), paket: z.string().optional(), pid: z.number().int().positive().optional(), seviye: z.enum(["V", "D", "I", "W", "E", "F"]).optional() }), (a) => reaplus_adb_logcat(a.seri, a.satir ?? 200, a.offset, { paket: a.paket, pid: a.pid, seviye: a.seviye })],
  ["reaplus_adb_ls", "List a remote directory via adb shell ls (bounded paging).", z.object({ path: z.string().min(1), seri: z.string().optional(), limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => reaplus_adb_ls(a.path, { seri: a.seri, limit: a.limit, offset: a.offset })],
  ["reaplus_adb_screencap", "Save a screenshot of the connected Android device to out.", z.object({ seri: z.string().optional(), out: z.string().min(1) }), (a) => reaplus_adb_screencap(a.seri, a.out)],
  ["reaplus_dotnet_metadata", "Assembly name/version, references, P/Invoke modules, type and method names from the ECMA-335 tables.", P, (a) => reaplus_dotnet_metadata(a.path)],
  ["reaplus_dotnet_cil", "CIL method dump with type names and IL bodies (paged).", z.object({ path: z.string().min(1), filtre: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(500).optional() }), (a) => reaplus_dotnet_cil(a.path, a.filtre, a.offset, a.limit)],
  ["reaplus_r2_callgraph", "Function call graph of a binary, via radare2.", P, (a) => reaplus_r2_callgraph(a.path)],
  ["reaplus_r2_esil", "Emulate from addr with radare2 ESIL and return the registers.", ADDR, (a) => reaplus_r2_esil(a.path, a.addr)],
  ["reaplus_r2_debug", "One-shot batch debug: run a Windows PE under cdb, break at addr (static VA, runtime address or module!name), return registers, stack and code. ok:false if the breakpoint is not reached.", z.object({ path: z.string().min(1), addr: z.string().min(1).max(256) }), (a) => reaplus_r2_debug(a.path, a.addr)],
  ["reaplus_frida_pause", "Suspend the target process (NtSuspend).", z.object({ pid: z.number().int().positive() }), (a) => reaplus_frida_pause(a.pid)],
  ["reaplus_frida_resume", "Resume a process that was suspended (pid).", z.object({ pid: z.number().int().positive() }), (a) => reaplus_frida_resume(a.pid)],
  ["reaplus_frida_step", "Single-step one instruction: waits until a thread executes adres, returns the address the CPU really went to and registers before/after.", z.object({ pid: z.number().int().positive(), adres: ADRES.optional(), sure_ms: z.number().int().positive().max(60_000).optional() }), (a) => reaplus_frida_step(a.pid, a.adres, a.sure_ms)],
  ["reaplus_frida_cond", "Watch calls reaching adres until the JavaScript condition over regs holds (e.g. parseInt(regs.rcx)===5); returns the registers of that hit. The target is not stopped.", z.object({ pid: z.number().int().positive(), adres: ADRES, kosul: z.string().min(1), sure_ms: z.number().int().positive().max(60_000).optional(), max_hit: z.number().int().positive().max(100_000).optional() }), (a) => reaplus_frida_cond(a.pid, a.adres, a.kosul, a.max_hit, a.sure_ms)],
  ["reaplus_frida_stalker", "Trace the calls of one thread (default: the first) with Stalker; returns raw targets and a per-symbol count.", z.object({ pid: z.number().int().positive(), tid: z.number().int().positive().optional(), sure_ms: z.number().int().positive().optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_frida_stalker(a.pid, a.tid, a.sure_ms, a.limit)],
  ["reaplus_frida_api", "Trace calls (name, 4 raw args, retval) for a while. desen: * (imports of the program), module, function or module!function, with * wildcards.", z.object({ pid: z.number().int().positive(), desen: z.string().optional(), limit: z.number().int().min(1).max(2000).optional(), sure_ms: z.number().int().positive().max(30_000).optional() }), (a) => reaplus_frida_api(a.pid, a.desen, a.limit, a.sure_ms)],
  ["reaplus_frida_hook", "Hook one function (module!export or address) for a while and record calls with typed arguments, return value and caller.", z.object({ pid: z.number().int().positive(), target: z.string().min(1).max(300), args: z.array(z.enum(HOOK_TYPES)).max(8).optional(), ret: z.enum(HOOK_TYPES).optional(), limit: z.number().int().min(1).max(500).optional(), sure_ms: z.number().int().positive().max(60_000).optional(), backtrace: z.boolean().optional() }), (a) => reaplus_frida_hook(a.pid, a.target, { args: a.args, ret: a.ret, limit: a.limit, sure_ms: a.sure_ms, backtrace: a.backtrace })],
  ["reaplus_upx_info", "[EXTERNAL] Check UPX compression via upx CLI (prefer reaplus_packer_identify for 20+ packers offline).", P, (a) => reaplus_upx_info(a.path)],
  ["reaplus_upx_unpack", "Unpack a UPX-packed file into out.", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_upx_unpack(a.path, a.out)],
  ["reaplus_ilspy_decompile", "Decompile a .NET assembly to C# with ILSpy into out.", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_ilspy_decompile(a.path, a.out)],
  ["reaplus_unpack_try", "Detect the packer of a file and try the matching unpacker.", P, (a) => reaplus_unpack_try(a.path)],
  ["reaplus_unpack_hunt", "Guided flow for an unknown packer.", P, (a) => reaplus_unpack_hunt(a.path)],
  ["reaplus_net_capture", "Capture one localhost/data: request through mitmdump into a HAR file (out, default net.har).", z.object({ url: z.string().min(1), out: z.string().min(1).optional(), sure_sn: z.number().int().min(3).max(15).optional() }), (a) => reaplus_net_capture(a.url, a.sure_sn, a.out)],
  ["reaplus_pcap_oku", "pcap/pcapng TCP reassembly per direction (retransmissions dropped, payload as text or hex). TLS is decrypted only with a keylog file and tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).", z.object({ path: z.string().min(1), keylog: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(500).optional(), max_bytes: z.number().int().min(16).max(65_536).optional() }), (a) => pcapAkislar(a.path, { ...(a.keylog ? { keylogYol: a.keylog } : {}), offset: a.offset, limit: a.limit, maxBayt: a.max_bytes })],
  ["reaplus_pcap_packets", "Bounded classic-pcap packet inventory (producer limits explicit).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), max_packets: z.number().int().positive().optional(), max_captured_bytes_per_packet: z.number().int().positive().optional(), total_scan_cap: z.number().int().positive().optional() }), (a) => reaplus_pcap_packets(a.path, { offset: a.offset, limit: a.limit, max_packets: a.max_packets, max_captured_bytes_per_packet: a.max_captured_bytes_per_packet, total_scan_cap: a.total_scan_cap })],
  ["reaplus_behavior_timeline", "Sort behaviour events by time and summarize them per source.", z.object({ olaylar: z.string().min(1).describe('JSON array of {kaynak: "api"|"syscall"|"net"|"dosya"|"process", zaman: number or ISO time, detay: text}') }), (a) => {
    const p = jsonParse<any[]>("reaplus_behavior_timeline", a.olaylar); if ("err" in p) return p.err;
    return reaplus_behavior_timeline(p.v);
  }],
  ["reaplus_browser_nav", "Open a page: title, final URL, capped HTML; optional screenshot (out). Uses REA_CDP_URL when set, else headless Chromium.", z.object({ url: z.string().min(1), out: z.string().min(1).optional(), max_chars: z.number().int().min(0).max(500_000).optional() }), (a) => reaplus_browser_nav(a.url, a.out, a.max_chars)],
  ["reaplus_browser_click", "Open a page, click a selector, return the post-click state; optional screenshot (out).", z.object({ url: z.string().min(1), selector: z.string().min(1), out: z.string().min(1).optional(), max_chars: z.number().int().min(0).max(500_000).optional() }), (a) => reaplus_browser_click(a.url, a.selector, a.out, a.max_chars)],
  ["reaplus_browser_shot", "Save a full-page screenshot of a URL to out.", z.object({ url: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_browser_shot(a.url, a.out)],
  ["reaplus_browser_har_import", "HAR import (offline summary + retained paging).", z.object({ path: z.string().min(1), detail: z.enum(["summary", "complete"]).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_browser_har_import(a.path, { detail: a.detail, offset: a.offset, limit: a.limit })],
  ["reaplus_browser_targets", "List CDP targets from the configured endpoint (no browser launch).", O, () => reaplus_browser_targets()],
  ["reaplus_browser_compare", "Compare offline HAR captures or PNG screenshots (region diff + optional diff image).", z.object({ a: z.string().min(1), b: z.string().min(1), limit: z.number().int().min(1).max(1000).optional(), offset: z.number().int().min(0).optional(), threshold: z.number().int().min(0).max(255).optional(), diff_image_path: z.string().optional(), regions: z.array(z.object({ x: z.number().int().min(0), y: z.number().int().min(0), width: z.number().int().min(1), height: z.number().int().min(1) })).optional() }), (a) => reaplus_browser_compare(a.a, a.b, { limit: a.limit, offset: a.offset, threshold: a.threshold, diff_image_path: a.diff_image_path, regions: a.regions })],
  ["reaplus_browser_scenario", "Run goto/click/type/wait steps in one browser session. text: JSON array of {action,target,value,ms} or {steps,dryRun}.", J, (a) => {
    const p = jsonParse<any>("reaplus_browser_scenario", a.text); if ("err" in p) return p.err;
    return reaplus_browser_scenario(p.v);
  }],
  ["reaplus_browser_caps", "Check whether a browser is available for the browser tools.", O, () => reaplus_browser_caps()],
  ["reaplus_process_run", "Run one program (no shell) and record exit code, duration, stdout and stderr (32 KiB each). cmd is the program; args its arguments.", z.object({ cmd: z.string().min(1), args: z.array(z.string().max(8192)).max(128).optional(), timeout_ms: z.number().int().min(1).max(600_000).optional() }), (a, ctx) => {
    const pilot = pilotContextFromCtx(ctx);
    return reaplus_process_run_async(a.cmd, { args: a.args, zaman_aşımı_ms: a.timeout_ms, signal: pilot.signal, onProgress: pilot.onProgress });
  }],
  ["reaplus_process_compare", "Run a program twice, with pipes and under a Windows pseudo console (ConPTY), and compare exit code and text.", z.object({ cmd: z.string().min(1), args: z.array(z.string().max(8192)).max(128).optional(), timeout_ms: z.number().int().min(1).max(60_000).optional() }), (a) => reaplus_process_compare(a.cmd, a.args, { zaman_aşımı_ms: a.timeout_ms })],
  ["reaplus_process_caps", "Check what process observation this host supports.", O, () => reaplus_process_caps()],
  ["reaplus_js_sourcemap", "Source-map summary; with line/column (1-based line, 0-based column) resolves the original position.", z.object({ text: z.string().min(1), line: z.number().int().min(1).optional(), column: z.number().int().min(0).optional() }), (a) => reaplus_js_sourcemap(a.text, { line: a.line, column: a.column })],
  ["reaplus_js_bundle", "Bundle module inventory: format, module ids, imports, exports, source map reference.", J, (a) => reaplus_js_bundle(a.text)],
  ["reaplus_js_runtime_observe", "Statically observe JS tool registrations and fetch/XHR/axios/WebSocket endpoints (no execution).", z.object({ text: z.string().min(1), detail: z.enum(["summary", "complete"]).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_js_runtime_observe(a.text, { detail: a.detail, offset: a.offset, limit: a.limit })],
  ["reaplus_js_source_bundle", "Compare source-map sources with bundle modules (added/removed/shared).", z.object({ map: z.string().min(1), bundle: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_js_source_bundle(a.map, a.bundle, { offset: a.offset, limit: a.limit })],
  ["reaplus_diff_match", "Function matching; a and b are JSON arrays of names or {name, sig?, body?}.", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => {
    const pa = jsonParse<unknown>("reaplus_diff_match", a.a); if ("err" in pa) return pa.err;
    const pb = jsonParse<unknown>("reaplus_diff_match", a.b); if ("err" in pb) return pb.err;
    return reaplus_diff_match(pa.v, pb.v);
  }],
  ["reaplus_diff_summary", "Added/removed/changed names; a and b are JSON arrays of names or {name, sig?, body?}.", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => {
    const pa = jsonParse<unknown>("reaplus_diff_summary", a.a); if ("err" in pa) return pa.err;
    const pb = jsonParse<unknown>("reaplus_diff_summary", a.b); if ("err" in pb) return pb.err;
    return reaplus_diff_summary(pa.v, pb.v);
  }],
  ["reaplus_recon_funcs", "Function list from decompiler pseudo-code (C signatures, sub_X, function X).", J, (a) => reaplus_recon_funcs(a.text)],
  ["reaplus_recon_harness", "C harness draft from pseudo-code: type aliases, stubs, definitions and a main calling each function.", J, (a) => reaplus_recon_harness(a.text)],
  ["reaplus_recon_tag", "Case tag record (case id, note, pseudo-code hash and function names); returned, not stored.", z.object({ case_id: z.string().optional(), note: z.string().optional(), text: z.string().optional() }), (a) => reaplus_recon_tag(a.case_id, a.note, a.text)],
  ["reaplus_crash_append", "Append one crash event to a list and return the new list (details.olaylar) for the next call.", z.object({ olaylar: z.string().min(1).describe("JSON array of {signal, pc, regs?: {name: value}, time?, note?}; [] to start"), olay: z.string().min(1).describe("One event object as JSON") }), (a) => {
    const pa = jsonParse<any[]>("reaplus_crash_append", a.olaylar); if ("err" in pa) return pa.err;
    const pb = jsonParse<any>("reaplus_crash_append", a.olay); if ("err" in pb) return pb.err;
    return reaplus_crash_append(pa.v, pb.v);
  }],
  ["reaplus_crash_timeline", "One line per crash event, sorted by time when every event has one.", z.object({ olaylar: z.string().min(1).describe("JSON array of {signal, pc, regs?: {name: value}, time?, note?}") }), (a) => {
    const p = jsonParse<any[]>("reaplus_crash_timeline", a.olaylar); if ("err" in p) return p.err;
    return reaplus_crash_timeline(p.v);
  }],
  ["reaplus_crash_hint", "Root-cause hints for crash events: most frequent signal@pc, null dereference, poisoned registers, signal meaning.", z.object({ olaylar: z.string().min(1).describe("JSON array of {signal, pc, regs?: {name: value}, time?, note?}") }), (a) => {
    const p = jsonParse<any[]>("reaplus_crash_hint", a.olaylar); if ("err" in p) return p.err;
    return reaplus_crash_hint(p.v);
  }],
  ["reaplus_dos_mz", "MZ header: CS:IP, SS:SP, relocations, e_lfanew (b64 or path).", BP, (a) => reaplus_dos_mz(a.b64 || a.path ? b64(b64Girdi(a.b64, a.path)) : new Uint8Array())],
  ["reaplus_dos_int21", "INT 21h call offsets and AH values (b64 or path).", BP, (a) => reaplus_dos_int21(a.b64 || a.path ? b64(b64Girdi(a.b64, a.path)) : new Uint8Array())],
  ["reaplus_mips_funcs", "MIPS JAL target pre-scan, endianness from ELF (b64 or path).", BP, (a) => reaplus_mips_funcs(a.b64 || a.path ? b64(b64Girdi(a.b64, a.path)) : new Uint8Array())],
  ["reaplus_mips_psp_profile", "DOS INT 21h and MIPS JAL scan (b64 or path). An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.", BP, (a) => reaplus_mips_psp_profile(a.b64 || a.path ? b64(b64Girdi(a.b64, a.path)) : new Uint8Array())],
  ["reaplus_aot_detect", "NativeAOT signals scanned in the PE (b64dosya or path).", AOT, (a) => reaplus_aot_detect(bayt(a.b64dosya, a.path), a.metin ?? "")],
  ["reaplus_aot_objc", "ObjC message syntax in text or a binary (path).", TP, (a) => reaplus_aot_objc(metinGirdi(a.text, a.path))],
  ["reaplus_aot_swift", "Swift mangled symbols in text or a binary (path).", TP, (a) => reaplus_aot_swift(metinGirdi(a.text, a.path))],
  ["reaplus_aot_profile", "AOT/ObjC/Swift string scan of the binary plus the CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.", AOT, (a) => reaplus_aot_profile(bayt(a.b64dosya, a.path), a.metin ?? "")],
  ["reaplus_go_module", "go.mod summary: module, go version, require (indirect flag) and replace lists.", J, (a) => reaplus_go_module(a.text)],
  ["reaplus_go_version", "Go version from a binary (path) or from text.", z.object({ text: z.string().optional(), path: z.string().min(1).optional() }), (a) => reaplus_go_version(a.text ?? "", a.path)],
  ["reaplus_go_funclines", "Go function, address and file:line map parsed from pclntab (filter, paging).", z.object({ path: z.string().min(1), filtre: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_go_funclines(a.path, a)],
  ["reaplus_go_goresym", "GoReSym analysis, parsed JSON (honest error if missing).", z.object({ path: z.string().min(1), filtre: z.string().optional(), standart: z.boolean().optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_go_goresym(a.path, a)],
  ["reaplus_il2cpp_metadata", "IL2CPP global-metadata counts with per-call adjustable budgets.", z.object({ path: z.string().min(1), max_file_bytes: z.number().int().min(1).optional(), max_structures: z.number().int().min(1).optional(), binary_path: z.string().optional(), max_native_link_bytes: z.number().int().min(1).optional() }), (a) => reaplus_il2cpp_metadata(a.path, { max_file_bytes: a.max_file_bytes, max_structures: a.max_structures, binary_path: a.binary_path, max_native_link_bytes: a.max_native_link_bytes })],
  ["reaplus_il2cpp_dump", "Dump via Il2CppDumper (honest error if missing).", z.object({ path: z.string().min(1), binary_path: z.string().min(1) }), (a) => reaplus_il2cpp_dump(a.path, a.binary_path)],
  ["reaplus_il2cpp_methods", "IL2CPP method names with declaring type (paged).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_il2cpp_methods(a.path, a.limit, a.offset)],
  ["reaplus_go_buildinfo", "Go build-id + module dependencies.", P, (a) => reaplus_go_buildinfo(a.path)],
  ["reaplus_bindiff_fonksiyonlar", "Functions of a PE/ELF file with address, size and hash (boundaries from .pdata or ELF symbols, else ret bytes).", P, (a) => reaplus_bindiff_fonksiyonlar(a.path)],
  ["reaplus_bindiff_karsilastir", "Function-level diff of two PE/ELF builds: added, removed, changed and identical functions (.pdata or symbol boundaries).", z.object({ old_path: z.string().min(1).optional(), new_path: z.string().min(1).optional(), text: z.string().min(1).optional().describe("Alternative: JSON {\"eski\": path, \"yeni\": path}") }), (a) => {
    if (a.old_path && a.new_path) return reaplus_bindiff_karsilastir(a.old_path, a.new_path);
    if (!a.text) return { ok: false, code: "invalid_input", reason: "give old_path and new_path" };
    const p = jsonParse<{ eski: any; yeni: any }>("reaplus_bindiff_karsilastir", a.text); if ("err" in p) return p.err;
    return reaplus_bindiff_karsilastir(applyWorkspaceRoot("reaplus_bindiff_karsilastir", { eski: p.v.eski }).eski, applyWorkspaceRoot("reaplus_bindiff_karsilastir", { yeni: p.v.yeni }).yeni);
  }],
  ["reaplus_pwn_elf_layout", "ELF sections, segments and exploit mitigations.", P, (a) => reaplus_pwn_elf_layout(a.path)],
  ["reaplus_pwn_gadgets", "ret-terminated gadgets from disassembly text, or from an x86/x64 ELF/PE (path).", z.object({ text: z.string().optional(), path: z.string().min(1).optional() }), (a) => reaplus_pwn_gadgets(a.text ?? "", a.path)],
  ["reaplus_firmware_extract", "Extract a firmware image with unblob or binwalk. Linux host only; writes <path>.extracted.", z.object({ path: z.string().min(1), tool: z.enum(["unblob", "binwalk"]).optional(), timeout_s: z.number().int().min(10).max(3600).optional() }), (a) => reaplus_firmware_extract(a.path, a.tool, a.timeout_s)],
  ["reaplus_firmware_handoff", "Verify a firmware image (size, SHA-256, detected formats) and hand it off to a Linux agent.", z.object({ path: z.string().min(1), neden: z.string().min(1) }), (a) => reaplus_firmware_handoff(a.path, a.neden)],
  ["reaplus_firmware_caps", "Probe firmware extractors (binwalk, unblob) and offline readers on this host.", O, () => reaplus_firmware_caps()],
  ["reaplus_evidence_bundle", "Assemble a tamper-evident evidence bundle from items (inline text or ev_ references) and the retained entries they reference.", z.object({ ogeler: z.string().min(1).describe("JSON array of {ad: name, inline?: short text, ref?: \"ev_...\"}"), sakli: z.string().min(1).optional().describe("JSON array of retained {id: \"ev_...\", sha256, bytes, mime}; default []") }), (a) => {
    const pa = jsonParse<any[]>("reaplus_evidence_bundle", a.ogeler); if ("err" in pa) return pa.err;
    const pb = jsonParse<any[]>("reaplus_evidence_bundle", a.sakli ?? "[]"); if ("err" in pb) return pb.err;
    const bad = !Array.isArray(pa.v) ? "ogeler must be an array" : !Array.isArray(pb.v) ? "sakli must be an array"
      : pa.v.findIndex((i) => !i || typeof i.ad !== "string" || !i.ad || (i.inline === undefined && i.ref === undefined));
    if (bad !== -1) return { ok: false, code: "invalid_input", reason: typeof bad === "string" ? bad : `ogeler[${bad}] needs ad and inline or ref` };
    return buildEvidenceBundle(pa.v, pb.v);
  }],
  ["reaplus_evidence_verify", "Check the digests of an evidence bundle.", jm("Bundle JSON as returned by reaplus_evidence_bundle"), (a) => {
    const p = jsonParse<any>("reaplus_evidence_verify", a.text); if ("err" in p) return p.err;
    return verifyEvidenceBundleDetailed(p.v);
  }],
  ["reaplus_obligation_ledger", "Start an obligation ledger: each finding must later get a code reference and a test (reaplus_obligation_advance). Duplicate findings are merged.", z.object({ bulgular: z.array(z.string()).min(1), tools_sha256: z.string().min(1), evidence_digest: z.string().min(1) }), (a) => build_reconstruction_obligation_ledger(a.bulgular, { tools_sha256: a.tools_sha256, evidence_digest: a.evidence_digest })],
  ["reaplus_obligation_advance", "Move one finding forward: `kod` links the code (state `kodlandı`); adding `test` links its test (state `testli`). Returns the new ledger; an unknown finding is an error.", z.object({ defter: z.string().min(1).describe("Ledger JSON as returned by reaplus_obligation_ledger"), bulgu: z.string().min(1).describe("Finding text exactly as in the ledger"), kod: z.string().min(1).describe("Code reference, e.g. src/a.ts:31"), test: z.string().min(1).optional().describe("Test reference, e.g. tests/a.test.mjs::name") }), (a) => {
    const p = jsonParse<any>("reaplus_obligation_advance", a.defter); if ("err" in p) return p.err;
    return advanceObligation(p.v, a.bulgu, a.kod, a.test);
  }],
  ["reaplus_obligation_verify", "List the findings whose chain is incomplete (no code, or testli without test).", z.object({ text: z.string().min(1).describe("Ledger JSON as returned by reaplus_obligation_ledger or _advance") }), (a) => {
    const p = jsonParse<any>("reaplus_obligation_verify", a.text); if ("err" in p) return p.err;
    return verifyObligationChain(p.v);
  }],
  ["reaplus_app_graph", "Project an application graph from supplied nodes/edges JSON (bounded).", jm("JSON {nodes: [{id, kind?}], edges: [{from, to, kind?}]} or {sources: [name]}"), (a) => {
    const p = jsonParse<any>("reaplus_app_graph", a.text); if ("err" in p) return p.err;
    return projectApplicationGraph(p.v);
  }],
  ["reaplus_obligation_summary", "Ledger state counts, coded and tested percentages and open findings.", z.object({ text: z.string().min(1).describe("Ledger JSON as returned by reaplus_obligation_ledger or _advance") }), (a) => {
    const p = jsonParse<any>("reaplus_obligation_summary", a.text); if ("err" in p) return p.err;
    return summarizeObligationLedger(p.v);
  }],
  ["reaplus_session_snapshot", "Bounded snapshot of a conduit session event buffer (in-process only).", z.object({ session_id: z.string().min(1), after: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), tail: z.boolean().optional() }), (a) => {
    try {
      const session = registry.require(a.session_id);
      return { ok: true, arac: "reaplus_session_snapshot", ...sessionSnapshot(session, { after: a.after, limit: a.limit, tail: a.tail }) };
    } catch (e) {
      if (e instanceof SessionExpiredError) return { ok: false, code: "session_expired", session_id: a.session_id, reason: e.message };
      if (e instanceof SessionNotFoundError) return { ok: false, code: "session_not_found", session_id: a.session_id, reason: e.message };
      return { ok: false, code: "invalid_argument", session_id: a.session_id, reason: e instanceof Error ? e.message : String(e) };
    }
  }],
  ["reaplus_release_exposure", "Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).", z.object({ path: z.string().min(1).optional(), text: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), max_files: z.number().int().min(1).max(500).optional(), max_bytes_per_file: z.number().int().min(1024).max(4 * 1024 * 1024).optional() }), (a) => reaplus_release_exposure(a)],
  ["reaplus_analysis_settings", "Effective analysis settings from the real env parsers (per-section errors, no silent defaults).", O, () => reaplus_analysis_settings()],
  ["reaplus_analysis_settings_validate", "Validate proposed setting changes with the real parsers (never mutates process.env).", z.object({ changes: z.record(z.string(), z.string()) }), (a) => reaplus_analysis_settings_validate(a.changes)],
  ["reaplus_guided_workflows", "List guided workflow descriptors over registered rea tools (no execution).", z.object({ id: z.string().min(1).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(100).optional() }), (a) => reaplus_guided_workflows({ id: a.id, offset: a.offset, limit: a.limit })],
  ["reaplus_obligation_close", "Seal a ledger whose chain is complete; fails naming the open findings otherwise.", z.object({ text: z.string().min(1).describe("Ledger JSON as returned by reaplus_obligation_ledger or _advance") }), (a) => {
    const p = jsonParse<any>("reaplus_obligation_close", a.text); if ("err" in p) return p.err;
    return closeObligationLedger(p.v);
  }],
  ["reaplus_flutter_scan", "Look for Flutter/Dart traces in an app.", P, (a) => reaplus_flutter_scan(a.path)],
  ["reaplus_flutter_payload", "Locate the Flutter payload files of an app.", P, (a) => reaplus_flutter_payload(a.path)],
  ["reaplus_flutter_snapshot", "Flutter AOT snapshot info: symbols, snapshot kind, 32-char version hash and features.", P, (a) => reaplus_flutter_snapshot(a.path)],
  ["reaplus_flutter_blutter", "Dart analysis via Blutter (lib/<abi> directory, libapp.so or APK; honest error if missing).", z.object({ path: z.string().min(1), timeout_s: z.number().int().min(30).max(3600).optional() }), (a) => reaplus_flutter_blutter_async(a.path, a.timeout_s)],
  ["reaplus_flutter_aot_header", "Dart snapshot header (f5f5dcdc): kind, version hash, features.", P, (a) => reaplus_flutter_aot_header(a.path)],
  ["reaplus_apple_macho", "Mach-O sihir + dyld listesi.", P, (a) => reaplus_apple_macho(a.path)],
  ["reaplus_apple_plist", "Read the keys of an Info.plist.", P, (a) => reaplus_apple_plist(a.path)],
  ["reaplus_apple_bundle", "Layout of an Apple .app bundle.", P, (a) => reaplus_apple_bundle(a.path)],
  ["reaplus_macho_info", "Mach-O header (architecture + file type).", P, (a) => reaplus_macho_info(a.path)],
  ["reaplus_macho_loads", "Mach-O load commands: segments and linked libraries.", P, (a) => reaplus_macho_loads(a.path)],
  ["reaplus_macho_function_starts", "Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).", P, (a) => reaplus_macho_function_starts(a.path)],  ["reaplus_macho_otool", "otool output (honest error if missing).", P, (a) => reaplus_macho_otool(a.path)],
  ["reaplus_macho_objc", "List Objective-C classes and categories of a Mach-O (read-only).", P, (a) => reaplus_macho_objc(a.path)],
  ["reaplus_macho_classdump", "class-dump output (honest error if missing).", P, (a) => reaplus_macho_classdump(a.path)],
  ["reaplus_hap_liste", "List the files inside a HarmonyOS HAP.", P, (a) => reaplus_hap_liste(a.path)],
  ["reaplus_hap_manifest", "Bundle name and version from a HAP manifest.", P, (a) => reaplus_hap_manifest(a.path)],
  ["reaplus_pe_info", "PE header information.", P, (a) => reaplus_pe_info(a.path)],
  ["reaplus_pe_imports", "PE imports incl. delay-load; all DLL names, functions paged (default 200).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(50000).optional() }), (a) => reaplus_pe_imports(a.path, { offset: a.offset, limit: a.limit })],
  ["reaplus_pe_sections", "PE section table: virtual/raw layout, flags, entropy.", P, (a) => reaplus_pe_sections(a.path)],
  ["reaplus_pe_overlay", "PE overlay size, certificate table and load-config summary (offline, bounded).", P, (a) => reaplus_pe_overlay(a.path)],
  ["reaplus_wasm_sections", "WASM section table (b64 or path).", BP, (a) => reaplus_wasm_sections(b64Girdi(a.b64, a.path))],
  ["reaplus_wasm_imports", "WASM import list (b64 or path).", BP, (a) => reaplus_wasm_imports(b64Girdi(a.b64, a.path))],
  ["reaplus_evm_stats", "EVM opcode statistics (hex or path).", HP, (a) => reaplus_evm_stats(hexGirdi(a.hex, a.path))],
  ["reaplus_evm_selectors", "EVM selectors from the dispatcher pattern (hex or path).", HP, (a) => reaplus_evm_selectors(hexGirdi(a.hex, a.path))],
  ["reaplus_dos_com", "Detect whether a file is a DOS COM program.", P, (a) => reaplus_dos_com(a.path)],
  ["reaplus_dos_psp", "PSP struct parse (b64 or path).", BP, (a) => reaplus_dos_psp(b64Girdi(a.b64, a.path))],
  ["reaplus_managed_compare", "Member differences between two managed (.NET) assemblies.", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => reaplus_managed_compare(a.a, a.b)],
  ["reaplus_managed_verify", "Check expected names (dependencies, types, methods) against a .NET assembly path or metadata JSON; beklenen is a JSON array.", z.object({ path: z.string().min(1), beklenen: z.string().min(1) }), (a) => reaplus_managed_verify(a.path, a.beklenen)],
  ["reaplus_managed_import", "Normalize findings JSON ([{bulgu, uye}]) into a reconstruction record; pass json (text). Nothing is written.", z.object({ json: z.string().min(1).optional(), path: z.string().min(1).optional() }), (a) => reaplus_managed_import(a.json ?? a.path ?? "")],
  ["reaplus_readiness", "Reconstruction readiness score from counts, an evidence bundle or an obligation ledger.", z.object({ text: z.string().min(1).describe("JSON: {fonksiyonlar, problemler, bilinmeyenler} counts, or a reaplus_evidence_bundle / reaplus_obligation_ledger result") }), (a) => reaplus_readiness(a.text)],
  ["reaplus_coverage", "Coverage ratio: examined items out of total.", z.object({ incelenen: z.number().int().min(0), toplam: z.number().int().min(0) }), (a) => reaplus_coverage(a.incelenen, a.toplam)],
  ["reaplus_hopper_istek", "Write a Hopper request file (target plus addresses); Hopper itself is not run.", z.object({ path: z.string().min(1), adresler: z.array(z.string()).max(1000).optional(), out: z.string().min(1).optional() }), (a) => reaplus_hopper_istek(a.path, a.adresler, a.out)],
  ["reaplus_hopper_tara", "Offline string/regex scan; returns match offsets with surrounding text.", z.object({ path: z.string().min(1), desen: z.string().min(1), regex: z.boolean().optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_hopper_tara(a.path, a.desen, a.regex, a.limit)],
  ["reaplus_ida_idb", "Create an IDA database for a binary in batch mode (needs idat).", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => reaplus_ida_idb(a.path, a.out)],
  ["reaplus_ida_flirt", "String-heuristic compiler/library guess; not a real FLIRT signature (apply signatures to the reaplus_ida_idb output in IDA for that).", P, (a) => reaplus_ida_flirt(a.path)],
  ["reaplus_jeb_sorgu", "Call a JEB MCP endpoint (initialize handshake, then method with JSON params); plain HTTP POST if the endpoint does not speak MCP.", z.object({ url: z.string().min(1), yontem: z.string().min(1), govde: z.string().optional() }), (a) => reaplus_jeb_sorgu(a.url, a.yontem, a.govde ?? "")],
  ["reaplus_jeb_units", "List JEB units from a bridge script output file (bounded paging).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_jeb_units(a.path, { offset: a.offset, limit: a.limit })],
  ["reaplus_crash_kayit_parse", "Parse a recorded crash log (text, or a single-line path): signal, threads, frames and register dump lines. Nothing is executed.", J, (a) => reaplus_crash_kayit_parse(a.text)],
  ["reaplus_crash_ozet", "Short summary of a recorded crash log (text or path): signal, thread count, first frame of the crashed thread, register count.", J, (a) => reaplus_crash_ozet(a.text)],
  ["reaplus_fs_snapshot", "Snapshot a folder: size and mtime (optionally SHA-256) of every file, for reaplus_fs_diff and reaplus_timeline_merge.", z.object({ path: z.string().min(1), hash: z.boolean().optional().describe("Also hash files up to 64 MiB") }), (a) => reaplus_fs_snapshot(a.path, a.hash)],
  ["reaplus_fs_diff", "Added, removed and changed files between two snapshots.", z.object({ once: z.string().min(1).describe("Earlier snapshot: JSON, a file holding it, or an art_ id"), sonra: z.string().min(1).describe("Later snapshot, same forms") }), (a) => reaplus_fs_diff(snapshotMetni(a.once), snapshotMetni(a.sonra))],
  ["reaplus_storage_dump", "Cookies and localStorage of a page. Values are masked unless mask is false.", z.object({ url: z.string().min(1), mask: z.boolean().optional() }), (a) => reaplus_storage_dump(a.url, a.mask)],
  ["reaplus_console_yakala", "Console messages of a page, collected for sure_ms.", z.object({ url: z.string().min(1), sure_ms: z.number().int().min(0).max(30000).optional().describe("Listening time, default 1000") }), (a) => reaplus_console_yakala(a.url, a.sure_ms)],
  ["reaplus_js_require", "Require/import graph (#imports/exports wildcards + imported_node_id filter).", z.object({ path: z.string().min(1), imported_node_id: z.string().optional() }), (a) => reaplus_js_require(a.path, a.imported_node_id)],
  ["reaplus_js_export_shape", "Functions, classes, ESM and CommonJS exports of a JS file.", P, (a) => reaplus_js_export_shape(a.path)],
  ["reaplus_investigate", "Automatic investigation plan (sniff + score + fallbacks).", z.object({ path: z.string().min(1), soru: z.string().optional() }), (a) => reaplus_investigate(a.path, a.soru ?? "")],
  ["reaplus_dosya_izi", "Files written and read, extracted from recorded API events.", jm("JSON array of {api, args?, path?, key?}"), (a) => {
    const p = jsonParse<any[]>("reaplus_dosya_izi", a.text); if ("err" in p) return p.err;
    return reaplus_dosya_izi(p.v);
  }],
  ["reaplus_registry_izi", "Registry writes and deletions, extracted from recorded API events.", jm("JSON array of {api, args?, path?, key?}"), (a) => {
    const p = jsonParse<any[]>("reaplus_registry_izi", a.text); if ("err" in p) return p.err;
    return reaplus_registry_izi(p.v);
  }],
  ["reaplus_behavior_full", "One behaviour report from API events (and optional network events).", z.object({ api: z.string().min(1).describe('JSON array of {api, args?, zaman?} or {no: syscall number, zaman?}'), net: z.string().optional().describe('JSON array of {kaynak, zaman, detay}') }), (a) => {
    const pa = jsonParse<any[]>("reaplus_behavior_full", a.api); if ("err" in pa) return pa.err;
    const pn = a.net ? jsonParse<any[]>("reaplus_behavior_full", a.net) : null;
    if (pn && "err" in pn) return pn.err;
    return reaplus_behavior_full(pa.v, pn ? pn.v : undefined);
  }],
  ["reaplus_pdb_yolu", "PDB path and GUID from the PE debug directory.", P, (a) => reaplus_pdb_yolu(a.path)],
  ["reaplus_pdb_indir", REA_PDB_INDIR_ACIKLAMA, P, (a) => reaPdbIndirKayitHandler(a)],
  ["reaplus_dwarf_ozet", "Summary of the DWARF debug information of an ELF.", P, (a) => reaplus_dwarf_ozet(a.path)],
  ["reaplus_typedef_oner", "Suggest argument names for recorded API calls and propagate them across registers.", jm("JSON {cagrilar: [{api, args: [{reg}]}]}"), (a) => reaplus_typedef_oner(a.text)],
  ["reaplus_scan_repo", "Scan a folder or file: type of each file and the tool to open it with.", P, (a, ctx) => reaScanRepoStaged(a, ctx)],
  ["reaplus_scan_repo_paralel", "Same scan as reaplus_scan_repo with adjustable parallelism and an error list.", z.object({ path: z.string().min(1), eszamanlilik: z.number().int().min(1).max(4).optional() }), (a, ctx) => {
    const pilot = pilotContextFromCtx(ctx);
    return reaplus_scan_repo_paralel(a.path, { ...(a.eszamanlilik ? { eszamanlilik: a.eszamanlilik } : {}), sinyal: pilot.signal });
  }],
  ["reaplus_android_dinamik_recete", "Android dynamic-analysis recipe for an APK: real package name, host tool/AVD/device probe. Nothing is run on the device.", z.object({ path: z.string().min(1) }), (a) => reaplus_android_dinamik_recete_yoklamali(a.path)],
  ["reaplus_android_recete_dogrula", "Dry-run validation of an Android dynamic-analysis recipe.", jm("Recipe JSON from reaplus_android_dinamik_recete"), (a) => {
    const p = jsonParse<any>("reaplus_android_recete_dogrula", a.text); if ("err" in p) return p.err;
    return reaplus_android_recete_dogrula(p.v);
  }],
  ["reaplus_electron_fuses", "Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.", P, (a) => reaplus_electron_fuses(a.path)],
  ["reaplus_electron_ipc", "Extract static IPC channels from Electron source text (offline, no execution).", z.object({ text: z.string().min(1), dosya: z.string().optional() }), (a) => reaplus_electron_ipc(a.text, a.dosya)],
  ["reaplus_electron_window", "Classify BrowserWindow option keys and flag unsafe webPreferences. Does not open a window.", jm("BrowserWindow options as a JSON object"), (a) => reaplus_electron_window(a.text)],
  ["reaplus_apk_splits", "Read split APK roles and zip entry counts from a directory. Does not run apktool.", P, (a) => reaplus_apk_splits(a.path)],
  ["reaplus_adb_pull", "Run adb pull into a local file (REA_ADB_BIN or adb on PATH).", z.object({ remote: z.string().min(1), out: z.string().min(1), seri: z.string().min(1).optional() }), (a) => reaplus_adb_pull(a.remote, a.out, a.seri)],
  ["reaplus_sqlite_snapshot", "Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.", P, (a) => reaplus_sqlite_snapshot(a.path)],
  ["reaplus_sqlite_query", "Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.", z.object({ path: z.string().min(1), sql: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => reaplus_sqlite_query(a.path, a.sql, a.limit)],
  ...STATIC_PLUS.map((t): [string, string, any, H] => [t.ad, t.aciklama, t.sema, t.calistir]),
  ["reaplus_binary_hardening", "Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.", z.object({ path: z.string().min(1), max_table_entries: z.number().int().min(1).optional() }), (a) => reaplus_binary_hardening(a.path, { max_table_entries: a.max_table_entries })],
  ["reaplus_byte_entropy", "Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.", z.object({ path: z.string().min(1), window_size: z.number().int().min(256).max(65536).optional(), threshold: z.number().min(4).max(8).optional() }), (a) => reaplus_byte_entropy(a.path, a.window_size, a.threshold)],
  ["reaplus_file_strings", "[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.", z.object({ path: z.string().min(1), min_length: z.number().int().min(3).max(64).optional(), limit: z.number().int().min(1).max(2000).optional(), offset: z.number().int().min(0).optional(), pattern: z.string().max(128).optional(), include_utf16: z.boolean().optional() }), (a) => reaplus_file_strings(a.path, { minLength: a.min_length, limit: a.limit, offset: a.offset, pattern: a.pattern, includeUtf16: a.include_utf16 })],
  ["reaplus_toolchain_identify", "Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).", P, (a) => reaplus_toolchain_identify(a.path)],
  ["reaplus_pe_deep", "Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.", P, (a) => reaplus_pe_deep(a.path)],
  ["reaplus_elf_deep", "Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.", z.object({ path: z.string().min(1), candidate_path: z.string().optional(), max_candidate_bytes: z.number().int().min(1).optional(), max_symbols: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_elf_deep(a.path, { candidate_path: a.candidate_path, max_candidate_bytes: a.max_candidate_bytes, max_symbols: a.max_symbols })],
  ["reaplus_apk_signature", "APK signature schemes v1/v2/v3/v3.1, signer certificate SHA-256 and Janus/layout anomalies. Reads structure only; does NOT cryptographically verify (use apksigner).", P, (a) => reaplus_apk_signature(a.path)],
  ["reaplus_model_inspect", "Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.", P, (a) => reaplus_model_inspect(a.path)],
  ["reaplus_wheel_inspect", "Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.", P, (a) => reaplus_wheel_inspect(a.path)],
  ["reaplus_evtx_inspect", "Decode a Windows Event Log (.evtx) offline: EventID, provider, channel, computer and EventData per record, EventID counts and security highlights (also reads Kubernetes audit logs).", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(1000).optional().describe("Records returned (default 100)"), event_id: z.number().int().min(0).optional().describe("Return only this EventID"), offset: z.number().int().min(0).optional().describe("Skip this many matching records") }), (a) => reaplus_evtx_inspect(a.path, a.limit, { eventId: a.event_id, offset: a.offset })],
  ["reaplus_yara_scan", "Scan a file with native YARA-X (yr)/YARA or the built-in YARA-lite engine (text/hex/regex strings, nocase/wide/fullword, filesize, uintXX, counts, offsets, N of; unsupported syntax is an error, never a silent miss).", z.object({ path: z.string().min(1), rules: z.string().min(1) }), (a) => reaplus_yara_scan(a.path, a.rules)],
  ["reaplus_deb_inspect", "Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.", P, (a) => reaplus_deb_inspect(a.path)],
  ["reaplus_pkg_inspect", "Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.", P, (a) => reaplus_pkg_inspect(a.path)],
  ["reaplus_vsix_inspect", "Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.", P, (a) => reaplus_vsix_inspect(a.path)],
  ["reaplus_oci_inspect", "Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.", P, (a) => reaplus_oci_inspect(a.path)],
  ["reaplus_uefi_inspect", "UEFI image: firmware volumes (incl. LZMA/Brotli-nested), FFS files with standard GUIDs, UI names and sections. Does not flash or execute.", P, (a) => reaplus_uefi_inspect(a.path)],
  ["reaplus_uefi_extract", "Extract one FFS file (by UI name or GUID) to a new path: PE32/TE/raw section body by default, section=all for the whole file body. Never overwrites.", z.object({ path: z.string().min(1), out: z.string().min(1), name: z.string().optional(), section: z.enum(["auto", "all", "pe32", "te", "raw"]).optional() }), (a) => reaplus_uefi_extract(a.path, a.out, a.name, a.section)],
  ["reaplus_uefi_nvram_inspect", "EDK2 variable store (NVRAM/OVMF_VARS): names, vendor GUIDs, sizes, attributes and state. Does not write variables.", P, (a) => reaplus_uefi_nvram_inspect(a.path)],
  ["reaplus_gpu_header_inspect", "Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).", P, (a) => reaplus_gpu_header_inspect(a.path)],
  ["reaplus_beam_inspect", "Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.", P, (a) => reaplus_beam_inspect(a.path)],
  ["reaplus_pyc_inspect", "Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.", P, (a) => reaplus_pyc_inspect(a.path)],
  ["reaplus_v8cache_inspect", "Read the header of a V8 code cache (bytenode .jsc, cachedData): magic, version hash, source length, flag hash and whether it was built by the same V8 as this server. Never executes it.", P, (a) => reaplus_v8cache_inspect(a.path)],
  ["reaplus_rom_inspect", "Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).", P, (a) => reaplus_rom_inspect(a.path)],
  ["reaplus_auditlog_inspect", "Parse an auditd text log offline: record types and counts, events grouped by serial (syscall, uid, auid, exe, argv, paths, success) and timestamps.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(1000).optional().describe("Events returned (default 50)") }), (a) => reaplus_auditlog_inspect(a.path, a.limit)],
  ["reaplus_devicetree_inspect", "Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.", P, (a) => reaplus_devicetree_inspect(a.path)],
  ["reaplus_fwimage_inspect", "Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).", P, (a) => reaplus_fwimage_inspect(a.path)],
  ["reaplus_angr_explore", "Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.", z.object({ path: z.string().min(1), find: z.string().regex(/^0x[0-9a-fA-F]+$/).optional(), avoid: z.string().regex(/^0x[0-9a-fA-F]+$/).optional(), timeout_sec: z.number().int().min(10).max(600).optional() }), (a) => angrExplore(a.path, a)],
  ["reaplus_afl_fuzz", "Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. Returns the saved crash inputs. REAFZ test targets run in the built-in mutator.", z.object({ path: z.string().min(1), seconds: z.number().int().min(5).max(600).optional(), seeds: z.string().min(1).optional().describe("Seed file or folder"), args: z.array(z.string().max(500)).max(20).optional().describe("Target arguments; @@ is replaced by the input file (default: stdin)") }), (a) => aflFuzz(a.path, a)],
  ["reaplus_lldb_script", "Run LLDB commands against a program. They can EXECUTE THE TARGET. Give commands (inline text) or script (file). Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.", z.object({ path: z.string().min(1), script: z.string().min(1).optional().describe("Path of an LLDB command file"), commands: z.string().min(1).max(20000).optional().describe("LLDB commands, one per line") }), (a) => lldbScript(a.path, a.script, a.commands)],
  ["reaplus_ttd_info", "Read a Windows time-travel trace (.run) or crash dump with cdb: modules; for traces also the lifetime, events and optionally the calls of one function. TTD queries need the cdb that ships with WinDbg (REA_CDB_PATH). REATD test files are parsed directly.", z.object({ path: z.string().min(1), calls: z.string().max(200).optional().describe("module!function whose calls to list (.run only)") }), (a) => ttdInfo(a.path, a.calls)],
  ["reaplus_minidump_inspect", "Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(256).optional() }), (a) => reaplus_minidump_inspect_native(a.path, a.limit)],
  ["reaplus_packer_identify", "Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.", P, (a) => reaplus_packer_identify(a.path)],
  ["reaplus_legacy_native_inspect", "Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.", P, (a) => reaplus_legacy_native_inspect(a.path)],
  ["reaplus_raw_bytes_inspect", "Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), length: z.number().int().min(1).max(4096).optional(), hex_pattern: z.string().min(1).max(256).optional(), ascii_pattern: z.string().min(1).max(256).optional(), max_matches: z.number().int().min(1).max(128).optional() }), (a) => reaplus_raw_bytes_inspect(a.path, { offset: a.offset, length: a.length, hex_pattern: a.hex_pattern, ascii_pattern: a.ascii_pattern, max_matches: a.max_matches })],
  ["reaplus_android_axml_inspect", "[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.", P, (a) => reaplus_android_axml_inspect(a.path)],
  ["reaplus_android_forensics_inspect", "Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => reaplus_android_forensics_inspect(a.path, a.limit)],
  ["reaplus_evidence_markdown", "Verify a reaplus_evidence_bundle JSON and render a deterministic redacted Markdown triage report.", z.object({ text: z.string().min(1), title: z.string().min(1).max(160).optional() }), (a) => reaplus_evidence_markdown(a.text, a.title)],
  ["reaplus_firmware_fs_inspect", "Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio (list + extract_path for romfs/cpio/SquashFS), Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional(), extract_path: z.string().optional() }), (a) => reaFirmwareFsInspect(a.path, a.limit, a.extract_path)],
  ["reaplus_firmware_mmio_scan", "Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.", z.object({ path: z.string().min(1), svd_xml: z.string().optional(), limit: z.number().int().min(1).max(500).optional() }), (a) => reaFirmwareMmioScan(a.path, a.svd_xml, a.limit)],
  ["reaplus_web3_deep_inspect", "Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).", z.object({ input: z.string().min(1) }), (a) => reaWeb3DeepInspect(a.input)],
  ["reaplus_game_archive_inspect", "Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => reaGameArchiveInspect(a.path, a.limit)],
  ["reaplus_pro_bridges_caps", "Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.", z.object({ path: z.string().min(1).optional(), mode: z.enum(["probe", "floss"]).optional() }), (a) => reaProBridgesCaps(a.path, a.mode)],
  ["reaplus_autopilot", "[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.", z.object({ path: z.string().min(1), goal: z.string().max(240).optional(), svd_xml: z.string().optional(), max_dir_targets: z.number().int().min(1).max(10).optional(), include_evidence: z.boolean().optional() }), (a) => reaplus_autopilot({ path: a.path, goal: a.goal, svd_xml: a.svd_xml, max_dir_targets: a.max_dir_targets, include_evidence: a.include_evidence })],
  ["reaplus_registry_hive_inspect", "Read an offline Windows registry hive (SOFTWARE, SYSTEM, NTUSER.DAT): Run keys, services and UserAssist, or the subkeys and values of one key.", z.object({ path: z.string().min(1), key: z.string().optional().describe("Key below the hive root, e.g. ControlSet001\\Services; omit for the artifact summary"), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_registry_hive_inspect(a)],
  ["reaplus_prefetch_lnk_inspect", "Parse a Windows Prefetch file (also MAM-compressed), a .lnk shortcut or a Jump List: what ran, how often, when, and which files or targets it points at.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(5000).optional() }), (a) => reaplus_prefetch_lnk_inspect(a)],
  ["reaplus_sigma_scan", "Match Sigma rules against an EVTX file, auditd log or JSON events. Rules that use unsupported features are listed, never counted as no match.", z.object({ path: z.string().min(1).describe("EVTX, auditd log or JSON/JSONL events"), rules: z.string().optional().describe("Sigma YAML text (or give rules_path)"), rules_path: z.string().min(1).optional().describe("A .yml rule file or a folder of them"), limit: z.number().int().min(1).max(1000).optional() }), (a) => reaplus_sigma_scan(a)],
  ["reaplus_timeline_merge", "Merge EVTX, auditd, pcap, filesystem snapshot (reaplus_fs_snapshot JSON) and crash/event JSON files into one time-ordered timeline.", z.object({ paths: z.array(z.string().min(1)).min(1).max(20), from: z.string().optional().describe("ISO-8601 lower bound"), to: z.string().optional(), contains: z.string().optional().describe("Keep events containing this text"), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => reaplus_timeline_merge(a)],
  ["reaplus_dump_triage", "Triage a Windows crash dump with cdb !analyze -v: exception or bugcheck, faulting stack, failure bucket and modules. Offline unless symbol_server is true.", z.object({ path: z.string().min(1), symbols: z.string().min(1).optional().describe("Local symbol folder"), symbol_server: z.boolean().optional().describe("Download symbols from the Microsoft symbol server"), timeout_ms: z.number().int().min(10000).max(600000).optional() }), (a) => reaplus_dump_triage(a)],
  ["reaplus_case", "Case file per target: add findings with severity, code, test and artifact_id evidence; then show, bundle (evidence bundle), ledger (obligations) or report (Markdown).", z.object({ action: z.enum(["add", "show", "bundle", "ledger", "report"]), target: z.string().min(1).describe("Target file path or its SHA-256"), finding: z.string().max(200).optional().describe("Finding title (add)"), severity: z.enum(["info", "low", "medium", "high", "critical"]).optional(), note: z.string().max(4000).optional(), code: z.string().max(300).optional(), test: z.string().max(300).optional(), artifact_id: z.string().optional().describe("art_ id of a retained tool result") }), (a) => reaplus_case(a)],
  ["reaplus_ioc_export", "Extract indicators (IPs, domains, URLs, e-mails, hashes) from evidence files or text and export them as a STIX 2.1 bundle or CSV.", z.object({ paths: z.array(z.string().min(1)).max(20).optional(), text: z.string().max(200000).optional(), format: z.enum(["stix", "csv"]).optional(), include_private: z.boolean().optional().describe("Keep private and loopback addresses"), include_file_hashes: z.boolean().optional().describe("Add the SHA-256 of each input file"), limit: z.number().int().min(1).max(5000).optional() }), (a) => reaplus_ioc_export(a)],
  ["reaplus_route_intent", "[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.", z.object({ question: z.string().min(1), path: z.string().min(1).optional(), limit: z.number().int().min(1).max(8).optional() }), (a) => reaplus_route_intent(a.question, a.path, a.limit, allDescriptions(), allInputKeys())],
  ["reaplus_expert_gate", "[MOE GATE] Activate Top-K domain experts (covering every ReaPlus tool) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for reaplus_expert_run without bloating context.", z.object({ intent: z.string().max(400).optional(), path: z.string().min(1).optional(), experts: z.array(z.string().min(1)).max(4).optional(), top_k: z.number().int().min(1).max(4).optional() }), (a) => routeMoeExperts({ intent: a.intent, path: a.path, experts: a.experts, top_k: a.top_k }, allDescriptions(), allInputKeys())],
  ["reaplus_expert_run", "[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.", z.object({ tool: z.string().min(1), arguments: z.record(z.string(), z.unknown()).optional() }), () => ({ ok: false, code: "capability_unsupported", reason: "reaplus_expert_run must be invoked through the MCP server dispatcher" })],
  ["reaplus_artifact_query", "[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.", z.object({ artifact_id: z.string().min(1), key: z.string().optional(), grep: z.string().max(256).optional(), path_prefix: z.string().max(256).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(200).optional(), artifact_ids: z.array(z.string()).max(32).optional(), imported_node_id: z.string().optional() }), (a) => reaplus_artifact_query({ artifact_id: a.artifact_id, key: a.key, grep: a.grep, path_prefix: a.path_prefix, offset: a.offset, limit: a.limit, artifact_ids: a.artifact_ids, imported_node_id: a.imported_node_id })],
  // RE Workbench (v0.23.0 — Pillars 1-4)
  ["reaplus_crypto_constants", "[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(1024).optional(), max_hits: z.number().int().min(1).max(500).optional() }), (a) => reaplus_crypto_constants(a.path, { max_bytes: a.max_bytes, max_hits: a.max_hits })],
  ["reaplus_anti_analysis_scan", "[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(1024).optional() }), (a) => reaplus_anti_analysis_scan(a.path, { max_bytes: a.max_bytes })],
  ["reaplus_string_deobfuscate", "[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.", z.object({ path: z.string().min(1), xor_key: z.string().max(128).optional(), min_len: z.number().int().min(4).max(32).optional(), max_results: z.number().int().min(5).max(200).optional() }), (a) => reaplus_string_deobfuscate(a.path, { xor_key: a.xor_key, min_len: a.min_len, max_results: a.max_results })],
  ["reaplus_protobuf_wire_decode", "[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.", z.object({ input: z.string().min(1), encoding: z.enum(["auto", "hex", "base64", "file"]).optional(), offset: z.number().int().min(0).optional(), length: z.number().int().min(1).optional() }), (a) => reaplus_protobuf_wire_decode(a.input, { encoding: a.encoding, offset: a.offset, length: a.length })],
  ["reaplus_project_cache", "Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).", z.object({ action: z.enum(["status", "prune", "clear"]).optional(), kind: z.enum(["all", "ghidra", "jadx"]).optional(), sha256: z.string().optional(), max_entries: z.number().int().min(1).max(128).optional() }), (a) => reaplus_project_cache({ action: a.action, kind: a.kind, sha256: a.sha256, max_entries: a.max_entries })],
  ["reaplus_kb_annotate", "Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, delete or clear (confirm: true) function renames, comments, C signatures, and tags across sessions.", z.object({ target: z.string().min(1), action: z.enum(["upsert", "get", "list", "search", "delete", "summary", "clear"]).optional(), confirm: z.boolean().optional().describe("Required for clear"), address: z.string().optional(), name: z.string().optional(), comment: z.string().optional(), type_sig: z.string().optional(), tags: z.array(z.string()).optional(), confidence: z.number().min(0).max(1).optional(), query: z.string().optional(), tag: z.string().optional() }), (a) => reaplus_kb_annotate(a)],
  ["reaplus_kb_export", "Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.", z.object({ target: z.string().min(1), format: z.enum(["ghidra", "ida", "x64dbg", "radare2", "markdown", "json"]), module_name: z.string().optional(), image_base: z.string().optional().describe("Hex image base to subtract for x64dbg module-relative addresses") }), (a) => reaplus_kb_export(a)],
  ["reaplus_dotnet_cil_inspect", "[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.", z.object({ path: z.string().min(1), method_filter: z.string().optional(), max_methods: z.number().int().min(1).max(100).optional(), max_us_strings: z.number().int().min(1).max(200).optional() }), (a) => reaplus_dotnet_cil_inspect(a.path, { method_filter: a.method_filter, max_methods: a.max_methods, max_us_strings: a.max_us_strings })],
  ["reaplus_js_deobfuscate", "[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.", z.object({ path: z.string().min(1), sourcemap_path: z.string().optional() }), (a) => reaplus_js_deobfuscate(a.path, { sourcemap_path: a.sourcemap_path })],
  ["reaplus_android_jni_map", "[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).", z.object({ path: z.string().min(1), max_dex_classes: z.number().int().min(100).max(20000).optional() }), (a) => reaplus_android_jni_map(a.path, { max_dex_classes: a.max_dex_classes })],
  ["reaplus_pcap_streams_ja3", "[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.", z.object({ path: z.string().min(1), max_packets: z.number().int().min(10).max(20000).optional(), max_streams: z.number().int().min(1).max(100).optional() }), (a) => reaplus_pcap_streams_ja3(a.path, { max_packets: a.max_packets, max_streams: a.max_streams })],
  // Apex RE Engine (v0.25.0 — 5 active RE superpowers)
  ["reaplus_capability_matrix", "[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(65536).optional() }), (a) => reaplus_capability_matrix(a.path, { max_bytes: a.max_bytes })],
  ["reaplus_patch_diff", "[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).", z.object({ old_path: z.string().min(1), new_path: z.string().min(1), max_candidates: z.number().int().min(5).max(100).optional() }), (a) => reaplus_patch_diff(a.old_path, a.new_path, { max_candidates: a.max_candidates })],
  ["reaplus_api_hash_emu", "[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.", z.object({ path: z.string().optional(), mode: z.enum(["both", "hashes", "emulate"]).optional(), offset: z.number().int().min(0).optional(), max_steps: z.number().int().min(16).max(4096).optional(), hex_code: z.string().optional(), names: z.array(z.string().min(1).max(200)).max(2000).optional() }), (a) => reaplus_api_hash_emu(a.path ?? "", { mode: a.mode, offset: a.offset, max_steps: a.max_steps, hex_code: a.hex_code, names: a.names })],
  ["reaplus_hook_yara_synth", "[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.", z.object({ path: z.string().min(1), outputs: z.array(z.enum(["fingerprint", "yara", "frida", "x64dbg"])).optional(), compare_with: z.string().optional(), rule_name: z.string().max(80).optional() }), (a) => reaplus_hook_yara_synth(a.path, { outputs: a.outputs, compare_with: a.compare_with, rule_name: a.rule_name })],
  ["reaplus_protocol_infer", "[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.", z.object({ samples: z.array(z.string().min(2)).max(64).optional(), pcap_path: z.string().optional(), encoding: z.enum(["auto", "hex", "base64"]).optional(), protocol_name: z.string().max(64).optional() }), (a) => reaplus_protocol_infer({ samples: a.samples, pcap_path: a.pcap_path, encoding: a.encoding, protocol_name: a.protocol_name })],
  // Rust memory engine (reaplus-mem): live process memory and minidumps. Windows.
  ["reaplus_mem_regions", "List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.", z.object({ pid: PID }), (a) => rustMem.regions(a)],
  ["reaplus_mem_modules", "List the loaded modules of a live process (name, base, size, path) via reaplus-mem.", z.object({ pid: PID }), (a) => rustMem.modules(a)],
  ["reaplus_mem_read", "Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.", z.object({ pid: PID, address: HEX_ADRES, length: z.number().int().min(1).max(65536), as: z.enum(["hex", "strings"]).optional(), min_len: z.number().int().min(2).max(256).optional() }), (a) => rustMem.read(a)],
  ["reaplus_mem_scan", "Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type; tolerance for f32/f64). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.", z.object({ pid: PID, pattern: KALIP.optional(), value: DEGER, type: TUR, tolerance: z.number().min(0).optional(), module: z.string().min(1).max(260).optional(), addresses: z.array(HEX_ADRES).min(1).max(10_000).optional(), protect: z.string().regex(/^[rwx]*$/).optional(), limit: SINIR }), (a, ctx) => rustMem.scan(a, taramaSecenegi(ctx))],
  ["reaplus_mem_pointers", "Find pointer chains leading to an address in a live process.", z.object({ pid: PID, address: HEX_ADRES, depth: z.number().int().min(1).max(5).optional(), max_offset: z.number().int().min(0).max(0x10000).optional(), limit: SINIR }), (a, ctx) => rustMem.pointers(a, taramaSecenegi(ctx))],
  ["reaplus_mem_write", "WARNING: changes the memory of a live process, including code pages. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.", z.object({ pid: PID, address: HEX_ADRES, hex: z.string().min(2).max(16384), onay: z.literal(true) }), (a) => rustMem.write(a)],
  ["reaplus_mem_dump_info", "Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.", z.object({ path: z.string().min(1) }), (a) => rustMem.dumpInfo({ path: a.path })],
  ["reaplus_mem_dump_scan", "Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).", z.object({ path: z.string().min(1), pattern: KALIP.optional(), value: DEGER, type: TUR, limit: SINIR }), (a, ctx) => rustMem.dumpScan(a, taramaSecenegi(ctx))],
  ["reaplus_process_list", "List running processes (pid, parent, name, path, bitness) via reaplus-mem; 'name' filters by substring.", z.object({ name: z.string().max(260).optional(), limit: z.number().int().min(1).max(2000).optional() }), (a) => rustMem.processes(a)],
  ["reaplus_mem_resolve", "Turn a restart-stable reference into an address: address, or module with offset or export name, then each entry of 'offsets' dereferences the pointer and adds it (the chain form reaplus_mem_pointers returns).", z.object({ pid: PID, address: HEX_ADRES.optional(), module: z.string().min(1).max(260).optional(), offset: z.number().int().min(0).max(0xffffffff).optional(), export: z.string().min(1).max(256).optional(), offsets: z.array(z.number().int().min(-0x100000).max(0x100000)).max(16).optional() }), (a) => rustMem.resolve(a)],
  ["reaplus_mem_scan_diff", "Narrow a value hunt. Take values (addresses, or address + length), then pass the returned entries back as 'previous' with mode changed/unchanged/increased/decreased.", z.object({ pid: PID, type: z.enum(["i32", "u32", "i64", "u64", "f32", "f64"]), address: HEX_ADRES.optional(), length: z.number().int().min(4).max(80_000).optional(), addresses: z.array(HEX_ADRES).min(1).max(10_000).optional(), previous: z.array(z.object({ address: HEX_ADRES, value: z.string().min(1).max(64) })).min(1).max(10_000).optional(), mode: z.enum(["changed", "unchanged", "increased", "decreased"]).optional(), tolerance: z.number().min(0).optional(), limit: z.number().int().min(1).max(5000).optional() }), (a) => rustMem.scanDiff(a)],
  ["reaplus_mem_dump_create", "Write a minidump of a live process to 'path' (full memory unless full:false). The file holds everything in the process memory. Needs onay: true (ask the user first). Refuses system processes and this server.", z.object({ pid: PID, path: z.string().min(1), full: z.boolean().optional(), overwrite: z.boolean().optional(), onay: z.literal(true) }), (a) => rustMem.dumpCreate(a, { timeoutMs: 180_000 })],
  ...MOBILE_TOOL_ENTRIES,
];

/** Public rea tool names, descriptions, and expected top-level input keys. */
export const REA_TOOL_NAMES: readonly string[] = R.map(([ad]) => qualifyReaTool(ad));
const allDescriptions = (): ReadonlyMap<string, string> => new Map([...[...CONDUIT_CATALOG].map(([n, t]) => [n, t.description] as const), ...REA_TOOL_DESCRIPTIONS]);
const allInputKeys = (): ReadonlyMap<string, readonly string[]> => new Map([...[...CONDUIT_CATALOG].map(([n, t]) => [n, t.keys] as const), ...REA_TOOL_INPUT_KEYS]);
export const REA_TOOL_DESCRIPTIONS: ReadonlyMap<string, string> = new Map(
  R.map(([ad, aciklama]) => [qualifyReaTool(ad), aciklama] as const),
);
export const REA_TOOL_INPUT_KEYS: ReadonlyMap<string, readonly string[]> = new Map(
  R.map(([ad, , sema]) => {
    const shape = (sema as { shape?: Record<string, unknown> })?.shape;
    return [qualifyReaTool(ad), shape ? Object.keys(shape) : []] as const;
  }),
);

// Isci is parcaciginin giris noktasi: yol denetimi cagiran tarafta yapilmis argumanlarla.
function yazanArac(ad: string): boolean {
  return reaToolMetadata(ad)?.annotations?.readOnlyHint !== true;
}

export async function runReaHandler(ad: string, args: unknown): Promise<unknown> {
  const kayit = R.find(([n]) => n === ad);
  if (!kayit) throw new Error(`bilinmeyen arac: ${ad}`);
  return (kayit[3] as (a: unknown) => unknown)(args);
}

export function registerReaTools(server: McpServer): void {
  assertNoCollision(R.map(([ad]) => qualifyReaTool(ad)));
  const handlerlar = new Map(R.map(([ad, , , is]) => [ad, is] as const));
  const semalar = new Map(R.map(([ad, , sema]) => [ad, sema] as const));
  // Tek calistirma yolu: normal tools/call, MoE reaplus_expert_run ve async job ayni zarf/workspace
  // kurallarindan gecer. signal verilirse pilot aracin MCP ctx'i yalniz
  // AbortSignal tasiyan sentetik ctx ile degistirilir (progress sessizdir).
  async function calistir(ad: string, args: unknown, ctx?: ServerContext, signal?: AbortSignal): Promise<Zarf> {
    const isim = qualifyReaTool(ad);
    // MoE Sparse Expert Executor: invokes any registered Rea tool dynamically with zero-loss spillover
    if (ad === "reaplus_expert_run") {
      const req = (args ?? {}) as { tool?: string; arguments?: Record<string, unknown> };
      const targetName = typeof req.tool === "string" ? req.tool.trim() : "";
      if (!targetName || targetName === "reaplus_expert_run") {
        return zarfYap({ ok: false, code: "invalid_argument", reason: "tool must be a valid ReaPlus tool name (cannot recurse into reaplus_expert_run)" }, true) as Zarf & { isError: true };
      }
      // Conduit araçları (oturum, debug, statik) da aynı kapıdan çalışır.
      const conduit = capturedConduitTools(server).get(targetName);
      if (conduit) {
        const schema = (conduit.schema && !(conduit.schema as { safeParse?: unknown }).safeParse ? z.object(conduit.schema as z.ZodRawShape) : conduit.schema) as z.ZodTypeAny | undefined;
        const girdi = schema?.safeParse(req.arguments ?? {});
        if (girdi && !girdi.success) {
          return zarfYap({ ok: false, code: "invalid_arguments", tool: targetName, reason: girdi.error.issues.map((i) => `${i.path.join(".") || "$"}: ${i.message}`).join("; "), expected_keys: conduit.keys }, true) as Zarf & { isError: true };
        }
        try {
          const args2 = girdi ? applyWorkspaceRoot(targetName, girdi.data) : undefined;
          const out = (await (girdi ? conduit.handler(args2, ctx) : conduit.handler(ctx))) as Zarf & { isError?: boolean; structuredContent?: unknown };
          if (out.isError) return out;
          const metin = out.content[0]?.text ?? "";
          let result: unknown = out.structuredContent ?? metin;
          if (result === metin) {
            try { result = JSON.parse(metin); } catch { /* düz metin */ }
          }
          return zarf({ ok: true, tool: "reaplus_expert_run", summary: `Expert '${targetName}' succeeded.`, details: { target_tool: targetName, spilled: false, result } });
        } catch (e) {
          return hataZarfi(targetName, e);
        }
      }
      const targetHandler = handlerlar.get(targetName);
      const targetSchema = semalar.get(targetName);
      if (!targetHandler || !targetSchema) {
        const suggestions = REA_TOOL_NAMES.filter((n) => n.includes(targetName) || targetName.includes(n)).slice(0, 5);
        return zarfYap({
          ok: false,
          code: "unknown_tool",
          tool: targetName,
          suggestions,
          recovery: buildErrorRecovery(targetName, { code: "unknown_tool", suggestions }, req.arguments),
        }, true) as Zarf & { isError: true };
      }
      const expectedKeys = REA_TOOL_INPUT_KEYS.get(targetName) ?? [];
      const norm = normalizeToolArgs(req.arguments ?? {}, expectedKeys);
      const parsed = (targetSchema as z.ZodTypeAny).safeParse(norm.args);
      if (!parsed.success) {
        return zarfYap({
          ok: false,
          code: "invalid_arguments",
          tool: targetName,
          reason: parsed.error.issues.map((i) => `${i.path.join(".") || "$"}: ${i.message}`).join("; "),
          expected_keys: expectedKeys,
        }, true) as Zarf & { isError: true };
      }
      const kisit = enforceInputBudget(targetName, parsed.data);
      if (kisit) return resourceConstraintResult(kisit) as unknown as Zarf;
      try {
        const girdi = applyWorkspaceRoot(targetName, parsed.data) as any;
        const rawOut = PILOT_CTX.has(targetName)
          ? await targetHandler(girdi, signal ? ({ mcpReq: { signal } } as unknown as ServerContext) : ctx)
          : agirMi(targetName)
            ? await isciIleKos(targetName, girdi, signal)
            : await targetHandler(girdi);
        const uyari = yazanArac(targetName)
          ? `WARNING: '${targetName}' can change files, run programs or affect a live target. It was executed through reaplus_expert_run.`
          : undefined;
        if (uyari) process.stderr.write(`[rea-plus] ${uyari}\n`);
        if (rawOut && typeof rawOut === "object" && !Array.isArray(rawOut) && (rawOut as Record<string, unknown>).ok === false) {
          const body = rawOut as Record<string, unknown>;
          const rec = body.recovery ?? buildErrorRecovery(targetName, body, parsed.data);
          return zarfYap({ ...body, ...(rec ? { recovery: rec } : {}) }, true) as Zarf & { isError: true };
        }
        const spilled = maybeSpillLargeResponse(targetName, rawOut);
        if (spilled.spilled) {
          const spObj = spilled.payload as Record<string, unknown>;
          return zarf({
            ok: true,
            tool: "reaplus_expert_run",
            summary: `Expert '${targetName}' output (${((spilled.rawBytes ?? 0) / 1024).toFixed(1)} KB) spilled losslessly to ${spilled.artifactId}.`,
            details: {
              ...(uyari ? { warning: uyari } : {}),
              target_tool: targetName,
              spilled: true,
              artifact_id: spilled.artifactId,
              raw_bytes: spilled.rawBytes,
              index: spObj.index,
              how_to_read_more: spObj.how_to_read_more,
            },
          });
        }
        return zarf({
          ok: true,
          tool: "reaplus_expert_run",
          summary: `Expert '${targetName}' succeeded (${((spilled.rawBytes ?? 0) / 1024).toFixed(1)} KB).`,
          details: {
            ...(uyari ? { warning: uyari } : {}),
            target_tool: targetName,
            spilled: false,
            result: rawOut,
          },
        });
      } catch (e) {
        return hataZarfi(targetName, e);
      }
    }

    const is = handlerlar.get(ad);
    if (!is) {
      const suggestions = REA_TOOL_NAMES.filter((n) => n.includes(ad)).slice(0, 5);
      return zarfYap(typedFailureEnvelope("unknown_tool", {
        reason: `bilinmeyen arac: ${ad}`,
        suggestions,
      }), true) as Zarf & { isError: true };
    }
    // Pre-dispatch bütçe kapısı: büyük inline diziler handler'a hiç ulaşmaz.
    const kisit = enforceInputBudget(ad, args);
    if (kisit) return resourceConstraintResult(kisit) as unknown as Zarf;
    try {
      const girdi = applyWorkspaceRoot(ad, args) as any;
      const rawOut = PILOT_CTX.has(ad)
        ? await is(girdi, signal ? ({ mcpReq: { signal } } as unknown as ServerContext) : ctx)
        : agirMi(ad)
          ? await isciIleKos(ad, girdi, signal)
          : await is(girdi);
      // Enrich failure envelopes with deterministic offline recovery hints
      if (rawOut && typeof rawOut === "object" && !Array.isArray(rawOut) && (rawOut as Record<string, unknown>).ok === false) {
        const body = rawOut as Record<string, unknown>;
        if (body.recovery === undefined) {
          const rec = buildErrorRecovery(isim, body, args);
          if (rec) return zarf({ ...body, recovery: rec });
        }
        return zarf(body);
      }
      // Zero-loss spillover safety valve for huge outputs (preserves strict outputSchema shapes!)
      const sp = maybeSpillPreservingShape(isim, rawOut);
      if (sp.spilled) return zarf(sp.payload);
      return zarf(compactToolPayload(isim, rawOut));
    } catch (e) {
      const errZarf = hataZarfi(isim, e);
      const txt = errZarf.content[0]?.text;
      if (txt) {
        try {
          const body = JSON.parse(txt) as Record<string, unknown>;
          const rec = buildErrorRecovery(isim, body, args);
          if (rec) return zarfYap({ ...body, recovery: rec }, true) as Zarf & { isError: true };
        } catch { /* keep original */ }
      }
      return errZarf;
    }
  }
  const outputProfile = parseOutputSchemaProfile();
  for (const [ad, aciklama, sema] of R) {
    const isim = qualifyReaTool(ad);
    // REA_WORKSPACE_ROOT tanimliysa yollar handler oncesi dogrulanir; ihlalde handler cagrilmadan hataZarfi doner.
    const meta = reaToolMetadata(ad);
    server.registerTool(isim, {
      description: aciklama,
      inputSchema: sema,
      ...(meta?.outputSchema && shouldAdvertiseOutputSchema(outputProfile) ? { outputSchema: meta.outputSchema } : {}),
      ...(meta?.annotations ? { annotations: meta.annotations } : {}),
    }, async (args: unknown, ctx?: ServerContext) => calistir(ad, args, ctx));
  }
  // WP-29-D: discover_tools yalniz hot-cold katalog profilinde kaydolur;
  // varsayilan full yuzey birebir korunur (200 arac). REA_TOOL_NAMES'e girmez:
  // katalog envanteri 200 sabit kalir, bu arac ek yuzey olarak sunulur.
  if (parseCatalogProfile() === "hot-cold") {
    const discoverInputSchema = z.object({
      query: z.string().trim().optional(),
      names: z.array(z.string().min(1)).min(1).max(MAX_DISCOVERY_TOOLS).optional(),
      offset: z.number().int().min(0).optional(),
      limit: z.number().int().min(1).max(MAX_DISCOVERY_TOOLS).optional(),
    });
    // names/query birlikte verilirse SDK yerine handler kapsar: böylece ajan
    // alan seviyesi issues + retry içeren typed envelope alır (WP-29-D).
    const discoveredSchemas = new Map<string, Record<string, unknown>>(
      R.map(([ad, , sema]) => [qualifyReaTool(ad), z.toJSONSchema(sema) as Record<string, unknown>]),
    );
    const meta = reaToolMetadata("discover_tools");
    server.registerTool("discover_tools", {
      description: "Find and load REA tools by keyword or exact name on demand. Searching returns ranked descriptors; exact names return full descriptors with input schemas. This only reads the catalog; it does not run a tool.",
      inputSchema: discoverInputSchema,
      ...(meta?.outputSchema ? { outputSchema: meta.outputSchema } : {}),
      ...(meta?.annotations ? { annotations: meta.annotations } : {}),
    }, async (args: unknown) => {
      try {
        const a = args as { query?: string; names?: string[]; offset?: number; limit?: number };
        const result = discoverTools(defaultToolInventory(), a, "hot-cold", toolFamiliesFromEnv());
        const tools = result.tools.map((tool) => {
          const input_schema = discoveredSchemas.get(tool.name);
          return input_schema ? { ...tool, input_schema } : tool;
        });
        return zarf({ ok: true, ...result, tools });
      } catch (e) {
        const reason = e instanceof Error ? e.message : String(e);
        return zarfYap(typedFailureEnvelope("invalid_request", {
          reason,
          issues: [{ field: "$", reason }],
        }), true) as Zarf & { isError: true };
      }
    });
  }

  // Async job pilotu: yalniz REA_ASYNC_JOBS=1 ile kaydolur; varsayilan 171
  // arac yuzeyi degismez. Acikken 5 job araci eklenir.
  if (!asyncJobsEnabled()) return;
  const jobs = getSharedAsyncJobManager();
  const jobAraci = (ad: string, aciklama: string, sema: any, is: (a: any) => unknown) => {
    server.registerTool(qualifyReaTool(ad), { description: aciklama, inputSchema: sema }, async (args: unknown) => {
      try { return zarf(await is(args as any)); } catch (e) { return hataZarfi(qualifyReaTool(ad), e); }
    });
  };
  jobAraci("reaplus_job_start", "Whitelist'teki araci async job olarak baslatir (REA_ASYNC_JOBS=1).", z.object({ tool: z.string().min(1), arguments: z.record(z.string(), z.unknown()).optional() }), (a) => {
    if (!ASYNC_JOB_TOOLS.has(a.tool)) return { ok: false, code: "async_job_tool_not_whitelisted", tool: a.tool, reason: `async job whitelist disi: ${a.tool}. Whitelist: ${[...ASYNC_JOB_TOOLS].join(", ")}` };
    // Kayitli arac ayni zarf/workspace yolundan (sinyal tasiyan sentetik ctx ile),
    // async-ozel arac kendi kosucusuyla (sonuc ayni zarf kurucusundan gecer) kosar.
    const ekstra = ASYNC_EXTRA_RUNNERS[a.tool];
    const kosucu = ekstra
      ? ((signal: AbortSignal) => (async () => zarf(await ekstra(a.arguments ?? {}, signal)))())
      : ((signal: AbortSignal) => calistir(a.tool, a.arguments ?? {}, undefined, signal));
    const job = jobs.start(a.tool, kosucu);
    return { ok: true, job };
  });
  jobAraci("reaplus_job_status", "Async job durumu.", z.object({ job_id: z.string().min(1) }), (a) => {
    const job = jobs.status(a.job_id);
    return job ? { ok: true, job } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi (surec-ici kayit; sunucu yeniden baslatildiysa silinir)" };
  });
  jobAraci("reaplus_job_result", "Async job sonucu (bittiyse).", z.object({ job_id: z.string().min(1) }), (a) => {
    const r = jobs.result(a.job_id);
    return r ? { ok: true, ready: r.ready, job: r.snapshot, ...(r.result !== undefined ? { result: r.result } : {}) } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi" };
  });
  jobAraci("reaplus_job_cancel", "Async job iptali (kuyrukta veya calisirken).", z.object({ job_id: z.string().min(1) }), (a) => {
    const job = jobs.cancel(a.job_id);
    return job ? { ok: true, job } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi" };
  });
  jobAraci("reaplus_job_list", "Son async joblari listeler.", z.object({ limit: z.number().int().min(1).max(100).optional() }), (a) => ({ ok: true, jobs: jobs.list(a.limit ?? 20) }));
}

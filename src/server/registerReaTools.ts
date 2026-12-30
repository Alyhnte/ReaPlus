// rea-plus merkezi rea kayıtları: TÜMÜ gerçek bağlı (hopper/ida/jeb hariç kapılı).
// Conduit 30 ismi donduruldu; rea kökenliler qualifyReaTool ile korunur.
import type { JSONObject, McpServer, ServerContext } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { assertNoCollision, qualifyReaTool } from "../facade/toolNamespace.js";
import { sniffBytes } from "../facade/sniff.js";
import { bestMotor } from "../facade/confidence.js";
import { resolveChain } from "../facade/fallback.js";
import { missingReason } from "../facade/missingReasons.js";
import { suggestConfig } from "../facade/configSuggest.js";
import { rea_evm_selector, rea_wasm_exports, rea_wasm_decode } from "../rea-domains/wasm-evm/WasmEvmBridge.js";
import { rea_wasm_validate, rea_evm_disasm } from "../rea-domains/wasm-evm/EvmTools.js";
import { rea_cutter_funcs, rea_cutter_disasm, rea_cutter_xrefs, rea_cutter_strings, rea_cutter_decompile, rea_cutter_caps } from "../rea-domains/cutter/CutterBridge.js";
import { rea_ghidra_analyze, rea_ghidra_funcs, rea_ghidra_decompile, rea_ghidra_xrefs, rea_ghidra_strings, rea_ghidra_disasm, rea_ghidra_vt, rea_ghidra_trace, rea_ghidra_apply_signature, rea_ghidra_define_type, rea_ghidra_batch_decompile } from "../rea-domains/ghidra/GhidraBridge.js";
import { rea_android_jni } from "../rea-domains/android/JadxBridge.js";
import { rea_jadx_manifest, rea_jadx_classes, rea_jadx_decompile, rea_jadx_full, rea_jadx_methods, rea_jadx_xrefs, rea_jadx_read, rea_jadx_class_view, rea_jadx_method_view } from "../rea-domains/android/JadxBridge.js";
import { rea_apktool_decode, rea_apktool_info, rea_apktool_build, rea_apktool_framework, rea_apktool_caps, rea_apktool_resources } from "../rea-domains/android/ApktoolBridge.js";
import { rea_adb_devices, rea_adb_packages, rea_adb_install, rea_adb_logcat, rea_adb_screencap, rea_adb_ls } from "../rea-domains/android/AdbBridge.js";
import { rea_adb_pull } from "../rea-domains/android/AdbPull.js";
import { rea_apk_splits } from "../rea-domains/android/ApkSplits.js";
import { rea_electron_fuses } from "../rea-domains/electron/ElectronFuses.js";
import { rea_electron_ipc } from "../rea-domains/electron/ElectronIpc.js";
import { rea_electron_window } from "../rea-domains/electron/ElectronWindow.js";
import { rea_sqlite_snapshot, rea_sqlite_query } from "../rea-domains/sqlite/SqliteSnapshot.js";
import { rea_binary_hardening, rea_byte_entropy, rea_file_strings, rea_toolchain_identify, rea_pe_deep, rea_elf_deep } from "../rea-domains/binary-intel/BinaryIntel.js";
import { rea_apk_signature, rea_model_inspect, rea_wheel_inspect, rea_evtx_inspect, rea_yara_scan } from "../rea-domains/forensics/ForensicsIntel.js";
import { rea_minidump_inspect_native, rea_packer_identify, rea_legacy_native_inspect, rea_raw_bytes_inspect } from "../rea-domains/nextgen/WindowsNativeNext.js";
import { rea_android_axml_inspect, rea_android_forensics_inspect, rea_evidence_markdown } from "../rea-domains/nextgen/AndroidMobileNext.js";
import { reaFirmwareFsInspect, reaFirmwareMmioScan } from "../rea-domains/nextgen/FirmwareHardwareNext.js";
import { reaWeb3DeepInspect, reaGameArchiveInspect, reaProBridgesCaps } from "../rea-domains/nextgen/Web3GameProvidersNext.js";
import { rea_deb_inspect, rea_pkg_inspect } from "../rea-domains/artifact/DebPkgTools.js";
import { rea_vsix_inspect, rea_oci_inspect } from "../rea-domains/artifact/VsixOciTools.js";
import { rea_uefi_inspect, rea_uefi_extract, rea_uefi_nvram_inspect } from "../rea-domains/artifact/UefiTools.js";
import { rea_gpu_header_inspect, rea_beam_inspect, rea_pyc_inspect, rea_v8cache_inspect } from "../rea-domains/artifact/HeaderTools.js";
import { rea_rom_inspect, rea_auditlog_inspect, rea_devicetree_inspect, rea_fwimage_inspect } from "../rea-domains/artifact/FirmwareImageTools.js";
import { angrExplore, aflFuzz, lldbScript, ttdInfo } from "../rea-domains/research/ExternalEngines.js";
import { agirMi, isciIleKos } from "./heavyRunner.js";
import { rea_dotnet_metadata, rea_dotnet_cil, rea_il2cpp_metadata, rea_il2cpp_dump, rea_il2cpp_methods } from "../rea-domains/dotnet/ManagedInspector.js";
import { rea_r2_callgraph, rea_r2_esil, rea_r2_debug } from "../rea-domains/r2plus/R2Plus.js";
import { rea_frida_pause, rea_frida_resume, rea_frida_step, rea_frida_cond, rea_frida_stalker } from "../rea-domains/frida-plus/FridaPlus.js";
import { rea_frida_api } from "../rea-domains/frida-plus/ApiTracer.js";
import { rea_upx_info, rea_upx_unpack, rea_ilspy_decompile, rea_unpack_try } from "../rea-domains/unpack/Unpack.js";
import { rea_unpack_hunt } from "../rea-domains/unpack/UnpackHunt.js";
import { rea_net_capture } from "../rea-domains/behavior/NetCapture.js";
import { rea_behavior_timeline } from "../rea-domains/behavior/BehaviorTimeline.js";
import { rea_browser_scenario, rea_browser_har_import, rea_browser_caps, rea_browser_nav, rea_browser_click, rea_browser_shot, rea_browser_targets, rea_browser_compare } from "../rea-domains/firmware-browser/BrowserBridge.js";
import { rea_process_run_async, rea_process_compare, rea_process_caps } from "../rea-domains/firmware-browser/ProcessCapture.js";
import { pilotContextFromCtx, onAbort, toolStageProgress } from "./progress.js";
import { rea_js_sourcemap, rea_js_bundle, rea_js_runtime_observe, rea_js_source_bundle } from "../rea-domains/javascript/JsAnalyzer.js";
import { registry, sessionSnapshot, SessionExpiredError, SessionNotFoundError } from "../conduit-core/registry.js";
import { rea_diff_match, rea_diff_summary } from "../rea-domains/javascript/BinaryDiff.js";
import { rea_recon_funcs, rea_recon_harness, rea_recon_tag } from "../rea-domains/javascript/ReconHarness.js";
import { rea_crash_append, rea_crash_timeline, rea_crash_hint } from "../rea-domains/wasm-evm/CrashTimeline.js";
import { rea_dos_mz, rea_dos_int21, rea_mips_funcs, rea_mips_psp_profile } from "../rea-domains/wasm-evm/DosMipsBridge.js";
import { rea_aot_detect, rea_aot_objc, rea_aot_swift, rea_aot_profile } from "../rea-domains/wasm-evm/NativeAotBridge.js";
import { rea_go_module, rea_go_version, rea_go_funclines, rea_go_goresym, rea_go_buildinfo, rea_pwn_elf_layout, rea_pwn_gadgets } from "../rea-domains/wasm-evm/GoPwnBridge.js";
import { rea_firmware_extract, rea_firmware_handoff, rea_firmware_caps } from "../rea-domains/firmware-browser/FirmwareBridge.js";
import { buildEvidenceBundle, verifyEvidenceBundleDetailed } from "../facade/evidenceBundle.js";
import { projectApplicationGraph } from "../facade/appGraph.js";
import { defaultToolInventory, discoverTools, MAX_DISCOVERY_TOOLS } from "./catalogDiscovery.js";
import { parseCatalogProfile, toolFamiliesFromEnv } from "./toolsets.js";
import { build_reconstruction_obligation_ledger, advanceObligation, verifyObligationChain, closeObligationLedger, summarizeObligationLedger } from "../facade/obligationLedger.js";
import { rea_flutter_scan, rea_flutter_payload, rea_flutter_snapshot, rea_flutter_blutter, rea_flutter_aot_header } from "../rea-domains/flutter/Flutter.js";
import { rea_apple_macho, rea_apple_plist, rea_apple_bundle } from "../rea-domains/apple/Apple.js";
import { rea_macho_info, rea_macho_loads, rea_macho_otool, rea_macho_objc, rea_macho_classdump, rea_macho_function_starts } from "../rea-domains/apple/MachoBridge.js";
import { rea_bindiff_fonksiyonlar, rea_bindiff_karsilastir } from "../rea-domains/diff/BinaryDiff.js";
import { rea_hap_liste, rea_hap_manifest } from "../rea-domains/harmony/Harmony.js";
import { rea_pe_info, rea_pe_imports, rea_pe_sections, rea_pe_overlay } from "../rea-domains/winpe/PeReader.js";
import { rea_wasm_sections, rea_wasm_imports } from "../rea-domains/wasm-evm/WasmInfo.js";
import { rea_evm_stats, rea_evm_selectors } from "../rea-domains/wasm-evm/EvmInfo.js";
import { rea_dos_com, rea_dos_psp } from "../rea-domains/dos/DosCom.js";
import { rea_managed_compare, rea_managed_verify, rea_managed_import } from "../rea-domains/dotnet/ManagedWorkflow.js";
import { rea_readiness, rea_coverage } from "../facade/readiness.js";
import { rea_hopper_istek, rea_hopper_tara } from "../rea-domains/hopper/HopperProvider.js";
import { rea_ida_idb, rea_ida_flirt, rea_ida_hexrays_caps } from "../rea-domains/ida/IdaProvider.js";
import { rea_kuna_caps, rea_kuna_selection } from "../rea-domains/providers/KunaProvider.js";
import { rea_release_exposure } from "../rea-domains/application/ReleaseExposure.js";
import { rea_guided_workflows } from "../rea-domains/application/GuidedWorkflows.js";
import { rea_analysis_settings, rea_analysis_settings_validate } from "../facade/analysisSettings.js";
import { rea_jeb_sorgu, rea_jeb_units } from "../rea-domains/jeb/JebProvider.js";
import { rea_crash_kayit_parse, rea_crash_ozet } from "../rea-domains/crash/RecordedCrash.js";
import { rea_fs_snapshot, rea_fs_diff } from "../rea-domains/process/FsJournal.js";
import { rea_storage_dump, rea_console_yakala } from "../rea-domains/browser/BrowserDepth.js";
import { rea_js_require, rea_js_export_shape } from "../rea-domains/javascript/JsDepth.js";
import { rea_investigate } from "../facade/investigate.js";
import { rea_autopilot } from "../facade/autopilot.js";
import { rea_route_intent } from "../facade/intentRouter.js";
import { buildErrorRecovery } from "./errorRecovery.js";
import { compactToolPayload } from "./responseCompactor.js";
import { maybeSpillLargeResponse, maybeSpillPreservingShape, rea_artifact_query } from "./artifactStore.js";
import { routeMoeExperts } from "./moeRouter.js";
import { normalizeToolArgs } from "./argNormalizer.js";
import { rea_dosya_izi, rea_registry_izi } from "../rea-domains/behavior/FileRegProfiles.js";
import { rea_behavior_full } from "../rea-domains/behavior/BehaviorFull.js";
import { rea_behavior_run } from "../rea-domains/behavior/BehaviorRun.js";
import type { DavranışOlay } from "../rea-domains/behavior/BehaviorTimeline.js";
import type { ApiOlay } from "../rea-domains/behavior/FileRegProfiles.js";
import { rea_pdb_yolu, reaPdbIndirKayitHandler, REA_PDB_INDIR_ACIKLAMA } from "../rea-domains/typedef/PdbReader.js";
import { rea_dwarf_ozet } from "../rea-domains/typedef/DwarfReader.js";
import { rea_typedef_oner } from "../rea-domains/typedef/TypeSpread.js";
import { rea_scan_repo, rea_scan_repo_paralel } from "../rea-domains/reposcan/RepoScan.js";
import { pcapAkislar, rea_pcap_packets } from "../rea-domains/behavior/PcapBridge.js";
import { rea_android_dinamik_recete, rea_android_recete_dogrula } from "../rea-domains/android/DynamicRecipe.js";
import { rea_crypto_constants, rea_anti_analysis_scan, rea_string_deobfuscate, rea_protobuf_wire_decode } from "../rea-domains/re-workbench/CoreReIntel.js";
import { rea_project_cache } from "../rea-domains/re-workbench/ProjectCache.js";
import { rea_kb_annotate, rea_kb_export } from "../rea-domains/re-workbench/KnowledgeBase.js";
import { rea_dotnet_cil_inspect, rea_js_deobfuscate, rea_android_jni_map, rea_pcap_streams_ja3 } from "../rea-domains/re-workbench/DeepDomainUpgrades.js";
import { rea_capability_matrix } from "../rea-domains/apex-re/CapabilityMatrix.js";
import { rea_patch_diff } from "../rea-domains/apex-re/PatchDiff.js";
import { rea_api_hash_emu } from "../rea-domains/apex-re/ApiHashEmu.js";
import { rea_hook_yara_synth } from "../rea-domains/apex-re/HookYaraSynth.js";
import { rea_protocol_infer } from "../rea-domains/apex-re/ProtocolInfer.js";
import * as rustMem from "../rea-domains/memory/RustMemory.js";
import { applyWorkspaceRoot } from "./workspaceRoot.js";
import { enforceInputBudget, resourceConstraintResult } from "../facade/compactSchema.js";
import { parseOutputSchemaProfile, shouldAdvertiseOutputSchema } from "./conduitMetadata.js";
import { existsSync } from "node:fs";
import { reaToolMetadata } from "./toolMetadata.js";
import { ASYNC_JOB_TOOLS, getSharedAsyncJobManager, asyncJobsEnabled } from "./asyncJobs.js";

const P = z.object({ path: z.string().min(1) });
const J = z.object({ text: z.string().min(1) });
const O = z.object({});
const B64 = z.object({ b64: z.string().min(1) });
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

// rea_scan_repo: asenkron parcaki salt-okur tarama. Abort yarisi kazanirsa aninda
// cancelled doner; artik tarama sozu kendi halinde biter (surec/timer/acik dosya
// uretmez, yalniz bellek ici okuma).
export async function reaScanRepoStaged(a: any, ctx?: ServerContext): Promise<unknown> {
  const arac = "rea_scan_repo";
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
      return rea_scan_repo(yol);
    }
    await asama.advance("girdi", "girdi dogrulandi");
    const tarama = rea_scan_repo(yol);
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

// rea_jadx_full: senkron bloklayan kosu (jadx spawnSync). Abort ORTADA islenemez
// (event-loop kilitli, cocuk handle'i disarida yok): iptal yalniz oncesinde
// (jadx hic dogmaz) ve sonrasinda (geciken sonuc atilir) hukum giyer. Bu yuzden
// async whitelist'e GIRMEZ; yalniz kaba gercek-asama progress baglanir.
export async function reaJadxFullStaged(a: any, ctx?: ServerContext): Promise<unknown> {
  const arac = "rea_jadx_full";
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
      return rea_jadx_full(apk, out);
    }
    await asama.advance("girdi", "girdi dogrulandi");
    const sonuc = rea_jadx_full(apk, out); // bloklayan cagri: ara-ilerleme uretmez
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

// rea_behavior_run: async-OZEL kosucu (senkron yuzeyde kayit YOK: kapaliyken 171
// korunur). Argumanlar job arguments'tan alinir; abort yarisini kazanirsa aninda
// cancelled doner, artik hedef surec kosunun kendi zaman asimi temizligiyle olur.
export async function reaBehaviorJob(girdi: unknown, signal: AbortSignal | undefined): Promise<unknown> {
  const arac = "rea_behavior_run";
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
    const kosu = rea_behavior_run(cmd, {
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
  rea_behavior_run: (girdi, signal) => reaBehaviorJob(girdi, signal),
};

// Ikinci arguman yalniz pilot araca gecirilir (PILOT_CTX); diger handler'lar tek argumanla cagrilir.
type H = (a: any, ctx?: ServerContext) => Promise<unknown> | unknown;
// Progress/cancel pilotu + Dalga E/2'de baglanan uzun araclar: SDK ctx
// (AbortSignal + paced progress) yalniz PILOT_CTX uyelerine ulasir; pilot satiri degismez.
const PILOT_CTX = new Set(["rea_process_run", "rea_scan_repo", "rea_jadx_full", "rea_mem_scan", "rea_mem_pointers", "rea_mem_dump_scan"]);
// reaplus-mem girdileri (Rust bellek programi); sinirlar rust/reaplus-mem ile aynidir.
const PID = z.number().int().min(1).max(0xffffffff);
const HEX_ADRES = z.string().regex(/^0x[0-9a-fA-F]{1,16}$/, "address must look like 0x1a2b");
const KALIP = z.string().min(1).max(1024);
const SINIR = z.number().int().min(1).max(10_000).optional();
const DEGER = z.union([z.number(), z.string().min(1).max(256)]).optional();
const TUR = z.enum(["i32", "u32", "i64", "u64", "f32", "f64", "utf8", "utf16"]).optional();
// Tarama komutlari buyuk hedefte 30 sn varsayilanini asabilir.
const taramaSecenegi = (ctx?: ServerContext) => ({ timeoutMs: 120_000, ...(ctx?.mcpReq?.signal ? { signal: ctx.mcpReq.signal } : {}) });
const R: Array<[string, string, any, H]> = [
  ["rea_evm_selector", "EVM 4-byte selector (keccak, offline).", z.object({ sig: z.string().min(1) }), (a) => rea_evm_selector(a.sig)],
  ["rea_wasm_exports", "WAT export listesi (offline).", z.object({ wat: z.string().min(1) }), (a) => rea_wasm_exports(a.wat)],
  ["rea_wasm_decode", "WASM/WAT decode (wabt).", P, (a) => rea_wasm_decode(a.path)],
  ["rea_wasm_validate", "WASM validation (wasm-validate).", P, (a) => rea_wasm_validate(a.path)],
  ["rea_evm_disasm", "EVM bytecode disassembly (offline).", z.object({ hex: z.string().min(1) }), (a) => rea_evm_disasm(a.hex)],
  ["rea_sniff", "File type + engine suggestion (magic-byte).", z.object({ b64dosya: z.string().min(1) }), (a) => sniffBytes(b64(a.b64dosya))],
  ["rea_best_motor", "Best engine for a target type (scored).", z.object({ tip: z.string().min(1), adaylar: z.array(z.string()).min(1) }), (a) => bestMotor(a.tip, a.adaylar)],
  ["rea_fallback", "Birincil yoksa yedek zincir.", z.object({ birincil: z.string().min(1), mevcut: z.array(z.string()) }), (a) => resolveChain(a.birincil, new Set(a.mevcut))],
  ["rea_missing_reason", "Missing tool + install command.", z.object({ eksik: z.string().min(1), platform: z.string().optional() }), (a) => missingReason(a.eksik, (a.platform ?? process.platform))],
  ["rea_config_suggest", "MCP config snippet for the engines found.", z.object({ bulunan: z.array(z.string()) }), (a) => ({ snippet: suggestConfig(a.bulunan) })],
  ["rea_ghidra_analyze", "Ghidra headless import and analysis (with optional -processor language ID).", z.object({ path: z.string().min(1), processor: z.string().min(3).max(64).optional() }), (a) => rea_ghidra_analyze(a.path, a.processor)],
  ["rea_ghidra_funcs", "Ghidra fonksiyon listesi.", P, (a) => rea_ghidra_funcs(a.path)],
  ["rea_ghidra_decompile", "Ghidra pseudo-code.", ADDR, (a) => rea_ghidra_decompile(a.path, a.addr)],
  ["rea_ghidra_xrefs", "Ghidra xref listesi.", ADDR, (a) => rea_ghidra_xrefs(a.path, a.addr)],
  ["rea_ghidra_strings", "[HEAVY/EXTERNAL] Ghidra headless string list (prefer rea_file_strings for fast offline strings).", P, (a) => rea_ghidra_strings(a.path)],
  ["rea_ghidra_disasm", "Ghidra disassembly.", ADDR, (a) => rea_ghidra_disasm(a.path, a.addr)],
  ["rea_ghidra_vt", "Function diff of two binaries (version tracking).", z.object({ eski: z.string().min(1), yeni: z.string().min(1) }), (a) => rea_ghidra_vt(a.eski, a.yeni)],
  ["rea_ghidra_trace", "Snapshot -> Ghidra Trace import.", z.object({ path: z.string().min(1), kayit: z.string().min(1) }), (a) => rea_ghidra_trace(a.path, a.kayit)],
  ["rea_ghidra_apply_signature", "Apply a function prototype/name in the ephemeral Ghidra project (headless only).", z.object({ path: z.string().min(1), addr: z.string().min(1), signature: z.string().min(1) }), (a) => rea_ghidra_apply_signature(a.path, a.addr, a.signature)],
  ["rea_ghidra_define_type", "Define a struct/typedef/function type in the ephemeral Ghidra project from JSON spec.", z.object({ path: z.string().min(1), spec: z.string().min(1) }), (a) => rea_ghidra_define_type(a.path, a.spec)],
  ["rea_ghidra_batch_decompile", "Batch-decompile up to 50 addresses in one call (bounded headless runs).", z.object({ path: z.string().min(1), addrs: z.string().min(1) }), (a) => rea_ghidra_batch_decompile(a.path, a.addrs)],
  ["rea_kuna_caps", "Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).", O, () => rea_kuna_caps()],
  ["rea_kuna_selection", "Kuna engine selection for a target (decision only; no analysis run).", z.object({ path: z.string().min(1) }), (a) => rea_kuna_selection(a.path)],
  ["rea_ida_hexrays_caps", "Probe Hex-Rays IDA headless MCP readiness (protocol: hexrays).", O, () => rea_ida_hexrays_caps()],
  ["rea_cutter_funcs", "Cutter/rizin fonksiyon listesi.", P, (a) => rea_cutter_funcs(a.path)],
  ["rea_cutter_disasm", "Cutter/rizin disassembly.", ADDR, (a) => rea_cutter_disasm(a.path, a.addr)],
  ["rea_cutter_xrefs", "Cutter/rizin xref listesi.", ADDR, (a) => rea_cutter_xrefs(a.path, a.addr)],
  ["rea_cutter_strings", "[EXTERNAL] Cutter/rizin string list (prefer rea_file_strings for fast offline strings).", P, (a) => rea_cutter_strings(a.path)],
  ["rea_cutter_decompile", "Cutter pseudo-decompilation.", ADDR, (a) => rea_cutter_decompile(a.path, a.addr)],
  ["rea_cutter_caps", "Cutter/rizin capability probe.", O, () => rea_cutter_caps()],
  ["rea_jadx_manifest", "[NEEDS JAVA/JADX] APK manifest summary (prefer rea_android_axml_inspect for instant zero-Java offline decoding).", z.object({ apk_path: z.string().min(1) }), (a) => rea_jadx_manifest(a.apk_path)],
  ["rea_jadx_classes", "APK class list.", z.object({ apk_path: z.string().min(1) }), (a) => rea_jadx_classes(a.apk_path)],
  ["rea_jadx_decompile", "Decompile a single APK class.", z.object({ apk_path: z.string().min(1), sinif: z.string().min(1), out: z.string().min(1) }), (a) => rea_jadx_decompile(a.apk_path, a.sinif, a.out)],
  ["rea_jadx_full", "APK tam decompile.", z.object({ apk_path: z.string().min(1), out: z.string().min(1) }), (a, ctx) => reaJadxFullStaged(a, ctx)],
  ["rea_jadx_methods", "Method list from decompile output.", z.object({ dir: z.string().min(1) }), (a) => rea_jadx_methods(a.dir)],
  ["rea_jadx_xrefs", "Term search across decompile output.", z.object({ dir: z.string().min(1), terim: z.string().min(1) }), (a) => rea_jadx_xrefs(a.dir, a.terim)],
  ["rea_jadx_read", "Read a decompiled class (400 lines).", z.object({ dir: z.string().min(1), sinif: z.string().min(1) }), (a) => rea_jadx_read(a.dir, a.sinif)],
  ["rea_jadx_class_view", "Bounded class view over existing jadx output (fields/methods pages).", z.object({ ciktiDir: z.string().min(1), sinif: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_jadx_class_view(a.ciktiDir, a.sinif, { offset: a.offset, limit: a.limit })],
  ["rea_jadx_method_view", "Bounded method body view over existing jadx output.", z.object({ ciktiDir: z.string().min(1), sinif: z.string().min(1), yontem: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_jadx_method_view(a.ciktiDir, a.sinif, a.yontem, { offset: a.offset, limit: a.limit })],
  ["rea_android_jni", "Extract static JNI bindings from native source text (offline).", z.object({ text: z.string().min(1), dosya: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_android_jni(a.text, { dosya: a.dosya, offset: a.offset, limit: a.limit })],
  ["rea_apktool_decode", "APK decode (resource).", z.object({ apk_path: z.string().min(1), out: z.string().min(1) }), (a) => rea_apktool_decode(a.apk_path, a.out)],
  ["rea_apktool_info", "apktool+aapt2 versions.", O, () => rea_apktool_info()],
  ["rea_apktool_build", "Decode dizinden APK rebuild.", z.object({ dir: z.string().min(1), out: z.string().min(1) }), (a) => rea_apktool_build(a.dir, a.out)],
  ["rea_apktool_framework", "Framework APK kurulumu.", P, (a) => rea_apktool_framework(a.path)],
  ["rea_apktool_caps", "apktool capability probe.", O, () => rea_apktool_caps()],
  ["rea_apktool_resources", "List apktool res/values locale tables with bounded paging.", z.object({ projeDir: z.string().min(1), locale: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_apktool_resources(a.projeDir, { locale: a.locale, offset: a.offset, limit: a.limit })],
  ["rea_adb_devices", "List of connected devices (bounded paging).", z.object({ limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => rea_adb_devices(a.limit, a.offset)],
  ["rea_adb_packages", "List of installed packages (scope + bounded paging).", z.object({ seri: z.string().optional(), filtre: z.string().optional(), scope: z.enum(["all", "third-party", "system"]).optional(), limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => rea_adb_packages(a.seri, a.filtre, { scope: a.scope, limit: a.limit, offset: a.offset })],
  ["rea_adb_install", "APK cihaza kurulum.", z.object({ apk_path: z.string().min(1), seri: z.string().optional() }), (a) => rea_adb_install(a.apk_path, a.seri)],
  ["rea_adb_logcat", "Device logcat dump (bounded window).", z.object({ seri: z.string().optional(), satir: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => rea_adb_logcat(a.seri, a.satir ?? 200, a.offset ?? 0)],
  ["rea_adb_ls", "List a remote directory via adb shell ls (bounded paging).", z.object({ path: z.string().min(1), seri: z.string().optional(), limit: z.number().int().positive().optional(), offset: z.number().int().nonnegative().optional() }), (a) => rea_adb_ls(a.path, { seri: a.seri, limit: a.limit, offset: a.offset })],
  ["rea_adb_screencap", "Device screenshot.", z.object({ seri: z.string().optional(), out: z.string().min(1) }), (a) => rea_adb_screencap(a.seri, a.out)],
  ["rea_dotnet_metadata", "Assembly metadata okuma.", P, (a) => rea_dotnet_metadata(a.path)],
  ["rea_dotnet_cil", "CIL method dump (dnfile).", z.object({ path: z.string().min(1), filtre: z.string().optional() }), (a) => rea_dotnet_cil(a.path, a.filtre)],
  ["rea_r2_callgraph", "r2 function call graph.", P, (a) => rea_r2_callgraph(a.path)],
  ["rea_r2_esil", "r2 ESIL emulation regs.", ADDR, (a) => rea_r2_esil(a.path, a.addr)],
  ["rea_r2_debug", "r2 toplu debug (bp+regs).", ADDR, (a) => rea_r2_debug(a.path, a.addr)],
  ["rea_frida_pause", "Suspend the target process (NtSuspend).", z.object({ pid: z.number().int().positive() }), (a) => rea_frida_pause(a.pid)],
  ["rea_frida_resume", "Resume a suspended process.", z.object({ pid: z.number().int().positive() }), (a) => rea_frida_resume(a.pid)],
  ["rea_frida_step", "Next-instruction emulation.", z.object({ pid: z.number().int().positive(), adres: ADRES.optional() }), (a) => rea_frida_step(a.pid, a.adres)],
  ["rea_frida_cond", "Conditional breakpoint.", z.object({ pid: z.number().int().positive(), adres: ADRES, kosul: z.string().min(1) }), (a) => rea_frida_cond(a.pid, a.adres, a.kosul)],
  ["rea_frida_stalker", "Stalker call tracing.", z.object({ pid: z.number().int().positive(), sure_ms: z.number().int().positive().optional() }), (a) => rea_frida_stalker(a.pid, undefined, a.sure_ms)],
  ["rea_frida_api", "API tracer (isim+args+retval).", z.object({ pid: z.number().int().positive(), desen: z.string().optional() }), (a) => rea_frida_api(a.pid, a.desen)],
  ["rea_upx_info", "[EXTERNAL] Check UPX compression via upx CLI (prefer rea_packer_identify for 20+ packers offline).", P, (a) => rea_upx_info(a.path)],
  ["rea_upx_unpack", "UPX unpack.", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => rea_upx_unpack(a.path, a.out)],
  ["rea_ilspy_decompile", ".NET C# decompile.", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => rea_ilspy_decompile(a.path, a.out)],
  ["rea_unpack_try", "Automatic unpack routing.", P, (a) => rea_unpack_try(a.path)],
  ["rea_unpack_hunt", "Guided flow for an unknown packer.", P, (a) => rea_unpack_hunt(a.path)],
  ["rea_net_capture", "Local network capture (HAR).", z.object({ url: z.string().min(1) }), (a) => rea_net_capture(a.url)],
  ["rea_pcap_oku", "PCAP stream reassembly. With a keylog file, real TLS is decrypted through tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).", z.object({ path: z.string().min(1), keylog: z.string().optional() }), (a) => pcapAkislar(a.path, a.keylog ? { keylogYol: a.keylog } : undefined)],
  ["rea_pcap_packets", "Bounded classic-pcap packet inventory (producer limits explicit).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), max_packets: z.number().int().positive().optional(), max_captured_bytes_per_packet: z.number().int().positive().optional(), total_scan_cap: z.number().int().positive().optional() }), (a) => rea_pcap_packets(a.path, { offset: a.offset, limit: a.limit, max_packets: a.max_packets, max_captured_bytes_per_packet: a.max_captured_bytes_per_packet, total_scan_cap: a.total_scan_cap })],
  ["rea_behavior_timeline", "Event timeline + summary.", z.object({ olaylar: z.string().min(1) }), (a) => {
    const p = jsonParse<any[]>("rea_behavior_timeline", a.olaylar); if ("err" in p) return p.err;
    return rea_behavior_timeline(p.v);
  }],
  ["rea_browser_nav", "Open a page + title.", z.object({ url: z.string().min(1) }), (a) => rea_browser_nav(a.url)],
  ["rea_browser_click", "Click + post-click state.", z.object({ url: z.string().min(1), selector: z.string().min(1) }), (a) => rea_browser_click(a.url, a.selector)],
  ["rea_browser_shot", "Full-page screenshot.", z.object({ url: z.string().min(1), out: z.string().min(1) }), (a) => rea_browser_shot(a.url, a.out)],
  ["rea_browser_har_import", "HAR import (offline summary + retained paging).", z.object({ path: z.string().min(1), detail: z.enum(["summary", "complete"]).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_browser_har_import(a.path, { detail: a.detail, offset: a.offset, limit: a.limit })],
  ["rea_browser_targets", "List CDP targets from the configured endpoint (no browser launch).", O, () => rea_browser_targets()],
  ["rea_browser_compare", "Compare offline HAR captures or PNG screenshots (region diff + optional diff image).", z.object({ a: z.string().min(1), b: z.string().min(1), limit: z.number().int().min(1).max(1000).optional(), offset: z.number().int().min(0).optional(), threshold: z.number().int().min(0).max(255).optional(), diff_image_path: z.string().optional(), regions: z.array(z.object({ x: z.number().int().min(0), y: z.number().int().min(0), width: z.number().int().min(1), height: z.number().int().min(1) })).optional() }), (a) => rea_browser_compare(a.a, a.b, { limit: a.limit, offset: a.offset, threshold: a.threshold, diff_image_path: a.diff_image_path, regions: a.regions })],
  ["rea_browser_scenario", "Scenario recording.", J, (a) => {
    const p = jsonParse<any>("rea_browser_scenario", a.text); if ("err" in p) return p.err;
    return rea_browser_scenario(p.v);
  }],
  ["rea_browser_caps", "Browser capability probe.", O, () => rea_browser_caps()],
  ["rea_process_run", "Process-run recording.", z.object({ cmd: z.string().min(1) }), (a, ctx) => {
    const pilot = pilotContextFromCtx(ctx);
    return rea_process_run_async(a.cmd, { signal: pilot.signal, onProgress: pilot.onProgress });
  }],
  ["rea_process_compare", "Pipe/PTY comparison.", z.object({ cmd: z.string().min(1) }), (a) => rea_process_compare(a.cmd)],
  ["rea_process_caps", "Process capability probe.", O, () => rea_process_caps()],
  ["rea_js_sourcemap", "Source-map resolution.", J, (a) => rea_js_sourcemap(a.text)],
  ["rea_js_bundle", "Bundle summary.", J, (a) => rea_js_bundle(a.text)],
  ["rea_js_runtime_observe", "Statically observe JS tool registrations and fetch/XHR endpoints (no execution).", z.object({ text: z.string().min(1), detail: z.enum(["summary", "complete"]).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_js_runtime_observe(a.text, { detail: a.detail, offset: a.offset, limit: a.limit })],
  ["rea_js_source_bundle", "Compare source-map sources with bundle modules (added/removed/shared).", z.object({ map: z.string().min(1), bundle: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_js_source_bundle(a.map, a.bundle, { offset: a.offset, limit: a.limit })],
  ["rea_diff_match", "Function matching (JSON arrays).", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => {
    const pa = jsonParse<any[]>("rea_diff_match", a.a); if ("err" in pa) return pa.err;
    const pb = jsonParse<any[]>("rea_diff_match", a.b); if ("err" in pb) return pb.err;
    return rea_diff_match(pa.v, pb.v);
  }],
  ["rea_diff_summary", "Added/removed summary.", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => {
    const pa = jsonParse<any[]>("rea_diff_summary", a.a); if ("err" in pa) return pa.err;
    const pb = jsonParse<any[]>("rea_diff_summary", a.b); if ("err" in pb) return pb.err;
    return rea_diff_summary(pa.v, pb.v);
  }],
  ["rea_recon_funcs", "Pseudo-code fonksiyon listesi.", J, (a) => rea_recon_funcs(a.text)],
  ["rea_recon_harness", "C harness iskeleti.", J, (a) => rea_recon_harness(a.text)],
  ["rea_recon_tag", "Vaka etiketi.", O, () => rea_recon_tag()],
  ["rea_crash_append", "Append a crash event.", z.object({ olaylar: z.string().min(1), olay: z.string().min(1) }), (a) => {
    const pa = jsonParse<any[]>("rea_crash_append", a.olaylar); if ("err" in pa) return pa.err;
    const pb = jsonParse<any>("rea_crash_append", a.olay); if ("err" in pb) return pb.err;
    return rea_crash_append(pa.v, pb.v);
  }],
  ["rea_crash_timeline", "Crash timeline.", z.object({ olaylar: z.string().min(1) }), (a) => {
    const p = jsonParse<any[]>("rea_crash_timeline", a.olaylar); if ("err" in p) return p.err;
    return rea_crash_timeline(p.v);
  }],
  ["rea_crash_hint", "Crash ipucu.", z.object({ olaylar: z.string().min(1) }), (a) => {
    const p = jsonParse<any[]>("rea_crash_hint", a.olaylar); if ("err" in p) return p.err;
    return rea_crash_hint(p.v);
  }],
  ["rea_dos_mz", "MZ header check.", B64, (a) => rea_dos_mz(b64(a.b64))],
  ["rea_dos_int21", "INT21 call scan.", B64, (a) => rea_dos_int21(b64(a.b64))],
  ["rea_mips_funcs", "MIPS function pre-scan.", B64, (a) => rea_mips_funcs(b64(a.b64))],
  ["rea_mips_psp_profile", "DOS INT 21h and MIPS JAL scan. An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.", B64, (a) => rea_mips_psp_profile(b64(a.b64))],
  ["rea_aot_detect", "NativeAOT sinyali.", z.object({ b64dosya: z.string().min(1), metin: z.string().optional() }), (a) => rea_aot_detect(b64(a.b64dosya), a.metin ?? "")],
  ["rea_aot_objc", "ObjC dispatch izleri.", J, (a) => rea_aot_objc(a.text)],
  ["rea_aot_swift", "Swift dispatch izleri.", J, (a) => rea_aot_swift(a.text)],
  ["rea_aot_profile", "AOT string scan plus a CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.", z.object({ b64dosya: z.string().min(1), metin: z.string().optional() }), (a) => rea_aot_profile(b64(a.b64dosya), a.metin ?? "")],
  ["rea_go_module", "Go module info.", J, (a) => rea_go_module(a.text)],
  ["rea_go_version", "Go version fingerprint.", J, (a) => rea_go_version(a.text)],
  ["rea_go_funclines", "Go function + file:line map.", P, (a) => rea_go_funclines(a.path)],
  ["rea_go_goresym", "GoReSym analysis (honest error if missing).", P, (a) => rea_go_goresym(a.path)],
  ["rea_il2cpp_metadata", "IL2CPP global-metadata counts with per-call adjustable budgets.", z.object({ path: z.string().min(1), max_file_bytes: z.number().int().min(1).optional(), max_structures: z.number().int().min(1).optional(), binary_path: z.string().optional(), max_native_link_bytes: z.number().int().min(1).optional() }), (a) => rea_il2cpp_metadata(a.path, { max_file_bytes: a.max_file_bytes, max_structures: a.max_structures, binary_path: a.binary_path, max_native_link_bytes: a.max_native_link_bytes })],
  ["rea_il2cpp_dump", "Dump via Il2CppDumper (honest error if missing).", P, (a) => rea_il2cpp_dump(a.path)],
  ["rea_il2cpp_methods", "IL2CPP method signatures (honest flag when truncated).", P, (a) => rea_il2cpp_methods(a.path)],
  ["rea_go_buildinfo", "Go build-id + module dependencies.", P, (a) => rea_go_buildinfo(a.path)],
  ["rea_bindiff_fonksiyonlar", "Binary fonksiyon listesi (ad/adres + hash).", P, (a) => rea_bindiff_fonksiyonlar(a.path)],
  ["rea_bindiff_karsilastir", "Function-level diff between two versions.", J, (a) => {
    const p = jsonParse<{ eski: any; yeni: any }>("rea_bindiff_karsilastir", a.text); if ("err" in p) return p.err;
    return rea_bindiff_karsilastir(p.v.eski, p.v.yeni);
  }],
  ["rea_pwn_elf_layout", "ELF layout + mitigation.", P, (a) => rea_pwn_elf_layout(a.path)],
  ["rea_pwn_gadgets", "Gadget ipucu.", J, (a) => rea_pwn_gadgets(a.text)],
  ["rea_firmware_extract", "Firmware extraction.", P, (a) => rea_firmware_extract(a.path)],
  ["rea_firmware_handoff", "Firmware handoff notu.", z.object({ path: z.string().min(1), neden: z.string().min(1) }), (a) => rea_firmware_handoff(a.path, a.neden)],
  ["rea_firmware_caps", "Firmware capability probe.", O, () => rea_firmware_caps()],
  ["rea_evidence_bundle", "Assemble an evidence bundle.", z.object({ ogeler: z.string().min(1), sakli: z.string().min(1) }), (a) => {
    const pa = jsonParse<any[]>("rea_evidence_bundle", a.ogeler); if ("err" in pa) return pa.err;
    const pb = jsonParse<any[]>("rea_evidence_bundle", a.sakli); if ("err" in pb) return pb.err;
    return buildEvidenceBundle(pa.v, pb.v);
  }],
  ["rea_evidence_verify", "Verify an evidence bundle.", J, (a) => {
    const p = jsonParse<any>("rea_evidence_verify", a.text); if ("err" in p) return p.err;
    return verifyEvidenceBundleDetailed(p.v);
  }],
  ["rea_obligation_ledger", "Defter kurma.", z.object({ bulgular: z.array(z.string()).min(1), tools_sha256: z.string().min(1), evidence_digest: z.string().min(1) }), (a) => build_reconstruction_obligation_ledger(a.bulgular, { tools_sha256: a.tools_sha256, evidence_digest: a.evidence_digest })],
  ["rea_obligation_advance", "Halka ilerletme.", z.object({ defter: z.string().min(1), bulgu: z.string().min(1), kod: z.string().min(1) }), (a) => {
    const p = jsonParse<any>("rea_obligation_advance", a.defter); if ("err" in p) return p.err;
    return advanceObligation(p.v, a.bulgu, a.kod);
  }],
  ["rea_obligation_verify", "Chain verification.", J, (a) => {
    const p = jsonParse<any>("rea_obligation_verify", a.text); if ("err" in p) return p.err;
    return verifyObligationChain(p.v);
  }],
  ["rea_app_graph", "Project an application graph from supplied nodes/edges JSON (bounded).", J, (a) => {
    const p = jsonParse<any>("rea_app_graph", a.text); if ("err" in p) return p.err;
    return projectApplicationGraph(p.v);
  }],
  ["rea_obligation_summary", "Ledger state counts, coverage and open findings.", J, (a) => {
    const p = jsonParse<any>("rea_obligation_summary", a.text); if ("err" in p) return p.err;
    return summarizeObligationLedger(p.v);
  }],
  ["rea_session_snapshot", "Bounded snapshot of a conduit session event buffer (in-process only).", z.object({ session_id: z.string().min(1), after: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), tail: z.boolean().optional() }), (a) => {
    try {
      const session = registry.require(a.session_id);
      return { ok: true, arac: "rea_session_snapshot", ...sessionSnapshot(session, { after: a.after, limit: a.limit, tail: a.tail }) };
    } catch (e) {
      if (e instanceof SessionExpiredError) return { ok: false, code: "session_expired", session_id: a.session_id, reason: e.message };
      if (e instanceof SessionNotFoundError) return { ok: false, code: "session_not_found", session_id: a.session_id, reason: e.message };
      return { ok: false, code: "invalid_argument", session_id: a.session_id, reason: e instanceof Error ? e.message : String(e) };
    }
  }],
  ["rea_release_exposure", "Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).", z.object({ path: z.string().min(1).optional(), text: z.string().optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional(), max_files: z.number().int().min(1).max(500).optional(), max_bytes_per_file: z.number().int().min(1024).max(4 * 1024 * 1024).optional() }), (a) => rea_release_exposure(a)],
  ["rea_analysis_settings", "Effective analysis settings from the real env parsers (per-section errors, no silent defaults).", O, () => rea_analysis_settings()],
  ["rea_analysis_settings_validate", "Validate proposed setting changes with the real parsers (never mutates process.env).", z.object({ changes: z.record(z.string(), z.string()) }), (a) => rea_analysis_settings_validate(a.changes)],
  ["rea_guided_workflows", "List guided workflow descriptors over registered rea tools (no execution).", z.object({ id: z.string().min(1).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(100).optional() }), (a) => rea_guided_workflows({ id: a.id, offset: a.offset, limit: a.limit })],
  ["rea_obligation_close", "Seal the ledger.", J, (a) => {
    const p = jsonParse<any>("rea_obligation_close", a.text); if ("err" in p) return p.err;
    return closeObligationLedger(p.v);
  }],
  ["rea_flutter_scan", "Flutter/Dart izi tarama.", P, (a) => rea_flutter_scan(a.path)],
  ["rea_flutter_payload", "Flutter payload izleri.", P, (a) => rea_flutter_payload(a.path)],
  ["rea_flutter_snapshot", "Flutter AOT snapshot info (Dart magic + version).", P, (a) => rea_flutter_snapshot(a.path)],
  ["rea_flutter_blutter", "Dart analysis via Blutter (honest error if missing).", P, (a) => rea_flutter_blutter(a.path)],
  ["rea_flutter_aot_header", "Dart AOT f5 snapshot header (magic/version/simulator, bounded).", P, (a) => rea_flutter_aot_header(a.path)],
  ["rea_apple_macho", "Mach-O sihir + dyld listesi.", P, (a) => rea_apple_macho(a.path)],
  ["rea_apple_plist", "Info.plist anahtar okuma.", P, (a) => rea_apple_plist(a.path)],
  ["rea_apple_bundle", "Bundle anatomisi.", P, (a) => rea_apple_bundle(a.path)],
  ["rea_macho_info", "Mach-O header (architecture + file type).", P, (a) => rea_macho_info(a.path)],
  ["rea_macho_loads", "Mach-O load commands (segment/dylib).", P, (a) => rea_macho_loads(a.path)],
  ["rea_macho_function_starts", "Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).", P, (a) => rea_macho_function_starts(a.path)],  ["rea_macho_otool", "otool output (honest error if missing).", P, (a) => rea_macho_otool(a.path)],
  ["rea_macho_objc", "ObjC class/category list (read-only).", P, (a) => rea_macho_objc(a.path)],
  ["rea_macho_classdump", "class-dump output (honest error if missing).", P, (a) => rea_macho_classdump(a.path)],
  ["rea_hap_liste", "HAP dosya listesi.", P, (a) => rea_hap_liste(a.path)],
  ["rea_hap_manifest", "HAP manifest (bundle/version).", P, (a) => rea_hap_manifest(a.path)],
  ["rea_pe_info", "PE header info.", P, (a) => rea_pe_info(a.path)],
  ["rea_pe_imports", "PE import listesi.", P, (a) => rea_pe_imports(a.path)],
  ["rea_pe_sections", "PE section tablosu.", P, (a) => rea_pe_sections(a.path)],
  ["rea_pe_overlay", "PE overlay size, certificate table and load-config summary (offline, bounded).", P, (a) => rea_pe_overlay(a.path)],
  ["rea_wasm_sections", "WASM section tablosu.", B64, (a) => rea_wasm_sections(a.b64)],
  ["rea_wasm_imports", "WASM import listesi.", B64, (a) => rea_wasm_imports(a.b64)],
  ["rea_evm_stats", "EVM opcode statistics.", z.object({ hex: z.string().min(1) }), (a) => rea_evm_stats(a.hex)],
  ["rea_evm_selectors", "EVM selector candidates.", z.object({ hex: z.string().min(1) }), (a) => rea_evm_selectors(a.hex)],
  ["rea_dos_com", "COM tespiti.", P, (a) => rea_dos_com(a.path)],
  ["rea_dos_psp", "PSP struct parse.", B64, (a) => rea_dos_psp(a.b64)],
  ["rea_managed_compare", "Managed member diff.", z.object({ a: z.string().min(1), b: z.string().min(1) }), (a) => rea_managed_compare(a.a, a.b)],
  ["rea_managed_verify", "Native dependency verification.", z.object({ path: z.string().min(1), beklenen: z.string().min(1) }), (a) => rea_managed_verify(a.path, a.beklenen)],
  ["rea_managed_import", "Reconstruction import.", P, (a) => rea_managed_import(a.path)],
  ["rea_readiness", "Reconstruction readiness score.", J, (a) => rea_readiness(a.text)],
  ["rea_coverage", "Coverage ratio.", z.object({ incelenen: z.number().int().min(0), toplam: z.number().int().min(0) }), (a) => rea_coverage(a.incelenen, a.toplam)],
  ["rea_hopper_istek", "Hopper request-file generation.", z.object({ path: z.string().min(1) }), (a) => rea_hopper_istek(a.path)],
  ["rea_hopper_tara", "Dosyada string/regex tarama.", z.object({ path: z.string().min(1), desen: z.string().min(1) }), (a) => rea_hopper_tara(a.path, a.desen)],
  ["rea_ida_idb", "IDB batch generation (idat).", z.object({ path: z.string().min(1), out: z.string().min(1) }), (a) => rea_ida_idb(a.path, a.out)],
  ["rea_ida_flirt", "String-based compiler/library guess (not a real FLIRT signature; if IDA is installed, validate with rea_ida_idb output applied as a signature in IDA).", P, (a) => rea_ida_flirt(a.path)],
  ["rea_jeb_sorgu", "JEB MCP sorgusu.", z.object({ url: z.string().min(1), yontem: z.string().min(1), govde: z.string().optional() }), (a) => rea_jeb_sorgu(a.url, a.yontem, a.govde ?? "")],
  ["rea_jeb_units", "List JEB units from a bridge script output file (bounded paging).", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_jeb_units(a.path, { offset: a.offset, limit: a.limit })],
  ["rea_crash_kayit_parse", "Crash notu parse.", J, (a) => rea_crash_kayit_parse(a.text)],
  ["rea_crash_ozet", "Crash summary.", J, (a) => rea_crash_ozet(a.text)],
  ["rea_fs_snapshot", "Dizin snapshot.", P, (a) => rea_fs_snapshot(a.path)],
  ["rea_fs_diff", "Snapshot diff.", z.object({ once: z.string().min(1), sonra: z.string().min(1) }), (a) => rea_fs_diff(a.once, a.sonra)],
  ["rea_storage_dump", "Cookies + localStorage.", z.object({ url: z.string().min(1) }), (a) => rea_storage_dump(a.url)],
  ["rea_console_yakala", "Console messages.", z.object({ url: z.string().min(1) }), (a) => rea_console_yakala(a.url)],
  ["rea_js_require", "Require/import graph (#imports/exports wildcards + imported_node_id filter).", z.object({ path: z.string().min(1), imported_node_id: z.string().optional() }), (a) => rea_js_require(a.path, a.imported_node_id)],
  ["rea_js_export_shape", "Export shape.", P, (a) => rea_js_export_shape(a.path)],
  ["rea_investigate", "Automatic investigation plan (sniff + score + fallbacks).", z.object({ path: z.string().min(1), soru: z.string().optional() }), (a) => rea_investigate(a.path, a.soru ?? "")],
  ["rea_dosya_izi", "File write/read from API events.", J, (a) => {
    const p = jsonParse<any[]>("rea_dosya_izi", a.text); if ("err" in p) return p.err;
    return rea_dosya_izi(p.v);
  }],
  ["rea_registry_izi", "Registry writes from API events.", J, (a) => {
    const p = jsonParse<any[]>("rea_registry_izi", a.text); if ("err" in p) return p.err;
    return rea_registry_izi(p.v);
  }],
  ["rea_behavior_full", "Behavior report in a single call.", z.object({ api: z.string().min(1), net: z.string().optional() }), (a) => {
    const pa = jsonParse<any[]>("rea_behavior_full", a.api); if ("err" in pa) return pa.err;
    const pn = a.net ? jsonParse<any[]>("rea_behavior_full", a.net) : null;
    if (pn && "err" in pn) return pn.err;
    return rea_behavior_full(pa.v, pn ? pn.v : undefined);
  }],
  ["rea_pdb_yolu", "PE debug dizininden PDB yolu.", P, (a) => rea_pdb_yolu(a.path)],
  ["rea_pdb_indir", REA_PDB_INDIR_ACIKLAMA, P, (a) => reaPdbIndirKayitHandler(a)],
  ["rea_dwarf_ozet", "ELF DWARF summary.", P, (a) => rea_dwarf_ozet(a.path)],
  ["rea_typedef_oner", "Argument-name suggestion + spread.", J, (a) => rea_typedef_oner(a.text)],
  ["rea_scan_repo", "Repo scan (type + plan).", P, (a, ctx) => reaScanRepoStaged(a, ctx)],
  ["rea_scan_repo_paralel", "Parallel repo scan (pool of 4, cancellable).", z.object({ path: z.string().min(1), eszamanlilik: z.number().int().min(1).max(4).optional() }), (a, ctx) => {
    const pilot = pilotContextFromCtx(ctx);
    return rea_scan_repo_paralel(a.path, { ...(a.eszamanlilik ? { eszamanlilik: a.eszamanlilik } : {}), sinyal: pilot.signal });
  }],
  ["rea_android_dinamik_recete", "Android dynamic-analysis recipe generation.", z.object({ path: z.string().min(1) }), (a) => rea_android_dinamik_recete({ apkYolu: a.path })],
  ["rea_android_recete_dogrula", "Dry-run validation of a recipe.", J, (a) => {
    const p = jsonParse<any>("rea_android_recete_dogrula", a.text); if ("err" in p) return p.err;
    return rea_android_recete_dogrula(p.v);
  }],
  ["rea_electron_fuses", "Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.", P, (a) => rea_electron_fuses(a.path)],
  ["rea_electron_ipc", "Extract static IPC channels from Electron source text (offline, no execution).", z.object({ text: z.string().min(1), dosya: z.string().optional() }), (a) => rea_electron_ipc(a.text, a.dosya)],
  ["rea_electron_window", "Classify BrowserWindow constructor option keys. Does not open a window.", J, (a) => rea_electron_window(a.text)],
  ["rea_apk_splits", "Read split APK roles and zip entry counts from a directory. Does not run apktool.", P, (a) => rea_apk_splits(a.path)],
  ["rea_adb_pull", "Run adb pull into a local file (REA_ADB_BIN or adb on PATH).", z.object({ remote: z.string().min(1), out: z.string().min(1), seri: z.string().min(1).optional() }), (a) => rea_adb_pull(a.remote, a.out, a.seri)],
  ["rea_sqlite_snapshot", "Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.", P, (a) => rea_sqlite_snapshot(a.path)],
  ["rea_sqlite_query", "Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.", z.object({ path: z.string().min(1), sql: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => rea_sqlite_query(a.path, a.sql, a.limit)],
  ["rea_binary_hardening", "Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.", z.object({ path: z.string().min(1), max_table_entries: z.number().int().min(1).optional() }), (a) => rea_binary_hardening(a.path, { max_table_entries: a.max_table_entries })],
  ["rea_byte_entropy", "Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.", z.object({ path: z.string().min(1), window_size: z.number().int().min(256).max(65536).optional(), threshold: z.number().min(4).max(8).optional() }), (a) => rea_byte_entropy(a.path, a.window_size, a.threshold)],
  ["rea_file_strings", "[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.", z.object({ path: z.string().min(1), min_length: z.number().int().min(3).max(64).optional(), limit: z.number().int().min(1).max(2000).optional(), offset: z.number().int().min(0).optional(), pattern: z.string().max(128).optional(), include_utf16: z.boolean().optional() }), (a) => rea_file_strings(a.path, { minLength: a.min_length, limit: a.limit, offset: a.offset, pattern: a.pattern, includeUtf16: a.include_utf16 })],
  ["rea_toolchain_identify", "Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).", P, (a) => rea_toolchain_identify(a.path)],
  ["rea_pe_deep", "Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.", P, (a) => rea_pe_deep(a.path)],
  ["rea_elf_deep", "Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.", z.object({ path: z.string().min(1), candidate_path: z.string().optional(), max_candidate_bytes: z.number().int().min(1).optional(), max_symbols: z.number().int().min(1).max(1000).optional() }), (a) => rea_elf_deep(a.path, { candidate_path: a.candidate_path, max_candidate_bytes: a.max_candidate_bytes, max_symbols: a.max_symbols })],
  ["rea_apk_signature", "Inspect APK Signature Schemes v1 (JAR), v2, v3, and v3.1, extract signer X.509 certificates, and detect Janus/signing anomalies.", P, (a) => rea_apk_signature(a.path)],
  ["rea_model_inspect", "Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.", P, (a) => rea_model_inspect(a.path)],
  ["rea_wheel_inspect", "Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.", P, (a) => rea_wheel_inspect(a.path)],
  ["rea_evtx_inspect", "Inspect Windows Event Log (.evtx) binary chunks, record timestamps, UTF-16LE strings, and security-critical Event IDs.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(1000).optional() }), (a) => rea_evtx_inspect(a.path, a.limit)],
  ["rea_yara_scan", "Scan a file with native YARA-X (yr)/YARA or the built-in zero-dependency pure-TS YARA-Lite engine (text, nocase, wide, hex wildcards).", z.object({ path: z.string().min(1), rules: z.string().min(1) }), (a) => rea_yara_scan(a.path, a.rules)],
  ["rea_deb_inspect", "Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.", P, (a) => rea_deb_inspect(a.path)],
  ["rea_pkg_inspect", "Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.", P, (a) => rea_pkg_inspect(a.path)],
  ["rea_vsix_inspect", "Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.", P, (a) => rea_vsix_inspect(a.path)],
  ["rea_oci_inspect", "Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.", P, (a) => rea_oci_inspect(a.path)],
  ["rea_uefi_inspect", "Inspect a UEFI firmware image offline: FV volumes and FFS file list. Does not flash or execute.", P, (a) => rea_uefi_inspect(a.path)],
  ["rea_uefi_extract", "Extract one FFS file payload from a UEFI image to a new output path (never overwrites).", z.object({ path: z.string().min(1), out: z.string().min(1), name: z.string().optional() }), (a) => rea_uefi_extract(a.path, a.out, a.name)],
  ["rea_uefi_nvram_inspect", "Inspect an EDK2 variable store (VARS) offline: header and variable names/sizes. Does not write variables.", P, (a) => rea_uefi_nvram_inspect(a.path)],
  ["rea_gpu_header_inspect", "Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).", P, (a) => rea_gpu_header_inspect(a.path)],
  ["rea_beam_inspect", "Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.", P, (a) => rea_beam_inspect(a.path)],
  ["rea_pyc_inspect", "Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.", P, (a) => rea_pyc_inspect(a.path)],
  ["rea_v8cache_inspect", "Report V8 code-cache size and first bytes with explicit unknown coverage. Does not execute cache data.", P, (a) => rea_v8cache_inspect(a.path)],
  ["rea_rom_inspect", "Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).", P, (a) => rea_rom_inspect(a.path)],
  ["rea_auditlog_inspect", "Inspect an auditd text log offline: record count, types and timestamps.", P, (a) => rea_auditlog_inspect(a.path)],
  ["rea_devicetree_inspect", "Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.", P, (a) => rea_devicetree_inspect(a.path)],
  ["rea_fwimage_inspect", "Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).", P, (a) => rea_fwimage_inspect(a.path)],
  ["rea_angr_explore", "Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.", z.object({ path: z.string().min(1), find: z.string().regex(/^0x[0-9a-fA-F]+$/).optional(), avoid: z.string().regex(/^0x[0-9a-fA-F]+$/).optional(), timeout_sec: z.number().int().min(10).max(600).optional() }), (a) => angrExplore(a.path, a)],
  ["rea_afl_fuzz", "Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. REAFZ test targets run in the built-in mutator.", z.object({ path: z.string().min(1), seconds: z.number().int().min(5).max(600).optional(), seeds: z.string().min(1).optional() }), (a) => aflFuzz(a.path, a)],
  ["rea_lldb_script", "Run an LLDB command script against a program. The script can EXECUTE THE TARGET. Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.", z.object({ path: z.string().min(1), script: z.string().min(1) }), (a) => lldbScript(a.path, a.script)],
  ["rea_ttd_info", "Open a Windows time-travel trace (.run) or crash dump (.dmp) with cdb and list its modules. .run traces need the cdb that ships with WinDbg (set REA_CDB_PATH). REATD test files are parsed directly.", P, (a) => ttdInfo(a.path)],
  ["rea_minidump_inspect", "Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(256).optional() }), (a) => rea_minidump_inspect_native(a.path, a.limit)],
  ["rea_packer_identify", "Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.", P, (a) => rea_packer_identify(a.path)],
  ["rea_legacy_native_inspect", "Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.", P, (a) => rea_legacy_native_inspect(a.path)],
  ["rea_raw_bytes_inspect", "Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.", z.object({ path: z.string().min(1), offset: z.number().int().min(0).optional(), length: z.number().int().min(1).max(4096).optional(), hex_pattern: z.string().min(1).max(256).optional(), ascii_pattern: z.string().min(1).max(256).optional(), max_matches: z.number().int().min(1).max(128).optional() }), (a) => rea_raw_bytes_inspect(a.path, { offset: a.offset, length: a.length, hex_pattern: a.hex_pattern, ascii_pattern: a.ascii_pattern, max_matches: a.max_matches })],
  ["rea_android_axml_inspect", "[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.", P, (a) => rea_android_axml_inspect(a.path)],
  ["rea_android_forensics_inspect", "Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => rea_android_forensics_inspect(a.path, a.limit)],
  ["rea_evidence_markdown", "Verify a rea_evidence_bundle JSON and render a deterministic redacted Markdown triage report.", z.object({ text: z.string().min(1), title: z.string().min(1).max(160).optional() }), (a) => rea_evidence_markdown(a.text, a.title)],
  ["rea_firmware_fs_inspect", "Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio, Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional(), extract_path: z.string().optional() }), (a) => reaFirmwareFsInspect(a.path, a.limit, a.extract_path)],
  ["rea_firmware_mmio_scan", "Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.", z.object({ path: z.string().min(1), svd_xml: z.string().optional(), limit: z.number().int().min(1).max(500).optional() }), (a) => reaFirmwareMmioScan(a.path, a.svd_xml, a.limit)],
  ["rea_web3_deep_inspect", "Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).", z.object({ input: z.string().min(1) }), (a) => reaWeb3DeepInspect(a.input)],
  ["rea_game_archive_inspect", "Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.", z.object({ path: z.string().min(1), limit: z.number().int().min(1).max(500).optional() }), (a) => reaGameArchiveInspect(a.path, a.limit)],
  ["rea_pro_bridges_caps", "Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.", z.object({ path: z.string().min(1).optional(), mode: z.enum(["probe", "floss"]).optional() }), (a) => reaProBridgesCaps(a.path, a.mode)],
  ["rea_autopilot", "[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.", z.object({ path: z.string().min(1), goal: z.string().max(240).optional(), svd_xml: z.string().optional(), max_dir_targets: z.number().int().min(1).max(10).optional(), include_evidence: z.boolean().optional() }), (a) => rea_autopilot({ path: a.path, goal: a.goal, svd_xml: a.svd_xml, max_dir_targets: a.max_dir_targets, include_evidence: a.include_evidence })],
  ["rea_route_intent", "[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.", z.object({ question: z.string().min(1), path: z.string().min(1).optional(), limit: z.number().int().min(1).max(8).optional() }), (a) => rea_route_intent(a.question, a.path, a.limit)],
  ["rea_expert_gate", "[MOE GATE] Activate Top-K domain experts (out of 14 covering all 296 tools) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for rea_expert_run without bloating context.", z.object({ intent: z.string().max(400).optional(), path: z.string().min(1).optional(), experts: z.array(z.string().min(1)).max(4).optional(), top_k: z.number().int().min(1).max(4).optional() }), (a) => routeMoeExperts({ intent: a.intent, path: a.path, experts: a.experts, top_k: a.top_k }, REA_TOOL_DESCRIPTIONS, REA_TOOL_INPUT_KEYS)],
  ["rea_expert_run", "[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.", z.object({ tool: z.string().min(1), arguments: z.record(z.string(), z.unknown()).optional() }), () => ({ ok: false, code: "capability_unsupported", reason: "rea_expert_run must be invoked through the MCP server dispatcher" })],
  ["rea_artifact_query", "[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.", z.object({ artifact_id: z.string().min(1), key: z.string().optional(), grep: z.string().max(256).optional(), path_prefix: z.string().max(256).optional(), offset: z.number().int().min(0).optional(), limit: z.number().int().min(1).max(200).optional(), artifact_ids: z.array(z.string()).max(32).optional(), imported_node_id: z.string().optional() }), (a) => rea_artifact_query({ artifact_id: a.artifact_id, key: a.key, grep: a.grep, path_prefix: a.path_prefix, offset: a.offset, limit: a.limit, artifact_ids: a.artifact_ids, imported_node_id: a.imported_node_id })],
  // RE Workbench (v0.23.0 — Pillars 1-4)
  ["rea_crypto_constants", "[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(1024).optional(), max_hits: z.number().int().min(1).max(500).optional() }), (a) => rea_crypto_constants(a.path, { max_bytes: a.max_bytes, max_hits: a.max_hits })],
  ["rea_anti_analysis_scan", "[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(1024).optional() }), (a) => rea_anti_analysis_scan(a.path, { max_bytes: a.max_bytes })],
  ["rea_string_deobfuscate", "[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.", z.object({ path: z.string().min(1), xor_key: z.string().max(128).optional(), min_len: z.number().int().min(4).max(32).optional(), max_results: z.number().int().min(5).max(200).optional() }), (a) => rea_string_deobfuscate(a.path, { xor_key: a.xor_key, min_len: a.min_len, max_results: a.max_results })],
  ["rea_protobuf_wire_decode", "[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.", z.object({ input: z.string().min(1), encoding: z.enum(["auto", "hex", "base64", "file"]).optional(), offset: z.number().int().min(0).optional(), length: z.number().int().min(1).optional() }), (a) => rea_protobuf_wire_decode(a.input, { encoding: a.encoding, offset: a.offset, length: a.length })],
  ["rea_project_cache", "Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).", z.object({ action: z.enum(["status", "prune", "clear"]).optional(), kind: z.enum(["all", "ghidra", "jadx"]).optional(), sha256: z.string().optional(), max_entries: z.number().int().min(1).max(128).optional() }), (a) => rea_project_cache({ action: a.action, kind: a.kind, sha256: a.sha256, max_entries: a.max_entries })],
  ["rea_kb_annotate", "Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, or delete function renames, comments, C signatures, and tags across sessions.", z.object({ target: z.string().min(1), action: z.enum(["upsert", "get", "list", "delete", "summary", "clear"]).optional(), address: z.string().optional(), name: z.string().optional(), comment: z.string().optional(), type_sig: z.string().optional(), tags: z.array(z.string()).optional(), confidence: z.number().min(0).max(1).optional(), query: z.string().optional(), tag: z.string().optional() }), (a) => rea_kb_annotate(a)],
  ["rea_kb_export", "Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.", z.object({ target: z.string().min(1), format: z.enum(["ghidra", "ida", "x64dbg", "radare2", "markdown", "json"]), module_name: z.string().optional() }), (a) => rea_kb_export(a)],
  ["rea_dotnet_cil_inspect", "[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.", z.object({ path: z.string().min(1), method_filter: z.string().optional(), max_methods: z.number().int().min(1).max(100).optional(), max_us_strings: z.number().int().min(1).max(200).optional() }), (a) => rea_dotnet_cil_inspect(a.path, { method_filter: a.method_filter, max_methods: a.max_methods, max_us_strings: a.max_us_strings })],
  ["rea_js_deobfuscate", "[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.", z.object({ path: z.string().min(1), sourcemap_path: z.string().optional() }), (a) => rea_js_deobfuscate(a.path, { sourcemap_path: a.sourcemap_path })],
  ["rea_android_jni_map", "[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).", z.object({ path: z.string().min(1), max_dex_classes: z.number().int().min(100).max(20000).optional() }), (a) => rea_android_jni_map(a.path, { max_dex_classes: a.max_dex_classes })],
  ["rea_pcap_streams_ja3", "[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.", z.object({ path: z.string().min(1), max_packets: z.number().int().min(10).max(20000).optional(), max_streams: z.number().int().min(1).max(100).optional() }), (a) => rea_pcap_streams_ja3(a.path, { max_packets: a.max_packets, max_streams: a.max_streams })],
  // Apex RE Engine (v0.25.0 — 5 active RE superpowers)
  ["rea_capability_matrix", "[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.", z.object({ path: z.string().min(1), max_bytes: z.number().int().min(65536).optional() }), (a) => rea_capability_matrix(a.path, { max_bytes: a.max_bytes })],
  ["rea_patch_diff", "[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).", z.object({ old_path: z.string().min(1), new_path: z.string().min(1), max_candidates: z.number().int().min(5).max(100).optional() }), (a) => rea_patch_diff(a.old_path, a.new_path, { max_candidates: a.max_candidates })],
  ["rea_api_hash_emu", "[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.", z.object({ path: z.string().optional(), mode: z.enum(["both", "hashes", "emulate"]).optional(), offset: z.number().int().min(0).optional(), max_steps: z.number().int().min(16).max(4096).optional(), hex_code: z.string().optional() }), (a) => rea_api_hash_emu(a.path ?? "", { mode: a.mode, offset: a.offset, max_steps: a.max_steps, hex_code: a.hex_code })],
  ["rea_hook_yara_synth", "[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.", z.object({ path: z.string().min(1), outputs: z.array(z.enum(["fingerprint", "yara", "frida", "x64dbg"])).optional(), compare_with: z.string().optional(), rule_name: z.string().max(80).optional() }), (a) => rea_hook_yara_synth(a.path, { outputs: a.outputs, compare_with: a.compare_with, rule_name: a.rule_name })],
  ["rea_protocol_infer", "[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.", z.object({ samples: z.array(z.string().min(2)).max(64).optional(), pcap_path: z.string().optional(), encoding: z.enum(["auto", "hex", "base64"]).optional(), protocol_name: z.string().max(64).optional() }), (a) => rea_protocol_infer({ samples: a.samples, pcap_path: a.pcap_path, encoding: a.encoding, protocol_name: a.protocol_name })],
  // Rust memory engine (reaplus-mem): live process memory and minidumps. Windows.
  ["rea_mem_regions", "List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.", z.object({ pid: PID }), (a) => rustMem.regions(a)],
  ["rea_mem_modules", "List the loaded modules of a live process (name, base, size, path) via reaplus-mem.", z.object({ pid: PID }), (a) => rustMem.modules(a)],
  ["rea_mem_read", "Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.", z.object({ pid: PID, address: HEX_ADRES, length: z.number().int().min(1).max(65536), as: z.enum(["hex", "strings"]).optional(), min_len: z.number().int().min(2).max(256).optional() }), (a) => rustMem.read(a)],
  ["rea_mem_scan", "Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.", z.object({ pid: PID, pattern: KALIP.optional(), value: DEGER, type: TUR, module: z.string().min(1).max(260).optional(), addresses: z.array(HEX_ADRES).min(1).max(10_000).optional(), protect: z.string().regex(/^[rwx]*$/).optional(), limit: SINIR }), (a, ctx) => rustMem.scan(a, taramaSecenegi(ctx))],
  ["rea_mem_pointers", "Find pointer chains leading to an address in a live process.", z.object({ pid: PID, address: HEX_ADRES, depth: z.number().int().min(1).max(5).optional(), max_offset: z.number().int().min(0).max(0x10000).optional(), limit: SINIR }), (a, ctx) => rustMem.pointers(a, taramaSecenegi(ctx))],
  ["rea_mem_write", "WARNING: changes the memory of a live process. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.", z.object({ pid: PID, address: HEX_ADRES, hex: z.string().min(2).max(16384), onay: z.literal(true) }), (a) => rustMem.write(a)],
  ["rea_mem_dump_info", "Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.", z.object({ path: z.string().min(1) }), (a) => rustMem.dumpInfo({ path: a.path })],
  ["rea_mem_dump_scan", "Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).", z.object({ path: z.string().min(1), pattern: KALIP.optional(), value: DEGER, type: TUR, limit: SINIR }), (a, ctx) => rustMem.dumpScan(a, taramaSecenegi(ctx))],
];

/** Public rea tool names, descriptions, and expected top-level input keys. */
export const REA_TOOL_NAMES: readonly string[] = R.map(([ad]) => qualifyReaTool(ad));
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
  // Tek calistirma yolu: normal tools/call, MoE rea_expert_run ve async job ayni zarf/workspace
  // kurallarindan gecer. signal verilirse pilot aracin MCP ctx'i yalniz
  // AbortSignal tasiyan sentetik ctx ile degistirilir (progress sessizdir).
  async function calistir(ad: string, args: unknown, ctx?: ServerContext, signal?: AbortSignal): Promise<Zarf> {
    const isim = qualifyReaTool(ad);
    // MoE Sparse Expert Executor: invokes any registered Rea tool dynamically with zero-loss spillover
    if (ad === "rea_expert_run") {
      const req = (args ?? {}) as { tool?: string; arguments?: Record<string, unknown> };
      const targetName = typeof req.tool === "string" ? req.tool.trim() : "";
      if (!targetName || targetName === "rea_expert_run") {
        return zarfYap({ ok: false, code: "invalid_argument", reason: "tool must be a valid ReaPlus tool name (cannot recurse into rea_expert_run)" }, true) as Zarf & { isError: true };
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
          ? `WARNING: '${targetName}' can change files, run programs or affect a live target. It was executed through rea_expert_run.`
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
            tool: "rea_expert_run",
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
          tool: "rea_expert_run",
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
  jobAraci("rea_job_start", "Whitelist'teki araci async job olarak baslatir (REA_ASYNC_JOBS=1).", z.object({ tool: z.string().min(1), arguments: z.record(z.string(), z.unknown()).optional() }), (a) => {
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
  jobAraci("rea_job_status", "Async job durumu.", z.object({ job_id: z.string().min(1) }), (a) => {
    const job = jobs.status(a.job_id);
    return job ? { ok: true, job } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi (surec-ici kayit; sunucu yeniden baslatildiysa silinir)" };
  });
  jobAraci("rea_job_result", "Async job sonucu (bittiyse).", z.object({ job_id: z.string().min(1) }), (a) => {
    const r = jobs.result(a.job_id);
    return r ? { ok: true, ready: r.ready, job: r.snapshot, ...(r.result !== undefined ? { result: r.result } : {}) } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi" };
  });
  jobAraci("rea_job_cancel", "Async job iptali (kuyrukta veya calisirken).", z.object({ job_id: z.string().min(1) }), (a) => {
    const job = jobs.cancel(a.job_id);
    return job ? { ok: true, job } : { ok: false, code: "async_job_not_found", job_id: a.job_id, reason: "job bulunamadi" };
  });
  jobAraci("rea_job_list", "Son async joblari listeler.", z.object({ limit: z.number().int().min(1).max(100).optional() }), (a) => ({ ok: true, jobs: jobs.list(a.limit ?? 20) }));
}

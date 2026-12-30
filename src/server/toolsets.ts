// rea-plus toolset profilleri (REA_TOOLSETS): kayit aninda arac altkumesi secimi.
// Kurallar:
// - REA_TOOLSETS tanimsiz/bos ise varsayilan profil "moe" (8 Shared Expert = ~7.3 KB; tum 320 arac
//   reaplus_expert_gate + reaplus_expert_run ile istege bagli erisilebilir).
// - REA_TOOLSETS="all" ise filtre YOKTUR: tum 320 arac dogrudan kaydolur.
// - Virgulle birden cok profil yazilabilir; sonuc profillerin birlesimidir (all varsa baskindir).
// - Bilinmeyen/bos profil parcasi sessizce all'a DUSMEZ; parseToolsets acik hata firlatir ve
//   sunucu kurulumu (createReaPlusMcpServer / main) bu hatayla durur.
// - Profiller isim deseni/regex ile DEGIL, asagidaki acik isim listeleriyle tanimlidir; her
//   grubun basindaki yorum hangi aracin neden o profilde oldugunu soyler. Liste disi bir arac
//   (yeni eklenen dahil) hicbir ozel profilde gorunmez; yalniz all'da vardir (fail-closed).
// - Filtre yalniz registerTool cagrilarina uygulanir; resources/prompts etkilenmez.
// Arac adlari gercek kayitlardan alinmistir: conduit 30 (src/conduit-core) + rea 141
// (src/server/registerReaTools.ts R tablosu). tests/toolsets.test.mjs her ismin gercek
// tools/list ciktisinda karsiligi oldugunu ve sayilarin deterministikligini dogrular.
import type { McpServer } from "@modelcontextprotocol/server";

export const TOOLSET_NAMES = ["all", "minimal", "autopilot", "moe", "static", "android", "dotnet", "web", "debug"] as const;
export type ToolsetName = (typeof TOOLSET_NAMES)[number];

// minimal'in da kendisi olan cekirdek triyaj kumesi; her ozel profil bunu icerir cunku
// hedef tipi/motor secimi (sniff/investigate/best_motor) ve eksik arac tanisi olmadan
// hicbir alan akisi guvenle baslayamaz. Hicbir uyesi motor/cihaz/surec calistirmaz.
const CEKIRDEK: readonly string[] = [
  "health", // conduit: kopru canliligi, motora dokunmaz
  "prerequisites", // conduit: dis program onkosul yoklamasi
  "reaplus_sniff", // magic-byte ile dosya tipi + motor onerisi
  "reaplus_investigate", // sniff+skor+yedek zinciriyle otomatik sorusturma plani
  "reaplus_best_motor", // hedef tipi icin aday motor skorlamasi
  "reaplus_fallback", // birincil motor yoksa yedek zinciri
  "reaplus_missing_reason", // eksik arac nedeni + kurulum komutu
  "reaplus_config_suggest", // bulunan araclara gore MCP config onerisi
];

export const TOOLSETS: Record<Exclude<ToolsetName, "all">, readonly string[]> = {
  // minimal: yalniz cekirdek triyaj (8 arac). Kucuk baglamli istemcilerde kesif yuzeyi.
  minimal: CEKIRDEK,

  // autopilot: token-minimal & weak-agent-friendly profile (16 high-signal offline tools, <15KB total schema).
  // Cuts initial tools/list schema overhead by ~25x while covering 25+ scenarios via reaplus_autopilot + reaplus_route_intent.
  autopilot: [
    "health",
    "reaplus_autopilot",
    "reaplus_route_intent",
    "reaplus_guided_workflows",
    "reaplus_file_strings",
    "reaplus_raw_bytes_inspect",
    "reaplus_pe_deep",
    "reaplus_elf_deep",
    "reaplus_android_axml_inspect",
    "reaplus_firmware_fs_inspect",
    "reaplus_model_inspect",
    "reaplus_web3_deep_inspect",
    "reaplus_release_exposure",
    "reaplus_yara_scan",
    "reaplus_evidence_bundle",
    "reaplus_evidence_markdown",
  ],

  // moe: Qwen-style Mixture-of-Experts MCP surface (ONLY 8 Shared Expert tools, ~9KB / ~2.2K tok/turn!).
  // Gives 100% access to ALL 320 domain tools on demand via reaplus_expert_gate + reaplus_expert_run,
  // with zero-loss artifact spillover via reaplus_artifact_query.
  moe: [
    "health",
    "reaplus_autopilot",
    "reaplus_expert_gate",
    "reaplus_expert_run",
    "reaplus_artifact_query",
    "reaplus_route_intent",
    "reaplus_evidence_bundle",
    "reaplus_evidence_markdown",
  ],

  // static: ornegi CALISTIRMADAN yapilan tum inceleme (disassembly, decompile, baslik,
  // string/xref, format profilleri, unpack ve yeniden-insa defteri). Canli debug, cihaz,
  // tarayici ve surec araclari bilerek disaridadir.
  static: [
    ...CEKIRDEK,
    // conduit radare2 statik oturumu: open_target/disassemble vb. session_id ister;
    // events_pull canli olay tamponudur, o yuzden yalniz debug profilindedir.
    "session_open", "session_close", "session_list",
    "static_info", "open_target", "close_target", "disassemble", "get_cfg", "xrefs", "strings", "dump",
    "explain", // verilmis asm penceresinin aciklamasi; debug'da da vardir (canli oturumu confirm ile okuyabilir)
    // Ghidra headless statik analiz; ghidra_trace'in hedefi statik Ghidra veritabani oldugu icin buradadir.
    "reaplus_ghidra_analyze", "reaplus_ghidra_funcs", "reaplus_ghidra_decompile", "reaplus_ghidra_xrefs",
    "reaplus_ghidra_strings", "reaplus_ghidra_disasm", "reaplus_ghidra_vt", "reaplus_ghidra_trace",
    // Cutter/rizin statik analiz + yetenek yoklamasi.
    "reaplus_cutter_funcs", "reaplus_cutter_disasm", "reaplus_cutter_xrefs", "reaplus_cutter_strings",
    "reaplus_cutter_decompile", "reaplus_cutter_caps",
    // r2 cagri grafigi ve ESIL emulasyonu cevrimdisi/statiktir; reaplus_r2_debug canli bp/regs oldugu icin debug'dadir.
    "reaplus_r2_callgraph", "reaplus_r2_esil",
    // PE/ELF baslik ve tip bilgisi okuma (salt-okunur format incelemesi).
    "reaplus_pe_info", "reaplus_pe_imports", "reaplus_pe_sections",
    "reaplus_pdb_yolu", "reaplus_dwarf_ozet", "reaplus_typedef_oner",
    // WASM ve EVM bytecode'unun cevrimdisi cozumu (web profilinde de vardir: tarayici WASM'i).
    "reaplus_wasm_exports", "reaplus_wasm_decode", "reaplus_wasm_validate", "reaplus_wasm_sections", "reaplus_wasm_imports",
    "reaplus_evm_selector", "reaplus_evm_disasm", "reaplus_evm_stats", "reaplus_evm_selectors",
    // Format/platform profilleri: DOS/MIPS, AOT izleri, Go, ELF pwn duzeni, Mach-O, HAP, Flutter.
    "reaplus_dos_mz", "reaplus_dos_int21", "reaplus_mips_funcs", "reaplus_mips_psp_profile", "reaplus_dos_com", "reaplus_dos_psp",
    "reaplus_aot_detect", "reaplus_aot_objc", "reaplus_aot_swift", "reaplus_aot_profile",
    "reaplus_go_module", "reaplus_go_version", "reaplus_pwn_elf_layout", "reaplus_pwn_gadgets",
    "reaplus_apple_macho", "reaplus_apple_plist", "reaplus_apple_bundle", "reaplus_ipa_inspect", "reaplus_asar_extract",
    "reaplus_hap_liste", "reaplus_hap_manifest",
    "reaplus_flutter_scan", "reaplus_flutter_payload", // android'de de vardir: Flutter APK yuk izleri
    // Packer cozme akisi (dosya uzerinde, ornek calistirilmadan).
    "reaplus_upx_info", "reaplus_upx_unpack", "reaplus_unpack_try", "reaplus_unpack_hunt",
    // Iki surum/derleme arasi fonksiyon esleme ve yeniden-insa iskeleti.
    "reaplus_diff_match", "reaplus_diff_summary", "reaplus_recon_funcs", "reaplus_recon_harness", "reaplus_recon_tag",
    // Firmware imajinin statik cikarimi ve devri.
    "reaplus_firmware_extract", "reaplus_firmware_handoff", "reaplus_firmware_caps",
    // Dis decompiler kopruleri (istek/sorgu uretir; hedef ornegi calistirmaz).
    "reaplus_hopper_istek", "reaplus_hopper_tara", "reaplus_ida_idb", "reaplus_ida_flirt", "reaplus_jeb_sorgu",
    // Repo duzeyinde tip taramasi + analiz plani.
    "reaplus_scan_repo",
    // Kanit paketi ve yeniden-insa yukumluk defteri: statik bulgularin kayit/duzeltme katmani.
    "reaplus_evidence_bundle", "reaplus_evidence_verify",
    "reaplus_obligation_ledger", "reaplus_obligation_advance", "reaplus_obligation_verify", "reaplus_obligation_close",
    "reaplus_readiness", "reaplus_coverage",
  ],

  // android: APK'nin statik acilimi (jadx/apktool) + gercek cihaz etkilesimi (adb).
  // adb ucleri canli cihaz gerektirir; bu profil onlarsiz eksik kalir. HAP (HarmonyOS)
  // Android degildir, static'tedir.
  android: [
    ...CEKIRDEK,
    // jadx: manifestten tek-sinif decompile'a APK kod okuma zinciri.
    "reaplus_jadx_manifest", "reaplus_jadx_classes", "reaplus_jadx_decompile", "reaplus_jadx_full",
    "reaplus_jadx_methods", "reaplus_jadx_xrefs", "reaplus_jadx_read",
    // apktool: kaynak decode/rebuild ve framework yonetimi.
    "reaplus_apktool_decode", "reaplus_apktool_info", "reaplus_apktool_build", "reaplus_apktool_framework", "reaplus_apktool_caps",
    // adb: bagli cihazda kesif, kurulum, log ve ekran goruntusu.
    "reaplus_adb_devices", "reaplus_adb_packages", "reaplus_adb_install", "reaplus_adb_logcat", "reaplus_adb_screencap",
    // Flutter APK'larinda Dart yuk izleri (static'te de vardir: genel binary taramasi olarak).
    "reaplus_flutter_scan", "reaplus_flutter_payload",
    // Java gerektirmeyen DEX/manifest/APK incelemesi ve arsivden cikarma.
    "reaplus_dex_search", "reaplus_android_manifest_audit", "reaplus_apk_diff", "reaplus_archive_extract", "reaplus_adb_app_info",
  ],

  // dotnet: yonetilen (managed) PE incelemesi: metadata/CIL okuma, ILSpy decompile,
  // managed uye karsilastirma ve NativeAOT tespiti. PE basliklari + PDB yolu, hedefin
  // yonetilen oldugunu dogrulamak icin dahildir; saf native PE akisi static'tedir.
  dotnet: [
    ...CEKIRDEK,
    "reaplus_dotnet_metadata", "reaplus_dotnet_cil", "reaplus_ilspy_decompile",
    "reaplus_managed_compare", "reaplus_managed_verify", "reaplus_managed_import",
    // NativeAOT tespiti/profili (.NET AOT derlemesi); objc/swift dispatch izleri genel oldugu icin static'tedir.
    "reaplus_aot_detect", "reaplus_aot_profile",
    "reaplus_pe_info", "reaplus_pe_imports", "reaplus_pe_sections", "reaplus_pdb_yolu",
  ],

  // web: tarayici tarafi inceleme: sayfa otomasyonu, depolama/konsol gozlemi, ag
  // yakalama (HAR), JS bundle/source-map cozumu ve tarayicida kosan WASM modulleri.
  // EVM araclari zincir bytecode'udur, web degildir; static'tedir.
  web: [
    ...CEKIRDEK,
    "reaplus_browser_nav", "reaplus_browser_click", "reaplus_browser_shot",
    "reaplus_browser_har_import", "reaplus_browser_scenario", "reaplus_browser_caps",
    "reaplus_storage_dump", "reaplus_console_yakala",
    "reaplus_net_capture", // debug'da da vardir: canli davranis sirasinda ag yakalama
    "reaplus_js_sourcemap", "reaplus_js_bundle", "reaplus_js_require", "reaplus_js_export_shape",
    "reaplus_wasm_exports", "reaplus_wasm_decode", "reaplus_wasm_validate", "reaplus_wasm_sections", "reaplus_wasm_imports",
    "reaplus_har_endpoint_map",
  ],

  // debug: CANLI hedefle etkilesim: conduit debugger cekirdegi, Frida enstrumantasyonu,
  // r2 canli debug, surec kosusu/davranis/crash kaydi. Bu profil yalniz VM/CI'da
  // kullanilmalidir (bkz. capabilities-safety resource'u). Statik decompiler'lar disaridadir.
  debug: [
    ...CEKIRDEK,
    // conduit oturum + olay tamponu: tum debug_* cagrilari session_id ile calisir,
    // durma olaylari events_pull ile okunur.
    "session_open", "session_close", "session_list", "events_pull",
    "debug_open", "debug_attach", "debug_close", "debug_state", "debug_breakpoint",
    "debug_continue", "debug_step", "debug_pause", "debug_registers", "debug_callstack",
    "debug_memory", "debug_code", "debug_thread", "debug_plugin", "debug_time",
    "debug_wait", "debug_modules", "debug_watch",
    "explain", // static'te de vardir; burada durmus hedefteki asm penceresini aciklamak icin
    // Frida: surec duraklatma/adimlama, kosullu kirilma, Stalker ve API izleme.
    "reaplus_frida_pause", "reaplus_frida_resume", "reaplus_frida_step", "reaplus_frida_cond", "reaplus_frida_stalker", "reaplus_frida_api", "reaplus_frida_hook",
    "reaplus_r2_debug", // r2 uzerinden toplu canli bp+regs
    // Surec kosusu kaydi ve kosu oncesi/sonrasi dosya sistemi farki.
    "reaplus_process_run", "reaplus_process_compare", "reaplus_process_caps", "reaplus_process_list", "reaplus_fs_snapshot", "reaplus_fs_diff",
    // Calisma zamani davranis raporu: API olaylarindan dosya/registry/ag izleri.
    "reaplus_behavior_timeline", "reaplus_behavior_full", "reaplus_dosya_izi", "reaplus_registry_izi", "reaplus_net_capture",
    // Crash olaylarinin kaydi, zaman cizelgesi ve ipucu cikarimi.
    "reaplus_crash_append", "reaplus_crash_timeline", "reaplus_crash_hint", "reaplus_crash_kayit_parse", "reaplus_crash_ozet",
  ],
};

export interface ToolsetSelection {
  /** Ayristirilmis, tekrarsiz profil adlari (girilen sirada). */
  names: ToolsetName[];
  /** null = filtre yok (all). Aksi halde yalniz bu isimler kaydolur. */
  allowedTools: ReadonlySet<string> | null;
}

const GECERLI = TOOLSET_NAMES.join(", ");

/** REA_TOOLSETS degerini ayristirir; tanimsiz/bos varsayilan olarak "moe" secer; bilinmeyen parcada acik hata firlatir. */
export function parseToolsets(raw: string | undefined): ToolsetSelection {
  if (raw === undefined || raw.trim() === "") {
    return { names: ["moe"], allowedTools: new Set(TOOLSETS.moe) };
  }
  const parcalar = raw.split(",").map((p) => p.trim().toLowerCase());
  if (parcalar.some((p) => p === "")) {
    throw new Error(`REA_TOOLSETS gecersiz: bos profil parcasi var ("${raw}"). Gecerli profiller: ${GECERLI}.`);
  }
  const bilinmeyen = parcalar.filter((p) => !(TOOLSET_NAMES as readonly string[]).includes(p));
  if (bilinmeyen.length > 0) {
    throw new Error(`REA_TOOLSETS bilinmeyen profil: ${bilinmeyen.map((b) => `"${b}"`).join(", ")}. Gecerli profiller: ${GECERLI}.`);
  }
  const names = [...new Set(parcalar)] as ToolsetName[];
  if (names.includes("all")) return { names, allowedTools: null }; // all baskindir: filtre yok
  const allowedTools = new Set<string>();
  for (const ad of names) for (const arac of TOOLSETS[ad as Exclude<ToolsetName, "all">]) allowedTools.add(arac);
  return { names, allowedTools };
}

export function toolsetSelectionFromEnv(env: NodeJS.ProcessEnv = process.env): ToolsetSelection {
  return parseToolsets(env.REA_TOOLSETS);
}

/**
 * Kayit fonksiyonunu, server.registerTool'u gecici olarak filtreleyen bir sarmalayiciyla
 * calistirir. allowedTools null ise hicbir seye dokunulmaz (mevcut davranis birebir).
 * Gecirilen cagrilar Reflect.apply ile GERCEK server `this` baglaminda iletilir; sarmalayici
 * ornek uzerindeki golge ozellik olarak kurulur ve finally'de eski haline dondurulur,
 * boylece resources/prompts kayitlari ve sonraki kullanimlar etkilenmez.
 * Elenen aracin kayit cagrisi hic yapilmaz (handler'i da kurulmaz); cagiranlar donus
 * degerini kullanmadigi icin undefined doner.
 */
export function registerWithToolsetFilter(
  server: McpServer,
  allowedTools: ReadonlySet<string> | null,
  register: () => void,
): void {
  if (allowedTools === null) {
    register();
    return;
  }
  const hedef = server as unknown as { registerTool: (...args: unknown[]) => unknown };
  const gercek = hedef.registerTool;
  const kendiOzelligi = Object.prototype.hasOwnProperty.call(server, "registerTool");
  hedef.registerTool = (...args: unknown[]): unknown => {
    const ad = args[0];
    if (typeof ad === "string" && !allowedTools.has(ad)) return undefined;
    return Reflect.apply(gercek, server, args) as unknown;
  };
  try {
    register();
  } finally {
    if (kendiOzelligi) hedef.registerTool = gercek;
    else delete (server as unknown as Record<string, unknown>).registerTool;
  }
}

// WP-29-B: publish edilmiş 19 tool family; REA_MCP_TOOL_FAMILIES bu kapalı
// kümenin bir alt kümesidir. Bilinmeyen aile sessizce "all"a düşmez.
export const TOOL_FAMILY_IDS = [
  "direct", "enhanced", "native", "artifact", "managed", "firmware", "uefi",
  "android", "pcap", "flutter", "frida", "apktool", "jeb", "adb", "browser",
  "electron", "javascript-runtime", "application", "session",
] as const;
export type ToolFamilyId = (typeof TOOL_FAMILY_IDS)[number];

export function parseToolFamilies(raw: string | undefined): ReadonlySet<ToolFamilyId> | null {
  if (raw === undefined || raw.trim() === "") return null;
  const parcalar = [...new Set(raw.split(",").map((p) => p.trim().toLowerCase()).filter(Boolean))];
  const bilinmeyen = parcalar.filter((p) => !(TOOL_FAMILY_IDS as readonly string[]).includes(p));
  if (bilinmeyen.length > 0 || parcalar.length === 0) {
    throw new Error(
      `REA_MCP_TOOL_FAMILIES kapalı kümeden olmalı: ${bilinmeyen.join(", ") || "boş değer"}. Geçerli aileler: ${TOOL_FAMILY_IDS.join(", ")}.`,
    );
  }
  return new Set(parcalar as ToolFamilyId[]);
}

export function toolFamiliesFromEnv(env: NodeJS.ProcessEnv = process.env): ReadonlySet<ToolFamilyId> | null {
  return parseToolFamilies(env.REA_MCP_TOOL_FAMILIES);
}

export type CatalogProfile = "full" | "hot-cold";

export function parseCatalogProfile(env: NodeJS.ProcessEnv = process.env): CatalogProfile {
  const raw = env.REA_MCP_TOOL_CATALOG_PROFILE ?? "full";
  if (raw === "full" || raw === "hot-cold") return raw;
  throw new Error(`REA_MCP_TOOL_CATALOG_PROFILE geçersiz: "${raw}". Geçerli değerler: full, hot-cold.`);
}

// Prefix tablosu: her aracı publish edilmiş bir aileye eşler; eşleşmeyenler
// "direct" (varsayılan) ailesindedir. Sıra, daha özel prefix'lerin önce
// gelmesi için önemlidir.
const FAMILY_PREFIXES: readonly (readonly [ToolFamilyId, readonly string[]])[] = [
  ["adb", ["reaplus_adb_"]],
  ["apktool", ["reaplus_apktool_"]],
  ["android", ["reaplus_jadx_", "reaplus_apk_", "reaplus_android_", "reaplus_dex_"]],
  ["jeb", ["reaplus_jeb_"]],
  ["frida", ["reaplus_frida_"]],
  ["flutter", ["reaplus_flutter_"]],
  ["browser", ["reaplus_browser_", "reaplus_har_", "reaplus_storage_dump", "reaplus_console_yakala"]],
  ["electron", ["reaplus_electron_", "reaplus_asar_"]],
  ["javascript-runtime", ["reaplus_js_"]],
  ["managed", ["reaplus_dotnet_", "reaplus_ilspy_", "reaplus_managed_", "reaplus_il2cpp_", "reaplus_aot_"]],
  ["uefi", ["reaplus_uefi_"]],
  ["pcap", ["reaplus_pcap", "pcap"]],
  ["firmware", ["reaplus_firmware_", "reaplus_unpack_", "reaplus_upx_"]],
  ["artifact", ["reaplus_pe_", "reaplus_elf_", "reaplus_archive_", "reaplus_ipa_", "reaplus_binary_", "reaplus_byte_", "reaplus_file_", "reaplus_toolchain_", "reaplus_model_", "reaplus_wheel_", "reaplus_pyinstaller_", "reaplus_authenticode_", "reaplus_evtx_", "reaplus_yara_", "reaplus_sqlite_", "reaplus_wasm_", "reaplus_evm_", "reaplus_go_", "reaplus_pwn_", "reaplus_macho_", "reaplus_apple_", "reaplus_hap_", "reaplus_dos_", "reaplus_mips_", "reaplus_dwarf_", "reaplus_pdb_", "reaplus_typedef_", "reaplus_deb_", "reaplus_pkg_", "reaplus_vsix_", "reaplus_oci_", "reaplus_uefi_", "reaplus_gpu_", "reaplus_beam_", "reaplus_pyc_", "reaplus_v8cache_", "reaplus_rom_", "reaplus_auditlog_", "reaplus_devicetree_", "reaplus_fwimage_", "reaplus_minidump_", "reaplus_packer_", "reaplus_legacy_", "reaplus_raw_", "reaplus_web3_", "reaplus_game_", "reaplus_crypto_", "reaplus_anti_", "reaplus_string_", "reaplus_protobuf_"]],
  ["native", ["reaplus_mem_", "reaplus_ghidra_", "reaplus_kuna_", "reaplus_cutter_", "reaplus_r2_", "reaplus_ida_", "reaplus_hopper_", "reaplus_diff_", "reaplus_bindiff_", "reaplus_recon_", "reaplus_scan_repo", "reaplus_pro_bridges_", "reaplus_project_"]],
  ["enhanced", ["reaplus_autopilot", "reaplus_route_intent", "reaplus_expert_", "reaplus_artifact_", "reaplus_kb_", "reaplus_investigate", "reaplus_sniff", "reaplus_best_motor", "reaplus_fallback", "reaplus_missing_reason", "reaplus_config_suggest"]],
  ["application", ["reaplus_behavior_", "reaplus_process_", "reaplus_crash_", "reaplus_fs_", "reaplus_net_capture", "reaplus_evidence_", "reaplus_obligation_", "reaplus_app_graph", "reaplus_release_", "reaplus_analysis_", "reaplus_guided_", "reaplus_readiness", "reaplus_coverage"]],
  ["session", ["session_", "reaplus_session_", "debug_", "events_pull", "health", "prerequisites", "explain"]],
];

/** Aracı yalnızca adına göre kapalı family kümesine eşler (tahmini yok). */
export function toolFamilyOf(name: string): ToolFamilyId {
  for (const [family, prefixes] of FAMILY_PREFIXES) {
    if (prefixes.some((p) => name.startsWith(p))) return family;
  }
  return "direct";
}

// WP-33-D + Agent Ergonomics: guided workflow descriptor listesi (calistirma YOK; yalniz
// kayitli rea araclarina adim adim yonlendirme ve hazir arguman sablonlari).
// Adimlarin tool alanlari yalniz gercekten kayitli rea araclaridir; test REA_TOOL_NAMES ile dogrular.
export interface GuidedWorkflowStep {
  tool: string;
  purpose: string;
  arguments_template?: Record<string, unknown>;
}

export interface GuidedWorkflow {
  id: string;
  title: string;
  summary: string;
  steps: GuidedWorkflowStep[];
}

export const GUIDED_WORKFLOW_TOOLS = ["reaplus_guided_workflows"] as const;

export const GUIDED_WORKFLOWS: readonly GuidedWorkflow[] = [
  {
    id: "unknown-packer",
    title: "Unknown packer triage",
    summary: "Identify 20+ packers offline first, try UPX unpack on a copy if UPX, or follow OEP dump hunt.",
    steps: [
      { tool: "reaplus_packer_identify", purpose: "Identify packer/protector and section entropy offline (no UPX CLI required)", arguments_template: { path: "<BINARY_PATH>" } },
      { tool: "reaplus_upx_info", purpose: "Verify UPX compression details if UPX was detected", arguments_template: { path: "<BINARY_PATH>" } },
      { tool: "reaplus_unpack_try", purpose: "Attempt safe unpack on a working copy", arguments_template: { path: "<BINARY_COPY_PATH>" } },
      { tool: "reaplus_unpack_hunt", purpose: "Get guided OEP dump recipe for non-UPX packers", arguments_template: { path: "<BINARY_PATH>" } },
      { tool: "reaplus_autopilot", purpose: "Run complete offline triage on the unpacked binary", arguments_template: { path: "<UNPACKED_PATH>", goal: "malware" } },
    ],
  },
  {
    id: "version-diff",
    title: "Version diff",
    summary: "Compare two binary versions by functions and summarize added/removed/changed entries.",
    steps: [
      { tool: "reaplus_diff_match", purpose: "Match functions between two versions", arguments_template: { a: "<OLD_FUNCS_JSON>", b: "<NEW_FUNCS_JSON>" } },
      { tool: "reaplus_diff_summary", purpose: "Produce added/removed/changed summary", arguments_template: { a: "<OLD_FUNCS_JSON>", b: "<NEW_FUNCS_JSON>" } },
    ],
  },
  {
    id: "crash-triage",
    title: "Crash triage",
    summary: "Analyze text crash events or timeline, generate hints, and seal into an evidence bundle.",
    steps: [
      { tool: "reaplus_crash_append", purpose: "Append a crash event to the timeline", arguments_template: { olaylar: "[]", olay: "<EVENT_JSON>" } },
      { tool: "reaplus_crash_timeline", purpose: "Sort and summarize crash timeline", arguments_template: { olaylar: "<EVENTS_JSON>" } },
      { tool: "reaplus_crash_hint", purpose: "Produce next-step crash hint", arguments_template: { olaylar: "<EVENTS_JSON>" } },
      { tool: "reaplus_evidence_bundle", purpose: "Bundle findings into a cryptographic digest", arguments_template: { ogeler: "<BUNDLE_ITEMS_JSON>" } },
      { tool: "reaplus_obligation_ledger", purpose: "Open reconstruction obligation ledger", arguments_template: { bulgular: ["<FINDING>"], tools_sha256: "<BUNDLE_TOOLS_SHA256>", evidence_digest: "<BUNDLE_DIGEST>" } },
    ],
  },
  {
    id: "release-check",
    title: "Release exposure check",
    summary: "Scan a release folder for credential names, private-key PEM headers, and personal paths before shipping.",
    steps: [
      { tool: "reaplus_release_exposure", purpose: "Scan for leaked secret names, PEM keys, and personal paths (values never returned)", arguments_template: { path: "<RELEASE_DIR>" } },
      { tool: "reaplus_analysis_settings", purpose: "Inspect active analysis settings", arguments_template: {} },
      { tool: "reaplus_kuna_selection", purpose: "Verify engine selection for PE targets", arguments_template: { path: "<PE_PATH>" } },
    ],
  },
  {
    id: "android-zero-java",
    title: "Android APK zero-Java audit",
    summary: "Audit APK manifest, permissions, exported components, resources.arsc, and v1-v3.1 signatures completely offline without Java.",
    steps: [
      { tool: "reaplus_autopilot", purpose: "Run unified APK zero-Java triage + risk scoring", arguments_template: { path: "<APP_APK>", goal: "security" } },
      { tool: "reaplus_android_axml_inspect", purpose: "Decode AndroidManifest.xml (AXML) and resources.arsc offline", arguments_template: { path: "<APP_APK>" } },
      { tool: "reaplus_apk_signature", purpose: "Verify v1/v2/v3/v3.1 signatures, Janus prefix, and trailing ZIP bytes", arguments_template: { path: "<APP_APK>" } },
      { tool: "reaplus_jadx_classes", purpose: "Escalate to JADX class list only if decompilation is needed", arguments_template: { apk_path: "<APP_APK>" } },
    ],
  },
  {
    id: "minidump-crash",
    title: "Windows Minidump (.dmp) crash analysis",
    summary: "Resolve faulting module + RVA, OS build, modules, and exception code from a Windows .dmp crash file offline.",
    steps: [
      { tool: "reaplus_minidump_inspect", purpose: "Parse MDMP streams, SystemInfo, modules, and faulting module+RVA", arguments_template: { path: "<CRASH_DMP>" } },
      { tool: "reaplus_pdb_yolu", purpose: "Check PDB symbol path of the faulting module if available", arguments_template: { path: "<FAULTING_MODULE_EXE>" } },
      { tool: "reaplus_evidence_markdown", purpose: "Render a verified Markdown crash report", arguments_template: { text: "<EVIDENCE_BUNDLE_JSON>", title: "Crash Triage Report" } },
    ],
  },
  {
    id: "pe-deep-triage",
    title: "Windows PE deep triage",
    summary: "Single-pass offline PE security, Rich Header, Authenticode, hardening, legacy runtime, and IOC triage.",
    steps: [
      { tool: "reaplus_autopilot", purpose: "Run complete correlated PE offline triage", arguments_template: { path: "<SAMPLE_EXE>", goal: "security" } },
      { tool: "reaplus_pe_deep", purpose: "Inspect Authenticode, Load Config (CFG/CET), and Rich Header XOR+hash", arguments_template: { path: "<SAMPLE_EXE>" } },
      { tool: "reaplus_binary_hardening", purpose: "Compute 0-100 exploit mitigation score", arguments_template: { path: "<SAMPLE_EXE>" } },
      { tool: "reaplus_file_strings", purpose: "Extract ASCII + UTF-16LE IOCs with automatic URL credential redaction", arguments_template: { path: "<SAMPLE_EXE>", limit: 100 } },
    ],
  },
  {
    id: "firmware-audit",
    title: "Firmware & hardware security audit",
    summary: "Inspect SquashFS, initramfs, Intel SPI IFD (ME lock), Coreboot, FPGA, UEFI, and MMIO/SVD registers offline.",
    steps: [
      { tool: "reaplus_firmware_fs_inspect", purpose: "Detect firmware containers, SUID files, and unlocked Intel SPI ME/Descriptor regions", arguments_template: { path: "<FIRMWARE_BIN>" } },
      { tool: "reaplus_uefi_inspect", purpose: "Inspect UEFI firmware volumes and FFS files if present", arguments_template: { path: "<FIRMWARE_BIN>" } },
      { tool: "reaplus_firmware_mmio_scan", purpose: "Scan ARM64/32-bit MMIO bases and map registers with CMSIS-SVD XML", arguments_template: { path: "<FIRMWARE_BIN>", svd_xml: "<OPTIONAL_SVD_XML>" } },
    ],
  },
  {
    id: "ml-model-safety",
    title: "ML / AI model supply-chain safety audit",
    summary: "Audit PyTorch, Pickle, GGUF, Safetensors, ONNX, and ORT files for static Pickle RCE opcodes before loading.",
    steps: [
      { tool: "reaplus_model_inspect", purpose: "Inspect model headers and walk Pickle opcodes statically without executing", arguments_template: { path: "<MODEL_FILE>" } },
      { tool: "reaplus_file_strings", purpose: "Check embedded URLs or shell commands if suspicious", arguments_template: { path: "<MODEL_FILE>", limit: 80 } },
    ],
  },
  {
    id: "python-supply-chain",
    title: "Python wheel & PyInstaller integrity check",
    summary: "Verify .whl RECORD SHA-256 hashes, declared decimal file sizes, native extensions, and trailing ZIP bytes.",
    steps: [
      { tool: "reaplus_wheel_inspect", purpose: "Verify RECORD digests, sizes, unlisted files, and ZIP trailing bytes", arguments_template: { path: "<PACKAGE_WHL>" } },
      { tool: "reaplus_release_exposure", purpose: "Check unpacked source directory for credential leaks if needed", arguments_template: { path: "<PACKAGE_DIR>" } },
    ],
  },
  {
    id: "web3-contract-audit",
    title: "Web3 / Smart Contract deep inspection",
    summary: "Inspect Solana sBPF ELF programs or EVM bytecode (EIP-1167 proxy, ERC-1967 slots, Solidity CBOR metadata).",
    steps: [
      { tool: "reaplus_web3_deep_inspect", purpose: "Extract Solana syscalls/Anchor or EVM proxy/ERC-1967/CBOR metadata", arguments_template: { input: "<0x_HEX_OR_SBPF_ELF>" } },
      { tool: "reaplus_evm_disasm", purpose: "Disassemble EVM bytecode if deeper opcode review is needed", arguments_template: { hex: "<0x_HEX>" } },
    ],
  },
  {
    id: "game-archive-inspect",
    title: "Game archive offline inspection",
    summary: "Inspect Unreal Engine .pak footers, UnityFS/Addressables catalogs, and Sony PSP PBP/PARAM.SFO offline.",
    steps: [
      { tool: "reaplus_game_archive_inspect", purpose: "Parse archive format, version, encryption flags, and metadata", arguments_template: { path: "<GAME_ARCHIVE>" } },
      { tool: "reaplus_raw_bytes_inspect", purpose: "Inspect raw header/footer bytes if custom archive variant", arguments_template: { path: "<GAME_ARCHIVE>", offset: 0, length: 256 } },
    ],
  },
] as const;

type Sonuc =
  | {
      ok: true;
      tool: "reaplus_guided_workflows";
      summary: string;
      details: {
        workflows: GuidedWorkflow[];
        page: { items: GuidedWorkflow[]; offset: number; limit: number; total: number; next_offset: number | null };
      };
    }
  | { ok: false; code: "invalid_argument"; reason: string };

export function reaplus_guided_workflows(sec: { id?: string; offset?: number; limit?: number } = {}): Sonuc {
  const offset = sec.offset ?? 0;
  const limit = sec.limit ?? 50;
  if (!Number.isInteger(offset) || offset < 0) throw new Error("geçersiz offset");
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error("geçersiz limit");

  let pool: readonly GuidedWorkflow[] = GUIDED_WORKFLOWS;
  if (sec.id !== undefined) {
    pool = GUIDED_WORKFLOWS.filter((w) => w.id === sec.id);
    if (pool.length === 0) {
      return { ok: false, code: "invalid_argument", reason: `bilinmeyen workflow id: ${sec.id} (gecerli: ${GUIDED_WORKFLOWS.map((w) => w.id).join(", ")})` };
    }
  }
  const total = pool.length;
  const dilim = pool.slice(offset, offset + limit);
  return {
    ok: true,
    tool: "reaplus_guided_workflows",
    summary: `${total} guided workflow`,
    details: {
      workflows: dilim as GuidedWorkflow[],
      page: { items: dilim as GuidedWorkflow[], offset, limit, total, next_offset: offset + limit < total ? offset + limit : null },
    },
  };
}

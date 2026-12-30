// facade/intentRouter.ts:
// Bilingual (TR + EN) semantic intent router that maps a user question (+ optional file path)
// to the best 1..5 MCP tools with pre-filled arguments and disambiguation notes ("avoid_instead").
// Designed specifically so smaller/weaker agents never have to guess among 269 tools.
import fs from "node:fs";
import path from "node:path";
import { sniffFile } from "./sniff.js";

export const INTENT_ROUTER_TOOLS = ["reaplus_route_intent"] as const;

export interface IntentRule {
  tool: string;
  family: string;
  fast_offline: boolean;
  keywords: string[];
  formats?: string[]; // optional file format boost: pe, elf, macho, apk, dmp, evtx, whl, onnx, firmware, web3, game, sqlite, dir
  why: string;
  avoid_instead?: string;
  buildArgs: (target?: string) => Record<string, unknown>;
}

function p(target?: string): string {
  return target && target.trim() ? target.trim() : "<TARGET_PATH>";
}

export const INTENT_CATALOG: readonly IntentRule[] = [
  {
    tool: "reaplus_autopilot",
    family: "enhanced",
    fast_offline: true,
    keywords: [
      "autopilot", "auto", "triage", "full analysis", "tam analiz", "incele", "ne bu", "analiz et",
      "otomatik", "hepsini calistir", "genel bakis", "overview", "check this file", "bu dosya ne",
      "guvenlik denetimi", "security audit", "malware", "zararli", "zararlı", "scan folder", "klasor",
    ],
    why: "Single-call autonomous pipeline: identifies format, runs all safe offline tools at 0 extra LLM tokens, scores risk, and escalates only what needs agent reasoning.",
    avoid_instead: "Avoid calling 8-12 individual header/entropy/string tools manually before running reaplus_autopilot.",
    buildArgs: (t) => ({ path: p(t), goal: "triage" }),
  },
  {
    tool: "reaplus_minidump_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "minidump", "dmp", "mdmp", "crash dump", "bsod", "exception", "access violation", "coku", "çöktü",
      "coken", "çökme", "faulting module", "dump dosyasi", "windows crash",
    ],
    formats: ["dmp"],
    why: "Parses Windows .dmp (MDMP) streams, modules, threads, NTSTATUS exception code, and resolves faulting module + RVA offline.",
    avoid_instead: "Use reaplus_minidump_inspect for binary .dmp files; use reaplus_crash_kayit_parse only for plain-text crash logs.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_packer_identify",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "packer", "packed", "upx", "themida", "vmprotect", "vmp", "aspack", "mpress", "nsis", "inno",
      "obfuscated", "protector", "paketli", "sikistirilmis", "sıkıştırılmış", "koruma", "entropi", "entropy",
    ],
    formats: ["pe", "elf"],
    why: "Identifies 20+ PE/ELF packers, protectors, and installers offline with section entropy and unpack suggestions.",
    avoid_instead: "Prefer reaplus_packer_identify over reaplus_upx_info when you don't know which packer was used (works without upx CLI).",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_legacy_native_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "autoit", "autohotkey", "ahk", "delphi", "dfm", "tpf0", "vb6", "vb5", "visual basic",
      "nuitka", "squirrel", "releases", "borland", "embarcadero", "installer",
    ],
    formats: ["pe"],
    why: "Detects AutoIt, AutoHotkey, Delphi/C++Builder DFM forms, Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES offline.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_raw_bytes_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "hex", "hexdump", "raw bytes", "bytes", "offset", "pattern", "wildcard", "bayt", "ofset", "ham bayt", "magic",
    ],
    why: "Bounded file-offset canonical hex+ASCII dump, window entropy, and hex wildcard or ASCII byte pattern search.",
    avoid_instead: "Use reaplus_raw_bytes_inspect instead of conduit dump (which requires an open radare2 session).",
    buildArgs: (t) => ({ path: p(t), offset: 0, length: 256 }),
  },
  {
    tool: "reaplus_android_axml_inspect",
    family: "android",
    fast_offline: true,
    keywords: [
      "android", "apk", "manifest", "axml", "arsc", "resources.arsc", "permissions", "izin", "izinler",
      "debuggable", "exported", "allowbackup", "cleartext", "package name", "paket adi",
    ],
    formats: ["apk"],
    why: "Zero-Java instant pure-TS decoder for AndroidManifest.xml (AXML) and resources.arsc directly from APK.",
    avoid_instead: "Prefer reaplus_android_axml_inspect over reaplus_jadx_manifest or reaplus_apktool_info (needs no Java/JADX/apktool).",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_apk_signature",
    family: "android",
    fast_offline: true,
    keywords: [
      "apk signature", "apk imza", "imza", "v1", "v2", "v3", "janus", "certificate", "sertifika", "signing", "trailing zip",
    ],
    formats: ["apk"],
    why: "Verifies APK Signature Scheme v1/v2/v3/v3.1, signer X.509 CN/O, Janus prefix, and trailing ZIP anomalies offline.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_android_forensics_inspect",
    family: "android",
    fast_offline: true,
    keywords: [
      "android backup", ".ab", "ab backup", "yedek", "bugreport", "dumpstate", "dumpsys", "anr", "logcat offline",
    ],
    why: "Inspects Android .ab backup archives (zlib-TAR) and offline Android bugreport sections/services/crashes without adb.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_crypto_constants",
    family: "artifact",
    fast_offline: true,
    keywords: ["findcrypt", "crypto", "kripto", "sbox", "s-box", "aes", "chacha", "chacha20", "sha256", "crc32", "blowfish", "xtea", "rc4"],
    formats: ["pe", "elf", "macho"],
    why: "Findcrypt-style pure-TS scanner detecting 20+ cryptographic lookup tables, IVs, and constants with PE section/RVA offsets.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_anti_analysis_scan",
    family: "artifact",
    fast_offline: true,
    keywords: ["anti-debug", "antidebug", "anti-vm", "antivm", "anti-frida", "anti-root", "sandbox", "isdebuggerpresent", "ptrace", "tracerpid", "rdtsc", "cpuid"],
    formats: ["pe", "elf", "apk"],
    why: "Detects static Anti-Debug, Anti-VM/Sandbox, Anti-Frida, and Anti-Root/Jailbreak indicators with offsets and severity score.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_string_deobfuscate",
    family: "artifact",
    fast_offline: true,
    keywords: ["stack string", "stack-string", "xor decode", "xor sweep", "deobfuscate string", "sifreli string", "gizli string", "caesar", "base64 decode"],
    formats: ["pe", "elf"],
    why: "Reconstructs x86/x64 stack-strings, sweeps 1-byte XOR keys, decodes explicit multi-byte XOR keys, Caesar shifts, and Base64 blobs.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_protobuf_wire_decode",
    family: "artifact",
    fast_offline: true,
    keywords: ["protobuf", "proto3", "wire format", "grpc", "varint", "schemaless"],
    why: "Decodes raw Protobuf / gRPC wire-format payloads without a .proto file and generates an inferred proto3 schema.",
    buildArgs: (t) => ({ input: p(t) }),
  },
  {
    tool: "reaplus_capability_matrix",
    family: "artifact",
    fast_offline: true,
    keywords: ["capa", "mitre", "att&ck", "attack", "capability", "davranis", "behavior", "ransomware", "keylogger", "injection", "hollowing", "malware triage"],
    formats: ["pe", "elf", "macho", "apk"],
    why: "Pure-TS CAPA-Lite behavioral engine mapping multi-indicator API/permission/crypto combinations to 35+ MITRE ATT&CK techniques.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_patch_diff",
    family: "artifact",
    fast_offline: true,
    keywords: ["patch diff", "yama farki", "nday", "n-day", "cve diff", "binary diff", "version diff", "surum farki", "security patch"],
    formats: ["pe", "elf", "macho"],
    why: "Zero-Ghidra opcode-normalized patch differ locating relocated-invariant modified functions, bounds-check branches, and security string diffs.",
    buildArgs: (t) => ({ old_path: p(t), new_path: p(t) }),
  },
  {
    tool: "reaplus_api_hash_emu",
    family: "artifact",
    fast_offline: true,
    keywords: ["api hash", "ror13", "djb2", "fnv1a", "shellcode hash", "micro emulator", "emulate", "emulasyon", "decrypt loop", "sifre coz"],
    formats: ["pe", "elf"],
    why: "Resolves 180+ Win32/NTAPI hashes (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) and safely emulates x86/x64 decryptor & stack-string blocks.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_hook_yara_synth",
    family: "artifact",
    fast_offline: true,
    keywords: ["imphash", "fuzzy hash", "simhash", "generate yara", "yara uret", "frida script", "x64dbg script", "hook uret", "fingerprint", "parmak izi"],
    formats: ["pe", "elf", "apk"],
    why: "Computes canonical ImpHash/RichHash/256-bit fuzzy similarity hash and synthesizes self-verified YARA-X rules plus Frida & x64dbg scripts.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_protocol_infer",
    family: "artifact",
    fast_offline: true,
    keywords: ["protocol infer", "protokol cikar", "kaitai", "ksy", "wireshark lua", "dissector", "tlv", "unknown protocol", "packet structure"],
    why: "Infers magic, length, sequence, TLV, and CRC32 framing from 2+ binary samples or a PCAP and emits Kaitai Struct (.ksy) & Wireshark Lua dissectors.",
    buildArgs: (t) => ({ pcap_path: p(t) }),
  },
  {
    tool: "reaplus_kb_annotate",
    family: "enhanced",
    fast_offline: true,
    keywords: ["knowledge base", "annotate", "rename function", "bilgi tabani", "fonksiyon adlandir", "yorum ekle", "kb"],
    why: "Stores persistent per-target (SHA-256) function renames, signatures, comments, and tags across RE sessions.",
    buildArgs: (t) => ({ target: p(t), action: "list" }),
  },
  {
    tool: "reaplus_kb_export",
    family: "enhanced",
    fast_offline: true,
    keywords: ["export ghidra", "export ida", "export x64dbg", "export r2", "idapython", "dd64", "script aktar"],
    why: "Exports the target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg, Radare2, or Markdown script.",
    buildArgs: (t) => ({ target: p(t), format: "ghidra" }),
  },
  {
    tool: "reaplus_dotnet_cil_inspect",
    family: "managed",
    fast_offline: true,
    keywords: ["cil", "msil", "ecma-335", "confuserex", "dotnet strings", "us heap", "il disasm", "global-metadata"],
    formats: ["pe"],
    why: "Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP literal extractor.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_js_deobfuscate",
    family: "javascript-runtime",
    fast_offline: true,
    keywords: ["js deobfuscate", "obfuscator.io", "asar", "vlq", "sourcemap decode", "electron ipc", "control flow flattening"],
    why: "Pure-TS JS deobfuscator, VLQ Base64 SourceMap decoder, and Electron ASAR + IPC channel grapher.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_android_jni_map",
    family: "android",
    fast_offline: true,
    keywords: ["jni map", "jni bridge", "jni_onload", "registernatives", "native methods", "so export"],
    formats: ["apk", "dex"],
    why: "Zero-Java pure-TS mapper linking DEX ACC_NATIVE declarations to embedded .so ELF Java_* exports and JNI_OnLoad libraries.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_pcap_streams_ja3",
    family: "pcap",
    fast_offline: true,
    keywords: ["ja3", "tls fingerprint", "sni", "alpn", "pcapng", "tcp stream", "reassembly", "dga", "dns tunnel"],
    why: "Pure-TS PCAP/PCAPNG TCP stream reassembly, TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunneling detection.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_project_cache",
    family: "native",
    fast_offline: true,
    keywords: ["project cache", "ghidra cache", "jadx cache", "onbellek", "prune cache", "clear cache"],
    why: "Inspects, prunes, or clears persistent SHA-256 Ghidra and JADX analysis project caches.",
    buildArgs: () => ({ action: "status" }),
  },
  {
    tool: "reaplus_file_strings",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "strings", "string", "ioc", "url", "urls", "ip", "domain", "registry", "metin", "dizge", "c2", "endpoint", "api url",
    ],
    formats: ["pe", "elf", "macho"],
    why: "Fast zero-dependency ASCII + UTF-16LE string extractor with automatic IOC categorization and credential redaction.",
    avoid_instead: "Prefer reaplus_file_strings over conduit strings (requires r2 session) or reaplus_ghidra_strings (slow headless).",
    buildArgs: (t) => ({ path: p(t), limit: 100 }),
  },
  {
    tool: "reaplus_pe_deep",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "pe", "exe", "dll", "authenticode", "rich header", "rich hash", "load config", "cfg", "cet", "version info", "pe deep", "imza",
    ],
    formats: ["pe"],
    why: "Deep PE offline inspector: Authenticode PKCS#7 signer, Load Config (CFG/CET/SafeSEH), Rich Header XOR+hash, VersionInfo & manifest.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_binary_hardening",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "hardening", "mitigation", "aslr", "dep", "nx", "pie", "relro", "canary", "cfg", "guvenlik skoru", "güvenlik", "security flags",
    ],
    formats: ["pe", "elf", "macho"],
    why: "Cross-format (PE/ELF/Mach-O) exploit mitigation audit with 0-100 hardening score and grade.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_elf_deep",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "elf", "linux", "build-id", "build id", "rpath", "runpath", "cet", "bti", "pac", "gnu note", "debuglink", ".so",
    ],
    formats: ["elf"],
    why: "Deep ELF offline inspector: GNU build-id, ABI, CET/BTI/PAC properties, debuglink, RPATH/RUNPATH, and compiler comment.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_toolchain_identify",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "toolchain", "compiler", "derleyici", "hangi dil", "what language", "rust", "go", "golang", "zig", "nim", "haskell",
      "cargo-auditable", "uniffi", "swift", "flutter", "electron", "dotnet", "msvc", "gcc", "clang",
    ],
    formats: ["pe", "elf", "macho"],
    why: "Fingerprints 16+ languages/runtimes plus Rust cargo-auditable dependency crates and UniFFI exports offline.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_firmware_fs_inspect",
    family: "firmware",
    fast_offline: true,
    keywords: [
      "firmware", "squashfs", "cpio", "initramfs", "intel ifd", "spi flash", "me kilidi", "me lock", "bios", "coreboot",
      "cbfs", "fmap", "trx", "router", "zigbee", "matter", "ota", "fpga", "xilinx", "ice40", "bitstream", "chromium pak",
    ],
    formats: ["firmware"],
    why: "Unified offline parser for SquashFS 4.0, cpio/initramfs, Intel SPI IFD (with ME write-lock audit), Coreboot, TRX, OTA, FPGA & Chromium .pak.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_firmware_mmio_scan",
    family: "firmware",
    fast_offline: true,
    keywords: [
      "mmio", "svd", "cmsis", "register", "peripheral", "mcu", "stm32", "cortex-m", "arm64", "uart", "gpio", "donanim", "donanım",
    ],
    formats: ["firmware"],
    why: "Scans raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO bases and maps registers via optional CMSIS-SVD XML.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_model_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "ml", "model", "ai", "pickle", "pkl", "pytorch", "gguf", "safetensors", "onnx", "ort", "rce", "tensor", "yapay zeka", "guvenli mi",
    ],
    formats: ["onnx"],
    why: "Safe static auditor for GGUF, Safetensors, PyTorch ZIP, raw Pickle (detects RCE opcodes without executing), ONNX, and ORT models.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_wheel_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "wheel", "whl", "python package", "pip", "record", "pyinstaller", "pyz", "tamper", "supply chain", "tedarik zinciri",
    ],
    formats: ["whl"],
    why: "Cryptographically verifies Python .whl RECORD SHA-256 & declared file sizes, flags ZIP trailing bytes, and inspects PyInstaller bundles.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_evtx_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "evtx", "event log", "windows log", "sysmon", "4624", "4688", "4104", "1102", "7045", "olay gunlugu", "olay günlüğü",
    ],
    formats: ["evtx"],
    why: "Parses binary Windows .evtx event logs offline and highlights critical Security/Sysmon event IDs.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_web3_deep_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "web3", "evm", "solidity", "smart contract", "akilli kontrat", "akıllı kontrat", "proxy", "eip-1167", "erc-1967",
      "cbor", "solc", "solana", "sbpf", "anchor", "bytecode", "selector", "blockchain",
    ],
    formats: ["web3"],
    why: "Analyzes Solana sBPF ELF (syscalls, Anchor, Base58) and EVM bytecode (EIP-1167 proxy, ERC-1967 slots, Solidity CBOR metadata).",
    buildArgs: (t) => ({ input: p(t) }),
  },
  {
    tool: "reaplus_game_archive_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "game", "oyun", "unreal", "unity", "unityfs", "addressables", "catalog.json", "psp", "pbp", "param.sfo", "pak",
    ],
    formats: ["game"],
    why: "Inspects Unreal Engine .pak footers, UnityFS/Addressables/SerializedFile, and Sony PSP PBP/PARAM.SFO offline.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_release_exposure",
    family: "application",
    fast_offline: true,
    keywords: [
      "secret", "secrets", "leak", "sızıntı", "sizinti", "private key", "api key", "token", "password", "sifre", "şifre",
      "credential", "release check", "yayin oncesi", "yayın öncesi", "pem", "openssh", "pgp",
    ],
    formats: ["dir"],
    why: "Offline secret/credential-name, private-key PEM (RSA/DSA/PKCS#8/OpenSSH/PGP), and personal-path exposure scanner (never returns raw secret values).",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_yara_scan",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "yara", "rule", "kural", "signature scan", "imza tara", "malware rule", "ioc scan",
    ],
    why: "Scans a file with native YARA-X/YARA or built-in zero-dependency YARA-Lite engine (text, nocase, wide, hex wildcards).",
    buildArgs: (t) => ({ path: p(t), rules: "rule demo { strings: $a = \"MZ\" condition: $a }" }),
  },
  {
    tool: "reaplus_sqlite_snapshot",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "sqlite", "database", "veritabani", "veritabanı", "sql", "tables", "tablolar", ".db",
    ],
    formats: ["sqlite"],
    why: "Reads SQLite database header, tables, schema, and row counts offline without mutating the file.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_beam_inspect",
    family: "artifact",
    fast_offline: true,
    keywords: [
      "beam", "erlang", "elixir", "loct", "atu8", "atom",
    ],
    why: "Inspects Erlang/Elixir BEAM chunk table, AtU8/Atom table, and LocT local functions offline.",
    buildArgs: (t) => ({ path: p(t) }),
  },
  {
    tool: "reaplus_evidence_markdown",
    family: "application",
    fast_offline: true,
    keywords: [
      "report", "rapor", "markdown", "evidence report", "kanit raporu", "kanıt raporu", "ozet rapor", "özet rapor",
    ],
    why: "Verifies a reaplus_evidence_bundle JSON and renders a clean, redacted Markdown triage report.",
    buildArgs: () => ({ text: "<EVIDENCE_BUNDLE_JSON>" }),
  },
  {
    tool: "reaplus_ghidra_decompile",
    family: "native",
    fast_offline: false,
    keywords: [
      "decompile", "pseudo c", "pseudocode", "ghidra", "c kodu", "fonksiyon kodu", "reverse function",
    ],
    formats: ["pe", "elf", "macho"],
    why: "Headless Ghidra decompilation of a specific function address into pseudo-C (requires Ghidra).",
    avoid_instead: "Run reaplus_autopilot or reaplus_cutter_funcs first to find the exact function address before decompiling.",
    buildArgs: (t) => ({ path: p(t), addr: "0x1000" }),
  },
  {
    tool: "reaplus_bindiff_karsilastir",
    family: "native",
    fast_offline: true,
    keywords: [
      "diff", "bindiff", "compare", "karsilastir", "karşılaştır", "patch", "yama", "two versions", "iki surum", "iki sürüm",
    ],
    why: "Compares two binary versions offline to find added, removed, and modified functions.",
    buildArgs: (t) => ({ text: JSON.stringify({ eski: p(t), yeni: "<NEW_VERSION_PATH>" }) }),
  },
  {
    tool: "reaplus_pro_bridges_caps",
    family: "native",
    fast_offline: false,
    keywords: [
      "floss", "stack strings", "decoded strings", "unicorn", "binary ninja", "binja", "findtyperefs", "bridges",
    ],
    why: "Probes optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and runs bounded FLOSS string decoding.",
    buildArgs: (t) => ({ ...(t ? { path: t } : {}), mode: "probe" }),
  },
  ...(
    [
      ["reaplus_angr_explore", "engines", ["angr", "symbolic execution", "sembolik calistirma", "path to address", "find input reaching"], "Symbolic execution with angr: find an input that reaches an address.", "path"],
      ["reaplus_afl_fuzz", "engines", ["fuzz", "fuzzing", "afl", "find crashes by fuzzing", "fuzz this"], "Coverage-guided fuzzing with AFL++.", "path"],
      ["debug_registers", "session", ["registers", "read registers", "register values", "yazmac", "kaydedici"], "Registers of the stopped thread in an open debug session.", ""],
      ["debug_open", "session", ["start debugging", "open debugger", "debug this program", "hata ayiklayici ac", "x64dbg"], "Start a debug session before reading state.", "path"],
      ["debug_breakpoint", "session", ["set breakpoint", "breakpoint", "kesme noktasi"], "Set, list or remove breakpoints.", ""],
      ["reaplus_mem_scan", "memory", ["memory scan", "search memory", "scan process memory", "find value in memory", "bellekte deger ara", "bellek tarama", "bellekte ara"], "Search a live process memory for a value or pattern.", ""],
      ["reaplus_mem_read", "memory", ["read process memory", "read memory", "bellek oku"], "Read bytes of a live process.", ""],
      ["reaplus_il2cpp_dump", "managed", ["il2cpp", "net il2cpp", "unity il2cpp", "global-metadata"], "Dump Unity IL2CPP classes and method addresses.", "path"],
      ["reaplus_ilspy_decompile", "managed", ["net assembly", ".net decompile", "c# decompile", "csharp", "ilspy", "dotnet decompile"], "Decompile a .NET assembly to C#.", "path"],
      ["reaplus_registry_hive_inspect", "forensics", ["registry hive", "ntuser.dat", "kayit defteri kovani", "amcache", "shellbags"], "Parse an offline Windows registry hive.", "path"],
      ["reaplus_prefetch_lnk_inspect", "forensics", ["prefetch", "lnk", "shortcut", "jump list", "kisayol", "evidence of execution"], "Parse Prefetch, LNK and jump list artifacts.", "path"],
      ["reaplus_sigma_scan", "forensics", ["sigma", "sigma rule", "sigma kurali", "hunt event logs"], "Run Sigma rules over event sources.", "path"],
      ["reaplus_timeline_merge", "forensics", ["merge timelines", "super timeline", "zaman cizelgesi", "timeline"], "Merge event sources into one timeline.", ""],
      ["reaplus_dump_triage", "forensics", ["triage crash dump", "analyze minidump with cdb", "dump triage", "windbg analyze"], "cdb-based crash dump triage.", "path"],
      ["reaplus_case", "forensics", ["case file", "open a case", "vaka dosyasi"], "Keep findings of one investigation in a case file.", ""],
      ["reaplus_ioc_export", "forensics", ["export iocs", "stix", "ioc export", "indicators of compromise"], "Export indicators as CSV, JSON or STIX.", ""],
      ["reaplus_evtx_inspect", "forensics", ["evtx", "event log", "olay gunlugu"], "Decode a Windows event log.", "path"],
      ["reaplus_doctor_probe", "enhanced", ["doctor", "is installed", "kurulu mu", "which engines", "check my setup"], "Probe installed engines and versions.", ""],
    ] as const
  ).map(([tool, family, keywords, why, key]): IntentRule => ({
    tool, family, fast_offline: false, keywords: [...keywords], why,
    buildArgs: (t) => (key ? { [key]: p(t) } : {}),
  })),
];

function normalizeText(s: string): string {
  return s
    .toLowerCase()
    .replace(/ğ/g, "g")
    .replace(/ü/g, "u")
    .replace(/ş/g, "s")
    .replace(/ı/g, "i")
    .replace(/İ/g, "i")
    .replace(/ö/g, "o")
    .replace(/ç/g, "c")
    .replace(/[^a-z0-9._\-\s/]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function detectFormatHint(target?: string): string | null {
  if (!target || !target.trim()) return null;
  const trimmed = target.trim();
  if (/^0x[0-9a-fA-F]{6,}$/.test(trimmed)) return "web3";
  if (!fs.existsSync(trimmed)) {
    const ext = path.extname(trimmed).toLowerCase();
    if (ext === ".apk") return "apk";
    if (ext === ".dmp") return "dmp";
    if (ext === ".evtx") return "evtx";
    if (ext === ".whl") return "whl";
    if (ext === ".onnx" || ext === ".ort" || ext === ".gguf" || ext === ".pkl" || ext === ".safetensors") return "onnx";
    if (ext === ".exe" || ext === ".dll") return "pe";
    if (ext === ".sqlite" || ext === ".db") return "sqlite";
    return null;
  }
  const st = fs.statSync(trimmed);
  if (st.isDirectory()) return "dir";
  const ext = path.extname(trimmed).toLowerCase();
  if (ext === ".dmp") return "dmp";
  if (ext === ".evtx") return "evtx";
  if (ext === ".whl") return "whl";
  if (ext === ".onnx" || ext === ".ort" || ext === ".gguf" || ext === ".pkl" || ext === ".safetensors") return "onnx";
  if (ext === ".sqsh" || ext === ".trx" || ext === ".ota" || ext === ".bit" || ext === ".cpio") return "firmware";
  if (ext === ".pak" || ext === ".pbp") return "game";
  if (ext === ".sqlite" || ext === ".db") return "sqlite";
  const sniff = sniffFile(trimmed);
  if (sniff.tip !== "bilinmiyor") return sniff.tip;
  return null;
}

/** Tools without a curated rule are still reachable through their name and description. */
function catalogRules(descriptions: ReadonlyMap<string, string>, inputKeys: ReadonlyMap<string, readonly string[]>): IntentRule[] {
  const curated = new Set(INTENT_CATALOG.map((r) => r.tool));
  return [...descriptions].filter(([tool]) => !curated.has(tool)).map(([tool, description]) => ({
    tool,
    family: "catalog",
    fast_offline: false,
    keywords: [],
    why: description.slice(0, 200),
    buildArgs: (t) => {
      const key = (inputKeys.get(tool) ?? []).find((k) => k === "path" || k === "apk_path");
      return key ? { [key]: p(t) } : {};
    },
  }));
}

// Name words that say nothing about the job.
const EMPTY_WORDS = new Set(["reaplus", "inspect", "tool", "get", "the", "file"]);

export function reaplus_route_intent(
  question: string,
  targetPath?: string,
  limit = 3,
  descriptions: ReadonlyMap<string, string> = new Map(),
  inputKeys: ReadonlyMap<string, readonly string[]> = new Map(),
) {
  const qNorm = normalizeText(question ?? "");
  if (!qNorm) {
    return {
      ok: false as const,
      code: "invalid_argument" as const,
      reason: "question must be a non-empty natural-language description of what you want to do",
    };
  }
  const tokens = qNorm.split(" ").filter((t) => t.length >= 2);
  const fmtHint = detectFormatHint(targetPath);
  const maxResults = Math.max(1, Math.min(8, Math.trunc(limit) || 3));

  const qWords = new Set(tokens);
  const scored = [...INTENT_CATALOG, ...catalogRules(descriptions, inputKeys)].map((rule) => {
    let score = 0;
    const matchedKeywords: string[] = [];
    const bare = rule.tool.replace(/^reaplus_/, "");
    // Naming a tool is the strongest signal; otherwise all words of its name must appear.
    const parts = bare.split("_").filter((w) => !EMPTY_WORDS.has(w));
    if (qWords.has(rule.tool) || (bare.includes("_") && qWords.has(bare))) {
      score += 200;
      matchedKeywords.push(rule.tool);
    } else if (rule.family === "catalog" && parts.length > 0 && parts.every((w) => qWords.has(w))) {
      score += 14 * parts.length;
      matchedKeywords.push(...parts);
    }
    for (const kw of rule.keywords) {
      const kwNorm = normalizeText(kw);
      if (!kwNorm) continue;
      if (qNorm.includes(kwNorm)) {
        score += kwNorm.includes(" ") ? 35 : 22;
        matchedKeywords.push(kw);
      } else {
        // Token overlap for multi-word keywords or morphological variants (e.g. izinleri -> izin)
        for (const tok of tokens) {
          if (tok.length >= 4 && kwNorm.length >= 4 && (tok.startsWith(kwNorm) || kwNorm.startsWith(tok))) {
            score += 12;
            matchedKeywords.push(kw);
            break;
          }
        }
      }
    }
    if (fmtHint && rule.formats?.includes(fmtHint)) {
      score += 15;
    }
    if (rule.fast_offline && score > 0) {
      score += 4; // Always slightly prefer fast offline zero-dep tools over heavy external ones
    }
    return { rule, score, matchedKeywords: [...new Set(matchedKeywords)] };
  })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || (a.rule.tool < b.rule.tool ? -1 : 1));

  // If nothing matched strongly, safely recommend reaplus_autopilot as the universal front door
  const top = scored.length > 0
    ? scored.slice(0, maxResults)
    : [{ rule: INTENT_CATALOG[0]!, score: 10, matchedKeywords: ["default_front_door"] }];

  const recommendations = top.map(({ rule, score, matchedKeywords }, idx) => ({
    rank: idx + 1,
    tool: rule.tool,
    family: rule.family,
    fast_offline: rule.fast_offline,
    confidence: score >= 35 ? "high" : score >= 20 ? "medium" : "low",
    matched_keywords: matchedKeywords,
    arguments: rule.buildArgs(targetPath),
    why: rule.why,
    ...(rule.avoid_instead ? { avoid_instead: rule.avoid_instead } : {}),
  }));

  return {
    ok: true as const,
    tool: "reaplus_route_intent" as const,
    summary: `Top match: ${recommendations[0]!.tool} (${recommendations[0]!.confidence} confidence${fmtHint ? `, format=${fmtHint}` : ""}).`,
    details: {
      question,
      detected_format: fmtHint,
      recommended_first: recommendations[0]!.tool,
      recommendations,
    },
  };
}

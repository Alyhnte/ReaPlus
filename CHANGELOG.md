# Changelog — rea-plus

All notable changes are kept in this file. Format: Keep a Changelog + SemVer.

## [1.0.1] - 2026-12-31

- `reaplus_autopilot` no longer calls catalog-signed Windows files unsigned.
- `rea-plus-cli setup` now speaks English.

## [1.0.0] - 2026-12-31

- **Breaking:** Node.js 26 or newer is required (was 20). `setup.ps1` and the new `setup.sh` install it when it is missing or too old; an older Node now gets a clear message instead of a crash.
- **All 296 tools were audited and repaired:** broken and half-working tools now do what their description says, or fail with an explicit reason; `296 → 328`.
- **Breaking:** `reaplus_managed_import` takes `json` instead of `path`; the input schemas of the `reaplus_recon_*`, Hopper and `reaplus_ida_hexrays_caps` tools changed; `reaplus_kb_annotate clear` needs `confirm: true`; `reaplus_storage_dump` masks values by default.
- `reaplus_expert_run` now also reaches the hidden live-debug tools, so approving it covers them.

### Added
- Live debugging and memory: `debug_wait`, `debug_modules`, `debug_watch`, `reaplus_frida_hook`, `reaplus_process_list`, `reaplus_mem_resolve`, `reaplus_mem_scan_diff`, `reaplus_mem_dump_create`; the x64dbg bridge now ships with the package.
- Static analysis: `reaplus_pe_exports`, `reaplus_pdb_symbols`, `reaplus_pe_functions`, `reaplus_pe_resources_extract`, `reaplus_authenticode_verify`, `reaplus_binary_gadgets`, `reaplus_ghidra_rename_comment`, `reaplus_pyinstaller_extract`.
- Mobile, JavaScript and web: `reaplus_archive_extract`, `reaplus_asar_extract`, `reaplus_dex_search`, `reaplus_android_manifest_audit`, `reaplus_apk_diff`, `reaplus_ipa_inspect`, `reaplus_adb_app_info`, `reaplus_har_endpoint_map`.
- Forensics and workflow: `reaplus_registry_hive_inspect`, `reaplus_prefetch_lnk_inspect`, `reaplus_sigma_scan`, `reaplus_timeline_merge`, `reaplus_dump_triage`, `reaplus_case`, `reaplus_ioc_export`, `reaplus_doctor_probe`.

### Fixed
- Closing a Frida session after a breakpoint hit no longer crashes the target.
- x64dbg: the engine starts, and the user's saved breakpoints and Events settings are preserved.
- cdb call stack offset, memory search range and hang while the target runs.
- Ghidra script tools work when the server is started outside the repository.
- jadx class and method views, APK certificate fingerprints, PCAP reassembly (the fabricated TLS decryption path is gone), OCI layer verification.
- EVTX decoding, the built-in YARA engine (unsupported rules are errors, not silent misses), timeline ordering, auditd parsing.
- PE imports, PDB parsing, .NET/IL2CPP, Go/DWARF, Mach-O/ObjC, EVM, MIPS and diff tools no longer return silently wrong or empty results.
- Expert packs cover every tool.

## [0.26.0] - 2026-12-30

- **Breaking:** every tool previously named `rea_*` is now `reaplus_*` (update client allow-lists and saved prompts).
- The memory program is now `reaplus-mem`; it gained typed value search, a module filter, re-checking of earlier hits and string extraction.

### Added
- Eight memory tools backed by the `reaplus-mem` Rust program (Windows), `288 → 296`: `reaplus_mem_regions`, `reaplus_mem_modules`, `reaplus_mem_read`, `reaplus_mem_scan`, `reaplus_mem_pointers`, `reaplus_mem_write`, `reaplus_mem_dump_info`, `reaplus_mem_dump_scan`.
- `reaplus_mem_write` is destructive, needs `onay: true` and refuses system processes and the server itself; no memory tool is offered over HTTP without a token.
- `reaplus_minidump_inspect` adds the whole-file modules, threads and regions as `details.rust` when the binary is present.
- The binary is not packaged yet: build it with `cargo build --release` in `rust/reaplus-mem`, or set `REA_MEM_PATH`.

## [0.25.1] - 2026-12-30

### Fixed
- The server now starts when launched through an npm bin symlink (Linux/macOS).
- CLI commands use `npx -y -p rea-plus rea-plus-cli`.
- `setup.mjs` and `setup.ps1` are attached to releases; `setup.ps1` works with `irm | iex`.
- Homebrew, Scoop and winget checksums.

## [0.25.0] - 2026-12-24

### Added
- **Apex RE Engine (`src/rea-domains/apex-re/`, 5 new zero-dependency active RE tools — `283 → 288`):**
  - `rea_capability_matrix` (`CapabilityMatrix.ts`): Pure-TS CAPA-Lite behavioral rule engine mapping multi-indicator API/string/crypto/anti-analysis signals to 45+ techniques and MITRE ATT&CK IDs (`T1055`, `T1486`, `T1622`, `T1547.001`, etc.) with 0–100 behavior risk scoring.
  - `rea_patch_diff` (`PatchDiff.ts`): Zero-Ghidra opcode-normalized N-day patch differ masking `rel32`/`imm32` displacements (`relocated_identical` matching), ranking new bounds-check / security patch candidates, and reporting mitigation/hardening deltas.
  - `rea_api_hash_emu` (`ApiHashEmu.ts`): 400+ API hash resolver (`ROR13`, Metasploit `ROR13-ModFunc`, `ROR7`, `DJB2`, `FNV-1a`, `SDBM`, `CRC32`) + isolated gas-limited pure-TS x86/x64 micro-emulator (`PUSH imm32`/`imm8`, `MOV`, stack-strings, XOR/ADD/ROL decryptors) recovering plaintext strings without touching the host OS.
  - `rea_hook_yara_synth` (`HookYaraSynth.ts`): Canonical Mandiant-compatible ImpHash, RichHash, and pure-TS 256-bit rolling Fuzzy Similarity Hash (`0–100%`) + auto-synthesized **self-verified YARA-X rules**, **Frida JS observation scripts**, and **x64dbg breakpoint/label scripts**.
  - `rea_protocol_infer` (`ProtocolInfer.ts`): Multi-sample unknown binary protocol inferencer (fixed magic, LE/BE length fields, incrementing sequence counters, TLV framing, IEEE CRC32 trailers) generating ready-to-use **Kaitai Struct (`.ksy`)** and **Wireshark Lua dissector (`.lua`)** files.
- **Full `morluto/rea` `v7.2.0` Parity + Leapfrog Upgrades (0 extra tools / 0 extra MoE tokens):**
  - **Pure-TS Hermes Bytecode (HBC v74–v96+)** parser (`FunctionHeaderTable`, UTF-8/UTF-16LE `StringTable`, URLs, BaaS signals), React Native Metro `.jsbundle`, Webpack split-chunk startup entries, `package.json` `#imports` wildcard resolution, and SHA-256 JS source cache.
  - **ELF Depth + Linux `.ko` + Ghidra ABI Auto-Detect:** Stripped ELF (`shnum == 0`) `PT_DYNAMIC` dynamic import/export recovery, `.ko` `.modinfo`/`__versions`/`.modversion_ext`/`__ksymtab_strings`, `.gnu_debuglink` CRC32 validation, ARMv7-A hard-float / MIPS32 o32 / Xtensa ABI detection, Universal Mach-O slice selection, and `DumpFuncs.py`/`DumpXrefs.py` thunk & param-provenance tracking.
  - **Firmware, Archive & Retro Formats:** Offline Linux `romfs` traversal & extraction, ISO 9660 + Rock Ridge SUSP (`NM`/`PX`/`SL`) + Joliet, Amiga Hunk (`0x000003F3`), PyInstaller `unaccounted_archive_bytes`, and Kubernetes `audit.k8s.io/v1`.
  - **App Ecosystem & Pure-TS PNG Diff:** Supabase SDK/PostgREST + offline JWT `service_role` CRITICAL audit, Firebase/Appwrite/PocketBase, desktop crash/updater service discovery (Sentry/Sparkle/Electron MITM check), `.NET .deps.json` + Gradle `.module`, zero-dep pure-TS PNG region diff, Apple CarPlay + `subject_sha256`, SQLite UTF-16LE/BE + fast `rea_sqlite_diff`, Wireshark 5.x support.
  - **Artifact Integrity & 16-Client CLI:** SHA-256 spillover integrity + atomic writes + multi-artifact Jaccard IOC clustering (`artifact_id="cluster"`), 16 AI clients in `setup.ts` (incl. MS Store `Claude-Data`, Muse Code, Pi), and `doctor.ts` PATH shadowing detection.
- **Verification & Surface:** Expanded to **288 tools** (`285` `outputSchema`, `288` annotations, `191` readOnly, **`542.2 B/tool`** average — lower than v0.23.0; default MoE-MCP stays at `8` Shared Experts / `7.3 KB`). Added `tests/rea-7.2-parity-plus.test.mjs` and `tests/apex-re-engine.test.mjs` (**175/175 Node + 43/43 Rust tests PASS**).

## [0.23.0] - 2026-12-17

### Added
- **Pillar 1 — Zero-Dep Core RE Intel (`src/rea-domains/re-workbench/CoreReIntel.ts`, 4 tools):**
  - `rea_crypto_constants` (Findcrypt-style scanner for 20+ AES/ChaCha20/SHA/MD5/CRC32/Blowfish/DES/SM4/TEA/Curve25519/Base64 constants with PE section/RVA mapping).
  - `rea_anti_analysis_scan` (Anti-Debug, Anti-Frida, Anti-VM/Sandbox, Anti-Root/Jailbreak + x86/x64 PEB & RDTSC/CPUID opcode scanner).
  - `rea_string_deobfuscate` (x86/x64 stack-string reconstruction, 1-byte XOR sweep, explicit multi-byte XOR decode, Caesar shifts, Base64 decoding).
  - `rea_protobuf_wire_decode` (schemaless Protobuf/gRPC wire-format recursive decoder + inferred proto3 schema skeleton).
- **Pillar 2 — Persistent SHA-256 Project Cache (`ProjectCache.ts`, `GhidraBridge.ts`, `JadxBridge.ts`, 1 tool):**
  - Caches Ghidra (`-process -noanalysis`) and JADX outputs by streaming SHA-256 for 10-30x faster repeated analysis + `rea_project_cache` management tool.
- **Pillar 3 — Persistent RE Knowledge Base & Native Exporters (`KnowledgeBase.ts`, 2 tools):**
  - `rea_kb_annotate` (persistent per-SHA-256 symbol renames, signatures, comments, tags) and `rea_kb_export` (Ghidra Python, IDAPython, x64dbg `.dd64`, Radare2, Markdown, JSON).
- **Pillar 4 — Deep Domain Upgrades (`DeepDomainUpgrades.ts`, 4 tools):**
  - `rea_dotnet_cil_inspect` (Pure-TS ECMA-335 metadata + CIL opcode disassembler + `#US` UTF-16LE strings + obfuscator detection + Unity IL2CPP literals).
  - `rea_js_deobfuscate` (JS escape/concat/prop folding, obfuscator.io/CFF detection, VLQ Base64 SourceMap decoder, Electron `.asar` + IPC grapher).
  - `rea_android_jni_map` (zero-Java DEX `ACC_NATIVE` <-> embedded `.so` ELF `Java_*` / `JNI_OnLoad` bridge mapper).
  - `rea_pcap_streams_ja3` (PCAP/PCAPNG TCP stream reassembly + TLS ClientHello SNI/ALPN/MD5 JA3 + DNS DGA/tunneling detector).
- **Unified Surface & Autopilot:** Expanded to **283 tools** (`280` `outputSchema`, `283` annotations, `545.1 B/tool` avg), integrated into `rea_autopilot`, MoE 14 Domain Experts, and bilingual `rea_route_intent`. Added 12-case offline suite `tests/re-workbench.test.mjs` (173 Node + 43 Rust tests).

## [0.22.1] - 2026-12-17

### Changed
- **MoE-MCP + Zero-Loss Spillover Default (`src/server/toolsets.ts`, `src/server/artifactStore.ts`):** `REA_TOOLSETS` now defaults to `moe` (`8` Shared Experts / `7.3 KB` + automatic 24 KB zero-loss spillover) with all `272` tools accessible on-demand via `rea_expert_gate` + `rea_expert_run`. Set `REA_TOOLSETS=all` for the full 272-tool catalog up front.

### Added
- **Opt-In Update Checker (`REA_UPDATE_CHECK=1`, OFF by default):** Non-blocking 24h cached npm version check (`src/server/updateCheck.ts`) that appends a compact once-per-session agent notice on the first tool call (without mutating `structuredContent` / `outputSchema`) instructing the agent to inform the user and ask before upgrading. Never downloads or installs automatically. Also surfaced read-only in `rea-plus://server-info`.
- **Interactive Setup Opt-In Prompt (`src/cli/setup.ts`, `setup.mjs`, `setup.ps1`):** Asks during setup whether to enable update checks, explicitly stating that it only checks for newer versions and never downloads/installs without user permission. Supports `--update-check` and `--no-update-check` flags across JSON clients and Codex TOML.
- **Offline Update Check Tests (`tests/update-check.test.mjs`):** Full loopback HTTP mock + `InMemoryTransport` MCP + CLI flag verification (172 Node test suites total).

### Fixed
- **Automated GHCR Docker Publishing (`.github/workflows/docker.yml`):** Added `push: tags: ["v*"]` trigger so `ghcr.io/alyhnte/reaplus:<version>` and `:latest` publish automatically alongside npm and GitHub Releases.

## [0.22.0] - 2026-12-17

### Added

- **MoE-MCP Sparse Expert Architecture & Zero-Loss Artifact Spillover (`src/server/moeRouter.ts`, `src/server/artifactStore.ts`, 3 tools):**
  - `REA_TOOLSETS=moe`: Qwen-style Mixture-of-Experts profile exposing only **8 Shared Experts (`7,338 B` / ~1.8K tok/turn — 35.4× smaller than full)** while keeping all 272 capabilities callable across 14 domain experts (`pe-windows`, `elf-linux`, `apple-macho`, `android-apk`, `android-device`, `decompile-native`, `dotnet-managed`, `firmware-hw`, `ml-supply-chain`, `crash-forensics`, `web3-game`, `web-electron-db`, `unpack-malware`, `live-debug-session`).
  - `rea_expert_gate` & `rea_expert_run`: Top-K domain expert gating and sparse execution through the full workspace-root, input-budget, arg-normalizer, recovery, and spillover pipeline.
  - `rea_artifact_query` + `ArtifactStore`: Zero-loss spillover for giant tool outputs (both arrays and huge key-value maps like 3.46 MB `rea_fs_snapshot`), returning a compact directory/extension index and lossless `grep`/`path_prefix`/`key`/pagination querying.
- **Autonomous Multi-Tool Triage & Weak-Agent Ergonomics (`src/facade/autopilot.ts`, `src/facade/intentRouter.ts`, `src/server/argNormalizer.ts`, `src/server/errorRecovery.ts`, `src/server/responseCompactor.ts`):**
  - `rea_autopilot`: Single-call autonomous offline triage across 25+ file, archive, mobile (including in-memory ARM64 `.so` ELF hardening), firmware, ML, Web3, game, crash, and full-directory scenarios with free-text `goal` tolerance, 0–100 correlated risk scoring, Top-K MoE expert hints, optional verified Markdown evidence, and structured `needs_agent_decision[]` escalations.
  - `rea_route_intent`: Bilingual EN/TR natural-language intent router (≥95% Pass@1) with pre-filled arguments and disambiguation notes.
  - Transparent parameter alias healing (`file_path`→`path`, `path`→`apk_path`/`input`, `query`→`question`), deterministic offline `recovery` fallbacks on errors, `REA_TOOLSETS=autopilot` (16 tools), `REA_RESPONSE_MODE=compact`, semantic `discover_tools`, and 12 `GuidedWorkflows` with argument templates.
- **12 NextGen RE Tools (`src/rea-domains/nextgen/`):**
  - `rea_minidump_inspect`, `rea_packer_identify` (20+ packers), `rea_legacy_native_inspect` (AutoIt/AHK/Delphi `TPF0`/VB5–6/Nuitka/Squirrel), `rea_raw_bytes_inspect` (offset hex+ASCII & wildcard search).
  - `rea_android_axml_inspect` (zero-Java pure-TS AXML + `resources.arsc`), `rea_android_forensics_inspect` (`.ab` backup + offline bugreport), `rea_evidence_markdown`.
  - `rea_firmware_fs_inspect` (SquashFS 4.0, `cpio`/initramfs, Intel SPI IFD ME-lock audit, Coreboot FMAP/CBFS, Broadcom TRX, Zigbee/Matter OTA, Xilinx/iCE40 FPGA, Chromium `.pak`), `rea_firmware_mmio_scan` (ARM64 + CMSIS-SVD XML).
  - `rea_web3_deep_inspect` (Solana sBPF + EVM EIP-1167/ERC-1967/CBOR), `rea_game_archive_inspect` (Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`), `rea_pro_bridges_caps` (FLOSS, Unicorn, Binary Ninja MCP, Ghidra `FindTypeRefs.py`).
- **Tier 3 Core Upgrades:** PE Rich Header XOR decryption & MD5/SHA-256 hash (`rea_pe_deep`), ONNX `.onnx` protobuf & ORT `.ort` (`rea_model_inspect`), wheel `RECORD` size mismatch + Python 3.15 PYZ + ZIP trailing/post-CD unaccounted bytes (`rea_wheel_inspect`, `rea_apk_signature`), DSA/encrypted PKCS#8/OpenSSH/PGP PEM detection (`rea_release_exposure`), BEAM `AtU8` + `LocT` local functions (`rea_beam_inspect`), Ghidra `FindTypeRefs.py` + validated `-processor` + Windows Mach-O admission, HTTP malformed `%` URI `400` guard, `rea_investigate` packer enrichment, and `configs/antigravity/`.

### Updated

- Tool surface is now **272 tools / 269 outputSchemas / 272 annotations / 2 resources / 7 prompts** (`276,060 B` total, `552.6 B/tool` average).
- Empirical 4-agent benchmark on real 10.8 MB Android APK (`FitAly+`): `MoE-MCP` achieved **47× fewer cumulative MCP input tokens (-97.9%, 48.5M → 1.03M)** and **35.4× smaller schema/turn** with **60/60 (100%) zero-loss quality**.
- Verification: `npm run typecheck` clean; `npm run build` clean; `npm test` **171/171 PASS, 0 FAIL**; `cargo test` **43/43 PASS**; `README.md`, `docs/TOOLS.md`, `docs/EXAMPLES.md`, 5-language `docs/i18n/`, and `docs/site/` synchronized.

## [0.21.0] - 2026-12-16

### Added

- **Deep Binary Intelligence (`src/rea-domains/binary-intel/BinaryIntel.ts`, 6 tools):**
  - `rea_binary_hardening`: Cross-format PE/ELF/Mach-O mitigation auditing with 0–100 security score, `A–F` grade, RWX/RPATH hijack checks, Intel CET (`IBT`/`SHSTK`), and ARM `BTI`/`PAC`.
  - `rea_byte_entropy`: Sliding-window Shannon entropy, chi-square randomness, per-section entropy, packed/encrypted intervals, and UPX/unpacker routing advice.
  - `rea_file_strings`: Bounded ASCII + dual-aligned UTF-16LE string extractor with automatic IOC categorization and credential/username redaction.
  - `rea_toolchain_identify`: 16+ toolchain/runtime fingerprinter including Rust (`cargo-auditable` zlib `.dep-v0` crate graph + UniFFI exports), Go, Nim, Zig, GHC/Haskell, OCaml, D, Fortran, Swift, MSVC/GCC/Clang, Delphi/FPC, .NET/NativeAOT, Flutter, Electron, PyInstaller, and UPX.
  - `rea_pe_deep`: PE Authenticode/PKCS#7 X.509 signer extraction, Load Config (`SecurityCookie`, `CFG` guard flags, `SEHandlerCount`), and Resource/VersionInfo/Manifest parsing.
  - `rea_elf_deep`: ELF Notes (`NT_GNU_BUILD_ID`, `NT_GNU_ABI_TAG`, `NT_GNU_PROPERTY_TYPE_0`, Go build-id), `.gnu_debuglink`/`.gnu_debugaltlink`, `.comment`, and `.eh_frame`.
- **Forensics, ML Safety, APK Signatures, Python & Hybrid YARA (`src/rea-domains/forensics/ForensicsIntel.ts`, 5 tools):**
  - `rea_apk_signature`: APK Signature Schemes v1 (JAR), v2, v3, and v3.1 block parser with signer X.509 SHA-256/CN/O extraction and Janus anomaly detection.
  - `rea_model_inspect`: GGUF, Safetensors, PyTorch ZIP, and safe non-executing static Pickle opcode RCE auditor.
  - `rea_wheel_inspect`: Python `.whl` (`METADATA`, `WHEEL`, cryptographic `RECORD` SHA-256 tamper verification, native extension listing) and PyInstaller CArchive TOC parser.
  - `rea_evtx_inspect`: Windows Event Log (`.evtx`) binary chunk/record parser with FILETIME timestamps, UTF-16LE strings, and security-critical Event ID highlights.
  - `rea_yara_scan`: Hybrid native YARA-X (`yr`)/YARA scanner with a built-in zero-dependency pure-TS YARA-Lite engine (text, `nocase`, `wide`, `ascii`, hex wildcards, boolean conditions).
- **Read-Only SQLite Querying (`rea_sqlite_query`) & Deep Schema (`rea_sqlite_snapshot`):** Uses built-in `node:sqlite` (`readOnly: true`) for full column schemas, indexes, views, triggers, row counts, and strictly read-only bounded SQL queries with automatic B-tree fallback.
- **50× Faster Ghidra Batch Decompile (`DumpBatchDecompile.py`):** Single-import, single-analysis batch decompilation for up to 50 addresses.
- **Bounded `EvidenceStore` (`sliceUtf8Safe`):** Real in-memory LRU payload store with UTF-8/emoji surrogate-safe byte paging (`#19375`).
- **Super-Triage `rea_investigate`:** Automatically enriches triage plans with offline entropy, hardening score/grade, primary toolchain, and prioritized next-step tools.
- **CLI `setup` Wizard Expanded (5 → 14 Clients):** Added `claude-code`, `cline`, `roo`, `zed`, `continue`, `opencode`, `gemini`, `antigravity`, and `amazonq`.

### Fixed

- **P0 Security & Core Parity:** Merged `fix/jadx-partial-errors` (`b92a6f5`); blocked Windows `cmd.exe` metacharacter injection in Ghidra/Apktool/JADX/AdbPull, remote shell injection in `rea_adb_packages`, JADX class path traversal, JEB SSRF bypasses (`127.attacker.com`, IPv6 `[::1]`/link-local/metadata, 64 KiB cap), and `REA_WORKSPACE_ROOT` parameter gaps (`ciktiDir`, `projeDir`, `keylog`, `a`/`b`). Fixed Electron real fuse wire (`declared_length`, `0x72`, `WasmTrapHandlers`), IL2CPP real byte-size header parsing, 64-bit BE ELF `DT_NEEDED` + `PN_XNUM`, Rust `oci.rs` pretty-JSON + `deb.rs` space-padded `ar` + `pkg.rs` nested `<file>` + `pcap.rs` `IHL < 5` + `fwimage.rs` DTB byte cursor, Mach-O `cffaedfe`/FAT64/`arm64e`, Ghidra Python scripts (`DefineType.py`, `ApplySignature.py`, `ImportTrace.py`), `JsDepth` dynamic `import()` + `@scope/pkg` + wildcard conditional exports, and `BrowserBridge` `mimeOku` + URL redaction.
- **P1 Lifecycle & Parser Parity:** Wired `MCP-03` TTL expiry engine teardown + `events_pull` `session_expired`, `MCP-04` `compact` profile + deep-JSON stack-overflow guard, `MCP-07` port/IPv6/Origin validation + 429 `Retry-After`, `addAbortListener` (`#19606`), 32-bit timer clamps (`#19483`/`#19599`), `rea_behavior_run` abort tree-kill, `ApiTracer`/`FridaPlus`/`ProcessCapture`/`radare2`/`cdb`/`x64dbg` cleanup ownership, `NativeAotBridge` P-02, SQLite `#19811`/`usable < 480`, PCAP short Ethernet frame, Flutter `f5f5dcdc` magic, ReleaseExposure `#15133` + bounded reads, UEFI stray `_FVH`, Cutter/R2 `[x]` log skip, Hopper `.app` bundle, and PDB SymSrv uppercase hex age.

### Updated

- Tool surface is now **255 tools / 252 outputSchemas / 255 annotations / 2 resources / 7 prompts** (`259,687 B` total, `565.3 B/tool` average).
- Verification: `npm run typecheck` clean; `npm run build` clean; `npm test` **169/169 PASS, 0 FAIL**; `cargo test` **43/43 PASS, 0 FAIL, 0 warnings**; `docs/TOOLS.md`, `docs/EXAMPLES.md`, 5-language `docs/i18n/`, and `docs/site/` synchronized.

## [0.20.0] - 2026-12-11

### Added

- Upstream parity waves 29-33: retained Evidence with detail/paging, `discover_tools` hot-cold catalog and tool families, typed failure envelope with terminal progress.
- New artifact readers: DEB/PKG, VSIX/OCI, UEFI/NVAR, console ROMs, audit logs, devicetree, UBI/DTBO/Image4 firmware images, GPU/BEAM/pyc/V8 headers, PE overlay/certificates/load-config, ELF notes/deps/unwind and Mach-O function starts.
- Web/Android parameter parity: ADB serial/scope/paging and `rea_adb_ls`, CDP `rea_browser_targets`, offline HAR retained summary/compare, Electron IPC, JS runtime observation and source-bundle compare, Android class/method views, JNI bindings and apktool locale paging.
- Session/PCAP/Flutter/JEB: bounded `rea_session_snapshot`, classic-pcap packet inventory with producer limits, Dart AOT f5 header and Flutter build identity, JEB unit inventory.
- Release exposure scan (credential names and home paths only; values never returned), analysis settings inspect/validate over the real env parsers, guided workflow descriptors, and PE-only Kuna engine selection.
- Ghidra signature/type/batch tooling and Kuna/Hex-Rays capability probes; application graph and obligation summary.

### Updated

- Tool surface is now 243 tools / 240 outputSchemas / 243 annotations. Schema budgets were raised only from measured bytes (tools/list and schema totals).
- `npm test` 166/166 PASS; docs, TOOL-COVERAGE and Pages synchronized.

## [0.19.0] - 2026-12-09

### Added

- Two dependency-free Rust crates: `rea-bounds` (PE/ELF byte bounds, optional JSON-stdio parity oracle via `REA_BOUNDS_BIN`) and `rea-supervise` (process-tree cleanup owner and outcome tags, `REA_SUPERVISE_BIN`) (`ac840d2`, `abb68e4`, `bf23d3c`).
- Typed process outcome tags: `kayıt.neden` reports `timeout`, `output_limit` or `signal`; clean and spawn-error exits stay untagged (`bf23d3c`).

### Fixed

- Wave 26-27 parser parity: PE import/RVA/CSTR bounds, JVM-vs-FAT admission and `arm64_32`, ELF in-header phdr rejection with bounded Go reads, WASM/EVM empty-vs-unknown, JS `exports` conditions/subpaths/directory main, indexed source maps and Electron fuse v2.
- Frida race timeouts clear their timers; cleanup ownership is kept until unload/detach/kill/remote-device removal succeeds, and secondary failures are reported. Cancellation and stale sessions retain their original causes.
- Process-tree cleanup is awaited before results settle; FridaPlus disposes late attach sessions and returns `engine_timeout` instead of flattening RPC timeouts into `capability_unsupported`.
- `session_close` keeps the registry entry until all teardown succeeds and reports aggregated `secondary_failures`; radare2 pipe close and timed-out command cleanup retain ownership.
- Snapshots keep successful thread/IP/memory reads as a partial checkpoint with `secondary_failures` when a later step fails.

### Updated

- Waves 26-28 closed with evidence in `docs/ROADMAP-NEXT.md`; parity plan and roadmap synced.
- Tool surface stays at 200 tools; `npm test` 139/139 PASS, `cargo test` 16/16 (8 per crate).

## [0.18.0] - 2026-12-06

### Added

- Unknown tool calls now return `isError:true` with `code:"unknown_tool"` and up to five close tool-name suggestions (`9ab8b3b`, `d8a55d1`).
- A pre-dispatch transport budget caps combined input elements at 1024 and rejects oversized inline JSON with `resource_constraint` before a handler runs (`1ade8d8`, `b0802d3`).
- `REA_MCP_OUTPUT_SCHEMA_PROFILE` (`off`, `compact`, `full`) makes `outputSchema` advertisement explicit; `full` keeps the published surface stable.
- Non-loopback HTTP binds require `MCP_ALLOWED_HOSTS`; `Host` headers are matched as exact DNS labels (`5b9f2ee`, `f427715`).
- Evidence verification failures are typed: `invalid_request` with field-level issues versus `integrity_mismatch` for digest or catalog drift (`5b9f2ee`, `f427715`).

### Fixed

- Async jobs now use one process-wide manager, so `rea_job_start` on one stateless HTTP server and `rea_job_status` on another see the same job (`9ab8b3b`, `d8a55d1`).
- A real physical failure is no longer demoted to `cancelled` when an abort signal is present; the cancellation is recorded separately.
- A completed `ok:true` result is retained when cancellation settles in the same tick or during finalization (`d8a55d1`).
- `REA_SESSION_TTL_MS` is wired into `SessionRegistry`; expired sessions are removed and `require()` raises `session_expired` (`9ab8b3b`).
- `Host: localhost` spoofing can no longer pass a non-loopback bind; loopback keeps the SDK Host/Origin validation.
- `rea_evidence_verify` no longer returns a bare `ok:false` for a wrong-shaped bundle.

### Updated

- Wave 25 is closed with evidence in `docs/ROADMAP-NEXT.md`; 52 upstream bug candidates were audited and the execution plan lives in `docs/UPSTREAM-PARITY-PLAN.md`.
- Surface stays 200 tools, 197 output schemas, 200 annotations, 2 resources and 7 prompts.
- Release visuals are committed under `docs/assets/releases/` and embedded in the GitHub release notes and README.
- Verification: `npm run typecheck` clean; `npm test` 122/122 PASS, 0 FAIL.

External gates unchanged: Frida live VM, self-hosted Windows runner, npm Trusted Publisher, and measured package hashes for this version after publish.
## [0.17.1] — 2026-11-25

### Fixed

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script`, and `rea_ttd_info` execute REAVM, REAFZ, REALDB, and REATD. They no longer parse a version line (`94c721033953033f0d0221ec8ce380fdc605f04f`).

### Updated

- `rea_aot_profile` reads a COR20 header when the PE has one. `rea_mips_psp_profile` reads an ELF32 MIPS header. `iskelet` stays true. English counts are 200 tools, 170 `rea_*` tools, 197 schemas, and 200 annotations (`94c721033953033f0d0221ec8ce380fdc605f04f`).

## [0.17.0] — 2026-11-25

### Added

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script`, and `rea_ttd_info` parse the external program stdout. A missing program returns `capability_unsupported` (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

### Updated

- The four probes are on the `all` profile only. The surface is 200 tools and 197 output schemas (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

## [0.16.0] — 2026-11-25

### Added

- `rea_electron_fuses` reads the Electron fuse sentinel and wire. `rea_electron_window` classifies BrowserWindow option keys. `rea_apk_splits` separates base and split APKs. `rea_adb_pull` runs adb pull. `rea_sqlite_snapshot` reads the database header and schema table names (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

### Updated

- The five tools are on the `all` profile only. The surface is 196 tools and 193 output schemas (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

## [0.15.0] — 2026-11-25

### Added

- The JS walk includes `.mts` and `.cts`. Package resolution reads `exports` before `main` (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Fixed

- `src/native-windows/addon.ts` reads the live Win32 process name, token integrity, and a directory snapshot. It no longer returns a skeleton success (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Updated

- `rea_aot_profile` and `rea_mips_psp_profile` declare `details.iskelet: true`. The surface stays 191 tools and 188 output schemas (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

## [0.14.0] — 2026-11-25

### Added

- `rea_pwn_elf_layout` reads ELF program headers and reports PIE, NX, and RELRO. `rea_pwn_gadgets` keeps 1-5 instruction sequences that end in `ret`, `retn`, or `retf` (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Fixed

- `rea_frida_api` no longer calls `GetTickCount`, `CreateFileW`, or `CloseHandle` inside the target. The script only attaches hooks and waits (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).
- `sniff.test.mjs` runs in the default test lane. Live Frida and Ghidra files stay excluded (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Updated

- `rea_pwn_elf_layout` now has an output schema. The surface is 191 tools, 188 output schemas, and 3 schema-less tools (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

## [0.13.1] — 2026-11-25

### Added

- `tests/docs-english.test.mjs` rejects Turkish prose on the GitHub-facing markdown allowlist (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

### Updated

- GitHub-facing documentation is English, including the roadmap, coverage gaps, and the morluto comparison (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).
- The roadmap table records the schema-budget CI step, the Pages deploy workflow, 7 prompts, and npm provenance (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

## [0.13.0] — 2026-10-20

Release 0.13.0: dalga-13 + dalga-14 — sniff machine identity (PE ARMNT/ARM64,
ELF e_machine + Hexagon), type-aware lossless plist values, JS CJS/require
resolution + cross-bundle relations, apktool version observation (advisory), a
raw m68k Ghidra profile, and version-carrier sync (9 checks). Tool surface
unchanged (191 tools · 187 outputSchema · 2 resources · 7 prompts, 6 languages).
107/107 tests green.

### Added

- `rea_sniff`: PE `makine` now reports ARMNT (`0x01c4`) and ARM64 (`0xaa64`);
  x86/x64 and legacy ARM/Thumb/ARM64EC are deliberately out of scope. ELF
  `e_machine` (LE/BE, ≥20B) maps to 14 names, including Hexagon (164).
- `rea_apple_plist`: type-aware lossless value reading (integer/real raw
  strings preserved, XML entities decoded) + `details.anahtarTipleri`.
- `rea_js_require` / `rea_js_export_shape`: relative + node_modules
  resolution, CJS export shape; `rea_js_bundle_diff` optional `mapA`/`mapB`
  adds `details.iliskiler {paylasilanKaynaklar, yalnizA, yalnizB}`
  (deterministic).
- `rea_apktool_info` / `rea_apktool_caps`: optional `surumGozlem {ham,
  sayisal?}` — observation only, not evidence; absent on unparseable lines.
- Ghidra raw m68k language profile (`GhidraRawProfil`, pure surface-external
  module).

### Fixed

- `analyze-js` CLI directory-vs-file guard: a directory is no longer treated
  as `index.js` and silently walked; clear error + exit code.
- Version carriers: README, i18n, site, CHANGELOG and dist manifests are now
  covered by version-sync (9 checks); stale 0.8.2/0.9.0/0.10.1 values removed.
- Status lines in README/TOOLS/ROADMAP updated to v0.13.0 in 6 languages;
  historical records intentionally untouched.

### Internal

- Waves 13–14 in isolated worktrees + TDD; 4/4 branches merged; full suite
  107/107.

## [0.12.0] — 2026-10-18

Release 0.12.0: dalga-11 — 4 task-template prompts (3 → 7) + golden
corpus (5 real gcc binaries) + portable node bundle + CLI guard realpath
fix + docs/site/tool-reference sync (191 tools · 187 outputSchema ·
191 annotations · 2 resources · 7 prompts, 6 languages). 103/103 tests green.

### Added

- 4 task-template prompts: `packer-triage`, `dotnet-malware-triage`,
  `android-triage`, `pe-crash-triage` (7 prompts total; `docs/PROMPTS.md`
  has 10 numbered sections, each with purpose + example call + expected
  output).
- Golden corpus: 5 real gcc binaries (PE32+/DLL/COFF obj) +
  `tests/corpus/HASHES.json` + deterministic rebuild script + 16 new
  sdk-surface tests (fs 14, scan_repo 10/pe5).
- Portable node bundle: `scripts/portable-paketle.mjs` (node-less
  distribution; prod-dependency closure, frida binding carried as a file,
  MANIFEST + smoke) + 7 tests; `publish.yml` release-artifacts step
  uploads the portable zip as a GitHub Release asset (linux bundle; CI
  runs ubuntu).
- `generate-tool-reference.mjs` CLI guard realpath fix: junction vs
  real path no longer a silent no-op (exit 0, no output) +
  `tests/generate-tool-reference-cli.test.mjs`.

### Fixed

- Current summary lines now say 7 prompts across 6 languages
  (TR/EN/DE/FR/ES + root): README, EXAMPLES, PROMPTS, ROADMAP;
  historical v0.10.0/CERRADO lines intentionally untouched (true then).
- TOOLS.md re-matched to the real surface (191/2/7) + site regen
  (5 languages × 7 pages).

## [0.11.0] — 2026-10-18

Release 0.11.0: 5-language i18n site + premium theme + sample sessions +
release provenance. Tool surface unchanged (191 tools + 2 resources +
3 prompts). 101/101 default tests green.

### Added

- 5-language site (TR/EN/DE/FR/ES): `scripts/site-uret.mjs` with i18n
  chrome + language switcher; 5 languages × 7 pages = 35 HTML.
- Premium site theme (scroll-reveal + light/dark toggle).
- Example sessions (README "🎬 Real-world example sessions" +
  `docs/example-sessions/`: ghidra / ida / r2 — real output evidence, nothing
  fabricated).
- npm publish provenance (OIDC `--provenance`) + `release-artifacts`
  job: the CycloneDX SBOM becomes an automatic GitHub Release asset.
- CONTRIBUTING split into 6 H2 sections + `bug-raporu` / `ozellik-istegi`
  issue forms (GitHub issue-form schema).
- `site-uret.mjs --check` mode: 35-page asset/size/language validation,
  `exit(1)` on a broken file.

### Internal

- Waves 6–10 built in isolated worktrees with TDD; the full suite is
  green at the gate.

## [0.10.2] — 2026-10-16

Release 0.10.2: P2 distribution/quality waves + Mach-O depth + P3
research notes. Tool surface unchanged (191 tools + 2 resources +
3 prompts). 96/96 default tests green.

### Added

- Pages deploy workflow (`pages.yml`: main push → site-uret → deploy).
- Schema-budget CI step (200KB list / 110KB schema / 600B avg).
- Targeted fuzz harness (`scripts/fuzz-harness.mjs`: classification + report
  + `docs/FUZZ.md`; first run 0 crashes).
- Portable node bundle (`scripts/sea-portable.mjs` + `docs/SEA-DAGITIM.md`;
  no single-exe SEA due to 3 blockers).
- P3 feasibility notes (`docs/ARASTIRMA-*`: LLDB/TTD/angr WAIT, commercial DON'T).
- Contribution funnel (CONTRIBUTING expansion + good-first-issue form).

### Fixed

- `rea_macho_objc` fat-binary slice resolution (`arch` parameter + honesty
  ladder); IL2CPP v31+ keeps limited mode since it can't be verified offline.
- ROADMAP v0.10.1 sync (P1 closures processed).

## [0.10.1] — 2026-10-16

Release 0.10.1: P1 code items closed — dead-facade cleanup +
golden DEX fixture. Tool surface unchanged (191 tools + 2 resources +
3 prompts). 92/92 default tests green.

### Fixed

- Dead facade removed: `probeCache`/`parallelProbe` behavior moved
  into `workerCache` (`ResultCache` TTL + `runProbes`);
  `tests/probe.test.mjs` moved under `worker-cache.test.mjs`.
- Golden DEX fixture: `tests/corpus/mini.dex` (synthetic minimal DEX
  v035, deterministic generation via `scripts/dex-fixture-uret.mjs`) +
  `dex-golden` 7 tests + HASHES entry.
- Added `RepoScan` `.dex → dex/jadx` mapping.

## [0.10.0] — 2026-10-16

Release 0.10.0: 4 new tools (187→191), serialization queue, worker-cache
wiring, distribution readiness (SEA feasibility, manifests, SBOM, sandbox),
lasting quality (schema budget, docs site, prompt library, ObjC/IL2CPP/Go
depth). 187 `outputSchema`, 191 annotations. 91/91 default tests green.

### Added

- `rea_macho_objc/classdump`, `rea_il2cpp_methods`, `rea_go_buildinfo`.
- Full serialization (`REA_SESSION_SERIALIZE=1`, timestamp-evidenced).
- Live worker-cache wiring (reposcan path, counter-evidenced).
- SEA feasibility report + pilot script; winget/scoop/homebrew manifests.
- SBOM (CycloneDX) + `docs/SANDBOX.md` (Hyper-V/VirtualBox).
- Schema budget (measured thresholds), docs site (7 pages), `docs/PROMPTS.md`.

### Fixed

- POSIX jadx discovery (PATH scan + X_OK).
- Hopper POSIX similarity gate.
- cdb-async CI-Linux compatibility; corpus normalized.

### Not yet done

- Live Frida VM approval; self-hosted Windows runner.
- Dead-facade removal (probe-test dependency); P3 research.

## [0.9.0] — 2026-10-15

Release 0.9.0: 15 new tools take the default surface 172→187 (30 conduit + 157 rea),
keeping 183 `outputSchema` + 187 annotations; install ease (`setup`
wizard, `doctor --fix`) and a quality platform (parser fuzz smoke, HTTP e2e
by default, performance budgets, sample sessions + CONTRIBUTING) landed.
86/86 default tests green.

### Added

- 15 new tools (172→187): `rea_go_funclines`, `rea_go_goresym`,
  `rea_il2cpp_metadata`, `rea_il2cpp_dump`, `rea_bindiff_fonksiyonlar`,
  `rea_bindiff_karsilastir`, `rea_flutter_snapshot`, `rea_flutter_blutter`,
  `rea_macho_info`, `rea_macho_loads`, `rea_macho_otool`, `rea_pcap_oku`,
  `rea_scan_repo_paralel`, `rea_android_dinamik_recete`,
  `rea_android_recete_dogrula`.
- The `rea-plus-cli setup` wizard (client detection + config writing) and
  `doctor --fix` (approved install suggestion/execution).
- Parser fuzz smoke (`scripts/fuzz-parsers.mjs` + `parser-fuzz.test.mjs`;
  seeds from the read-only corpus, writes to tmpdir only).
- HTTP e2e moved into the default lane (`tests/e2e.http.mjs`).
- Performance budgets (`perf-budget.test.mjs`: tools/list + startup).
- Sample sessions (`docs/EXAMPLES.md` + `docs-examples.test.mjs`) and
  `CONTRIBUTING.md` (including corpus rules).

### Fixed

- Hopper POSIX similarity gate: a fake file that doesn't look like an
  executable bit/size doesn't count as Hopper, honestly returns
  `capability_unsupported`.
- The cdb async CI-Linux branch and corpus line-ending normalization (fixes
  carried over from 0.8.2) are locked in with regression tests on the
  187-tool surface.

### Not yet done

- Live Frida VM approval; self-hosted Windows runner.
- Single-file Windows exe (Node SEA); winget/scoop/homebrew manifests; SBOM.
- P3 research: LLDB engine, WinDbg TTD, symbolic execution (angr/Triton).

## [0.8.2] — 2026-10-15

Release 0.8.2: remaining schema coverage closed (168 `outputSchema`,
172 annotations, zero unannotated), the PDB downloader registered as the
172nd tool, session TTL and modern Roots MRTR landed, progress generalization
+ async whitelist grew to 3. Default surface 172 tools; opt-in: async +5
(177), queue +1 (173). 72/72 default tests green (including CI).

### Added

- 20 conduit + `rea_pdb_indir` `outputSchema` (168 total); annotations 172/172.
- `rea_pdb_indir` registration (Microsoft symbol server, integrity-checked,
  cached, `all` profile only).
- Session TTL (`REA_SESSION_TTL_MS`, default 30min, 0=off).
- Modern Roots MRTR (`inputRequired`/`inputResponses`); `list_changed` stays legacy.
- Progress stage helpers in 2 more tools; async whitelist at 3.

### Fixed

- cdb-async test CI-Linux compatibility (the `engine_unavailable` branch is accepted).
- Corpus hash line-ending normalization; `ornek.js` HASHES fix.

### Not yet done

- Live Frida VM approval; self-hosted Windows runner; permanent DEX corpus.
- P2 distribution ease; analysis depth; P3 research.

## [0.8.1] — 2026-10-14

Release 0.8.1: engine hardening (session queue, Frida timeouts, cdb async,
x64dbg provisioning), static honesty (browser scenario, FLIRT, Wasm/DWARF,
PE/PDB), behavior and scale (syscall matrix, single-call run, worker cache),
lasting test platform (golden corpus, 147 outputSchemas, progress
generalization). Default surface held at 171 tools; every addition is opt-in
or an honest-error improvement. 70/70 default tests green.

### Added

- Session FIFO queue (`REA_SESSION_QUEUE=1` opt-in, depth 32,
  `session_queue_status` tool; default 171 surface unchanged).
- Frida setup timeouts (attach 15s/script 10s/load 15s, env-overridable,
  `engine_timeout` with unload/detach cleanup on timeout).
- cdb async pause + push events (event loop never blocked, `pauseAsync` opt-in).
- x64dbg provisioning (`reaX64dbgDoctor` + `reaX64dbgSetup`, idempotent, hash-verified).
- Real browser-scenario runs (step-evidenced, dry-run mode,
  `capability_unsupported` without a backend).
- Syscall number matrix + CreateFileW/RegSet profiles.
- Single-call behavior run (`BehaviorRun`: spawn+trace+capture, mandatory
  timeout, crash honesty).
- Worker cache (LRU-100, hash-keyed, `REA_CACHE=0` bypass).
- Golden corpus manifest (`tests/corpus/HASHES.json` + `verify-corpus.mjs`).
- Progress generalization helpers (`createStageProgress`, `onAbort`).
- 27 new `outputSchema` (147 total: 137 rea + 10 conduit).

### Fixed

- jadx `-jar` hang: switched to the `-cp jadx.cli.JadxCLI` form; live APK
  acceptance passed (`com.zb.test`, 7 permissions, 5 classes, 2.2s).
- FLIRT misnomer: description and result carry `string-heuristic` + confidence score.
- WasmInfo multi-byte LEB + DWARF v5/abbrev_offset/multiple FORMs (negative
  sizes and fake empty summaries gone).
- PE `SizeOfOptionalHeader` + PeReader/PdbReader duplicated code merged; PDB
  download (cached, integrity-checked).

### Not yet done

- Live Frida VM approval; permanent DEX corpus (in-repo fixture); self-hosted Windows runner.
- Remaining 24 schema-less tools; progress generalization (sync handlers);
  trusted-publisher OIDC + provenance.

## [0.8.0] — 2026-10-14

Release 0.8.0: bigger MCP surface (resources/prompts, toolsets, typed
outputs), new security boundaries (workspace root, tokenless HTTP, audit),
async job + progress pilots for long jobs. The entries below describe this
release; external gates in "Not yet done" remain open.

### Added

- Tool reference: `docs/TOOLS.md` generated from the compiled server's real
  MCP surface (171 tools + 2 resources + 3 prompts). README and ROADMAP link
  to this reference.
- MCP resources: static, read-only `rea-plus://server-info` and
  `rea-plus://capabilities-safety` (expose no env values, personal paths,
  or file contents).
- MCP prompts: side-effect-free, text-only `packer-triage`,
  `dotnet-malware-triage`, and `android-triage` flows.
- `REA_TOOLSETS` profiles: unset/empty/`all` = 171 tools; `minimal` = 8,
  `static` = 98, `android` = 27, `dotnet` = 20, `web` = 26, `debug` = 50.
  Comma-separated spelling is a union; an unknown/empty profile does not
  silently fall back to `all`, it fails loudly at startup. Resources/prompts
  are not filtered.
- `REA_WORKSPACE_ROOT` working-root boundary: when set, `rea_*` path
  arguments, conduit `open_target`/`debug_open` paths, and user-visible
  derivative writes (`.unpacked`, `.extracted`, HAR output) are confined to
  the root, verified with realpath evidence; when unset, behavior is
  unchanged. Operator temp/cache surfaces are deliberate exceptions: the
  browser artifacts directory, Ghidra tmp project/input directories, the
  Hopper tmp request file, and the apktool framework cache are not forced
  inside the root.
- Tokenless HTTP read-only mode: when `DBG_BRIDGE_TOKEN` is unset, HTTP
  registers only a 44-tool, path-parameter-free read-only allowlist alongside
  the warning (the result is intersected with `REA_TOOLSETS`). Tokened HTTP
  and stdio keep the full (or toolset) surface. New/unlisted tools never
  appear on tokenless HTTP.
- `REA_AUDIT_LOG` (JSONL, on both transports): only `ts`, `transport`,
  `tool`, `durationMs`, `isError` per line. Arguments, tokens, paths, or
  target contents are never written; a write error disables auditing with a
  single warning and never crashes the server.
- HTTP limits: per-IP `REA_HTTP_RATE_LIMIT_PER_MIN` (default 120/min) and an
  active-request cap `REA_HTTP_MAX_CONCURRENT` (default 16); `429` when
  exceeded. A non-positive-integer value does not silently fall back to the
  default, it errors at startup.
- Type-safe outputs (partial base): 147 tools carry `outputSchema`, 169 tools
  have annotations; for results whose text JSON is a plain object,
  `structuredContent` carries the same value. Tools outside the schema set
  return schema-less text JSON; per-tool status is in `docs/TOOLS.md`. Schema
  coverage has not been extended to all 171 tools.
- Async job pilot: when `REA_ASYNC_JOBS=1`, 5 job tools
  (`rea_job_start/status/result/cancel/list`) register; the default surface
  stays at 171 tools, the opt-in surface is 176. The queue runs at most 2
  concurrent jobs, records are in-process, and today the whitelist contains
  only `rea_process_run`, which takes an AbortSignal; cancelling a running
  job kills the process tree.
- Roots pilot: with `REA_ROOTS=1` and on the legacy stdio path, client roots
  are pulled; roots can only narrow the `REA_WORKSPACE_ROOT` boundary. The
  modern protocol's MRTR flow is separate work and is not presented as
  supported.
- Progress/cancel pilot: `rea_process_run` sends the first notification
  without waiting and later ones at most ~20/sec;
  `notifications/cancelled` kills the child process tree. Other sync handlers
  are outside this pilot.
- Release readiness: registry name `io.github.Alyhnte/rea-plus` and the
  package `mcpName` are ready; the publish workflow was added only as a
  manually triggered, dry-run-by-default preparation (a real release requires
  an explicit `PUBLISH` approval).
- jadx bridge honesty (codebase): manifest package/permission/activity and
  class FQCN extraction rest on real parsing; a live jadx run is not evidence
  for this entry.
- Frida agent exception behavior (codebase): an exception that doesn't match
  the installed slot's address is no longer swallowed as a breakpoint — it is
  yielded back to the real flow with `false`.

### Not yet done

- npm release done: `rea-plus@0.8.0` on the registry, consumer install
  (`npm install` + stdio `initialize`/`tools/list` = 171) verified. MCP
  Registry listing done: `io.github.Alyhnte/rea-plus` is live (GHA + OIDC).
  Supported installs are `npx -y rea-plus` and GHCR.
- Live Frida VM approval is not complete; the Frida entry above does not
  count as live acceptance evidence.
- DEX golden APK acceptance test (live jadx + real APK) is not complete; the
  golden corpus gate stays open.

## [0.7.4] — 2026-10-13

Distribution patch: installing got easier for everyone else; a packaging bug
that locked consumers out is fixed. README rewritten from scratch (one-click
installs, architecture diagram, client matrix); the full roadmap is in
`docs/ROADMAP.md`.

### Fixed

- Playwright is now optional and lazily loaded. Previously, while it sat in
  `devDependencies`, product code statically imported it: everyone installing
  the package got `ERR_MODULE_NOT_FOUND` at startup. The server starts without
  Playwright; browser tools return `capability_unsupported`. For browsers:
  `npm i playwright && npx playwright install chromium`.

### Added

- The `prepare` script: git installs (`npx -y github:Alyhnte/ReaPlus`) build
  dist automatically.
- One-click install links (Cursor, VS Code) + client config samples: Claude
  Desktop/Code, Cursor, VS Code, Windsurf, Codex, opencode (`configs/`).
- `Dockerfile` + GHCR workflow: releases push the `ghcr.io/alyhnte/reaplus` image.
- `smithery.yaml` registry metadata; personal paths scrubbed from config samples.
- Visual README (badges, Mermaid architecture, env table, security model) and
  `docs/ROADMAP.md` (9 themes, prioritized full table).

## [0.7.3] — 2026-10-12

CI/portability patch: the default test set is now green outside the author's
machine too (clean Ubuntu CI, Node 20+22). The same generalization was applied
to product code: tool discovery uses only env + PATH, no machine-specific
hardcoded path remains.

### Fixed

- Test fixtures read the tracked in-repo corpus (`tests/corpus`, relative to
  `import.meta.url`) instead of personal Temp paths; `korpus-kur` refreshes
  only via the `REA_KORPUS_ELF`/`REA_KORPUS_PE` env.
- Presence probes account for `spawnSync` not throwing (`r.error`/status): on
  machines without mitmdump, product and tests now see the gate correctly (the
  13s fake proxy wait is gone too).
- Without tools, tests behave principledly: no wabt/upx/ilspy/dnfile/Chromium
  means a `capability_unsupported` assert or an honest skip; the UPX version is
  no longer pinned to 5.2.1.
- Product tool discovery generalized: `REA_UPX_BIN`, `REA_WABT_BIN`,
  `REA_AAPT2_BIN` + PATH; personal WinGet/`C:\tools` paths removed. .NET CIL
  python lookup tries `python`/`python3`/`py` in order (on Linux usually only
  python3 exists).
- Ghidra project dir under `os.tmpdir()` instead of a personal path; Ghidra
  tests assume no default install path (`REA_GHIDRA_DIR` required, live lane).
- CLI tests invoke node via `process.execPath`, not from PATH.
- The test runner prints a longer error tail for CI diagnosis.

### Verification

- Local: 43/43 in full-PATH and tool-less (narrow PATH) environments; runs from
  a different working directory are green too.
- CI: Ubuntu Node 20 + 22 green (the `fix/inceleme-duzeltmeleri` branch and main).

## [0.7.2] — 2026-10-12

Comprehensive review fixes: broken entry/publish paths, error envelope,
injection surfaces, fake `ok` results, and engine hardening. For interim
releases (0.2.0–0.7.1) see the `docs/release-v*.md` files.

### Fixed

- `npm start` now runs the real entry (`dist/server.js`); the previous target
  (`dist/facade/createReaPlusServer.js`) was a transport-less factory — the
  server never started.
- `npm test` runs `scripts/run-tests.mjs` instead of the old script pointing
  outside the repo; CI now really runs the default set (43 files).
- Error envelope: `ok:false` results and thrown errors from rea tools now reach
  MCP with `isError: true`; no more reporting as success.
- Build also copies runtime files (`frida-agent.js`, Ghidra `.py` scripts); the
  Frida engine no longer returns `engine_unavailable` in the published package.
  `prepublishOnly` added.
- Version collapsed to a single truth: `package.json`, `server.json`, `server.ts`
  all read 0.7.2.
- The Cutter `decompile` fallback ran analysis-free `pdf` and returned an empty
  `ok`; now it runs `aaa;pdf`, and empty output means `capability_unsupported`.
- `korpus-kur` preserves the tracked corpus when personal Temp sources are absent
  (won't crash CI); the idempotency test measures on the second run.

### Security

- Address inputs are validated in schemas and bridges (hex/number/symbol); r2/rizin
  command injection (`;`, `!` escaping) is closed.
- The radare2 cmd.exe path rejects meta characters; shutdown kills the process
  tree (no orphaned r2 grandchildren).
- `rea_jeb_sorgu` POSTs to loopback only by default; remote targets require
  `REA_JEB_ALLOW_REMOTE=1`, and link-local/metadata hosts are blocked in all cases.
- When the HTTP token is unset, the server warns loudly at startup (auth disabled).

### Honesty

- `rea_dotnet_metadata` used to call every PE .NET by looking at MZ alone; now
  the real CLR directory (DataDirectory[14]) is checked, no external reader
  required.
- `rea_pwn_elf_layout` returns `capability_unsupported` instead of a fake
  queued `ok`.
- `stdout_sha256_kısa` is now really SHA-256 (it was FNV-1a before); the fake PTY
  channel and pipe/PTY comparison are removed — the channel is honestly `pipe`,
  compare returns from the gate.
- `rea_net_capture` really targets the given localhost URL; the decoy server is
  set up only for `data:` input and is noted in the summary.

### Robustness

- Frida agent RPCs (`callAgent`, `describe`) have timeouts; a failed inject leaves
  no half-session (detach + map cleanup).
- Re-open/re-attach clears the old target's checkpoints; rewind can't write back
  to the wrong process.
- In a concurrent re-open race, the overwritten session's debugger is not orphaned
  (x64dbg/cdb/frida).

### Tests

- New: `tests/fixes-regression.test.mjs` (12 tests) locks these fixes in.
- Default set: 43 files / 321 its green. Live injection/debug and local Ghidra
  tests live under `npm run test:live` (VM/CI), not bulk-run on the main machine.

## [0.1.0] — 2026-10-12

First working package: conduit frozen, rea added on top.

### Added

- `src/conduit-core`: conduit verbatim, read-only. Frozen 30 tool names
  (`health`, `session_open/close/list`, `events_pull`, `static_info`,
  `open/close_target`, `disassemble`, `get_cfg`, `xrefs`, `strings`, `dump`,
  `debug_open/attach/close/state/breakpoint/continue/step/pause/registers/
  callstack/memory/code/thread/plugin/time`, `explain`, `prerequisites`).
  No renaming; the rule is locked by `toolNamespace.ts`.
- `src/facade`: 7 modules — `sessionRouter`, `toolNamespace`, `catalogMerge`,
  `createReaPlusServer`, `compactSchema`, `evidenceBundle`, `obligationLedger`.
  Prefix rule: every rea-origin tool is `rea_*` / `hopper_*` / `ghidra_*` /
  `jeb_*` / `evm_*` / `firmware_*` / `browser_*` / `adb_*`.
- `src/rea-domains`: 19 domain files (9 folders) — hopper, ghidra, ida, jeb,
  javascript (JsAnalyzer/ReconHarness/BinaryDiff), android (Jadx/Adb/Apktool),
  dotnet (ManagedInspector), wasm-evm (WasmEvmBridge/CrashTimeline/GoPwn/
  DosMips/NativeAot), firmware-browser (Firmware/Browser/ProcessCapture).
- `keccak`: offline EVM selector via `js-sha3` — `transfer(address,uint256)`
  → `0xa9059cbb`, `approve(address,uint256)` → `0x095ea7b3`.
  WAT export scanning is offline too; `capability_unsupported` without `wabt`.
- Tool count: 8 rea tools → 33+ total target; in this release the runnable
  server offers 30 conduit + 8 rea = 38 live tools (the 8 → 33 tool roadmap is
  locked). Unified catalog: 8 conduit + 9 rea = 17 entries (`mergedCatalog()`,
  Cutter added).
- Runnable server: `src/server.ts` → `dist/server.js` (bin: `rea-plus`).
  Transports: stdio (default) + `POST /mcp` and `GET /health` (stateless,
  `DBG_BRIDGE_TOKEN` bearer gate same as conduit).
- Configs: stdio + http JSONs under `configs/claude-desktop`, `configs/cursor`,
  `configs/opencode` (with the `<REA_PLUS_DIR>` placeholder explained).
- Tests: `tests/namespace.test.mjs` (prefix + collision lock) and
  `tests/reaplus.smoke.mjs` (keccak selectors + frozen=30 + catalog=17).
  Run: `node tests/namespace.test.mjs`, `node tests/reaplus.smoke.mjs`.
- Package hygiene: `server.json` (io.github.rea-plus), `LICENSE` (MIT 2026),
  `.gitignore`, `.npmrc`, CI workflow.

### Policy

- Missing capability = no stub, `capability_unsupported` + download suggestion.
- Live operations require `confirm:true`. HTTP localhost validation on.

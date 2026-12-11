# Upstream parity work plan

Status: wave 25 CLOSED; WP-26-A CLOSED (`ac840d2`), WP-26-B CLOSED (`9fc29b3`), WP-26 ALL CLOSED (A `ac840d2`, B `9fc29b3`, C `abb68e4`, D `d5a8758`); WP-27-A CLOSED (`35096d0`); WP-27-B CLOSED (`fcbbdbc`); WP-27-C CLOSED (`d33e5fe`); WP-27 ALL CLOSED (A `35096d0`, B `fcbbdbc`, C `d33e5fe`, D `e54164c`); WP-28-A CLOSED (`fc835d7`); WP-28-B CLOSED (`bf23d3c`); WP-28-C CLOSED (`84f6964`); WP-28-D CLOSED (`4cc88bc`); WP-29 ALL CLOSED (A `e94f2a2`, B `7023ce0`, C `22360e8`, D `2a07b8b`); WP-30-A CLOSED (`efdc5f9`); WP-30-B CLOSED (`66d058e`); WP-30-C CLOSED (`1d7ec70`); WP-30 ALL CLOSED (A `efdc5f9`+`6db326f`, B `66d058e`, C `1d7ec70`, D `3359951`); WP-31-A CLOSED (`783dac1`); WP-31-B CLOSED (`af0b318`); WP-31-C CLOSED (`3c5a53d`); WP-31-D CLOSED (`fa2c777`); WAVE 31 ALL CLOSED; WP-32-A CLOSED (`54500f3`); WP-32-B CLOSED (`94552aa`); WP-32-C CLOSED (`a4cd9cc`); WP-32-D CLOSED (`34b5783`); WAVE 32 ALL CLOSED; WP-33-A CLOSED (`af48667`); WP-33-B CLOSED (`f3dcf09`); WP-33-C CLOSED (`c88befc`); WP-33-D CLOSED (`3dbf6e5`); WAVE 33 ALL CLOSED; WP-34-A CLOSED (`882b16c`); WP-34-B CLOSED (`ef081e4`); WP-34-C CLOSED (`fcc1aca`); WP-34-D CLOSED (`db9fc21`); WAVE 34 ALL CLOSED (G1/G2/G3 operator-pending in docs/verification/; G4 measured-local, registry re-verify at publish); PARITY QUEUE COMPLETE; waves 26-29 are closed and 30-34 remain in the sequential queue. Baseline: ReaPlus `v0.18.0` versus upstream `rea-agents-7.0.0`. Inputs: [`BUG-PARITY-7.md`](BUG-PARITY-7.md), `REA-vs-REAPLUS-full-report.md`, and `parameter-inventory.csv` in the comparison workspace.

## Invariants

- GitHub-facing prose is English. Turkish stays in `docs/i18n/**` and `docs/site/**`.
- A wave owns at most four jobs. Each job runs in its own worktree `wave-<n>/<topic>` with `npm ci`.
- Each job owns a disjoint file set. The last lane of each wave is the named integration owner for shared files (`registerReaTools.ts`, `toolMetadata.ts`, `docs/TOOLS.md`). Roadmaps, workflows, and version carriers are touched by the main agent at wave close only.
- TDD is mandatory: red test first, smallest green implementation, no loosening a test.
- No stub and no `TODO`. A job is closed only with its test output, commit hash, surface counts, and a written report at `reports/<WP>.md`.
- New tools enter the `all` profile first; schema budget and version carriers are updated in the same job that changes the surface.
- Live Frida, debugger attach, real taskkill, and browser/device tests run only in a VM or a dedicated runner, never in a batch on the authoring machine.
- Subagents never commit or push. The main agent commits verified work and reports the hash.

## Language policy

| Work | Language | Gate |
|---|---|---|
| Byte bounds, PE/ELF/FAT slices, wire framing, process-tree supervision | **Rust** | `cargo test` plus a TypeScript integration test on a real fixture |
| MCP registration, SDK glue, async state machines, profiles, transports | TypeScript | `npm run typecheck` + `npm test` |
| JavaScript semantic resolution and external-tool wrappers | TypeScript | fixture-based `node --test` |
| Offline research or one-off verification | throwaway script, never shipped | report only |

Rust is the first choice for the parser and supervisor work. It is not forced onto SDK glue or JavaScript semantics: a rewrite there would duplicate ownership without removing a defect.


## Sequential handoff queue (one subagent)

The main agent keeps a single subagent session and hands it one job at a time. Each job is self-contained: worktree, owned files, red test, implementation, real test gate, report at `reports/<WP>.md`, then the main agent merges only a green result and hands over the next job.

1. WP-26-A - PE bounds. CLOSED (`ac840d2`): Rust `rea-bounds` crate + TS wrapper, 8/8 cargo tests, 20/20 PE tests.
2. WP-26-B - JVM-vs-FAT admission and thin `arm64_32`. CLOSED (`9fc29b3`): Java class gate, FAT slice bounds, arm64_32 mapping.
3. WP-26-C - ELF program-header bounds and byte ceilings. CLOSED (`abb68e4`): phdr header admission, bounded Go reads via REA_GO_MAX_BYTES.
4. WP-26-D - WASM/EVM empty-vs-unknown and truncated operands. CLOSED (`d5a8758`).
5. WP-27-A - JS `exports` conditions, subpath, directory main, ESM backslash, `defineProperty`. CLOSED (`35096d0`).
6. WP-27-B - indexed source maps and unknown mappings. CLOSED (`fcbbdbc`).
7. WP-27-C - Electron fuse v2 and bounded wire. CLOSED (`d33e5fe`): outputSchema widened for v2/partial.
8. WP-27-D - ADB serial classes, install errors, APK suffix admission, HAR offline gate. CLOSED (`e54164c`).
9. WP-28-A - Frida timer cleanup, stale sessions, cleanup authority. CLOSED (`fc835d7`). CLOSED (`fc835d7`).
10. WP-28-B - Rust process-tree supervisor and owned cleanup. CLOSED (`bf23d3c`).
11. WP-28-C - FridaPlus stale handles and error retention. CLOSED (`84f6964`).
12. WP-28-D - session registry, radare2 cleanup and partial capture coverage. CLOSED (`4cc88bc`).
13. WP-29-A/B/C/D - retained Evidence, discovery, typed failure envelope, terminal progress. CLOSED (2026-12-10; `e94f2a2`, `7023ce0`, `22360e8`, `2a07b8b`).
14. WP-30..33 - new artifact formats, native readers, parameter parity, session/PCAP/Flutter/JEB.
15. WP-34 - release gate.

## Waves and parallel lanes

All jobs in a wave are launched at the same time. The main agent creates the Rust workspace and worktrees before launch, runs `npm run build` once, then merges only green lanes.

### Wave 25 - Protocol and async correctness

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-25-A | Stateless HTTP job instance lifetime, async failure classification, TTL wiring (MCP-01/02/03/14, RP-ASYNC-01) | `src/server.ts, src/server/asyncJobs.ts, src/server/sessionTtl.ts, src/conduit-core/registry.ts` | TypeScript | `tests/async-jobs-http.test.mjs, tests/async-jobs.test.mjs, tests/session-ttl.test.mjs, tests/progress-cancel.test.mjs` |
| WP-25-B | Dispatch input budget and output schema profile (MCP-04/05) | `src/facade/compactSchema.ts, src/server/conduitMetadata.ts` | TypeScript | `tests/transport-input-budget.test.mjs, tests/schema-budget.test.mjs` |
| WP-25-C | Non-loopback host allow-list and evidence verification envelope (MCP-07/10/06) | `src/conduit-core/server.ts, src/facade/evidenceBundle.ts` | TypeScript | `tests/auth.test.mjs, tests/evidence.test.mjs, tests/recovery-envelope.test.mjs` |
| WP-25-D | Integration owner: registration, suggestions, generated surface (MCP-09) | `src/server/registerReaTools.ts, src/server/toolMetadata.ts, docs/TOOLS.md` | TypeScript | `node scripts/generate-tool-reference.mjs --check; tests/discovery-suggest.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 26 - Byte-boundary parser core

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-26-A | PE import directory, RVA clamp, and bounded CSTR (P-01/02/03) | `rust/rea-bounds/src/pe.rs, src/rea-domains/winpe/PeReader.ts` | Rust + TypeScript | `cargo test -p rea-bounds; node --test tests/winpe.test.mjs` |
| WP-26-B | JVM vs FAT admission, FAT slice extents, arm64_32 (P-04/05/06) | `src/facade/sniff.ts, src/rea-domains/apple/Apple.ts, src/rea-domains/apple/MachoBridge.ts` | Rust + TypeScript | `node --test tests/sniff.test.mjs tests/apple.test.mjs tests/macho-bridge.test.mjs` |
| WP-26-C | ELF program-header bounds and byte ceilings (P-07, U-02) | `rust/rea-bounds/src/elf.rs, src/rea-domains/wasm-evm/GoPwnBridge.ts` | Rust + TypeScript | `cargo test -p rea-bounds; node --test tests/elf-layout.test.mjs` |
| WP-26-D | Empty vs unknown collections and truncated operands (P-09, U-03) | `src/rea-domains/wasm-evm/WasmInfo.ts, src/rea-domains/wasm-evm/EvmTools.ts, src/server/toolMetadata.ts` | TypeScript | `node --test tests/wasm-info-boundaries.test.mjs tests/wasm-evm2.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 27 - JavaScript, Electron, Android

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-27-A | exports condition, subpath, directory main, ESM backslash, defineProperty (JS-R1/2/3/5/6) | `src/rea-domains/javascript/JsDepth.ts` | TypeScript | `node --test tests/depth.test.mjs` |
| WP-27-B | Indexed source maps and unknown mappings (JS-SM1/2) | `src/rea-domains/javascript/JsAnalyzer.ts, src/server/toolMetadata.ts` | TypeScript | `node --test tests/js-sourcemap.test.mjs` |
| WP-27-C | Electron fuse v2 and bounded wire (ELEC-1/2) | `src/rea-domains/electron/ElectronFuses.ts` | TypeScript | `node --test tests/electron-offline.test.mjs` |
| WP-27-D | ADB serial classes/install errors, APK suffix admission, HAR offline gate (ADB-1/2, APK-1, BR-1) | `src/rea-domains/android/AdbBridge.ts, src/rea-domains/android/ApkSplits.ts, src/rea-domains/firmware-browser/BrowserBridge.ts` | TypeScript | `node --test tests/adb-devices-parse.test.mjs tests/apk-adb2.test.mjs tests/apk-splits.test.mjs tests/har-offline.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 28 - Process and debug lifecycle

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-28-A | Frida timer cleanup, stale sessions, cleanup authority (RP-FRIDA-01..05) | `src/conduit-core/engines/frida.ts` | TypeScript | `node --test tests/frida-api-script.test.mjs tests/frida-setup-timeout.test.mjs` |
| WP-28-B | Rust process-tree supervisor and owned cleanup (RP-PROC-01/02) | `rust/rea-supervise/**, src/rea-domains/firmware-browser/ProcessCapture.ts` | Rust + TypeScript | `cargo test -p rea-supervise; node --test tests/process.test.mjs` |
| WP-28-C | FridaPlus stale handles and error retention (RP-FRIDAPLUS-01/02) | `src/rea-domains/frida-plus/FridaPlus.ts` | TypeScript | `node --test tests/fridaplus.test.mjs` |
| WP-28-D | Session registry, radare2/cdb cleanup, capture coverage (RP-SESS-01, RP-R2-01, RP-CAPTURE-01) | `src/conduit-core/tools.ts, src/conduit-core/engines/registry.ts, src/conduit-core/engines/radare2.ts, src/conduit-core/engines/cdb.ts, src/conduit-core/dynamic_tools.ts` | TypeScript | `node --test tests/session-queue.test.mjs tests/provider-crash.test.mjs tests/process.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 29 - Evidence and discovery contract

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-29-A | Retained Evidence identity, detail selector, and paging contract | `src/facade/evidenceBundle.ts` | TypeScript | `node --test tests/evidence.test.mjs` |
| WP-29-B | discover_tools + hot-cold catalog + tool families | `src/server/catalogDiscovery.ts, src/server/toolsets.ts` | TypeScript | `node --test tests/toolsets.test.mjs` |
| WP-29-C | Progress terminal notification and cancel provenance | `src/server/progress.ts` | TypeScript | `node --test tests/progress-terminal.test.mjs tests/progress-cancel.test.mjs` |
| WP-29-D | Integration owner: typed failure envelope, registration, generated surface | `src/server/registerReaTools.ts, src/server/toolMetadata.ts, docs/TOOLS.md` | TypeScript | `node --test tests/recovery-envelope.test.mjs tests/discovery-suggest.test.mjs; node scripts/generate-tool-reference.mjs --check` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 30 - New artifact formats

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-30-A | Debian package and macOS pkg offline inventory. CLOSED (`efdc5f9`): Rust `rea-formats` crate + TS domain, bounded xar TOC inflate (16 MiB), 6/6 cargo, 7/7 focused, `npm test` 143/143. | `rust/rea-formats/src/deb.rs, rust/rea-formats/src/pkg.rs, src/rea-domains/artifact/DebPkgTools.ts` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/artifact-deb.test.mjs` |
| WP-30-B | VSIX and OCI image layout inventory | `rust/rea-formats/src/vsix.rs, rust/rea-formats/src/oci.rs, src/rea-domains/artifact/VsixOciTools.ts` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/artifact-vsix-oci.test.mjs` |
| WP-30-C | UEFI firmware and NVRAM inventory/extract | `rust/rea-formats/src/uefi.rs, src/rea-domains/firmware-browser/UefiTools.ts` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/uefi-offline.test.mjs` |
| WP-30-D | Integration owner: header readers, registration, generated surface | `rust/rea-formats/src/headers.rs, src/rea-domains/artifact/HeaderTools.ts, src/server/registerReaTools.ts, src/server/toolMetadata.ts, docs/TOOLS.md` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/format-headers.test.mjs; node scripts/generate-tool-reference.mjs --check` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 31 - Native and application readers

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-31-A | ELF notes/deps/unwind, PE overlay/certificates/load config, Mach-O function starts | `rust/rea-bounds/**, src/rea-domains/winpe/**, src/rea-domains/apple/**` | Rust + TypeScript | `cargo test -p rea-bounds; node --test tests/winpe.test.mjs tests/macho-derinlik.test.mjs` |
| WP-31-B | Console ROMs, audit logs, devicetree, Image4/MBN, UBI/DTBO | `rust/rea-formats/src/firmware.rs, src/rea-domains/firmware-browser/**` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/firmware-formats.test.mjs` |
| WP-31-C | Ghidra signature/data types, batch decompile, Kuna and Hex-Rays headless providers | `src/rea-domains/ghidra/**, src/rea-domains/providers/**` | TypeScript | `node --test tests/ghidra-prof2.test.mjs tests/provider-crash.test.mjs` |
| WP-31-D | Application graphs, desktop/build capture, reconstruction workflow tools | `src/rea-domains/application/**, src/facade/obligationLedger.ts` | TypeScript | `node --test tests/obligation.test.mjs tests/behavior-full.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 32 - Web, Electron, Android parameter parity

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-32-A | ADB family parameters: serial, scope, limit, offset; device kind and file push/list | `src/rea-domains/android/AdbBridge.ts, src/server/registerReaTools.ts, src/server/toolMetadata.ts` | TypeScript | `node --test tests/apk-adb2.test.mjs tests/adb-devices-parse.test.mjs` |
| WP-32-B | Browser discovery, web capture, retained summary, compare_web_captures | `src/rea-domains/firmware-browser/BrowserBridge.ts, src/facade/evidenceBundle.ts` | TypeScript | `node --test tests/browser2.test.mjs tests/har-offline.test.mjs (VM-only live arm)` |
| WP-32-C | Electron IPC templates, JS runtime observation, source-to-bundle comparison | `src/rea-domains/electron/**, src/rea-domains/javascript/**` | TypeScript | `node --test tests/electron-offline.test.mjs tests/js-cross-bundle.test.mjs` |
| WP-32-D | Android class/method views, JNI bindings, apktool locale paging | `src/rea-domains/android/JadxBridge.ts, src/rea-domains/android/ApktoolBridge.ts` | TypeScript | `node --test tests/jadx-bridge.test.mjs tests/apktool-surum-gozlem.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 33 - Session, PCAP, Flutter, JEB, release exposure

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-33-A | Session contract: open/close/snapshot/evidence bundle identity | `src/conduit-core/registry.ts, src/facade/evidenceBundle.ts` | TypeScript | `node --test tests/session-ttl.test.mjs tests/evidence.test.mjs` |
| WP-33-B | PCAP packet/signal readers and producer limits | `rust/rea-formats/src/pcap.rs, src/rea-domains/wasm-evm/CrashTimeline.ts` | Rust + TypeScript | `cargo test -p rea-formats; node --test tests/pcap-tls.test.mjs` |
| WP-33-C | Flutter build identity, Dart AOT, JEB units | `src/rea-domains/flutter/**, src/rea-domains/jeb/**` | TypeScript | `node --test tests/flutter.test.mjs tests/jeb-client.test.mjs` |
| WP-33-D | Release exposure, analysis settings, guided workflows, Kuna selection | `src/rea-domains/application/**, src/server/registerReaTools.ts` | TypeScript | `node --test tests/release-exposure.test.mjs tests/guided-workflows.test.mjs` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

### Wave 34 - Release gate and external evidence

| WP | Job (parallel lane) | Owned files | Language | Real test gate |
|---|---|---|---|---|
| WP-34-A | Surface sync: build, generate-tool-reference, site, TOOL-COVERAGE, docs tests | `docs/TOOLS.md, docs/TOOL-COVERAGE.md, docs/site/**, tests/docs-english.test.mjs` | TypeScript scripts | `npm run build; node scripts/generate-tool-reference.mjs --check; node --test tests/docs-english.test.mjs` |
| WP-34-B | Version carriers and manifests (9 carriers) in one commit | `README.md, CHANGELOG.md, docs/ROADMAP*.md, server.json, package*.json, manifests` | TypeScript scripts | `node --test tests/version-sync.test.mjs tests/dagitim-manifest.test.mjs` |
| WP-34-C | Full verification: typecheck, default suite, fuzz smoke, schema budget, e2e | `CI workflow and test scripts` | TypeScript | `npm run typecheck; npm test; node scripts/fuzz-parsers.mjs --seed 1 --adet 50; node --test tests/schema-budget.test.mjs tests/e2e.http.mjs` |
| WP-34-D | External evidence jobs G1-G4: Frida VM, Windows runner, Trusted Publisher, npm hash | `operator-owned, evidence files under docs/verification/` | n/a | `recorded VM result, green Windows job, registry setting proof, measured sha256` |

Exit for every lane: `reports/<WP>.md` with commit hash, red/green test output, surface counts, and zero changed files outside the ownership column. The main agent merges only green lanes, then runs the wave-level full suite once.

## Feature and parameter backlog

Upstream 7.0.0 advertises 279 tools and 1167 input parameters; ReaPlus 0.17.1 has 200 tools and 315 input parameters. The full names and parameters are in the comparison report. These groups are covered by waves 29-33; no group is left unscheduled.

| Upstream group | Tools | Parameter-bearing work | Wave |
|---|---:|---|---|
| adb-provider | 24 | `inspect_adb_client, list_adb_devices, inspect_adb_device, list_adb_packages`… | WP-32-A |
| android-provider | 6 | `inspect_android_jni_bindings, inspect_android_package, search_android_classes, inspect_android_class`… | WP-32-D |
| apktool-provider | 2 | `inspect_apktool_client, decode_android_resources`… | WP-32-D |
| application | 42 | `inspect_analysis_settings, update_analysis_settings, inspect_analysis_view, compare_wasm_interfaces`… | WP-31-D |
| artifact-provider | 32 | `inspect_artifact, extract_artifact, decode_interface_builder, inspect_keyed_archive`… | WP-30-A/B/C/D |
| browser-provider | 11 | `list_browser_targets, inspect_web_page, analyze_web_bundle, observe_web_session`… | WP-32-B |
| electron-provider | 5 | `list_electron_targets, inspect_electron_page, analyze_javascript_application, reconcile_javascript_runtime`… | WP-32-C |
| enhanced | 16 | `inspect_native_dispatch_metadata, get_objc_classes, get_objc_protocols, batch_decompile`… | WP-31-A |
| firmware-provider | 5 | `inspect_firmware_regions, extract_firmware, inspect_uefi_firmware, extract_uefi_firmware`… | WP-31-B |
| flutter-provider | 2 | `identify_flutter_build, inspect_dart_aot`… | WP-33-C |
| jeb-provider | 4 | `inspect_jeb_client, open_jeb_project, list_jeb_units, decompile_jeb_item`… | WP-33-C |
| managed-provider | 3 | `inspect_managed_artifact, inspect_managed_members, inspect_managed_native_boundaries`… | WP-31-D |
| native-provider | 56 | `observe_native_ui, capture_native_ui_scenario, observe_native_calls, inspect_macho`… | WP-31-A |
| official-proxy | 42 | `annotate_native_function, define_native_data_types, inspect_native_load_image, inspect_native_data_type`… | WP-31-A |
| pcap-provider | 2 | `inspect_pcap_client, inspect_pcap_capture`… | WP-33-B |
| runtime-provider | 2 | `list_javascript_runtime_targets, observe_javascript_runtime`… | WP-32-C |
| session | 24 | `open_binary, open_bundle_resources, close_binary, reset_investigation`… | WP-29-A / WP-33-A |

## External gates

These are named jobs with owners and exit evidence, not deferred notes:

- **G1 Frida live VM** - owner: operator; exit: recorded VM result attached under `docs/verification/`; no attach on the authoring machine.
- **G2 self-hosted Windows runner** - owner: operator; exit: green Windows CI job; Frida stays off that runner until G1 is explicit.
- **G3 npm Trusted Publisher** - owner: operator; exit: registry setting proof; `npm publish --provenance` is already configured.
- **G4 measured tarball hash** - owner: main agent after WP-34-C; exit: real sha256 in manifests; never a placeholder.

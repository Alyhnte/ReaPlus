# ROADMAP-NEXT - work after v0.17.1

Status: `main` is `f427715`; `rea-plus@0.17.1` is published. Surface is 200 tools, 197 output schemas, 200 annotations, 2 resources, 7 prompts. The four research tools execute REAVM, REAFZ, REALDB, and REATD files. CI is green on Ubuntu (Node 20 and 22); Pages deploy. de/fr/es/tr sources are translated through v0.17.0. Trusted Publisher, a Frida live VM, and a self-hosted Windows runner are still external gates. Waves 25-29 are closed; waves 30-34 remain in the parity plan.

## Items from the previous revision — closed with evidence (count of 2026-10-18)

- ~~NEXT-1 `reaplus_investigate` orchestration~~ → **CLOSED**: `src/facade/investigate.ts` (60 lines) plus the `sniff` / `confidence` / `evidenceBundle` / `readiness` / `missingReasons` facades. Registration at `src/server/registerReaTools.ts`. Schema in `toolMetadata.ts`. `tests/investigate.test.mjs`, `evidence.test.mjs`, `sniff.test.mjs`, `confidence.test.mjs`, and `readiness.test.mjs` are green. Prompts already call `reaplus_investigate(path)`. (It entered in the v0.5.0 full port; the file had gone stale.)
- ~~NEXT-2 `reaplus_typedef` type spread~~ → **CLOSED**: the `reaplus_typedef_oner` tool is registered under `src/rea-domains/typedef/TypeSpread.ts`. `tests/typedef.test.mjs` is green.
- ~~NEXT-3 syscall plus file/registry trace~~ → **CLOSED** (v0.10.0, ROADMAP section F: ntdll number mapping plus CreateFileW/RegSet profiles plus a single-call behavior run).
- ~~NEXT-4 `reaplus_scan_repo` repository scan~~ → **CLOSED**: `reaplus_scan_repo` plus `reaplus_scan_repo_paralel` (pool of 4, cancel) in `src/rea-domains/reposcan/RepoScan.ts`. `tests/reposcan.test.mjs` and `parallel-scan.test.mjs` are green.
- ~~NEXT-6 Android dynamic~~ → **CLOSED** (v0.10.0: a 5-step generated recipe plus a dry check).

## 1. Correctness: golden corpus → CLOSED (v0.12.0)

5 real gcc binaries (`tests/corpus/real_tiny*.exe`, `real_dll.dll`, `real_tiny.obj`) plus `HASHES.json` plus a deterministic compile script plus 16 new sdk-surface tests (fs 14, scan_repo 10/pe 5). The corpus regression is live. Further files can be added later if someone asks.

## 2. Full MCP service: task templates → CLOSED (v0.12.0)

Four task-template prompts landed (`packer-triage`, `dotnet-malware-triage`, `android-triage`, `pe-crash-triage`). The total is **7 prompts** (`elf-linux-triage`, `binary-diff`, and `evidence-report` are the other three). `docs/PROMPTS.md` has 10 numbered sections (goal, sample call, expected output). The evidence envelope is up (`src/facade/evidenceBundle.ts` plus `tests/evidence.test.mjs`).

## 3. Long term (heavy — a research/L effort, not a code wave yet)

- angr/Triton symbolic execution (the VMProtect-class path; WSL plus conda). REAVM execution is in process. angr and Triton are **OPEN.**
- AFL++ on WSL. `reaplus_afl_fuzz` campaigns a REAFZ target in process. AFL++ itself is **OPEN.**
- A live IDA/Hopper bridge (license plus headless-API research). Hopper has no headless API. **OPEN** as gate-only.
- Live lldb and WinDbg TTD. REALDB stepping and REATD reading are in process. The external debuggers are **OPEN.**
- asciinema/GIF example sessions (ROADMAP section I, P1). The render tool is not installed. README has text transcripts. Visual recording waits on a tool install. **OPEN.**

## Open external gates (P0 — not a code wave; user or infrastructure setup)

- Frida live VM exception approval. **OPEN.**
- A self-hosted Windows runner (Frida/debug tests do not run in CI). CI is `ubuntu-latest` only. **OPEN.**
- npm Trusted Publisher (OIDC). Provenance exists (`npm publish --provenance`). The Trusted Publisher account setup does not. **OPEN.**

## Priority order

Research/L (angr, fuzzing, IDA, LLDB) after the external gates (Frida VM, self-hosted runner, Trusted Publisher). Schema-budget CI and Pages deploy are already closed. They are not in this queue.

---

## Wave plan (groups of four; each job is an isolated worktree plus TDD; a full test run at the end of a wave, then the next four)

### Wave 11 — 3 jobs → CLOSED (v0.12.0, all three)

1. Golden corpus — `tests/corpus/` plus `HASHES.json` plus 16 tests (`63e775f`).
2. Prompt task templates — 4 templates, 7 prompts total (`d5ef760`).
3. Portable bundle — `scripts/portable-paketle.mjs` plus 7 tests plus a publish.yml release asset (`a0ea39b`, merge `582b9b2`).

### Wave 12 — release plus doc sync → CLOSED (v0.12.0, `9fd2057`)

4. Closed: README plus ROADMAP sync, CHANGELOG (5 languages), the v0.12.0 bump, manifests (winget/scoop/brew), SBOM, site regen, then tag `v0.12.0`, then watch CI/publish. Evidence: CI publish/ci/pages 3/3 SUCCESS; npm `rea-plus@0.12.0`; release assets `0.12.0.zip` plus `sbom.cdx.json`. The v0.11.0 and v0.12.0 release notes were repaired (BOM/mojibake cleanup, 2026-10-19).

### Last job of that period → CLOSED (2026-10-19; the v0.12.0 period)

5. Closed: the `github.com/morluto/rea` comparison (6.1.0 through 6.7.0, 26 merged PRs, the last commit wave). The full table is `docs/morluto-rea-karsilastirma.md`. v0.13.0 later closed several of those rows; the comparison file says which ones.

### Wave 13 — behavioral B-list → CLOSED (2026-10-19; the v0.12.0 period)

6. B3 JS resolution — `reaplus_js_require` spec classification plus relative/`node_modules` resolution (a safe walk), and `reaplus_js_export_shape` for the CJS export shape (`6c7d403`). The scoped package `exports` field and `.mts`/`.cts` were **not** part of this close.
7. B2 plist fidelity — type-aware lossless value reading plus `details.anahtarTipleri` (`6a21424`).
8. B5 map guard — `analyze-js` directory-versus-file gate, with a clear error (`9805553`).
9. B1 sniff machine identity — ELF `e_machine` to `makine` (LE/BE, at least 20 bytes, Hexagon included) (`dd3acf1`).

Evidence: 4/4 branch merges (`fa9fcbd` through `38f7dcf`). Full suite **104/104 PASS**. Surface held at 191 tools / 187 schemas (no new tool). Schema budget 176598 B list / 92353 B schema (limits 204800/112640). B4+ (wider version-sync) and the remaining candidates went to wave 14.

### Wave 14 — version carriers plus B4 → CLOSED (v0.13.0)

10. B4 wider version-sync — README/i18n/site/CHANGELOG/dist manifest carriers locked with 9 checks. Stale 0.8.2/0.9.0/0.10.1 values were pulled forward (`a2f0c5d`).
11. PE machine identity — `reaplus_sniff` ARMNT (`0x01c4`) / ARM64 (`0xaa64`). x86/x64 and legacy ARM/Thumb/ARM64EC are deliberately out of scope (`79e44c9`).
12. Ghidra admission — a raw m68k language profile (`GhidraRawProfil`), a pure module outside the tool surface. Parity with upstream 6.6.0 (`79e44c9`).
13. apktool version observation — `surumGozlem {ham, sayisal?}` (advisory; not evidence). A broken line does not emit the field (`aca9fba`).
14. JS cross-bundle — `iliskiler {paylasilanKaynaklar, yalnizA, yalnizB}`, deterministic order. No new tool (`0de3ef7`).

Evidence: 4/4 branch merges (`081d6b3` through `55226c0`). Full suite **107/107 PASS**. Surface held at 191 tools / 187 schemas (no new tool). v0.13.0 release.

---

## Closed waves 15–19

de/fr/es/tr translations through v0.17.0 landed on `4b6c359`. They are not a future wave.

### Wave 15 — closed in v0.13.1

English GitHub docs, the stale roadmap table, and English pages. Other languages were not translated.

### Wave 16 — closed in v0.14.0

`reaplus_pwn_elf_layout` reads ELF program headers (PIE, NX, RELRO). `reaplus_pwn_gadgets` keeps sequences that end in `ret`, `retn`, or `retf`. The Frida API script only attaches hooks and waits. `sniff.test.mjs` runs in the default test lane.

### Wave 17 — closed in v0.15.0

`addon.ts` reads the live Win32 process, token integrity, and a directory snapshot. It does not return a skeleton `ok`. `reaplus_aot_profile` and `reaplus_mips_psp_profile` set `details.iskelet: true`. The JS walk includes `.mts`/`.cts` and reads package `exports` before `main`.

### Wave 18 — closed in v0.16.0

`reaplus_electron_fuses`, `reaplus_electron_window`, `reaplus_apk_splits`, `reaplus_adb_pull`, and `reaplus_sqlite_snapshot` are on the `all` profile only. The surface is 196 tools and 193 output schemas.

### Wave 19 — closed in v0.17.0 as stdout probes; replaced in the working tree

v0.17.0 parsed `--version`; v0.17.1 replaced that with file execution and is released. The npm tarball hash is measured and recorded.

Still external: a Frida VM off this machine, a self-hosted Windows runner, and Trusted Publisher.

## Next waves

Replanned under the working-code rule. A job that only looks finished does not count. No new tool unless it performs its whole task. Tests use a fixture whose expected numbers come from the bytes. `iskelet` stays `true` until every field in that success was parsed. Live Frida is not run on this machine. Hashes stay `bilinmiyor` until a real npm tarball is hashed. de/fr/es/tr stay on the previous translation until this queue is empty.

### Wave 20 — in-repo engines

Landed in the working tree, not tagged. See the wave 24 section below. Exit was `tests/wave19-research.test.mjs`.

### Wave 21 — headers and honest counts (this run)

No new tool.

1. English README and the English site say 200 tools, 170 `reaplus_*` tools, 197 schemas, 200 annotations. Async opt-in is 205. The old 191/161/192 sentences are gone.
2. `reaplus_aot_profile` reads a COR20 header through the PE section table. `major`, `minor`, `flags`, and `entryPoint` come from that header. A PE without a COM directory does not grow a `clr` object.
3. `reaplus_mips_psp_profile` reads an ELF32 MIPS header, including big-endian `e_flags` and `e_entry`. A non-ELF buffer does not grow an `elf` object.
4. `docs/TOOL-COVERAGE.md` lists `reaplus_adb_pull`, `reaplus_adb_install`, `reaplus_adb_screencap`, `reaplus_apktool_build`, and `reaplus_apktool_framework`, which the previous rows omitted.

`iskelet` stays `true` on both profiles. ObjC, Swift, and the JAL scan are still scans, not a load or a function list.

Exit: `node --test tests/wave25-headers.test.mjs` is green. A constant header fails the second fixture.

### Wave 22 — external, not run here

1. Frida live evidence only on a VM. Ubuntu stays without an injection test.
2. A self-hosted Windows runner for `npm test` and `tests/native-windows.test.mjs`. No Frida on that job until the VM rule is explicit.
3. Tag and npm publish only after this working tree is committed and that commit's CI is green. Hash the real tarball. Leave `bilinmiyor` if the download fails.
4. Trusted Publisher is an npm account setting.

Exit: a recorded VM result, a green Windows job, and a measured hash. None of these can be faked from this workstation.

### Wave 23 — still open, and only if the artifact is real

1. English README counts are done in wave 21. de/fr/es/tr counts wait until this queue is empty.
2. Do not generate TOOL-COVERAGE from `tools/list`. A name list is not coverage. The adb and apktool rows were corrected from the source. Other rows stay until each one is re-read.
3. A visual session only when a recorder is installed. No drawn GIF.
4. `reaplus_native_*` becomes an MCP tool only after the Windows job is green. A dump reader is not added until it parses a documented header and rejects a file without that header.

`iskelet` stays `true` until ObjC, Swift, and the JAL scan are parses rather than scans.

### Wave 24 — in-repo engines (landed in the working tree, not tagged)

The four tools no longer parse `--version`. Each reads a documented file and returns a result computed from that file. `tests/wave19-research.test.mjs` builds the file and asserts the count those bytes imply. External angr, AFL++, lldb, and WinDbg are still not scheduled.

1. `reaplus_angr_explore` symbolically executes REAVM and forks on a symbolic JZ.
2. `reaplus_afl_fuzz` mutates a REAFZ seed one byte at a time and returns the executions and crashes it observed.
3. `reaplus_lldb_script` steps a REALDB image to the breakpoint named in the script.
4. `reaplus_ttd_info` reads module names from a REATD trace. A truncated file returns `capability_unsupported` and no count.

Exit: `node --test tests/wave19-research.test.mjs` is green, and a constant reply fails at least one fixture.


### Waves 25-34 - upstream parity (new queue)

The authoritative wave definitions, ownership map, language policy, and test gates are in
[`UPSTREAM-PARITY-PLAN.md`](UPSTREAM-PARITY-PLAN.md). Findings are in
[`BUG-PARITY-7.md`](BUG-PARITY-7.md). Waves 25-28 close confirmed defects; wave 29 closed
the retained-Evidence and discovery contract; waves 30-33 add upstream format and parameter
groups; wave 34 is the release gate. Each wave runs four jobs, all lanes start together in
isolated worktrees, and every lane ends with `reports/<WP>.md`, a red/green test transcript,
and unchanged files outside its ownership column. No job is deferred and no stub is accepted.

#### Wave 25 - CLOSED with evidence (2026-12-06)

- WP-25-A `9ab8b3b`: one process-wide async job manager; physical failures stay `failed` even with an abort; completed results survive a late abort; `REA_SESSION_TTL_MS` now expires registry sessions (`SessionExpiredError`).
- WP-25-B `1ade8d8` plus integration `b0802d3`: 1024-element transport budget enforced before handlers; `REA_MCP_OUTPUT_SCHEMA_PROFILE` (`off` default-compatible `full`) gates `outputSchema`; unknown calls get close-name suggestions.
- WP-25-C `5b9f2ee` plus integration `f427715`: non-loopback binds require `MCP_ALLOWED_HOSTS`; evidence verification distinguishes `invalid_request` from `integrity_mismatch` with field-level issues.
- WP-25-D `d8a55d1`: server-boundary wiring for shared jobs, TTL and the same-tick cancel/result race.
- Evidence: `npm run typecheck` clean; `npm test` 122/122 PASS, 0 FAIL; wave reports in `reports/WP-25-*.md` in the comparison workspace.

Because the subagents hit the daily quota, the four lanes were completed sequentially by the main agent. No lane was merged before its own green test transcript.

#### WP-26-A - CLOSED (2026-12-06)

Commit `ac840d2`: PE import directory Size is enforced, RVA reads are clamped to raw bytes, and CSTR scans are capped at 512 bytes with linear decoding. A dependency-free `rust/rea-bounds` crate carries the byte-level specification and is an optional JSON-stdio parity oracle via `REA_BOUNDS_BIN`; TypeScript remains the runtime owner. Evidence: `cargo test` 8/8, PE tests 20/20, `npm test` 123/123 PASS.

#### WP-26-B - CLOSED (2026-12-07)

Commit `9fc29b3`: `cafebabe` no longer routes Java class files to Hopper; FAT tables and slice extents are bounded; `arm64_32` is recognized. Existing `reaplus_macho_objc` behavior of skipping a bad slice while processing a healthy one is preserved. Evidence: 78/78 focused tests, `npm test` 124/124 PASS.

#### WP-26-C - CLOSED (2026-12-07)

Commit `abb68e4`: ELF program headers inside the ELF header are rejected; Go readers use a bounded read with `REA_GO_MAX_BYTES` (default 256 MiB) and return `resource_constraint` instead of silently truncating. Evidence: 44/44 focused tests, `npm test` 125/125 PASS.

#### Wave 26 - CLOSED (2026-12-07)

WP-26-A `ac840d2` PE bounds, WP-26-B `9fc29b3` JVM/FAT admission and arm64_32, WP-26-C `abb68e4` ELF phdr admission and bounded Go reads, WP-26-D `d5a8758` WASM/EVM empty-vs-unknown and truncated markers. Evidence: Rust 8/8; focused lanes 20/20, 78/78, 44/44 and 26/26; `npm test` 126/126 PASS.

#### WP-27-C - CLOSED (2026-12-07)

Commit `d33e5fe`: fuse wire v2 is retained as evidence with `durum:"unknown"`, bounded framing stops at the first invalid byte, and partial coverage is explicit. `toolMetadata.ts` outputSchema was widened to accept `surum: 1|2`, `unknown` fuse state and `kapsama`. Evidence: 12/12 focused tests including an MCP outputSchema validation, `npm test` 129/129 PASS.

#### WP-27-B - CLOSED (2026-12-07)

Commit `fcbbdbc`: `reaplus_js_sourcemap` reports `kind` (basic/indexed/unknown), `version`, `sources`, `mappingsDurum`, and indexed `sections` with their own facts; unsupported versions fail honestly. Evidence: 13/13 focused tests, `npm test` 128/128 PASS.

#### WP-27-A - CLOSED (2026-12-07)

Commit `35096d0`: request-kind `exports` conditions, exact and pattern subpaths, `main:"./lib/"` directory index, backslash normalization, and `Object.defineProperty(module.exports, ...)` shapes. Evidence: 26/26 focused tests, `npm test` 127/127 PASS. The one changed assertion in `depth.test.mjs` now reflects correct `require` semantics; ESM is covered by a separate test.

#### Wave 27 - CLOSED (2026-12-07)

WP-27-A `35096d0` JS exports conditions, WP-27-B `fcbbdbc` indexed source maps, WP-27-C `d33e5fe` Electron fuse v2 with widened outputSchema, WP-27-D `e54164c` ADB serial classes, structural APK admission and offline HAR. Evidence: focused lanes 26/26, 13/13, 12/12 and 24/24; `npm test` 131/131 PASS.

#### WP-28-A - CLOSED (2026-12-08)

Commit `fc835d7`: `describe()`/`callAgent()` race timeouts clear their timers; `close()` keeps session ownership until unload, detach, kill and remote-device removal all succeed and reports secondary failures instead of swallowing them; cancellation preserves its original cause instead of a fake "exited" result; detach invalidates stale sessions; late `createScript` resolutions are unloaded. Evidence: 13/13 focused tests, `npm run typecheck` clean, `npm test` 132/132 PASS (a transient fuzz timeout cleared on rerun). No live Frida or device tests.

#### WP-28-B - CLOSED (2026-12-08)

Commit `bf23d3c`: tree cleanup is awaited before the result settles, and taskkill/group/direct failures are reported in `secondary_failures` instead of being swallowed. Timeout, ENOBUFS and signalled termination now carry `kayıt.neden` (`timeout`, `output_limit`, `signal`); clean and spawn-error null exits stay untagged. A dependency-free `rust/rea-supervise` crate carries the owner/tag specification and is an optional JSON-stdio parity oracle via `REA_SUPERVISE_BIN`; TypeScript remains the runtime owner. Evidence: `cargo test` 8/8, 9/9 focused TS tests, `npm run typecheck` clean, `npm test` 134/134 PASS. No real taskkill or device tests.

#### WP-28-C - CLOSED (2026-12-08)

Commit `84f6964`: `baglan()` disposes a late first `dev.attach()` session after an attach timeout, so the retry never leaves two live sessions on one PID. RPC timeouts are typed (`FridaZamanAsimi`) and returned as `code:"engine_timeout"` instead of `capability_unsupported`; `script.unload()` and `session.detach()` now run once in a shared finally, with any detach failure reported as `cleanup_error`. A test seam (`__fridaPlusTestHooks`) keeps these scenarios offline. Evidence: 4/4 focused tests, `npm run typecheck` clean, `npm test` 136/136 PASS. The live notepad test remains a separate, opt-in lane.

#### WP-28-D - CLOSED (2026-12-09)

Commit `4cc88bc`: `session_close` retains the registry entry until every teardown succeeds and returns all `secondary_failures` instead of swallowing them; `closeRegisteredDebugEngines` aggregates every engine cause. `Radare2Engine.close` keeps ownership until pipe close succeeds, and a timed-out command awaits tree-kill before surfacing `engine_timeout`. `snapshot` keeps successful thread/IP/memory reads as a partial checkpoint with `secondary_failures` when a later step (e.g. Frida `threadContext`) fails. Test seams (`__toolsTestHooks`, `__r2TestHooks`) keep these scenarios offline. Evidence: 7/7 focused tests, `npm run typecheck` clean, `npm test` 139/139 PASS (a transient fuzz timeout cleared on rerun). No real taskkill or debugger attach.

#### Wave 29 - CLOSED (2026-12-10)

- WP-29-A `e94f2a2`: content-addressed `ev_<sha256>` Evidence identity, `complete`/`summary` detail selector and stable bounded paging (`next_offset`, `has_more`). Focused 14/14, `npm test` 139/139.
- WP-29-B `7023ce0`: 19 tool families, fail-closed `REA_MCP_TOOL_FAMILIES`, `REA_MCP_TOOL_CATALOG_PROFILE` (`full` default / `hot-cold`), and `discover_tools` catalog search (max 20 loaded, ranked, paged) over the unchanged 200-tool inventory. Focused 20/20, `npm test` 139/139.
- WP-29-C `22360e8`: terminal `progress === total` notification is no longer paced away; `cancelProvenance` keeps the real abort reason and `onAbort` forwards it to cleanup. Focused 34/34, `npm test` 140/140.
- WP-29-D `2a07b8b`: typed failure envelope (`failure_kind`, issues/suggestions, retry), `discover_tools` registration with real schemas in the hot-cold profile only, and verified generated surface. Focused 8/8, `npm test` 142/142, `generate-tool-reference --check` green. Default `full` surface stays at 200 tools; version carriers are untouched until the wave 34 release gate.

Reports: `Temp/opencode/rea-compare/reports/WP-29-{A,B,C,D}.md`. No live Frida, debugger, process-tree kill, device or browser test.

#### WP-30-A - CLOSED (2026-12-11)
Integration follow-up `6db326f` (merge `c98d52a`): both tools registered on MCP (202 tools / 199 outputSchemas / 202 annotations), families and Pages synced; `npm test` 143/143 PASS on main.


Commit `efdc5f9`: dependency-free `rust/rea-formats` crate (`deb.rs` ar/tar inventory, `pkg.rs` xar TOC/components) plus the TS domain owner `DebPkgTools.ts` (`reaplus_deb_inspect`, `reaplus_pkg_inspect`) with an optional JSON-stdio parity oracle via `REA_FORMATS_BIN`. A red-first audit found the xar TOC inflate unbounded; both sides now cap it at 16 MiB (`ARTIFACT_TOC_MAX_BYTES`) and reject header/length lies instead of inflating claimed sizes. Registration is deliberately deferred to the WP-30-D integration owner. Evidence: `cargo test` 6/6, focused 7/7 (parity arm executed), typecheck/build clean, `npm test` 143/143 PASS. No real package install or extraction.

#### WP-30-B - CLOSED (2026-12-11)

Commit `66d058e`: VSIX manifest identity/targets/assets/native members and OCI layout with SHA-256 blob verification, Rust `rea-formats` mirror included. Surface is now 204 tools / 201 outputSchemas / 204 annotations. Evidence: cargo 10/10, focused 190/190, `npm test` 144/144 PASS.

#### WP-30-C - CLOSED (2026-12-11)

Commit `1d7ec70`: UEFI FV volumes/FFS files, bounded extract to a new path only, and EDK2 VARS variable inventory with Rust mirror. Surface is now 207 tools / 204 outputSchemas / 207 annotations. Evidence: cargo 13/13, focused 182/182, `npm test` 145/145 PASS.

#### Wave 30 - CLOSED (2026-12-11)

WP-30-A deb/pkg (`efdc5f9`, integration `6db326f`), WP-30-B VSIX/OCI (`66d058e`), WP-30-C UEFI/NVAR (`1d7ec70`), WP-30-D GPU/BEAM/pyc/V8 headers (`3359951`). Surface is now 211 tools / 208 outputSchemas / 211 annotations. Evidence: cargo 16/16, focused lanes green, `npm test` 146/146 PASS.

#### WP-31-A - CLOSED (2026-12-11)

Commit `783dac1`: `reaplus_pe_overlay` (overlay/cert/load-config), ELF layout notes/DT_NEEDED/eh_frame_hdr facts, and `reaplus_macho_function_starts` (ULEB128). Surface is now 213 tools / 210 outputSchemas / 213 annotations; the measured schema-list budget was raised to 208KiB (205293B measured). Evidence: 182/182 focused, `npm test` 147/147 PASS.

#### WP-31-B - CLOSED (2026-12-11)

Commit `af0b318`: ROM (iNES/Genesis/GBA), auditd text log, DTB walk and UBI/DTBO/Image4 header inspectors with Rust mirror. Surface is now 217 tools / 214 outputSchemas / 217 annotations; schema-total budget raised from measured 113750B to 120KiB. Evidence: cargo 19/19, focused 186/186, `npm test` 148/148 PASS.

#### WP-31-C - CLOSED (2026-12-11)

Commit `3c5a53d`: Ghidra signature/type bridge writes with strict pre-validation, bounded batch decompile, Kuna capability probe and Hex-Rays registration/caps. Surface is now 222 tools / 219 outputSchemas / 222 annotations; schema-list budget raised from measured 213700B to 216KiB. Evidence: focused 190/190, `npm test` 150/150 PASS. Live provider execution remains operator-installed.

#### Wave 31 - CLOSED (2026-12-11)

WP-31-A `783dac1` native readers (PE overlay, ELF notes/deps/unwind, Mach-O function starts), WP-31-B `af0b318` ROM/audit/DTB/firmware images, WP-31-C `3c5a53d` Ghidra writes + Kuna/Hex-Rays probes, WP-31-D `fa2c777` application graph + ledger summary. Surface is now 224 tools / 221 outputSchemas / 224 annotations. Evidence: focused lanes green, `npm test` 151/151 PASS.

#### WP-32-A - CLOSED (2026-12-11)

Commit `54500f3`: ADB scope/paging parity (`reaplus_adb_packages` scope, bounded limit/offset on devices/logcat) plus `reaplus_adb_ls` remote listing with strict path validation. Surface is now 225 tools / 222 outputSchemas / 225 annotations. Evidence: focused 28/28, `npm test` 152/152 PASS.

#### WP-32-B - CLOSED (2026-12-11)

Commit `94552aa`: CDP `/json/list` target discovery from the configured endpoint only, HAR retained summary with WP-29-A detail paging (credential header names only, never values), and offline HAR compare by method+URL. Surface is now 227 tools / 224 outputSchemas / 227 annotations; schema-list budget raised from measured 221847B to 224KiB. Evidence: focused 14/14, `npm test` 154/154 PASS.

#### WP-32-C - CLOSED (2026-12-11)

Commit `a4cd9cc`: static Electron IPC extraction, JS runtime observation (retained + paging) and source-to-bundle module comparison, reusing existing parsers. Surface is now 230 tools / 227 outputSchemas / 230 annotations; schema-total budget raised from measured 124341B to 128KiB. Evidence: focused 19/19, `npm test` 156/156 PASS.

#### Wave 32 - CLOSED (2026-12-11)

WP-32-A `54500f3` ADB scope/paging + ls, WP-32-B `94552aa` CDP targets/HAR retained/compare, WP-32-C `a4cd9cc` Electron IPC/JS runtime/source-bundle, WP-32-D `34b5783` Android views/JNI/apktool locales. Surface is now 234 tools / 231 outputSchemas / 234 annotations. Evidence: focused lanes green, `npm test` 158/158 PASS.

#### WP-33-A - CLOSED (2026-12-11)

Commit `af48667`: bounded `reaplus_session_snapshot` (paged/tail event-buffer snapshot with retainedFrom/latestSeq/gap), canonical order-independent evidence digest, and checkpoint cleanup ordered before session release with failures surfaced as secondary failures. Surface is now 235 tools / 232 outputSchemas / 235 annotations. Evidence: focused 67/67, `npm test` 159/159 PASS.

#### WP-33-B - CLOSED (2026-12-11)

Commit `f3dcf09`: bounded classic-pcap packet inventory (`reaplus_pcap_packets`) with explicit producer limits and Ethernet/VLAN/IPv4/TCP/UDP fields, Rust mirror included; signal recordings honestly report unsupported coverage (no such seam exists in-repo). Surface is now 236 tools / 233 outputSchemas / 236 annotations; schema budgets raised from measured 238455B/132338B. Evidence: cargo 22/22, focused 15/15, `npm test` 160/160 PASS.

#### WP-33-C - CLOSED (2026-12-11)

Commit `c88befc`: Dart AOT f5 header reader, additive Flutter build identity on snapshot, and JEB unit inventory from bridge script output with bounded paging. Surface is now 238 tools / 235 outputSchemas / 238 annotations. Evidence: focused 16/16, `npm test` 162/162 PASS.

#### Wave 33 - CLOSED (2026-12-11)

WP-33-A `af48667` session snapshot, WP-33-B `f3dcf09` PCAP packets, WP-33-C `c88befc` Flutter/JEB, WP-33-D `3dbf6e5` release exposure / analysis settings / guided workflows / Kuna selection. Surface is now 243 tools / 240 outputSchemas / 243 annotations. Evidence: focused 17/17, `npm test` 166/166 PASS.

#### WP-34-A - CLOSED (2026-12-11)

Commit `882b16c`: surface sync gate green (build clean, TOOLS --check PASS at 243 tools, Pages already in sync — regeneration drift was CRLF-only). Real drift was hand-maintained TOOL-COVERAGE rows (Ghidra/JEB/adb/jadx/apktool/JS/CDP corrected, Kuna/UPX/Flutter rows added). Evidence: docs tests 20/20, `npm test` 166/166 PASS.

#### WP-34-B - CLOSED (2026-12-11)

Commit `ef081e4`: all version carriers bumped 0.19.0 -> 0.20.0 in one commit (package/lock/server.json/consts, READMEs/ROADMAPs/CHANGELOGs in 5 languages, winget/scoop/homebrew manifests, regenerated SBOM/TOOLS/Pages). Publication wording stays truthful: 0.20.0 is carried by the tree, registries still serve 0.19.0 until the publish gate; manifest hashes remain honest `bilinmiyor` until WP-34-D measures them. Nothing was published. Evidence: version-sync+manifest 16/16, `npm test` 166/166 PASS.

#### WP-34-C - CLOSED (2026-12-11)

Verification gate PASS on every lane: typecheck clean, `npm test` 166/166, fuzz smoke seed 1/adet 50 = 300 mutations 0 crash/hang, schema budget measured 249088B list / 139595B schema-total under ceilings, HTTP e2e green (243 tokenli / 44 tokensiz), cargo offline rea-formats 22/22 + rea-bounds 8/8 + rea-supervise 8/8. One comment-only fix (stale 187 count in e2e header). Release-candidate verification PASS; publication remains WP-34-D/operator.

#### Wave 34 - CLOSED (2026-12-11); PARITY QUEUE COMPLETE

WP-34-A `882b16c` surface sync gate, WP-34-B `ef081e4` version carriers bumped to 0.20.0 in one commit (publication wording kept truthful; nothing published), WP-34-C `fcc1aca` full verification PASS (typecheck, 166/166, fuzz 0 crash/hang, schema budget, HTTP e2e, cargo 22+8+8 offline), WP-34-D `db9fc21` external evidence pack: G4 tarball sha256 measured locally (`fcfca313...acde`, in scoop/homebrew with re-verify notes), G1/G2/G3 recorded as PENDING-OPERATOR with exact steps in `docs/verification/`. Operator sequence remains: tag + Trusted-Publishing publish -> registry hash re-verify -> flip pending wording -> winget archive hash -> G1 VM -> G2 runner.

### Closed by decision or explicit owner

- **D-01 single-file SEA** - CLOSED by decision: three documented blockers (129 MB Frida binding, dynamic Playwright, signing). The portable Node bundle is the ship path; exit evidence is `tests/sea-paket.test.mjs` 6/6 and the measured `MANIFEST.json`.
- **D-02 Triton and commercial-protector unpack recipes** - CLOSED by decision for this baseline: no documented format and no fixture exists on this machine. REAVM and REAFZ in-process tools cover the supported programs; exit evidence is `tests/wave19-research.test.mjs` and the boundary recorded in `docs/COVERAGE-GAPS.md`.
- **D-03 store submission (winget, scoop, Homebrew)** - operator-owned job with an exit artifact, not a deferred code task: the three manifests are versioned and hashed and `tests/dagitim-manifest.test.mjs` passes; the operator's exit evidence is a published store entry for each manifest.

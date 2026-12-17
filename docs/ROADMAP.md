# ROADMAP — ReaPlus roadmap

> Status: v0.22.0. 272 MCP tools (30 frozen conduit + 242 `rea_*`), 269 `outputSchema`s, 272 annotations, 2 resources, 7 prompts. Ships MoE-MCP (`REA_TOOLSETS=moe`, 8 Shared Experts = 7.3 KB), Zero-Loss Artifact Spillover (`rea_artifact_query`), 25+ scenario autonomous `rea_autopilot`, self-healing weak-agent ergonomics, and 12 NextGen RE tools + Tier 3 upgrades. Numbers below match the compiled surface in [`TOOLS.md`](TOOLS.md).
> Upstream parity audit: 52 candidates against `rea-agents-7.0.0` ([`BUG-PARITY-7.md`](BUG-PARITY-7.md)); execution order is in [`UPSTREAM-PARITY-PLAN.md`](UPSTREAM-PARITY-PLAN.md).
>
> **Scales:** Impact = contribution to user/agent value · Effort = S (days) / M (1-2 weeks) / L (month+) · Priority = P0 (outer gate) → P3 (long term).

## Current surface

- 272 tools: 30 frozen conduit names plus 242 `rea_*` tools. 269 `outputSchema`, 272 annotations, 2 resources, 7 prompts.
- Three tools stay schema-less: `rea_best_motor`, `rea_fallback`, `rea_process_compare`.
- `all` is 272. Named profiles: `minimal` 8, **`moe` 8** (Shared Expert spine with on-demand access to all 272 tools), **`autopilot` 16**, `static` 98, `android` 27, `dotnet` 20, `web` 26, `debug` 50.
- With the session queue enabled, the status tool makes the list 273; with opt-in async jobs enabled, 277.
- Schema budget last measured on this surface: 276,060 list bytes, 150,302 schema bytes, 552.6 bytes per tool (under 278,528 / 153,600 / 600 ceilings).
- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script`, and `rea_ttd_info` execute REAVM, REAFZ, REALDB, and REATD in process.
- 171 Node test files + 43 Rust crate tests (`rea-formats`, `rea-bounds`, `rea-supervise`) pass cleanly.

## Shipped after the 191-tool plateau

| Version | What landed |
|---|---|
| v0.13.0 | ELF `e_machine` including Hexagon, PE ARMNT/ARM64, lossless plist values, JS cross-bundle `iliskiler`, apktool version observation, raw m68k Ghidra profile, nine version carriers. Surface still 191. |
| v0.13.1 | GitHub-facing docs in English. Roadmap table matched CI, Pages, provenance, and 7 prompts. |
| v0.14.0 | `rea_pwn_elf_layout` reads program headers (PIE, NX, RELRO). `rea_pwn_gadgets` keeps `ret`/`retn`/`retf` sequences. Frida tracer only hooks. `sniff` tests run in the default lane. 188 schemas. |
| v0.15.0 | Live Win32 process, integrity, and directory snapshot in `addon.ts` (not an MCP tool). JS walk includes `.mts`/`.cts` and reads `exports` before `main`. AOT and MIPS profiles declare `details.iskelet: true`. |
| v0.16.0 | `rea_electron_fuses`, `rea_electron_window`, `rea_apk_splits`, `rea_adb_pull`, `rea_sqlite_snapshot`. `all` only. 196 tools, 193 schemas. |
| v0.17.0 | `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script`, `rea_ttd_info`. Each parses stdout and returns `capability_unsupported` when the program or the contract is missing. 200 tools, 197 schemas. |
| v0.18.0 | Wave 25 protocol hardening: unknown-tool suggestions, 1024-element transport budget, `REA_MCP_OUTPUT_SCHEMA_PROFILE`, `MCP_ALLOWED_HOSTS`, typed evidence errors, process-wide async job manager, TTL expiry. |
| v0.19.0 | Waves 26–28: `rea-bounds` + `rea-supervise` Rust crates, PE/ELF/FAT/JS/Electron parser parity, Frida/r2/session teardown ownership, typed process outcome tags. |
| v0.20.0 | Waves 29–34: `discover_tools`, 19 tool families, retained Evidence detail/paging, DEB/PKG/VSIX/OCI/UEFI/ROM/audit/DTB/firmware/GPU/BEAM/pyc/V8/PCAP/Flutter/JEB/Kuna/ReleaseExposure tools. 243 tools, 240 schemas. |
| v0.21.0 | Full P0/P1 security & upstream 7.1+ bug parity + 12 new deep binary intel, forensics, ML/Pickle safety, APK v1–v3.1, `.whl` SHA-256, EVTX, hybrid YARA-X/YARA-Lite, read-only `node:sqlite`, 50× Ghidra batch decompile, super-triage `rea_investigate`, 14-client `setup`. 255 tools, 252 schemas. |
| v0.22.0 | MoE-MCP (`REA_TOOLSETS=moe` 8 Shared Experts + 14 Domain Experts), Zero-Loss Artifact Spillover (`rea_artifact_query`), 25+ scenario `rea_autopilot`, bilingual `rea_route_intent`, self-healing args/recovery, 12 NextGen tools (MDMP, 20+ packers, legacy PE, raw hex, zero-Java AXML/ARSC, `.ab`/bugreport, firmware 8-format + MMIO/SVD, Web3 Solana/EVM, game archives, pro bridges), and Tier 3 upgrades (PE Rich Header, ONNX/ORT, wheel sizes, ZIP trailing bytes, BEAM `LocT`, Ghidra `FindTypeRefs.py`/`-processor`). 272 tools, 269 schemas, 552.6 B/tool, 171 Node + 43 Rust tests. |
| `82946e6` on `main` | Linux-portable probe fakes, example counts, and the queue-on tool count (201). Not a new tag. |

The v0.10.0 summary below is the historical baseline. Its "191 tools" sentence is that era, not the current catalog.

## Closed on the v0.10.0 baseline (summary)

- MCP surface: 191 tools + 2 resources + 7 prompts; generated full reference [`TOOLS.md`](TOOLS.md).
- `REA_TOOLSETS` profiles: `all` 191 (default), `minimal` 8, `static` 98, `android` 27, `dotnet` 20, `web` 26, `debug` 50; comma-separated union, unknown profile is a startup error. New tools land in `all` only (fail-closed).
- `REA_WORKSPACE_ROOT`: `rea_*` + conduit paths + user-visible derived writes stay inside the root; operator temp/cache surfaces are a deliberate exception. Roots (legacy + modern MRTR) only narrows.
- Tokenless HTTP: 44 read-only-tool allowlist (intersected with toolset) + `REA_AUDIT_LOG` (argument-free JSONL) + rate limit (120/min) + concurrency cap (16) + session TTL (30min).
- Type base: 188 `outputSchema`s, 191 annotations (zero unannotated; 3 tools permanently schema-less).
- Async jobs (5 tools, 177→192 surface) + session FIFO queue + full serialization + worker cache + progress generalization.
- Engine hardening: Frida setup timeouts, cdb async pause+push, x64dbg provisioning, jadx `-cp` fix + live APK acceptance.
- Static honesty: browser scenario, FLIRT, Wasm/DWARF, PE/PDB, Mach-O, IL2CPP/Go/Flutter, binary diff, PCAP/TLS, Android recipe.
- Install: `setup` wizard + `doctor --fix`; manifests (winget/scoop/brew) + SBOM + sandbox recipe; SEA feasibility.
- Quality: golden corpus manifest, fuzz smoke (CI), e2e by default, perf + schema budgets, docs site + prompt library.
- Release: `rea-plus@0.10.0` on npm, `io.github.Alyhnte/rea-plus` on the MCP Registry, tag chain (npm→wait→registry) with a single trigger. **Live Frida VM approval remains an open gate** (not closed below).

## Closed with 0.7.2 + 0.7.3 (summary)

- Fixed broken `npm start`/`npm test`, version mismatch, and runtime assets not copied to dist.
- Fixed the error envelope (`isError`), the address-injection gate, tools returning fake `ok`, Frida timeout/half-session, and cross-session checkpoint writes.
- Default test suite is green outside the author's machine too (portable fixtures, honest tool gates, zero personal paths); CI Ubuntu Node 20+22 green.
- Install: git install via `prepare`, one-click Cursor/VS Code links, Dockerfile + GHCR workflow, client config samples.

## A) Distribution and install

| Proposal | Status | Evidence / remaining work | Impact | Effort | Priority |
|---|---|---|---|---|---|
| Bug parity with upstream Fixes (6.8-7.0) | PARTIAL | CLOSED in wave 25 and WP-26-A: PE import/RVA/CSTR bounds (`ac840d2`), HTTP job lifetime, TTL, async failure classification, host allow-list, evidence verification. OPEN: PE RVA/CSTR bounds, JVM-vs-FAT admission, ELF phdr bounds, indexed source maps, JS `exports` cases, Electron fuse v2, ADB/APK edges, Frida timer/cleanup and process-tree ownership | Removes silent wrong answers and hangs | M | P0 |
| Retained Evidence + `detail` + paging | NOT DONE | ReaPlus still has a JSON envelope and 197 output schemas; no retained identity, view selector, or paging contract. Wave 29-A | Agents keep large results usable without context loss | L | P0 |
| Dynamic discovery (`discover_tools`, hot-cold, families) | NOT DONE | Only unknown-tool suggestions exist. No `discover_tools`, no hot-cold catalog profile, no 19 tool families. Wave 29-B | Smaller client context and recoverable tool lookup | M | P1 |
| Typed failure envelope (`failure_kind`, `retry`, limit/refusal) | PARTIAL | Evidence verification and transport budget now carry typed codes; general tool errors still use free-text `reason`. Wave 29-C/D | Fewer dead-end turns | M | P1 |
| Rust byte-boundary core (PE, ELF, FAT, wire framing, supervisor) | DONE | Two dependency-free crates: `rea-bounds` (PE/RVA/CSTR, ELF phdr) and `rea-supervise` (cleanup owner, outcome tags), both with `cargo test` gates and optional JSON-stdio parity oracles. TypeScript remains the runtime owner | Compile-time limits, faster hot parsers | L | P1 |
| New artifact formats (deb, VSIX, OCI, UEFI/NVRAM, ROMs, audit logs) | NOT DONE | Absent from the 200-tool surface. Waves 30-31 | Covers shipped software and acquired data | L | P2 |
| ADB/android parameter parity | NOT DONE | `serial`, `scope`, `limit`, `offset` and device kind are still absent; upstream has 24 ADB tools. WP-32-A/B/D | Predictable paging and device identity | M | P1 |
| GDB/Rizin debug families and provider options | NOT DONE | Conduit covers x64dbg/cdb/Frida; GDB/Rizin are absent; Kuna remains unwired. WP-31-C | Wider live coverage | L | P2 |
---

**Next, in order.** The authoritative execution order is
[`UPSTREAM-PARITY-PLAN.md`](UPSTREAM-PARITY-PLAN.md). Wave 25 is closed. Waves 26-34
run as ONE sequential job queue assigned to a single subagent: one job at a time,
red test first, real test gate, written report, then the next job is handed over.
No parallel lanes and no deferred job.

1. Close waves 25-28 (protocol, Rust parser core, JS/Android, process lifecycle) before any new tool.
2. Close wave 29 (Evidence/discovery contract) before adding format tools.
3. Add upstream format and parameter groups only through waves 30-33, with `all`-profile and schema-budget sync in the same job.
4. Wave 34 is the release gate: docs/surface sync, version carriers, full verification, then tag and publish.
5. External evidence G1-G4 stays operator-owned: Frida VM, Windows runner, Trusted Publisher, measured tarball hash.
6. Frida live tests remain off this machine; live Frida is not run in a batch.

Closed in v0.10.1: dead facade cleanup and the golden DEX corpus. Closed in v0.10.0: waves I, J, and K.

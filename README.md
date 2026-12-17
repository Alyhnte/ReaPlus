<div align="center">

<img src="assets/icon.svg" width="104" height="104" alt="rea-plus logo">

# Reverse Engine Anything Plus (`rea-plus`)

**The MoE-MCP Reverse Engineering, Live Debugging & Forensics Server — 272 tools, 8 Shared Experts (`7.3 KB`), 97.9% fewer tokens with 60/60 zero-loss quality.**

Your agent asks questions; `rea-plus` autonomously triages the target offline, activates only the Top-K domain experts needed, and answers with verified evidence — not guesses or context blowups.

[![CI](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml/badge.svg)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?style=flat-square)](https://github.com/Alyhnte/ReaPlus/releases)
[![MCP Tools](https://img.shields.io/badge/MCP%20tools-272%20(MoE%208%20Shared)-0ea5e9?style=flat-square)](#-features)
[![Token Savings](https://img.shields.io/badge/MCP%20tokens--97.9%25%20(47x)-10b981?style=flat-square)](#-empirical-benchmark--reaplus-vs-upstream-rea)
[![Tests](https://img.shields.io/badge/tests-171%20Node%20%2B%2043%20Rust-22c55e?style=flat-square)](#-tests)
[![Node](https://img.shields.io/badge/node-%3E%3D20-339933?style=flat-square)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow?style=flat-square)](LICENSE)

[Benchmark](#-empirical-benchmark--reaplus-vs-upstream-rea) · [MoE-MCP](#-moe-mcp-architecture) · [Install](#-install) · [Clients](#-client-setup) · [Features](#-features) · [Tools](docs/TOOLS.md) · [Security](#-security-model) · [Roadmap](docs/ROADMAP.md) · [FAQ](#-faq)

<br/>

<img src="docs/assets/reaplus-v0.22.0-showcase-monitor.png" alt="Photorealistic studio desktop monitor displaying side-by-side Antigravity CLI terminals comparing ReaPlus v0.21.0 (48.5M tokens) vs ReaPlus v0.22.0 MoE-MCP (1.03M tokens, -97.9%, 60/60 zero-loss)" width="100%">

</div>

---

## 📊 Empirical Benchmark & ReaPlus vs Upstream `rea`

Most MCP servers claim "low token usage" on paper. We tested **ReaPlus v0.22.0** empirically on a real **10.8 MB Android APK (`FitAly+ app-debug.apk`)** using **4 independent subagents** running the **exact same lighter `flash` model** and **exact same triage prompt** against live MCP stdio servers:

| Measured Metric *(Real 10.8 MB APK · `flash` model)* | Agent A: `rea-plus` v0.21.0 *(Full 255)* | Agent C: `rea-plus` v0.22.0 *(Full 269)* | Agent B: `rea-plus` v0.22.0 *(Autopilot 16)* | **Agent D: `rea-plus` v0.22.0 (`MoE-MCP` 8 + Zero-Loss)** |
|---|---:|---:|---:|---:|
| **Advertised `tools/list` Schema** | 259,687 B *(64.9K tok/turn)* | 273,074 B *(68.3K tok/turn)* | 16,111 B *(4.0K tok/turn)* | **7,338 B *(1,835 tok/turn — 35.4× smaller!)*** |
| **MCP Wire Payload (`req + resp`)** | 5,883,645 B *(1.47M tok)* | 3,840,342 B *(960K tok)* | 161,880 B *(40.5K tok)* | **263,705 B *(65.9K tok — 22.3× smaller!)*** |
| **Cumulative Real MCP Input Tokens** | ~48.5M tok | ~14.4M tok *(-70.2%)* | ~0.77M tok *(-98.4%)* | **~1.03M tok *(-97.9% / 47× fewer!)*** |
| **Transcript Size / Steps** | 244 KB *(76 steps)* | 249 KB *(76 steps)* | 122 KB *(49 steps)* | **179 KB *(66 steps)*** |
| **Triage Quality Score (60-pt rubric)** | 59.5 / 60 *(99%)* | 60 / 60 *(100%)* | 51 / 60 *(85% — no JADX)* | **60 / 60 *(100% — ZERO quality loss!)*** |

> **Key takeaway:** Agent D (`REA_TOOLSETS=moe`) started with only **8 Shared Expert tools (7.3 KB)**, ran `rea_autopilot` in **472 ms** (extracting package, SDK, v2 cert, native `.so` list, and in-memory ARM64 ELF hardening `85/100 Grade A`), dynamically activated the `android-apk` expert via `rea_expert_gate` + `rea_expert_run` for full JADX DEX verification, and queried spilled `rea_jadx_xrefs` losslessly via `rea_artifact_query` — achieving **60/60 (100%) parity** at **47× lower cumulative MCP tokens**.

### Head-to-Head: ReaPlus v0.22.0 vs Upstream `rea`

| Capability | **ReaPlus v0.22.0** | **Upstream `rea`** |
|---|---|---|
| **MoE-MCP Sparse Expert Activation** (`REA_TOOLSETS=moe`) | **Yes** — 8 Shared Experts (`7.3 KB`) + 14 Domain Experts covering all 272 tools | No (large static catalog dump) |
| **Zero-Loss Artifact Spillover** (`rea_artifact_query`) | **Yes** — giant outputs (e.g. 3.46 MB snapshots) stored losslessly for `grep`/`path_prefix`/paging | No (raw dump or destructive truncation) |
| **Autonomous Multi-Tool Triage** (`rea_autopilot`) | **Yes** — 25+ file/archive/directory scenarios at 0 extra LLM tokens + 0–100 risk + escalations | No (manual multi-turn orchestration) |
| **Weak-Agent Self-Healing Layer** | **Yes** — automatic parameter alias healing (`file_path`→`path`, `path`→`apk_path`/`input`) + offline fallback `recovery` | No (raw schema errors) |
| **Live Windows Debugging Core** | **Yes** — 30 frozen Conduit tools (`x64dbg`, `cdb`, `Frida 17`, `radare2`, checkpoints) | No (static analysis only) |
| **Zero-Java Android AXML + `resources.arsc` + `.ab`/Bugreport** | **Yes** — pure TypeScript in 3 ms (no Java/JADX required) | Open PRs / requires JADX |
| **Windows Minidump (`.dmp`), 20+ Packers, Legacy PE, Rich Header** | **Yes** — built-in offline (`MDMP` crash RVA, AutoIt/AHK/Delphi/VB6/Nuitka/Squirrel, XOR Rich hash) | Open PRs |
| **Firmware & Hardware Suite (8 Containers + ARM64/SVD MMIO)** | **Yes** — SquashFS, `cpio`/initramfs, Intel SPI IFD ME-lock audit, Coreboot, TRX, OTA, Xilinx/iCE40 FPGA, `.pak`, CMSIS-SVD | Open PRs |
| **Web3 (Solana sBPF + EVM), Game Archives, ONNX/ORT, BEAM `LocT`** | **Yes** — EIP-1167/ERC-1967/CBOR, Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`, `.onnx`/`.ort` | Open PRs |
| **Schema Budget & Verification Gate** | **552.6 B/tool** avg · **171 Node + 43 Rust** tests · Ubuntu Node 20 & 22 CI | Larger per-tool schemas |

---

## 🧠 MoE-MCP Architecture

Inspired by **Mixture-of-Experts (MoE)** LLMs such as Qwen3, ReaPlus separates **total capability (272 tools)** from **active per-turn context (8 Shared Experts = `7.3 KB`)**:

```mermaid
flowchart LR
    A["AI Agent / Smaller LLM<br/>(Pays only ~1.8K tok/turn)"] -->|1. rea_autopilot| S["Shared Expert Spine (8 Tools · 7.3 KB)<br/>autopilot · expert_gate · expert_run · artifact_query"]
    S -->|0 LLM tokens · 50-500ms| P["25+ Autonomous Offline Pipelines<br/>PE · ELF · Mach-O · APK · Firmware · ML · Web3 · Game · Crash · Dir"]
    P -->|Risk 0-100 + Escalations| A
    S -->|2. Top-K Gating| G["14 Domain Experts (264 Specialist Tools)<br/>android-apk · pe-windows · elf-linux · firmware-hw<br/>decompile-native · ml-supply-chain · web3-game · crash-forensics ..."]
    G -->|Zero-Loss Spillover >24KB| M["ArtifactStore (art_*)<br/>100% raw data preserved · grep / path_prefix / page"]
    M -->|rea_artifact_query (~1-2KB slices)| A
```

- **Zero Quality Compromise:** All **272 tools** remain 100% callable on demand via `rea_expert_gate` + `rea_expert_run` (passing through workspace-root, input-budget, arg-normalizer, error-recovery, and zero-loss spillover gates).
- **Zero Information Loss:** Instead of truncating a 3.46 MB `rea_fs_snapshot` or 710 KB `rea_apktool_resources`, `ArtifactStore` stores 100% of the payload and gives the agent a ~2 KB directory/extension index plus instant `rea_artifact_query(artifact_id, grep, path_prefix, offset, limit)`.
- **Works Across Every Domain:** Not just APK — the exact same MoE + Autopilot + Zero-Loss Spillover architecture powers PE, ELF, Mach-O, Firmware/UEFI/IFD/MMIO, ML/Pickle/ONNX, Python wheels, Minidumps, EVTX, Web3, Game archives, SQLite, Electron, and full release directories.

---

## 🎉 What's New in 0.22.0

![ReaPlus 0.22.0 release banner](https://raw.githubusercontent.com/Alyhnte/ReaPlus/main/docs/assets/releases/rea-plus-v0.22.0-cover.png)

ReaPlus **0.22.0** expands the MCP surface to **272 tools** (`269` `outputSchema`, `272` annotations, `552.6 B/tool` average) with:
1. **MoE-MCP & Zero-Loss Artifact Spillover (`REA_TOOLSETS=moe`, `rea_expert_gate`, `rea_expert_run`, `rea_artifact_query`)** — 35.4× smaller active schema (`7.3 KB`) and **47× fewer cumulative MCP tokens (-97.9%)** with **60/60 zero-loss quality**.
2. **Autonomous Triage & Weak-Agent Ergonomics (`rea_autopilot`, `rea_route_intent`, `REA_TOOLSETS=autopilot`, `REA_RESPONSE_MODE=compact`)** — 25+ format/directory pipelines, free-text `goal` tolerance, bilingual EN/TR intent routing (≥95% Pass@1), automatic parameter alias healing, offline fallback `recovery` envelopes, and 12 guided workflows with argument templates.
3. **12 NextGen RE Tools + Tier 3 Core Upgrades** — `rea_minidump_inspect`, `rea_packer_identify`, `rea_legacy_native_inspect`, `rea_raw_bytes_inspect`, `rea_android_axml_inspect` (zero-Java AXML + ARSC), `rea_android_forensics_inspect` (`.ab` + bugreport), `rea_evidence_markdown`, `rea_firmware_fs_inspect` (8 formats incl. Intel SPI IFD ME-lock audit), `rea_firmware_mmio_scan` (ARM64 + CMSIS-SVD), `rea_web3_deep_inspect` (Solana sBPF + EVM EIP-1167/ERC-1967/CBOR), `rea_game_archive_inspect` (Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`), `rea_pro_bridges_caps` (FLOSS/Unicorn/Binja/Ghidra `FindTypeRefs.py`), plus PE Rich Header XOR+hash, ONNX/ORT, wheel RECORD size & ZIP trailing-byte checks, DSA/PKCS#8/OpenSSH/PGP PEM detection, BEAM `LocT`, Ghidra `-processor` override, HTTP `%` URI guard, and Antigravity configs.

Full notes: [`docs/releases/v0.22.0.md`](docs/releases/v0.22.0.md) and [`CHANGELOG.md`](CHANGELOG.md).

---

## 🚀 Install

> **Requirements:** Node.js ≥ 20. Everything else (Ghidra, rizin, jadx, Frida tooling, …) is optional — zero-dependency offline tools work immediately out of the box; run `doctor` to inspect your machine's optional backends.

### One-click (Cursor / VS Code)

[![Add to Cursor](https://img.shields.io/badge/Add%20to%20Cursor-000000?style=for-the-badge&logo=cursor&logoColor=white)](https://cursor.com/install-mcp?name=rea-plus&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsInJlYS1wbHVzIl19)
[![Install in VS Code](https://img.shields.io/badge/Install%20in%20VS%20Code-007ACC?style=for-the-badge&logo=visualstudiocode&logoColor=white)](https://vscode.dev/redirect/mcp/install?name=rea-plus&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22rea-plus%22%5D%7D)

### Recommended: MoE-MCP Low-Token Setup (8 Shared Experts, Full 272-Tool Power)

```json
{
  "mcpServers": {
    "rea-plus": {
      "command": "npx",
      "args": ["-y", "rea-plus"],
      "env": {
        "REA_TOOLSETS": "moe",
        "REA_ARTIFACT_SPILLOVER": "1"
      }
    }
  }
}
```

### Standard Full Surface (`all` — 272 tools)

```json
{
  "mcpServers": {
    "rea-plus": {
      "command": "npx",
      "args": ["-y", "rea-plus"]
    }
  }
}
```

### Setup wizard (standalone download — 14 clients supported)

Download [`setup.mjs`](https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.mjs) (+ Windows [`setup.ps1`](https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1)) from the [latest release](https://github.com/Alyhnte/ReaPlus/releases/latest):

```bash
node setup.mjs --list        # detect installed MCP clients (14 supported)
node setup.mjs --dry-run     # preview without writing
node setup.mjs --yes         # write MCP config
```

> **Publishing status:** `rea-plus@0.22.0` is released via the `v0.22.0` tag workflow (GitHub Release with SBOM and portable bundle, npm with provenance, and MCP Registry `io.github.Alyhnte/rea-plus`). Supported install paths are `npx -y rea-plus` and GHCR (see [Docker](#-docker)).

### Clone & build

```bash
git clone https://github.com/Alyhnte/ReaPlus.git
cd ReaPlus
npm ci
npm run build        # tsc + runtime assets (frida-agent.js, Ghidra scripts) -> dist/
npm start            # stdio server (dist/server.js)

# Optional HTTP transport:
DBG_BRIDGE_TOKEN=your-secret node dist/server.js --transport http --port 3848
# -> GET  http://127.0.0.1:3848/health
# -> POST http://127.0.0.1:3848/mcp
```

---

## 🔌 Client setup

Ready-made configurations live in [`configs/`](configs/) (including Antigravity, Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Codex, and opencode).

<details>
<summary><strong>Antigravity</strong></summary>

Copy [`configs/antigravity/mcp_config.json`](configs/antigravity/mcp_config.json) and optional skill [`configs/antigravity/SKILL.md`](configs/antigravity/SKILL.md). For minimal token usage, set `"REA_TOOLSETS": "moe"`.

</details>

<details>
<summary><strong>Claude Desktop / Claude Code</strong></summary>

```bash
claude mcp add rea-plus -- npx -y rea-plus
```

Or use [`configs/claude-desktop/claude_desktop_config.stdio.json`](configs/claude-desktop/claude_desktop_config.stdio.json) / [`configs/claude-code/.mcp.json`](configs/claude-code/.mcp.json).

</details>

<details>
<summary><strong>Cursor / VS Code / Windsurf / Codex / opencode</strong></summary>

- **Cursor:** [`configs/cursor/mcp.stdio.json`](configs/cursor/mcp.stdio.json) or [`mcp.http.json`](configs/cursor/mcp.http.json)
- **VS Code:** [`configs/vscode/mcp.json`](configs/vscode/mcp.json)
- **Windsurf:** [`configs/windsurf/mcp_config.json`](configs/windsurf/mcp_config.json)
- **Codex:** [`configs/codex/config.toml`](configs/codex/config.toml)
- **opencode / HTTP:** [`configs/opencode/opencode.stdio.json`](configs/opencode/opencode.stdio.json)

</details>

## 🐳 Docker

```bash
docker build -t rea-plus .
docker run -i --rm -e REA_TOOLSETS=moe rea-plus
docker run -p 3848:3848 -e DBG_BRIDGE_TOKEN=your-secret rea-plus --transport http --port 3848 --host 0.0.0.0
```

Images are published to GHCR on each release (`ghcr.io/alyhnte/reaplus`).

---

## 🧰 Features

The complete generated catalog — **272 tools, 269 `outputSchema`s, 272 annotations, 2 resources (`rea-plus://server-info`, `rea-plus://capabilities-safety`), 7 prompts** — lives in [`docs/TOOLS.md`](docs/TOOLS.md).

| Domain | Highlights | Mode / Backend |
|---|---|---|
| **MoE-MCP & Autonomous Triage** | `rea_autopilot` (25+ scenarios, 0–100 risk, escalations), `rea_expert_gate` (14 experts), `rea_expert_run`, `rea_artifact_query` (zero-loss spillover), `rea_route_intent` (EN/TR) | Built-in, zero-dep offline |
| **Live Debugging Core** | Breakpoints, stepping, registers, memory, call stacks, checkpoints & rewind | x64dbg · cdb · Frida 17 · radare2 (30 frozen tools) |
| **Windows PE & Native Intel** | `rea_pe_deep` (Authenticode + Load Config + **XOR Rich Header**), `rea_binary_hardening` (0–100), `rea_packer_identify` (20+ packers), `rea_legacy_native_inspect` (AutoIt/AHK/Delphi/VB6/Nuitka/Squirrel), `rea_minidump_inspect`, `rea_raw_bytes_inspect`, `rea_file_strings` (IOC-redacted) | Built-in, zero-dep offline |
| **Linux ELF & macOS Mach-O** | `rea_elf_deep` (build-id, CET/BTI/PAC, RPATH), `rea_pwn_elf_layout`/gadgets, 16+ toolchains + Rust `cargo-auditable`/UniFFI, Go buildinfo, Mach-O loads/function starts/ObjC, `.app`/plist/DWARF | Built-in + optional otool |
| **Android & Mobile** | **Zero-Java** `rea_android_axml_inspect` (AXML + `resources.arsc`), `rea_apk_signature` (v1–v3.1 + Janus/trailing ZIP), `rea_android_forensics_inspect` (`.ab` + bugreport), Flutter/Dart AOT, JADX, Apktool, ADB | Zero-Java offline + optional JADX/Apktool/ADB |
| **Firmware & Hardware** | `rea_firmware_fs_inspect` (SquashFS 4.0, `cpio`/initramfs, Intel SPI IFD ME-lock audit, Coreboot FMAP/CBFS, TRX, Zigbee/Matter OTA, Xilinx/iCE40 FPGA, Chromium `.pak`), `rea_firmware_mmio_scan` (ARM64 + CMSIS-SVD), UEFI FV/NVRAM, DTB, UBI/Image4 | Built-in, zero-dep offline |
| **ML Safety & Supply Chain** | `rea_model_inspect` (GGUF, Safetensors, PyTorch ZIP, safe non-executing Pickle RCE audit, **ONNX** `.onnx`, **ORT** `.ort`), `rea_wheel_inspect` (RECORD SHA-256 + size + ZIP trailing bytes + PyInstaller), `.deb`/`.pkg`/`.vsix`/OCI, `rea_release_exposure` (RSA/DSA/PKCS#8/OpenSSH/PGP PEM), hybrid YARA-X/YARA-Lite | Built-in, zero-dep offline |
| **Web3, Game Archives & VM** | `rea_web3_deep_inspect` (Solana sBPF + EVM EIP-1167/ERC-1967/CBOR), `rea_game_archive_inspect` (Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`), WASM, Erlang BEAM (`AtU8`+`LocT`), `.pyc`, GPU (DDS/KTX2/GLB), Console ROMs | Built-in, zero-dep offline |
| **Decompilers & Pro Bridges** | Ghidra headless (`DumpBatchDecompile.py`, `FindTypeRefs.py`, `-processor` override, Windows Mach-O), Cutter/Rizin, BinDiff, `rea_pro_bridges_caps` (FLARE FLOSS, Unicorn, Binary Ninja MCP) | Optional external backends |
| **Web, Electron, DB & Evidence** | Electron fuses/IPC, JS bundles/sourcemaps, read-only `node:sqlite` (`rea_sqlite_query`), PCAP/TLS, Playwright HAR/browser, `rea_evidence_bundle` + `rea_evidence_markdown` | Built-in + optional Playwright/tshark |

---

## 💻 CLI

```bash
rea-plus-cli doctor --json                                # per-tool readiness report
rea-plus-cli doctor --fix                                 # propose install commands (--yes applies)
rea-plus-cli setup --dry-run                              # preview MCP client config changes
rea-plus-cli analyze-pe sample.exe --json                 # fast offline PE triage
rea-plus-cli analyze-evm "transfer(address,uint256)"      # -> 0xa9059cbb (offline)
```

---

## 🎬 Example Sessions

Real end-to-end walkthroughs with actual CLI invocations, MCP payloads, and provider workflows:

- [Ghidra Headless Analysis](docs/example-sessions/ghidra-analysis.md) — `analyzeHeadless`, `rea_ghidra_*`, and `REA_GHIDRA_DIR` type-reference & decompilation workflows
- [IDA Pro Comparison](docs/example-sessions/ida-comparison.md) — `idat`, `rea_ida_*`, and `REA_IDA_PATH` bridge setup and binary cross-checks
- [Radare2 Fast Triage](docs/example-sessions/r2-triage.md) — `r2 -A`, `rea_r2_*`, and offline ELF/PE quick triage pipelines

---

## 🔧 Configuration

All server configuration uses environment variables:

| Variable | Purpose |
|---|---|
| `REA_TOOLSETS` | Tool surface profile: `all` (default, 272), **`moe`** (**8 Shared Experts, `7.3 KB` — recommended for token efficiency!**), **`autopilot`** (16 offline tools), `minimal` (8), `static` (98), `android` (27), `dotnet` (20), `web` (26), `debug` (50). Comma-separated unions supported; unknown names fail startup. |
| `REA_ARTIFACT_SPILLOVER` | Set to `1` to spill outputs `>24 KB` losslessly into `ArtifactStore` (`rea_artifact_query`). Enabled automatically in `moe` and `compact` modes; a `512 KB` safety valve protects `full` mode too. |
| `REA_RESPONSE_MODE` | `full` (default) or `compact` (schema-safe array capping to 25 items + `_next_actions`). |
| `DBG_BRIDGE_TOKEN` | Bearer token for HTTP transport (unset on HTTP = auth warning + 44 read-only allowlist tools only; stdio unaffected). |
| `REA_WORKSPACE_ROOT` | Path-delimiter separated workspace roots (realpath-checked; prevents symlink/junction escapes). |
| `REA_ROOTS` | Set to `1` for legacy stdio MCP Roots narrowing `REA_WORKSPACE_ROOT`. |
| `REA_ASYNC_JOBS` | Set to `1` to register 5 in-memory async job tools (277 total). |
| `REA_AUDIT_LOG` | JSONL audit log path (records only timestamp, transport, tool name, duration, `isError` — never secrets/args). |
| `REA_GHIDRA_DIR` · `REA_FLOSS_BIN` · `REA_BINJA_MCP_URL` · `REA_UPX_BIN` | Optional external backend paths/URLs. |
| `REA_HTTP_RATE_LIMIT_PER_MIN` · `REA_HTTP_MAX_CONCURRENT` | HTTP per-IP rate limit (default `120`) and concurrency cap (default `16`). |

---

## 🔒 Security Model

- **stdio first:** Default transport opens no network port.
- **Locked-down HTTP:** Constant-time Bearer token check, Host/Origin validation (`MCP_ALLOWED_HOSTS`), malformed `%`-encoding `400` guard, rate/concurrency limits, and unauthenticated read-only allowlist.
- **Workspace & input safety:** `REA_WORKSPACE_ROOT` realpath enforcement, strict regex validation on addresses and Ghidra `-processor` IDs, `cmd.exe`/ADB metacharacter rejection, JEB SSRF loopback guard, and confirm-gated live debug writes (`confirm:true`).
- **Static honesty & zero execution:** Static inspection tools read bounded bytes and never execute targets. Missing external tools return `capability_unsupported` enriched with deterministic offline `recovery` fallbacks.

---

## 🧪 Tests

**171 Node test files + 43 Rust crate tests (`rea-formats`, `rea-bounds`, `rea-supervise`)** run on every commit and in Ubuntu CI (Node 20 & 22):

```bash
npm test                                       # 171 Node test suites (default offline lane)
node --test tests/agent-ergonomics-eval.test.mjs  # MoE-MCP, autopilot, Pass@1 router & spillover eval
node --test tests/nextgen-tier123.test.mjs     # All Tier 1-3 NextGen parsers & upgrades
npm run test:live                              # Live Frida/Ghidra/browser lane (VM/CI only)
```

Details: [`docs/VERIFY.md`](docs/VERIFY.md) · [`docs/MCP-CONTRACTS.md`](docs/MCP-CONTRACTS.md) · [`CHANGELOG.md`](CHANGELOG.md)

---

## 🗺️ Roadmap

Full roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md).

- `rea-plus@0.22.0` — **272 tools** (`269` `outputSchema`, `272` annotations), **MoE-MCP** (`REA_TOOLSETS=moe` 8 Shared Experts), **Zero-Loss Artifact Spillover**, 25+ scenario `rea_autopilot`, 12 NextGen tools, and 171 Node + 43 Rust passing tests.
- Supported install paths: `npx -y rea-plus`, standalone `setup.mjs`/`setup.ps1`, and GHCR (`ghcr.io/alyhnte/reaplus`).

---

## ❓ FAQ

**How do I minimize token usage for smaller/local LLMs?**
Set `REA_TOOLSETS=moe` (and optionally `REA_ARTIFACT_SPILLOVER=1`). Your agent loads only **8 Shared Experts (`7.3 KB`)** instead of 272 tools (`276 KB`) while keeping 100% access to all 272 tools via `rea_expert_gate` + `rea_expert_run` and zero-loss querying via `rea_artifact_query`.

**Do I need Ghidra, Java, IDA, or JEB?**
No. Zero-Java Android AXML/ARSC, PE Rich Header/Authenticode/hardening, ELF/Mach-O deep analysis, Minidump, 20+ packers, firmware/IFD/FPGA/MMIO, ML Pickle/ONNX safety, Python wheels, Web3, and game archives all run offline with zero external dependencies.

**npm says the package is not found?**
Use `npx -y rea-plus` or the GHCR image for `rea-plus@0.22.0`.

## 📄 License

[MIT](LICENSE). Third-party tools and commercial providers (IDA Pro, Hopper, JEB) retain their own licenses and are never bundled.

<div align="center">

**Reverse Engine Anything Plus** · MoE-MCP + Conduit live-debug core · [Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md)

</div>

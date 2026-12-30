<div align="center">

<img src="assets/icon.svg" width="96" height="96" alt="ReaPlus logo">

# Reverse Engine Anything Plus (`rea-plus`)

**Give your AI agent 328 reverse engineering, live debugging & forensics tools — at 97.9% fewer tokens.**

Point your agent at a binary, mobile app, firmware image, or live Windows/Linux process.<br/>
`rea-plus` autonomously triages it offline, loads only the domain experts needed, and answers with verified evidence.

[![GitHub Stars](https://img.shields.io/github/stars/Alyhnte/ReaPlus?style=flat-square&logo=github)](https://github.com/Alyhnte/ReaPlus/stargazers)
[![npm Downloads](https://img.shields.io/npm/dm/rea-plus?style=flat-square&logo=npm&label=npm)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?style=flat-square&color=0ea5e9)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?style=flat-square&label=CI)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)

<sub>**English** · [Turkish](docs/i18n/tr/README.md) · [German](docs/i18n/de/README.md) · [French](docs/i18n/fr/README.md) · [Spanish](docs/i18n/es/README.md)</sub>

<br/>

<a href="#-quick-start"><img alt="Quick Start" src="https://img.shields.io/badge/Quick%20Start-10b981?style=for-the-badge&logo=terminal&logoColor=white" height="36"></a>
<a href="docs/TOOLS.md"><img alt="328 MCP Tools" src="https://img.shields.io/badge/Explore%20328%20Tools-0ea5e9?style=for-the-badge&logo=bookstack&logoColor=white" height="36"></a>
<a href="https://github.com/Alyhnte/ReaPlus/stargazers"><img alt="Star on GitHub" src="https://img.shields.io/badge/Star%20on%20GitHub-1f2937?style=for-the-badge&logo=github&logoColor=white" height="36"></a>

<br/><br/>

<img src="docs/assets/reaplus-v0.22.0-showcase-monitor.png" alt="Windows 11 desktop screenshot showing side-by-side Antigravity CLI terminals comparing rea vs ReaPlus v0.22.0 MoE-MCP token usage" width="100%">

<sub>Real side-by-side Antigravity CLI run on a 10.8 MB Android APK: <b>35.4× smaller active schema</b>, <b>97.9% fewer MCP input tokens</b>, and <b>60/60 zero-loss quality</b>.</sub>

</div>

---

## ⚡ Quick Start

Requires **Node.js 26+**. Run `rea-plus@1.0.0` — **MoE-MCP (`8 Shared Experts / 7.7 KB`) + Zero-Loss Spillover are ON by default**, with all **328 tools** reachable on-demand:

```bash
npx -y rea-plus
```

<details>
<summary><b>🔌 Client Setup (Antigravity, Claude Desktop, Cursor, Windsurf, VS Code)</b></summary>

Add this to your MCP client config (e.g. `mcp_config.json`, `claude_desktop_config.json`, or `.cursor/mcp.json`):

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

Or run the interactive configurator (supports 16 AI clients + optional notify-only update check):

```bash
npx -y -p rea-plus rea-plus-cli setup
```

Ready-to-drop Antigravity config & skill: [`configs/antigravity/`](configs/antigravity/mcp_config.json).

</details>

<details>
<summary><b>📦 Standalone Installers, Docker (GHCR) & CLI</b></summary>

```powershell
# Windows: download, then run
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux (standalone Node setup)
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker (GHCR)
docker run --rm -i ghcr.io/alyhnte/reaplus:latest

# Standalone CLI triage
npx -y -p rea-plus rea-plus-cli analyze-pe sample.exe --json
npx -y -p rea-plus rea-plus-cli analyze-evm "transfer(address,uint256)"
```

</details>

---

## 🎬 One-Command Setup

<div align="center">
<img src="docs/assets/reaplus-setup-demo.gif" alt="Animated demo of ReaPlus v0.22.1 one-command interactive setup with opt-in update check and MoE-MCP enabled by default" width="880">
</div>

1. **Auto-detects 16 AI clients:** Antigravity, Claude Desktop (incl. MS Store `Claude-Data`), Claude Code, Cursor, Windsurf, VS Code, Codex, Cline, Roo, Zed, Continue, OpenCode, Gemini CLI, Amazon Q, Muse Code, and Pi.
2. **MoE-MCP ON by default (`7.7 KB`):** Zero env vars required — boots light with 8 Shared Experts and activates all 328 tools on demand with zero-loss spillover.
3. **Privacy-first opt-in updates:** Setup asks whether you want 24h version notifications — **never** downloads or installs anything without your explicit permission.

---

## ✨ Why ReaPlus?

| Capability | **ReaPlus (`rea-plus`)** | **Upstream `rea`** |
|---|---|---|
| **MoE-MCP Sparse Activation** | ✅ **8 Shared Experts (`7.7 KB`)** + 14 on-demand experts | ❌ Full schema dump |
| **Zero-Loss Artifact Spillover** | ✅ `reaplus_artifact_query` lossless grep/slice (no truncation) | ❌ Raw dumps / manual paging |
| **Autonomous Server-Side Triage** | ✅ `reaplus_autopilot` across **25+ formats** + risk score | ❌ Manual multi-turn chaining |
| **Live Debugging Core** | ✅ **x64dbg, cdb, Frida, Radare2** (`30` Conduit tools) | ❌ Static-first |
| **Weak-Agent Self-Healing** | ✅ Bilingual router + alias normalizer + offline fallbacks | ❌ Raw schema rejections |
| **Zero-Java Android + NextGen RE** | ✅ Pure-TS AXML/ARSC, Minidump, 20+ packers, Firmware, Web3 | ◐ External tools / open PRs |
| **Persistent RE Workbench** | ✅ **SHA-256 Ghidra/JADX cache + KB export** (Ghidra/IDA/x64dbg/r2) | ◐ Ephemeral / provider-only |
| **Active RE Engine (Apex RE)** | ✅ **CAPA-Lite ATT&CK, 0-Ghidra Patch Diff, x86/x64 Micro-Emu, Auto Frida/YARA-X Synth, Protocol Infer** | ❌ Passive inventory only |
| **Test & Schema Discipline** | ✅ **175 Node + 43 Rust tests** · `542.2 B/tool` avg | ◐ Larger per-tool schemas |

---

## 🧠 How MoE-MCP Works

```mermaid
flowchart LR
    A["AI Agent"] -->|"7.7 KB (8 Shared)"| B["reaplus_autopilot"]
    B -->|"472ms offline triage"| C{"Need deep dive?"}
    C -->|"No"| D["Verified Evidence"]
    C -->|"Yes"| E["reaplus_expert_gate → 14 Experts"]
    E -->|"328 tools on-demand"| F["Zero-Loss ArtifactStore"]
    F -->|"reaplus_artifact_query"| A
```

---

## 🛠️ What You Can Analyze

All **328 tools** (`326` `outputSchema`, `328` annotations) work offline with bounded reads and never execute targets. Full reference: [`docs/TOOLS.md`](docs/TOOLS.md).

| Domain | Built-in Highlights |
|---|---|
| **Apex RE Engine (`v0.25.0`)** | **CAPA-Lite 45+ MITRE ATT&CK rules**, **Zero-Ghidra opcode-normalized N-day Patch Diff**, **400+ API Hash Resolver + pure-TS x86/x64 Micro-Emulator**, **ImpHash/RichHash/256-bit FuzzyHash + self-verified YARA-X / Frida / x64dbg Synth**, **Unknown Binary Protocol Inferencer (Kaitai `.ksy` + Wireshark `.lua`)** |
| **Native & Core RE Intel** | PE/Rich Header/Authenticode/hardening, stripped ELF `PT_DYNAMIC` + Linux `.ko` + `.gnu_debuglink` CRC32, Mach-O, Minidump, 20+ packers, **Findcrypt 20+ crypto constants**, **Anti-Debug/VM/Frida**, **stack-string & XOR deobfuscator**, **schemaless Protobuf wire decoder** |
| **Live Debug & RE Workbench** | x64dbg, `cdb`, Frida, Radare2, **SHA-256 cached Ghidra & JADX projects** (ARMv7/MIPS32/Xtensa ABI auto-detect), **persistent RE Knowledge Base** exporting Ghidra/IDA/x64dbg/r2 scripts, IDA/Hopper/JEB/Binja bridges |
| **Mobile (Android & iOS)** | Pure-TS AXML/ARSC (zero Java), **pure-TS Hermes Bytecode (HBC v74–v96+)**, **static DEX ↔ `.so` JNI bridge mapper**, APK v1–v3.1 certs, JADX/apktool, ADB, Flutter AOT, Mach-O/NIB/IPA/CarPlay |
| **Managed & JS/Electron** | **Pure-TS ECMA-335 .NET metadata + CIL disassembler** + `.deps.json` + Unity IL2CPP, **JS deobfuscator + RN Metro/Webpack + VLQ SourceMap + Electron ASAR & IPC grapher**, **Supabase/BaaS JWT audit**, **pure-TS PNG diff**, SQLite UTF-16 diff |
| **Firmware & Protocol RE** | Intel IFD, Coreboot CBFS, FPGA, SquashFS/UBI/CramFS/JFFS2/**romfs/ISO9660+RockRidge/Amiga Hunk**, Cortex-M/AVR MMIO & SVD, **PCAP/PCAPNG TCP stream reassembly + TLS SNI/ALPN/JA3 + DNS DGA**, Wireshark 5.x |
| **ML, Supply Chain & Web3** | Safe Pickle & ONNX audit, Python wheel RECORD/Py3.15 PYZ, PyInstaller unaccounted bytes, K8s audit v1, EVM/Solana sBPF, UnityFS/Unreal PAK/Godot PCK/Wwise, OpenSSH/PGP PEM exposure |

---

## 🎬 Example Sessions

Real end-to-end walkthroughs with actual commands and payloads:

- [Ghidra Headless Analysis](docs/example-sessions/ghidra-analysis.md) — `analyzeHeadless`, `reaplus_ghidra_*`, and `REA_GHIDRA_DIR` workflows
- [IDA Pro Comparison](docs/example-sessions/ida-comparison.md) — `idat`, `reaplus_ida_*`, and `REA_IDA_PATH` cross-checks
- [Radare2 Fast Triage](docs/example-sessions/r2-triage.md) — `r2 -A`, `reaplus_r2_*`, and offline binary triage

---

## ⚙️ Reference & Security

<details>
<summary><b>🔧 Environment Variables & Toolset Profiles</b></summary>

| Variable | Purpose |
|---|---|
| `REA_TOOLSETS` | `moe` (**default — 8 Shared Experts, `7.7 KB`**), `all` (full 328 tools), `autopilot` (16), `minimal` (8), `static` (100), `android` (32), `dotnet` (20), `web` (27), `debug` (55). |
| `REA_ARTIFACT_SPILLOVER` | ON by default in `moe`/`compact` (`>24 KB` zero-loss spillover into `ArtifactStore`); set `0` to disable. |
| `REA_RESPONSE_MODE` | `full` (default) or `compact` (array capping + `_next_actions`). |
| `REA_UPDATE_CHECK` | `1` enables opt-in 24h cached npm version checks (notifies agent once per session to ask the user; **never** downloads or installs automatically). Off by default; configurable during `setup`. |
| `REA_WORKSPACE_ROOT` | Path-delimiter separated workspace roots (realpath-checked against symlink escapes). |
| `DBG_BRIDGE_TOKEN` | Bearer token for HTTP transport (stdio default opens no network port). |
| `REA_GHIDRA_DIR` · `REA_FLOSS_BIN` · `REA_BINJA_MCP_URL` · `REA_UPX_BIN` | Optional external backend paths. |

</details>

<details>
<summary><b>🔒 Security Model & Verification (175 Node + 43 Rust Tests)</b></summary>

- **Zero execution by default:** Static parsers read bounded bytes only. Live debug writes require explicit `confirm: true`.
- **Locked-down HTTP:** Constant-time Bearer auth, Host/Origin validation, malformed `%` URI `400` guard, rate/concurrency limits, and unauthenticated read-only allowlist.
- **Hardened inputs:** `REA_WORKSPACE_ROOT` realpath enforcement, strict regex validation on addresses and Ghidra `-processor` IDs, shell/ADB metacharacter rejection, and JEB loopback SSRF guard.

```bash
npm test                                       # 175 Node test suites (offline lane)
node --test tests/apex-re-engine.test.mjs      # v0.25.0 Apex RE Engine (5 active RE modules)
node --test tests/rea-7.2-parity-plus.test.mjs # rea 7.2.0 parity + leapfrog upgrades
```

Docs: [`docs/VERIFY.md`](docs/VERIFY.md) · [`docs/MCP-CONTRACTS.md`](docs/MCP-CONTRACTS.md) · [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`CHANGELOG.md`](CHANGELOG.md)

</details>

---

## ⭐ Star History & Community

If **ReaPlus** saves your agent tokens or helps crack a tough binary, **consider giving it a star** — it directly helps others discover it!

<div align="center">

[![Star History Chart](https://api.star-history.com/svg?repos=Alyhnte/ReaPlus&type=Date)](https://star-history.com/#Alyhnte/ReaPlus&Date)

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Issues](https://github.com/Alyhnte/ReaPlus/issues) · [Roadmap](docs/ROADMAP.md) · [Changelog](CHANGELOG.md) · [MIT License](LICENSE)

</div>

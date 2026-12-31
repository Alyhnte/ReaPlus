<div align="center">

<img src="../../../docs/assets/reaplus-demo.gif" alt="ReaPlus analyses notepad.exe: 15 offline tools in one call, then 328 tools on demand" width="100%">

# ReaPlus

**328 reverse engineering, live debugging and forensics tools for your AI agent.**

Point your agent at a binary, a mobile app, a firmware image or a running process.

[![npm](https://img.shields.io/npm/v/rea-plus?label=npm&style=flat-square&labelColor=1d1a16&color=b4430e)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?label=release&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?label=CI&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-b4430e?style=flat-square&labelColor=1d1a16&color=b4430e)](../../../LICENSE)

**English** · [Turkish](../../../docs/i18n/tr/README.md) · [German](../../../docs/i18n/de/README.md) · [French](../../../docs/i18n/fr/README.md) · [Spanish](../../../docs/i18n/es/README.md)

**★ If it saves you an afternoon, give it a star** · [MP4](../../../docs/assets/reaplus-demo.mp4)

</div>

## Ask your agent

> *"Triage this executable and tell me if it is safe to open."*
>
> *"Which libraries does this APK call from Java, and where?"*
>
> *"Attach to this process and show me what writes to that address."*
>
> *"Build one timeline from these event logs and Prefetch files."*

## Quick start

<img src="../../../docs/assets/reaplus-setup.gif" alt="Installing ReaPlus on a desktop: run the setup, check the config, ask the agent" width="100%">

Needs Node.js 26 or newer.

```bash
npx -y rea-plus@1.0.0
```

Add it to your MCP client:

```json
{ "mcpServers": { "rea-plus": { "command": "npx", "args": ["-y", "rea-plus"] } } }
```

Or let the setup configure your client:

```bash
npx -y -p rea-plus rea-plus-cli setup
```

<details>
<summary>Without Node.js (the script installs it) · Docker</summary>

```powershell
# Windows: download, then run
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux: download, then run
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker
docker run --rm -i ghcr.io/alyhnte/reaplus:latest
```

</details>

## What it can analyze

| Area | Covers |
|---|---|
| Native binaries | PE, ELF, Mach-O, minidumps, packers, crypto constants, patch diffing |
| Live debugging | x64dbg, cdb, Frida, Radare2, process memory, Ghidra and JADX projects |
| Mobile | APK, DEX, IPA, Hermes, JNI mapping, certificates, ADB |
| Managed and web | .NET, IL2CPP, JavaScript, Electron, source maps, HAR, SQLite |
| Firmware and network | UEFI, SquashFS, MMIO, PCAP, TLS fingerprints |
| Forensics and supply chain | EVTX, registry, Prefetch, YARA, Sigma, timelines, OCI, ML model files |

Full list: [TOOLS.md](../../../docs/TOOLS.md)

## 🎬 Example Sessions

- [Ghidra](../../../docs/example-sessions/ghidra-analysis.md)
- [IDA Pro](../../../docs/example-sessions/ida-comparison.md)
- [Radare2](../../../docs/example-sessions/r2-triage.md)

## Safety

- Static tools never execute the target.
- Live writes need `confirm: true`.
- `REA_WORKSPACE_ROOT` limits which files can be read.
- stdio opens no network port; HTTP needs a bearer token.

<details>
<summary>Settings</summary>

| Variable | Purpose |
|---|---|
| `REA_TOOLSETS` | Which tools are listed: `moe` (default), `all`, `static`, `android`, `web`, `debug`, `dotnet`, `autopilot`, `minimal`. |
| `REA_WORKSPACE_ROOT` | Folders the tools may read. |
| `REA_RESPONSE_MODE` | `compact` shortens long arrays. |
| `REA_UPDATE_CHECK` | `1` enables update notices; nothing is installed automatically. |
| `DBG_BRIDGE_TOKEN` | Token for the HTTP transport. |
| `REA_GHIDRA_DIR` · `REA_IDA_PATH` · `REA_FLOSS_BIN` · `REA_UPX_BIN` | Paths to external tools. |

</details>

## Documents

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Changelog](../../../CHANGELOG.md) · [Roadmap](../../../docs/ROADMAP.md) · [Verify](../../../docs/VERIFY.md) · [MCP](../../../docs/MCP-CONTRACTS.md) · [MIT](../../../LICENSE)

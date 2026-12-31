<div align="center">

<img src="../../../docs/assets/reaplus-demo.gif" alt="ReaPlus analyses notepad.exe: 16 offline tools in one call, then 328 tools on demand" width="100%">

# ReaPlus

**328 Werkzeuge für Reverse Engineering, Live-Debugging und Forensik für Ihren KI-Agenten.**

Richten Sie Ihren Agenten auf eine Binärdatei, eine Mobile-App, ein Firmware-Image oder einen laufenden Prozess.

[![npm](https://img.shields.io/npm/v/rea-plus?label=npm&style=flat-square&labelColor=1d1a16&color=b4430e)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?label=release&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?label=CI&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-b4430e?style=flat-square&labelColor=1d1a16&color=b4430e)](../../../LICENSE)

[English](../../../README.md) · [Türkçe](../../../docs/i18n/tr/README.md) · **Deutsch** · [Français](../../../docs/i18n/fr/README.md) · [Español](../../../docs/i18n/es/README.md)

**★ Wenn es Ihnen einen Nachmittag spart, geben Sie einen Stern** · [MP4](../../../docs/assets/reaplus-demo.mp4)

</div>

## Fragen Sie Ihren Agenten

> *"Untersuche diese Programmdatei und sag mir, ob ich sie öffnen kann."*
>
> *"Welche Bibliotheken ruft diese APK aus Java auf, und wo?"*
>
> *"Häng dich an diesen Prozess und zeig, was an diese Adresse schreibt."*
>
> *"Baue aus diesen Ereignisprotokollen und Prefetch-Dateien eine Zeitleiste."*

## Schnellstart

<img src="../../../docs/assets/reaplus-setup.gif" alt="Installing ReaPlus on a desktop: run the setup, check the config, ask the agent" width="100%">

Benötigt Node.js 26 oder neuer.

```bash
npx -y rea-plus@1.0.1
```

In den MCP-Client eintragen:

```json
{ "mcpServers": { "rea-plus": { "command": "npx", "args": ["-y", "rea-plus"] } } }
```

Oder das Setup konfiguriert den Client:

```bash
npx -y -p rea-plus rea-plus-cli setup
```

<details>
<summary>Ohne Node.js (das Skript installiert es) · Docker</summary>

```powershell
# Windows: erst herunterladen, dann ausführen
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux: erst herunterladen, dann ausführen
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker
docker run --rm -i ghcr.io/alyhnte/reaplus:latest
```

</details>

## Was analysiert werden kann

| Bereich | Umfang |
|---|---|
| Native Binärdateien | PE, ELF, Mach-O, Minidumps, Packer, Kryptokonstanten, Patch-Vergleich |
| Live-Debugging | x64dbg, cdb, Frida, Radare2, Prozessspeicher, Ghidra- und JADX-Projekte |
| Mobil | APK, DEX, IPA, Hermes, JNI-Zuordnung, Zertifikate, ADB |
| Managed und Web | .NET, IL2CPP, JavaScript, Electron, Source Maps, HAR, SQLite |
| Firmware und Netzwerk | UEFI, SquashFS, MMIO, PCAP, TLS-Fingerabdrücke |
| Forensik und Lieferkette | EVTX, Registry, Prefetch, YARA, Sigma, Zeitleisten, OCI, ML-Modelldateien |

Vollständige Liste: [TOOLS.md](TOOLS.md)

## 🎬 Example Sessions

- [Ghidra](../../../docs/example-sessions/ghidra-analysis.md)
- [IDA Pro](../../../docs/example-sessions/ida-comparison.md)
- [Radare2](../../../docs/example-sessions/r2-triage.md)

## Sicherheit

- Statische Werkzeuge führen das Ziel nie aus.
- Schreibzugriffe im laufenden Prozess brauchen `confirm: true`.
- `REA_WORKSPACE_ROOT` begrenzt die lesbaren Dateien.
- stdio öffnet keinen Port; HTTP verlangt ein Bearer-Token.

<details>
<summary>Einstellungen</summary>

| Variable | Zweck |
|---|---|
| `REA_TOOLSETS` | Gelistete Werkzeuge: `moe` (Standard), `all`, `static`, `android`, `web`, `debug`, `dotnet`, `autopilot`, `minimal`. |
| `REA_WORKSPACE_ROOT` | Ordner, die gelesen werden dürfen. |
| `REA_RESPONSE_MODE` | `compact` kürzt lange Listen. |
| `REA_UPDATE_CHECK` | `1` aktiviert Update-Hinweise; nichts wird automatisch installiert. |
| `DBG_BRIDGE_TOKEN` | Token für HTTP. |
| `REA_GHIDRA_DIR` · `REA_IDA_PATH` · `REA_FLOSS_BIN` · `REA_UPX_BIN` | Pfade zu externen Werkzeugen. |

</details>

## Dokumente

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Changelog](../../../CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Verify](../../../docs/VERIFY.md) · [MCP](../../../docs/MCP-CONTRACTS.md) · [MIT](../../../LICENSE)

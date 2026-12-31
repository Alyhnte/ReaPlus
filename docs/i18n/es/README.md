<div align="center">

<img src="../../../docs/assets/reaplus-demo.gif" alt="ReaPlus analyses notepad.exe: 15 offline tools in one call, then 328 tools on demand" width="100%">

# ReaPlus

**328 herramientas de ingeniería inversa, depuración en vivo y análisis forense para tu agente de IA.**

Apunta tu agente a un binario, una aplicación móvil, una imagen de firmware o un proceso en ejecución.

[![npm](https://img.shields.io/npm/v/rea-plus?label=npm&style=flat-square&labelColor=1d1a16&color=b4430e)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?label=release&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?label=CI&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-b4430e?style=flat-square&labelColor=1d1a16&color=b4430e)](../../../LICENSE)

[English](../../../README.md) · [Türkçe](../../../docs/i18n/tr/README.md) · [Deutsch](../../../docs/i18n/de/README.md) · [Français](../../../docs/i18n/fr/README.md) · **Español**

**★ Si te ahorra una tarde, dale una estrella** · [MP4](../../../docs/assets/reaplus-demo.mp4)

</div>

## Pídeselo a tu agente

> *"Analiza este ejecutable y dime si es seguro abrirlo."*
>
> *"¿Qué bibliotecas llama este APK desde Java, y dónde?"*
>
> *"Conéctate a este proceso y muestra qué escribe en esa dirección."*
>
> *"Crea una sola cronología con estos registros de eventos y archivos Prefetch."*

## Inicio rápido

<img src="../../../docs/assets/reaplus-setup.gif" alt="Installing ReaPlus on a desktop: run the setup, check the config, ask the agent" width="100%">

Requiere Node.js 26 o superior.

```bash
npx -y rea-plus@1.0.0
```

Añádelo a tu cliente MCP:

```json
{ "mcpServers": { "rea-plus": { "command": "npx", "args": ["-y", "rea-plus"] } } }
```

O deja que la instalación configure el cliente:

```bash
npx -y -p rea-plus rea-plus-cli setup
```

<details>
<summary>Sin Node.js (el script lo instala) · Docker</summary>

```powershell
# Windows: descargar y después ejecutar
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux: descargar y después ejecutar
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker
docker run --rm -i ghcr.io/alyhnte/reaplus:latest
```

</details>

## Qué puede analizar

| Área | Incluye |
|---|---|
| Binarios nativos | PE, ELF, Mach-O, minidumps, empaquetadores, constantes criptográficas, comparación de parches |
| Depuración en vivo | x64dbg, cdb, Frida, Radare2, memoria de procesos, proyectos de Ghidra y JADX |
| Móvil | APK, DEX, IPA, Hermes, mapeo JNI, certificados, ADB |
| Código gestionado y web | .NET, IL2CPP, JavaScript, Electron, source maps, HAR, SQLite |
| Firmware y red | UEFI, SquashFS, MMIO, PCAP, huellas TLS |
| Forense y cadena de suministro | EVTX, registro, Prefetch, YARA, Sigma, cronologías, OCI, archivos de modelos ML |

Lista completa: [TOOLS.md](TOOLS.md)

## 🎬 Example Sessions

- [Ghidra](../../../docs/example-sessions/ghidra-analysis.md)
- [IDA Pro](../../../docs/example-sessions/ida-comparison.md)
- [Radare2](../../../docs/example-sessions/r2-triage.md)

## Seguridad

- Las herramientas estáticas nunca ejecutan el objetivo.
- Las escrituras en vivo requieren `confirm: true`.
- `REA_WORKSPACE_ROOT` limita los archivos legibles.
- stdio no abre ningún puerto; HTTP exige un token.

<details>
<summary>Ajustes</summary>

| Variable | Función |
|---|---|
| `REA_TOOLSETS` | Herramientas listadas: `moe` (por defecto), `all`, `static`, `android`, `web`, `debug`, `dotnet`, `autopilot`, `minimal`. |
| `REA_WORKSPACE_ROOT` | Carpetas que las herramientas pueden leer. |
| `REA_RESPONSE_MODE` | `compact` acorta las listas largas. |
| `REA_UPDATE_CHECK` | `1` activa los avisos de actualización; nada se instala solo. |
| `DBG_BRIDGE_TOKEN` | Token del transporte HTTP. |
| `REA_GHIDRA_DIR` · `REA_IDA_PATH` · `REA_FLOSS_BIN` · `REA_UPX_BIN` | Rutas de herramientas externas. |

</details>

## Documentos

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Changelog](../../../CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Verify](../../../docs/VERIFY.md) · [MCP](../../../docs/MCP-CONTRACTS.md) · [MIT](../../../LICENSE)

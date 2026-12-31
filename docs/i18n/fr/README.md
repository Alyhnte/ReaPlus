<div align="center">

<img src="../../../docs/assets/reaplus-demo.gif" alt="ReaPlus analyses notepad.exe: 16 offline tools in one call, then 328 tools on demand" width="100%">

# ReaPlus

**328 outils de rétro-ingénierie, de débogage en direct et d'analyse forensique pour votre agent IA.**

Pointez votre agent sur un binaire, une application mobile, une image de firmware ou un processus en cours.

[![npm](https://img.shields.io/npm/v/rea-plus?label=npm&style=flat-square&labelColor=1d1a16&color=b4430e)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?label=release&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?label=CI&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-b4430e?style=flat-square&labelColor=1d1a16&color=b4430e)](../../../LICENSE)

[English](../../../README.md) · [Türkçe](../../../docs/i18n/tr/README.md) · [Deutsch](../../../docs/i18n/de/README.md) · **Français** · [Español](../../../docs/i18n/es/README.md)

**★ S'il vous fait gagner un après-midi, offrez-lui une étoile** · [MP4](../../../docs/assets/reaplus-demo.mp4)

</div>

## Demandez à votre agent

> *"Examine cet exécutable et dis-moi si je peux l'ouvrir."*
>
> *"Quelles bibliothèques cet APK appelle-t-il depuis Java, et où ?"*
>
> *"Attache-toi à ce processus et montre ce qui écrit à cette adresse."*
>
> *"Construis une seule chronologie à partir de ces journaux et fichiers Prefetch."*

## Démarrage rapide

<img src="../../../docs/assets/reaplus-setup.gif" alt="Installing ReaPlus on a desktop: run the setup, check the config, ask the agent" width="100%">

Nécessite Node.js 26 ou plus récent.

```bash
npx -y rea-plus@1.0.1
```

Ajoutez-le à votre client MCP:

```json
{ "mcpServers": { "rea-plus": { "command": "npx", "args": ["-y", "rea-plus"] } } }
```

Ou laissez l'installation configurer le client :

```bash
npx -y -p rea-plus rea-plus-cli setup
```

<details>
<summary>Sans Node.js (le script l'installe) · Docker</summary>

```powershell
# Windows: télécharger, puis exécuter
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux: télécharger, puis exécuter
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker
docker run --rm -i ghcr.io/alyhnte/reaplus:latest
```

</details>

## Ce qu'il peut analyser

| Domaine | Contenu |
|---|---|
| Binaires natifs | PE, ELF, Mach-O, minidumps, packers, constantes cryptographiques, comparaison de correctifs |
| Débogage en direct | x64dbg, cdb, Frida, Radare2, mémoire des processus, projets Ghidra et JADX |
| Mobile | APK, DEX, IPA, Hermes, liaisons JNI, certificats, ADB |
| Code managé et web | .NET, IL2CPP, JavaScript, Electron, source maps, HAR, SQLite |
| Firmware et réseau | UEFI, SquashFS, MMIO, PCAP, empreintes TLS |
| Forensique et chaîne d'approvisionnement | EVTX, registre, Prefetch, YARA, Sigma, chronologies, OCI, fichiers de modèles ML |

Liste complète: [TOOLS.md](TOOLS.md)

## 🎬 Example Sessions

- [Ghidra](../../../docs/example-sessions/ghidra-analysis.md)
- [IDA Pro](../../../docs/example-sessions/ida-comparison.md)
- [Radare2](../../../docs/example-sessions/r2-triage.md)

## Sécurité

- Les outils statiques n'exécutent jamais la cible.
- Les écritures en direct exigent `confirm: true`.
- `REA_WORKSPACE_ROOT` limite les fichiers lisibles.
- stdio n'ouvre aucun port ; HTTP exige un jeton.

<details>
<summary>Réglages</summary>

| Variable | Rôle |
|---|---|
| `REA_TOOLSETS` | Outils listés : `moe` (défaut), `all`, `static`, `android`, `web`, `debug`, `dotnet`, `autopilot`, `minimal`. |
| `REA_WORKSPACE_ROOT` | Dossiers que les outils peuvent lire. |
| `REA_RESPONSE_MODE` | `compact` raccourcit les longues listes. |
| `REA_UPDATE_CHECK` | `1` active les avis de mise à jour ; rien n'est installé automatiquement. |
| `DBG_BRIDGE_TOKEN` | Jeton du transport HTTP. |
| `REA_GHIDRA_DIR` · `REA_IDA_PATH` · `REA_FLOSS_BIN` · `REA_UPX_BIN` | Chemins des outils externes. |

</details>

## Documents

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Changelog](../../../CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Verify](../../../docs/VERIFY.md) · [MCP](../../../docs/MCP-CONTRACTS.md) · [MIT](../../../LICENSE)

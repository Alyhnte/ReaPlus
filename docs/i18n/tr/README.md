<div align="center">

<img src="../../../docs/assets/reaplus-demo.gif" alt="ReaPlus analyses notepad.exe: 16 offline tools in one call, then 328 tools on demand" width="100%">

# ReaPlus

**Yapay zeka ajanınız için 328 tersine mühendislik, canlı hata ayıklama ve adli inceleme aracı.**

Ajanınızı bir çalıştırılabilir dosyaya, mobil uygulamaya, donanım yazılımına ya da çalışan bir sürece yöneltin.

[![npm](https://img.shields.io/npm/v/rea-plus?label=npm&style=flat-square&labelColor=1d1a16&color=b4430e)](https://www.npmjs.com/package/rea-plus)
[![Release](https://img.shields.io/github/v/release/Alyhnte/ReaPlus?label=release&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/Alyhnte/ReaPlus/ci.yml?label=CI&style=flat-square&labelColor=1d1a16&color=b4430e)](https://github.com/Alyhnte/ReaPlus/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-b4430e?style=flat-square&labelColor=1d1a16&color=b4430e)](../../../LICENSE)

[English](../../../README.md) · **Türkçe** · [Deutsch](../../../docs/i18n/de/README.md) · [Français](../../../docs/i18n/fr/README.md) · [Español](../../../docs/i18n/es/README.md)

**★ Bir öğleden sonranızı kurtarırsa yıldız verin** · [MP4](../../../docs/assets/reaplus-demo.mp4)

</div>

## Ajanınıza sorun

> *"Bu çalıştırılabilir dosyayı incele, açmak güvenli mi söyle."*
>
> *"Bu APK Java'dan hangi kütüphaneleri, nerede çağırıyor?"*
>
> *"Bu sürece bağlan ve şu adrese neyin yazdığını göster."*
>
> *"Bu olay günlükleri ve Prefetch dosyalarından tek bir zaman çizelgesi çıkar."*

## Hızlı başlangıç

<img src="../../../docs/assets/reaplus-setup.gif" alt="Installing ReaPlus on a desktop: run the setup, check the config, ask the agent" width="100%">

Node.js 26 veya üstü gerekir.

```bash
npx -y rea-plus@1.0.1
```

MCP istemcinize ekleyin:

```json
{ "mcpServers": { "rea-plus": { "command": "npx", "args": ["-y", "rea-plus"] } } }
```

Ya da kurulum istemcinizi ayarlasın:

```bash
npx -y -p rea-plus rea-plus-cli setup
```

<details>
<summary>Node.js yoksa (betik kurar) · Docker</summary>

```powershell
# Windows: önce indirin, sonra çalıştırın
irm https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.ps1 -OutFile setup.ps1
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

```bash
# macOS / Linux: önce indirin, sonra çalıştırın
curl -fsSL https://github.com/Alyhnte/ReaPlus/releases/latest/download/setup.sh -o setup.sh
sh setup.sh

# Docker
docker run --rm -i ghcr.io/alyhnte/reaplus:latest
```

</details>

## Neleri inceler

| Alan | Kapsam |
|---|---|
| Yerel ikili dosyalar | PE, ELF, Mach-O, minidump, paketleyiciler, kripto sabitleri, yama karşılaştırma |
| Canlı hata ayıklama | x64dbg, cdb, Frida, Radare2, süreç belleği, Ghidra ve JADX projeleri |
| Mobil | APK, DEX, IPA, Hermes, JNI eşleme, sertifikalar, ADB |
| Yönetilen kod ve web | .NET, IL2CPP, JavaScript, Electron, kaynak haritaları, HAR, SQLite |
| Donanım yazılımı ve ağ | UEFI, SquashFS, MMIO, PCAP, TLS parmak izleri |
| Adli inceleme ve tedarik zinciri | EVTX, kayıt defteri, Prefetch, YARA, Sigma, zaman çizelgeleri, OCI, ML model dosyaları |

Tam liste: [TOOLS.md](TOOLS.md)

## 🎬 Example Sessions

- [Ghidra](../../../docs/example-sessions/ghidra-analysis.md)
- [IDA Pro](../../../docs/example-sessions/ida-comparison.md)
- [Radare2](../../../docs/example-sessions/r2-triage.md)

## Güvenlik

- Statik araçlar hedefi asla çalıştırmaz.
- Canlı yazma işlemleri `confirm: true` ister.
- `REA_WORKSPACE_ROOT` okunabilecek dosyaları sınırlar.
- stdio ağ portu açmaz; HTTP erişim anahtarı ister.

<details>
<summary>Ayarlar</summary>

| Değişken | Görevi |
|---|---|
| `REA_TOOLSETS` | Listelenen araçlar: `moe` (varsayılan), `all`, `static`, `android`, `web`, `debug`, `dotnet`, `autopilot`, `minimal`. |
| `REA_WORKSPACE_ROOT` | Araçların okuyabileceği klasörler. |
| `REA_RESPONSE_MODE` | `compact` uzun listeleri kısaltır. |
| `REA_UPDATE_CHECK` | `1` güncelleme bildirimini açar; hiçbir şey kendiliğinden kurulmaz. |
| `DBG_BRIDGE_TOKEN` | HTTP erişim anahtarı. |
| `REA_GHIDRA_DIR` · `REA_IDA_PATH` · `REA_FLOSS_BIN` · `REA_UPX_BIN` | Harici araçların yolları. |

</details>

## Belgeler

[Releases](https://github.com/Alyhnte/ReaPlus/releases) · [Changelog](../../../CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Verify](../../../docs/VERIFY.md) · [MCP](../../../docs/MCP-CONTRACTS.md) · [MIT](../../../LICENSE)

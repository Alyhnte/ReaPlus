---
name: rea-plus
description: Reverse engineering, binary intelligence, forensics, firmware, mobile, Web3, and debugging MCP toolkit via ReaPlus.
---

# ReaPlus Antigravity Skill

Use the `rea-plus` MCP server for offline static analysis, binary triage, firmware unpacking/inspection, mobile manifest/backup/bugreport forensics, ML model auditing, Web3 bytecode analysis, and cross-platform debugging.

## Quick Triage Sequence

1. Start with `rea_investigate` on any unknown binary/artifact for format sniffing, entropy, hardening, packer detection, and recommended next tools.
2. For Windows binaries/crashes: `rea_pe_deep` (Authenticode + Load Config + Rich Header), `rea_packer_identify`, `rea_legacy_native_inspect`, `rea_minidump_inspect`, `rea_raw_bytes_inspect`.
3. For Android/Mobile: `rea_android_axml_inspect` (zero-Java AXML + `resources.arsc`), `rea_apk_signature`, `rea_android_forensics_inspect` (`.ab` backups & bugreports).
4. For Firmware & Hardware: `rea_firmware_fs_inspect` (SquashFS, cpio/initramfs, Intel IFD, Coreboot FMAP/CBFS, TRX, Zigbee/Matter OTA, FPGA bitstreams, Chromium `.pak`) and `rea_firmware_mmio_scan` (MMIO + CMSIS-SVD register mapping).
5. For Web3 & Game Archives: `rea_web3_deep_inspect` (Solana sBPF + EVM EIP-1167/ERC-1967/CBOR) and `rea_game_archive_inspect` (Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`).
6. Finish with `rea_evidence_bundle` and `rea_evidence_markdown` to produce a verified, redacted Markdown triage report.

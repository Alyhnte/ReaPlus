---
name: rea-plus
description: Reverse engineering, binary intelligence, forensics, firmware, mobile, Web3, and debugging MCP toolkit via ReaPlus.
---

# ReaPlus Antigravity Skill

Use the `rea-plus` MCP server for offline static analysis, binary triage, firmware unpacking/inspection, mobile manifest/backup/bugreport forensics, ML model auditing, Web3 bytecode analysis, and cross-platform debugging.

## Quick Triage Sequence

1. Start with `reaplus_investigate` on any unknown binary/artifact for format sniffing, entropy, hardening, packer detection, and recommended next tools.
2. For Windows binaries/crashes: `reaplus_pe_deep` (Authenticode + Load Config + Rich Header), `reaplus_packer_identify`, `reaplus_legacy_native_inspect`, `reaplus_minidump_inspect`, `reaplus_raw_bytes_inspect`.
3. For Android/Mobile: `reaplus_android_axml_inspect` (zero-Java AXML + `resources.arsc`), `reaplus_apk_signature`, `reaplus_android_forensics_inspect` (`.ab` backups & bugreports).
4. For Firmware & Hardware: `reaplus_firmware_fs_inspect` (SquashFS, cpio/initramfs, Intel IFD, Coreboot FMAP/CBFS, TRX, Zigbee/Matter OTA, FPGA bitstreams, Chromium `.pak`) and `reaplus_firmware_mmio_scan` (MMIO + CMSIS-SVD register mapping).
5. For Web3 & Game Archives: `reaplus_web3_deep_inspect` (Solana sBPF + EVM EIP-1167/ERC-1967/CBOR) and `reaplus_game_archive_inspect` (Unreal `.pak`, UnityFS/Addressables, PSP PBP/`PARAM.SFO`).
6. Finish with `reaplus_evidence_bundle` and `reaplus_evidence_markdown` to produce a verified, redacted Markdown triage report.

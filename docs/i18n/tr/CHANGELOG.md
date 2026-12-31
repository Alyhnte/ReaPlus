# Changelog — rea-plus

Tüm önemli değişiklikler bu dosyada tutulur. Format: Keep a Changelog + SemVer.
All notable changes are documented here (Türkçe özet + English detail).

## [1.0.1] - 2026-12-31

- `reaplus_autopilot` katalog imzalı Windows dosyalarına artık imzasız demiyor.
- `rea-plus-cli setup` artık İngilizce konuşuyor.

## [1.0.0] - 2026-12-31

- Tüm araçlar denetlenip onarıldı (296 → 328); Node.js 26 veya üstü gerekir. Ayrıntılar: [CHANGELOG](../../../CHANGELOG.md).

## [0.26.0] - 2026-12-30

- **Breaking:** every tool previously named `rea_*` is now `reaplus_*` (update client allow-lists and saved prompts).
- The memory program is now `reaplus-mem`; it gained typed value search, a module filter, re-checking of earlier hits and string extraction.

### Eklenenler
- `reaplus-mem` Rust programına dayanan sekiz bellek aracı (Windows), `288 → 296`: `reaplus_mem_regions`, `reaplus_mem_modules`, `reaplus_mem_read`, `reaplus_mem_scan`, `reaplus_mem_pointers`, `reaplus_mem_write`, `reaplus_mem_dump_info`, `reaplus_mem_dump_scan`.
- `reaplus_mem_write` yıkıcıdır, `onay: true` ister; sistem süreçlerini ve sunucunun kendisini reddeder. Token'sız HTTP'de hiçbir bellek aracı sunulmaz.
- İkili varsa `reaplus_minidump_inspect` dosyanın tamamından modül, iş parçacığı ve bölge bilgisini `details.rust` olarak ekler.
- İkili henüz pakette değil: `rust/reaplus-mem` içinde `cargo build --release` ile derleyin ya da `REA_MEM_PATH` verin.

## [0.25.1] - 2026-12-30

### Düzeltildi
- Sunucu, npm bin symlink'i üzerinden çalıştırılınca da başlıyor (Linux/macOS).
- CLI komutları `npx -y -p rea-plus rea-plus-cli` biçiminde.
- `setup.mjs` ve `setup.ps1` release'e ekleniyor; `setup.ps1` `irm | iex` ile çalışıyor.
- Homebrew, Scoop ve winget özetleri.

## [0.25.0] - 2026-12-24

### Eklendi
- **Apex RE Engine (5 yeni aktif RE aracı — 283 → 288):** `rea_capability_matrix` (CAPA-Lite ATT&CK), `rea_patch_diff` (sıfır-Ghidra opcode-normalized N-day patch diff), `rea_api_hash_emu` (400+ API hash + saf-TS x86/x64 mikro-emülatör), `rea_hook_yara_synth` (ImpHash/RichHash/256-bit FuzzyHash + self-test doğrulamalı YARA-X/Frida/x64dbg sentezleyici) ve `rea_protocol_infer` (bilinmeyen ikili protokol çıkarıcı -> Kaitai `.ksy` + Wireshark `.lua`).
- **Tam `morluto/rea` `v7.2.0` Parity + Sıçrama:** Saf-TS Hermes HBC (v74–v96+), stripped ELF `PT_DYNAMIC` + Linux `.ko`, `romfs`/ISO9660/Amiga Hunk, Supabase/BaaS JWT denetimi, saf-TS PNG diff, 16 istemcili `setup`, 175 Node + 43 Rust testi PASS (`542.2 B/araç`).

## [0.23.0] - 2026-12-17

- RE Workbench (4 pillars, 11 new tools -> 283 total): crypto constants, anti-analysis, string deobfuscator, Protobuf wire decoder, persistent SHA-256 Ghidra/JADX cache, RE Knowledge Base + Ghidra/IDA/x64dbg/r2 export, Pure-TS .NET CIL, JS/ASAR/VLQ, Android JNI map, PCAP/PCAPNG TCP streams + JA3.

## [0.22.1] - 2026-12-17

- Opt-in update checker (`REA_UPDATE_CHECK=1`), interactive setup opt-in prompt, and automatic GHCR `v*` Docker publishing.

## [0.22.0] - 2026-12-17

- **MoE-MCP & Zero-Loss Artifact Spillover (`REA_TOOLSETS=moe`, `rea_expert_gate`, `rea_expert_run`, `rea_artifact_query`):** 8 Shared Expert (7.3 KB) + 14 uzman havuzu ile 272 aracın tamamına sıfır kalite kaybıyla erişim; gerçek 10.8 MB APK testinde 47x daha az kümülatif MCP token (-%97.9) ve 60/60 kalite.
- **Otonom Triage & Ergonomi (`rea_autopilot`, `rea_route_intent`, `REA_TOOLSETS=autopilot`, `REA_RESPONSE_MODE=compact`):** 25+ senaryo, serbest-metin `goal`, otomatik parametre kurtarma, offline fallback `recovery`, semantik `discover_tools` ve 12 rehberli akış.
- **12 NextGen RE Aracı + Tier 3 Yükseltmeler:** Minidump, 20+ packer, legacy PE, ham hex/wildcard, Java'sız AXML/ARSC, .ab/bugreport, Markdown kanıt raporu, 8 firmware formatı + MMIO/SVD, Solana/EVM Web3, Unreal/Unity/PSP oyun arşivleri, Pro köprüler, PE Rich Header, ONNX/ORT, wheel boyut/ZIP artı baytları, BEAM LocT, Ghidra `FindTypeRefs.py`/`-processor`.
- **Doğrulama:** 272 araç / 269 outputSchema / 272 annotations (552.6 B/araç); `npm test` 171/171 PASS, `cargo test` 43/43 PASS.

## [0.21.0] - 2026-12-16

### Added

- 12 yeni sıfır-bağımlılıklı araç (**255 araç / 252 outputSchema / 255 annotations**): `rea_binary_hardening` (PE/ELF/Mach-O 0–100 skor), `rea_byte_entropy`, `rea_file_strings` (ASCII + UTF-16LE + sansürlü IOC), `rea_toolchain_identify` (16+ toolchain + Rust `cargo-auditable` + UniFFI), `rea_pe_deep`, `rea_elf_deep`, `rea_apk_signature` (v1/v2/v3/v3.1 + Janus), `rea_model_inspect` (GGUF/Safetensors/güvenli statik Pickle RCE denetimi), `rea_wheel_inspect` (`.whl` RECORD SHA-256 + PyInstaller), `rea_evtx_inspect`, `rea_yara_scan` (YARA-X / yerleşik YARA-Lite) ve salt-okunur `rea_sqlite_query`.
- Tek-import Ghidra toplu decompile (`DumpBatchDecompile.py`, 50× hızlanma), Node 24 `node:sqlite` tam şema, UTF-8 surrogate-safe `EvidenceStore`, zenginleştirilmiş süper-triage `rea_investigate`, 14 AI/IDE istemcili CLI `setup` sihirbazı.

### Fixed

- P0 & P1 güvenlik ve upstream bug parity: `fix/jadx-partial-errors` merge, Windows `cmd.exe`/ADB enjeksiyon kapıları, JEB SSRF, `REA_WORKSPACE_ROOT` kapıları, MCP-03/04/07, `addAbortListener`, 32-bit timer clamp, Frida/Process/Debugger sahiplik temizliği, Electron/IL2CPP/ELF64-BE/Mach-O/XAR/DEB/OCI/UEFI/DTB/SQLite/PCAP/Flutter/ReleaseExposure/JS/Browser/Cutter/Hopper/PDB düzeltmeleri.

### Updated

- `npm test` 169/169 PASS, `cargo test` 43/43 PASS; `docs/TOOLS.md`, `docs/EXAMPLES.md`, 5 dilde `docs/i18n/` ve `docs/site/` senkronize edildi.

## [0.20.0] - 2026-12-11

### Added

- Upstream parity waves 29-33: retained Evidence with detail/paging, `discover_tools` hot-cold catalog and tool families, typed failure envelope with terminal progress.
- New artifact readers: DEB/PKG, VSIX/OCI, UEFI/NVAR, console ROMs, audit logs, devicetree, UBI/DTBO/Image4 firmware images, GPU/BEAM/pyc/V8 headers, PE overlay/certificates/load-config, ELF notes/deps/unwind and Mach-O function starts.
- Web/Android parameter parity: ADB serial/scope/paging and `rea_adb_ls`, CDP `rea_browser_targets`, offline HAR retained summary/compare, Electron IPC, JS runtime observation and source-bundle compare, Android class/method views, JNI bindings and apktool locale paging.
- Session/PCAP/Flutter/JEB: bounded `rea_session_snapshot`, classic-pcap packet inventory with producer limits, Dart AOT f5 header and Flutter build identity, JEB unit inventory.
- Release exposure scan (credential names and home paths only; values never returned), analysis settings inspect/validate over the real env parsers, guided workflow descriptors, and PE-only Kuna engine selection.
- Ghidra signature/type/batch tooling and Kuna/Hex-Rays capability probes; application graph and obligation summary.

### Updated

- Tool surface is now 243 tools / 240 outputSchemas / 243 annotations. Schema budgets were raised only from measured bytes (tools/list and schema totals).
- `npm test` 166/166 PASS; docs, TOOL-COVERAGE and Pages synchronized.

## [0.19.0] - 2026-12-09

### Added

- Two dependency-free Rust crates: `rea-bounds` (PE/ELF byte bounds, optional JSON-stdio parity oracle via `REA_BOUNDS_BIN`) and `rea-supervise` (process-tree cleanup owner and outcome tags, `REA_SUPERVISE_BIN`) (`ac840d2`, `abb68e4`, `bf23d3c`).
- Typed process outcome tags: `kayıt.neden` reports `timeout`, `output_limit` or `signal`; clean and spawn-error exits stay untagged (`bf23d3c`).

### Fixed

- Wave 26-27 parser parity: PE import/RVA/CSTR bounds, JVM-vs-FAT admission and `arm64_32`, ELF in-header phdr rejection with bounded Go reads, WASM/EVM empty-vs-unknown, JS `exports` conditions/subpaths/directory main, indexed source maps and Electron fuse v2.
- Frida race timeouts clear their timers; cleanup ownership is kept until unload/detach/kill/remote-device removal succeeds, and secondary failures are reported. Cancellation and stale sessions retain their original causes.
- Process-tree cleanup is awaited before results settle; FridaPlus disposes late attach sessions and returns `engine_timeout` instead of flattening RPC timeouts into `capability_unsupported`.
- `session_close` keeps the registry entry until all teardown succeeds and reports aggregated `secondary_failures`; radare2 pipe close and timed-out command cleanup retain ownership.
- Snapshots keep successful thread/IP/memory reads as a partial checkpoint with `secondary_failures` when a later step fails.

### Updated

- Waves 26-28 closed with evidence in `docs/ROADMAP-NEXT.md`; parity plan and roadmap synced.
- Tool surface stays at 200 tools; `npm test` 139/139 PASS, `cargo test` 16/16 (8 per crate).

## [0.18.0] - 2026-12-06

### Added

- Unknown tool calls now return `isError:true` with `code:"unknown_tool"` and up to five close tool-name suggestions (`9ab8b3b`, `d8a55d1`).
- A pre-dispatch transport budget caps combined input elements at 1024 and rejects oversized inline JSON with `resource_constraint` before a handler runs (`1ade8d8`, `b0802d3`).
- `REA_MCP_OUTPUT_SCHEMA_PROFILE` (`off`, `compact`, `full`) makes `outputSchema` advertisement explicit; `full` keeps the published surface stable.
- Non-loopback HTTP binds require `MCP_ALLOWED_HOSTS`; `Host` headers are matched as exact DNS labels (`5b9f2ee`, `f427715`).
- Evidence verification failures are typed: `invalid_request` with field-level issues versus `integrity_mismatch` for digest or catalog drift (`5b9f2ee`, `f427715`).

### Fixed

- Async jobs now use one process-wide manager, so `rea_job_start` on one stateless HTTP server and `rea_job_status` on another see the same job (`9ab8b3b`, `d8a55d1`).
- A real physical failure is no longer demoted to `cancelled` when an abort signal is present; the cancellation is recorded separately.
- A completed `ok:true` result is retained when cancellation settles in the same tick or during finalization (`d8a55d1`).
- `REA_SESSION_TTL_MS` is wired into `SessionRegistry`; expired sessions are removed and `require()` raises `session_expired` (`9ab8b3b`).
- `Host: localhost` spoofing can no longer pass a non-loopback bind; loopback keeps the SDK Host/Origin validation.
- `rea_evidence_verify` no longer returns a bare `ok:false` for a wrong-shaped bundle.

### Updated

- Wave 25 is closed with evidence in `docs/ROADMAP-NEXT.md`; 52 upstream bug candidates were audited and the execution plan lives in `docs/UPSTREAM-PARITY-PLAN.md`.
- Surface stays 200 tools, 197 output schemas, 200 annotations, 2 resources and 7 prompts.
- Release visuals are committed under `docs/assets/releases/` and embedded in the GitHub release notes and README.
- Verification: `npm run typecheck` clean; `npm test` 122/122 PASS, 0 FAIL.

External gates unchanged: Frida live VM, self-hosted Windows runner, npm Trusted Publisher, and measured package hashes for this version after publish.
## [0.17.1] — 2026-11-25

### Düzeltildi

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` ve `rea_ttd_info` REAVM, REAFZ, REALDB ve REATD yürütür. Sürüm satırı okumaz (`94c721033953033f0d0221ec8ce380fdc605f04f`).

### Güncellendi

- `rea_aot_profile` PE içinde varsa COR20 başlığını okur. `rea_mips_psp_profile` ELF32 MIPS başlığını okur. `iskelet` true kalır (`94c721033953033f0d0221ec8ce380fdc605f04f`).

## [0.17.0] — 2026-11-25

### Eklendi

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` ve `rea_ttd_info` dış programın stdout çıktısını ayrıştırır. Program yoksa `capability_unsupported` döner (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

### Güncellendi

- Dört sonda yalnız `all` profilindedir. Yüzey 200 araç ve 197 outputSchema (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

## [0.16.0] — 2026-11-25

### Eklendi

- `rea_electron_fuses` Electron fuse sentinel'ini ve wire'ı okur. `rea_electron_window` BrowserWindow seçenek anahtarlarını sınıflar. `rea_apk_splits` taban ve split APK'ları ayırır. `rea_adb_pull` adb pull çalıştırır. `rea_sqlite_snapshot` veritabanı başlığını ve şema tablo adlarını okur (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

### Güncellendi

- Beş araç yalnız `all` profilindedir. Yüzey 196 araç ve 193 outputSchema (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

## [0.15.0] — 2026-11-25

### Eklendi

- JS yürüyüşü `.mts` ve `.cts` içerir. Paket çözümlemesi `main` öncesinde `exports` okur (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Düzeltildi

- `src/native-windows/addon.ts` canlı Win32 süreç adını, token bütünlüğünü ve bir dizin anlık görüntüsünü okur. Artık iskelet başarı döndürmez (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Güncellendi

- `rea_aot_profile` ve `rea_mips_psp_profile` `details.iskelet: true` bildirir. Yüzey 191 araç ve 188 outputSchema olarak kalır (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

## [0.14.0] — 2026-11-25

### Eklendi

- `rea_pwn_elf_layout` ELF program başlıklarını okur ve PIE, NX ve RELRO bildirir. `rea_pwn_gadgets` `ret`, `retn` veya `retf` ile biten 1-5 komutluk dizileri tutar (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Düzeltildi

- `rea_frida_api` hedef içinde artık `GetTickCount`, `CreateFileW` veya `CloseHandle` çağırmaz. Betik yalnız kancaları takar ve bekler (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).
- `sniff.test.mjs` varsayılan test şeridinde koşar. Canlı Frida ve Ghidra dosyaları dışarıda kalır (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Güncellendi

- `rea_pwn_elf_layout` artık bir outputSchema taşır. Yüzey 191 araç, 188 outputSchema ve 3 şemasız araçtır (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

## [0.13.1] — 2026-11-25

### Eklendi

- `tests/docs-english.test.mjs` GitHub'a bakan markdown allowlist'inde Türkçe düzyazıyı reddeder (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

### Güncellendi

- GitHub'a bakan belgeler İngilizcedir; yol haritası, kapsam boşlukları ve morluto karşılaştırması buna dahildir (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).
- Yol haritası tablosu şema bütçesi CI adımını, Pages dağıtım iş akışını, 7 prompt'u ve npm provenance'ı kaydeder (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

## [0.13.0] — 2026-10-20

Sürüm 0.13.0: dalga-13 + dalga-14 — sniff makine kimliği (PE ARMNT/ARM64,
ELF e_machine + Hexagon), plist tip-duyarlı kayıpsız değerler, JS CJS/require
çözümleme + cross-bundle ilişkiler, apktool sürüm gözlemi (advisory), raw m68k
Ghidra profili ve sürüm taşıyıcı senkronu (9 kontrol). Araç yüzeyi değişmedi
(191 araç · 187 outputSchema · 2 resource · 7 prompt, 6 dil). 107/107 test yeşil.

### Eklendi / Added

- `rea_sniff`: PE `makine` alanı ARMNT (`0x01c4`) ve ARM64 (`0xaa64`) için
  dolar; x86/x64 ve legacy ARM/Thumb/ARM64EC bilinçli kapsam dışı. ELF
  `e_machine` (LE/BE, ≥20B) 14 adla eşlenir; Hexagon (164) dahil.
- `rea_apple_plist`: tip duyarlı kayıpsız değer okuma (integer/real ham
  string korunur, XML entity çözülür) + `details.anahtarTipleri`.
- `rea_js_require` / `rea_js_export_shape`: relative + node_modules çözümü,
  CJS export şekli; `rea_js_bundle_diff` opsiyonel `mapA`/`mapB` ile
  `details.iliskiler {paylasilanKaynaklar, yalnizA, yalnizB}` (deterministik).
- `rea_apktool_info` / `rea_apktool_caps`: opsiyonel `surumGozlem {ham,
  sayisal?}` — yalnız gözlem, kanıt değil; ayrıştırılamayan satırda alan yok.
- Ghidra raw m68k dil profili (`GhidraRawProfil`, yüzey dışı saf modül).

### Düzeltildi / Fixed

- `analyze-js` CLI dizin-vs-dosya kapısı: dizin `index.js` sanılıp sessiz
  yürümüyor; net hata + exit kodu.
- Sürüm taşıyıcıları: README, i18n, site, CHANGELOG ve dist manifestleri
  version-sync testine bağlandı (9 kontrol); bayat 0.8.2/0.9.0/0.10.1
  değerleri temizlendi.
- README/TOOLS/ROADMAP durum satırları 6 dilde v0.13.0'a çekildi; tarihsel
  kayıtlar bilinçli olarak korundu.

### Altyapı / Internal

- Dalga 13–14 izole worktree + TDD; 4/4 branch merge; tam suite 107/107.

## [0.12.0] — 2026-10-18

Sürüm 0.12.0: dalga-11 — 4 görev şablonu prompt'u (3 → 7) + golden korpus
(5 gerçek gcc binary) + portable node bundle + CLI guard realpath fix +
docs/site/tool-reference senkronu (191 araç · 187 outputSchema ·
191 annotations · 2 resource · 7 prompt, 6 dil). 103/103 test yeşil.

### Eklendi / Added

- 4 görev şablonu prompt'u: `packer-triage`, `dotnet-malware-triage`,
  `android-triage`, `pe-crash-triage` (toplam 7 prompt; `docs/PROMPTS.md`
  10 numaralı bölüm, her birinde amaç + örnek çağrı + beklenen çıktı).
- Golden korpus: 5 gerçek gcc binary (PE32+/DLL/COFF obj) +
  `tests/corpus/HASHES.json` + deterministik derleme betiği + 16 yeni
  sdk-surface testi (fs 14, scan_repo 10/pe5).
- Portable node bundle: `scripts/portable-paketle.mjs` (Node'suz dağıtım;
  prod bağımlı kapanır kume, frida binding dosya olarak, MANIFEST +
  duman) + 7 test; `publish.yml` release-artifacts adımı `--zip` ile
  portable'i GitHub Release asset'i yapar (linux bundle; CI ubuntu).
- `docs/generate-tool-reference` CLI guard realpath fix: junction/gerçek
  yol ayrımı sessiz no-op değil (exit 0 + çıktı yoktu) +
  `tests/generate-tool-reference-cli.test.mjs` (gerçek yol + junction).

### Düzeltildi / Fixed

- Güncel özet satırları 6 dilde (TR/EN/DE/FR/ES + kök) 3 → 7 prompt:
  README, EXAMPLES, PROMPTS, ROADMAP; tarihsel v0.10.0/CERRADO
  satırları bilinçli olarak değişmedi (o dönemde doğruydu).
- TOOLS.md gerçek yüzeyle yeniden eşleşti (191/2/7) + site regen
  (5 dil × 7 sayfa).

## [0.11.0] — 2026-10-18

Sürüm 0.11.0: 5 dil i18n site + premium tema + örnek oturumlar + release
güveni. Araç yüzeyi değişmedi (191 araç + 2 resource + 3 prompt).
101/101 varsayılan test yeşil.

### Eklendi / Added

- 5 dil site (TR/EN/DE/FR/ES): `scripts/site-uret.mjs` i18n chrome +
  dil seçici; 5 dil × 7 sayfa = 35 HTML.
- Premium site teması (scroll-reveal + light/dark toggle).
- Örnek oturumlar (README "🎬 Örnek Oturumlar" + `docs/ornek-oturumlar/`:
  ghidra / ida / r2 — gerçek çıktı kanıtı, uydurma yok).
- npm publish provenance (OIDC `--provenance`) + `release-artifacts`
  job'u: CycloneDX SBOM otomatik GitHub Release asset'i olur.
- CONTRIBUTING 6 H2 bölüm + `bug-raporu` / `ozellik-istegi` issue
  formları (GitHub issue-form şeması).
- `site-uret.mjs --check` modu: 35 sayfa varlık/boyut/dil doğrulaması,
  bozuk dosyada `exit(1)`.

### Altyapı / Internal

- Dalga 6–10 izole worktree + TDD ile üretildi; tam küme kapıda yeşil.

## [0.10.2] — 2026-10-16

Sürüm 0.10.2: P2 dağıtım/kalite dalgaları + Mach-O derinliği + P3
araştırma notları. Araç yüzeyi değişmedi (191 araç + 2 resource +
3 prompt). 96/96 varsayılan test yeşil.

### Eklendi / Added

- Pages deploy workflow'u (`pages.yml`: main push → site-uret → deploy).
- Şema bütçesi CI adımı (200KB liste / 110KB şema / 600B ort).
- Hedefli fuzz harness (`scripts/fuzz-harness.mjs`: sınıflandırma + rapor
  + `docs/FUZZ.md`; ilk koşu 0 crash).
- Portable node bundle (`scripts/sea-portable.mjs` + `docs/SEA-DAGITIM.md`;
  SEA tek-exe 3 engel nedeniyle yok).
- P3 fizibilite notları (`docs/ARASTIRMA-*`: LLDB/TTD/angr BEKLE, ticari YAPMA).
- Katkı hunisi (CONTRIBUTING genişletme + good-first-issue formu).

### Düzeltildi / Fixed

- `rea_macho_objc` fat binary dilim çözümü (`arch` parametresi + dürüstlük
  merdiveni); IL2CPP v31+ çevrimdışı doğrulanamadığı için sınırlı-kip korundu.
- ROADMAP v0.10.1 senkronu (P1 kapanışlar işlendi).

## [0.10.1] — 2026-10-16

Sürüm 0.10.1: P1 kod maddeleri kapandı — ölü facade temizliği +
golden DEX fixture. Araç yüzeyi değişmedi (191 araç + 2 resource +
3 prompt). 92/92 varsayılan test yeşil.

### Düzeltildi / Fixed

- Ölü facade silindi: `probeCache`/`parallelProbe` davranışı
  `workerCache`'e taşındı (`ResultCache` TTL + `runProbes`);
  `tests/probe.test.mjs` `worker-cache.test.mjs` altına taşındı.
- Golden DEX fixture: `tests/corpus/mini.dex` (sentetik minimal DEX
  v035, deterministik üretim `scripts/dex-fixture-uret.mjs`) +
  `dex-golden` 7 test + HASHES girdisi.
- `RepoScan` `.dex → dex/jadx` eşlemesi eklendi.

## [0.10.0] — 2026-10-16

Sürüm 0.10.0: 4 yeni araç (187→191), serileştirme kuyruğu, worker-cache
bağlama, dağıtım hazırlığı (SEA fizibilite, manifestler, SBOM, sandbox),
kalıcı kalite (şema bütçesi, docs sitesi, prompt kütüphanesi, ObjC/IL2CPP/Go
derinliği). 187 `outputSchema`, 191 annotations. 91/91 varsayılan test yeşil.

### Eklendi / Added

- `rea_macho_objc/classdump`, `rea_il2cpp_methods`, `rea_go_buildinfo`.
- Tam serileştirme (`REA_SESSION_SERIALIZE=1`, zaman-damga kanıtlı).
- Worker-cache canlı bağlama (reposcan yolu, sayaç kanıtlı).
- SEA fizibilite raporu + pilot script; winget/scoop/homebrew manifestleri.
- SBOM (CycloneDX) + `docs/SANDBOX.md` (Hyper-V/VirtualBox).
- Şema bütçesi (ölçülü eşikler), docs sitesi (7 sayfa), `docs/PROMPTS.md`.

### Düzeltildi / Fixed

- POSIX jadx keşfi (PATH taraması + X_OK).
- Hopper POSIX benzerlik kapısı.
- cdb-async CI-Linux uyumu; korpus normalize.

### Henüz yapılmadı / Not yet done

- Frida canlı VM onayı; self-hosted Windows runner.
- Ölü facade silme (probe testi bağlılığı); P3 araştırma.

## [0.9.0] — 2026-10-15

Sürüm 0.9.0: 15 yeni araçla varsayılan yüzey 172→187 (30 conduit + 157 rea),
183 `outputSchema` + 187 annotations korunur, kurulum kolaylığı (`setup`
sihirbazı, `doctor --fix`) ve kalite platformu (parser fuzz smoke, HTTP e2e
varsayılanı, performans bütçeleri, örnek oturumlar + CONTRIBUTING) geldi.
86/86 varsayılan test yeşil.

### Eklendi / Added

- 15 yeni araç (172→187): `rea_go_funclines`, `rea_go_goresym`,
  `rea_il2cpp_metadata`, `rea_il2cpp_dump`, `rea_bindiff_fonksiyonlar`,
  `rea_bindiff_karsilastir`, `rea_flutter_snapshot`, `rea_flutter_blutter`,
  `rea_macho_info`, `rea_macho_loads`, `rea_macho_otool`, `rea_pcap_oku`,
  `rea_scan_repo_paralel`, `rea_android_dinamik_recete`,
  `rea_android_recete_dogrula`.
- `rea-plus-cli setup` sihirbazı (istemci algılama + config yazma) ve
  `doctor --fix` (onaylı kurulum önerisi/çalıştırması).
- Parser fuzz smoke (`scripts/fuzz-parsers.mjs` + `parser-fuzz.test.mjs`;
  tohumlar salt-okunur korpustan, yazma yalnız tmpdir'e).
- HTTP e2e varsayılan kulvara alındı (`tests/e2e.http.mjs`).
- Performans bütçeleri (`perf-budget.test.mjs`: tools/list + açılış).
- Örnek oturumlar (`docs/EXAMPLES.md` + `docs-examples.test.mjs`) ve
  `CONTRIBUTING.md` (korpus kuralları dahil).

### Düzeltildi / Fixed

- Hopper POSIX benzerlik kapısı: çalıştırılabilir bite/boyuta benzemeyen
  sahte dosya Hopper sayılmaz, dürüst `capability_unsupported` döner.
- cdb async CI-Linux dalı ve korpus satır-sonu normalizesi (0.8.2'den gelen
  düzeltmeler) 187-araç yüzeyinde regresyon testleriyle kilitlendi.

### Henüz yapılmadı / Not yet done

- Frida canlı VM onayı; self-hosted Windows runner.
- Tek dosya Windows exe (Node SEA); winget/scoop/homebrew manifesti; SBOM.
- P3 araştırma: LLDB motoru, WinDbg TTD, sembolik yürütme (angr/Triton).

## [0.8.2] — 2026-10-15

Sürüm 0.8.2: kalan şema kapsaması kapandı (168 `outputSchema`, 172 annotations,
sıfır işaretsiz), PDB indirici 172. araç olarak kaydedildi, oturum TTL ve
modern Roots MRTR geldi, progress genelleme + async whitelist 3'lüye çıktı.
Varsayılan yüzey 172 araç; opt-in: async +5 (177), kuyruk +1 (173). 72/72
varsayılan test yeşil (CI dahil).

### Eklendi / Added

- 20 conduit + `rea_pdb_indir` `outputSchema` (toplam 168); annotations 172/172.
- `rea_pdb_indir` kaydı (Microsoft symbol server, bütünlüklü, önbellekli, yalnız `all` profilinde).
- Oturum TTL (`REA_SESSION_TTL_MS`, varsayılan 30dk, 0=kapalı).
- Roots modern MRTR (`inputRequired`/`inputResponses`); `list_changed` legacy'de.
- Progress stage yardımcıları 2 ek araçta; async whitelist 3'lü.

### Düzeltildi / Fixed

- cdb-async testi CI-Linux uyumu (`engine_unavailable` dalı kabul edilir).
- Korpus hash satır-sonu normalizesi; `ornek.js` HASHES düzeltmesi.

### Henüz yapılmadı / Not yet done

- Frida canlı VM onayı; self-hosted Windows runner; kalıcı DEX korpusu.
- P2 dağıtım kolaylığı; analiz derinliği; P3 araştırma.

## [0.8.1] — 2026-10-14

Sürüm 0.8.1: motor sağlamlığı (oturum kuyruğu, Frida timeout, cdb async, x64dbg
provizyon), statik dürüstlük (browser scenario, FLIRT, Wasm/DWARF, PE/PDB),
davranış ve ölçek (syscall matrisi, tek-çağrı koşu, worker cache), kalıcı test
platformu (golden korpus, 147 outputSchema, progress genelleme). Varsayılan
yüzey 171 araç olarak korunur; tüm yenilikler opt-in veya dürüst-hata
iyileştirmesidir. 70/70 varsayılan test yeşil.

### Eklendi / Added

- Oturum FIFO kuyruğu (`REA_SESSION_QUEUE=1` opt-in, 32 derinlik, `session_queue_status` aracı; varsayılan 171 yüzey değişmez).
- Frida kurulum timeout'ları (attach 15sn/script 10sn/load 15sn, env override'lı, timeout'ta unload/detach temizlikli `engine_timeout`).
- cdb async pause + push olayları (event loop bloklanmaz, `pauseAsync` opt-in).
- x64dbg provizyonu (`reaX64dbgDoctor` + `reaX64dbgSetup`, idempotent, hash doğrulamalı).
- Browser scenario gerçek çalıştırma (adım kanıtlı, dry-run modlu, backendsizde `capability_unsupported`).
- Syscall numara matrisi + CreateFileW/RegSet profilleri.
- Tek-çağrı davranış koşusu (`BehaviorRun`: spawn+trace+capture, zorunlu timeout, crash dürüstlüğü).
- Worker cache (LRU-100, hash-anahtarlı, `REA_CACHE=0` baypas).
- Golden korpus manifesti (`tests/corpus/HASHES.json` + `verify-corpus.mjs`).
- Progress genelleme yardımcıları (`createStageProgress`, `onAbort`).
- 27 yeni `outputSchema` (toplam 147: 137 rea + 10 conduit).

### Düzeltildi / Fixed

- jadx `-jar` asılması: `-cp jadx.cli.JadxCLI` biçimine çevrildi; canlı APK kabulü geçti (`com.zb.test`, 7 izin, 5 sınıf, 2.2sn).
- FLIRT yanlış isimlendirmesi: açıklama ve sonuç `string-heuristic` + güven skoru taşır.
- WasmInfo çok-bayt LEB + DWARF v5/abbrev_offset/çoklu FORM (negatif boyut ve sahte boş özet bitti).
- PE `SizeOfOptionalHeader` + PeReader/PdbReader kopya kodu birleşti; PDB indirme (önbellekli, bütünlüklü).

### Henüz yapılmadı / Not yet done

- Frida canlı VM onayı; DEX kalıcı korpus (repo içi fixture); self-hosted Windows runner.
- Kalan 24 şemasız araç; progress genelleme (senkron handler'lar); trusted publisher OIDC + provenance.

## [0.8.0] — 2026-10-14

Sürüm 0.8.0: MCP protokol yüzeyi büyüdü (resources/prompts, toolsets, typed
outputs), güvenlik sınırları eklendi (workspace kökü, tokensiz HTTP, audit),
uzun işler için async job + progress pilotları geldi. Aşağıdakiler bu sürümün
durumunu anlatır; "Henüz yapılmadı" bölümündeki dış kapılar açıktır.
Release 0.8.0: bigger MCP surface, new security boundaries, async job and
progress pilots. External gates in "Not yet done" remain open.

### Eklendi / Added

- Araç referansı: derlenmiş sunucunun gerçek MCP yüzeyinden üretilen `docs/TOOLS.md`
  (171 araç + 2 resource + 3 prompt). README ve ROADMAP bu referansa bağlandı.
- MCP resources: statik, salt-okunur `rea-plus://server-info` ve
  `rea-plus://capabilities-safety` (env değeri, kişisel yol veya dosya içeriği açmaz).
- MCP prompts: yan etkisiz, yalnız metin üreten `packer-triage`,
  `dotnet-malware-triage` ve `android-triage` akışları.
- `REA_TOOLSETS` profilleri: tanımsız/boş/`all` = 171 araç; `minimal` = 8,
  `static` = 98, `android` = 27, `dotnet` = 20, `web` = 26, `debug` = 50.
  Virgüllü yazım birleşimdir; bilinmeyen/boş profil sessizce `all`'a düşmez,
  açılışta açık hata verir. Resources/prompts filtrelenmez.
- `REA_WORKSPACE_ROOT` çalışma kökü sınırı: tanımlıyken `rea_*` yol argümanları,
  conduit `open_target`/`debug_open` yolları ve kullanıcıya görünür türev yazmalar
  (`.unpacked`, `.extracted`, HAR çıktısı) kök içinde, realpath kanıtıyla doğrulanır;
  tanımsızken davranış değişmez. Operatör temp/cache yüzeyleri bilinçli istisnadır:
  browser artifacts dizini, Ghidra tmp proje/girdi dizinleri, hopper tmp istek
  dosyası ve apktool framework cache'i kök içine zorlanmaz.
- Tokensiz HTTP salt-okunur kipi: `DBG_BRIDGE_TOKEN` tanımsızken HTTP, uyarının
  yanında yalnız 44 araçlık, yol parametresi almayan salt-okunur allowlist'i
  kaydeder (sonuç `REA_TOOLSETS` ile kesişimdir). Token'lı HTTP ve stdio tam
  (veya toolset) yüzeyi korur. Yeni/listede olmayan araç tokensiz HTTP'de görünmez.
- `REA_AUDIT_LOG` (JSONL, iki transportta da): satır başına yalnız `ts`,
  `transport`, `tool`, `durationMs`, `isError`. Argüman, token, yol veya hedef
  içeriği asla yazılmaz; yazma hatası tek uyarıyla audit'i kapatır, sunucuyu çökertmez.
- HTTP sınırları: IP başına `REA_HTTP_RATE_LIMIT_PER_MIN` (varsayılan 120/dk) ve
  aktif istek tavanı `REA_HTTP_MAX_CONCURRENT` (varsayılan 16); aşımda `429`.
  Pozitif tam sayı olmayan değer sessiz varsayılana düşmez, açılış hatası verir.
- Tip güvenli çıktılar (kısmi taban): 147 araç `outputSchema` taşıyor, 169 araçta
  annotations var; metin JSON'u düz nesne olan sonuçlarda `structuredContent` aynı
  değeri taşır. Şema kümesi dışındaki araçlar şemasız metin JSON'u döner; araç
  başına durum `docs/TOOLS.md`'dedir. Şema kapsamı tüm 171 araca genişlemiş değildir.
- Async job pilotu: `REA_ASYNC_JOBS=1` açılınca 5 job aracı
  (`rea_job_start/status/result/cancel/list`) kaydolur; varsayılan yüzey 171
  araç olarak kalır, opt-in yüzey 176 araçtır. Kuyruk en fazla 2 eşzamanlı iş
  koşar, kayıtlar süreç-içidir ve whitelist bugün yalnız AbortSignal alan
  `rea_process_run` aracını içerir; çalışan işin iptali süreç ağacını öldürür.
- Roots pilotu: `REA_ROOTS=1` ve legacy stdio yolunda istemci kökleri çekilir;
  kökler `REA_WORKSPACE_ROOT` sınırını yalnız daraltabilir. Modern protokolün
  MRTR akışı ayrı iştir ve desteklenmiş gibi gösterilmez.
- Progress/iptal pilotu: `rea_process_run` ilk bildirimi beklemeden, sonrakileri
  en fazla yaklaşık 20/sn hızla gönderir; `notifications/cancelled` çocuk süreç
  ağacını öldürür. Diğer senkron handler'lar bu pilotun dışındadır.
- Yayın hazırlığı: Registry adı `io.github.Alyhnte/rea-plus` ve paket `mcpName`'i
  hazır; publish workflow'u yalnız elle tetiklenen, varsayılanı dry-run olan bir
  hazırlık olarak eklendi (gerçek yayın açık `PUBLISH` onayı ister).
- jadx köprüsü dürüstlüğü (kod tabanı): manifest paket/izin/aktivite ve sınıf FQCN
  çıkarımı gerçek ayrıştırmaya dayanıyor; canlı jadx koşusu bu girdinin kanıtı değildir.
- Frida ajanı exception davranışı (kod tabanı): kurulu slotun adresiyle eşleşmeyen
  exception artık breakpoint sanılıp yutulmuyor, `false` ile gerçek akışa bırakılıyor.

### Henüz yapılmadı / Not yet done

- npm yayını yapıldı: `rea-plus@0.8.0` registry'de, tüketici kurulumu
  (`npm install` + stdio `initialize`/`tools/list` = 171) doğrulandı. MCP Registry
  kaydı yapıldı: `io.github.Alyhnte/rea-plus` yayında (GHA + OIDC). Desteklenen
  kurulum `npx -y rea-plus` ve GHCR'dır.
- Frida canlı VM onayı tamamlanmış değildir; yukarıdaki Frida maddesi canlı kabul
  kanıtı sayılmaz.
- DEX golden APK kabul testi (canlı jadx + gerçek APK) tamamlanmış değildir;
  golden korpus kapısı açık durur.

## [0.7.4] — 2026-10-13

Dağıtım yaması: başkalarının kurulumu kolaylaştı; tüketiciyi kilitleyen bir paket
hatası düzeltildi. README baştan yazıldı (tek-tık kurulumlar, mimari diyagramı,
istemci matrisi), tam yol haritası `docs/ROADMAP.md`'de.

### Düzeltildi / Fixed

- Playwright artık opsiyonel ve tembel yükleniyor. Önceden `devDependencies`'teyken
  ürün kodu onu statik import ediyordu: paketi kuran herkes açılışta
  `ERR_MODULE_NOT_FOUND` alıyordu. Sunucu Playwright'sız açılır, tarayıcı araçları
  `capability_unsupported` döner. Tarayıcı için: `npm i playwright && npx playwright install chromium`.

### Eklendi / Added

- `prepare` scripti: git kurulumları (`npx -y github:Alyhnte/ReaPlus`) dist'i otomatik derler.
- Tek-tık kurulum bağlantıları (Cursor, VS Code) + istemci config örnekleri:
  Claude Desktop/Code, Cursor, VS Code, Windsurf, Codex, opencode (`configs/`).
- `Dockerfile` + GHCR workflow'u: release'lerde `ghcr.io/alyhnte/reaplus` imajı basılır.
- `smithery.yaml` registry metadata'sı; config örneklerindeki kişisel yollar temizlendi.
- Görsel README (rozetler, Mermaid mimari, env tablosu, güvenlik modeli) ve
  `docs/ROADMAP.md` (9 temalı, önceliklendirilmiş tam tablo).

## [0.7.3] — 2026-10-12

CI/taşınabilirlik yaması: varsayılan test kümesi artık yazar makinesi dışında da
(temiz Ubuntu CI, Node 20+22) yeşil. Aynı genelleme ürün koduna da uygulandı:
araç keşfi yalnız env + PATH, makineye özel sabit yol kalmadı.

### Düzeltildi / Fixed

- Test fixture'ları kişisel Temp yolları yerine repoda izlenen korpusu
  (`tests/corpus`, `import.meta.url` göreli) okuyor; `korpus-kur` yenilemeyi yalnız
  `REA_KORPUS_ELF`/`REA_KORPUS_PE` env'iyle yapıyor.
- Varlık yoklamaları `spawnSync`'in throw etmediğini hesaba katıyor (`r.error`/status):
  mitmdump olmayan makinede ürün ve test artık kapıyı doğru görüyor (13 sn'lik
  sahte proxy bekleyişi de kalktı).
- Araç yokluğunda testler ilkesel davranıyor: wabt/upx/ilspy/dnfile/Chromium yoksa
  `capability_unsupported` assert'i veya dürüst skip; UPX sürümü artık 5.2.1'e sabitli değil.
- Ürün araç keşfi genelleşti: `REA_UPX_BIN`, `REA_WABT_BIN`, `REA_AAPT2_BIN` + PATH;
  kişisel WinGet/`C:\tools` yolları kaldırıldı. .NET CIL python araması
  `python`/`python3`/`py` sırasını deniyor (Linux'ta genelde yalnız python3 olur).
- Ghidra proje dizini kişisel yol yerine `os.tmpdir()` altında; Ghidra testleri
  varsayılan kurulum yolu varsaymıyor (`REA_GHIDRA_DIR` zorunlu, canlı kulvar).
- CLI testleri node'u PATH'ten değil `process.execPath` ile çağırıyor.
- Test koşucusu CI tanısı için hata kuyruğunu daha uzun basıyor.

### Doğrulama / Verification

- Yerel: tam PATH ve araçsız (dar PATH) ortamda 43/43; farklı çalışma dizininden koşu da yeşil.
- CI: Ubuntu Node 20 + 22 yeşil (`fix/inceleme-duzeltmeleri` dalı ve main).

## [0.7.2] — 2026-10-12

Kapsamlı inceleme düzeltmeleri: kırık giriş/yayın yolları, hata zarfı, enjeksiyon
yüzeyleri, sahte `ok` sonuçları ve motor sağlamlığı. Ara sürümler (0.2.0–0.7.1)
için `docs/release-v*.md` dosyalarına bakın.

### Düzeltildi / Fixed

- `npm start` artık gerçek girişi (`dist/server.js`) çalıştırıyor; önceki hedef
  (`dist/facade/createReaPlusServer.js`) transport'suz bir fabrikaydı, sunucu hiç açılmazdı.
- `npm test` repo dışına işaret eden eski script yerine `scripts/run-tests.mjs` koşuyor;
  CI artık gerçekten varsayılan kümeyi çalıştırıyor (43 dosya).
- Hata zarfı: rea araçlarında `ok:false` sonuçları ve fırlayan hatalar artık MCP'ye
  `isError: true` ile gidiyor; başarı gibi raporlanma bitti.
- Build, çalışma zamanı dosyalarını da kopyalıyor (`frida-agent.js`, Ghidra `.py` scriptleri);
  yayın paketinde Frida motoru artık `engine_unavailable` vermiyor. `prepublishOnly` eklendi.
- Sürüm tek gerçeğe indi: `package.json`, `server.json`, `server.ts` hepsi 0.7.2.
- Cutter `decompile` yedeği analizsiz `pdf` koşup boş `ok` dönüyordu; artık `aaa;pdf`
  koşuyor, boş çıktı `capability_unsupported`.
- `korpus-kur` kişisel Temp kaynakları yoksa izlenen korpusu koruyor (CI'da çökmez);
  idempotentlik testi ölçümü ikinci koşuda yapıyor.

### Güvenlik / Security

- Adres girdileri şemada ve köprülerde doğrulanıyor (hex/sayı/sembol); r2/rizin
  komut enjeksiyonu (`;`, `!` kaçışı) kapatıldı.
- radare2 cmd.exe yolu meta karakterleri reddediyor; kapatma süreç ağacını öldürüyor
  (r2 torunu yetim kalmıyor).
- `rea_jeb_sorgu` varsayılanla yalnız loopback'e POST atabiliyor; uzak hedef
  `REA_JEB_ALLOW_REMOTE=1` ister, link-local/metadata hostları her durumda engelli.
- HTTP token'ı tanımsızsa sunucu açılışta yüksek sesle uyarıyor (auth devre dışı).

### Dürüstlük / Honesty

- `rea_dotnet_metadata` yalnız MZ'ye bakıp her PE'yi .NET sayıyordu; artık gerçek
  CLR dizini (DataDirectory[14]) kontrol ediliyor, dış okuyucu şart değil.
- `rea_pwn_elf_layout` sahte "kuyrukta" `ok`'su yerine `capability_unsupported` dönüyor.
- `stdout_sha256_kısa` artık gerçekten SHA-256 (önce FNV-1a'ydı); sahte PTY kanalı ve
  pipe/PTY karşılaştırması kaldırıldı — kanal dürüstçe `pipe`, compare kapıdan döner.
- `rea_net_capture` verilen localhost URL'i gerçekten hedefliyor; yem sunucu yalnız
  `data:` girdisinde kurulup özette belirtiliyor.

### Sağlamlık / Robustness

- Frida ajan RPC'leri (`callAgent`, `describe`) timeout'lu; başarısız inject yarım
  oturum bırakmıyor (detach + map temizliği).
- Re-open/re-attach eski hedefin checkpoint'larını temizliyor; rewind yanlış sürece
  geri yazamıyor.
- Eşzamanlı re-open yarışında üzerine yazılan oturumun debugger'ı yetim kalmıyor
  (x64dbg/cdb/frida).

### Testler / Tests

- Yeni: `tests/fixes-regression.test.mjs` (12 test) bu düzeltmeleri kilitliyor.
- Varsayılan küme: 43 dosya / 321 it yeşil. Canlı enjeksiyon/debug ve yerel Ghidra
  testleri `npm run test:live` altında (VM/CI), ana makinede toplu koşulmaz.

## [0.1.0] — 2026-10-12

İlk çalışır paket: conduit donduruldu, rea üzerine eklendi.

### Eklenen / Added

- `src/conduit-core`: conduit birebir, salt-okunur. Frozen 30 tool ismi
  (`health`, `session_open/close/list`, `events_pull`, `static_info`,
  `open/close_target`, `disassemble`, `get_cfg`, `xrefs`, `strings`, `dump`,
  `debug_open/attach/close/state/breakpoint/continue/step/pause/registers/
  callstack/memory/code/thread/plugin/time`, `explain`, `prerequisites`).
  Yeniden adlandırma yok; kural `toolNamespace.ts` ile kilitli.
- `src/facade`: 7 modül — `sessionRouter`, `toolNamespace`, `catalogMerge`,
  `createReaPlusServer`, `compactSchema`, `evidenceBundle`, `obligationLedger`.
  Prefix kuralı: rea kökenli her tool `rea_*` / `hopper_*` / `ghidra_*` /
  `jeb_*` / `evm_*` / `firmware_*` / `browser_*` / `adb_*`.
- `src/rea-domains`: 19 domain dosyası (9 klasör) — hopper, ghidra, ida, jeb,
  javascript (JsAnalyzer/ReconHarness/BinaryDiff), android (Jadx/Adb/Apktool),
  dotnet (ManagedInspector), wasm-evm (WasmEvmBridge/CrashTimeline/GoPwn/
  DosMips/NativeAot), firmware-browser (Firmware/Browser/ProcessCapture).
- `keccak`: `js-sha3` ile offline EVM selector — `transfer(address,uint256)`
  → `0xa9059cbb`, `approve(address,uint256)` → `0x095ea7b3`.
  WAT export taraması da offline, `wabt` yoksa `capability_unsupported`.
- Tool sayısı: 8 rea aracı → 33+ toplam hedef; bu sürümde runnable server
  30 conduit + 8 rea = 38 live tool sunar (8 -> 33 tool yol haritası kilitli).
  Birleşik katalog: 8 conduit + 9 rea = 17 girdi (`mergedCatalog()`, Cutter eklendi).
- Runnable server: `src/server.ts` → `dist/server.js` (bin: `rea-plus`).
  Transport: stdio (varsayılan) + `POST /mcp` ve `GET /health` (stateless,
  `DBG_BRIDGE_TOKEN` Bearer kapısı conduit ile aynı).
- Configs: `configs/claude-desktop`, `configs/cursor`, `configs/opencode`
  altında stdio + http JSON'ları (yer tutucu `<REA_PLUS_DIR>` açıklamalı).
- Tests: `tests/namespace.test.mjs` (prefix + collision kilidi) ve
  `tests/reaplus.smoke.mjs` (keccak seçiciler + frozen=30 + katalog=17).
  Çalıştırma: `node tests/namespace.test.mjs`, `node tests/reaplus.smoke.mjs`.
- Paket hijyeni: `server.json` (io.github.rea-plus), `LICENSE` (MIT 2026),
  `.gitignore`, `.npmrc`, CI workflow.

### Kurallar / Policy

- Eksik yetenek = stub yok, `capability_unsupported` + indirme önerisi.
- Canlı işler `confirm:true` ister. HTTP localhost doğrulaması açık.

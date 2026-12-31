# Changelog — rea-plus

Todos los cambios notables se guardan en este archivo. Formato: Keep a Changelog + SemVer.
All notable changes are documented here (resumen en español + English detail).

## [1.0.1] - 2026-12-31

- `reaplus_autopilot` ya no marca como sin firma los archivos de Windows firmados por catálogo.
- `rea-plus-cli setup` ahora habla inglés.

## [1.0.0] - 2026-12-31

- Todas las herramientas revisadas y reparadas (296 → 328); se requiere Node.js 26 o superior. Detalles: [CHANGELOG](../../../CHANGELOG.md).

## [0.26.0] - 2026-12-30

- **Breaking:** every tool previously named `rea_*` is now `reaplus_*` (update client allow-lists and saved prompts).
- The memory program is now `reaplus-mem`; it gained typed value search, a module filter, re-checking of earlier hits and string extraction.

### Añadido
- Ocho herramientas de memoria basadas en el programa Rust `reaplus-mem` (Windows), `288 → 296`: `reaplus_mem_regions`, `reaplus_mem_modules`, `reaplus_mem_read`, `reaplus_mem_scan`, `reaplus_mem_pointers`, `reaplus_mem_write`, `reaplus_mem_dump_info`, `reaplus_mem_dump_scan`.
- `reaplus_mem_write` es destructiva, exige `onay: true` y rechaza los procesos del sistema y el propio servidor; sin token, HTTP no ofrece ninguna herramienta de memoria.
- Si el binario está presente, `reaplus_minidump_inspect` añade módulos, hilos y regiones del archivo completo en `details.rust`.
- El binario aún no va en el paquete: compílelo con `cargo build --release` en `rust/reaplus-mem` o defina `REA_MEM_PATH`.

## [0.25.1] - 2026-12-30

### Corregido
- El servidor arranca también a través de un enlace simbólico de npm (Linux/macOS).
- Los comandos CLI usan `npx -y -p rea-plus rea-plus-cli`.
- `setup.mjs` y `setup.ps1` se adjuntan a las versiones; `setup.ps1` funciona con `irm | iex`.
- Sumas de verificación de Homebrew, Scoop y winget.

## [0.25.0] - 2026-12-24

### Añadido
- **Apex RE Engine (5 nuevas herramientas RE activas — 283 → 288):** `rea_capability_matrix` (CAPA-Lite ATT&CK), `rea_patch_diff` (Patch Diff N-Day sin Ghidra), `rea_api_hash_emu` (400+ hashes API + micro-emulador x86/x64 Pure-TS), `rea_hook_yara_synth` (ImpHash/FuzzyHash + YARA-X/Frida/x64dbg autoverificado) y `rea_protocol_infer` (Kaitai `.ksy` + Wireshark `.lua`).
- **Paridad completa `morluto/rea` `v7.2.0` + mejoras:** Hermes HBC (v74–v96+) Pure-TS, ELF stripped `PT_DYNAMIC` + `.ko`, `romfs`/ISO9660/Amiga Hunk, auditoría JWT Supabase/BaaS, diff PNG Pure-TS, `setup` 16 clientes, 175 tests Node + 43 Rust PASS (`542.2 B/herramienta`).

## [0.23.0] - 2026-12-17

- RE Workbench (4 pillars, 11 new tools -> 283 total): crypto constants, anti-analysis, string deobfuscator, Protobuf wire decoder, persistent SHA-256 Ghidra/JADX cache, RE Knowledge Base + Ghidra/IDA/x64dbg/r2 export, Pure-TS .NET CIL, JS/ASAR/VLQ, Android JNI map, PCAP/PCAPNG TCP streams + JA3.

## [0.22.1] - 2026-12-17

- Opt-in update checker (`REA_UPDATE_CHECK=1`), interactive setup opt-in prompt, and automatic GHCR `v*` Docker publishing.

## [0.22.0] - 2026-12-17

- **MoE-MCP & Zero-Loss Artifact Spillover (`REA_TOOLSETS=moe`, `rea_expert_gate`, `rea_expert_run`, `rea_artifact_query`):** 8 Shared Experts (7,3 KB) + 14 expertos de dominio para las 272 herramientas; benchmark real APK 10,8 MB: 47x menos tokens MCP acumulados (-97,9 %) con 60/60 de calidad.
- **Triaje autonomo y ergonomia (`rea_autopilot`, `rea_route_intent`, `REA_TOOLSETS=autopilot`, `REA_RESPONSE_MODE=compact`):** 25+ escenarios, `goal` libre, normalizacion de parametros, `recovery` sin conexion, `discover_tools` semantico, 12 flujos.
- **12 herramientas NextGen + mejoras Tier 3:** Minidump, 20+ packers, PE legacy, hex/wildcard, AXML/ARSC sin Java, .ab/bugreport, informe Markdown, 8 formatos de firmware + MMIO/SVD, Web3, archivos de juegos, PE Rich Header, ONNX/ORT, BEAM LocT, Ghidra `FindTypeRefs.py`.
- **Verificacion:** 272 herramientas / 269 outputSchemas / 272 annotations (552,6 B/herramienta); `npm test` 171/171 PASS, `cargo test` 43/43 PASS.

## [0.21.0] - 2026-12-16

### Added

- 12 nuevas herramientas (**255 herramientas / 252 outputSchemas / 255 anotaciones**): `rea_binary_hardening`, `rea_byte_entropy`, `rea_file_strings`, `rea_toolchain_identify` (16+ toolchains + Rust `cargo-auditable` + UniFFI), `rea_pe_deep`, `rea_elf_deep`, `rea_apk_signature` (v1–v3.1), `rea_model_inspect` (GGUF/Safetensors/Pickle estático), `rea_wheel_inspect` (RECORD SHA-256 + PyInstaller), `rea_evtx_inspect`, `rea_yara_scan` (YARA-X / YARA-Lite) y `rea_sqlite_query`.
- Descompilación por lotes Ghidra 50× más rápida (`DumpBatchDecompile.py`), esquema `node:sqlite`, `EvidenceStore`, super-triaje `rea_investigate` y 14 clientes `setup`.

### Fixed

- Correcciones completas de seguridad P0/P1 y paridad upstream (inyección `cmd.exe`/ADB, SSRF JEB, `REA_WORKSPACE_ROOT`, MCP-03/04/07, temporizadores/abort/limpieza, Electron/IL2CPP/ELF64-BE/Mach-O/XAR/DEB/OCI/SQLite/PCAP/Flutter/JS).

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

### Corregido

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` y `rea_ttd_info` ejecutan REAVM, REAFZ, REALDB y REATD. Ya no leen una línea de versión (`94c721033953033f0d0221ec8ce380fdc605f04f`).

### Actualizado

- `rea_aot_profile` lee una cabecera COR20 cuando el PE la tiene. `rea_mips_psp_profile` lee una cabecera ELF32 MIPS. `iskelet` sigue en true (`94c721033953033f0d0221ec8ce380fdc605f04f`).

## [0.17.0] — 2026-11-25

### Añadido

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` y `rea_ttd_info` analizan la stdout del programa externo. Un programa ausente devuelve `capability_unsupported` (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

### Actualizado

- Las cuatro sondas están solo en el perfil `all`. La superficie es de 200 herramientas y 197 outputSchema (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

## [0.16.0] — 2026-11-25

### Añadido

- `rea_electron_fuses` lee el sentinel de fuse de Electron y el wire. `rea_electron_window` clasifica las claves de opciones de BrowserWindow. `rea_apk_splits` separa los APK base y los split. `rea_adb_pull` ejecuta adb pull. `rea_sqlite_snapshot` lee la cabecera de la base y los nombres de tablas del esquema (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

### Actualizado

- Las cinco herramientas están solo en el perfil `all`. La superficie es de 196 herramientas y 193 outputSchema (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

## [0.15.0] — 2026-11-25

### Añadido

- El recorrido JS incluye `.mts` y `.cts`. La resolución de paquetes lee `exports` antes de `main` (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Corregido

- `src/native-windows/addon.ts` lee el nombre del proceso Win32 en vivo, la integridad del token y una instantánea de directorio. Ya no devuelve un éxito iskelet (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Actualizado

- `rea_aot_profile` y `rea_mips_psp_profile` declaran `details.iskelet: true`. La superficie sigue en 191 herramientas y 188 outputSchema (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

## [0.14.0] — 2026-11-25

### Añadido

- `rea_pwn_elf_layout` lee las cabeceras de programa ELF e informa PIE, NX y RELRO. `rea_pwn_gadgets` conserva secuencias de 1 a 5 instrucciones que terminan en `ret`, `retn` o `retf` (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Corregido

- `rea_frida_api` ya no llama a `GetTickCount`, `CreateFileW` ni `CloseHandle` dentro del objetivo. El script solo engancha hooks y espera (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).
- `sniff.test.mjs` corre en el carril de pruebas por defecto. Los archivos Frida y Ghidra en vivo siguen excluidos (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Actualizado

- `rea_pwn_elf_layout` ahora tiene un outputSchema. La superficie es de 191 herramientas, 188 outputSchema y 3 herramientas sin esquema (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

## [0.13.1] — 2026-11-25

### Añadido

- `tests/docs-english.test.mjs` rechaza la prosa turca en la allowlist de markdown orientada a GitHub (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

### Actualizado

- La documentación orientada a GitHub está en inglés, incluida la hoja de ruta, las lagunas de cobertura y la comparación morluto (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).
- La tabla de la hoja de ruta registra el paso de CI del presupuesto de esquema, el workflow de despliegue de Pages, 7 prompts y la procedencia npm (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

## [0.13.0] — 2026-10-20

Versión 0.13.0: dalga-13 + dalga-14 — identidad de máquina en sniff (PE
ARMNT/ARM64, ELF e_machine + Hexagon), valores plist sin pérdida con tipos,
resolución JS CJS/require + relaciones cross-bundle, observación de versión de
apktool (advisory), perfil Ghidra raw m68k y sincronía de portadores de versión
(9 comprobaciones). Superficie de herramientas sin cambios (191 herramientas ·
187 outputSchema · 2 resources · 7 prompts, 6 idiomas). 107/107 pruebas en
verde.

### Añadido / Added

- `rea_sniff`: el campo PE `makine` informa ARMNT (`0x01c4`) y ARM64
  (`0xaa64`); x86/x64 y legacy ARM/Thumb/ARM64EC quedan deliberadamente fuera
  de alcance. ELF `e_machine` (LE/BE, ≥20B) se mapea a 14 nombres, incluido
  Hexagon (164).
- `rea_apple_plist`: lectura sin pérdida con tipos (se conservan cadenas
  raw de integer/real, se decodifican entidades XML) + `details.anahtarTipleri`.
- `rea_js_require` / `rea_js_export_shape`: resolución relative +
  node_modules, forma de export CJS; `rea_js_bundle_diff` con `mapA`/`mapB`
  opcionales añade `details.iliskiler {paylasilanKaynaklar, yalnizA,
  yalnizB}` (determinista).
- `rea_apktool_info` / `rea_apktool_caps`: `surumGozlem {ham, sayisal?}`
  opcional — solo observación, no evidencia; ausente si la línea no se puede
  analizar.
- Perfil de lenguaje Ghidra raw m68k (`GhidraRawProfil`, módulo puro fuera de
  la superficie).

### Corregido / Fixed

- Guard CLI de `analyze-js` directorio-vs-archivo: un directorio ya no se
  trata como `index.js` ni se recorre en silencio; error claro + código de
  salida.
- Portadores de versión: README, i18n, site, CHANGELOG y manifiestos dist
  cubiertos por version-sync (9 comprobaciones); valores obsoletos
  0.8.2/0.9.0/0.10.1 eliminados.
- Líneas de estado README/TOOLS/ROADMAP actualizadas a v0.13.0 en 6 idiomas;
  registros históricos intactos a propósito.

### Interno

- Oleadas 13–14 en worktrees aislados + TDD; 4/4 ramas fusionadas; suite
  completa 107/107.

## [0.12.0] — 2026-10-18

Versión 0.12.0: dalga-11 — 4 prompts de plantillas de tarea (3 → 7) +
corpus golden (5 binarios gcc reales) + portable node bundle + corrección
realpath del guard CLI + sincronía docs/site/tool-reference (191
herramientas · 187 outputSchema · 191 annotations · 2 recursos ·
7 prompts, 6 idiomas). 103/103 pruebas en verde.

### Añadido / Added

- 4 prompts de plantillas de tarea: `packer-triage`,
  `dotnet-malware-triage`, `android-triage`, `pe-crash-triage`
  (7 prompts en total; `docs/PROMPTS.md` con 10 secciones numeradas,
  cada una con propósito + llamada de ejemplo + salida esperada).
- Corpus golden: 5 binarios gcc reales (PE32+/DLL/COFF obj) +
  `tests/corpus/HASHES.json` + script de reconstrucción determinista +
  16 nuevas pruebas sdk-surface (fs 14, scan_repo 10/pe5).
- Portable node bundle: `scripts/portable-paketle.mjs` (distribución sin
  Node; cierre de deps de producción, frida binding transportado como
  archivo, MANIFEST + humo) + 7 pruebas; `publish.yml` release-artifacts
  sube el zip portable como asset de release de GitHub (bundle linux; CI
  ubuntu).
- Corrección realpath del guard CLI de `generate-tool-reference.mjs`:
  junction vs ruta real ya no es un no-op silencioso (exit 0, sin
  salida) + `tests/generate-tool-reference-cli.test.mjs`.

### Corregido / Fixed

- Líneas de resumen actuales ahora «7 prompts» en 6 idiomas
  (TR/EN/DE/FR/ES + raíz): README, EXAMPLES, PROMPTS, ROADMAP;
  líneas históricas v0.10.0/CERRADO intactas a propósito (eran ciertas
  entonces).
- TOOLS.md volvió a igualar la superficie real (191/2/7) + regeneración
  del sitio (5 idiomas × 7 páginas).

## [0.11.0] — 2026-10-18

Versión 0.11.0: sitio i18n de 5 idiomas + tema premium + sesiones de
ejemplo + procedencia de publicación. Superficie de herramientas sin
cambios (191 herramientas + 2 recursos + 3 prompts). 101/101 pruebas
predeterminadas en verde.

### Añadido / Added

- Sitio de 5 idiomas (TR/EN/DE/FR/ES): `scripts/site-uret.mjs` con
  chrome i18n + selector de idioma; 5 idiomas × 7 páginas = 35 HTML.
- Tema premium del sitio (scroll-reveal + conmutador claro/oscuro).
- Sesiones de ejemplo (README "🎬 Örnek Oturumlar" +
  `docs/ornek-oturumlar/`: ghidra / ida / r2 — pruebas de salida
  reales, nada inventado).
- Procedencia de publicación npm (OIDC `--provenance`) + job
  `release-artifacts`: el SBOM CycloneDX se convierte en un asset
  automático de la release de GitHub.
- CONTRIBUTING dividido en 6 secciones H2 + formularios de issues
  `bug-raporu` / `ozellik-istegi` (esquema GitHub issue form).
- Modo `site-uret.mjs --check`: validación de presencia/tamaño/idioma
  de 35 páginas, `exit(1)` en archivo roto.

### Interno

- Oleadas 6–10 construidas en worktrees aislados con TDD; la suite
  completa está verde en la puerta.

## [0.10.2] — 2026-10-16

Versión 0.10.2: oleadas P2 de distribución/calidad + profundidad Mach-O + notas de
investigación P3. Superficie de herramientas sin cambios (191 herramientas + 2 recursos +
3 prompts). 96/96 pruebas por defecto en verde.

### Añadido / Added

- Workflow de despliegue Pages (`pages.yml`: push a main → site-uret → deploy).
- Paso CI de presupuesto de esquema (200KB lista / 110KB esquema / 600B media).
- Harness de fuzz dirigido (`scripts/fuzz-harness.mjs`: clasificación + informe
  + `docs/FUZZ.md`; primera ejecución 0 crash).
- Bundle node portable (`scripts/sea-portable.mjs` + `docs/SEA-DAGITIM.md`;
  sin SEA de un exe por 3 bloqueos).
- Notas de factibilidad P3 (`docs/ARASTIRMA-*`: LLDB/TTD/angr ESPERAR, comercial NO HACER).
- Embudo de contribución (ampliación de CONTRIBUTING + formulario good-first-issue).

### Corregido / Fixed

- Resolución de slice en fat binary de `rea_macho_objc` (parámetro `arch` + escalera de
  honestidad); modo limitado preservado porque IL2CPP v31+ no se pudo verificar offline.
- Sincronización ROADMAP v0.10.1 (cierres P1 procesados).

## [0.10.1] — 2026-10-16

Versión 0.10.1: puntos de código P1 cerrados — limpieza de facade muerta +
fixture DEX dorado. Superficie de herramientas sin cambios (191 herramientas + 2 recursos +
3 prompts). 92/92 pruebas por defecto en verde.

### Corregido / Fixed

- Facade muerta eliminada: comportamiento `probeCache`/`parallelProbe` movido a
  `workerCache` (`ResultCache` TTL + `runProbes`);
  `tests/probe.test.mjs` movido bajo `worker-cache.test.mjs`.
- Fixture DEX dorado: `tests/corpus/mini.dex` (DEX mínimo sintético v035,
  generación determinista `scripts/dex-fixture-uret.mjs`) +
  7 pruebas `dex-golden` + entrada HASHES.
- Asignación `RepoScan` `.dex → dex/jadx` añadida.

## [0.10.0] — 2026-10-16

Versión 0.10.0: 4 herramientas nuevas (187→191), cola de serialización, enlace de
worker-cache, preparación de distribución (factibilidad SEA, manifiestos, SBOM, sandbox),
calidad permanente (presupuesto de esquema, sitio de docs, biblioteca de prompts, profundidad
ObjC/IL2CPP/Go). 187 `outputSchema`, 191 annotations. 91/91 pruebas por defecto en verde.

### Añadido / Added

- `rea_macho_objc/classdump`, `rea_il2cpp_methods`, `rea_go_buildinfo`.
- Serialización total (`REA_SESSION_SERIALIZE=1`, probada con marca de tiempo).
- Enlace en vivo de worker-cache (ruta reposcan, probada por contador).
- Informe de factibilidad SEA + script piloto; manifiestos winget/scoop/homebrew.
- SBOM (CycloneDX) + `docs/SANDBOX.md` (Hyper-V/VirtualBox).
- Presupuesto de esquema (umbrales medidos), sitio de docs (7 páginas), `docs/PROMPTS.md`.

### Corregido / Fixed

- Descubrimiento jadx POSIX (barrido PATH + X_OK).
- Puerta de similitud Hopper POSIX.
- Compatibilidad cdb-async con CI-Linux; corpus normalizado.

### Aún no hecho / Not yet done

- Confirmación de Frida en VM en vivo; runner Windows autoalojado.
- Borrado de facade muerta (dependencia de prueba probe); investigación P3.

## [0.9.0] — 2026-10-15

Versión 0.9.0: superficie por defecto de 172→187 con 15 herramientas nuevas (30 conduit + 157 rea),
183 `outputSchema` + 187 annotations preservados, facilidad de instalación (asistente `setup`,
`doctor --fix`) y plataforma de calidad (fuzz smoke del analizador, e2e HTTP por
defecto, presupuestos de rendimiento, sesiones de ejemplo + CONTRIBUTING). 86/86
pruebas por defecto en verde.

### Añadido / Added

- 15 herramientas nuevas (172→187): `rea_go_funclines`, `rea_go_goresym`,
  `rea_il2cpp_metadata`, `rea_il2cpp_dump`, `rea_bindiff_fonksiyonlar`,
  `rea_bindiff_karsilastir`, `rea_flutter_snapshot`, `rea_flutter_blutter`,
  `rea_macho_info`, `rea_macho_loads`, `rea_macho_otool`, `rea_pcap_oku`,
  `rea_scan_repo_paralel`, `rea_android_dinamik_recete`,
  `rea_android_recete_dogrula`.
- Asistente `rea-plus-cli setup` (detección de clientes + escritura de config) y
  `doctor --fix` (sugerencia/ejecución de instalación confirmada).
- Fuzz smoke del analizador (`scripts/fuzz-parsers.mjs` + `parser-fuzz.test.mjs`;
  semillas del corpus de solo lectura, escritura solo a tmpdir).
- E2E HTTP movido al carril por defecto (`tests/e2e.http.mjs`).
- Presupuestos de rendimiento (`perf-budget.test.mjs`: tools/list + arranque).
- Sesiones de ejemplo (`docs/EXAMPLES.md` + `docs-examples.test.mjs`) y
  `CONTRIBUTING.md` (incluidas reglas del corpus).

### Corregido / Fixed

- Puerta de similitud Hopper POSIX: un archivo falso que no se parece en bit/tamaño ejecutable
  no cuenta como Hopper, devuelve un honesto `capability_unsupported`.
- Rama cdb async CI-Linux y normalización de fin de línea del corpus (correcciones heredadas de
  0.8.2) fijadas con pruebas de regresión en la superficie de 187 herramientas.

### Aún no hecho / Not yet done

- Confirmación de Frida en VM en vivo; runner Windows autoalojado.
- EXE Windows de un archivo (Node SEA); manifiestos winget/scoop/homebrew; SBOM.
- Investigación P3: motor LLDB, WinDbg TTD, ejecución simbólica (angr/Triton).

## [0.8.2] — 2026-10-15

Versión 0.8.2: cobertura de esquema restante cerrada (168 `outputSchema`, 172 annotations,
cero sin marcar), descargador PDB registrado como herramienta 172, TTL de sesión y
Roots moderno MRTR, generalización de progress + whitelist asíncrona triple.
Superficie por defecto 172 herramientas; opt-in: async +5 (177), cola +1 (173). 72/72
pruebas por defecto en verde (CI incluido).

### Añadido / Added

- 20 conduit + `rea_pdb_indir` con `outputSchema` (total 168); annotations 172/172.
- Registro `rea_pdb_indir` (servidor de símbolos Microsoft, con integridad, con caché, solo en perfil `all`).
- TTL de sesión (`REA_SESSION_TTL_MS`, 30 min por defecto, 0=desactivado).
- Roots moderno MRTR (`inputRequired`/`inputResponses`); `list_changed` en legacy.
- Ayudantes de etapa de progress en 2 herramientas más; whitelist asíncrona triple.

### Corregido / Fixed

- Compatibilidad CI-Linux de la prueba cdb-async (se acepta la rama `engine_unavailable`).
- Normalización de fin de línea de hash del corpus; corrección HASHES de `ornek.js`.

### Aún no hecho / Not yet done

- Confirmación de Frida en VM en vivo; runner Windows autoalojado; corpus DEX permanente.
- Facilidad de distribución P2; profundidad de análisis; investigación P3.

## [0.8.1] — 2026-10-14

Versión 0.8.1: robustez de motores (cola de sesiones, timeout Frida, cdb async, provisión
x64dbg), honestidad estática (escenario de navegador, FLIRT, Wasm/DWARF, PE/PDB),
comportamiento y escala (matriz de syscalls, ejecución en una llamada, caché de workers), plataforma de pruebas
permanente (corpus dorado, 147 outputSchema, generalización de progress). Superficie por
defecto preservada en 171 herramientas; toda novedad es opt-in o mejora de error honesto.
70/70 pruebas por defecto en verde.

### Añadido / Added

- Cola de sesiones FIFO (`REA_SESSION_QUEUE=1` opt-in, profundidad 32, herramienta `session_queue_status`; superficie 171 por defecto sin cambios).
- Timeouts de instalación de Frida (attach 15 s/script 10 s/load 15 s, con override por env, `engine_timeout` con limpieza unload/detach ante timeout).
- Pause asíncrono + eventos push de cdb (el event loop no se bloquea, `pauseAsync` opt-in).
- Provisión x64dbg (`reaX64dbgDoctor` + `reaX64dbgSetup`, idempotente, con verificación de hash).
- Ejecución real de escenario de navegador (con evidencia por paso, modo dry-run, `capability_unsupported` sin backends).
- Matriz de números de syscall + perfiles CreateFileW/RegSet.
- Ejecución conductual en una llamada (`BehaviorRun`: spawn+trace+capture, timeout obligatorio, honestidad ante fallos).
- Caché de workers (LRU-100, con clave hash, bypass `REA_CACHE=0`).
- Manifiesto del corpus dorado (`tests/corpus/HASHES.json` + `verify-corpus.mjs`).
- Ayudantes de generalización de progress (`createStageProgress`, `onAbort`).
- 27 `outputSchema` nuevos (total 147: 137 rea + 10 conduit).

### Corregido / Fixed

- Cuelgue jadx `-jar`: cambiado a forma `-cp jadx.cli.JadxCLI`; pasó la aceptación de APK en vivo (`com.zb.test`, 7 permisos, 5 clases, 2,2 s).
- Nombre falso de FLIRT: descripción y resultado llevan `string-heuristic` + puntuación de confianza.
- WasmInfo LEB multibyte + DWARF v5/abbrev_offset/múltiples FORM (fin de tamaños negativos y resumen vacío falso).
- PE `SizeOfOptionalHeader` + código duplicado PeReader/PdbReader unificado; descarga PDB (con caché, con integridad).

### Aún no hecho / Not yet done

- Confirmación de Frida en VM en vivo; corpus DEX permanente (fixture dentro del repo); runner Windows autoalojado.
- 24 herramientas restantes sin esquema; generalización de progress (handlers síncronos); trusted publisher OIDC + provenance.

## [0.8.0] — 2026-10-14

Versión 0.8.0: la superficie del protocolo MCP creció (resources/prompts, toolsets, salidas
tipadas), se añadieron límites de seguridad (raíz de workspace, HTTP sin token, auditoría) y
llegaron pilotos de jobs asíncronos + progress. Lo siguiente describe el estado de esta versión;
las puertas externas de "Aún no hecho" siguen abiertas.
Release 0.8.0: bigger MCP surface, new security boundaries, async job and
progress pilots. External gates in "Not yet done" remain open.

### Añadido / Added

- Referencia de herramientas: `docs/TOOLS.md` generada desde la superficie MCP real del servidor compilado
  (171 herramientas + 2 recursos + 3 prompts). README y ROADMAP enlazan a esta referencia.
- Resources MCP: `rea-plus://server-info` y `rea-plus://capabilities-safety` estáticos de solo lectura
  (no exponen valor env, ruta personal ni contenido de archivos).
- Prompts MCP: flujos `packer-triage`, `dotnet-malware-triage` y `android-triage` sin efectos secundarios que solo generan texto.
- Perfiles `REA_TOOLSETS`: indefinido/vacío/`all` = 171 herramientas; `minimal` = 8,
  `static` = 98, `android` = 27, `dotnet` = 20, `web` = 26, `debug` = 50.
  La escritura con comas es unión; un perfil desconocido/vacío no cae en silencio a `all`,
  da error abierto en el arranque. Resources/prompts no se filtran.
- Límite de raíz de trabajo `REA_WORKSPACE_ROOT`: cuando está definido, argumentos de ruta `rea_*`,
  rutas conduit `open_target`/`debug_open` y escrituras derivadas visibles al usuario
  (`.unpacked`, `.extracted`, salida HAR) dentro de la raíz, verificados con prueba realpath;
  sin definir, el comportamiento no cambia. Superficies temp/caché del operador como excepción consciente:
  directorio de artefactos del navegador, directorios tmp de proyecto/entrada de Ghidra, archivo tmp de solicitud
  hopper y caché framework de apktool no se fuerzan dentro de la raíz.
- Modo solo lectura HTTP sin token: cuando `DBG_BRIDGE_TOKEN` no está definido, HTTP registra,
  junto a la advertencia, solo una allowlist de solo lectura de 44 herramientas sin parámetros de ruta
  (el resultado es intersección con `REA_TOOLSETS`). HTTP con token y stdio preservan la superficie completa
  (o de toolset). Herramientas nuevas/fuera de lista no aparecen en HTTP sin token.
- `REA_AUDIT_LOG` (JSONL, en ambos transportes): por línea solo `ts`,
  `transport`, `tool`, `durationMs`, `isError`. Argumentos, tokens, rutas o contenido objetivo
  nunca se escriben; un error de escritura cierra la auditoría con una sola advertencia, no tumba el servidor.
- Límites HTTP: por IP `REA_HTTP_RATE_LIMIT_PER_MIN` (120/min por defecto) y
  techo de solicitudes activas `REA_HTTP_MAX_CONCURRENT` (16 por defecto); al exceder, `429`.
  Un valor no entero positivo no cae en silencio al valor por defecto, da error de arranque.
- Salidas con tipos seguros (base parcial): 147 herramientas llevan `outputSchema`, 169 herramientas tienen
  annotations; en resultados cuyo JSON de texto es objeto plano, `structuredContent` lleva el mismo
  valor. Herramientas fuera del conjunto de esquema devuelven JSON de texto sin esquema; el estado por
  herramienta está en `docs/TOOLS.md`. La cobertura de esquema no se ha ampliado a las 171 herramientas.
- Piloto de jobs asíncronos: con `REA_ASYNC_JOBS=1` se registran 5 herramientas job
  (`rea_job_start/status/result/cancel/list`); la superficie por defecto queda en 171
  herramientas, la superficie opt-in es 176. La cola corre como máximo 2 trabajos concurrentes,
  los registros son dentro del proceso y la whitelist hoy solo incluye la herramienta
  `rea_process_run` con AbortSignal; cancelar un trabajo en curso mata el árbol de procesos.
- Piloto Roots: con `REA_ROOTS=1` y ruta stdio legacy se obtienen las raíces del cliente;
  las raíces solo pueden estrechar el límite `REA_WORKSPACE_ROOT`. El flujo MRTR del protocolo moderno
  es trabajo aparte y no se presenta como soportado.
- Piloto de progress/cancelación: `rea_process_run` envía la primera notificación sin esperar y las siguientes
  como máximo a ~20/s; `notifications/cancelled` mata el árbol de procesos hijo. Los demás handlers síncronos
  están fuera de este piloto.
- Preparación de publicación: nombre Registry `io.github.Alyhnte/rea-plus` y `mcpName` del paquete
  listos; el workflow publish se añadió solo como preparación manual con dry-run por defecto
  (la publicación real pide confirmación `PUBLISH` abierta).
- Honestidad del puente jadx (base de código): paquete/permisos/actividades del manifiesto y extracción FQCN de
  clases se basan en análisis real; la ejecución jadx en vivo no es prueba de esta entrada.
- Comportamiento de excepciones del agente Frida (base de código): la excepción que no coincide con la dirección del
  slot instalado ya no se traga como breakpoint, se deja al flujo real con `false`.

### Aún no hecho / Not yet done

- Publicación npm hecha: `rea-plus@0.8.0` en el registry, instalación consumidora verificada
  (`npm install` + stdio `initialize`/`tools/list` = 171). Registro MCP Registry hecho:
  `io.github.Alyhnte/rea-plus` publicado (GHA + OIDC). Instalación soportada: `npx -y rea-plus` y GHCR.
- Confirmación de Frida en VM en vivo no completada; el punto Frida de arriba no cuenta como
  prueba de aceptación en vivo.
- Prueba de aceptación APK DEX dorado (jadx en vivo + APK real) no completada;
  la puerta del corpus dorado sigue abierta.

## [0.7.4] — 2026-10-13

Parche de distribución: instalación ajena más fácil; corregido un error de paquete que
bloqueaba al consumidor. README reescrito (instalaciones en un clic, diagrama de arquitectura,
matriz de clientes), hoja de ruta completa en `docs/ROADMAP.md`.

### Corregido / Fixed

- Playwright ahora opcional y de carga perezosa. Antes, estando en `devDependencies`,
  el código de producto lo importaba estáticamente: quien instalaba el paquete recibía en el arranque
  `ERR_MODULE_NOT_FOUND`. El servidor abre sin Playwright, las herramientas de navegador
  devuelven `capability_unsupported`. Para navegador: `npm i playwright && npx playwright install chromium`.

### Añadido / Added

- Script `prepare`: instalaciones git (`npx -y github:Alyhnte/ReaPlus`) compilan dist automáticamente.
- Enlaces de instalación en un clic (Cursor, VS Code) + ejemplos de config de cliente:
  Claude Desktop/Code, Cursor, VS Code, Windsurf, Codex, opencode (`configs/`).
- `Dockerfile` + workflow GHCR: en los releases se publica la imagen `ghcr.io/alyhnte/reaplus`.
- Metadatos registry `smithery.yaml`; rutas personales limpiadas en los ejemplos de config.
- README visual (insignias, arquitectura Mermaid, tabla env, modelo de seguridad) y
  `docs/ROADMAP.md` (tabla completa tematizada ×9, priorizada).

## [0.7.3] — 2026-10-12

Parche CI/portabilidad: el conjunto de pruebas por defecto ahora está en verde fuera de la máquina
del autor (CI Ubuntu limpio, Node 20+22). La misma generalización se aplicó al código de producto:
descubrimiento de herramientas solo por env + PATH, sin rutas fijas específicas de máquina.

### Corregido / Fixed

- Los fixtures de prueba leen el corpus versionado en el repo (`tests/corpus`, relativo a
  `import.meta.url`) en lugar de rutas Temp personales; `korpus-kur` solo refresca con
  env `REA_KORPUS_ELF`/`REA_KORPUS_PE`.
- Las sondas de existencia tienen en cuenta que `spawnSync` no lanza (`r.error`/status):
  en una máquina sin mitmdump, producto y prueba ahora ven la puerta correcta (también cayó la
  espera proxy falsa de 13 s).
- Ante herramientas ausentes, las pruebas se comportan por principio: sin wabt/upx/ilspy/dnfile/Chromium,
  assert `capability_unsupported` o skip honesto; la versión UPX ya no está fijada a 5.2.1.
- Descubrimiento de herramientas de producto generalizado: `REA_UPX_BIN`, `REA_WABT_BIN`, `REA_AAPT2_BIN` + PATH;
  rutas personales WinGet/`C:\tools` eliminadas. La búsqueda python de CIL .NET prueba
  el orden `python`/`python3`/`py` (en Linux suele haber solo python3).
- Directorio de proyecto Ghidra bajo `os.tmpdir()` en lugar de ruta personal; las pruebas Ghidra
  no asumen ruta de instalación por defecto (`REA_GHIDRA_DIR` obligatorio, carril en vivo).
- Las pruebas CLI invocan a node con `process.execPath`, no desde el PATH.
- El corredor de pruebas imprime una cola de errores más larga para diagnóstico CI.

### Verificación / Verification

- Local: 43/43 en entorno PATH completo y estrecho (sin herramientas); ejecución desde otro directorio de trabajo también en verde.
- CI: Ubuntu Node 20 + 22 en verde (rama `fix/inceleme-duzeltmeleri` y main).

## [0.7.2] — 2026-10-12

Correcciones de revisión amplia: rutas de entrada/publicación rotas, envoltura de errores, inyección
superficies, resultados `ok` falsos y robustez de motores. Para versiones intermedias (0.2.0–0.7.1),
ver archivos `docs/release-v*.md`.

### Corregido / Fixed

- `npm start` ahora ejecuta la entrada real (`dist/server.js`); el objetivo anterior
  (`dist/facade/createReaPlusServer.js`) era una factoría sin transporte, el servidor nunca abría.
- `npm test` corre `scripts/run-tests.mjs` en lugar del script viejo que apuntaba fuera del repo;
  CI ahora ejecuta de verdad el conjunto por defecto (43 archivos).
- Envoltura de errores: resultados `ok:false` y errores lanzados de herramientas rea ahora van a MCP con
  `isError: true`; fin del reporte como éxito.
- La compilación también copia archivos de runtime (`frida-agent.js`, scripts `.py` de Ghidra);
  el motor Frida ya no da `engine_unavailable` en el paquete publicado. `prepublishOnly` añadido.
- Versión en una sola verdad: `package.json`, `server.json`, `server.ts` todos en 0.7.2.
- El fallback `decompile` de Cutter corría `pdf` sin análisis y devolvía `ok` vacío; ahora corre
  `aaa;pdf` y la salida vacía da `capability_unsupported`.
- `korpus-kur` preserva el corpus versionado si no hay fuentes Temp personales (no cae en CI);
  la prueba de idempotencia mide en la segunda ejecución.

### Seguridad / Security

- Entradas de dirección validadas en esquema y puentes (hex/número/símbolo); inyección de comandos r2/rizin
  (`;`, escape `!`) cerrada.
- La ruta cmd.exe de radare2 rechaza metacaracteres; el cierre mata el árbol de procesos
  (no quedan nietos r2 huérfanos).
- `rea_jeb_sorgu` por defecto solo puede POST a loopback; objetivo remoto pide
  `REA_JEB_ALLOW_REMOTE=1`, hosts link-local/metadata bloqueados en todo caso.
- Sin token HTTP, el servidor advierte en voz alta en el arranque (auth desactivada).

### Honestidad / Honesty

- `rea_dotnet_metadata` contaba todo PE como .NET mirando solo MZ; ahora comprueba el directorio
  CLR real (DataDirectory[14]), sin lector externo obligatorio.
- `rea_pwn_elf_layout` devolvía `capability_unsupported` en lugar de un `ok` falso "en cola".
- `stdout_sha256_kısa` ahora es SHA-256 de verdad (antes era FNV-1a); canal PTY falso y
  comparación pipe/PTY eliminados — el canal es honestamente `pipe`, compare vuelve por puerta.
- `rea_net_capture` apunta de verdad a la URL localhost dada; el servidor señuelo solo se levanta
  con entrada `data:` y se indica en el resumen.

### Robustez / Robustness

- RPC del agente Frida (`callAgent`, `describe`) con timeout; un inject fallido no deja media
  sesión (detach + limpieza de mapa).
- Re-open/re-attach limpia los checkpoints del objetivo viejo; rewind no puede escribir atrás al
  proceso equivocado.
- En carrera de re-open concurrente, el debugger de la sesión sobrescrita no queda huérfano
  (x64dbg/cdb/frida).

### Pruebas / Tests

- Nuevo: `tests/fixes-regression.test.mjs` (12 pruebas) fija estas correcciones.
- Conjunto por defecto: 43 archivos / 321 its en verde. Inyección en vivo/debug y Ghidra local
  bajo `npm run test:live` (VM/CI), no se corren en lote en la máquina principal.

## [0.1.0] — 2026-10-12

Primer paquete funcional: conduit congelado, rea encima.

### Añadido / Added

- `src/conduit-core`: conduit verbatim, solo lectura. 30 nombres de herramienta congelados
  (`health`, `session_open/close/list`, `events_pull`, `static_info`,
  `open/close_target`, `disassemble`, `get_cfg`, `xrefs`, `strings`, `dump`,
  `debug_open/attach/close/state/breakpoint/continue/step/pause/registers/
  callstack/memory/code/thread/plugin/time`, `explain`, `prerequisites`).
  Sin renombres; regla fijada con `toolNamespace.ts`.
- `src/facade`: 7 módulos — `sessionRouter`, `toolNamespace`, `catalogMerge`,
  `createReaPlusServer`, `compactSchema`, `evidenceBundle`, `obligationLedger`.
  Regla de prefijo: toda herramienta de origen rea lleva `rea_*` / `hopper_*` / `ghidra_*` /
  `jeb_*` / `evm_*` / `firmware_*` / `browser_*` / `adb_*`.
- `src/rea-domains`: 19 archivos de dominio (9 carpetas) — hopper, ghidra, ida, jeb,
  javascript (JsAnalyzer/ReconHarness/BinaryDiff), android (Jadx/Adb/Apktool),
  dotnet (ManagedInspector), wasm-evm (WasmEvmBridge/CrashTimeline/GoPwn/
  DosMips/NativeAot), firmware-browser (Firmware/Browser/ProcessCapture).
- `keccak`: selector EVM offline con `js-sha3` — `transfer(address,uint256)`
  → `0xa9059cbb`, `approve(address,uint256)` → `0x095ea7b3`.
  El barrido de exports WAT también offline; sin `wabt`, `capability_unsupported`.
- Conteo de herramientas: 8 herramientas rea → objetivo total 33+; en esta versión el servidor runnable
  ofrece 30 conduit + 8 rea = 38 herramientas en vivo (ruta 8 → 33 fijada en hoja de ruta).
  Catálogo unido: 8 conduit + 9 rea = 17 entradas (`mergedCatalog()`, Cutter añadido).
- Servidor runnable: `src/server.ts` → `dist/server.js` (bin: `rea-plus`).
  Transporte: stdio (por defecto) + `POST /mcp` y `GET /health` (sin estado,
  puerta Bearer `DBG_BRIDGE_TOKEN` igual que conduit).
- Configs: JSON stdio + http bajo `configs/claude-desktop`, `configs/cursor`, `configs/opencode`
  (con marcador `<REA_PLUS_DIR>` comentado).
- Tests: `tests/namespace.test.mjs` (fija prefijo + colisión) y
  `tests/reaplus.smoke.mjs` (selectores keccak + frozen=30 + catálogo=17).
  Ejecución: `node tests/namespace.test.mjs`, `node tests/reaplus.smoke.mjs`.
- Higiene de paquete: `server.json` (io.github.rea-plus), `LICENSE` (MIT 2026),
  `.gitignore`, `.npmrc`, workflow CI.

### Reglas / Policy

- Capacidad faltante = sin stub, `capability_unsupported` + sugerencia de descarga.
- Trabajos en vivo piden `confirm:true`. Verificación localhost HTTP activada.

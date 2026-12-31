# Changelog — rea-plus

Tous les changements notables sont consignés dans ce fichier. Format : Keep a Changelog + SemVer.
All notable changes are documented here (résumé en français + détail en anglais).

## [1.0.1] - 2026-12-31

- `reaplus_autopilot` ne déclare plus non signés les fichiers Windows signés par catalogue.
- `rea-plus-cli setup` parle désormais anglais.

## [1.0.0] - 2026-12-31

- Tous les outils audités et réparés (296 → 328) ; Node.js 26 ou plus récent requis. Détails : [CHANGELOG](../../../CHANGELOG.md).

## [0.26.0] - 2026-12-30

- **Breaking:** every tool previously named `rea_*` is now `reaplus_*` (update client allow-lists and saved prompts).
- The memory program is now `reaplus-mem`; it gained typed value search, a module filter, re-checking of earlier hits and string extraction.

### Ajouté
- Huit outils mémoire reposant sur le programme Rust `reaplus-mem` (Windows), `288 → 296` : `reaplus_mem_regions`, `reaplus_mem_modules`, `reaplus_mem_read`, `reaplus_mem_scan`, `reaplus_mem_pointers`, `reaplus_mem_write`, `reaplus_mem_dump_info`, `reaplus_mem_dump_scan`.
- `reaplus_mem_write` est destructif, exige `onay: true` et refuse les processus système ainsi que le serveur lui-même ; aucun outil mémoire n'est proposé en HTTP sans jeton.
- Si le binaire est présent, `reaplus_minidump_inspect` ajoute les modules, threads et régions du fichier entier dans `details.rust`.
- Le binaire n'est pas encore empaqueté : compilez-le avec `cargo build --release` dans `rust/reaplus-mem`, ou définissez `REA_MEM_PATH`.

## [0.25.1] - 2026-12-30

### Corrigé
- Le serveur démarre aussi via un lien symbolique npm (Linux/macOS).
- Les commandes CLI utilisent `npx -y -p rea-plus rea-plus-cli`.
- `setup.mjs` et `setup.ps1` sont joints aux versions ; `setup.ps1` fonctionne avec `irm | iex`.
- Sommes de contrôle Homebrew, Scoop et winget.

## [0.25.0] - 2026-12-24

### Ajouté
- **Apex RE Engine (5 nouveaux outils RE actifs — 283 → 288) :** `rea_capability_matrix` (CAPA-Lite ATT&CK), `rea_patch_diff` (Patch Diff N-Day sans Ghidra), `rea_api_hash_emu` (400+ hash API + micro-émulateur x86/x64 Pure-TS), `rea_hook_yara_synth` (ImpHash/FuzzyHash + YARA-X/Frida/x64dbg auto-vérifié) et `rea_protocol_infer` (Kaitai `.ksy` + Wireshark `.lua`).
- **Parité complète `morluto/rea` `v7.2.0` + évolutions :** Hermes HBC (v74–v96+) Pure-TS, ELF stripped `PT_DYNAMIC` + `.ko`, `romfs`/ISO9660/Amiga Hunk, audit JWT Supabase/BaaS, diff PNG Pure-TS, `setup` 16 clients, 175 tests Node + 43 Rust PASS (`542.2 o/outil`).

## [0.23.0] - 2026-12-17

- RE Workbench (4 pillars, 11 new tools -> 283 total): crypto constants, anti-analysis, string deobfuscator, Protobuf wire decoder, persistent SHA-256 Ghidra/JADX cache, RE Knowledge Base + Ghidra/IDA/x64dbg/r2 export, Pure-TS .NET CIL, JS/ASAR/VLQ, Android JNI map, PCAP/PCAPNG TCP streams + JA3.

## [0.22.1] - 2026-12-17

- Opt-in update checker (`REA_UPDATE_CHECK=1`), interactive setup opt-in prompt, and automatic GHCR `v*` Docker publishing.

## [0.22.0] - 2026-12-17

- **MoE-MCP & Zero-Loss Artifact Spillover (`REA_TOOLSETS=moe`, `rea_expert_gate`, `rea_expert_run`, `rea_artifact_query`):** 8 Shared Experts (7,3 Ko) + 14 experts couvrant les 272 outils ; benchmark reel APK 10,8 Mo : 47x moins de tokens MCP cumules (-97,9 %) avec 60/60 de qualite.
- **Triage autonome & ergonomie (`rea_autopilot`, `rea_route_intent`, `REA_TOOLSETS=autopilot`, `REA_RESPONSE_MODE=compact`):** 25+ scenarios, `goal` libre, normalisation des parametres, `recovery` hors-ligne, `discover_tools` semantique, 12 workflows.
- **12 outils NextGen + mises a niveau Tier 3 :** Minidump, 20+ packers, PE legacy, hex/wildcard, AXML/ARSC sans Java, .ab/bugreport, rapport Markdown, 8 formats firmware + MMIO/SVD, Web3, archives de jeux, PE Rich Header, ONNX/ORT, BEAM LocT, Ghidra `FindTypeRefs.py`.
- **Verification :** 272 outils / 269 outputSchemas / 272 annotations (552,6 o/outil) ; `npm test` 171/171 PASS, `cargo test` 43/43 PASS.

## [0.21.0] - 2026-12-16

### Added

- 12 nouveaux outils (**255 outils / 252 outputSchemas / 255 annotations**) : `rea_binary_hardening`, `rea_byte_entropy`, `rea_file_strings`, `rea_toolchain_identify` (16+ toolchains + Rust `cargo-auditable` + UniFFI), `rea_pe_deep`, `rea_elf_deep`, `rea_apk_signature` (v1–v3.1), `rea_model_inspect` (GGUF/Safetensors/Pickle statique), `rea_wheel_inspect` (RECORD SHA-256 + PyInstaller), `rea_evtx_inspect`, `rea_yara_scan` (YARA-X / YARA-Lite) et `rea_sqlite_query`.
- Décompilation par lot Ghidra 50× plus rapide (`DumpBatchDecompile.py`), schéma `node:sqlite`, `EvidenceStore`, super-triage `rea_investigate` et 14 clients `setup`.

### Fixed

- Correctifs complets de sécurité P0/P1 et parité upstream (`cmd.exe`/ADB injection, SSRF JEB, `REA_WORKSPACE_ROOT`, MCP-03/04/07, timers/abort/cleanup, Electron/IL2CPP/ELF64-BE/Mach-O/XAR/DEB/OCI/SQLite/PCAP/Flutter/JS).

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

### Corrigé

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` et `rea_ttd_info` exécutent REAVM, REAFZ, REALDB et REATD. Ils ne lisent plus une ligne de version (`94c721033953033f0d0221ec8ce380fdc605f04f`).

### Mis à jour

- `rea_aot_profile` lit un en-tête COR20 quand le PE en a un. `rea_mips_psp_profile` lit un en-tête ELF32 MIPS. `iskelet` reste true (`94c721033953033f0d0221ec8ce380fdc605f04f`).

## [0.17.0] — 2026-11-25

### Ajouté

- `rea_angr_explore`, `rea_afl_fuzz`, `rea_lldb_script` et `rea_ttd_info` analysent la stdout du programme externe. Un programme absent renvoie `capability_unsupported` (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

### Mis à jour

- Les quatre sondes sont uniquement sur le profil `all`. La surface compte 200 outils et 197 outputSchema (`3ab174f64ea1ba3f10ad050bedadc31a4d3a542a`).

## [0.16.0] — 2026-11-25

### Ajouté

- `rea_electron_fuses` lit le sentinel de fuse Electron et le wire. `rea_electron_window` classe les clés d'options de BrowserWindow. `rea_apk_splits` sépare les APK de base et les split APK. `rea_adb_pull` exécute adb pull. `rea_sqlite_snapshot` lit l'en-tête de la base et les noms de tables du schéma (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

### Mis à jour

- Les cinq outils sont uniquement sur le profil `all`. La surface compte 196 outils et 193 outputSchema (`90701d6e6d5496a9b0d9bf3f2a61b3f27c9f8b3f`).

## [0.15.0] — 2026-11-25

### Ajouté

- Le parcours JS inclut `.mts` et `.cts`. La résolution de paquet lit `exports` avant `main` (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Corrigé

- `src/native-windows/addon.ts` lit le nom du processus Win32 vivant, l'intégrité du jeton et un instantané de répertoire. Il ne renvoie plus un succès iskelet (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

### Mis à jour

- `rea_aot_profile` et `rea_mips_psp_profile` déclarent `details.iskelet: true`. La surface reste à 191 outils et 188 outputSchema (`1be78a491a3a4b961f74ad7762b977c0c15acbe2`).

## [0.14.0] — 2026-11-25

### Ajouté

- `rea_pwn_elf_layout` lit les en-têtes de programme ELF et signale PIE, NX et RELRO. `rea_pwn_gadgets` conserve les séquences de 1 à 5 instructions qui se terminent par `ret`, `retn` ou `retf` (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Corrigé

- `rea_frida_api` n'appelle plus `GetTickCount`, `CreateFileW` ni `CloseHandle` dans la cible. Le script ne fait qu'attacher des hooks et attendre (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).
- `sniff.test.mjs` s'exécute dans la voie de test par défaut. Les fichiers Frida et Ghidra live restent exclus (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

### Mis à jour

- `rea_pwn_elf_layout` a maintenant un outputSchema. La surface compte 191 outils, 188 outputSchema et 3 outils sans schéma (`0039bb3dbed5314c3485a4f04ac794e4706c4c14`).

## [0.13.1] — 2026-11-25

### Ajouté

- `tests/docs-english.test.mjs` rejette la prose turque sur l'allowlist markdown exposée à GitHub (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

### Mis à jour

- La documentation exposée à GitHub est en anglais, y compris la feuille de route, les écarts de couverture et la comparaison morluto (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).
- Le tableau de la feuille de route enregistre l'étape CI de budget de schéma, le workflow de déploiement Pages, 7 prompts et la provenance npm (`e68f61beb643b2fa20440c55cf0ef93a985d67a9`).

## [0.13.0] — 2026-10-20

Version 0.13.0 : dalga-13 + dalga-14 — identité de machine au sniff (PE
ARMNT/ARM64, ELF e_machine + Hexagon), valeurs plist sans perte typées,
résolution JS CJS/require + relations cross-bundle, observation de version
apktool (advisory), profil Ghidra raw m68k et synchronisation des porteurs de
version (9 contrôles). Surface d'outils inchangée (191 outils · 187
outputSchema · 2 resources · 7 prompts, 6 langues). 107/107 tests verts.

### Ajouté / Added

- `rea_sniff` : le champ PE `makine` remonte ARMNT (`0x01c4`) et ARM64
  (`0xaa64`) ; x86/x64 et legacy ARM/Thumb/ARM64EC volontairement hors
  périmètre. ELF `e_machine` (LE/BE, ≥20B) est mappé sur 14 noms, dont
  Hexagon (164).
- `rea_apple_plist` : lecture sans perte typée (chaînes brutes integer/real
  conservées, entités XML décodées) + `details.anahtarTipleri`.
- `rea_js_require` / `rea_js_export_shape` : résolution relative +
  node_modules, forme d'export CJS ; `rea_js_bundle_diff` avec `mapA`/`mapB`
  optionnels ajoute `details.iliskiler {paylasilanKaynaklar, yalnizA,
  yalnizB}` (déterministe).
- `rea_apktool_info` / `rea_apktool_caps` : `surumGozlem {ham, sayisal?}`
  optionnel — observation seulement, pas une preuve ; absent si la ligne
  n'est pas analysable.
- Profil de langage Ghidra raw m68k (`GhidraRawProfil`, module pur hors
  surface).

### Corrigé / Fixed

- Garde CLI `analyze-js` répertoire-vs-fichier : un répertoire n'est plus pris
  pour `index.js` et parcouru silencieusement ; erreur claire + code de sortie.
- Porteurs de version : README, i18n, site, CHANGELOG et manifestes dist sont
  couverts par version-sync (9 contrôles) ; valeurs obsolètes
  0.8.2/0.9.0/0.10.1 supprimées.
- Lignes de statut README/TOOLS/ROADMAP passées à v0.13.0 en 6 langues ;
  entrées historiques volontairement intactes.

### Interne

- Vagues 13–14 en worktrees isolés + TDD ; 4/4 branches fusionnées ; suite
  complète 107/107.

## [0.12.0] — 2026-10-18

Version 0.12.0 : dalga-11 — 4 prompts de modèles de tâches (3 → 7) +
corpus golden (5 binaires gcc réels) + portable node bundle + correctif
realpath du garde CLI + sync docs/site/tool-reference (191 outils ·
187 outputSchema · 191 annotations · 2 ressources · 7 prompts, 6 langues).
103/103 tests verts.

### Ajouté / Added

- 4 prompts de modèles de tâches : `packer-triage`,
  `dotnet-malware-triage`, `android-triage`, `pe-crash-triage`
  (7 prompts au total ; `docs/PROMPTS.md` avec 10 sections numérotées,
  chacune avec objectif + appel exemple + sortie attendue).
- Corpus golden : 5 binaires gcc réels (PE32+/DLL/COFF obj) +
  `tests/corpus/HASHES.json` + script de reconstruction déterministe +
  16 nouveaux tests sdk-surface (fs 14, scan_repo 10/pe5).
- Portable node bundle : `scripts/portable-paketle.mjs` (distribution
  sans Node ; fermeture des deps de prod, frida binding transporté en
  fichier, MANIFEST + fumée) + 7 tests ; `publish.yml` release-artifacts
  téléverse le zip portable en asset de release GitHub (bundle linux ;
  CI ubuntu).
- Correctif realpath du garde CLI de `generate-tool-reference.mjs` :
  junction vs chemin réel n'est plus un no-op silencieux (exit 0, aucune
  sortie) + `tests/generate-tool-reference-cli.test.mjs`.

### Corrigé / Fixed

- Lignes de résumé courantes : « 7 prompts » en 6 langues
  (TR/EN/DE/FR/ES + racine) : README, EXAMPLES, PROMPTS, ROADMAP ;
  lignes historiques v0.10.0/CERRADO volontairement inchangées (vraies
  à l'époque).
- TOOLS.md re-aligné sur la surface réelle (191/2/7) + régénération du
  site (5 langues × 7 pages).

## [0.11.0] — 2026-10-18

Version 0.11.0 : site i18n 5 langues + thème premium + sessions
d'exemple + provenance de publication. Surface d'outils inchangée
(191 outils + 2 ressources + 3 prompts). 101/101 tests par défaut verts.

### Ajouté / Added

- Site 5 langues (TR/EN/DE/FR/ES) : `scripts/site-uret.mjs` avec chrome
  i18n + sélecteur de langue ; 5 langues × 7 pages = 35 HTML.
- Thème de site premium (scroll-reveal + bascule clair/sombre).
- Sessions d'exemple (README "🎬 Örnek Oturumlar" +
  `docs/ornek-oturumlar/` : ghidra / ida / r2 — preuves de sorties
  réelles, rien d'inventé).
- Provenance de publication npm (OIDC `--provenance`) + job
  `release-artifacts` : le SBOM CycloneDX devient une pièce jointe
  automatique de la release GitHub.
- CONTRIBUTING découpé en 6 sections H2 + formulaires d'issues
  `bug-raporu` / `ozellik-istegi` (schéma GitHub issue form).
- Mode `site-uret.mjs --check` : validation présence/taille/langue
  des 35 pages, `exit(1)` sur fichier corrompu.

### Interne

- Vagues 6 à 10 construites en worktrees isolés avec TDD ; la suite
  complète est verte à la porte.

## [0.10.2] — 2026-10-16

Version 0.10.2 : vagues distribution/qualité P2 + profondeur Mach-O + notes de
recherche P3. Surface d'outils inchangée (191 outils + 2 resources +
3 prompts). 96/96 tests par défaut au vert.

### Ajouté / Added

- Workflow de déploiement Pages (`pages.yml` : push sur main → génération du site → déploiement).
- Étape CI du budget de schéma (200 Ko de liste / 110 Ko de schéma / 600 o en moyenne).
- Harnais de fuzz ciblé (`scripts/fuzz-harness.mjs` : classification + rapport
  + `docs/FUZZ.md` ; première exécution : 0 crash).
- Bundle node portable (`scripts/sea-portable.mjs` + `docs/SEA-DAGITIM.md` ;
  pas de SEA mono-exe à cause de 3 obstacles).
- Notes de faisabilité P3 (`docs/ARASTIRMA-*` : LLDB/TTD/angr EN ATTENTE, commercial NE PAS FAIRE).
- Tunnel de contribution (CONTRIBUTING élargi + formulaire good-first-issue).

### Corrigé / Fixed

- Résolution de tranches fat binaries de `rea_macho_objc` (paramètre `arch` + échelle
  d'honnêteté) ; mode limité conservé car IL2CPP v31+ non vérifiable hors ligne.
- Synchro ROADMAP v0.10.1 (clôtures P1 traitées).

## [0.10.1] — 2026-10-16

Version 0.10.1 : points de code P1 clos — nettoyage de la façade morte +
fixture DEX golden. Surface d'outils inchangée (191 outils + 2 resources +
3 prompts). 92/92 tests par défaut au vert.

### Corrigé / Fixed

- Façade morte supprimée : comportement `probeCache`/`parallelProbe`
  déplacé vers `workerCache` (`ResultCache` TTL + `runProbes`) ;
  `tests/probe.test.mjs` déplacé sous `worker-cache.test.mjs`.
- Fixture DEX golden : `tests/corpus/mini.dex` (DEX minimal synthétique
  v035, production déterministe `scripts/dex-fixture-uret.mjs`) +
  7 tests `dex-golden` + entrée HASHES.
- Mappage `RepoScan` `.dex → dex/jadx` ajouté.

## [0.10.0] — 2026-10-16

Version 0.10.0 : 4 nouveaux outils (187→191), file de sérialisation, rattachement
du worker-cache, préparation de distribution (faisabilité SEA, manifestes, SBOM, sandbox),
qualité durable (budget de schéma, site docs, bibliothèque de prompts, profondeur
ObjC/IL2CPP/Go). 187 `outputSchema`, 191 annotations. 91/91 tests par défaut au vert.

### Ajouté / Added

- `rea_macho_objc/classdump`, `rea_il2cpp_methods`, `rea_go_buildinfo`.
- Sérialisation complète (`REA_SESSION_SERIALIZE=1`, prouvée par horodatage).
- Rattachement live du worker-cache (chemin reposcan, prouvé par compteur).
- Rapport de faisabilité SEA + script pilote ; manifestes winget/scoop/homebrew.
- SBOM (CycloneDX) + `docs/SANDBOX.md` (Hyper-V/VirtualBox).
- Budget de schéma (seuils mesurés), site docs (7 pages), `docs/PROMPTS.md`.

### Corrigé / Fixed

- Découverte jadx POSIX (balayage PATH + X_OK).
- Porte de similarité Hopper POSIX.
- Compatibilité cdb-async avec le CI Linux ; normalisation du corpus.

### Pas encore fait / Not yet done

- Validation Frida sur VM réelle ; runner Windows auto-hébergé.
- Suppression de la façade morte (dépendance du test probe) ; recherche P3.

## [0.9.0] — 2026-10-15

Version 0.9.0 : surface par défaut portée de 172→187 avec 15 nouveaux outils (30 conduit + 157 rea),
183 `outputSchema` + 187 annotations conservés, facilité d'installation (`setup`
assistant, `doctor --fix`) et plateforme qualité (fuzz smoke des analyseurs, e2e HTTP
par défaut, budgets de performances, sessions d'exemple + CONTRIBUTING). 86/86 tests
par défaut au vert.

### Ajouté / Added

- 15 nouveaux outils (172→187) : `rea_go_funclines`, `rea_go_goresym`,
  `rea_il2cpp_metadata`, `rea_il2cpp_dump`, `rea_bindiff_fonksiyonlar`,
  `rea_bindiff_karsilastir`, `rea_flutter_snapshot`, `rea_flutter_blutter`,
  `rea_macho_info`, `rea_macho_loads`, `rea_macho_otool`, `rea_pcap_oku`,
  `rea_scan_repo_paralel`, `rea_android_dinamik_recete`,
  `rea_android_recete_dogrula`.
- Assistant `rea-plus-cli setup` (détection de clients + écriture de config) et
  `doctor --fix` (suggestion/exécution d'installation sur confirmation).
- Fuzz smoke des analyseurs (`scripts/fuzz-parsers.mjs` + `parser-fuzz.test.mjs` ;
  graines issues du corpus en lecture seule, écriture limitée à tmpdir).
- e2e HTTP intégré au couloir par défaut (`tests/e2e.http.mjs`).
- Budgets de performances (`perf-budget.test.mjs` : tools/list + démarrage).
- Sessions d'exemple (`docs/EXAMPLES.md` + `docs-examples.test.mjs`) et
  `CONTRIBUTING.md` (règles du corpus incluses).

### Corrigé / Fixed

- Porte de similarité Hopper POSIX : un faux fichier ne ressemblant pas à un exécutable par bit/taille
  ne compte plus comme Hopper, `capability_unsupported` honnête renvoyé.
- Branche cdb async du CI Linux et normalisation des fins de ligne du corpus (correctifs venus de 0.8.2)
  verrouillés par des tests de non-régression sur la surface à 187 outils.

### Pas encore fait / Not yet done

- Validation Frida sur VM réelle ; runner Windows auto-hébergé.
- Exe Windows en un seul fichier (Node SEA) ; manifestes winget/scoop/homebrew ; SBOM.
- Recherche P3 : moteur LLDB, TTD WinDbg, exécution symbolique (angr/Triton).

## [0.8.2] — 2026-10-15

Version 0.8.2 : couverture de schémas restante close (168 `outputSchema`, 172 annotations,
zéro non annoté), téléchargeur PDB enregistré comme 172e outil, TTL de sessions et
Roots moderne MRTR arrivés, généralisation de la progression + whitelist async portée à 3.
Surface par défaut de 172 outils ; opt-in : async +5 (177), file +1 (173). 72/72
tests par défaut au vert (CI incluse).

### Ajouté / Added

- 20 conduit + `rea_pdb_indir` en `outputSchema` (total 168) ; annotations 172/172.
- Enregistrement de `rea_pdb_indir` (serveur de symboles Microsoft, avec intégrité, avec cache, uniquement dans le profil `all`).
- TTL de sessions (`REA_SESSION_TTL_MS`, 30 min par défaut, 0=désactivé).
- Roots moderne MRTR (`inputRequired`/`inputResponses`) ; `list_changed` côté legacy.
- Helpers de stages de progression sur 2 outils de plus ; whitelist async à 3.

### Corrigé / Fixed

- Compatibilité du test cdb-async avec le CI Linux (branche `engine_unavailable` acceptée).
- Normalisation des fins de ligne pour les hashs du corpus ; correctif HASHES de `ornek.js`.

### Pas encore fait / Not yet done

- Validation Frida sur VM réelle ; runner Windows auto-hébergé ; corpus DEX durable.
- Facilité de distribution P2 ; profondeur d'analyse ; recherche P3.

## [0.8.1] — 2026-10-14

Version 0.8.1 : robustesse des moteurs (file de sessions, timeouts Frida, cdb async, provisionnement
x64dbg), honnêteté statique (scénario navigateur, FLIRT, Wasm/DWARF, PE/PDB),
comportement et échelle (matrice de syscalls, exécution en un seul appel, cache worker), plateforme de tests
durable (corpus golden, 147 outputSchema, généralisation de la progression). Surface par
défaut conservée à 171 outils ; toutes les nouveautés sont opt-in ou des
améliorations d'erreurs honnêtes. 70/70 tests par défaut au vert.

### Ajouté / Added

- File de sessions FIFO (`REA_SESSION_QUEUE=1` opt-in, profondeur 32, outil `session_queue_status` ; surface 171 par défaut inchangée).
- Timeouts d'installation Frida (attach 15 s/script 10 s/load 15 s, avec override par env, `engine_timeout` avec nettoyage unload/detach au timeout).
- Pause async + événements push de cdb (boucle d'événements non bloquée, `pauseAsync` opt-in).
- Provisionnement x64dbg (`reaX64dbgDoctor` + `reaX64dbgSetup`, idempotent, vérifié par hash).
- Exécution réelle du scénario navigateur (avec preuves d'étapes, mode dry-run, `capability_unsupported` sans backends).
- Matrice de numéros de syscalls + profils CreateFileW/RegSet.
- Exécution comportementale en un seul appel (`BehaviorRun` : spawn+trace+capture, timeout obligatoire, honnêteté sur crash).
- Cache worker (LRU-100, clé par hash, bypass `REA_CACHE=0`).
- Manifeste du corpus golden (`tests/corpus/HASHES.json` + `verify-corpus.mjs`).
- Helpers de généralisation de la progression (`createStageProgress`, `onAbort`).
- 27 nouveaux `outputSchema` (total 147 : 137 rea + 10 conduit).

### Corrigé / Fixed

- Blocage jadx `-jar` : converti au format `-cp jadx.cli.JadxCLI` ; acceptation APK réelle passée (`com.zb.test`, 7 permissions, 5 classes, 2,2 s).
- Fausse dénomination FLIRT : la description et le résultat portent `string-heuristic` + score de confiance.
- WasmInfo LEB multi-octets + DWARF v5/abbrev_offset/FORM multiples (fini les tailles négatives et les faux résumés vides).
- PE `SizeOfOptionalHeader` + code dupliqué PeReader/PdbReader fusionné ; téléchargement PDB (avec cache, avec intégrité).

### Pas encore fait / Not yet done

- Validation Frida sur VM réelle ; corpus DEX durable (fixture dans le dépôt) ; runner Windows auto-hébergé.
- 24 outils restants sans schéma ; généralisation de la progression (handlers synchrones) ; OIDC trusted publisher + provenance.

## [0.8.0] — 2026-10-14

Version 0.8.0 : surface du protocole MCP élargie (resources/prompts, toolsets, sorties
typées), nouvelles frontières de sécurité (racine workspace, HTTP sans token, audit),
pilotes async jobs + progression pour les tâches longues. Ce qui suit décrit l'état
de cette version ; les portes extérieures de la section « Pas encore fait » restent ouvertes.
Release 0.8.0: bigger MCP surface, new security boundaries, async job and
progress pilots. External gates in "Not yet done" remain open.

### Ajouté / Added

- Référence des outils : `docs/TOOLS.md` générée depuis la surface MCP réelle du serveur compilé
  (171 outils + 2 resources + 3 prompts). README et ROADMAP sont liés à cette référence.
- Resources MCP : `rea-plus://server-info` et
  `rea-plus://capabilities-safety` statiques, en lecture seule (n'ouvrent aucune valeur d'env, aucun chemin personnel ni contenu de fichier).
- Prompts MCP : flux `packer-triage`,
  `dotnet-malware-triage` et `android-triage` sans effets secondaires, produisant uniquement du texte.
- Profils `REA_TOOLSETS` : indéfini/vide/`all` = 171 outils ; `minimal` = 8,
  `static` = 98, `android` = 27, `dotnet` = 20, `web` = 26, `debug` = 50.
  L'écriture avec virgules est une union ; un profil inconnu/vide ne retombe jamais silencieusement sur `all`,
  il produit une erreur claire au démarrage. Resources/prompts non filtrés.
- Limite de racine de travail `REA_WORKSPACE_ROOT` : quand elle est définie, les arguments de chemin `rea_*`,
  les chemins conduit `open_target`/`debug_open` et les écritures dérivées visibles par l'utilisateur
  (`.unpacked`, `.extracted`, sortie HAR) sont vérifiés dans la racine avec preuve realpath ;
  non définie, le comportement est inchangé. Les surfaces temp/cache de l'opérateur sont une exception assumée :
  répertoire d'artefacts navigateur, répertoires tmp de projet/entrée Ghidra, fichier tmp de requête
  hopper et cache framework apktool ne sont pas forcés dans la racine.
- Mode lecture seule HTTP sans token : quand `DBG_BRIDGE_TOKEN` est indéfini, HTTP, outre l'avertissement,
  enregistre uniquement une allowlist en lecture seule de 44 outils, sans paramètre de chemin
  (le résultat est l'intersection avec `REA_TOOLSETS`). HTTP avec token et stdio conservent la surface
  complète (ou du toolset). Un outil nouveau/non listé n'apparaît pas en HTTP sans token.
- `REA_AUDIT_LOG` (JSONL, sur les deux transports) : par ligne uniquement `ts`,
  `transport`, `tool`, `durationMs`, `isError`. Arguments, tokens, chemins ou contenu
  cible ne sont jamais écrits ; une erreur d'écriture ferme l'audit avec un seul avertissement, sans planter le serveur.
- Limites HTTP : par IP `REA_HTTP_RATE_LIMIT_PER_MIN` (120/min par défaut) et
  plafond de requêtes actives `REA_HTTP_MAX_CONCURRENT` (16 par défaut) ; en cas de dépassement, `429`.
  Une valeur non entière positive ne retombe pas silencieusement sur le défaut, elle produit une erreur au démarrage.
- Sorties type-safe (base partielle) : 147 outils portent `outputSchema`, 169 outils ont
  des annotations ; sur résultats dont le JSON textuel est un objet plat, `structuredContent` porte la même
  valeur. Les outils hors ensemble de schémas renvoient du JSON textuel sans schéma ; l'état
  par outil figure dans `docs/TOOLS.md`. La couverture de schémas n'est pas encore élargie aux 171 outils.
- Pilote de jobs async : quand `REA_ASYNC_JOBS=1`, 5 outils de jobs
  (`rea_job_start/status/result/cancel/list`) sont enregistrés ; la surface par défaut reste à 171
  outils, la surface opt-in est de 176 outils. La file exécute au plus 2 tâches simultanées,
  les enregistrements sont en mémoire du processus et la whitelist ne contient aujourd'hui que l'outil
  `rea_process_run` recevant AbortSignal ; l'annulation d'une tâche en cours tue l'arbre de processus.
- Pilote Roots : avec `REA_ROOTS=1` et sur le chemin stdio legacy, les racines clientes sont tirées ;
  les racines ne peuvent que restreindre la limite `REA_WORKSPACE_ROOT`. Le flux MRTR du protocole moderne
  est un chantier séparé et n'est pas présenté comme pris en charge.
- Pilote progression/annulation : `rea_process_run` envoie la première notification sans attendre, les suivantes
  à au plus environ 20/s ; `notifications/cancelled` tue l'arbre
  de processus enfant. Les autres handlers synchrones sont hors de ce pilote.
- Préparation de publication : nom de registre `io.github.Alyhnte/rea-plus` et `mcpName` du paquet
  prêts ; le workflow de publication est ajouté comme une préparation déclenchée uniquement à la main, en dry-run par défaut
  (la publication réelle exige une approbation `PUBLISH` explicite).
- Honnêteté du pont jadx (base de code) : paquet/permission/activité du manifeste et extraction FQCN des classes
  reposent sur une vraie analyse ; une exécution jadx réelle n'est pas la preuve de cette entrée.
- Comportement d'exception de l'agent Frida (base de code) : une exception ne correspondant pas à l'adresse du slot installé
  n'est plus avalée comme un breakpoint, elle est rendue au flux réel avec `false`.

### Pas encore fait / Not yet done

- Publication npm effectuée : `rea-plus@0.8.0` au registre, installation consommatrice
  (`npm install` + stdio `initialize`/`tools/list` = 171) vérifiée. Enregistrement au MCP Registry
  effectué : `io.github.Alyhnte/rea-plus` publié (GHA + OIDC). Les installations prises en charge
  sont `npx -y rea-plus` et GHCR.
- La validation Frida sur VM réelle n'est pas terminée ; le point Frida ci-dessus ne compte pas
  comme preuve d'acceptation réelle.
- Le test d'acceptation APK DEX golden (jadx réel + vrai APK) n'est pas terminé ;
  la porte du corpus golden reste ouverte.

## [0.7.4] — 2026-10-13

Correctif de distribution : l'installation par les autres devient facile ; une erreur de paquet
bloquant le consommateur est corrigée. README réécrit (installations en un clic, diagramme d'architecture,
matrice de clients), feuille de route complète dans `docs/ROADMAP.md`.

### Corrigé / Fixed

- Playwright est désormais optionnel et chargé paresseusement. Auparavant dans `devDependencies`
  alors que le code produit l'importait statiquement : quiconque installait le paquet recevait au démarrage
  `ERR_MODULE_NOT_FOUND`. Le serveur démarre sans Playwright, les outils navigateur
  renvoient `capability_unsupported`. Pour le navigateur : `npm i playwright && npx playwright install chromium`.

### Ajouté / Added

- Script `prepare` : les installations git (`npx -y github:Alyhnte/ReaPlus`) compilent dist automatiquement.
- Liens d'installation en un clic (Cursor, VS Code) + exemples de config client :
  Claude Desktop/Code, Cursor, VS Code, Windsurf, Codex, opencode (`configs/`).
- `Dockerfile` + workflow GHCR : aux releases, l'image `ghcr.io/alyhnte/reaplus` est poussée.
- Métadonnées de registre `smithery.yaml` ; chemins personnels nettoyés dans les exemples de config.
- README visuel (badges, Mermaid d'architecture, tableau d'env, modèle de sécurité) et
  `docs/ROADMAP.md` (tableau complet en 9 thèmes, priorisé).

## [0.7.3] — 2026-10-12

Correctif CI/portabilité : la suite de tests par défaut est désormais au vert hors machine de l'auteur
(CI Ubuntu propre, Node 20+22). La même généralisation est appliquée au code produit :
la découverte d'outils repose uniquement sur env + PATH, plus aucun chemin fixe spécifique à une machine.

### Corrigé / Fixed

- Les fixtures de tests lisent le corpus suivi dans le dépôt
  (`tests/corpus`, relatif à `import.meta.url`) au lieu de chemins Temp personnels ; `korpus-kur` ne rafraîchit
  qu'avec les env `REA_KORPUS_ELF`/`REA_KORPUS_PE`.
- Les sondages de présence tiennent compte du fait que `spawnSync` ne lève pas (`r.error`/status) :
  sur une machine sans mitmdump, le produit et le test voient désormais correctement la porte (la fausse
  attente proxy de 13 s a aussi disparu).
- En l'absence d'outils, les tests se comportent selon le principe : sans wabt/upx/ilspy/dnfile/Chromium,
  assert `capability_unsupported` ou skip honnête ; la version UPX n'est plus figée à 5.2.1.
- Découverte d'outils du produit généralisée : `REA_UPX_BIN`, `REA_WABT_BIN`, `REA_AAPT2_BIN` + PATH ;
  chemins personnels WinGet/`C:\tools` supprimés. La recherche python du CIL .NET
  essaie l'ordre `python`/`python3`/`py` (sous Linux, souvent seul python3 existe).
- Le répertoire de projet Ghidra est sous `os.tmpdir()` au lieu d'un chemin personnel ; les tests Ghidra
  ne supposent plus un chemin d'installation par défaut (`REA_GHIDRA_DIR` obligatoire, couloir live).
- Les tests CLI appellent node via `process.execPath`, pas via le PATH.
- Le lanceur de tests imprime une file d'erreurs plus longue pour le diagnostic CI.

### Vérification / Verification

- Local : 43/43 dans un PATH complet comme dans un PATH étroit sans outils ; exécution depuis un autre répertoire aussi au vert.
- CI : Ubuntu Node 20 + 22 au vert (branche `fix/inceleme-duzeltmeleri` et main).

## [0.7.2] — 2026-10-12

Correctifs de revue approfondie : chemins d'entrée/publication cassés, enveloppe d'erreurs, injection
de surfaces, faux résultats `ok` et robustesse des moteurs. Pour les versions intermédiaires (0.2.0–0.7.1),
voir les fichiers `docs/release-v*.md`.

### Corrigé / Fixed

- `npm start` exécute désormais la vraie entrée (`dist/server.js`) ; l'ancienne cible
  (`dist/facade/createReaPlusServer.js`) était une fabrique sans transport, le serveur ne démarrait jamais.
- `npm test` exécute `scripts/run-tests.mjs` au lieu de l'ancien script pointant hors dépôt ;
  le CI exécute désormais vraiment la suite par défaut (43 fichiers).
- Enveloppe d'erreurs : résultats `ok:false` des outils rea et erreurs levées vont désormais vers MCP
  avec `isError: true` ; fini les rapports ressemblant à des succès.
- Le build copie aussi les fichiers runtime (`frida-agent.js`, scripts Ghidra `.py`) ;
  dans le paquet publié, le moteur Frida ne renvoie plus `engine_unavailable`. `prepublishOnly` ajouté.
- Version ramenée à une seule vérité : `package.json`, `server.json`, `server.ts` tous en 0.7.2.
- Le repli `decompile` de Cutter exécutait `pdf` sans analyse puis renvoyait un `ok` vide ; désormais il exécute
  `aaa;pdf`, une sortie vide donne `capability_unsupported`.
- `korpus-kur` conserve le corpus suivi quand les sources Temp personnelles sont absentes (ne plante pas en CI) ;
  le test d'idempotence mesure à la seconde exécution.

### Sécurité / Security

- Entrées d'adresses validées dans les schémas et les ponts (forme hex/nombre/symbole) ; injection
  de commandes r2/rizin (`;`, échappement `!`) fermée.
- Le chemin cmd.exe de radare2 rejette les métacaractères ; la fermeture tue l'arbre de processus
  (aucun petit-enfant r2 orphelin).
- `rea_jeb_sorgu` ne peut POSTer par défaut que vers loopback ; une cible distante
  exige `REA_JEB_ALLOW_REMOTE=1`, les hôtes link-local/metadata restent bloqués dans tous les cas.
- Sans token HTTP, le serveur avertit bruyamment au démarrage (auth désactivée).

### Honnêteté / Honesty

- `rea_dotnet_metadata` ne comptait comme .NET que sur MZ et déclarait chaque PE .NET ; désormais le vrai
  répertoire CLR (DataDirectory[14]) est vérifié, sans lecteur externe obligatoire.
- `rea_pwn_elf_layout` renvoyait un `ok` « en file » factice au lieu de `capability_unsupported`.
- `stdout_sha256_kısa` est désormais vraiment du SHA-256 (auparavant FNV-1a) ; le faux canal PTY et
  la comparaison pipe/PTY sont supprimés — le canal est honnêtement `pipe`, la comparaison passe par la porte.
- `rea_net_capture` cible vraiment l'URL localhost fournie ; le serveur-leurre n'est monté que pour
  une entrée `data:` et est indiqué dans le résumé.

### Robustesse / Robustness

- RPC de l'agent Frida (`callAgent`, `describe`) avec timeouts ; un inject raté ne laisse plus de
  demi-session (nettoyage detach + carte).
- Re-open/re-attach nettoie les checkpoints de l'ancienne cible ; un rewind ne peut plus réécrire vers le mauvais processus.
- En cas de course sur re-open simultané, le debugger de la session écrasée ne reste pas orphelin
  (x64dbg/cdb/frida).

### Tests / Tests

- Nouveau : `tests/fixes-regression.test.mjs` (12 tests) verrouille ces correctifs.
- Suite par défaut : 43 fichiers / 321 its au vert. Tests d'injection/debug live et Ghidra locale
  sous `npm run test:live` (VM/CI), non exécutés en masse sur la machine principale.

## [0.1.0] — 2026-10-12

Premier paquet fonctionnel : conduit gelé, rea ajouté par-dessus.

### Ajoutés / Added

- `src/conduit-core` : conduit à l'identique, en lecture seule. 30 noms d'outils gelés
  (`health`, `session_open/close/list`, `events_pull`, `static_info`,
  `open/close_target`, `disassemble`, `get_cfg`, `xrefs`, `strings`, `dump`,
  `debug_open/attach/close/state/breakpoint/continue/step/pause/registers/
  callstack/memory/code/thread/plugin/time`, `explain`, `prerequisites`).
  Aucun renommage ; règle verrouillée par `toolNamespace.ts`.
- `src/facade` : 7 modules — `sessionRouter`, `toolNamespace`, `catalogMerge`,
  `createReaPlusServer`, `compactSchema`, `evidenceBundle`, `obligationLedger`.
  Règle de préfixe : tout outil d'origine rea est `rea_*` / `hopper_*` / `ghidra_*` /
  `jeb_*` / `evm_*` / `firmware_*` / `browser_*` / `adb_*`.
- `src/rea-domains` : 19 fichiers de domaines (9 dossiers) — hopper, ghidra, ida, jeb,
  javascript (JsAnalyzer/ReconHarness/BinaryDiff), android (Jadx/Adb/Apktool),
  dotnet (ManagedInspector), wasm-evm (WasmEvmBridge/CrashTimeline/GoPwn/
  DosMips/NativeAot), firmware-browser (Firmware/Browser/ProcessCapture).
- `keccak` : sélecteur EVM hors ligne avec `js-sha3` — `transfer(address,uint256)`
  → `0xa9059cbb`, `approve(address,uint256)` → `0x095ea7b3`.
  Le balayage d'exports WAT est aussi hors ligne, sans `wabt` → `capability_unsupported`.
- Nombre d'outils : 8 outils rea → cible 33+ au total ; dans cette version le serveur exécutable
  sert 30 conduit + 8 rea = 38 outils live (trajectoire 8 -> 33 verrouillée).
  Catalogue unifié : 8 conduit + 9 rea = 17 entrées (`mergedCatalog()`, Cutter ajoutée).
- Serveur exécutable : `src/server.ts` → `dist/server.js` (bin : `rea-plus`).
  Transport : stdio (par défaut) + `POST /mcp` et `GET /health` (stateless,
  porte Bearer `DBG_BRIDGE_TOKEN` identique à conduit).
- Configs : JSON stdio + http sous `configs/claude-desktop`, `configs/cursor`, `configs/opencode`
  (avec explication du placeholder `<REA_PLUS_DIR>`).
- Tests : `tests/namespace.test.mjs` (verrou préfixe + collision) et
  `tests/reaplus.smoke.mjs` (sélecteurs keccak + frozen=30 + catalogue=17).
  Exécution : `node tests/namespace.test.mjs`, `node tests/reaplus.smoke.mjs`.
- Hygiène de paquet : `server.json` (io.github.rea-plus), `LICENSE` (MIT 2026),
  `.gitignore`, `.npmrc`, workflow CI.

### Règles / Policy

- Capacité manquante = pas de stub, `capability_unsupported` + suggestion de téléchargement.
- Les tâches live exigent `confirm:true`. Validation localhost HTTP active.

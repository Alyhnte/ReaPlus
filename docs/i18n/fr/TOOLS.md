# Référence des outils ReaPlus

> Ce fichier est généré automatiquement ; ne le modifiez pas à la main. Source : la
> surface MCP réelle du serveur compilé (`dist/server.js`). Pour le régénérer :
> `npm run build && node scripts/generate-tool-reference.mjs`

## Résumé

- Serveur : `rea-plus` 0.26.0
- Total outils : 328
- Total resources : 2
- Total prompts : 7
- Outils avec outputSchema : 326
- Outils avec annotations : 328

## Outils

### `close_target`

Release the binary target (and its radare2 process) held by a session.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `closed`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_attach`

Attach by pid, or, on a frida session, connect to a listening Frida Gadget (gadget host:port) or a running mobile package on USB (usb + package). cdb and x64dbg pause on attach (break_on_entry=false resumes); frida cannot suspend, so the target keeps running and the reply says so. The target keeps running after debug_close.

- Champs d'entrée :
  - `auto_analyze` (boolean, optionnel) — Run x64dbg auto-analysis after attaching (slower).
  - `break_on_entry` (boolean, optionnel) — Pause the debuggee right after attaching.
  - `gadget` (string, optionnel) — Frida Gadget listen address host:port. For targets that cannot be attached by pid.
  - `package` (string, optionnel) — Process or mobile package name. Defaults to Gadget. Required with usb.
  - `pid` (integer, optionnel) — Live process id. Required unless gadget or usb is set.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `usb` (boolean, optionnel) — Use the USB Frida device (phone or tablet) instead of a host:port Gadget.
- outputSchema : présent (champs : `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `path`, `pid`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_breakpoint`

Set, remove, or list breakpoints. address: hex, decimal, module!export, or an engine expression. Default type: software (cdb, x64dbg), hardware_execute (frida, its only type, main thread, 4 slots). condition: cdb uses MASM (@rcx==0x32), frida JavaScript over regs (parseInt(regs.rcx)===50), x64dbg its own expressions. size applies to data breakpoints.

- Champs d'entrée :
  - `action` (enum, optionnel)
  - `address` (string | number, optionnel) — Required for set/remove; ignored for list.
  - `condition` (string, optionnel) — Break condition expression (set only).
  - `log_text` (string, optionnel) — Log text on hit (set only).
  - `name` (string, optionnel) — Breakpoint name (set only).
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, optionnel) — Watched bytes for hardware_read/write/access (default 1).
  - `type` (enum, optionnel)
- outputSchema : présent
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_callstack`

Read the current thread's call stack (address, module, function per frame).

- Champs d'entrée :
  - `max_frames` (integer, optionnel) — Max frames returned (default 50).
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `frames`, `session_id`, `threadId`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_close`

Close the session's debug target (cdb, frida or x64dbg). Launched targets are stopped; attached targets are detached and left running. Breakpoints are removed first.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `closed`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_code`

Live code: disassemble at an address (default: the stopped instruction pointer), assemble one instruction into memory (cdb and x64dbg), or run until an address. Requires confirm:true.

- Champs d'entrée :
  - `action` (enum, requis)
  - `address` (string | number, optionnel) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
  - `confirm` (boolean, optionnel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `count` (integer, optionnel) — Instruction count for disassemble (default 12).
  - `instruction` (string, optionnel) — Single instruction for assemble.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_continue`

Resume the debuggee until the next breakpoint or exit. reason=running means no stop arrived within timeout_ms and the target is still running (use debug_wait or debug_pause). wait=false returns at once. Stops are also posted to events_pull.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, optionnel) — How long to wait for a stop.
  - `wait` (boolean, optionnel) — Block until a stop (default true).
- outputSchema : présent (champs : `address`, `reason`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_memory`

Live process memory: read, search, or dump. Requires confirm:true. Without it the call returns confirmation_required and does not touch the debuggee.

- Champs d'entrée :
  - `action` (enum, requis)
  - `address` (string | number, optionnel) — Read/dump address.
  - `confirm` (boolean, optionnel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `length` (integer, optionnel) — Search length in bytes. Default: the whole main module without start_address, else 4096.
  - `max_results` (integer, optionnel)
  - `pattern` (string, optionnel) — Search pattern. Hex bytes, or ascii when search_type is ascii.
  - `search_type` (enum, optionnel)
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `size` (integer, optionnel) — Byte count for read (default 64) or dump (default 256).
  - `start_address` (string | number, optionnel) — Address as hex ("0x140001000"), decimal, or an engine expression ("cip").
- outputSchema : présent
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_modules`

Modules and symbols of the live target. list: loaded modules. exports: exports of `module` matching `filter` (* wildcard). resolve: `symbol` as module!name to an address. symbol: which module and symbol an `address` belongs to.

- Champs d'entrée :
  - `action` (enum, optionnel)
  - `address` (string | number, optionnel) — Address for symbol.
  - `filter` (string, optionnel) — Name pattern with * wildcards.
  - `limit` (integer, optionnel) — Max rows (default 200).
  - `module` (string, optionnel) — Module name for exports.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `symbol` (string, optionnel) — module!name for resolve.
- outputSchema : présent
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_open`

Open a PE target for live debugging on this session's debug engine (cdb, frida or x64dbg). Auto-detects x86/x64. With break_on_entry the debuggee stays paused: x64dbg on the entry point, cdb on the loader breakpoint (first debug_continue reaches the entry), frida suspended.

- Champs d'entrée :
  - `auto_analyze` (boolean, optionnel) — Run x64dbg auto-analysis after loading (slower). x64dbg only.
  - `break_on_entry` (boolean, optionnel) — Stop at the entry point after loading.
  - `command_line_args` (string, optionnel) — Command line arguments for the debuggee.
  - `path` (string, requis) — Filesystem path of the PE binary to debug.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `architecture`, `attached`, `engine`, `entry_point`, `mode`, `module_base`, `module_entry`, `opened`, `path`, `pid`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_pause`

Asynchronously break a running debuggee. Idempotent when already paused.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `address`, `reason`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_plugin`

Dump and anti-debug helpers. status: what is available (and Scylla/ScyllaHide files on x64dbg). dump: write the main module from memory to output_path with section headers unmapped; imports are not rebuilt. hide: clear the PEB debugger flags (cdb) or run x64dbg hide; frida is not a debugger and reports capability_unsupported. Requires confirm:true.

- Champs d'entrée :
  - `action` (enum, requis)
  - `confirm` (boolean, optionnel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `output_path` (string, optionnel) — File written by dump.
  - `overwrite` (boolean, optionnel) — Allow dump to replace an existing file.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_registers`

Read debuggee registers (general + flags; segment/debug optionally).

- Champs d'entrée :
  - `include_debug` (boolean, optionnel) — Include debug registers.
  - `include_segment` (boolean, optionnel) — Include segment registers.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `debug`, `flags`, `general`, `segment`, `session_id`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_state`

Report live debug state (running/paused/terminated + pause reason) and the open target, if any.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_step`

Single-step the debuggee (into or over calls) and report the new location.

- Champs d'entrée :
  - `count` (integer, optionnel) — Steps to take (default 1).
  - `kind` (enum, optionnel)
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `address`, `disassembly`, `function`, `kind`, `module`, `registers`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_thread`

Live threads: list, select, freeze, thaw, or read one thread's context. The id is the value returned by list (cdb index, x64dbg/frida OS thread id). Requires confirm:true. Frida has no suspend or switch API.

- Champs d'entrée :
  - `action` (enum, requis)
  - `confirm` (boolean, optionnel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `thread_id` (integer, optionnel)
- outputSchema : présent
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_time`

Checkpoint snapshot, the checkpoint timeline, and rewind of one checkpoint. A checkpoint is the active thread's registers, the thread list, the code window at the instruction pointer, the stack window, and any memory_regions given; rewind writes those back. Requires confirm:true.

- Champs d'entrée :
  - `action` (enum, requis)
  - `checkpoint_id` (string, optionnel)
  - `confirm` (boolean, optionnel) — Must be true or the tool returns confirmation_required and does not touch the debuggee.
  - `memory_regions` (object[], optionnel) — Data to capture too (globals, heap objects).
  - `memory_size` (integer, optionnel) — Bytes captured at the instruction pointer (default 64).
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `stack_size` (integer, optionnel) — Bytes captured at the stack pointer (default 256, 0 skips).
- outputSchema : présent
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `debug_wait`

Wait for the next stop of a running debuggee without resuming a stopped one. Returns reason=running if none arrives within timeout_ms; an already stopped target is reported at once.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `timeout_ms` (integer, optionnel) — Wait window (default 10000).
- outputSchema : présent (champs : `address`, `reason`, `session_id`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `debug_watch`

Who touches this address: arm a hardware data breakpoint, resume, record up to max_hits accesses (instruction after the access, symbol, thread, stack, new value), resume after each, then remove it. Leaves the target running unless it stopped for something else. Requires confirm:true.

- Champs d'entrée :
  - `access` (enum, optionnel) — Default write.
  - `address` (string | number, requis) — Watched address (size-aligned).
  - `confirm` (boolean, optionnel) — Must be true; otherwise confirmation_required.
  - `max_hits` (integer, optionnel) — Stop after this many hits (default 5).
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
  - `size` (number | number | number | number, optionnel) — Watched bytes (default 4).
  - `timeout_ms` (integer, optionnel) — Observation window (default 5000).
- outputSchema : présent (champs : `access`, `address`, `ended`, `engine`, `hits`, `session_id`, `size`, `target_state`, `total_hits`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `disassemble`

Disassemble instructions at an address (linear, `count` ops) or a whole function. Defaults to the entry function.

- Champs d'entrée :
  - `address` (string | number, optionnel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `count` (integer, optionnel) — Max ops (default 32 at an address; a function is listed whole unless given).
  - `function` (string, optionnel) — Function name or address, e.g. "entry0".
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `count`, `location`, `ops`, `session_id`, `text`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `dump`

Read raw bytes at an address as hexdump text or a JSON byte array.

- Champs d'entrée :
  - `address` (string | number, requis) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optionnel)
  - `length` (integer, optionnel) — Bytes to read (default 128).
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `address`, `bytes`, `format`, `length`, `session_id`, `text`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `events_pull`

Pull events stored for one application session since a sequence number. This does not subscribe to push notifications.

- Champs d'entrée :
  - `after` (integer, optionnel) — Return events with seq greater than this.
  - `limit` (integer, optionnel)
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `events`, `retainedFrom`, `session_id`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `explain`

Short Turkish explanation of an assembly window: what the region does, where it jumps, and which calls notify the user or the system. Pass instructions already disassembled, or a session_id. A live debug session is read only when confirm is true. Call this when the user asks what the assembly means.

- Champs d'entrée :
  - `address` (string | number, optionnel) — Address to disassemble when instructions are omitted.
  - `confirm` (boolean, optionnel) — Required only when explain itself disassembles a live debug session. Pasted instructions skip this.
  - `count` (integer, optionnel) — How many instructions to read (default 16).
  - `instructions` (object[], optionnel) — Already fetched ops. When set, the debugger is not called.
  - `session_id` (string, optionnel) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `atlamalar`, `bildirimler`, `cagrilar`, `dil`, `gosterilen`, `kaynak`, `komut_sayisi`, `ozet`, `satirlar`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `get_cfg`

Control-flow graph of a function as JSON and/or Graphviz DOT. Defaults to the entry function.

- Champs d'entrée :
  - `address` (string | number, optionnel) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `format` (enum, optionnel)
  - `function` (string, optionnel) — Function name or address, e.g. "entry0".
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `dot`, `function`, `json`, `location`, `session_id`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `health`

Report bridge liveness. Does not touch a debugger engine.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `name`, `protocol`, `sessions`, `status`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `open_target`

Open a binary target for static analysis in a radare2 session. Only mode 'static' is supported; anything else is a capability error. Requires r2 on PATH.

- Champs d'entrée :
  - `mode` (string, optionnel) — Analysis mode. Only "static" is supported.
  - `path` (string, requis) — Filesystem path of the binary to analyze.
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `engine`, `mode`, `opened`, `path`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `prerequisites`

Check the programs Conduit uses (radare2, x64dbg, cdb, Python, Frida, Graphviz, ScyllaHide). Missing ones include a download URL and where to put the files. The bridge does not download them. Call this when a tool is missing or before choosing an engine.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `araclar`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=true, readOnlyHint=true)

### `reaplus_adb_app_info`

Installed app on a device (read-only): version, APK paths incl. splits, pid, debuggable, permission states.

- Champs d'entrée :
  - `paket` (string, requis)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_devices`

List of connected devices (bounded paging).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
- outputSchema : présent (champs : `arac`, `cihazTurleri`, `cihazlar`, `limit`, `offset`, `ok`, `toplam`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_install`

Install an APK on a connected device (adb install -r). Changes the device.

- Champs d'entrée :
  - `apk_path` (string, requis)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `apk`, `arac`, `ok`, `sonuc`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_logcat`

Device logcat: newest lines by default (offset reads from the start); filter by package, pid or level.

- Champs d'entrée :
  - `offset` (integer, optionnel)
  - `paket` (string, optionnel)
  - `pid` (integer, optionnel)
  - `satir` (integer, optionnel)
  - `seri` (string, optionnel)
  - `seviye` (enum, optionnel)
- outputSchema : présent (champs : `arac`, `offset`, `ok`, `pid`, `satirlar`, `toplam_satir`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_ls`

List a remote directory via adb shell ls (bounded paging).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `arac`, `girdiler`, `limit`, `offset`, `ok`, `toplam`, `yol`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_packages`

List of installed packages (scope + bounded paging).

- Champs d'entrée :
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `scope` (enum, optionnel)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `arac`, `limit`, `offset`, `ok`, `paketler`, `scope`, `toplam`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_pull`

Run adb pull into a local file (REA_ADB_BIN or adb on PATH).

- Champs d'entrée :
  - `out` (string, requis)
  - `remote` (string, requis)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `arac`, `bayt`, `cikis`, `ok`, `uzak`, `yerel`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_adb_screencap`

Save a screenshot of the connected Android device to out.

- Champs d'entrée :
  - `out` (string, requis)
  - `seri` (string, optionnel)
- outputSchema : présent (champs : `arac`, `bayt`, `ok`, `yol`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_afl_fuzz`

Fuzz a program with AFL++. EXECUTES THE TARGET. Accepts a C/C++ source file (compiled with afl-cc) or a Linux ELF (QEMU mode); uses local afl-fuzz or the aflplusplus/aflplusplus Docker image. Returns the saved crash inputs. REAFZ test targets run in the built-in mutator.

- Champs d'entrée :
  - `args` (string[], optionnel) — Target arguments; @@ is replaced by the input file (default: stdin)
  - `path` (string, requis)
  - `seconds` (integer, optionnel)
  - `seeds` (string, optionnel) — Seed file or folder
- outputSchema : présent (champs : `arac`, `crashes`, `engine`, `execs_done`, `hangs`, `ok`, `paths_found`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_analysis_settings`

Effective analysis settings from the real env parsers (per-section errors, no silent defaults).

- Champs d'entrée : aucun
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_analysis_settings_validate`

Validate proposed setting changes with the real parsers (never mutates process.env).

- Champs d'entrée :
  - `changes` (object, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_axml_inspect`

[FAST OFFLINE, NO JAVA] Pure-TS Android Binary XML (AXML) and resources.arsc decoder from APK, raw AndroidManifest.xml or raw resources.arsc.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_dinamik_recete`

Android dynamic-analysis recipe for an APK: real package name, host tool/AVD/device probe. Nothing is run on the device.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `ok`, `recete`, `yoklama`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_android_forensics_inspect`

Inspect Android .ab backup archives (zlib TAR) and offline Android bugreports (sections, services, crashes) without adb.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni`

Extract static JNI bindings from native source text (offline).

- Champs d'entrée :
  - `dosya` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_jni_map`

[FAST OFFLINE, NO JAVA] Pure-TS APK/DEX ACC_NATIVE <-> embedded .so ELF JNI bridge mapper (Java_* matches, JNI_OnLoad dynamic libs, orphan exports, security posture classes).

- Champs d'entrée :
  - `max_dex_classes` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_manifest_audit`

Manifest risk list for an APK: exported components, deep links, network security config, cleartext, debuggable, backup.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_android_recete_dogrula`

Dry-run validation of an Android dynamic-analysis recipe.

- Champs d'entrée :
  - `text` (string, requis) — Recipe JSON from reaplus_android_dinamik_recete
- outputSchema : présent (champs : `adim_sayisi`, `arac`, `ok`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_angr_explore`

Symbolically explore a program. Real binaries run through angr (needs Python with angr; set REA_ANGR_PYTHON to pick the interpreter) with optional find/avoid addresses; REAVM test programs run in the built-in interpreter.

- Champs d'entrée :
  - `avoid` (string, optionnel)
  - `find` (string, optionnel)
  - `path` (string, requis)
  - `timeout_sec` (integer, optionnel)
- outputSchema : présent (champs : `arac`, `arch`, `constraints`, `engine`, `entry`, `found_stdin`, `ok`, `paths`, `stashes`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_anti_analysis_scan`

[FAST OFFLINE] Detect Anti-Debug (PEB/NtQuery/ptrace/TracerPid), Anti-Frida, Anti-VM/Sandbox (VMware/VBox/KVM/CPUID/RDTSC) and Anti-Root/Jailbreak indicators with offsets and score.

- Champs d'entrée :
  - `max_bytes` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_detect`

NativeAOT signals scanned in the PE (b64dosya or path).

- Champs d'entrée :
  - `b64dosya` (string, optionnel)
  - `metin` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_objc`

ObjC message syntax in text or a binary (path).

- Champs d'entrée :
  - `path` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_profile`

AOT/ObjC/Swift string scan of the binary plus the CLR runtime header when the PE COM directory points at a COR20 header. major, minor, flags, and entryPoint come from that header. iskelet stays true because ObjC and Swift remain string scans.

- Champs d'entrée :
  - `b64dosya` (string, optionnel)
  - `metin` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_aot_swift`

Swift mangled symbols in text or a binary (path).

- Champs d'entrée :
  - `path` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_api_hash_emu`

[FAST OFFLINE] 180+ Win32/NTAPI hash resolver (ROR13/ROR7/DJB2/FNV1a/CRC32/SDBM) + isolated gas-limited pure-TS x86/x64 decryptor micro-emulator.

- Champs d'entrée :
  - `hex_code` (string, optionnel)
  - `max_steps` (integer, optionnel)
  - `mode` (enum, optionnel)
  - `names` (string[], optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_diff`

Diff two APKs: permissions, components, DEX classes/methods, native libs, files and signer certificates.

- Champs d'entrée :
  - `a` (string, requis)
  - `b` (string, requis)
  - `limit` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_signature`

APK signature schemes v1/v2/v3/v3.1, signer certificate SHA-256 and Janus/layout anomalies. Reads structure only; does NOT cryptographically verify (use apksigner).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apk_splits`

Read split APK roles and zip entry counts from a directory. Does not run apktool.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `apkler`, `arac`, `dizin`, `ok`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apktool_build`

Rebuild an APK from a decoded directory. The output is UNSIGNED (sign before installing).

- Champs d'entrée :
  - `dir` (string, requis)
  - `out` (string, requis)
- outputSchema : présent (champs : `arac`, `ciktiApk`, `ok`, `proje`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_caps`

Check whether apktool is available.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `aapt2`, `aapt2Tamam`, `apktool`, `arac`, `ok`, `surumGozlem`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_decode`

APK decode (resources + smali). Overwrites an existing out directory (-f).

- Champs d'entrée :
  - `apk_path` (string, requis)
  - `frame_dir` (string, optionnel)
  - `out` (string, requis)
- outputSchema : présent (champs : `apk`, `arac`, `ciktiDir`, `ok`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_framework`

Install a framework APK (system package id). App APKs are refused unless frame_dir isolates the install.

- Champs d'entrée :
  - `frame_dir` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `apk`, `arac`, `frame_dir`, `ok`, `paket_kimligi`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_info`

Versions of the installed apktool and aapt2.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `aapt2`, `arac`, `ok`, `surum`, `surumGozlem`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_apktool_resources`

List apktool res/values locale tables with bounded paging.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `locale` (string, optionnel)
  - `offset` (integer, optionnel)
  - `projeDir` (string, requis)
- outputSchema : présent (champs : `arac`, `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_app_graph`

Project an application graph from supplied nodes/edges JSON (bounded).

- Champs d'entrée :
  - `text` (string, requis) — JSON {nodes: [{id, kind?}], edges: [{from, to, kind?}]} or {sources: [name]}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_bundle`

Layout of an Apple .app bundle.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_macho`

Mach-O sihir + dyld listesi.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_apple_plist`

Read the keys of an Info.plist.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_archive_extract`

Extract one entry from an APK/HAP/IPA/VSIX/wheel/ZIP to a new path (zip-slip safe, never overwrites).

- Champs d'entrée :
  - `entry` (string, requis)
  - `out` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_artifact_query`

[ZERO-LOSS MEMORY] Filter, grep, paginate, or cluster ('cluster') SHA-256 verified retained artifacts.

- Champs d'entrée :
  - `artifact_id` (string, requis)
  - `artifact_ids` (string[], optionnel)
  - `grep` (string, optionnel)
  - `imported_node_id` (string, optionnel)
  - `key` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path_prefix` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_asar_extract`

Extract an Electron ASAR (one entry to a file, or everything into a new directory); traversal and links are skipped.

- Champs d'entrée :
  - `entry` (string, optionnel)
  - `out` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_auditlog_inspect`

Parse an auditd text log offline: record types and counts, events grouped by serial (syscall, uid, auid, exe, argv, paths, success) and timestamps.

- Champs d'entrée :
  - `limit` (integer, optionnel) — Events returned (default 50)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_authenticode_verify`

Verify Authenticode validity incl. catalog signatures and certificate chain (Windows Get-AuthenticodeSignature).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `gecerli`, `ok`, `signature_type`, `status`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_autopilot`

[START HERE / AUTO-PILOT] Autonomous single-call offline triage across 25+ file, archive, mobile, firmware, ML, Web3, game, crash, and directory scenarios. Runs all safe offline tools at 0 extra LLM tokens, correlates a 0-100 risk score, recommends Top-K MoE experts, and raises structured needs_agent_decision escalations only when agent reasoning or permission is needed.

- Champs d'entrée :
  - `goal` (string, optionnel)
  - `include_evidence` (boolean, optionnel)
  - `max_dir_targets` (integer, optionnel)
  - `path` (string, requis)
  - `svd_xml` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_beam_inspect`

Inspect an Erlang BEAM file offline: FOR1/BEAM chunk table with truncation flag.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_full`

One behaviour report from API events (and optional network events).

- Champs d'entrée :
  - `api` (string, requis) — JSON array of {api, args?, zaman?} or {no: syscall number, zaman?}
  - `net` (string, optionnel) — JSON array of {kaynak, zaman, detay}
- outputSchema : présent (champs : `bulgular`, `cizelge`, `ok`, `ozet`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_behavior_timeline`

Sort behaviour events by time and summarize them per source.

- Champs d'entrée :
  - `olaylar` (string, requis) — JSON array of {kaynak: "api"|"syscall"|"net"|"dosya"|"process", zaman: number or ISO time, detay: text}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_best_motor`

Pick the best engine for a target type (pe, elf, macho, apk, dex, wasm, evm, firmware, browser) from the candidates, by a fixed score table. Unknown engine names are rejected.

- Champs d'entrée :
  - `adaylar` (string[], requis) — Candidate engine names, e.g. ["ghidra","ida"]
  - `tip` (string, requis) — Target type, e.g. pe
- outputSchema : absent
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_gadgets`

Scan the executable sections of an x86/x86-64 ELF or PE for ROP/JOP gadgets (filter, paging).

- Champs d'entrée :
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `max_insns` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_binary_hardening`

Cross-format (PE/ELF/Mach-O) mitigations, 0-100 score, risks, adjustable table budget.

- Champs d'entrée :
  - `max_table_entries` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_fonksiyonlar`

Functions of a PE/ELF file with address, size and hash (boundaries from .pdata or ELF symbols, else ret bytes).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `bicim`, `dosya`, `fonksiyonlar`, `istatistik`, `ok`, `sayi`, `sembollu`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_bindiff_karsilastir`

Function-level diff of two PE/ELF builds: added, removed, changed and identical functions (.pdata or symbol boundaries).

- Champs d'entrée :
  - `new_path` (string, optionnel)
  - `old_path` (string, optionnel)
  - `text` (string, optionnel) — Alternative: JSON {"eski": path, "yeni": path}
- outputSchema : présent (champs : `arac`, `aynen`, `cikarilan`, `degisen`, `eklenen`, `eski`, `istatistik`, `ok`, `ozet`, `yeni`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_caps`

Check whether a browser is available for the browser tools.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_click`

Open a page, click a selector, return the post-click state; optional screenshot (out).

- Champs d'entrée :
  - `max_chars` (integer, optionnel)
  - `out` (string, optionnel)
  - `selector` (string, requis)
  - `url` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_compare`

Compare offline HAR captures or PNG screenshots (region diff + optional diff image).

- Champs d'entrée :
  - `a` (string, requis)
  - `b` (string, requis)
  - `diff_image_path` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `regions` (object[], optionnel)
  - `threshold` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_browser_har_import`

HAR import (offline summary + retained paging).

- Champs d'entrée :
  - `detail` (enum, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_nav`

Open a page: title, final URL, capped HTML; optional screenshot (out). Uses REA_CDP_URL when set, else headless Chromium.

- Champs d'entrée :
  - `max_chars` (integer, optionnel)
  - `out` (string, optionnel)
  - `url` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_scenario`

Run goto/click/type/wait steps in one browser session. text: JSON array of {action,target,value,ms} or {steps,dryRun}.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_shot`

Save a full-page screenshot of a URL to out.

- Champs d'entrée :
  - `out` (string, requis)
  - `url` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_browser_targets`

List CDP targets from the configured endpoint (no browser launch).

- Champs d'entrée : aucun
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_byte_entropy`

Sliding-window Shannon entropy, chi-square randomness, per-section entropy, and packed/encrypted region detection.

- Champs d'entrée :
  - `path` (string, requis)
  - `threshold` (number, optionnel)
  - `window_size` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_capability_matrix`

[FAST OFFLINE] CAPA-Lite behavioral & MITRE ATT&CK engine: correlates PE/ELF/Mach-O/APK APIs, permissions, crypto & anti-analysis into 35+ multi-indicator techniques.

- Champs d'entrée :
  - `max_bytes` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_case`

Case file per target: add findings with severity, code, test and artifact_id evidence; then show, bundle (evidence bundle), ledger (obligations) or report (Markdown).

- Champs d'entrée :
  - `action` (enum, requis)
  - `artifact_id` (string, optionnel) — art_ id of a retained tool result
  - `code` (string, optionnel)
  - `finding` (string, optionnel) — Finding title (add)
  - `note` (string, optionnel)
  - `severity` (enum, optionnel)
  - `target` (string, requis) — Target file path or its SHA-256
  - `test` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, openWorldHint=false, readOnlyHint=false)

### `reaplus_config_suggest`

MCP client config for this server: absolute server path and the env variables of the given (or detected) engines.

- Champs d'entrée :
  - `bulunan` (string[], optionnel) — Engine or env names; omit to probe this machine
- outputSchema : présent (champs : `snippet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_console_yakala`

Console messages of a page, collected for sure_ms.

- Champs d'entrée :
  - `sure_ms` (integer, optionnel) — Listening time, default 1000
  - `url` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_coverage`

Coverage ratio: examined items out of total.

- Champs d'entrée :
  - `incelenen` (integer, requis)
  - `toplam` (integer, requis)
- outputSchema : présent (champs : `arac`, `kalan`, `ok`, `oran`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_append`

Append one crash event to a list and return the new list (details.olaylar) for the next call.

- Champs d'entrée :
  - `olay` (string, requis) — One event object as JSON
  - `olaylar` (string, requis) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}; [] to start
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_hint`

Root-cause hints for crash events: most frequent signal@pc, null dereference, poisoned registers, signal meaning.

- Champs d'entrée :
  - `olaylar` (string, requis) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_kayit_parse`

Parse a recorded crash log (text, or a single-line path): signal, threads, frames and register dump lines. Nothing is executed.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `arac`, `ok`, `registerlar`, `sinyal`, `threadSayisi`, `threadler`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_ozet`

Short summary of a recorded crash log (text or path): signal, thread count, first frame of the crashed thread, register count.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `arac`, `ilkFrame`, `ok`, `registerSayisi`, `sinyal`, `threadSayisi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crash_timeline`

One line per crash event, sorted by time when every event has one.

- Champs d'entrée :
  - `olaylar` (string, requis) — JSON array of {signal, pc, regs?: {name: value}, time?, note?}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_crypto_constants`

[FAST OFFLINE] Findcrypt-style scanner for 20+ crypto tables/IVs (AES S-Box, ChaCha20, SHA-256/512, MD5, CRC32, Blowfish, DES, SM4, TEA/XTEA, Curve25519, Base64) with PE section/RVA mapping.

- Champs d'entrée :
  - `max_bytes` (integer, optionnel)
  - `max_hits` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_cutter_caps`

Check whether Rizin/Cutter is available.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `arac`, `motorlar`, `ok`, `pdc`, `surum`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_decompile`

Pseudo-code via rz-ghidra/pdc/radare2 pdc; falls back to disassembly (see kaynak).

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `kaynak`, `kod`, `not`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_disasm`

Rizin/Cutter disassembly at addr.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `ok`, `ops`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_funcs`

List the functions of a binary with Rizin/Cutter.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_strings`

[EXTERNAL] Cutter/rizin string list, paged (prefer reaplus_file_strings for fast offline strings).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `offset`, `ok`, `strings`, `toplam`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_cutter_xrefs`

Cross-references to addr, via Rizin/Cutter.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_deb_inspect`

Inspect a Debian .deb package offline: ar members and control.tar file list. Does not extract or install.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_devicetree_inspect`

Inspect a devicetree blob (DTB) offline: node names and properties with bounds checks.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dex_search`

Java-free DEX search in an APK or .dex: classes, methods, strings, and bytecode xrefs (invoke / const-string).

- Champs d'entrée :
  - `kind` (enum, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `query` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_match`

Function matching; a and b are JSON arrays of names or {name, sig?, body?}.

- Champs d'entrée :
  - `a` (string, requis)
  - `b` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_diff_summary`

Added/removed/changed names; a and b are JSON arrays of names or {name, sig?, body?}.

- Champs d'entrée :
  - `a` (string, requis)
  - `b` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_doctor_probe`

Which analysis engines are installed (env override, PATH, known folders) and how to install the missing ones. Runs nothing unless versions is true.

- Champs d'entrée :
  - `engines` (string[], optionnel) — Engine names; omit for all
  - `versions` (boolean, optionnel) — Also run each engine's version command
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_com`

Detect whether a file is a DOS COM program.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_int21`

INT 21h call offsets and AH values (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_mz`

MZ header: CS:IP, SS:SP, relocations, e_lfanew (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dos_psp`

PSP struct parse (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dosya_izi`

Files written and read, extracted from recorded API events.

- Champs d'entrée :
  - `text` (string, requis) — JSON array of {api, args?, path?, key?}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_cil`

CIL method dump with type names and IL bodies (paged).

- Champs d'entrée :
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `assembly`, `dosya`, `filtre`, `govdeler`, `method_sayisi`, `methods`, `not`, `ok`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_dotnet_cil_inspect`

[FAST OFFLINE] Pure-TS ECMA-335 .NET metadata + CIL opcode disassembler (#US strings, MethodDef IL, obfuscators) and Unity IL2CPP global-metadata.dat literal extractor.

- Champs d'entrée :
  - `max_methods` (integer, optionnel)
  - `max_us_strings` (integer, optionnel)
  - `method_filter` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dotnet_metadata`

Assembly name/version, references, P/Invoke modules, type and method names from the ECMA-335 tables.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `assembly`, `clr`, `dosya`, `methods`, `not`, `ok`, `referanslar`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_dump_triage`

Triage a Windows crash dump with cdb !analyze -v: exception or bugcheck, faulting stack, failure bucket and modules. Offline unless symbol_server is true.

- Champs d'entrée :
  - `path` (string, requis)
  - `symbol_server` (boolean, optionnel) — Download symbols from the Microsoft symbol server
  - `symbols` (string, optionnel) — Local symbol folder
  - `timeout_ms` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_dwarf_ozet`

Summary of the DWARF debug information of an ELF.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `fonksiyonAdlari`, `ok`, `subprogramSayisi`, `unitSayisi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_fuses`

Read Electron fuse wire bytes after the fuse sentinel. Does not launch Electron.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `declaredLength`, `dosya`, `eksikFuseler`, `fuses`, `kapsama`, `not`, `ok`, `surum`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_ipc`

Extract static IPC channels from Electron source text (offline, no execution).

- Champs d'entrée :
  - `dosya` (string, optionnel)
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_electron_window`

Classify BrowserWindow option keys and flag unsafe webPreferences. Does not open a window.

- Champs d'entrée :
  - `text` (string, requis) — BrowserWindow options as a JSON object
- outputSchema : présent (champs : `arac`, `bilinen`, `bilinmeyen`, `calisiyor`, `ok`, `uyarilar`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_elf_deep`

Deep ELF inspection: Notes, PT_DYNAMIC symbols, load bases, Linux .ko, ABI profile, debuglink CRC32.

- Champs d'entrée :
  - `candidate_path` (string, optionnel)
  - `max_candidate_bytes` (integer, optionnel)
  - `max_symbols` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_bundle`

Assemble a tamper-evident evidence bundle from items (inline text or ev_ references) and the retained entries they reference.

- Champs d'entrée :
  - `ogeler` (string, requis) — JSON array of {ad: name, inline?: short text, ref?: "ev_..."}
  - `sakli` (string, optionnel) — JSON array of retained {id: "ev_...", sha256, bytes, mime}; default []
- outputSchema : présent (champs : `digest`, `items`, `retained`, `tools_sha256`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_markdown`

Verify a reaplus_evidence_bundle JSON and render a deterministic redacted Markdown triage report.

- Champs d'entrée :
  - `text` (string, requis)
  - `title` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evidence_verify`

Check the digests of an evidence bundle.

- Champs d'entrée :
  - `text` (string, requis) — Bundle JSON as returned by reaplus_evidence_bundle
- outputSchema : présent (champs : `ok`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_disasm`

EVM bytecode disassembly (hex, or path to hex/raw bytecode).

- Champs d'entrée :
  - `hex` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `arac`, `detay`, `ok`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selector`

EVM 4-byte selector (keccak, offline); parameter names are stripped and uint/int canonicalized.

- Champs d'entrée :
  - `sig` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_selectors`

EVM selectors from the dispatcher pattern (hex or path).

- Champs d'entrée :
  - `hex` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evm_stats`

EVM opcode statistics (hex or path).

- Champs d'entrée :
  - `hex` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_evtx_inspect`

Decode a Windows Event Log (.evtx) offline: EventID, provider, channel, computer and EventData per record, EventID counts and security highlights (also reads Kubernetes audit logs).

- Champs d'entrée :
  - `event_id` (integer, optionnel) — Return only this EventID
  - `limit` (integer, optionnel) — Records returned (default 100)
  - `offset` (integer, optionnel) — Skip this many matching records
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_gate`

[MOE GATE] Activate Top-K domain experts (covering every ReaPlus tool) by natural-language intent, target path, or explicit expert IDs. Returns only the active expert tool schemas for reaplus_expert_run without bloating context.

- Champs d'entrée :
  - `experts` (string[], optionnel)
  - `intent` (string, optionnel)
  - `path` (string, optionnel)
  - `top_k` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_expert_run`

[MOE EXECUTOR] WARNING: this runs the named tool, including tools that write files, start programs or touch live processes. Check the 'tool' argument before approving. Execute any ReaPlus domain expert tool on demand (even when hidden in REA_TOOLSETS=moe) through the full security, arg-normalization, error-recovery, and zero-loss artifact spillover pipeline.

- Champs d'entrée :
  - `arguments` (object, optionnel)
  - `tool` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fallback`

Chain to try when an engine is missing. Without mevcut, installed engines are detected on this machine.

- Champs d'entrée :
  - `birincil` (string, requis) — Preferred engine, e.g. ghidra
  - `mevcut` (string[], optionnel) — Available engines; omit to probe
- outputSchema : absent
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_file_strings`

[FAST OFFLINE] Bounded ASCII/UTF-16LE string extractor with automatic IOC categorization (URLs redacted, IPs, paths, APIs) and paging.

- Champs d'entrée :
  - `include_utf16` (boolean, optionnel)
  - `limit` (integer, optionnel)
  - `min_length` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `pattern` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_caps`

Probe firmware extractors (binwalk, unblob) and offline readers on this host.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_extract`

Extract a firmware image with unblob or binwalk. Linux host only; writes <path>.extracted.

- Champs d'entrée :
  - `path` (string, requis)
  - `timeout_s` (integer, optionnel)
  - `tool` (enum, optionnel)
- outputSchema : présent (champs : `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_firmware_fs_inspect`

Inspect firmware/containers offline: romfs, ISO9660+RockRidge, SquashFS, cpio (list + extract_path for romfs/cpio/SquashFS), Intel IFD, Coreboot, TRX, OTA, FPGA, Chromium .pak.

- Champs d'entrée :
  - `extract_path` (string, optionnel)
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_handoff`

Verify a firmware image (size, SHA-256, detected formats) and hand it off to a Linux agent.

- Champs d'entrée :
  - `neden` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `handoff`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_firmware_mmio_scan`

Scan raw firmware/ELF for ARM64 MOVZ/MOVK and 32-bit literal MMIO peripheral addresses with optional CMSIS-SVD XML register mapping.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
  - `svd_xml` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_aot_header`

Dart snapshot header (f5f5dcdc): kind, version hash, features.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_blutter`

Dart analysis via Blutter (lib/<abi> directory, libapp.so or APK; honest error if missing).

- Champs d'entrée :
  - `path` (string, requis)
  - `timeout_s` (integer, optionnel)
- outputSchema : présent (champs : `izler`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_payload`

Locate the Flutter payload files of an app.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `izler`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_scan`

Look for Flutter/Dart traces in an app.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `buildId`, `dartMi`, `motor`, `ok`, `summary`, `tool`, `tur`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_flutter_snapshot`

Flutter AOT snapshot info: symbols, snapshot kind, 32-char version hash and features.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `dartMi`, `dartSurumu`, `details`, `izolasyon`, `magic`, `ok`, `summary`, `tool`, `tur`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_frida_api`

Trace calls (name, 4 raw args, retval) for a while. desen: * (imports of the program), module, function or module!function, with * wildcards.

- Champs d'entrée :
  - `desen` (string, optionnel)
  - `limit` (integer, optionnel)
  - `pid` (integer, requis)
  - `sure_ms` (integer, optionnel)
- outputSchema : présent (champs : `arac`, `cagrilar`, `eslesen_islev`, `kancali_islev`, `kirpildi`, `ok`, `pid`, `sayi`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_cond`

Watch calls reaching adres until the JavaScript condition over regs holds (e.g. parseInt(regs.rcx)===5); returns the registers of that hit. The target is not stopped.

- Champs d'entrée :
  - `adres` (string, requis)
  - `kosul` (string, requis)
  - `max_hit` (integer, optionnel)
  - `pid` (integer, requis)
  - `sure_ms` (integer, optionnel)
- outputSchema : présent (champs : `adres`, `arac`, `hitSayisi`, `ok`, `pid`, `registers`, `tid`, `tuttu`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_hook`

Hook one function (module!export or address) for a while and record calls with typed arguments, return value and caller.

- Champs d'entrée :
  - `args` (enum[], optionnel)
  - `backtrace` (boolean, optionnel)
  - `limit` (integer, optionnel)
  - `pid` (integer, requis)
  - `ret` (enum, optionnel)
  - `sure_ms` (integer, optionnel)
  - `target` (string, requis)
- outputSchema : présent (champs : `address`, `arac`, `calls`, `count`, `ok`, `pid`, `target`, `truncated`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_pause`

Suspend the target process (NtSuspend).

- Champs d'entrée :
  - `pid` (integer, requis)
- outputSchema : présent (champs : `arac`, `durum`, `ok`, `pid`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_resume`

Resume a process that was suspended (pid).

- Champs d'entrée :
  - `pid` (integer, requis)
- outputSchema : présent (champs : `arac`, `durum`, `ok`, `pid`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_stalker`

Trace the calls of one thread (default: the first) with Stalker; returns raw targets and a per-symbol count.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `pid` (integer, requis)
  - `sure_ms` (integer, optionnel)
  - `tid` (integer, optionnel)
- outputSchema : présent (champs : `arac`, `cagrilar`, `kirpildi`, `ok`, `ozet`, `pid`, `sayi`, `tid`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_frida_step`

Single-step one instruction: waits until a thread executes adres, returns the address the CPU really went to and registers before/after.

- Champs d'entrée :
  - `adres` (string, optionnel)
  - `pid` (integer, requis)
  - `sure_ms` (integer, optionnel)
- outputSchema : présent (champs : `adres`, `arac`, `komut`, `ok`, `once`, `pid`, `sonra`, `sonraki`, `sonraki_sembol`, `tid`, `vurdu`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_fs_diff`

Added, removed and changed files between two snapshots.

- Champs d'entrée :
  - `once` (string, requis) — Earlier snapshot: JSON, a file holding it, or an art_ id
  - `sonra` (string, requis) — Later snapshot, same forms
- outputSchema : présent (champs : `kayıt`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fs_snapshot`

Snapshot a folder: size and mtime (optionally SHA-256) of every file, for reaplus_fs_diff and reaplus_timeline_merge.

- Champs d'entrée :
  - `hash` (boolean, optionnel) — Also hash files up to 64 MiB
  - `path` (string, requis)
- outputSchema : présent (champs : `kayıt`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_fwimage_inspect`

Inspect firmware image headers offline (UBI EC/VID, DTBO, Image4 DER header-only).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_game_archive_inspect`

Inspect game archives offline: Unreal Engine .pak footer, UnityFS/Addressables/SerializedFile, and Sony PSP PBP / PARAM.SFO.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_analyze`

Ghidra headless import and analysis (with optional -processor language ID).

- Champs d'entrée :
  - `path` (string, requis)
  - `processor` (string, optionnel)
- outputSchema : présent (champs : `arac`, `hedef`, `log`, `ok`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_apply_signature`

Apply a function prototype/name in the Ghidra project (kept for later calls when the project cache is on).

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
  - `signature` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_batch_decompile`

Batch-decompile up to 50 addresses in one call (bounded headless runs).

- Champs d'entrée :
  - `addrs` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `ok`, `sonuclar`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ghidra_decompile`

Ghidra pseudo-code of the function at addr.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `kod`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_define_type`

Define a struct/typedef/function type in the Ghidra project from a JSON spec (kept when the project cache is on).

- Champs d'entrée :
  - `path` (string, requis)
  - `spec` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `ok`, `sonuc`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_disasm`

Ghidra disassembly at addr.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `kod`, `ok`, `sayi`, `talimatlar`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_funcs`

List the functions of a binary with headless Ghidra.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `fonksiyonlar`, `hedef`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_rename_comment`

Rename the function/label at an address and/or attach a comment in the cached Ghidra project; later decompile calls show it (needs the project cache).

- Champs d'entrée :
  - `addr` (string, requis)
  - `comment` (string, optionnel)
  - `name` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `kalici`, `ok`, `sonuc`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_strings`

[HEAVY/EXTERNAL] Ghidra headless string list (prefer reaplus_file_strings for fast offline strings).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `ok`, `strings`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_trace`

Snapshot -> Ghidra Trace import.

- Champs d'entrée :
  - `kayit` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `ok`, `sonuc`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_vt`

Function diff of two binaries: matched by name, then by address-independent body hash (stripped builds).

- Champs d'entrée :
  - `eski` (string, requis)
  - `yeni` (string, requis)
- outputSchema : présent (champs : `arac`, `degisen`, `eklenen`, `eski`, `ok`, `ozet`, `silinen`, `tasinan`, `yeni`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_ghidra_xrefs`

Cross-references to addr, via headless Ghidra.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `arac`, `hedef`, `ok`, `xrefs`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_go_buildinfo`

Go build-id + module dependencies.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_funclines`

Go function, address and file:line map parsed from pclntab (filter, paging).

- Champs d'entrée :
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_goresym`

GoReSym analysis, parsed JSON (honest error if missing).

- Champs d'entrée :
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `path` (string, requis)
  - `standart` (boolean, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_module`

go.mod summary: module, go version, require (indirect flag) and replace lists.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_go_version`

Go version from a binary (path) or from text.

- Champs d'entrée :
  - `path` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_gpu_header_inspect`

Inspect GPU asset headers offline (DDS/KTX2/GLB declared fields only).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_guided_workflows`

List guided workflow descriptors over registered rea tools (no execution).

- Champs d'entrée :
  - `id` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_liste`

List the files inside a HarmonyOS HAP.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `dosyalar`, `ok`, `sayi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hap_manifest`

Bundle name and version from a HAP manifest.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `bundleName`, `dosya`, `kaynak`, `ok`, `version`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_har_endpoint_map`

Endpoint map from a HAR or pcap/pcapng: paths, parameter names, auth schemes. Values are never returned.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hook_yara_synth`

[FAST OFFLINE] Canonical ImpHash/RichHash/256-bit fuzzy similarity fingerprinter + self-verified YARA-X rule, Frida trace JS & x64dbg script synthesizer.

- Champs d'entrée :
  - `compare_with` (string, optionnel)
  - `outputs` (enum[], optionnel)
  - `path` (string, requis)
  - `rule_name` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_hopper_istek`

Write a Hopper request file (target plus addresses); Hopper itself is not run.

- Champs d'entrée :
  - `adresler` (string[], optionnel)
  - `out` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `adresler`, `arac`, `hedef`, `hopper`, `istekDosyasi`, `ok`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_hopper_tara`

Offline string/regex scan; returns match offsets with surrounding text.

- Champs d'entrée :
  - `desen` (string, requis)
  - `limit` (integer, optionnel)
  - `path` (string, requis)
  - `regex` (boolean, optionnel)
- outputSchema : présent (champs : `arac`, `desen`, `eslesmeler`, `hedef`, `ok`, `regex`, `sayi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_flirt`

String-heuristic compiler/library guess; not a real FLIRT signature (apply signatures to the reaplus_ida_idb output in IDA for that).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `eslesmeler`, `guven`, `hedef`, `idaMevcut`, `kutuphane`, `method`, `not`, `ok`, `sayi`, `surumler`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_hexrays_caps`

Hex-Rays readiness: whether idat is present; probe=true runs idat on a temporary database and asks the decompiler plugin.

- Champs d'entrée :
  - `probe` (boolean, optionnel)
- outputSchema : présent (champs : `arac`, `decompiler`, `kurulu`, `neden`, `ok`, `protocol`, `yol`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ida_idb`

Create an IDA database for a binary in batch mode (needs idat).

- Champs d'entrée :
  - `out` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `hedef`, `idat`, `idb`, `ok`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_il2cpp_dump`

Dump via Il2CppDumper (honest error if missing).

- Champs d'entrée :
  - `binary_path` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `cikti`, `dosya`, `dosyaSayisi`, `log`, `ok`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_metadata`

IL2CPP global-metadata counts with per-call adjustable budgets.

- Champs d'entrée :
  - `binary_path` (string, optionnel)
  - `max_file_bytes` (integer, optionnel)
  - `max_native_link_bytes` (integer, optionnel)
  - `max_structures` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `assemblySayisi`, `dosya`, `goruntuSayisi`, `metodSayisi`, `not`, `ok`, `ozet`, `sinifSayisi`, `surum`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_il2cpp_methods`

IL2CPP method names with declaring type (paged).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `imzaSayisi`, `imzalar`, `metodSayisi`, `not`, `ok`, `sinirli`, `surum`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ilspy_decompile`

Decompile a .NET assembly to C# with ILSpy into out.

- Champs d'entrée :
  - `out` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `ciktiDir`, `cs_sayisi`, `dosya`, `not`, `ok`, `uyari`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_investigate`

Automatic investigation plan (sniff + score + fallbacks).

- Champs d'entrée :
  - `path` (string, requis)
  - `soru` (string, optionnel)
- outputSchema : présent (champs : `arac`, `intelligence`, `motor`, `motor_kurulu`, `ok`, `plan`, `skor`, `tip`, `yedekler`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ioc_export`

Extract indicators (IPs, domains, URLs, e-mails, hashes) from evidence files or text and export them as a STIX 2.1 bundle or CSV.

- Champs d'entrée :
  - `format` (enum, optionnel)
  - `include_file_hashes` (boolean, optionnel) — Add the SHA-256 of each input file
  - `include_private` (boolean, optionnel) — Keep private and loopback addresses
  - `limit` (integer, optionnel)
  - `paths` (string[], optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ipa_inspect`

IPA offline: Info.plist, entitlements, provisioning profile, Mach-O encryption flag and frameworks.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_class_view`

Bounded class view over existing jadx output (fields/methods pages).

- Champs d'entrée :
  - `ciktiDir` (string, requis)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `sinif` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `sinif`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_classes`

APK class list (paged; optional name filter).

- Champs d'entrée :
  - `apk_path` (string, requis)
  - `filtre` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
- outputSchema : présent (champs : `arac`, `cache_hit`, `hatali_sinif`, `limit`, `next_offset`, `offset`, `ok`, `siniflar`, `toplam_sinif`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_decompile`

Decompile a single APK class.

- Champs d'entrée :
  - `apk_path` (string, requis)
  - `out` (string, requis)
  - `sinif` (string, requis)
- outputSchema : présent (champs : `arac`, `bayt`, `ciktiDir`, `dosya`, `hatali_sinif`, `ok`, `sinif`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_full`

Decompile a whole APK with JADX into the out folder.

- Champs d'entrée :
  - `apk_path` (string, requis)
  - `out` (string, requis)
- outputSchema : présent (champs : `arac`, `ciktiDir`, `hatali_sinif`, `java_dosya_sayisi`, `ok`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_manifest`

[NEEDS JAVA/JADX] APK manifest summary (prefer reaplus_android_axml_inspect for instant zero-Java offline decoding).

- Champs d'entrée :
  - `apk_path` (string, requis)
- outputSchema : présent (champs : `aktiviteler`, `apk`, `arac`, `hatali_sinif`, `izinler`, `ok`, `paket`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_jadx_method_view`

Bounded method body view over existing jadx output.

- Champs d'entrée :
  - `ciktiDir` (string, requis)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `sinif` (string, requis)
  - `yontem` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `sinif`, `tool`, `yontem`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_methods`

Method declarations in decompile output (paged; optional class filter).

- Champs d'entrée :
  - `dir` (string, requis)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `sinif` (string, optionnel)
- outputSchema : présent (champs : `arac`, `limit`, `methodlar`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_read`

Read a decompiled class by exact name (400-line pages).

- Champs d'entrée :
  - `dir` (string, requis)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `sinif` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `next_offset`, `offset`, `ok`, `satirlar`, `toplam_satir`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jadx_xrefs`

Plain text search across decompile output (not a call graph; reaplus_dex_search gives call xrefs).

- Champs d'entrée :
  - `dir` (string, requis)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `terim` (string, requis)
- outputSchema : présent (champs : `arac`, `kayitlar`, `limit`, `next_offset`, `offset`, `ok`, `toplam`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_jeb_sorgu`

Call a JEB MCP endpoint (initialize handshake, then method with JSON params); plain HTTP POST if the endpoint does not speak MCP.

- Champs d'entrée :
  - `govde` (string, optionnel)
  - `url` (string, requis)
  - `yontem` (string, requis)
- outputSchema : présent (champs : `arac`, `durum`, `govde`, `ok`, `protokol`, `url`, `yontem`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_jeb_units`

List JEB units from a bridge script output file (bounded paging).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_bundle`

Bundle module inventory: format, module ids, imports, exports, source map reference.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_deobfuscate`

[FAST OFFLINE] Pure-TS JS deobfuscator, Hermes HBC bytecode & RN .jsbundle extractor, Webpack chunks, VLQ SourceMap, Electron ASAR/IPC.

- Champs d'entrée :
  - `path` (string, requis)
  - `sourcemap_path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_export_shape`

Functions, classes, ESM and CommonJS exports of a JS file.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_require`

Require/import graph (#imports/exports wildcards + imported_node_id filter).

- Champs d'entrée :
  - `imported_node_id` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_runtime_observe`

Statically observe JS tool registrations and fetch/XHR/axios/WebSocket endpoints (no execution).

- Champs d'entrée :
  - `detail` (enum, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_source_bundle`

Compare source-map sources with bundle modules (added/removed/shared).

- Champs d'entrée :
  - `bundle` (string, requis)
  - `limit` (integer, optionnel)
  - `map` (string, requis)
  - `offset` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_js_sourcemap`

Source-map summary; with line/column (1-based line, 0-based column) resolves the original position.

- Champs d'entrée :
  - `column` (integer, optionnel)
  - `line` (integer, optionnel)
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kb_annotate`

Persistent per-target (SHA-256) RE Knowledge Base: upsert, get, list, search, delete or clear (confirm: true) function renames, comments, C signatures, and tags across sessions.

- Champs d'entrée :
  - `action` (enum, optionnel)
  - `address` (string, optionnel)
  - `comment` (string, optionnel)
  - `confidence` (number, optionnel)
  - `confirm` (boolean, optionnel) — Required for clear
  - `name` (string, optionnel)
  - `query` (string, optionnel)
  - `tag` (string, optionnel)
  - `tags` (string[], optionnel)
  - `target` (string, requis)
  - `type_sig` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_kb_export`

Export a target's persistent RE Knowledge Base as a ready-to-import Ghidra Python, IDAPython, x64dbg (.dd64), Radare2, Markdown, or JSON script.

- Champs d'entrée :
  - `format` (enum, requis)
  - `image_base` (string, optionnel) — Hex image base to subtract for x64dbg module-relative addresses
  - `module_name` (string, optionnel)
  - `target` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_caps`

Probe a caller-installed Kuna binary (REA_KUNA_BIN or PATH).

- Champs d'entrée : aucun
- outputSchema : présent (champs : `arac`, `kurulu`, `neden`, `ok`, `surum`, `yol`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_kuna_selection`

Kuna engine selection for a target (decision only; no analysis run).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `fallback_engine`, `hedef`, `hedef_turu`, `kurulu`, `neden`, `ok`, `secilen`, `yol`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_legacy_native_inspect`

Inspect legacy/installer Windows binaries offline: AutoIt, AutoHotkey, Delphi/C++Builder DFM (TPF0), Classic VB5/VB6, Nuitka, and Squirrel.Windows RELEASES.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_lldb_script`

Run LLDB commands against a program. They can EXECUTE THE TARGET. Give commands (inline text) or script (file). Needs lldb (REA_LLDB_PATH or PATH). REALDB test images are stepped by the built-in interpreter.

- Champs d'entrée :
  - `commands` (string, optionnel) — LLDB commands, one per line
  - `path` (string, requis)
  - `script` (string, optionnel) — Path of an LLDB command file
- outputSchema : présent (champs : `arac`, `engine`, `ok`, `output`, `pc`, `stop_reason`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_macho_classdump`

class-dump output (honest error if missing).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_function_starts`

Decode LC_FUNCTION_STARTS ULEB128 addresses (thin or first FAT slice).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_info`

Mach-O header (architecture + file type).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_loads`

Mach-O load commands: segments and linked libraries.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_objc`

List Objective-C classes and categories of a Mach-O (read-only).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_macho_otool`

otool output (honest error if missing).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_compare`

Member differences between two managed (.NET) assemblies.

- Champs d'entrée :
  - `a` (string, requis)
  - `b` (string, requis)
- outputSchema : présent (champs : `arac`, `detay`, `ok`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_import`

Normalize findings JSON ([{bulgu, uye}]) into a reconstruction record; pass json (text). Nothing is written.

- Champs d'entrée :
  - `json` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `arac`, `detay`, `ok`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_managed_verify`

Check expected names (dependencies, types, methods) against a .NET assembly path or metadata JSON; beklenen is a JSON array.

- Champs d'entrée :
  - `beklenen` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `detay`, `ok`, `ozet`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_create`

Write a minidump of a live process to 'path' (full memory unless full:false). The file holds everything in the process memory. Needs onay: true (ask the user first). Refuses system processes and this server.

- Champs d'entrée :
  - `full` (boolean, optionnel)
  - `onay` (boolean, requis)
  - `overwrite` (boolean, optionnel)
  - `path` (string, requis)
  - `pid` (integer, requis)
- outputSchema : présent (champs : `bytes`, `full`, `name`, `ok`, `path`, `pid`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_dump_info`

Summarize a Windows minidump of any size via reaplus-mem: modules, thread and region counts, architecture.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arch`, `bytes`, `modules`, `ok`, `regions`, `threads`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_dump_scan`

Search the memory saved in a Windows minidump for a byte pattern with ?? wildcards, or a typed value (value + type).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
  - `pattern` (string, optionnel)
  - `type` (enum, optionnel)
  - `value` (number | string, optionnel)
- outputSchema : présent (champs : `matches`, `ok`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_modules`

List the loaded modules of a live process (name, base, size, path) via reaplus-mem.

- Champs d'entrée :
  - `pid` (integer, requis)
- outputSchema : présent (champs : `modules`, `ok`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_pointers`

Find pointer chains leading to an address in a live process.

- Champs d'entrée :
  - `address` (string, requis)
  - `depth` (integer, optionnel)
  - `limit` (integer, optionnel)
  - `max_offset` (integer, optionnel)
  - `pid` (integer, requis)
- outputSchema : présent (champs : `chains`, `ok`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_read`

Read up to 64 KiB of a live process via reaplus-mem, as hex or (as: strings) as its ASCII/UTF-16 strings.

- Champs d'entrée :
  - `address` (string, requis)
  - `as` (enum, optionnel)
  - `length` (integer, requis)
  - `min_len` (integer, optionnel)
  - `pid` (integer, requis)
- outputSchema : présent (champs : `address`, `hex`, `length`, `ok`, `strings`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_regions`

List the committed memory regions of a live process (base, size, protection, type) via reaplus-mem.

- Champs d'entrée :
  - `pid` (integer, requis)
- outputSchema : présent (champs : `ok`, `regions`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_resolve`

Turn a restart-stable reference into an address: address, or module with offset or export name, then each entry of 'offsets' dereferences the pointer and adds it (the chain form reaplus_mem_pointers returns).

- Champs d'entrée :
  - `address` (string, optionnel)
  - `export` (string, optionnel)
  - `module` (string, optionnel)
  - `offset` (integer, optionnel)
  - `offsets` (integer[], optionnel)
  - `pid` (integer, requis)
- outputSchema : présent (champs : `address`, `module`, `ok`, `steps`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_scan`

Search a live process for a byte pattern with ?? wildcards, or a typed value (value + type; tolerance for f32/f64). 'protect' keeps regions with those r/w/x rights, 'module' searches one module, 'addresses' re-checks earlier hits.

- Champs d'entrée :
  - `addresses` (string[], optionnel)
  - `limit` (integer, optionnel)
  - `module` (string, optionnel)
  - `pattern` (string, optionnel)
  - `pid` (integer, requis)
  - `protect` (string, optionnel)
  - `tolerance` (number, optionnel)
  - `type` (enum, optionnel)
  - `value` (number | string, optionnel)
- outputSchema : présent (champs : `matches`, `ok`, `scanned_bytes`, `skipped_bytes`, `truncated`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_mem_scan_diff`

Narrow a value hunt. Take values (addresses, or address + length), then pass the returned entries back as 'previous' with mode changed/unchanged/increased/decreased.

- Champs d'entrée :
  - `address` (string, optionnel)
  - `addresses` (string[], optionnel)
  - `length` (integer, optionnel)
  - `limit` (integer, optionnel)
  - `mode` (enum, optionnel)
  - `pid` (integer, requis)
  - `previous` (object[], optionnel)
  - `tolerance` (number, optionnel)
  - `type` (enum, requis)
- outputSchema : présent (champs : `entries`, `mode`, `ok`, `truncated`, `type`, `unreadable`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mem_write`

WARNING: changes the memory of a live process, including code pages. Writes up to 4096 hex bytes and returns the old ones. Needs onay: true (ask the user first). Refuses system processes and this server.

- Champs d'entrée :
  - `address` (string, requis)
  - `hex` (string, requis)
  - `onay` (boolean, requis)
  - `pid` (integer, requis)
- outputSchema : présent (champs : `address`, `new`, `ok`, `old`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_minidump_inspect`

Inspect a Windows Minidump (.dmp MDMP) offline: streams, system info, modules, threads, crash exception code and faulting module+RVA.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_funcs`

MIPS JAL target pre-scan, endianness from ELF (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_mips_psp_profile`

DOS INT 21h and MIPS JAL scan (b64 or path). An ELF32 MIPS header adds machine, entry, and flags read from the file. iskelet stays true because the JAL scan is not a function list.

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_missing_reason`

Why an engine is needed, how to install it on this platform, the fallback, and whether it is installed now.

- Champs d'entrée :
  - `eksik` (string, requis) — Engine name, e.g. jadx
  - `platform` (string, optionnel)
- outputSchema : présent (champs : `alternatif`, `eksik`, `kur`, `kurulu`, `neden`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_model_inspect`

Inspect ML models (GGUF, Safetensors, PyTorch ZIP) and run a safe non-executing static Pickle opcode audit for RCE gadgets.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_net_capture`

Capture one localhost/data: request through mitmdump into a HAR file (out, default net.har).

- Champs d'entrée :
  - `out` (string, optionnel)
  - `sure_sn` (integer, optionnel)
  - `url` (string, requis)
- outputSchema : présent (champs : `kayıt`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_obligation_advance`

Move one finding forward: `kod` links the code (state `kodlandı`); adding `test` links its test (state `testli`). Returns the new ledger; an unknown finding is an error.

- Champs d'entrée :
  - `bulgu` (string, requis) — Finding text exactly as in the ledger
  - `defter` (string, requis) — Ledger JSON as returned by reaplus_obligation_ledger
  - `kod` (string, requis) — Code reference, e.g. src/a.ts:31
  - `test` (string, optionnel) — Test reference, e.g. tests/a.test.mjs::name
- outputSchema : présent (champs : `links`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_close`

Seal a ledger whose chain is complete; fails naming the open findings otherwise.

- Champs d'entrée :
  - `text` (string, requis) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema : présent (champs : `kapatıldı`, `links`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_ledger`

Start an obligation ledger: each finding must later get a code reference and a test (reaplus_obligation_advance). Duplicate findings are merged.

- Champs d'entrée :
  - `bulgular` (string[], requis)
  - `evidence_digest` (string, requis)
  - `tools_sha256` (string, requis)
- outputSchema : présent (champs : `evidence_digest`, `kapatıldı`, `ledger_id`, `links`, `tools_sha256`)
- annotations : présentes (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_summary`

Ledger state counts, coded and tested percentages and open findings.

- Champs d'entrée :
  - `text` (string, requis) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema : présent (champs : `acik_bulgular`, `coverage_percent`, `durumlar`, `kapatildi`, `total`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_obligation_verify`

List the findings whose chain is incomplete (no code, or testli without test).

- Champs d'entrée :
  - `text` (string, requis) — Ledger JSON as returned by reaplus_obligation_ledger or _advance
- outputSchema : présent (champs : `eksik`, `ok`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_oci_inspect`

Inspect an OCI image layout offline: layout version, index manifests and blob digest verification. Does not pull.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_packer_identify`

Identify 20+ PE/ELF packers, protectors and installers offline (UPX, Themida, VMProtect, Enigmavb, ASPack, MPRESS, NSIS, Inno, PyInstaller, AutoIt) with section entropy.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_patch_diff`

[FAST OFFLINE] Zero-Ghidra opcode-normalized N-day & security patch differ (relocation-invariant function matching, branch/bounds delta, hardening & string diff).

- Champs d'entrée :
  - `max_candidates` (integer, optionnel)
  - `new_path` (string, requis)
  - `old_path` (string, requis)
- outputSchema : présent (champs : `details`, `new_path`, `ok`, `old_path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_oku`

pcap/pcapng TCP reassembly per direction (retransmissions dropped, payload as text or hex). TLS is decrypted only with a keylog file and tshark (REA_TSHARK_PATH, PATH or the default Wireshark folder).

- Champs d'entrée :
  - `keylog` (string, optionnel)
  - `limit` (integer, optionnel)
  - `max_bytes` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_packets`

Bounded classic-pcap packet inventory (producer limits explicit).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `max_captured_bytes_per_packet` (integer, optionnel)
  - `max_packets` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `total_scan_cap` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pcap_streams_ja3`

[FAST OFFLINE] Pure-TS PCAP/PCAPNG TCP stream reassembly (HTTP/WebSocket/Protobuf preview), TLS ClientHello SNI/ALPN + MD5 JA3 fingerprinting, and DNS DGA/tunnel detection.

- Champs d'entrée :
  - `max_packets` (integer, optionnel)
  - `max_streams` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_indir`

Download a PDB from the Microsoft symbol server using the CodeView RSDS record in the PE debug directory + integrity + cache.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `cache`, `dosya`, `guid`, `ok`, `pdb`, `url`, `yas`, `yol`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_pdb_symbols`

Read symbols from a PDB (path = PDB or its PE): list/filter, or resolve an RVA to name+offset. Finds the PDB next to the PE or in the reaplus_pdb_indir cache.

- Champs d'entrée :
  - `address` (string, optionnel)
  - `filter` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `pdb_path` (string, optionnel)
- outputSchema : présent (champs : `arac`, `dosya`, `ok`, `pdb`, `pe_eslesmesi_dogrulandi`, `sembol_sayisi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pdb_yolu`

PDB path and GUID from the PE debug directory.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `guid`, `ok`, `pdb`, `yas`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_deep`

Deep PE inspection: Authenticode/PKCS#7 signer names, Load Config (CFG/SafeSEH/Cookie), and Resource/VersionInfo/Manifest.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_exports`

PE export table: names, ordinals, RVAs and forwarders (paged, name filter).

- Champs d'entrée :
  - `filter` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dll`, `dosya`, `exports`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_functions`

PE function boundaries from .pdata plus export/PDB/entry names (no external tool).

- Champs d'entrée :
  - `filter` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
  - `pdb_path` (string, optionnel)
- outputSchema : présent (champs : `arac`, `dosya`, `fonksiyonlar`, `offset`, `ok`, `pdb`, `sayi`, `toplam`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_imports`

PE imports incl. delay-load; all DLL names, functions paged (default 200).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dlls`, `dosya`, `fonksiyonlar`, `gecikmeli_dlls`, `not`, `offset`, `ok`, `sayi`, `toplam`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_info`

PE header information.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `bit`, `dosya`, `entry`, `entry_hex`, `machine`, `machine_hex`, `ok`, `section_sayisi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_overlay`

PE overlay size, certificate table and load-config summary (offline, bounded).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `details`, `dosya`, `ok`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pe_resources_extract`

List PE resources (type/name/lang/size/sha256) and, with out, extract them (icons as .ico).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `out` (string, optionnel)
  - `path` (string, requis)
  - `type` (string, optionnel)
- outputSchema : présent (champs : `arac`, `dosya`, `kaynaklar`, `offset`, `ok`, `sayi`, `toplam`, `truncated`, `yazilan`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_pe_sections`

PE section table: virtual/raw layout, flags, entropy.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `bolumler`, `dosya`, `ok`, `sayi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pkg_inspect`

Inspect a macOS flat .pkg (xar) offline: header and bounded TOC member list. Does not extract or install.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_prefetch_lnk_inspect`

Parse a Windows Prefetch file (also MAM-compressed), a .lnk shortcut or a Jump List: what ran, how often, when, and which files or targets it points at.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pro_bridges_caps`

Probe optional pro RE bridges (FLARE FLOSS, Unicorn, Binary Ninja MCP, Ghidra FindTypeRefs) and optionally run bounded FLOSS string decoding.

- Champs d'entrée :
  - `mode` (enum, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_process_caps`

Check what process observation this host supports.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `details`, `kayıt`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_compare`

Run a program twice, with pipes and under a Windows pseudo console (ConPTY), and compare exit code and text.

- Champs d'entrée :
  - `args` (string[], optionnel)
  - `cmd` (string, requis)
  - `timeout_ms` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_process_list`

List running processes (pid, parent, name, path, bitness) via reaplus-mem; 'name' filters by substring.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `name` (string, optionnel)
- outputSchema : présent (champs : `ok`, `processes`, `total`, `truncated`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_process_run`

Run one program (no shell) and record exit code, duration, stdout and stderr (32 KiB each). cmd is the program; args its arguments.

- Champs d'entrée :
  - `args` (string[], optionnel)
  - `cmd` (string, requis)
  - `timeout_ms` (integer, optionnel)
- outputSchema : présent (champs : `kayıt`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_project_cache`

Inspect, prune, or clear persistent SHA-256 Ghidra and JADX analysis project caches (enables 10-30x faster repeated queries).

- Champs d'entrée :
  - `action` (enum, optionnel)
  - `kind` (enum, optionnel)
  - `max_entries` (integer, optionnel)
  - `sha256` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_protobuf_wire_decode`

[FAST OFFLINE] Schemaless Protobuf wire-format recursive decoder (hex, base64, gRPC frame, or file+offset) with inferred proto3 schema skeleton.

- Champs d'entrée :
  - `encoding` (enum, optionnel)
  - `input` (string, requis)
  - `length` (integer, optionnel)
  - `offset` (integer, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_protocol_infer`

[FAST OFFLINE] Multi-sample unknown binary protocol/TLV/CRC32/length/sequence auto-inferencer generating Kaitai Struct (.ksy) & Wireshark Lua dissectors.

- Champs d'entrée :
  - `encoding` (enum, optionnel)
  - `pcap_path` (string, optionnel)
  - `protocol_name` (string, optionnel)
  - `samples` (string[], optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_elf_layout`

ELF sections, segments and exploit mitigations.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pwn_gadgets`

ret-terminated gadgets from disassembly text, or from an x86/x64 ELF/PE (path).

- Champs d'entrée :
  - `path` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyc_inspect`

Inspect a CPython .pyc header offline: magic, flags, timestamp or hash fields.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_pyinstaller_extract`

List a PyInstaller executable's CArchive/PYZ entries and, with out, extract them as files and .pyc (inspect with reaplus_pyc_inspect). Python is not run.

- Champs d'entrée :
  - `filter` (string, optionnel)
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `out` (string, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `dosya`, `girdiler`, `offset`, `ok`, `python`, `sayi`, `toplam`, `truncated`, `uyarilar`, `yazilan`)
- annotations : présentes (destructiveHint=true, readOnlyHint=false)

### `reaplus_r2_callgraph`

Function call graph of a binary, via radare2.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `fonksiyonlar`, `hedef`, `kenar_sayisi`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_debug`

One-shot batch debug: run a Windows PE under cdb, break at addr (static VA, runtime address or module!name), return registers, stack and code. ok:false if the breakpoint is not reached.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `bpAddr`, `cikti`, `hedef`, `motor`, `not`, `ok`, `reached`, `registers`, `runtime_address`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_r2_esil`

Emulate from addr with radare2 ESIL and return the registers.

- Champs d'entrée :
  - `addr` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `addr`, `adim`, `arac`, `hedef`, `ok`, `regs`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_raw_bytes_inspect`

Bounded file-offset hex+ASCII dump, window entropy, and hex wildcard or ASCII pattern search.

- Champs d'entrée :
  - `ascii_pattern` (string, optionnel)
  - `hex_pattern` (string, optionnel)
  - `length` (integer, optionnel)
  - `max_matches` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_readiness`

Reconstruction readiness score from counts, an evidence bundle or an obligation ledger.

- Champs d'entrée :
  - `text` (string, requis) — JSON: {fonksiyonlar, problemler, bilinmeyenler} counts, or a reaplus_evidence_bundle / reaplus_obligation_ledger result
- outputSchema : présent (champs : `arac`, `eksik`, `ok`, `seviye`, `skor`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_funcs`

Function list from decompiler pseudo-code (C signatures, sub_X, function X).

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_harness`

C harness draft from pseudo-code: type aliases, stubs, definitions and a main calling each function.

- Champs d'entrée :
  - `text` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_recon_tag`

Case tag record (case id, note, pseudo-code hash and function names); returned, not stored.

- Champs d'entrée :
  - `case_id` (string, optionnel)
  - `note` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_hive_inspect`

Read an offline Windows registry hive (SOFTWARE, SYSTEM, NTUSER.DAT): Run keys, services and UserAssist, or the subkeys and values of one key.

- Champs d'entrée :
  - `key` (string, optionnel) — Key below the hive root, e.g. ControlSet001\Services; omit for the artifact summary
  - `limit` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_registry_izi`

Registry writes and deletions, extracted from recorded API events.

- Champs d'entrée :
  - `text` (string, requis) — JSON array of {api, args?, path?, key?}
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_release_exposure`

Scan a file/dir inventory for exposure facts (credential names, home paths, signing fields; values never returned).

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `max_bytes_per_file` (integer, optionnel)
  - `max_files` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, optionnel)
  - `text` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_rom_inspect`

Inspect console ROM headers offline (iNES/Genesis/GBA declared fields only).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_route_intent`

[START HERE / ROUTER] Route a natural-language goal (EN or TR) plus optional file path to the top 1-5 ReaPlus tools with pre-filled arguments and disambiguation notes.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, optionnel)
  - `question` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo`

Scan a folder or file: type of each file and the tool to open it with.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_scan_repo_paralel`

Same scan as reaplus_scan_repo with adjustable parallelism and an error list.

- Champs d'entrée :
  - `eszamanlilik` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `iptalEdildi`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_session_snapshot`

Bounded snapshot of a conduit session event buffer (in-process only).

- Champs d'entrée :
  - `after` (integer, optionnel)
  - `limit` (integer, optionnel)
  - `session_id` (string, requis)
  - `tail` (boolean, optionnel)
- outputSchema : présent (champs : `arac`, `createdAt`, `engine`, `event`, `ok`, `session_id`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sigma_scan`

Match Sigma rules against an EVTX file, auditd log or JSON events. Rules that use unsupported features are listed, never counted as no match.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis) — EVTX, auditd log or JSON/JSONL events
  - `rules` (string, optionnel) — Sigma YAML text (or give rules_path)
  - `rules_path` (string, optionnel) — A .yml rule file or a folder of them
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sniff`

Identify a file type by magic bytes and suggest an engine. Give path or base64 bytes.

- Champs d'entrée :
  - `b64dosya` (string, optionnel) — First bytes, base64
  - `path` (string, optionnel)
- outputSchema : présent (champs : `makine`, `motor`, `tip`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_query`

Run a strictly read-only SQLite query (SELECT/WITH/PRAGMA/EXPLAIN) with row and byte budgets.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `path` (string, requis)
  - `sql` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_sqlite_snapshot`

Read the SQLite header, tables, full schema (columns/indexes/views/triggers via node:sqlite), and row counts read-only.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `details`, `dosya`, `ok`, `sayfaBoyutu`, `tablolar`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_storage_dump`

Cookies and localStorage of a page. Values are masked unless mask is false.

- Champs d'entrée :
  - `mask` (boolean, optionnel)
  - `url` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_string_deobfuscate`

[FAST OFFLINE] Reconstruct x86/x64 stack-strings, run 1-byte XOR sweep / multi-byte XOR key decode, Caesar shift probe, and embedded Base64 decoding.

- Champs d'entrée :
  - `max_results` (integer, optionnel)
  - `min_len` (integer, optionnel)
  - `path` (string, requis)
  - `xor_key` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `path`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_timeline_merge`

Merge EVTX, auditd, pcap, filesystem snapshot (reaplus_fs_snapshot JSON) and crash/event JSON files into one time-ordered timeline.

- Champs d'entrée :
  - `contains` (string, optionnel) — Keep events containing this text
  - `from` (string, optionnel) — ISO-8601 lower bound
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `paths` (string[], requis)
  - `to` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_toolchain_identify`

Identify 16+ native/managed toolchains (Rust+cargo-auditable+UniFFI, Go, Nim, Zig, GHC, OCaml, D, Fortran, MSVC/GCC/Clang, Swift, .NET, Flutter, Electron, PyInstaller, UPX).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_ttd_info`

Read a Windows time-travel trace (.run) or crash dump with cdb: modules; for traces also the lifetime, events and optionally the calls of one function. TTD queries need the cdb that ships with WinDbg (REA_CDB_PATH). REATD test files are parsed directly.

- Champs d'entrée :
  - `calls` (string, optionnel) — module!function whose calls to list (.run only)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `engine`, `module_count`, `modules`, `ok`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_typedef_oner`

Suggest argument names for recorded API calls and propagate them across registers.

- Champs d'entrée :
  - `text` (string, requis) — JSON {cagrilar: [{api, args: [{reg}]}]}
- outputSchema : présent (champs : `arac`, `ok`, `oneriler`, `sayi`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_extract`

Extract one FFS file (by UI name or GUID) to a new path: PE32/TE/raw section body by default, section=all for the whole file body. Never overwrites.

- Champs d'entrée :
  - `name` (string, optionnel)
  - `out` (string, requis)
  - `path` (string, requis)
  - `section` (enum, optionnel)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_uefi_inspect`

UEFI image: firmware volumes (incl. LZMA/Brotli-nested), FFS files with standard GUIDs, UI names and sections. Does not flash or execute.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_uefi_nvram_inspect`

EDK2 variable store (NVRAM/OVMF_VARS): names, vendor GUIDs, sizes, attributes and state. Does not write variables.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_unpack_hunt`

Guided flow for an unknown packer.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `adimlar`, `arac`, `karar`, `ok`, `paketleyiciler`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_unpack_try`

Detect the packer of a file and try the matching unpacker.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `sonuc`, `yontem`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_info`

[EXTERNAL] Check UPX compression via upx CLI (prefer reaplus_packer_identify for 20+ packers offline).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `cikti`, `dosya`, `not`, `ok`, `sikisik`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_upx_unpack`

Unpack a UPX-packed file into out.

- Champs d'entrée :
  - `out` (string, requis)
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `cikti`, `dosya`, `log`, `ok`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `reaplus_v8cache_inspect`

Read the header of a V8 code cache (bytenode .jsc, cachedData): magic, version hash, source length, flag hash and whether it was built by the same V8 as this server. Never executes it.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_vsix_inspect`

Inspect a VSIX package offline: extension.vsixmanifest identity, targets, assets and native members. Does not install.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `dosya`, `ok`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_decode`

WASM (wabt wasm2wat) or WAT text, paged by lines; writes nothing.

- Champs d'entrée :
  - `limit` (integer, optionnel)
  - `offset` (integer, optionnel)
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_wasm_exports`

Export list from WAT text or a .wat/.wasm file (offline).

- Champs d'entrée :
  - `path` (string, optionnel)
  - `wat` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_imports`

WASM import list (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_sections`

WASM section table (b64 or path).

- Champs d'entrée :
  - `b64` (string, optionnel)
  - `path` (string, optionnel)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wasm_validate`

Validate a .wasm module with wasm-validate (WABT).

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `arac`, `detay`, `ok`, `ozet`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `reaplus_web3_deep_inspect`

Deep Web3 offline analysis: Solana sBPF ELF (syscalls, Anchor, Base58 IDs) and EVM bytecode (EIP-1167 proxy, ERC-1967 storage slots, Solidity CBOR metadata, PUSH4 selectors).

- Champs d'entrée :
  - `input` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_wheel_inspect`

Inspect Python wheels (.whl METADATA/WHEEL + cryptographic RECORD SHA-256 verification) and PyInstaller CArchive binaries.

- Champs d'entrée :
  - `path` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `reaplus_yara_scan`

Scan a file with native YARA-X (yr)/YARA or the built-in YARA-lite engine (text/hex/regex strings, nocase/wide/fullword, filesize, uintXX, counts, offsets, N of; unsupported syntax is an error, never a silent miss).

- Champs d'entrée :
  - `path` (string, requis)
  - `rules` (string, requis)
- outputSchema : présent (champs : `details`, `ok`, `summary`, `tool`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_close`

Drop an application session and its event buffer.

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `closed`, `session_id`)
- annotations : présentes (destructiveHint=true, openWorldHint=true, readOnlyHint=false)

### `session_list`

List application sessions held in this process.

- Champs d'entrée : aucun
- outputSchema : présent (champs : `sessions`)
- annotations : présentes (destructiveHint=false, idempotentHint=true, openWorldHint=false, readOnlyHint=true)

### `session_open`

Open an application session for an engine. Returns session_id for later tool arguments.

- Champs d'entrée :
  - `engine` (enum, requis)
- outputSchema : présent (champs : `createdAt`, `engine`, `session_id`)
- annotations : présentes (destructiveHint=false, idempotentHint=false, openWorldHint=false, readOnlyHint=false)

### `static_info`

Report radare2 static-engine capabilities, r2 availability, and the open target (if any).

- Champs d'entrée :
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `capabilities`, `engine`, `r2`, `session_id`, `target`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `strings`

Strings found in the binary (address, section, length, text).

- Champs d'entrée :
  - `limit` (integer, optionnel) — Max strings returned (default 200).
  - `min_length` (integer, optionnel) — Keep strings with length >= this (default 0).
  - `offset` (integer, optionnel) — Skip this many matches (default 0).
  - `section` (string, optionnel) — Only strings from this section, e.g. ".rodata".
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `offset`, `session_id`, `strings`, `total`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

### `xrefs`

Cross-references to and/or from an address (code and data).

- Champs d'entrée :
  - `address` (string | number, requis) — Target address as hex ("0x400200"), decimal, or flag name ("entry0").
  - `direction` (enum, optionnel)
  - `session_id` (string, requis) — Application session id. Not an MCP protocol session.
- outputSchema : présent (champs : `address`, `from`, `session_id`, `to`)
- annotations : présentes (openWorldHint=true, readOnlyHint=false)

## Ressources

- `rea-plus://capabilities-safety` — nom : `capabilities-safety` — mimeType: `application/json` — Statik yetenek ve guvenlik kurallari ozeti (salt-okunur).
- `rea-plus://server-info` — nom : `server-info` — mimeType: `application/json` — Statik sunucu kimligi ve yuzey ozeti (salt-okunur).

## Prompts

- `android-triage` — arguments : `focus` (optionnel), `path` (requis) — jadx-based static triage flow for an APK (side-effect-free prompt).
- `binary-diff` — arguments : `eski` (requis), `focus` (optionnel), `yeni` (requis) — Function diff and patch-review flow between two versions (side-effect-free prompt).
- `dotnet-malware-triage` — arguments : `focus` (optionnel), `path` (requis) — Static malware-triage flow for a .NET sample (side-effect-free prompt).
- `elf-linux-triage` — arguments : `focus` (optionnel), `path` (requis) — Static layout -> symbol -> gadget triage flow for an ELF target (side-effect-free prompt).
- `evidence-report` — arguments : `focus` (optionnel), `path` (requis) — Flow that turns an evidence bundle into a verified report (side-effect-free prompt).
- `packer-triage` — arguments : `focus` (optionnel), `path` (requis) — Sequential, static-first rea flow for packer/protection detection (side-effect-free prompt).
- `pe-crash-triage` — arguments : `focus` (optionnel), `path` (requis) — Triage -> static -> crash -> behavior flow for a PE target (side-effect-free prompt).
